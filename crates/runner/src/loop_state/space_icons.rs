//! Space icons: setting our space's picture, and fetching the picture other
//! members set.
//!
//! The icon lives in the space's agreed CONTEXT (`SpaceMeta::icon`, a
//! [`FileRef`]): only the reference travels in the commit, and the bytes are a
//! blob members fetch on demand, like a custom emoji's image. Setting it needs
//! Manage space, checked by the engine now and by every member on the commit.
//! The runner normalizes the picked image to a small square PNG first (which
//! also drops any metadata the original carried), serves it, and queues the
//! context edit behind any commit in flight.
//!
//! Fetching: on each sweep, a space whose icon we do not hold asks one learned
//! peer of that space for it, rotating through the peers with a growing pause
//! between tries, so a member who set an icon and went offline costs a few
//! small requests, not a stream of them. A space with a relay also offers the
//! icon to its file buffer (`depot_media`), so members who are never online at
//! the same time still get it.

use super::*;

/// How long after a failed (or still running) try we ask again, at first.
pub(crate) const ICON_RETRY_FIRST: Duration = Duration::from_secs(20);
/// The longest pause between tries for one icon.
pub(crate) const ICON_RETRY_MAX: Duration = Duration::from_secs(10 * 60);
/// How often the sweep looks at the spaces' icons at all (it decodes every
/// space's context, so not on every tick).
pub(crate) const ICON_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
/// How long an icon we served stays protected from the blob GC on our own
/// account, before any space's context names it (its commit waits out a settle
/// window, or queues behind another commit of ours). Once a context names it,
/// `Engine::referenced_blob_hashes` keeps it; an edit that never lands lets it go.
pub(crate) const OWN_ICON_GRACE: Duration = Duration::from_secs(30 * 60);
/// The file name a normalized space icon is served under (display only).
pub(crate) const SPACE_ICON_FILE_NAME: &str = "space-icon.png";

/// Our tries at fetching each space icon we do not hold yet.
#[derive(Default)]
pub(crate) struct SpaceIconState {
    /// Per icon hash: how many tries so far and when the next may start.
    pub(crate) tries: HashMap<[u8; 32], IconTries>,
    /// Icons we know we hold (cleared for a hash when a space names it anew).
    pub(crate) held: HashSet<[u8; 32]>,
    /// When the sweep last ran.
    pub(crate) last_sweep: Option<Instant>,
    /// Icons we served, and when: kept from the blob GC for [`OWN_ICON_GRACE`].
    pub(crate) own: HashMap<[u8; 32], Instant>,
}

/// The icons in `own` served less than [`OWN_ICON_GRACE`] before `now`. Pure.
pub(crate) fn recent_icons(own: &HashMap<[u8; 32], Instant>, now: Instant) -> Vec<[u8; 32]> {
    own.iter()
        .filter(|(_, at)| now.saturating_duration_since(**at) < OWN_ICON_GRACE)
        .map(|(hash, _)| *hash)
        .collect()
}

/// The fetch tries for one icon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IconTries {
    pub(crate) count: u32,
    pub(crate) next_at: Instant,
}

/// The pause after the `count`-th try (1-based): [`ICON_RETRY_FIRST`], doubled
/// each time, capped at [`ICON_RETRY_MAX`]. Pure.
pub(crate) fn icon_retry_delay(count: u32) -> Duration {
    let doublings = count.saturating_sub(1).min(16);
    ICON_RETRY_FIRST
        .saturating_mul(1u32 << doublings)
        .min(ICON_RETRY_MAX)
}

/// Which of `peers` the `count`-th try (0-based) asks: each in turn. Pure.
pub(crate) fn icon_provider(peers: &[PeerAddr], count: u32) -> Option<&PeerAddr> {
    if peers.is_empty() {
        return None;
    }
    let index = usize::try_from(count).unwrap_or(0) % peers.len();
    peers.get(index)
}

impl LoopState {
    /// Set (`Some` image bytes, any common format) or clear (`None`) `space`'s
    /// icon. The image is normalized and served BEFORE the edit is queued, and
    /// the edit is checked against our roles first, so a refusal reaches the
    /// caller and nothing is committed for an image that cannot be used.
    pub(crate) async fn do_set_space_icon<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        image: Option<RawImage>,
    ) -> Result<(), RunnerError> {
        let context = engine
            .space_context(&space)
            .ok_or_else(|| harmony_engine::EngineError::NoSpaceContext(space.clone()))?;
        let icon = match image {
            None => None,
            Some(image) => {
                // Decode, cut the framed square, re-encode as PNG: the bytes
                // that travel carry no metadata from the original file.
                let (bytes, mime) = normalize_off_loop(image).await?;
                let size = bytes.len() as u64;
                let provisional = FileRef {
                    hash: [0; 32],
                    size,
                    name: SPACE_ICON_FILE_NAME.into(),
                    mime: mime.media_type().into(),
                };
                harmony_core_types::validate_space_icon(&provisional)
                    .map_err(|e| RunnerError::Image(e.to_string()))?;
                // Check our roles before serving anything.
                let probe = harmony_core_types::SpaceMeta {
                    icon: Some(provisional.clone()),
                    ..context.meta.clone()
                };
                engine.check_context_edit(
                    &context,
                    &harmony_core_types::ContextEdit::SetMeta(probe),
                    now_ms(),
                )?;
                let hash = self.transport.serve_blob(bytes).await?;
                // Keep it through the next GC; the periodic full refresh keeps it
                // while the context names it and drops it if the edit never lands.
                self.transport.protect_blob(hash);
                self.space_icons.held.insert(hash);
                self.space_icons.own.insert(hash, Instant::now());
                Some(FileRef {
                    hash,
                    ..provisional
                })
            }
        };
        let meta = harmony_core_types::SpaceMeta {
            icon: icon.clone(),
            ..context.meta
        };
        self.queue_context_edit(
            engine,
            space.clone(),
            harmony_core_types::ContextEdit::SetMeta(meta),
        )
        .await?;
        // Members who are offline now get it from the relay's file buffer.
        if let Some(icon) = &icon {
            self.depot_media_upload(&space, icon);
        }
        Ok(())
    }

    /// The icons we served within [`OWN_ICON_GRACE`] (forgetting older ones), for
    /// the blob GC keep-set.
    pub(crate) fn recent_own_icons(&mut self, now: Instant) -> Vec<[u8; 32]> {
        let keep = recent_icons(&self.space_icons.own, now);
        self.space_icons.own.retain(|hash, _| keep.contains(hash));
        keep
    }

    /// A space's context changed: its icon may be new, so look at once.
    pub(crate) fn space_icon_changed(&mut self) {
        self.space_icons.last_sweep = None;
    }

    /// Every space's icon, if a sweep is due: at most every
    /// [`ICON_SWEEP_INTERVAL`] (sooner after a context change). Read
    /// synchronously so [`Self::pump_space_icons`] holds no engine borrow
    /// across its awaits (the loop future must stay `Send`).
    pub(crate) fn space_icons_due<S: RunnerStore>(
        &mut self,
        engine: &Engine<S>,
    ) -> Option<Vec<(SpaceId, FileRef)>> {
        let now = Instant::now();
        if self
            .space_icons
            .last_sweep
            .is_some_and(|at| now.saturating_duration_since(at) < ICON_SWEEP_INTERVAL)
        {
            return None;
        }
        self.space_icons.last_sweep = Some(now);
        Some(
            engine
                .active_spaces()
                .into_iter()
                .filter_map(|space| engine.space_icon(&space).map(|icon| (space, icon)))
                .filter(|(_, icon)| harmony_core_types::validate_space_icon(icon).is_ok())
                .collect(),
        )
    }

    /// Fetch every icon in `wanted` we do not hold, one peer at a time per
    /// icon, spaced by [`icon_retry_delay`].
    pub(crate) async fn pump_space_icons(&mut self, wanted: Vec<(SpaceId, FileRef)>) {
        let now = Instant::now();
        // Forget tries for icons no space names any more.
        self.space_icons
            .tries
            .retain(|hash, _| wanted.iter().any(|(_, icon)| icon.hash == *hash));
        for (space, icon) in wanted {
            if self.space_icons.held.contains(&icon.hash) {
                continue;
            }
            if self.transport.has_blob(icon.hash).await {
                self.space_icons.held.insert(icon.hash);
                continue;
            }
            let tries = self.space_icons.tries.get(&icon.hash).copied();
            if tries.is_some_and(|t| now < t.next_at) {
                continue;
            }
            // The relay's buffer has it: let the media job fetch it from there.
            if self.depot_media_want(&space, &icon) {
                self.note_icon_try(icon.hash, tries, now);
                continue;
            }
            let count = tries.map_or(0, |t| t.count);
            let provider = self
                .sync
                .catch_up_peers
                .get(&space)
                .and_then(|peers| icon_provider(peers, count))
                .cloned();
            let Some(provider) = provider else {
                continue;
            };
            self.note_icon_try(icon.hash, tries, now);
            self.dispatch_file_effect(FileEffect::FetchFile {
                provider: encode_peer(&provider),
                file: icon,
            });
        }
    }

    fn note_icon_try(&mut self, hash: [u8; 32], tries: Option<IconTries>, now: Instant) {
        let count = tries.map_or(0, |t| t.count).saturating_add(1);
        self.space_icons.tries.insert(
            hash,
            IconTries {
                count,
                next_at: now + icon_retry_delay(count),
            },
        );
    }

    /// A blob arrived: if it is an icon we were after, stop asking for it.
    pub(crate) fn space_icon_fetched(&mut self, hash: [u8; 32]) {
        if self.space_icons.tries.remove(&hash).is_some() {
            self.space_icons.held.insert(hash);
        }
    }
}

/// [`normalize_avatar_image`] on a blocking thread: decoding a full-size photo
/// takes long enough to stall the async worker it would otherwise run on.
pub(crate) async fn normalize_off_loop(
    image: RawImage,
) -> Result<(Vec<u8>, harmony_core_types::AvatarMime), RunnerError> {
    tokio::task::spawn_blocking(move || normalize_avatar_image(&image.bytes, image.crop))
        .await
        .map_err(|e| RunnerError::Image(format!("encode: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_double_from_the_first_pause_up_to_the_cap() {
        assert_eq!(icon_retry_delay(0), ICON_RETRY_FIRST);
        assert_eq!(icon_retry_delay(1), ICON_RETRY_FIRST);
        assert_eq!(icon_retry_delay(2), ICON_RETRY_FIRST * 2);
        assert_eq!(icon_retry_delay(3), ICON_RETRY_FIRST * 4);
        assert_eq!(icon_retry_delay(10), ICON_RETRY_MAX);
        assert_eq!(icon_retry_delay(u32::MAX), ICON_RETRY_MAX);
    }

    #[test]
    fn an_icon_we_served_is_kept_only_for_the_grace() {
        let start = Instant::now();
        let own = HashMap::from([([1; 32], start)]);
        assert_eq!(recent_icons(&own, start), vec![[1; 32]]);
        assert_eq!(
            recent_icons(&own, start + OWN_ICON_GRACE - Duration::from_secs(1)),
            vec![[1; 32]]
        );
        assert!(recent_icons(&own, start + OWN_ICON_GRACE).is_empty());
    }

    #[test]
    fn each_try_asks_the_next_peer_in_turn() {
        let peer = |b: u8| PeerAddr {
            endpoint_pubkey: [b; 32],
            direct_addrs: Vec::new(),
            relay_url: None,
        };
        assert_eq!(icon_provider(&[], 0), None);
        let peers = [peer(1), peer(2), peer(3)];
        let asked: Vec<u8> = (0..5)
            .filter_map(|n| icon_provider(&peers, n))
            .map(|p| p.endpoint_pubkey[0])
            .collect();
        assert_eq!(asked, vec![1, 2, 3, 1, 2]);
    }
}
