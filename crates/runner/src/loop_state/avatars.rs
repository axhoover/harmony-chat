//! The profile-picture reconciler (docs/sync-model.md, rule R19).
//!
//! A profile record carries only a reference to its picture; the bytes are a
//! blob fetched from someone who holds them. Which pictures this device fetches
//! is a PREDICATE over its own state, not a reaction to how a record arrived:
//! the want set is the avatar of every cached profile, OUR OWN included (it may
//! have been set on another of our devices), whose bytes we do not hold. This
//! reconciler drives that set to empty, whatever carried the record (a live
//! announce, catch-up, the relay folder, a direct pull) and across restarts.
//!
//! The bug it replaces: the fetch used to be hung off the record's arrival and
//! tried once, from the first learned peer of a shared space. A record is
//! accepted once, so when that one try failed (the peer asked did not hold the
//! picture, the owner was offline, the record came through the relay folder,
//! or the device restarted before the fetch finished) the picture never came,
//! and a device that holds the record but not the bytes never tried again.
//! A newly linked phone showed initials for its own account's picture.
//!
//! Each wanted picture is tried from one provider at a time: the space relay's
//! file buffer if it holds it, else the learned peers of every space the
//! account is in, in turn. A ROUND asks every known peer once, a few seconds
//! apart (most members do not hold a given picture, so pausing long after each
//! one left the owner's own device minutes down the list); the pause grows only
//! between rounds. Any device that holds the bytes can serve them (blobs are
//! content-addressed and verified by hash). Tries, failures and "no peer to
//! ask" are logged at INFO, so a phone's log shows why a picture is missing.

use super::*;

use super::file_wants::FileWantState;
use super::space_icons::{icon_retry_delay, IconTries};

/// The pause before asking the NEXT peer in a round (one try runs at a time,
/// and a failed one ends within the fetch's stall bound).
pub(crate) const AVATAR_NEXT_PEER_DELAY: Duration = Duration::from_secs(3);

/// How often the reconciler looks at the cached profiles at all.
pub(crate) const AVATAR_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// The file name an avatar is fetched under (display only, never shown).
pub(crate) const AVATAR_FILE_NAME: &str = "avatar";

/// Our tries at fetching each profile picture we do not hold yet.
#[derive(Default)]
pub(crate) struct AvatarWantState {
    /// Per avatar hash: how many tries so far and when the next may start.
    pub(crate) tries: HashMap<[u8; 32], IconTries>,
    /// Pictures we found held at the last sweep (checked again every sweep).
    pub(crate) held: HashSet<[u8; 32]>,
    /// Pictures being fetched right now (one try at a time per picture).
    pub(crate) in_flight: HashSet<[u8; 32]>,
    /// Pictures we found no peer to ask for (logged once until that changes).
    pub(crate) no_provider: HashSet<[u8; 32]>,
    /// Profile pulls from an opened profile card: how many peers were asked so
    /// far. A peer that does not hold the record (most members) hands the pull
    /// to the next one; only when every peer failed does the card say so.
    pub(crate) pulls: HashMap<IdentityId, u32>,
    /// When the sweep last ran (`None`: sweep on the next tick).
    pub(crate) last_sweep: Option<Instant>,
}

/// One wanted picture: whose it is, its reference, and the spaces whose peers
/// may serve it.
#[derive(Clone, Debug)]
pub(crate) struct AvatarWant {
    pub(crate) identity: IdentityId,
    pub(crate) avatar: AvatarRef,
    pub(crate) spaces: Vec<SpaceId>,
}

/// The pause after the `count`-th try (1-based) of a picture that `providers`
/// peers may serve: the next peer of the round soon, and between rounds
/// [`icon_retry_delay`] of the rounds done (20 s, doubling, at most 10 min). Pure.
pub(crate) fn avatar_retry_delay(count: u32, providers: usize) -> Duration {
    let providers = u32::try_from(providers.max(1)).unwrap_or(u32::MAX);
    if !count.is_multiple_of(providers) {
        return AVATAR_NEXT_PEER_DELAY;
    }
    icon_retry_delay(count / providers)
}

/// The first bytes of an endpoint key, for a log line. Pure.
pub(crate) fn short_endpoint(peer: &PeerAddr) -> String {
    peer.endpoint_pubkey
        .iter()
        .take(4)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The [`FileRef`] an avatar is fetched as: the same hash and size, so the
/// fetch is verified against the record's reference and cut off at its size.
pub(crate) fn avatar_file(avatar: &AvatarRef) -> FileRef {
    FileRef {
        hash: avatar.hash,
        size: u64::from(avatar.size),
        name: AVATAR_FILE_NAME.into(),
        mime: avatar.mime.media_type().into(),
    }
}

impl LoopState {
    /// A step accepted a profile record: look at the pictures on the next tick
    /// rather than wait for the sweep interval.
    pub(crate) fn note_profile_updates(&mut self, events: &[EngineEvent]) {
        for event in events {
            if let EngineEvent::ProfileUpdated { identity, .. } = event {
                self.avatars.last_sweep = None;
                self.avatars.pulls.remove(identity);
            }
        }
    }

    /// The spaces whose learned peers may hold `identity`'s profile.
    pub(crate) fn profile_spaces<S: RunnerStore>(
        engine: &Engine<S>,
        identity: &IdentityId,
    ) -> Vec<SpaceId> {
        engine
            .active_spaces()
            .into_iter()
            .filter(|space| engine.is_member(space, identity))
            .collect()
    }

    /// A profile pull for `identity` failed at one peer: ask the next one, or,
    /// once every known peer was asked, report the failure (the card shows
    /// "Couldn't refresh"). Returns the failure to report, if any.
    pub(crate) fn profile_pull_failed<S: RunnerStore>(
        &mut self,
        engine: &Engine<S>,
        identity: &IdentityId,
        reason: &str,
    ) -> bool {
        let spaces = Self::profile_spaces(engine, identity);
        let providers = provider_count(&spaces, &self.sync.catch_up_peers);
        let asked = self.avatars.pulls.get(identity).copied().unwrap_or(0) + 1;
        if usize::try_from(asked).unwrap_or(usize::MAX) >= providers {
            self.avatars.pulls.remove(identity);
            tracing::info!(%reason, peers = providers, "profile refresh: no peer could serve it");
            return true;
        }
        self.avatars.pulls.insert(identity.clone(), asked);
        let Some(peer) =
            FileWantState::provider(&spaces, &self.sync.catch_up_peers, asked).cloned()
        else {
            return true;
        };
        tracing::info!(%reason, next = %short_endpoint(&peer), "profile refresh: asking the next peer");
        self.dispatch_profile_effect(harmony_engine::ProfileEffect::RequestProfileRecord {
            identity: identity.clone(),
            peer: encode_peer(&peer),
        });
        false
    }

    /// Every cached profile's picture with the spaces whose peers may serve it,
    /// if a sweep is due (at most every [`AVATAR_SWEEP_INTERVAL`], sooner after a
    /// record arrived). Read synchronously, before any await.
    pub(crate) fn avatars_due<S: RunnerStore>(
        &mut self,
        engine: &Engine<S>,
    ) -> Option<Vec<AvatarWant>> {
        let now = Instant::now();
        if self
            .avatars
            .last_sweep
            .is_some_and(|at| now.saturating_duration_since(at) < AVATAR_SWEEP_INTERVAL)
        {
            return None;
        }
        self.avatars.last_sweep = Some(now);
        let spaces = engine.active_spaces();
        Some(
            engine
                .avatar_wants()
                .into_iter()
                .map(|(identity, avatar)| {
                    let spaces = spaces
                        .iter()
                        .filter(|space| engine.is_member(space, &identity))
                        .cloned()
                        .collect();
                    AvatarWant {
                        identity,
                        avatar,
                        spaces,
                    }
                })
                .collect(),
        )
    }

    /// Fetch every picture in `wanted` we do not hold, one provider at a time
    /// per picture, spaced by [`icon_retry_delay`].
    pub(crate) async fn pump_avatars<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        wanted: Vec<AvatarWant>,
    ) {
        let now = Instant::now();
        // Forget tries for pictures no cached profile names any more.
        self.avatars
            .tries
            .retain(|hash, _| wanted.iter().any(|w| w.avatar.hash == *hash));
        let me = engine.identity().clone();
        for want in wanted {
            let hash = want.avatar.hash;
            if self.avatars.in_flight.contains(&hash) {
                continue;
            }
            // Checked every sweep, not remembered: a picture the blob store lost
            // later (its clean-up) is wanted again.
            let mut held = self.transport.has_blob(hash).await;
            // Our own picture, set on this device: its bytes are on disk.
            if !held
                && want.identity == me
                && self
                    .own_avatar_path(&hash)
                    .is_some_and(|path| path.exists())
            {
                self.reserve_own_avatar(Some(want.avatar)).await;
                held = self.transport.has_blob(hash).await;
                if held {
                    // Tell the app again: it may show initials by now.
                    self.avatars.tries.entry(hash).or_insert(IconTries {
                        count: 0,
                        next_at: now,
                    });
                }
            }
            if !held && self.avatars.held.remove(&hash) {
                tracing::info!(identity = ?want.identity, "profile picture no longer held; fetching it again");
            }
            if held {
                // Held (fetched by another path, or an earlier run). If we were
                // after it, tell the app now.
                self.avatars.held.insert(hash);
                self.avatars.no_provider.remove(&hash);
                if self.avatars.tries.remove(&hash).is_some() {
                    let step = engine.on_avatar_stored(hash);
                    self.drain(step).await;
                }
                continue;
            }
            let tries = self.avatars.tries.get(&hash).copied();
            if tries.is_some_and(|t| now < t.next_at) {
                continue;
            }
            let file = avatar_file(&want.avatar);
            // A relay's file buffer holds it: its media job fetches it from there
            // (the owner may never be online with us).
            if want
                .spaces
                .iter()
                .any(|space| self.depot_media_want(space, &file))
            {
                tracing::info!(identity = ?want.identity, "profile picture: fetching from the space relay");
                self.note_avatar_try(hash, tries, now, 1);
                continue;
            }
            let count = tries.map_or(0, |t| t.count);
            let providers = provider_count(&want.spaces, &self.sync.catch_up_peers);
            let provider =
                FileWantState::provider(&want.spaces, &self.sync.catch_up_peers, count).cloned();
            let Some(provider) = provider else {
                if self.avatars.no_provider.insert(hash) {
                    tracing::info!(
                        identity = ?want.identity,
                        spaces = want.spaces.len(),
                        "profile picture missing, but no peer is known to ask yet"
                    );
                }
                continue;
            };
            self.avatars.no_provider.remove(&hash);
            tracing::info!(
                identity = ?want.identity,
                peer = %short_endpoint(&provider),
                try_ = count + 1,
                peers = providers,
                "profile picture: asking a peer"
            );
            self.note_avatar_try(hash, tries, now, providers);
            self.avatars.in_flight.insert(hash);
            self.dispatch_file_effect(FileEffect::FetchFile {
                provider: encode_peer(&provider),
                file,
            });
        }
    }

    fn note_avatar_try(
        &mut self,
        hash: [u8; 32],
        tries: Option<IconTries>,
        now: Instant,
        providers: usize,
    ) {
        let count = tries.map_or(0, |t| t.count).saturating_add(1);
        self.avatars.tries.insert(
            hash,
            IconTries {
                count,
                next_at: now + avatar_retry_delay(count, providers),
            },
        );
    }

    /// A fetch failed: if it was a picture of ours to fetch, free it for the
    /// next peer and say why.
    pub(crate) fn avatar_fetch_failed(&mut self, hash: [u8; 32], reason: &str) {
        if self.avatars.in_flight.remove(&hash) {
            tracing::info!(%reason, "profile picture: that peer could not serve it");
        }
    }

    /// A blob arrived: if it is a picture we were after, stop asking for it and
    /// tell the app whose picture it is.
    pub(crate) async fn avatar_fetched<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        hash: [u8; 32],
    ) {
        self.avatars.in_flight.remove(&hash);
        if self.avatars.tries.remove(&hash).is_some() {
            self.avatars.held.insert(hash);
            tracing::info!("profile picture fetched");
            let step = engine.on_avatar_stored(hash);
            self.drain(step).await;
        }
    }
}

/// How many distinct learned peers the spaces have (a round's length). Pure.
fn provider_count(spaces: &[SpaceId], peers: &HashMap<SpaceId, Vec<PeerAddr>>) -> usize {
    let mut keys: HashSet<[u8; 32]> = HashSet::new();
    for space in spaces {
        for peer in peers.get(space).into_iter().flatten() {
            keys.insert(peer.endpoint_pubkey);
        }
    }
    keys.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_core_types::AvatarMime;

    /// The owner's device may be the last peer in the list: a round asks every
    /// peer within seconds, and only a whole round that failed waits longer.
    #[test]
    fn a_round_asks_every_peer_soon_and_backs_off_between_rounds() {
        // Five peers: tries 1 to 4 are followed by the short pause...
        for count in 1..5 {
            assert_eq!(avatar_retry_delay(count, 5), AVATAR_NEXT_PEER_DELAY);
        }
        // ...the fifth ends the round, then the rounds back off.
        assert_eq!(avatar_retry_delay(5, 5), icon_retry_delay(1));
        assert_eq!(avatar_retry_delay(10, 5), icon_retry_delay(2));
        assert!(avatar_retry_delay(10, 5) > avatar_retry_delay(5, 5));
        // One peer: every try ends a round.
        assert_eq!(avatar_retry_delay(1, 1), icon_retry_delay(1));
        assert_eq!(avatar_retry_delay(1, 0), icon_retry_delay(1));
    }

    #[test]
    fn a_round_counts_each_peer_once() {
        let peer = |b: u8| PeerAddr {
            endpoint_pubkey: [b; 32],
            direct_addrs: Vec::new(),
            relay_url: None,
        };
        let a = SpaceId::from_label("a");
        let b = SpaceId::from_label("b");
        let peers = HashMap::from([
            (a.clone(), vec![peer(1), peer(2)]),
            (b.clone(), vec![peer(2), peer(3)]),
        ]);
        assert_eq!(provider_count(&[a, b], &peers), 3);
        assert_eq!(provider_count(&[], &peers), 0);
    }

    /// The fetch is bounded and verified by the record's own reference.
    #[test]
    fn an_avatar_is_fetched_as_a_file_with_the_same_hash_and_size() {
        let avatar = AvatarRef {
            hash: [9; 32],
            size: 1234,
            mime: AvatarMime::Png,
        };
        let file = avatar_file(&avatar);
        assert_eq!(file.hash, avatar.hash);
        assert_eq!(file.size, 1234);
        assert_eq!(file.mime, "image/png");
        assert!(file.is_image());
    }
}
