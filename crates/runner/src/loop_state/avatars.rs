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
//! Each wanted picture is tried from one provider at a time with a growing
//! pause: the space relay's file buffer if it holds it, else the learned peers
//! of every space the account is in, in turn. Any device that holds the bytes
//! can serve them (blobs are content-addressed and verified by hash).

use super::*;

use super::file_wants::FileWantState;
use super::space_icons::{icon_retry_delay, IconTries};

/// How often the reconciler looks at the cached profiles at all.
pub(crate) const AVATAR_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// The file name an avatar is fetched under (display only, never shown).
pub(crate) const AVATAR_FILE_NAME: &str = "avatar";

/// Our tries at fetching each profile picture we do not hold yet.
#[derive(Default)]
pub(crate) struct AvatarWantState {
    /// Per avatar hash: how many tries so far and when the next may start.
    pub(crate) tries: HashMap<[u8; 32], IconTries>,
    /// Pictures we know we hold.
    pub(crate) held: HashSet<[u8; 32]>,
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
        if events
            .iter()
            .any(|e| matches!(e, EngineEvent::ProfileUpdated { .. }))
        {
            self.avatars.last_sweep = None;
        }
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
        for want in wanted {
            let hash = want.avatar.hash;
            if self.avatars.held.contains(&hash) {
                continue;
            }
            if self.transport.has_blob(hash).await {
                // Held (fetched by another path, or an earlier run). If we were
                // after it, tell the app now.
                self.avatars.held.insert(hash);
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
                self.note_avatar_try(hash, tries, now);
                continue;
            }
            let count = tries.map_or(0, |t| t.count);
            let provider =
                FileWantState::provider(&want.spaces, &self.sync.catch_up_peers, count).cloned();
            let Some(provider) = provider else {
                continue;
            };
            tracing::debug!(identity = ?want.identity, try_ = count + 1, "fetching a profile picture");
            self.note_avatar_try(hash, tries, now);
            self.dispatch_file_effect(FileEffect::FetchFile {
                provider: encode_peer(&provider),
                file,
            });
        }
    }

    fn note_avatar_try(&mut self, hash: [u8; 32], tries: Option<IconTries>, now: Instant) {
        let count = tries.map_or(0, |t| t.count).saturating_add(1);
        self.avatars.tries.insert(
            hash,
            IconTries {
                count,
                next_at: now + icon_retry_delay(count),
            },
        );
    }

    /// A blob arrived: if it is a picture we were after, stop asking for it and
    /// tell the app whose picture it is.
    pub(crate) async fn avatar_fetched<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        hash: [u8; 32],
    ) {
        if self.avatars.tries.remove(&hash).is_some() {
            self.avatars.held.insert(hash);
            let step = engine.on_avatar_stored(hash);
            self.drain(step).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_core_types::AvatarMime;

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
