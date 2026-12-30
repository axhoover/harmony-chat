//! Profiles and avatars: the profile view-model, provider resolution, avatar fetches, and the own-avatar re-serve shim.

use super::*;

impl LoopState {
    /// Apply a profile change, normalizing + serving the avatar image first when one
    /// is supplied. Image work happens HERE (the impure shell), never the engine;
    /// the engine receives only the resulting [`AvatarRef`].
    pub(crate) async fn do_set_profile<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        display_name: String,
        color: String,
        status: String,
        avatar: AvatarChange,
    ) -> Result<(), RunnerError> {
        let new_picture = matches!(avatar, AvatarChange::Set(_));
        let avatar = match avatar {
            // Re-attach the current ref so a text-only edit never drops the picture.
            AvatarChange::Keep => engine.own_profile().and_then(|profile| profile.avatar),
            AvatarChange::Clear => None,
            AvatarChange::Set(image) => {
                let (bytes, mime) = super::space_icons::normalize_off_loop(image).await?;
                let size = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                // Serve (and pin) the normalized bytes; the engine only ever sees
                // the resulting reference — bytes never enter the engine.
                let hash = self.transport.serve_blob(bytes.clone()).await?;
                // Keep it from the blob store's next clean-up: the record that
                // names it joins the keep-set only at the next periodic refresh.
                self.transport.protect_blob(hash);
                // Persist the normalized bytes keyed by their content hash, so a
                // restart can re-serve them after the in-memory blob store is wiped
                // (stopgap pending FsStore, DEFERRED.md). Best-effort: a write
                // failure is logged, never fatal.
                self.persist_own_avatar(&hash, &bytes);
                Some(AvatarRef { hash, size, mime })
            }
        };
        // Nothing changed: sign nothing. A new version would win over an edit made
        // on another of our devices that this one has not seen yet (every launch
        // pushes the app's settings), so only a real change may bump it.
        if engine.own_profile().is_some_and(|current| {
            current.display_name == display_name
                && current.color == color
                && current.status == status
                && current.avatar == avatar
        }) {
            return Ok(());
        }
        let step = engine.set_profile(&display_name, &color, &status, avatar, now_ms())?;
        self.drain(step).await;
        // Members who are offline now get the picture from each relay's file
        // buffer (R19).
        if let Some(avatar) = avatar.as_ref().filter(|_| new_picture) {
            let file = super::avatars::avatar_file(avatar);
            for space in engine.active_spaces() {
                self.depot_media_upload(&space, &file);
            }
        }
        Ok(())
    }

    /// Build the display-only [`ProfileView`] from an already-read cached `record`:
    /// its render fields plus the avatar REF if we hold its bytes locally (a
    /// metadata-only presence check — the bytes are not read here; the GUI loads
    /// them by hash through the `harmony-file` asset protocol). `None` if `record`
    /// is `None`. Nothing here re-propagates avatar bytes.
    ///
    /// Takes the OWNED record (not `&Engine`) on purpose: the loop reads the engine
    /// synchronously and hands the result here, so this `.await`s without holding a
    /// `&Engine` borrow across it (which would make the loop future non-`Send`,
    /// since `Engine` is `Send` but not `Sync`).
    pub(crate) async fn build_view(
        &mut self,
        record: Option<ProfileRecord>,
    ) -> Option<ProfileView> {
        let record = record?;
        let avatar = match record.avatar {
            Some(reference) => {
                self.transport
                    .has_blob(reference.hash)
                    .await
                    .then_some(AvatarImage {
                        mime: reference.mime,
                        hash: reference.hash,
                        size: reference.size,
                    })
            }
            None => None,
        };
        Some(ProfileView {
            identity: record.identity,
            display_name: record.display_name,
            status: record.status,
            color: record.color,
            avatar,
        })
    }

    /// Open a peer's profile: build its cached [`ProfileView`] for instant render,
    /// then (best-effort) fire exactly one out-of-band refresh if a provider peer is
    /// resolvable from shared-space membership. No resolvable peer ⇒ no fetch.
    pub(crate) async fn do_open_peer_profile<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        identity: IdentityId,
    ) -> OpenedProfile {
        // Read the cached record synchronously, then resolve a provider (a learned
        // peer on a space where `identity` is a member).
        let record = engine.profile(&identity);
        // A fresh open starts a new round of pulls (see `profile_pull_failed`).
        self.avatars.pulls.remove(&identity);
        let refreshing = match self.resolve_provider(engine, &identity) {
            Some(peer) => {
                let hint = encode_peer(&peer);
                // Pull the latest record...
                let step = engine.refresh_profile(&identity, hint.clone());
                self.drain(step).await;
                // ...AND, independently of record freshness, fetch the avatar bytes
                // if we hold only the ref (the common case: the ref arrived via the
                // in-space announce, which never fetches the image). Without this a
                // pull-on-click of an already-cached record is a no-op and the avatar
                // never appears.
                let step = engine.fetch_avatar_if_missing(&identity, hint);
                self.drain(step).await;
                true
            }
            None => false,
        };
        let view = self.build_view(record).await;
        OpenedProfile { view, refreshing }
    }

    /// Resolve ONE provider peer for an out-of-band profile/avatar pull for
    /// `identity`: the first peer we have learned on a space where `identity` is a
    /// member. (The transport endpoint key is distinct from the messaging identity,
    /// so we cannot address the identity directly; the profile responder serves any
    /// cached record, and the author serves its own avatar bytes — a shared-space
    /// peer is the best available provider.) `None` if none is known (the caller then
    /// performs no fetch). Synchronous, so it holds no `&Engine` across an await.
    pub(crate) fn resolve_provider<S: RunnerStore>(
        &self,
        engine: &Engine<S>,
        identity: &IdentityId,
    ) -> Option<PeerAddr> {
        let member_spaces: Vec<SpaceId> = engine
            .active_spaces()
            .into_iter()
            .filter(|space| engine.is_member(space, identity))
            .collect();
        first_learned_peer(&member_spaces, &self.sync.catch_up_peers)
    }

    /// The on-disk path our own normalized avatar bytes for `hash` are persisted at,
    /// or `None` if no `avatar_dir` is configured.
    pub(crate) fn own_avatar_path(&self, hash: &[u8; 32]) -> Option<std::path::PathBuf> {
        self.avatar_dir.as_ref().map(|dir| dir.join(hex32(hash)))
    }

    /// Persist our own normalized avatar bytes keyed by content hash. Best-effort:
    /// creates the directory if needed; a failure is logged, never fatal (the blob
    /// is still served this session — only a later restart would miss it).
    pub(crate) fn persist_own_avatar(&self, hash: &[u8; 32], bytes: &[u8]) {
        let Some(path) = self.own_avatar_path(hash) else {
            return;
        };
        if let Some(dir) = path.parent() {
            if let Err(e) = std::fs::create_dir_all(dir) {
                tracing::warn!(error = %e, "could not create avatar dir; own avatar will not survive a restart");
                return;
            }
        }
        if let Err(e) = std::fs::write(&path, bytes) {
            tracing::warn!(error = %e, "could not persist own avatar; it will not survive a restart");
        }
    }

    /// On startup, restore the in-memory transport state a restart wiped for our OWN
    /// persisted profile: re-publish the pull answer (record + account record) to
    /// the profile responder (so peers can pull it before we make any edit), then
    /// re-serve its avatar bytes from disk. Takes the OWNED record (read synchronously) so it does not hold a
    /// `&Engine` borrow across its `.await`s. A no-op if we have set no profile.
    pub(crate) async fn restore_own_profile(&mut self, own: Option<(ProfileRecord, Vec<u8>)>) {
        let Some((record, answer)) = own else {
            return;
        };
        self.transport
            .publish_profile_record(record.identity.0, answer);
        self.reserve_own_avatar(record.avatar).await;
    }

    /// On startup, re-serve our own avatar from disk if the (in-memory) blob store
    /// no longer holds it — so peers can still fetch it after a restart. A no-op if
    /// we have no avatar, the bytes are already served, or no `avatar_dir` is set.
    /// Typed log + skip if the file is missing or its bytes do not hash to the ref;
    /// never panics.
    ///
    /// Takes the OWNED [`AvatarRef`] (the caller reads `own_profile()` synchronously)
    /// so this does not hold a `&Engine` borrow across its `.await`s.
    pub(crate) async fn reserve_own_avatar(&mut self, reference: Option<AvatarRef>) {
        let Some(reference) = reference else {
            return;
        };
        if self.transport.has_blob(reference.hash).await {
            return; // already served this session
        }
        let Some(path) = self.own_avatar_path(&reference.hash) else {
            return;
        };
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) => {
                tracing::warn!(error = %e, path = %path.display(), "own avatar file missing; cannot re-serve (peers will not fetch it until next set_profile)");
                return;
            }
        };
        match self.transport.serve_blob(bytes).await {
            Ok(served) if served == reference.hash => {
                self.transport.protect_blob(served);
                tracing::info!("re-served own avatar from disk");
            }
            Ok(_) => {
                tracing::warn!(
                    "persisted own avatar bytes do not match the referenced hash; not re-served"
                );
            }
            Err(e) => tracing::warn!(error = %e, "could not re-serve own avatar"),
        }
    }

    /// Dispatch one [`ProfileEffect`]: publish our record to the responder (sync),
    /// or spawn a detached task that pulls a record / fetches an avatar over the
    /// transport and pokes the result back via the internal space. Avatar BYTES
    /// move ONLY through [`IrohTransport::fetch_blob`] here — never the record path.
    pub(crate) fn dispatch_profile_effect(&mut self, effect: ProfileEffect) {
        match effect {
            ProfileEffect::PublishOwnProfileRecord { identity, answer } => {
                self.transport.publish_profile_record(identity.0, answer);
            }
            ProfileEffect::RequestProfileRecord { identity, peer } => {
                let Some(addr) = decode_peer(&peer) else {
                    tracing::warn!("undecodable peer hint for profile request; skipped");
                    return;
                };
                let transport = Arc::clone(&self.transport);
                let internal = self.internal_tx.clone();
                self.tasks.spawn(async move {
                    match transport.fetch_profile(&addr, identity.0).await {
                        Ok(Some(bytes)) => {
                            let _ = internal
                                .send(Internal::ProfilePulled {
                                    provider: peer,
                                    bytes,
                                })
                                .await;
                        }
                        Ok(None) => {
                            tracing::debug!("peer holds no record for the requested identity");
                            let _ = internal
                                .send(Internal::ProfileRefreshFailed {
                                    identity,
                                    reason: "peer holds no record".to_string(),
                                })
                                .await;
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "profile pull failed");
                            let _ = internal
                                .send(Internal::ProfileRefreshFailed {
                                    identity,
                                    reason: e.to_string(),
                                })
                                .await;
                        }
                    }
                });
            }
            ProfileEffect::FetchAvatar { provider, avatar } => {
                let Some(addr) = decode_peer(&provider) else {
                    tracing::warn!("undecodable peer hint for avatar fetch; skipped");
                    return;
                };
                let transport = Arc::clone(&self.transport);
                let internal = self.internal_tx.clone();
                self.tasks.spawn(async move {
                    let outcome = match transport.fetch_blob(&addr, avatar.hash, avatar.size).await
                    {
                        Ok(bytes) => {
                            // Kept from this moment (L19).
                            transport.protect_blob(avatar.hash);
                            Internal::AvatarFetched {
                                hash: avatar.hash,
                                bytes,
                            }
                        }
                        Err(e) => Internal::AvatarFetchFailed {
                            hash: avatar.hash,
                            reason: e.to_string(),
                        },
                    };
                    let _ = internal.send(outcome).await;
                });
            }
        }
    }
}
