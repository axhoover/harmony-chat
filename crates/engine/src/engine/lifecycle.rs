//! Space lifecycle: create, KeyPackage publish, join from a Welcome, leave, and
//! the per-space durable side tables (peers, topic key, media counters).

use super::*;

impl<S: EngineStore> Engine<S> {
    /// Found a brand-new space (MLS group) with us as the sole member.
    pub fn create_space(&mut self, space: &SpaceId) -> Result<EngineStep, EngineError> {
        if self.spaces.contains_key(space) {
            return Err(EngineError::AlreadyJoined(space.clone()));
        }
        let group = SpaceGroup::create(space, &self.signer, &self.credential)?;
        let blob = group.save_state()?;
        self.store.save_state(space, &blob, None)?;
        self.spaces.insert(
            space.clone(),
            SpaceEntry::Active(Box::new(ActiveSpace {
                group,
                pending: None,
                foreign_settle: None,
                call_keys: CallKeys::new(
                    self.config.call_cipher_suite,
                    self.config.call_epoch_bits,
                    self.device,
                    self.config.media_max_datagram_payload,
                ),
            })),
        );
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::SpaceJoined(space.clone()));
        // Derive call keys for the initial (sole-member) epoch.
        self.epoch_advanced(space, &mut step)?;
        // No announce here: the founder is the sole member, so there is no one to
        // tell, and a frame encrypted at this epoch is undecryptable by any future
        // joiner anyway. Our profile propagates via `set_profile` and the
        // re-announce when a member is added (both buffered for catch-up).
        // Establish the sync baseline for the new space (a no-op flip: a sole-member
        // space is never syncing).
        self.emit_sync_if_changed(space, &mut step);
        Ok(step)
    }

    /// Publish a KeyPackage so others can add us to `space`, retaining the
    /// private keys locally for a later [`Engine::join_from_welcome`].
    pub fn publish_key_package(&mut self, space: &SpaceId) -> Result<EngineStep, EngineError> {
        if self.spaces.contains_key(space) {
            return Err(EngineError::AlreadyJoined(space.clone()));
        }
        let pending = PendingMember::new(space);
        let kp = pending.publish_key_package(&self.signer, &self.credential)?;
        self.spaces
            .insert(space.clone(), SpaceEntry::Joining(Box::new(pending)));
        let mut step = EngineStep::default();
        step.push(KeyExchange::KeyPackage {
            space: space.clone(),
            bytes: kp,
        });
        Ok(step)
    }

    /// Join `space` from a Welcome produced by another member's add-commit.
    ///
    /// Consumes the staged [`PendingMember`]; a failed join therefore discards it
    /// (the host must re-publish a key package to retry). On success also emits a
    /// catch-up request so a freshly-joined peer pulls history it predates.
    pub fn join_from_welcome(
        &mut self,
        space: &SpaceId,
        welcome: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let pending = match self.spaces.remove(space) {
            Some(SpaceEntry::Joining(p)) => p,
            Some(other) => {
                // Not a join in progress: leave state untouched.
                self.spaces.insert(space.clone(), other);
                return Err(EngineError::NotJoining(space.clone()));
            }
            None => return Err(EngineError::NotJoining(space.clone())),
        };
        let group = pending.join_from_welcome(welcome)?;
        let blob = group.save_state()?;
        self.store.save_state(space, &blob, None)?;
        self.spaces.insert(
            space.clone(),
            SpaceEntry::Active(Box::new(ActiveSpace {
                group,
                pending: None,
                foreign_settle: None,
                call_keys: CallKeys::new(
                    self.config.call_cipher_suite,
                    self.config.call_epoch_bits,
                    self.device,
                    self.config.media_max_datagram_payload,
                ),
            })),
        );
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::SpaceJoined(space.clone()));
        // Derive call keys for the just-joined epoch (membership now includes us).
        self.epoch_advanced(space, &mut step)?;
        self.push_catch_up_request(space, &mut step)?;
        // Announce-on-join: tell the space who we are (no-op until a profile is
        // set). Buffered for store-and-forward so a LATER joiner can pull it from
        // us; existing members also re-announce when they observe us added.
        self.maybe_announce(space, now_ms, &mut step)?;
        // Establish the sync baseline for the just-joined space (a no-op flip: we
        // joined at the current epoch with nothing pending).
        self.emit_sync_if_changed(space, &mut step);
        Ok(step)
    }

    /// Leave `space`, purging ALL local state for it: in-memory membership (any
    /// active group or pending join), the relay's buffers/cursor, and every durable
    /// per-space record — group-state snapshot, message history, relay mark, and
    /// learned peers. Emits [`EngineEvent::SpaceLeft`].
    ///
    /// This is a LOCAL leave (CLAUDE.md scope): it does NOT issue an MLS removal, so
    /// the OTHER members' group state still lists this peer as a member (a "ghost"
    /// leaf) — they may keep encrypting to a member who is gone. A propagated
    /// self-removal would need an MLS self-Remove proposal committed by another
    /// member (online coordination through the conflict resolver) and is out of
    /// scope; see DEFERRED.md. Because we delete the group-state snapshot,
    /// [`Self::active_spaces`] no longer lists the space, so a restart neither
    /// revives nor re-subscribes it — the durable record that we left.
    ///
    /// Idempotent: leaving a space we are not in still purges any persisted
    /// remnants and emits the event, never an error.
    pub fn leave_space(&mut self, space: &SpaceId) -> Result<EngineStep, EngineError> {
        // Drop in-memory membership and per-space bookkeeping.
        self.spaces.remove(space);
        self.dirty_groups.remove(space);
        self.behind.remove(space);
        self.witnessed_epoch.remove(space);
        self.sync_emitted.remove(space);
        self.announced.remove(space);
        self.presence.remove(space);
        self.status.remove(space);
        self.screen_share.remove(space);
        self.peer_protocols.remove(space);
        self.pending_sends.remove(space);
        // Drop the relay's in-memory state (buffer, ack marks, catch-up cursors).
        self.relay.forget_space(space);
        // Purge the durable per-space records. Each delete is idempotent.
        self.store.clear_space(space)?;
        self.store.delete_state(space)?;
        self.store.delete_marks(space)?;
        self.store.delete_peers(space)?;
        self.store.delete_topic_key(space)?;
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::SpaceLeft(space.clone()));
        Ok(step)
    }

    /// Persist the runner's learned bootstrap-peers blob for `space` (opaque
    /// bytes; the runner postcard-encodes the `PeerAddr`s). A durable pass-through
    /// only — the engine never interprets transport addressing — so a restarted
    /// peer (including a founder) can re-dial known members on reconnect.
    pub fn save_space_peers(&mut self, space: &SpaceId, blob: &[u8]) -> Result<(), EngineError> {
        self.store.save_peers(space, blob)?;
        Ok(())
    }

    /// Load the persisted learned-peers blob for `space`, or `None` if none.
    pub fn space_peers(&self, space: &SpaceId) -> Result<Option<Vec<u8>>, EngineError> {
        Ok(self.store.load_peers(space)?)
    }

    /// Persist `space`'s 32-byte gossip topic key (DEFERRED.md #105). A durable
    /// pass-through like [`Self::save_space_peers`]: the engine never derives a
    /// topic or interprets the key. The runner writes it BEFORE the space's
    /// group state exists (create / join-from-Welcome), so a revived member can
    /// always rejoin its overlay; [`Self::leave_space`] deletes it.
    pub fn save_topic_key(&mut self, space: &SpaceId, key: &[u8; 32]) -> Result<(), EngineError> {
        self.store.save_topic_key(space, key)?;
        Ok(())
    }

    /// Load `space`'s persisted gossip topic key, or `None` if none is stored.
    pub fn topic_key(&self, space: &SpaceId) -> Result<Option<[u8; 32]>, EngineError> {
        Ok(self.store.load_topic_key(space)?)
    }

    /// Delete `space`'s persisted gossip topic key (idempotent). Used by the
    /// runner to drop a key it saved for a join that then failed.
    pub fn delete_topic_key(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        self.store.delete_topic_key(space)?;
        Ok(())
    }

    /// Durably persist the SFrame send-counter reservation for `(space, epoch, kid)`
    /// (the ACTIVE nonce-safety half). A transactional pass-through to the
    /// [`MediaCounterStore`]; the runner calls it BEFORE consuming the counters it
    /// covers (reserve-before-use), and on clean shutdown to record the exact counter.
    pub fn save_media_counter(
        &mut self,
        space: &SpaceId,
        epoch: u64,
        kid: u64,
        reserved: u64,
    ) -> Result<(), EngineError> {
        self.store.save_media_counter(space, epoch, kid, reserved)?;
        Ok(())
    }

    /// Load the persisted send-counter reservation for `(space, epoch, kid)`, or
    /// `None` if none was ever saved (a fresh epoch, or a legacy DB) — the runner's
    /// signal to fall back to the post-restart epoch advance.
    pub fn load_media_counter(
        &self,
        space: &SpaceId,
        epoch: u64,
        kid: u64,
    ) -> Result<Option<u64>, EngineError> {
        Ok(self.store.load_media_counter(space, epoch, kid)?)
    }

    // === Profile propagation (the signed-record rail) ===
}
