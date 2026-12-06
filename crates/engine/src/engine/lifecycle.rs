//! Channel lifecycle: create, KeyPackage publish, join from a Welcome, leave, and
//! the per-channel durable side tables (peers, topic key, media counters).

use super::*;
use harmony_store::MembershipSlot;

/// The durable form of a [`Joining`] entry (DEFERRED.md #8): the pending member's
/// key material (PRIVATE keys, stored like group state) and its KeyPackage.
#[derive(Serialize, Deserialize)]
struct PendingJoinRecord {
    state: Vec<u8>,
    key_package: Vec<u8>,
}

/// Load every persisted join still waiting for a Welcome.
pub(super) fn load_pending_joins<S: EngineStore>(
    store: &S,
) -> Result<Vec<(ChannelId, Joining)>, EngineError> {
    let mut out = Vec::new();
    for (channel, blob) in store.list_membership(MembershipSlot::PendingJoin)? {
        out.push((channel.clone(), decode_pending_join(&channel, &blob)?));
    }
    Ok(out)
}

fn decode_pending_join(channel: &ChannelId, blob: &[u8]) -> Result<Joining, EngineError> {
    let record: PendingJoinRecord =
        postcard::from_bytes(blob).map_err(|e| EngineError::Serialization(e.to_string()))?;
    Ok(Joining {
        member: PendingMember::load_state(channel, &record.state)?,
        key_package: record.key_package,
    })
}

impl<S: EngineStore> Engine<S> {
    /// Found a brand-new channel (MLS group) with us as the sole member.
    pub fn create_channel(&mut self, channel: &ChannelId) -> Result<EngineStep, EngineError> {
        if self.channels.contains_key(channel) {
            return Err(EngineError::AlreadyJoined(channel.clone()));
        }
        let group = ChannelGroup::create(channel, &self.signer, &self.credential)?;
        let blob = group.save_state()?;
        self.store.save_state(channel, &blob, None)?;
        self.channels.insert(
            channel.clone(),
            ChannelEntry::Active(Box::new(ActiveChannel {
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
        step.events
            .push(EngineEvent::ChannelJoined(channel.clone()));
        // Derive call keys for the initial (sole-member) epoch.
        self.epoch_advanced(channel, &mut step)?;
        // No announce here: the founder is the sole member, so there is no one to
        // tell, and a frame encrypted at this epoch is undecryptable by any future
        // joiner anyway. Our profile propagates via `set_profile` and the
        // re-announce when a member is added (both buffered for catch-up).
        // Establish the sync baseline for the new channel (a no-op flip: a sole-member
        // channel is never syncing).
        self.emit_sync_if_changed(channel, &mut step);
        Ok(step)
    }

    /// Publish a KeyPackage so others can add us to `channel`, retaining the
    /// private keys locally for a later [`Engine::join_from_welcome`].
    ///
    /// The join is durable (DEFERRED.md #8): the key material is saved before the
    /// KeyPackage leaves, and a join still in progress (also one revived after a
    /// restart) re-emits the SAME KeyPackage, so a member that already admitted
    /// us can resend its Welcome and any Welcome we are sent still decrypts.
    pub fn publish_key_package(&mut self, channel: &ChannelId) -> Result<EngineStep, EngineError> {
        let kp = match self.channels.get(channel) {
            Some(ChannelEntry::Active(_)) => {
                return Err(EngineError::AlreadyJoined(channel.clone()));
            }
            Some(ChannelEntry::Joining(joining)) => joining.key_package.clone(),
            None => {
                let member = PendingMember::new(channel);
                let kp = member.publish_key_package(&self.signer, &self.credential)?;
                let record = PendingJoinRecord {
                    state: member.save_state()?,
                    key_package: kp.clone(),
                };
                let blob = postcard::to_allocvec(&record)
                    .map_err(|e| EngineError::Serialization(e.to_string()))?;
                self.store
                    .save_membership(MembershipSlot::PendingJoin, channel, &blob)?;
                self.channels.insert(
                    channel.clone(),
                    ChannelEntry::Joining(Box::new(Joining {
                        member,
                        key_package: kp.clone(),
                    })),
                );
                kp
            }
        };
        let mut step = EngineStep::default();
        step.push(KeyExchange::KeyPackage {
            channel: channel.clone(),
            bytes: kp,
        });
        Ok(step)
    }

    /// Join `channel` from a Welcome produced by another member's add-commit.
    ///
    /// A Welcome that fails (stale, for another KeyPackage, or forged) leaves the
    /// join in progress: the key material is reloaded from its durable record, so
    /// a later, genuine Welcome still works (DEFERRED.md #8). On success the record
    /// is deleted and a catch-up request is emitted so a freshly-joined peer pulls
    /// history it predates.
    pub fn join_from_welcome(
        &mut self,
        channel: &ChannelId,
        welcome: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let joining = match self.channels.remove(channel) {
            Some(ChannelEntry::Joining(p)) => p,
            Some(other) => {
                // Not a join in progress: leave state untouched.
                self.channels.insert(channel.clone(), other);
                return Err(EngineError::NotJoining(channel.clone()));
            }
            None => return Err(EngineError::NotJoining(channel.clone())),
        };
        let group = match joining.member.join_from_welcome(welcome) {
            Ok(group) => group,
            Err(e) => {
                // The failed attempt consumed the in-memory key material (and may
                // have touched it): restore the join from its durable record.
                if let Some(blob) = self
                    .store
                    .load_membership(MembershipSlot::PendingJoin, channel)?
                {
                    let revived = decode_pending_join(channel, &blob)?;
                    self.channels
                        .insert(channel.clone(), ChannelEntry::Joining(Box::new(revived)));
                }
                return Err(e.into());
            }
        };
        let blob = group.save_state()?;
        self.store.save_state(channel, &blob, None)?;
        self.store
            .delete_membership(MembershipSlot::PendingJoin, channel)?;
        self.channels.insert(
            channel.clone(),
            ChannelEntry::Active(Box::new(ActiveChannel {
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
        step.events
            .push(EngineEvent::ChannelJoined(channel.clone()));
        // Derive call keys for the just-joined epoch (membership now includes us).
        self.epoch_advanced(channel, &mut step)?;
        self.push_catch_up_request(channel, &mut step)?;
        // Announce-on-join: tell the channel who we are (no-op until a profile is
        // set). Buffered for store-and-forward so a LATER joiner can pull it from
        // us; existing members also re-announce when they observe us added.
        self.maybe_announce(channel, now_ms, &mut step)?;
        // Establish the sync baseline for the just-joined channel (a no-op flip: we
        // joined at the current epoch with nothing pending).
        self.emit_sync_if_changed(channel, &mut step);
        Ok(step)
    }

    /// Leave `channel`, purging ALL local state for it: in-memory membership (any
    /// active group or pending join), the relay's buffers/cursor, and every durable
    /// per-channel record — group-state snapshot, message history, relay mark, and
    /// learned peers. Emits [`EngineEvent::ChannelLeft`].
    ///
    /// The purge itself is LOCAL: the other members learn of the leave only from
    /// the `Leave` the host broadcasts FIRST with [`Self::announce_leave`], after
    /// which one designated member commits the removal of our leaves (DEFERRED.md
    /// #35). It also cancels a join in progress (its persisted KeyPackage) and
    /// drops any undelivered Welcomes we hold for the channel. Because we delete the group-state snapshot,
    /// [`Self::active_channels`] no longer lists the channel, so a restart neither
    /// revives nor re-subscribes it — the durable record that we left.
    ///
    /// Idempotent: leaving a channel we are not in still purges any persisted
    /// remnants and emits the event, never an error.
    pub fn leave_channel(&mut self, channel: &ChannelId) -> Result<EngineStep, EngineError> {
        // Drop in-memory membership and per-channel bookkeeping.
        self.channels.remove(channel);
        self.dirty_groups.remove(channel);
        self.behind.remove(channel);
        self.witnessed_epoch.remove(channel);
        self.sync_emitted.remove(channel);
        self.announced.remove(channel);
        self.presence.remove(channel);
        self.status.remove(channel);
        self.screen_share.remove(channel);
        self.peer_protocols.remove(channel);
        self.pending_sends.remove(channel);
        // Drop the relay's in-memory state (buffer, ack marks, catch-up cursors).
        self.relay.forget_channel(channel);
        // Purge the durable per-channel records. Each delete is idempotent.
        self.store.clear_channel(channel)?;
        self.store.delete_state(channel)?;
        self.store.delete_marks(channel)?;
        self.store.delete_peers(channel)?;
        self.store.delete_topic_key(channel)?;
        self.forget_departures(channel)?;
        self.store
            .delete_membership(MembershipSlot::PendingJoin, channel)?;
        self.store
            .delete_membership(MembershipSlot::WelcomeMailbox, channel)?;
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::ChannelLeft(channel.clone()));
        Ok(step)
    }

    /// Persist the runner's learned bootstrap-peers blob for `channel` (opaque
    /// bytes; the runner postcard-encodes the `PeerAddr`s). A durable pass-through
    /// only — the engine never interprets transport addressing — so a restarted
    /// peer (including a founder) can re-dial known members on reconnect.
    pub fn save_channel_peers(
        &mut self,
        channel: &ChannelId,
        blob: &[u8],
    ) -> Result<(), EngineError> {
        self.store.save_peers(channel, blob)?;
        Ok(())
    }

    /// Load the persisted learned-peers blob for `channel`, or `None` if none.
    pub fn channel_peers(&self, channel: &ChannelId) -> Result<Option<Vec<u8>>, EngineError> {
        Ok(self.store.load_peers(channel)?)
    }

    /// Persist the runner's WELCOME MAILBOX blob for `channel` (DEFERRED.md #8):
    /// Welcomes it issued and has not delivered yet. A durable pass-through like
    /// [`Self::save_channel_peers`]; an EMPTY blob deletes the row.
    /// [`Self::leave_channel`] deletes it too.
    pub fn save_welcome_mailbox(
        &mut self,
        channel: &ChannelId,
        blob: &[u8],
    ) -> Result<(), EngineError> {
        if blob.is_empty() {
            self.store
                .delete_membership(MembershipSlot::WelcomeMailbox, channel)?;
        } else {
            self.store
                .save_membership(MembershipSlot::WelcomeMailbox, channel, blob)?;
        }
        Ok(())
    }

    /// Every persisted Welcome-mailbox blob, by channel (see
    /// [`Self::save_welcome_mailbox`]).
    pub fn welcome_mailboxes(&self) -> Result<Vec<(ChannelId, Vec<u8>)>, EngineError> {
        Ok(self.store.list_membership(MembershipSlot::WelcomeMailbox)?)
    }

    /// Persist `channel`'s 32-byte gossip topic key (DEFERRED.md #105). A durable
    /// pass-through like [`Self::save_channel_peers`]: the engine never derives a
    /// topic or interprets the key. The runner writes it BEFORE the channel's
    /// group state exists (create / join-from-Welcome), so a revived member can
    /// always rejoin its overlay; [`Self::leave_channel`] deletes it.
    pub fn save_topic_key(
        &mut self,
        channel: &ChannelId,
        key: &[u8; 32],
    ) -> Result<(), EngineError> {
        self.store.save_topic_key(channel, key)?;
        Ok(())
    }

    /// Load `channel`'s persisted gossip topic key, or `None` if none is stored.
    pub fn topic_key(&self, channel: &ChannelId) -> Result<Option<[u8; 32]>, EngineError> {
        Ok(self.store.load_topic_key(channel)?)
    }

    /// Delete `channel`'s persisted gossip topic key (idempotent). Used by the
    /// runner to drop a key it saved for a join that then failed.
    pub fn delete_topic_key(&mut self, channel: &ChannelId) -> Result<(), EngineError> {
        self.store.delete_topic_key(channel)?;
        Ok(())
    }

    /// Durably persist the SFrame send-counter reservation for `(channel, epoch, kid)`
    /// (the ACTIVE nonce-safety half). A transactional pass-through to the
    /// [`MediaCounterStore`]; the runner calls it BEFORE consuming the counters it
    /// covers (reserve-before-use), and on clean shutdown to record the exact counter.
    pub fn save_media_counter(
        &mut self,
        channel: &ChannelId,
        epoch: u64,
        kid: u64,
        reserved: u64,
    ) -> Result<(), EngineError> {
        self.store
            .save_media_counter(channel, epoch, kid, reserved)?;
        Ok(())
    }

    /// Load the persisted send-counter reservation for `(channel, epoch, kid)`, or
    /// `None` if none was ever saved (a fresh epoch, or a legacy DB) — the runner's
    /// signal to fall back to the post-restart epoch advance.
    pub fn load_media_counter(
        &self,
        channel: &ChannelId,
        epoch: u64,
        kid: u64,
    ) -> Result<Option<u64>, EngineError> {
        Ok(self.store.load_media_counter(channel, epoch, kid)?)
    }

    // === Profile propagation (the signed-record rail) ===
}
