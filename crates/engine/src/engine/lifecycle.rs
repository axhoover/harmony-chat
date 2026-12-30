//! Space lifecycle: create, KeyPackage publish, join from a Welcome, leave, and
//! the per-space durable side tables (peers, topic key, media counters).

use super::*;
use harmony_store::MembershipSlot;

/// Decides whether an opened newcomer topic key is the invited space's.
type TopicKeyCheck<'a> = &'a dyn Fn(&[u8; 32]) -> bool;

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
) -> Result<Vec<(SpaceId, Joining)>, EngineError> {
    let mut out = Vec::new();
    for (space, blob) in store.list_membership(MembershipSlot::PendingJoin)? {
        out.push((space.clone(), decode_pending_join(&space, &blob)?));
    }
    Ok(out)
}

fn decode_pending_join(space: &SpaceId, blob: &[u8]) -> Result<Joining, EngineError> {
    let record: PendingJoinRecord =
        postcard::from_bytes(blob).map_err(|e| EngineError::Serialization(e.to_string()))?;
    Ok(Joining {
        member: PendingMember::load_state(space, &record.state)?,
        key_package: record.key_package,
    })
}

impl<S: EngineStore> Engine<S> {
    /// Found a brand-new space (MLS group) with us as the sole member, named
    /// `name` (its first [`SpaceContext`](harmony_core_types::SpaceContext)).
    pub fn create_space(&mut self, space: &SpaceId, name: &str) -> Result<EngineStep, EngineError> {
        self.create_space_in(space, name, None)
    }

    /// [`Self::create_space`] for a PRIVATE CHANNEL of `parent` (when `Some`):
    /// its context records the parent for good ([`SpaceContext::parent`](harmony_core_types::SpaceContext::parent)), so its
    /// members follow the parent's membership. We must be a member of `parent`.
    pub fn create_space_in(
        &mut self,
        space: &SpaceId,
        name: &str,
        parent: Option<&SpaceId>,
    ) -> Result<EngineStep, EngineError> {
        if let Some(parent) = parent {
            if !matches!(self.spaces.get(parent), Some(SpaceEntry::Active(_))) || parent == space {
                return Err(EngineError::NotJoined(parent.clone()));
            }
        }
        if self.spaces.contains_key(space) || self.direct.contains_key(space) {
            return Err(EngineError::AlreadyJoined(space.clone()));
        }
        let name = SpaceId::validate_name(name).map_err(EngineError::InvalidSpaceContext)?;
        // The founder owns the space: its role table starts with them as owner.
        let mut context = harmony_core_types::SpaceContext::new(name);
        context.roles = super::roles::encode_roles(&harmony_core_types::RoleTable::founded_by(
            self.me.clone(),
        ))?;
        context.parent = parent.cloned();
        context
            .validate()
            .map_err(|e| EngineError::InvalidSpaceContext(e.to_string()))?;
        let encoded = super::space_context::encode_space_context(&context)?;
        let mut group = SpaceGroup::create(space, &self.signer, &self.credential, &encoded)?;
        group.set_context_guard(super::space_context::context_guard);
        self.save_new_group(space, &mut group)?;
        self.spaces.insert(
            space.clone(),
            SpaceEntry::Active(Box::new(ActiveSpace {
                group,
                pending: None,
                foreign_settle: None,
                past_epoch_since: None,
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
    ///
    /// The join is durable (DEFERRED.md #8): the key material is saved before the
    /// KeyPackage leaves, and a join still in progress (also one revived after a
    /// restart) re-emits the SAME KeyPackage, so a member that already admitted
    /// us can resend its Welcome and any Welcome we are sent still decrypts.
    pub fn publish_key_package(&mut self, space: &SpaceId) -> Result<EngineStep, EngineError> {
        // A conversation's id is never joined as a space (only the conversation
        // itself, while it waits for its Welcome).
        if !self.direct_expects_join(space) {
            return Err(EngineError::AlreadyJoined(space.clone()));
        }
        let kp = match self.spaces.get(space) {
            Some(SpaceEntry::Active(_)) => {
                return Err(EngineError::AlreadyJoined(space.clone()));
            }
            Some(SpaceEntry::Joining(joining)) => joining.key_package.clone(),
            None => {
                let member = PendingMember::new(space);
                let kp = member.publish_key_package(&self.signer, &self.credential)?;
                let record = PendingJoinRecord {
                    state: member.save_state()?,
                    key_package: kp.clone(),
                };
                let blob = postcard::to_allocvec(&record)
                    .map_err(|e| EngineError::Serialization(e.to_string()))?;
                self.store
                    .save_membership(MembershipSlot::PendingJoin, space, &blob)?;
                self.spaces.insert(
                    space.clone(),
                    SpaceEntry::Joining(Box::new(Joining {
                        member,
                        key_package: kp.clone(),
                    })),
                );
                kp
            }
        };
        let mut step = EngineStep::default();
        step.push(KeyExchange::KeyPackage {
            space: space.clone(),
            bytes: kp,
        });
        Ok(step)
    }

    /// Join `space` from a Welcome produced by another member's add-commit.
    ///
    /// A Welcome that fails (stale, for another KeyPackage, or forged) leaves the
    /// join in progress: the key material is reloaded from its durable record, so
    /// a later, genuine Welcome still works (DEFERRED.md #8). On success the record
    /// is deleted and a catch-up request is emitted so a freshly-joined peer pulls
    /// history it predates.
    pub fn join_from_welcome(
        &mut self,
        space: &SpaceId,
        welcome: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.join_from_welcome_inner(space, welcome, None, now_ms)
            .map(|(step, _)| step)
    }

    /// [`Self::join_from_welcome`] for a Welcome that came through a channel the
    /// newcomer does not hold privately (the space's relay folder, docs/relay.md
    /// §8): the space's topic key arrives SEALED under the Welcome epoch's
    /// newcomer exporter ([`KeyExchange::Welcome::newcomer_key`]). The key is
    /// opened from the joined group BEFORE anything is persisted and saved before
    /// the group state (the same crash-safe order as a direct join), and returned.
    /// A key that does not open, or that `accept` refuses (the invite's check on
    /// the real space's topic key: anyone holding the invite can welcome our
    /// KeyPackage into a group of its own), fails the join and leaves it in
    /// progress.
    pub fn join_from_sealed_welcome(
        &mut self,
        space: &SpaceId,
        welcome: &[u8],
        sealed_topic_key: &[u8],
        accept: &dyn Fn(&[u8; 32]) -> bool,
        now_ms: u64,
    ) -> Result<(EngineStep, [u8; 32]), EngineError> {
        let (step, key) =
            self.join_from_welcome_inner(space, welcome, Some((sealed_topic_key, accept)), now_ms)?;
        let key = key.ok_or_else(|| EngineError::NotJoining(space.clone()))?;
        Ok((step, key))
    }

    fn join_from_welcome_inner(
        &mut self,
        space: &SpaceId,
        welcome: &[u8],
        sealed_topic_key: Option<(&[u8], TopicKeyCheck<'_>)>,
        now_ms: u64,
    ) -> Result<(EngineStep, Option<[u8; 32]>), EngineError> {
        // Which kind of group this Welcome must seat us in: the conversation we
        // hold a record for (exactly its two accounts), or else a space that is
        // not a conversation. The other side of a conversation holds our
        // KeyPackage and could welcome it into any group of its making.
        let expected_direct = self.expected_direct(space);
        let joining = match self.spaces.remove(space) {
            Some(SpaceEntry::Joining(p)) => p,
            Some(other) => {
                // Not a join in progress: leave state untouched.
                self.spaces.insert(space.clone(), other);
                return Err(EngineError::NotJoining(space.clone()));
            }
            None => return Err(EngineError::NotJoining(space.clone())),
        };
        let joined = joining
            .member
            .join_from_welcome(welcome)
            .map_err(EngineError::from)
            .and_then(|mut group| {
                group.set_context_guard(super::space_context::context_guard);
                let direct = group
                    .space_context()
                    .and_then(|bytes| super::space_context::decode_space_context(bytes).ok())
                    .and_then(|c| c.direct);
                if direct != expected_direct {
                    return Err(EngineError::NotTheInvitedSpace(space.clone()));
                }
                let key = match sealed_topic_key {
                    Some((sealed, accept)) => {
                        let key = *group.open_newcomer_secret(sealed)?;
                        if !accept(&key) {
                            return Err(EngineError::NotTheInvitedSpace(space.clone()));
                        }
                        Some(key)
                    }
                    None => None,
                };
                Ok((group, key))
            });
        let (mut group, topic_key) = match joined {
            Ok(joined) => joined,
            Err(e) => {
                // The failed attempt consumed the in-memory key material (and may
                // have touched it): restore the join from its durable record.
                if let Some(blob) = self
                    .store
                    .load_membership(MembershipSlot::PendingJoin, space)?
                {
                    let revived = decode_pending_join(space, &blob)?;
                    self.spaces
                        .insert(space.clone(), SpaceEntry::Joining(Box::new(revived)));
                }
                return Err(e);
            }
        };
        // A sealed topic key is saved BEFORE the group state, so a revived member
        // always has it (as the runner does for a direct join).
        if let Some(key) = &topic_key {
            self.store.save_topic_key(space, key)?;
        }
        self.save_new_group(space, &mut group)?;
        self.store
            .delete_membership(MembershipSlot::PendingJoin, space)?;
        self.spaces.insert(
            space.clone(),
            SpaceEntry::Active(Box::new(ActiveSpace {
                group,
                pending: None,
                foreign_settle: None,
                past_epoch_since: None,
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
        Ok((step, topic_key))
    }

    /// Leave `space`, purging ALL local state for it: in-memory membership (any
    /// active group or pending join), the relay's buffers/cursor, and every durable
    /// per-space record — group-state snapshot, message history, relay mark, and
    /// learned peers. Emits [`EngineEvent::SpaceLeft`].
    ///
    /// The purge itself is LOCAL: the other members learn of the leave only from
    /// the `Leave` the host broadcasts FIRST with [`Self::announce_leave`], after
    /// which one designated member commits the removal of our leaves (DEFERRED.md
    /// #35). It also cancels a join in progress (its persisted KeyPackage) and
    /// drops any undelivered Welcomes we hold for the space. Because we delete the group-state snapshot,
    /// [`Self::active_spaces`] no longer lists the space, so a restart neither
    /// revives nor re-subscribes it — the durable record that we left.
    ///
    /// Idempotent: leaving a space we are not in still purges any persisted
    /// remnants and emits the event, never an error.
    pub fn leave_space(&mut self, space: &SpaceId) -> Result<EngineStep, EngineError> {
        // Drop in-memory membership and per-space bookkeeping.
        self.spaces.remove(space);
        self.context_seen.remove(space);
        self.deleted.remove(space);
        self.dirty_groups.remove(space);
        self.behind.remove(space);
        self.witnessed_epoch.remove(space);
        self.witnessed_at.remove(space);
        self.fork_tried.remove(space);
        self.fork_deferred.remove(space);
        self.fork_unplaced.remove(space);
        self.sync_emitted.remove(space);
        self.announced.remove(space);
        self.presence.remove(space);
        self.status.remove(space);
        self.screen_share.remove(space);
        self.peer_protocols.remove(space);
        self.pending_sends.remove(space);
        // Keep only our op counter, so a rejoin never reuses a number (D4).
        self.forget_delivery(space)?;
        self.forget_repair(space)?;
        self.forget_fork_points(space)?;
        self.forget_read_marks(space)?;
        // Drop the relay's in-memory state (buffer, ack marks, catch-up cursors).
        self.relay.forget_space(space);
        // Purge the durable per-space records. Each delete is idempotent.
        self.store.clear_space(space)?;
        self.store.delete_state(space)?;
        self.store.delete_marks(space)?;
        self.store.trim_relay_commits(space, 0)?;
        self.store.delete_peers(space)?;
        self.store.delete_topic_key(space)?;
        self.forget_departures(space)?;
        self.store
            .delete_membership(MembershipSlot::PendingJoin, space)?;
        self.store
            .delete_membership(MembershipSlot::WelcomeMailbox, space)?;
        self.store
            .delete_membership(MembershipSlot::JoinTicket, space)?;
        self.store
            .delete_membership(MembershipSlot::ContextEdits, space)?;
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::SpaceLeft(space.clone()));
        self.forget_direct(space, &mut step)?;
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

    /// Persist the runner's WELCOME MAILBOX blob for `space` (DEFERRED.md #8):
    /// Welcomes it issued and has not delivered yet. A durable pass-through like
    /// [`Self::save_space_peers`]; an EMPTY blob deletes the row.
    /// [`Self::leave_space`] deletes it too.
    pub fn save_welcome_mailbox(
        &mut self,
        space: &SpaceId,
        blob: &[u8],
    ) -> Result<(), EngineError> {
        if blob.is_empty() {
            self.store
                .delete_membership(MembershipSlot::WelcomeMailbox, space)?;
        } else {
            self.store
                .save_membership(MembershipSlot::WelcomeMailbox, space, blob)?;
        }
        Ok(())
    }

    /// Every persisted Welcome-mailbox blob, by space (see
    /// [`Self::save_welcome_mailbox`]).
    pub fn welcome_mailboxes(&self) -> Result<Vec<(SpaceId, Vec<u8>)>, EngineError> {
        Ok(self.store.list_membership(MembershipSlot::WelcomeMailbox)?)
    }

    /// Persist the runner's JOIN TICKET blob for `space` (DEFERRED.md #117): the
    /// invite secret and note a pending join presents. A durable pass-through like
    /// [`Self::save_welcome_mailbox`]; an EMPTY blob deletes the row.
    /// [`Self::leave_space`] deletes it too.
    pub fn save_join_ticket(&mut self, space: &SpaceId, blob: &[u8]) -> Result<(), EngineError> {
        if blob.is_empty() {
            self.store
                .delete_membership(MembershipSlot::JoinTicket, space)?;
        } else {
            self.store
                .save_membership(MembershipSlot::JoinTicket, space, blob)?;
        }
        Ok(())
    }

    /// `space`'s persisted join ticket blob, if any (see [`Self::save_join_ticket`]).
    pub fn join_ticket(&self, space: &SpaceId) -> Result<Option<Vec<u8>>, EngineError> {
        Ok(self
            .store
            .load_membership(MembershipSlot::JoinTicket, space)?)
    }

    /// Persist the runner's QUEUED CONTEXT EDITS blob for `space` (DEFERRED.md
    /// #117): edits waiting behind another commit, whose effect (an invite
    /// link) may already be handed out. A durable pass-through like
    /// [`Self::save_join_ticket`]; an EMPTY blob deletes the row.
    /// [`Self::leave_space`] deletes it too.
    pub fn save_context_edits(&mut self, space: &SpaceId, blob: &[u8]) -> Result<(), EngineError> {
        if blob.is_empty() {
            self.store
                .delete_membership(MembershipSlot::ContextEdits, space)?;
        } else {
            self.store
                .save_membership(MembershipSlot::ContextEdits, space, blob)?;
        }
        Ok(())
    }

    /// Every persisted queued-context-edits blob, by space (see
    /// [`Self::save_context_edits`]).
    pub fn queued_context_edits(&self) -> Result<Vec<(SpaceId, Vec<u8>)>, EngineError> {
        Ok(self.store.list_membership(MembershipSlot::ContextEdits)?)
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
