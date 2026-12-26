//! Membership commits: add/remove/self-update, the settle windows, finalize, and
//! the effects of applying a foreign commit.

use super::*;

impl<S: EngineStore> Engine<S> {
    /// Add a member from their published KeyPackage bytes. Stages a PENDING
    /// commit (broadcast now; finalized on [`Engine::tick`] or resolved on a
    /// conflict) and holds the Welcome until the commit is finalized.
    pub fn add_member(
        &mut self,
        space: &SpaceId,
        key_package: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.add_member_routed(space, key_package, None, now_ms)
    }

    /// [`Self::add_member`], carrying the host's opaque `route` for the eventual
    /// Welcome (where to deliver it). The route is persisted with the pending commit
    /// and handed back on [`KeyExchange::Welcome::route`], so the Welcome still
    /// reaches the invitee if we restart before the add finalizes.
    pub fn add_member_routed(
        &mut self,
        space: &SpaceId,
        key_package: &[u8],
        route: Option<PeerHint>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.add_member_with_context(space, key_package, route, None, now_ms)
    }

    /// The add itself, optionally setting the space context (encoded) in the SAME
    /// commit (see [`Self::add_member_admitted`]).
    pub(super) fn add_member_with_context(
        &mut self,
        space: &SpaceId,
        key_package: &[u8],
        route: Option<PeerHint>,
        context: Option<Vec<u8>>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // Identity v2: never seat a device its account has revoked (or retired by
        // a rotation we know of). The credential itself verifies inside crypto.
        let device = device_in_key_package(key_package)?;
        if !self.device_is_valid(&device.identity, &device.device_key) {
            return Err(EngineError::DeviceNotValid);
        }
        // Never make an add our peers would refuse (`authorize_commit` is the
        // rule each of them applies): a new account needs an invite use or a
        // consumed approval in `context`, or our admit-members permission.
        if let Some(SpaceEntry::Active(active)) = self.spaces.get(space) {
            let old = self.space_context(space).unwrap_or_default();
            let new = match context.as_deref() {
                Some(bytes) => super::space_context::decode_space_context(bytes)?,
                None => old.clone(),
            };
            let added = [harmony_crypto::AddedLeaf {
                account: device.identity.clone(),
                already_member: active.group.is_member(&device.identity),
            }];
            if super::space_context::authorize_commit(&old, &new, &self.me, &added, &[], &[])
                .is_err()
            {
                return Err(EngineError::NotPermitted {
                    needed: harmony_core_types::Permissions::ADMIT_MEMBERS,
                });
            }
        }
        let commit = {
            // Direct field access (not a `&mut self` helper) so `self.signer` can
            // be borrowed disjointly from `self.spaces`.
            let active = match self.spaces.get_mut(space) {
                Some(SpaceEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(space.clone())),
            };
            if commit_blocked(active) {
                return Err(EngineError::CommitInFlight(space.clone()));
            }
            let (commit, welcome) = active.group.add_member_with_context(
                &self.signer,
                key_package,
                context.as_deref(),
            )?;
            check_commit_size(space, active, &self.config, &commit, Some(&welcome))?;
            active.pending = Some(PendingCommit {
                commit_bytes: commit.clone(),
                intent: CommitIntent::AddMember {
                    key_package: key_package.to_vec(),
                },
                issued_at_ms: now_ms,
                welcome: Some(welcome),
                welcome_route: route,
                revived: false,
            });
            commit
        };
        self.persist_staged(space)?;
        let mut step = broadcast_live(space, &commit);
        // Our own commit is now pending: the epoch is in flux until it finalizes.
        self.emit_sync_if_changed(space, &mut step);
        Ok(step)
    }

    /// Remove a member (every device of the account `identity`) from the space:
    /// a kick. Needs [`Permissions::KICK_MEMBERS`](harmony_core_types::Permissions::KICK_MEMBERS)
    /// and a higher rank than the member, which every other member checks before
    /// applying the commit (`authorize_commit`). Stages a PENDING commit, like
    /// [`Engine::add_member`]. The removed member can rejoin with a valid invite.
    pub fn remove_member(
        &mut self,
        space: &SpaceId,
        identity: &IdentityId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        if !self.role_table(space).may_remove(&self.me, identity) {
            return Err(EngineError::NotPermitted {
                needed: harmony_core_types::Permissions::KICK_MEMBERS,
            });
        }
        // The member loses its roles in the same commit (L3).
        let context = self.removal_context(space, std::slice::from_ref(identity))?;
        let commit = {
            let active = match self.spaces.get_mut(space) {
                Some(SpaceEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(space.clone())),
            };
            if commit_blocked(active) {
                return Err(EngineError::CommitInFlight(space.clone()));
            }
            let keys: Vec<SignatureKey> = active
                .group
                .devices()
                .into_iter()
                .filter(|(_, d)| &d.identity == identity)
                .map(|(_, d)| d.device_key)
                .collect();
            let commit =
                active
                    .group
                    .remove_devices_updating(&self.signer, &keys, context.as_deref())?;
            check_commit_size(space, active, &self.config, &commit, None)?;
            active.pending = Some(PendingCommit {
                commit_bytes: commit.clone(),
                intent: CommitIntent::RemoveMember {
                    identity: identity.clone(),
                },
                issued_at_ms: now_ms,
                welcome: None,
                welcome_route: None,
                revived: false,
            });
            commit
        };
        self.persist_staged(space)?;
        let mut step = broadcast_live(space, &commit);
        // Our own commit is now pending: the epoch is in flux until it finalizes.
        self.emit_sync_if_changed(space, &mut step);
        Ok(step)
    }

    /// Rotate our own leaf key. Stages a PENDING commit, like
    /// [`Engine::add_member`].
    pub fn self_update(&mut self, space: &SpaceId, now_ms: u64) -> Result<EngineStep, EngineError> {
        let commit = {
            let active = match self.spaces.get_mut(space) {
                Some(SpaceEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(space.clone())),
            };
            if commit_blocked(active) {
                return Err(EngineError::CommitInFlight(space.clone()));
            }
            let commit = active.group.self_update(&self.signer)?;
            check_commit_size(space, active, &self.config, &commit, None)?;
            active.pending = Some(PendingCommit {
                commit_bytes: commit.clone(),
                intent: CommitIntent::SelfUpdate,
                issued_at_ms: now_ms,
                welcome: None,
                welcome_route: None,
                revived: false,
            });
            commit
        };
        self.persist_staged(space)?;
        let mut step = broadcast_live(space, &commit);
        // Our own commit is now pending: the epoch is in flux until it finalizes.
        self.emit_sync_if_changed(space, &mut step);
        Ok(step)
    }

    /// The shared post-apply effects for a FOREIGN membership/self-update commit that
    /// just advanced our epoch: buffer the WINNING commit for catch-up, persist the
    /// new group state, re-key the call plane, surface the membership change,
    /// re-announce to a possibly-grown roster, and flush any deferred sends at the new
    /// epoch. Used by BOTH the live [`LiveAction::Applied`] arm and the passive settle
    /// resolve ([`Self::resolve_passive_settle`]) so the two paths cannot drift.
    /// `commit_bytes` is the exact wire bytes of the applied (winning) commit. Does NOT
    /// emit the sync-state flip — each caller does that at its own boundary
    /// (`handle_inbound`'s trailing flip for the live arm; the resolve for the tick).
    pub(super) fn apply_foreign_commit_effects(
        &mut self,
        space: &SpaceId,
        committer: IdentityId,
        commit_bytes: Vec<u8>,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if self.removed_us(space, &committer, step)? {
            return Ok(());
        }
        // Observe the WINNER so catch-up serves the converged commit, not a loser.
        self.record_fork_point(space, &commit_bytes, committer.clone(), None, now_ms)?;
        self.observe_commit(space, now_ms, commit_bytes)?;
        self.persist_group(space)?;
        // Epoch advanced: re-key the call plane and recompute KIDs from the new roster.
        self.epoch_advanced(space, step)?;
        step.events.push(EngineEvent::MembershipChanged {
            space: space.clone(),
        });
        // A new member may have just joined: re-announce so they learn us (deduped —
        // only fires when the roster actually grew).
        self.maybe_announce(space, now_ms, step)?;
        // The epoch advanced: flush any sends held back while behind / a commit pending,
        // now at the converged epoch every peer can decrypt.
        self.flush_pending_sends(space, now_ms, step)?;
        Ok(())
    }

    /// Whether the commit by `committer` we just merged removed this device from
    /// `space`. If so, emit [`EngineEvent::RemovedFromSpace`] and drop any queued
    /// sends (they can never be encrypted now); the caller then skips the usual
    /// after-commit work, which needs a seat in the group. The removed state is
    /// saved, so a restart before the host leaves still finds it
    /// ([`Engine::removed_spaces`]).
    pub(super) fn removed_us(
        &mut self,
        space: &SpaceId,
        committer: &IdentityId,
        step: &mut EngineStep,
    ) -> Result<bool, EngineError> {
        let active = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a.group.is_active(),
            _ => return Ok(false),
        };
        if active {
            return Ok(false);
        }
        self.persist_group(space)?;
        self.pending_sends.remove(space);
        step.events.push(EngineEvent::RemovedFromSpace {
            space: space.clone(),
            by: Some(committer.clone()),
        });
        Ok(true)
    }

    /// Resolve a PASSIVE peer's same-epoch foreign-commit settle buffer at window
    /// expiry (HIGH-1), applying ONLY the BLAKE3 min-hash AUTHENTIC winner so we
    /// converge with the committers under delivery reordering.
    ///
    /// - If the epoch already advanced (catch-up or any other path) while we buffered,
    ///   the buffer is STALE — discard it (no apply, no error). The honest winner is at
    ///   the old epoch we have already moved past (the common heal-via-catch-up race).
    /// - Otherwise apply the winner by TRIAL IN ASCENDING-HASH ORDER: repeatedly take
    ///   the current lowest-hash candidate ([`winner`]), try [`SpaceGroup::process_incoming`];
    ///   the FIRST that yields [`Incoming::MembershipChanged`] is the winner (stop and
    ///   run its effects). On ANY failure (a forged / unauthenticatable / wrong commit,
    ///   or a non-membership result) DROP that candidate and try the next-lowest. This
    ///   applies the lowest-hash commit that AUTHENTICATES — exactly the committers'
    ///   `winner` over their AUTHENTIC competitor set — while naturally rejecting forged
    ///   injections. (Feeding the raw buffer straight to `resolve_epoch` would let a
    ///   forged low-hash commit win the tie-break and then ERROR, so the honest winner
    ///   would never be tried.)
    /// - If NONE apply (every buffered commit was forged / unauthenticatable, or the
    ///   real winner was withheld), apply NOTHING and warn. SAFE: we stay at E, are
    ///   genuinely behind the real network epoch, and the EXISTING Behind/catch-up path
    ///   heals us when real `E+1` traffic arrives. The load-bearing safety property is:
    ///   never apply a NON-WINNING authentic commit; applying nothing is always safe.
    ///
    /// RESIDUAL (the window is a liveness/safety knob, not an absolute boundary): the
    /// "never apply a non-winning authentic commit" property holds only for competitors
    /// that ARRIVED before the window closed. If only the LOSER is in the buffer at
    /// expiry (the winner is still in flight), we apply the loser and the late winner is
    /// then a stale wrong-epoch commit (dropped) → the same permanent same-epoch
    /// divergence as HIGH-1, now gated behind "inter-arrival spread > window" rather than
    /// "any reorder". This is reachable by ordinary LATENCY, not only suppression; it
    /// degrades to the documented late-arrival boundary (`harmony_relay::resolver`) and
    /// is tuned by [`EngineConfig::passive_settle_window_ms`]. Fully closing it is the
    /// deferred same-epoch fork-detection / partition-healing work (DEFERRED.md #6).
    ///
    /// The buffer is cleared in every case (taken up front).
    pub(super) fn resolve_passive_settle(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Take the buffer (cleared no matter which branch we take below).
        let buffer = match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => match a.foreign_settle.take() {
                Some(buffer) => buffer,
                None => return Ok(()),
            },
            _ => return Ok(()),
        };
        let current = match self.epoch(space) {
            Some(e) => e,
            None => return Ok(()),
        };
        // Epoch advanced past the contested one while we buffered: STALE. Keep
        // the commits in case we later switch to their side of a split (R18).
        if buffer.epoch != current {
            for commit in buffer.commits {
                super::fork::keep_waiting(&mut self.fork_unplaced, space, commit);
            }
            return Ok(());
        }

        // Trial-apply in ascending hash order; the first that authenticates wins.
        let mut remaining = buffer.commits;
        let mut applied: Option<(IdentityId, Vec<u8>)> = None;
        let mut failed = Vec::new();
        while !remaining.is_empty() {
            let idx = match winner(&remaining) {
                Some(i) => i,
                None => break,
            };
            let candidate = remaining.swap_remove(idx);
            let result = match self.spaces.get_mut(space) {
                Some(SpaceEntry::Active(a)) => a.group.process_incoming(&candidate),
                _ => return Ok(()),
            };
            match result {
                Ok(Incoming::MembershipChanged { committer, .. }) => {
                    applied = Some((committer, candidate));
                    break;
                }
                // Forged / unauthenticatable / stale / a non-membership result: drop
                // this candidate and try the next-lowest hash. One that does not
                // apply here may be the next commit of the other side of a split:
                // kept in case we switch to that side (R18).
                Ok(_) => continue,
                Err(_) => failed.push(candidate),
            }
        }
        for commit in failed {
            super::fork::keep_waiting(&mut self.fork_unplaced, space, commit);
        }

        match applied {
            Some((committer, commit_bytes)) => {
                self.apply_foreign_commit_effects(space, committer, commit_bytes, now_ms, step)?;
                // The contested epoch resolved: re-evaluate the syncing flip.
                self.emit_sync_if_changed(space, step);
            }
            None => {
                step.events.push(EngineEvent::Warning(format!(
                    "passive settle on channel {space:?} found no applicable commit \
                     among the buffered same-epoch competitors (all failed \
                     authentication); staying at epoch {current} and relying on catch-up"
                )));
            }
        }
        Ok(())
    }

    /// Buffer a COMMIT frame for store-and-forward and keep it on disk too
    /// (DEFERRED.md #119): a member that missed a commit can decrypt nothing after
    /// it, so the commit must outlive a restart of the peer buffering it, or an
    /// admin change made while the others were offline could be lost with the
    /// only copy. The durable buffer tracks the relay's (oldest-first) prunes.
    pub(super) fn observe_commit(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
        bytes: Vec<u8>,
    ) -> Result<(), EngineError> {
        let durable = self.relay.relay_enabled().then(|| bytes.clone());
        let epoch = harmony_crypto::frame_meta(&bytes).ok().map(|m| m.epoch);
        self.relay
            .observe(space, now_ms, FrameTag::commit(epoch), bytes);
        if let Some(bytes) = durable {
            self.store.append_relay_commit(space, now_ms, &bytes)?;
            // The byte cap may have evicted an old commit to make room.
            let kept = self.relay.buffered_commits(space);
            self.store.trim_relay_commits(space, kept)?;
        }
        Ok(())
    }

    /// Finalize a single uncontested pending commit: merge it, buffer it, persist
    /// the new group state, and release any held Welcome.
    pub(super) fn finalize_pending(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let (commit_bytes, welcome, welcome_route, invitee, intent) = {
            let active = match self.spaces.get_mut(space) {
                Some(SpaceEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(space.clone())),
            };
            let pending = match active.pending.take() {
                Some(p) => p,
                None => return Ok(()),
            };
            active.group.merge_pending()?;
            let invitee = welcome_invitee(&pending.intent);
            (
                pending.commit_bytes,
                pending.welcome,
                pending.welcome_route,
                invitee,
                pending.intent,
            )
        };
        self.record_fork_point(space, &commit_bytes, self.me.clone(), Some(intent), now_ms)?;
        self.observe_commit(space, now_ms, commit_bytes)?;
        self.persist_group(space)?;
        // Epoch advanced (uncontested commit finalized): re-key the call plane.
        self.epoch_advanced(space, step)?;
        step.events.push(EngineEvent::CommitFinalized {
            space: space.clone(),
        });
        if let Some(bytes) = welcome {
            let state = self.sealed_state_bundle(space, now_ms, step);
            let newcomer_key = self.sealed_newcomer_key(space, step);
            step.push(KeyExchange::Welcome {
                space: space.clone(),
                bytes,
                route: welcome_route,
                state,
                invitee,
                newcomer_key,
            });
        }
        // An uncontested add just finalized: re-announce so the new member learns
        // us (deduped — only fires when the roster actually grew).
        self.maybe_announce(space, now_ms, step)?;
        // The epoch advanced: flush any sends held back while this commit was in
        // flight, now re-encrypted at the new epoch so every peer (and the new
        // member) can decrypt them.
        self.flush_pending_sends(space, now_ms, step)?;
        // The pending commit resolved: the space is no longer syncing (unless we are
        // also behind on a still-higher witnessed epoch). Flip-only.
        self.emit_sync_if_changed(space, step);
        Ok(())
    }

    /// Everything that follows an MLS epoch change on `space` (create, join,
    /// own-commit finalize, foreign-commit apply): learn the roster's accounts
    /// from its leaf credentials, then re-key the call plane.
    pub(super) fn epoch_advanced(
        &mut self,
        space: &SpaceId,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        self.sync_roster_accounts(space, step)?;
        self.refresh_call_keys(space, step);
        // Departed leaves this commit removed are no longer owed a removal.
        self.prune_departures(space)?;
        self.emit_context_if_changed(space, step);
        // Note who was seated in this epoch (D4): a device added now needs only
        // the ops sent from here on.
        self.delivery_mut(space)?;
        self.note_roster(space)?;
        // A deleted space keeps no history (DEFERRED.md #119). Idempotent; runs
        // only on an epoch change, which a deleted space no longer has but for a
        // removal.
        if self.deleted.contains_key(space) {
            self.store.clear_space(space)?;
            self.store.delete_op_links(space)?;
            self.store.delete_fork_points(space)?;
            self.pending_sends.remove(space);
        }
        Ok(())
    }
}

/// Refuse a commit we just staged on `active` (not yet recorded as pending, not yet
/// persisted or broadcast) when it, or the Welcome of an add, is bigger than its
/// carrier can send: roll the staging back and return
/// [`EngineError::CommitTooLarge`]. Finalizing a commit nobody received would put
/// us alone on a new epoch (a fork), so failing loudly is the only safe outcome.
pub(super) fn check_commit_size(
    space: &SpaceId,
    active: &mut ActiveSpace,
    config: &EngineConfig,
    commit: &[u8],
    welcome: Option<&[u8]>,
) -> Result<(), EngineError> {
    // The broadcast frame is `TAG_LIVE ‖ commit`.
    let framed = commit.len().saturating_add(1);
    let over = if framed > config.max_commit_frame_bytes {
        Some(("commit", framed, config.max_commit_frame_bytes))
    } else {
        welcome
            .filter(|w| w.len() > config.max_welcome_bytes)
            .map(|w| ("welcome", w.len(), config.max_welcome_bytes))
    };
    let Some((what, len, max)) = over else {
        return Ok(());
    };
    if active.group.discard_pending_commit().is_err() {
        return Err(EngineError::Inconsistent(
            "an oversized commit could not be rolled back",
        ));
    }
    Err(EngineError::CommitTooLarge {
        space: space.clone(),
        what,
        len,
        max,
    })
}

/// The device an `AddMember` commit seats (from its KeyPackage), for the Welcome
/// mailbox (DEFERRED.md #8); `None` for any other intent.
pub(super) fn welcome_invitee(intent: &CommitIntent) -> Option<SignatureKey> {
    match intent {
        CommitIntent::AddMember { key_package } => device_in_key_package(key_package)
            .ok()
            .map(|device| device.device_key),
        _ => None,
    }
}

/// Whether a NEW local commit must be refused on this space because the epoch is
/// already contested: our OWN commit is pending, OR a passive same-epoch foreign-commit
/// settle buffer is open at the CURRENT epoch (HIGH-1, item 5). Refusing keeps the
/// single-concurrent-commit invariant — the user re-issues after the brief settle. A
/// buffer from an already-advanced epoch (a stale leftover the next tick discards) does
/// NOT block, so a commit at the new epoch is allowed.
pub(super) fn commit_blocked(active: &ActiveSpace) -> bool {
    if active.pending.is_some() {
        return true;
    }
    let epoch = active.group.epoch();
    matches!(&active.foreign_settle, Some(s) if s.epoch == epoch)
}

/// Buffer one same-epoch FOREIGN commit into a PASSIVE peer's settle buffer (HIGH-1):
/// create the buffer if absent, DEDUP byte-identical entries, and enforce the DoS cap
/// ([`MAX_FOREIGN_SETTLE_COMMITS`]) by keeping only the LOWEST-hash commits — so a
/// flood of high-hash forged commits can never evict the genuine low-hash winner.
///
/// `epoch` is the contested epoch (our current epoch). A buffer left over from a
/// DIFFERENT (already-advanced) epoch is reset first, so we never mix epochs if a
/// catch-up advanced us between buffering and the next live commit.
pub(super) fn buffer_foreign_commit(
    settle: &mut Option<ForeignSettle>,
    epoch: u64,
    now_ms: u64,
    commit: Vec<u8>,
) {
    // Reset a stale buffer from an epoch we have already moved past.
    if matches!(settle, Some(b) if b.epoch != epoch) {
        *settle = None;
    }
    let buffer = settle.get_or_insert_with(|| ForeignSettle {
        epoch,
        opened_at_ms: now_ms,
        commits: Vec::new(),
    });
    // DEDUP byte-identical commits (a relay can re-deliver the same frame).
    if buffer.commits.iter().any(|c| c == &commit) {
        return;
    }
    if buffer.commits.len() < MAX_FOREIGN_SETTLE_COMMITS {
        buffer.commits.push(commit);
        return;
    }
    // Full: accept the newcomer ONLY if its hash is lower than the current MAX in the
    // buffer, then evict that max. Keeps the lowest-hash set so a forged high-hash
    // flood cannot displace the real winner. (Reuses `relay::winner`'s `CommitId`.)
    let incoming = CommitId::of(&commit);
    if let Some((max_idx, max_id)) = buffer
        .commits
        .iter()
        .enumerate()
        .map(|(i, c)| (i, CommitId::of(c)))
        .max_by_key(|(_, id)| *id)
    {
        if incoming < max_id {
            buffer.commits[max_idx] = commit;
        }
    }
}
