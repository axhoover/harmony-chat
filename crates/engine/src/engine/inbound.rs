//! The receive path: `handle_inbound`, the periodic `tick`, and `process_live`, which
//! classifies and applies one decrypted live or replayed frame.

use super::*;

impl<S: EngineStore> Engine<S> {
    /// Handle one inbound transport frame. `sender_hint` is the transport
    /// neighbour that relayed it — NOT authenticated; never used for authorship
    /// or acks (those come from MLS). Decodes the relay tag and routes a live MLS
    /// frame or a relay-control message.
    pub fn handle_inbound(
        &mut self,
        space: &SpaceId,
        sender_hint: &IdentityId,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.handle_inbound_unbatched(space, sender_hint, bytes, now_ms))
    }

    /// The body of [`Self::handle_inbound`], run inside its store write batch.
    pub(super) fn handle_inbound_unbatched(
        &mut self,
        space: &SpaceId,
        sender_hint: &IdentityId,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // Deliberately untrusted: the authenticated originator always comes from
        // crypto, never from the transport neighbour.
        let _ = sender_hint;

        let mut step = EngineStep::default();
        match decode_frame(bytes)? {
            InboundFrame::Live(mls) => {
                self.process_live(space, mls, FrameSource::Live, now_ms, &mut step)?;
            }
            InboundFrame::Signal(frame) => {
                self.process_signal(space, &frame, now_ms, &mut step)?;
            }
            InboundFrame::Direct(envelope) => {
                self.process_direct_envelope(space, &envelope, now_ms, &mut step)?;
            }
            InboundFrame::Relay(msg) => match msg {
                RelayMsg::CatchUpRequest { .. } => {
                    // Answer with the oldest window the requester is missing, sized
                    // to ONE gossip message, broadcast back on the space. Nothing
                    // to send (opted out, or the requester is current) sends nothing.
                    let budget = self.config.catch_up_gossip_budget;
                    if let Some(batch) = self.serve_catch_up(space, &msg, budget)? {
                        step.push(Outbound::broadcast(space.clone(), batch));
                    }
                }
                RelayMsg::CatchUpBatch { .. } => {
                    // Replay, then ask again if the responder has more (a request
                    // broadcast reaches it the same way its batch reached us).
                    if self.replay_catch_up(space, msg, now_ms, &mut step)? {
                        self.push_catch_up_request(space, &mut step)?;
                    }
                }
            },
        }
        // Inbound processing may have flipped the syncing state (we crossed into
        // behind on a future-epoch frame, or an applied/replayed commit caught us up).
        // Flip-only: emits at most once, nothing if the net state is unchanged.
        self.emit_sync_if_changed(space, &mut step);
        Ok(step)
    }

    /// Explicit, host-driven tick (NO timer): finalize uncontested pending commits
    /// past the settle window, resolve any passive same-epoch foreign-commit settle
    /// buffers past the passive window (HIGH-1), then prune the relay buffer.
    pub fn tick(&mut self, now_ms: u64) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.tick_unbatched(now_ms))
    }

    /// Drop the previous epoch's keys of every space whose current epoch this
    /// device has seen for [`harmony_crypto::PAST_EPOCH_KEEP_MS`] (docs/sync-model.md
    /// D1). Memory only: nothing is written.
    fn forget_old_past_epochs(&mut self, now_ms: u64) {
        for entry in self.spaces.values_mut() {
            let SpaceEntry::Active(active) = entry else {
                continue;
            };
            if !active.group.holds_past_epoch() {
                active.past_epoch_since = None;
                continue;
            }
            let epoch = active.group.epoch();
            match active.past_epoch_since {
                Some((seen, since)) if seen == epoch => {
                    if now_ms.saturating_sub(since) >= harmony_crypto::PAST_EPOCH_KEEP_MS {
                        active.group.forget_past_epochs();
                        active.past_epoch_since = None;
                    }
                }
                _ => active.past_epoch_since = Some((epoch, now_ms)),
            }
        }
    }

    /// The body of [`Self::tick`], run inside its store write batch.
    pub(super) fn tick_unbatched(&mut self, now_ms: u64) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        // Re-arm commits revived from disk at restart (DEFERRED.md #6c): restart the
        // settle window from now (we could not hear a competitor while down) and
        // re-broadcast, so peers still at the base epoch see it; a peer that already
        // applied it ignores the stale copy. Done once, on the first tick.
        for (space, entry) in self.spaces.iter_mut() {
            if let SpaceEntry::Active(a) = entry {
                if let Some(p) = a.pending.as_mut().filter(|p| p.revived) {
                    p.revived = false;
                    p.issued_at_ms = now_ms;
                    step.push(Outbound::broadcast(
                        space.clone(),
                        frame_live(&p.commit_bytes),
                    ));
                }
            }
        }
        self.forget_old_past_epochs(now_ms);
        if self
            .fork_pruned_ms
            .is_none_or(|at| now_ms.saturating_sub(at) >= fork::FORK_PRUNE_INTERVAL_MS)
        {
            self.fork_pruned_ms = Some(now_ms);
            self.prune_fork_points(now_ms)?;
        }
        self.retry_deferred_forks(now_ms, &mut step)?;
        let settle = self.config.settle_window_ms;
        let ready: Vec<SpaceId> = self
            .spaces
            .iter()
            .filter_map(|(space, entry)| match entry {
                SpaceEntry::Active(a) => a.pending.as_ref().and_then(|p| {
                    // A group whose only leaf is ours (a space nobody else has
                    // joined yet) has no one who could commit at this epoch, so
                    // there is no competitor to wait for: finalize at the next
                    // tick instead of making the founder wait out the window.
                    let alone = a.group.group_size() == 1;
                    // With the relay folder sequencing commits (D2) only the
                    // folder finalizes our commit, never the timer.
                    let timed = !self.sequenced.contains(space)
                        && now_ms.saturating_sub(p.issued_at_ms) >= settle;
                    (alone || timed).then(|| space.clone())
                }),
                SpaceEntry::Joining(_) => None,
            })
            .collect();
        for space in ready {
            self.finalize_pending(&space, now_ms, &mut step)?;
        }
        // Resolve every PASSIVE same-epoch foreign-commit settle buffer whose window
        // has elapsed (HIGH-1): apply only the BLAKE3 min-hash AUTHENTIC winner so we
        // converge with the committers even if the loser was delivered first. Disjoint
        // from the finalize sweep above (that handles OUR own pending commit).
        let passive_window = self.config.passive_settle_window_ms;
        let settle_ready: Vec<SpaceId> = self
            .spaces
            .iter()
            .filter_map(|(space, entry)| match entry {
                SpaceEntry::Active(a) => a.foreign_settle.as_ref().and_then(|s| {
                    (now_ms.saturating_sub(s.opened_at_ms) >= passive_window).then(|| space.clone())
                }),
                SpaceEntry::Joining(_) => None,
            })
            .collect();
        for space in settle_ready {
            self.resolve_passive_settle(&space, now_ms, &mut step)?;
        }
        // Send due acknowledgements and review what we sent (docs/sync-model.md
        // D4/D5) BEFORE pruning, so the judgement below sees the newest acks.
        self.delivery_tick(now_ms, &mut step)?;
        // Prune the store-and-forward buffer by EXPLICIT acknowledgements: a frame
        // goes once every roster device (one per LEAF, F2) that needs it says it
        // holds it, never because a device sent something (F2b). Only the TTL or
        // the byte cap reaps a vanished device's backlog. The relay never parses
        // MLS: the judgement is handed in as a snapshot.
        let before: Vec<(SpaceId, usize)> = self
            .spaces
            .iter()
            .filter(|(_, entry)| matches!(entry, SpaceEntry::Active(_)))
            .map(|(space, _)| (space.clone(), self.relay.buffered_commits(space)))
            .collect();
        let judge = self.hold_judge()?;
        self.relay
            .prune(now_ms, |space, tag| judge.held(space, tag));
        // Keep the durable commit buffer (DEFERRED.md #119) in step, writing only
        // when a commit was actually pruned (a tick must not cost a write).
        for (space, was) in before {
            let now = self.relay.buffered_commits(&space);
            if now < was {
                self.store.trim_relay_commits(&space, now)?;
            }
        }

        // Sweep stale presence: a member whose last beat aged past the freshness
        // window flips offline (a silent death with no goodbye). Collect first so we
        // do not hold a borrow of `self.presence` while pushing events.
        // Per device: the account goes offline only once its last online device
        // does (docs/sync-model.md, F4).
        let mut stale: Vec<(SpaceId, IdentityId, DeviceId)> = Vec::new();
        for (space, members) in &self.presence {
            for (identity, devices) in members {
                for (device, state) in devices {
                    if state.online && now_ms.saturating_sub(state.last_seen_ms) > PRESENCE_STALE_MS
                    {
                        stale.push((space.clone(), identity.clone(), *device));
                    }
                }
            }
        }
        for (space, identity, device) in stale {
            let Some(devices) = self
                .presence
                .get_mut(&space)
                .and_then(|m| m.get_mut(&identity))
            else {
                continue;
            };
            if let Some(state) = devices.get_mut(&device) {
                state.online = false;
            }
            if !devices.values().any(|d| d.online) {
                step.events.push(EngineEvent::PresenceChanged {
                    space: space.clone(),
                    identity: identity.clone(),
                    online: false,
                });
            }
            self.refresh_status_view(&space, &identity, &mut step);
        }

        // Sweep auto-deleted (expired) messages from the durable log, throttled so
        // we do not scan every tick. Each removed message surfaces as a
        // `MessageDeleted` so the UI drops it from the feed. This deletes OUR copy
        // (and every peer runs the same sweep over its own copy); there is no
        // retraction protocol — expiry converges because every peer holds the same
        // author-stamped lifetime.
        if now_ms.saturating_sub(self.last_expiry_sweep_ms) >= EXPIRY_SWEEP_INTERVAL_MS {
            self.last_expiry_sweep_ms = now_ms;
            for (space, message) in self.store.delete_expired(now_ms)? {
                step.events
                    .push(EngineEvent::MessageDeleted { space, message });
            }
        }

        // Drive each active space's media-plane timers: release voice frames whose
        // jitter playout instant has arrived (and declare due losses), and GC stale
        // partial frames. The resulting MediaFrame/MediaLoss events drain onto the
        // step; timeouts never produce outbound datagrams. `handle_timeout` is
        // infallible in practice — a surprise error degrades to a Warning, never a
        // failed tick.
        for (space, entry) in self.spaces.iter_mut() {
            if let SpaceEntry::Active(a) = entry {
                if let Err(e) = a.call_keys.media.handle_timeout(now_ms) {
                    step.events.push(EngineEvent::Warning(format!(
                        "media timeout failed for channel {space:?}: {e}"
                    )));
                    continue;
                }
                drain_media(space, &mut a.call_keys, &mut step);
            }
        }
        // Identity v2: remove leaves of devices their account revoked (the
        // designated member does it, one commit per space at a time).
        for space in self.active_spaces() {
            self.remove_revoked_leaves(&space, now_ms, &mut step)?;
        }
        // Direct conversations: requests, joins, linked devices, outboxes.
        self.tick_direct(now_ms, &mut step)?;
        Ok(step)
    }

    // === Internals ===

    /// Process one decoded LIVE (MLS) frame: an application message or a handshake
    /// commit (possibly a conflicting one). Split into two phases so the crypto
    /// borrow of `self.spaces` is released before touching `self.store` /
    /// `self.relay`.
    pub(super) fn process_live(
        &mut self,
        space: &SpaceId,
        mls: Vec<u8>,
        source: FrameSource,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Phase 1 — drive crypto (and, on a conflict, the resolver) under the
        // space borrow; reduce the outcome to an owned `LiveAction`. Also surface the
        // frame's cleartext epoch (if readable) so phase 2 can advance `witnessed_epoch`.
        let sequenced = self.sequenced.contains(space);
        let (action, witnessed) = {
            let active = match self.spaces.get_mut(space) {
                Some(SpaceEntry::Active(a)) => a,
                // Mid-join: we are subscribed to the gossip topic but not yet an MLS
                // member, so live frames we cannot process are EXPECTED here. Drop
                // them silently — surfacing a Warning per frame is just noise during
                // the join window (the Welcome + catch-up bring us current).
                Some(SpaceEntry::Joining(_)) => return Ok(()),
                // Not joining at all: more surprising, but still non-fatal. Surface
                // it (the app logs Warning at debug).
                None => {
                    step.events.push(EngineEvent::Warning(format!(
                        "dropped a live frame for channel {space:?} we have not joined"
                    )));
                    return Ok(());
                }
            };
            // Read the frame's CLEARTEXT framing (no decryption, no state change). If
            // its epoch is AHEAD of ours we missed a commit and are BEHIND: surface it
            // and trigger catch-up rather than dropping it as a generic undecryptable /
            // wrong-epoch frame. epoch == ours -> process normally; epoch < ours -> fall
            // through (genuinely stale; process_incoming classifies and ignores it). An
            // unreadable header (not a space protocol message) also falls through to be
            // classified there.
            let local_epoch = active.group.epoch();
            let meta = frame_meta(&mls).ok();
            // SECURITY (engine-1): the cleartext epoch is UNAUTHENTICATED — no signature,
            // MAC, or membership check. The group-id check below is only a CHEAP SANITY
            // FILTER: it rejects a frame whose MLS group id is not this space's (a
            // genuinely-misrouted or wrong-group frame) before `process_incoming` would
            // raise a wrong-group MLS error and abort a catch-up batch. It is NOT the
            // anti-poison defense — the space id is PUBLIC, so anyone (member or not)
            // can stamp the correct group id alongside a forged `epoch = u64::MAX`. The
            // REAL defense against a crafted high cleartext epoch is the bounded
            // look-ahead ([`EPOCH_BEHIND_LOOKAHEAD`], applied in the fold below and in
            // `is_behind`): an out-of-window value never marks us behind, defers a send,
            // or pins the syncing UI.
            if let Some(meta) = meta.as_ref() {
                if meta.group_id.as_slice() != active.group.group_id() {
                    step.events.push(EngineEvent::Warning(format!(
                        "dropped a live frame on channel {space:?} whose MLS group id \
                         does not match the channel (cleartext epoch {})",
                        meta.epoch
                    )));
                    return Ok(());
                }
            }
            // The cleartext epoch of any READABLE, same-group frame (future, current, or
            // past) — phase 2 folds it into `witnessed_epoch` IF within the trusted
            // look-ahead; an unreadable header yields `None` and leaves the mark untouched.
            let witnessed = meta.as_ref().map(|m| m.epoch);
            let action = match meta {
                // The catch-up TRIGGER is deliberately UNBOUNDED (no look-ahead cap): a
                // genuinely very-behind peer (a long absence in an active space) can be
                // many epochs back and MUST still be able to pull catch-up and recover.
                // Trusting this for the DEFER/UI signal is what the bound guards (in the
                // fold + `is_behind`); a crafted high epoch here only costs one
                // rate-limited catch-up request that finds nothing — never a wedge.
                Some(meta) if meta.epoch > local_epoch => LiveAction::Behind {
                    target_epoch: meta.epoch,
                },
                // The relay folder sequences this space's commits (D2): one that
                // came any other way is left for the folder to decide, so every
                // folder reader applies the same winner.
                Some(ref meta) if sequenced && meta.is_commit && source != FrameSource::Depot => {
                    LiveAction::Nothing
                }
                // PASSIVE same-epoch settle buffer (HIGH-1): a foreign COMMIT FOR our
                // CURRENT epoch, arriving LIVE while we hold NO pending commit of our
                // own, is BUFFERED — not applied — so the settle resolve can pick the
                // BLAKE3 min-hash AUTHENTIC winner (converging with the committers)
                // instead of whichever commit the network delivered first. Without this
                // a relay that delivers the LOSER first strands us on a divergent E+1
                // branch (same epoch NUMBER, so catch-up never detects it). NOT taken
                // for: a CatchUp batch (already-resolved winners, must apply in order),
                // a frame while our OWN commit is pending (the Conflict/resolve_epoch
                // path below handles it), or a non-commit / stale / future frame.
                Some(ref meta)
                    if source == FrameSource::Live
                        && meta.is_commit
                        && meta.epoch == local_epoch
                        && active.pending.is_none() =>
                {
                    // Clone: `mls` must stay intact for any other LiveAction arm in
                    // phase 2 (the borrow checker can't see the arms are exclusive).
                    buffer_foreign_commit(
                        &mut active.foreign_settle,
                        local_epoch,
                        now_ms,
                        mls.clone(),
                    );
                    // No-op outcome: no store write, clock tick, event, or relay observe
                    // — the commit is not applied yet (that happens at resolve time).
                    LiveAction::Nothing
                }
                _ => match active.group.process_incoming(&mls) {
                    Ok(Incoming::Application {
                        plaintext,
                        sender,
                        sender_device,
                        epoch,
                    }) => LiveAction::App {
                        plaintext,
                        sender,
                        sender_device,
                        epoch,
                    },
                    Ok(Incoming::MembershipChanged { committer, .. }) => {
                        LiveAction::Applied { committer }
                    }
                    Ok(Incoming::Conflict {
                        foreign_commit,
                        committer,
                    }) => {
                        // A competitor for our pending epoch arrived. Resolve now
                        // (single-concurrent-commit scope): the coordinator-free
                        // BLAKE3 tie-break converges every peer onto the same winner.
                        let pending = active.pending.take();
                        let local = pending.as_ref().map(|p| p.commit_bytes.clone());
                        // A winner the relay folder chose (D2) is adopted
                        // whatever the hashes: every folder reader takes it.
                        let outcome = if source == FrameSource::Depot && sequenced {
                            harmony_relay::adopt_sequenced(&mut active.group, &foreign_commit)?
                        } else {
                            resolve_epoch(
                                &mut active.group,
                                local,
                                core::slice::from_ref(&foreign_commit),
                            )?
                        };
                        match (outcome, pending) {
                            (Outcome::LocalWon, Some(p)) => LiveAction::Won {
                                invitee: welcome_invitee(&p.intent),
                                intent: p.intent,
                                commit_bytes: p.commit_bytes,
                                welcome: p.welcome,
                                welcome_route: p.welcome_route,
                            },
                            (Outcome::LocalLost, Some(p)) => LiveAction::Lost {
                                committer,
                                intent: p.intent,
                            },
                            // A Conflict implies we had a pending commit; if not, the
                            // resolver applied the foreign winner without contest.
                            (_, _) => LiveAction::Applied { committer },
                        }
                    }
                    // A commit for an epoch we already left: the late arrival
                    // from the other side of a split, or a replay. Phase 2 decides
                    // whether it wins that epoch (rule R18).
                    Err(CryptoError::CommitConflict) => LiveAction::StaleCommit,
                    // We have been evicted; drop the frame, don't crash.
                    Err(CryptoError::NotAMember(ch)) => {
                        step.events.push(EngineEvent::Warning(format!(
                            "dropped a frame for channel {ch:?}: we are not a member"
                        )));
                        LiveAction::Nothing
                    }
                    // Undecryptable app ciphertext (e.g. a replayed frame from an epoch
                    // we predate during catch-up): skip it, never fatal.
                    Err(CryptoError::DecryptFailed) => {
                        step.events.push(EngineEvent::Warning(format!(
                            "skipped an undecryptable frame on channel {space:?}"
                        )));
                        LiveAction::Nothing
                    }
                    // SECURITY (Item C, CRITICAL-1 audit): a commit whose authenticated
                    // sender's leaf VIOLATES the identity binding (credential !=
                    // signature key) — a rejected impersonation attempt. Drop it
                    // GRACEFULLY, alongside CommitConflict / DecryptFailed, so one
                    // spoofed frame cannot `?`-abort an honest catch-up batch.
                    Err(CryptoError::LeafIdentityMismatch) => {
                        step.events.push(EngineEvent::Warning(format!(
                            "dropped a commit on channel {space:?}: leaf identity \
                             binding violation (possible impersonation)"
                        )));
                        LiveAction::Nothing
                    }
                    // A commit whose space-context change `authorize_context_change`
                    // refuses: drop it like any other invalid commit, so one such frame
                    // cannot abort a catch-up batch. A pending commit of ours stays.
                    Err(CryptoError::ContextRefused(reason)) => {
                        step.events.push(EngineEvent::Warning(format!(
                            "dropped a commit on channel {space:?}: refused space \
                             context change ({reason})"
                        )));
                        LiveAction::Nothing
                    }
                    // Our own commit, replayed back (DEFERRED.md #6c). If CATCH-UP served
                    // the very commit we hold staged, a peer buffered it, and peers buffer
                    // a commit only once they APPLIED it (the winner, never a loser or a
                    // still-settling competitor), so the network has it: finalize.
                    // From the relay FOLDER it is handed back only while the folder
                    // sequences commits (D2), and only as that epoch's winner.
                    // Anything else (a live echo proves nothing; or we no longer hold it:
                    // a corrupt-store discard, a superseded attempt) is a benign skip;
                    // never abort a catch-up batch over it.
                    Err(CryptoError::OwnCommit) => {
                        if (source == FrameSource::CatchUp
                            || (source == FrameSource::Depot && sequenced))
                            && active
                                .pending
                                .as_ref()
                                .is_some_and(|p| p.commit_bytes == mls)
                        {
                            LiveAction::OwnCommitConfirmed
                        } else {
                            step.events.push(EngineEvent::Warning(format!(
                                "skipped our own commit replayed on channel {space:?}: \
                                 it is not the commit we hold staged"
                            )));
                            LiveAction::Nothing
                        }
                    }
                    Err(e) => return Err(EngineError::Crypto(e)),
                },
            };
            (action, witnessed)
        };

        // Phase 2 — apply effects (store / relay / clock / events) with no space
        // borrow held. Advance the WITNESSED epoch high-water (max-fold) from any
        // readable frame — the input to `is_behind`, so a future-epoch frame marks us
        // behind and an applied commit that catches us up clears it derivationally.
        // SECURITY (engine-1): fold ONLY a value within [`EPOCH_BEHIND_LOOKAHEAD`] of our
        // CURRENT (post-action) epoch. A genuine gap advances one epoch per resolved
        // commit (single-concurrent-commit), so a real behind-frame is always within the
        // bound; a crafted/unreachable cleartext epoch (e.g. an injected `u64::MAX`) is
        // NOT folded, so it can neither mark us behind now NOR poison the high-water to
        // permanently disable genuine behind-detection later (a max-fold would otherwise
        // pin it forever). A genuinely larger gap still recovers via the unbounded
        // catch-up trigger above; it just does not DEFER (the send is logged regardless).
        if let Some(witnessed) = witnessed {
            if let Some(current) = self.epoch(space) {
                if witnessed > current
                    && witnessed <= current.saturating_add(EPOCH_BEHIND_LOOKAHEAD)
                {
                    let mark = self.witnessed_epoch.entry(space.clone()).or_insert(0);
                    *mark = (*mark).max(witnessed);
                    self.witnessed_at.insert(space.clone(), now_ms);
                }
            }
        }
        // Any successful processing means we are no longer behind for THIS frame, so
        // clear the behind RATE-LIMIT mark; a later, higher gap re-arms it.
        if !matches!(action, LiveAction::Behind { .. } | LiveAction::Nothing) {
            self.behind.remove(space);
        }
        match action {
            LiveAction::Nothing => {}
            LiveAction::Behind { target_epoch } => {
                // Surface the gap (the host/runner reacts by pulling catch-up over
                // the reliable direct space). Idempotent / rate-limited: re-flag
                // only on a NEW (higher) gap or once the per-space cooldown elapses,
                // so a burst of future-epoch frames does not spam catch-up.
                if self.should_flag_behind(space, target_epoch, now_ms) {
                    step.events.push(EngineEvent::BehindDetected {
                        space: space.clone(),
                        target_epoch,
                    });
                }
            }
            LiveAction::App {
                plaintext,
                sender,
                sender_device,
                epoch,
            } => {
                // Decrypting this frame advanced our receive ratchet for `sender`.
                // Persist it so a restart does not rewind it and then have to
                // re-ratchet across the whole gap (which can exceed MLS's
                // out-of-order window after a long absence). Done before decode so a
                // malformed/forged payload still records the advance we already made.
                self.persist_group(space)?;
                // Identity v2: MLS proved the frame came from this leaf, and the
                // leaf's credential was valid when it was seated. The account may
                // since have revoked that device (or retired it by a recovery
                // rotation): drop anything it sends from then on, until its leaf
                // is removed. An account record is exempt, because a revoked
                // device's own record cannot un-revoke it (the merge is a 2P-set)
                // and may carry statements we still lack.
                let sender_device_id = harmony_account::device_id(&sender_device);
                if !self.device_is_valid(&sender, &sender_device) {
                    let is_account = is_account_frame(&plaintext);
                    if !is_account {
                        step.events.push(EngineEvent::Dropped {
                            space: space.clone(),
                            reason: format!("frame from a revoked device of {sender:?}"),
                        });
                        return Ok(());
                    }
                }
                // A frame of the previous epoch (docs/sync-model.md D1) from an
                // account banned since: the ban is meant to silence it at once.
                if self.banned_since(space, &sender, epoch) {
                    step.events.push(EngineEvent::Dropped {
                        space: space.clone(),
                        reason: format!("previous-epoch frame from banned {sender:?}"),
                    });
                    return Ok(());
                }
                // Route by payload. An envelope kind this build does not know (a
                // newer peer's feature) decodes to `None`: skip it with one Warning.
                // The receive ratchet already advanced and was persisted above. A
                // malformed body for a known kind, or a bad version byte, bubbles.
                // A chat message is rebuilt with its author = the MLS sender, its
                // space = this group and its id computed from the received bytes,
                // so author binding, space binding and content addressing hold by
                // construction.
                let origin = FrameOrigin {
                    space,
                    sender: &sender,
                };
                let (payload, seq) = match decode_numbered(&plaintext, origin)? {
                    Some(decoded) => decoded,
                    None => {
                        step.events.push(EngineEvent::Warning(format!(
                            "skipped unsupported app-payload kind from {sender:?}"
                        )));
                        return Ok(());
                    }
                };
                // A numbered op (docs/sync-model.md D4): we hold it now, whatever
                // the checks below make of it, so our acknowledgement says so and a
                // gap in its author's numbering shows.
                let op = seq.map(|n| OpRef {
                    device: sender_device_id,
                    seq: n.seq,
                });
                if let (Some(number), AppPayload::Chat(message)) = (seq, &payload) {
                    // Its link (rule R16), authenticated by MLS: it lets us check
                    // the device's earlier ops when any member serves them, and
                    // serve this one in turn.
                    self.record_op_link(space, sender_device_id, number, message, epoch)?;
                    self.note_op_received(space, sender_device_id, number.seq, now_ms, step)?;
                }
                // An op we already hold, arriving again: a resend of an op whose
                // author did not see our acknowledgement yet, a live copy of an op
                // a newcomer bundle brought, or a direct conversation's request
                // item, which comes inside the request and again over the group
                // after the accept with no number to tell (Alex 2026-12-29: each
                // copy bumped the unread badge). Nothing more to do with it.
                if let AppPayload::Chat(message) = &payload {
                    if self.store.get(space, &message.id)?.is_some() {
                        return Ok(());
                    }
                }
                match payload {
                    AppPayload::Chat(message) => {
                        // Already past its auto-deletion window on arrival (a live
                        // frame whose lifetime elapsed before it reached us, or a
                        // catch-up replay of an expired message): never log, surface,
                        // or relay it onward. The sender ratchet already advanced above.
                        if message.is_expired(now_ms) {
                            return Ok(());
                        }
                        // Stamped past the cap of the epoch it was SENT in (`epoch`:
                        // our current one, or the previous one whose keys we still
                        // keep, D1): never stored and never observed, so it cannot
                        // pin our clock. The cap depends only on that epoch, never
                        // on ours, so every member drops the same ops (F8, L1).
                        if message.time.logical > logical_cap(epoch) {
                            step.events.push(EngineEvent::Dropped {
                                space: space.clone(),
                                reason: format!(
                                    "op from {sender:?} stamped past the largest Lamport time"
                                ),
                            });
                            return Ok(());
                        }
                        // A post (or an edit of one) whose author already deleted it
                        // arrived after the delete (catch-up reorders): never log or
                        // surface it, so erasure holds in either arrival order.
                        if self.already_deleted(space, &message)? {
                            self.observe_clock(space, message.time.logical);
                            return Ok(());
                        }
                        // An op its author was not permitted to send, judged by the
                        // roles of the epoch it was SENT in (this one, or the
                        // previous one whose keys we still keep, D1): never log or
                        // surface it. Every member holds the same role table for
                        // that epoch, so every member drops the same ops whichever
                        // side of a roles commit the op arrives on.
                        if !self.permitted_at(space, &sender, &message.content, epoch) {
                            self.observe_clock(space, message.time.logical);
                            step.events.push(EngineEvent::Warning(format!(
                                "dropped an op {sender:?} was not permitted to send"
                            )));
                            return Ok(());
                        }
                        // An op of the previous epoch from someone kicked or
                        // demoted since: the change takes effect at once (L13).
                        if !self.still_permitted(space, &sender, &message.content, epoch) {
                            self.observe_clock(space, message.time.logical);
                            step.events.push(EngineEvent::Dropped {
                                space: space.clone(),
                                reason: format!("previous-epoch op {sender:?} may no longer send"),
                            });
                            return Ok(());
                        }
                        self.store.append(message.clone())?;
                        self.relay
                            .observe(space, now_ms, FrameTag::app(epoch, op), mls);
                        self.observe_clock(space, message.time.logical);
                        // A FRESH message is itself a liveness signal: mark its
                        // sender online (so a chatty member never needs an explicit
                        // beat). A redelivered/catch-up message older than the recency
                        // window does NOT — its sender may be long gone. Captured
                        // before the message is moved into the event.
                        let recent =
                            now_ms.saturating_sub(message.time.wall_clock_ms) <= RECENT_MESSAGE_MS;
                        let stamp = message.time.wall_clock_ms;
                        // A delete-for-everyone erases its target (and the author's
                        // edits of it) from our log, but only when the delete's
                        // author wrote the target: `sender` is MLS-authenticated, so
                        // nobody can erase someone else's message.
                        let erase = match &message.content {
                            Content::Delete { target } => self
                                .store
                                .get(space, target)?
                                .filter(|t| t.author == sender && t.content.is_chat_line()),
                            // A moderator's removal (permitted, checked above)
                            // erases anyone's post.
                            Content::Moderate { target, author } => self
                                .store
                                .get(space, target)?
                                .filter(|t| t.content.is_chat_line() && t.author == *author),
                            _ => None,
                        };
                        let left = matches!(message.content, Content::Leave);
                        step.events.push(EngineEvent::MessageReceived(message));
                        if left {
                            self.on_leave_op(space, &sender, now_ms, step)?;
                        }
                        if let Some(target) = erase {
                            self.erase_deleted(space, &target, step)?;
                        }
                        if recent {
                            self.apply_presence(
                                space,
                                &sender,
                                sender_device_id,
                                true,
                                stamp,
                                now_ms,
                                step,
                            );
                        }
                    }
                    // Profile and account announces are relay-buffered like chat,
                    // so a newcomer who missed a member's re-announce live (it goes
                    // out when the member sees the add commit, before the newcomer is
                    // on the topic) can pull it from whichever member it asks.
                    AppPayload::Profile(record) => {
                        self.handle_profile_record(space, record, &sender, step)?;
                        self.relay
                            .observe(space, now_ms, FrameTag::app(epoch, None), mls);
                    }
                    AppPayload::Account(announce) => {
                        self.handle_account_announce(space, &announce.record, step)?;
                        self.relay
                            .observe(space, now_ms, FrameTag::app(epoch, None), mls);
                    }
                }
            }
            LiveAction::StaleCommit => {
                self.consider_fork(space, mls, now_ms, step)?;
            }
            LiveAction::Applied { committer } => {
                // `mls` IS the applied commit's wire bytes. Shared with the passive
                // settle resolve (see [`Self::apply_foreign_commit_effects`]).
                self.apply_foreign_commit_effects(space, committer, mls, now_ms, step)?;
            }
            LiveAction::Won {
                commit_bytes,
                welcome,
                welcome_route,
                invitee,
                intent,
            } => {
                // Our own commit won; buffer OUR commit bytes (not the loser's
                // incoming frame) as the epoch-advancing frame.
                self.record_fork_point(
                    space,
                    &commit_bytes,
                    self.me.clone(),
                    Some(intent),
                    now_ms,
                )?;
                self.observe_commit(space, now_ms, commit_bytes)?;
                self.persist_group(space)?;
                // Epoch advanced (our commit won): re-key the call plane.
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
                // Our add finalized: re-announce so the new member learns us
                // (deduped — only fires when the roster actually grew).
                self.maybe_announce(space, now_ms, step)?;
                // The epoch advanced: flush any sends held back while pending.
                self.flush_pending_sends(space, now_ms, step)?;
            }
            LiveAction::OwnCommitConfirmed => {
                // The network applied the commit we staged before a restart (a peer
                // buffered it and replayed it to us): it is canonical, so finalize it
                // now rather than waiting out the settle window.
                self.finalize_pending(space, now_ms, step)?;
            }
            LiveAction::Lost { committer, intent } => {
                if self.removed_us(space, &committer, step)? {
                    return Ok(());
                }
                // `mls` IS the winning foreign commit (crypto returns the inbound
                // frame verbatim as foreign_commit); buffer it to serve onward.
                self.record_fork_point(space, &mls, committer.clone(), None, now_ms)?;
                self.observe_commit(space, now_ms, mls)?;
                self.persist_group(space)?;
                // Epoch advanced (to the winner, though our commit lost): re-key the
                // call plane so we hold the new epoch's base_key + KIDs too.
                self.epoch_advanced(space, step)?;
                step.events.push(EngineEvent::CommitRejected {
                    space: space.clone(),
                    intent,
                });
                // Our commit lost, but the epoch still advanced (to the winner): flush
                // any sends held back while it was pending, at the new epoch. The
                // engine does not auto-re-originate the rolled-back INTENT, but our
                // queued chat sends are not the intent and must not be stranded.
                self.flush_pending_sends(space, now_ms, step)?;
            }
        }
        Ok(())
    }
}

/// Whether a frame handed to [`Engine::process_live`] arrived in REAL TIME or as
/// part of a [`RelayMsg::CatchUpBatch`] replay. HIGH-1: only a `Live` foreign commit
/// for our CURRENT epoch is BUFFERED for the passive settle window; a `CatchUp` batch
/// carries already-RESOLVED winners in seq order and MUST apply immediately (buffering
/// would strand the replay — the next replayed frame is encrypted to the post-commit
/// epoch).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FrameSource {
    /// A real-time gossip frame ([`InboundFrame::Live`]).
    Live,
    /// A frame replayed from a store-and-forward catch-up batch.
    CatchUp,
    /// A frame read from the space's depot (`Engine::apply_depot_frames`). Like
    /// `CatchUp` it is applied at once (the depot path picks an epoch's winning
    /// commit itself). A reader never fetches its own files; the runner hands our
    /// own commit back only while the folder sequences commits (D2), and the
    /// depot path applies it only as the epoch's winner, so it finalizes then.
    Depot,
}

/// Phase-1 outcome of [`Engine::process_live`]: an owned summary computed under
/// the space borrow, applied (store/relay/events) in phase 2 with no borrow.
pub(super) enum LiveAction {
    Nothing,
    /// The frame's cleartext epoch is ahead of ours: we missed a commit.
    Behind {
        target_epoch: u64,
    },
    App {
        plaintext: Vec<u8>,
        sender: IdentityId,
        sender_device: SignatureKey,
        /// The epoch the frame was sent in (ours, or the previous one, D1).
        epoch: u64,
    },
    Applied {
        committer: IdentityId,
    },
    Won {
        commit_bytes: Vec<u8>,
        /// What our winning commit was for (kept with its fork point, R18).
        intent: CommitIntent,
        welcome: Option<Vec<u8>>,
        welcome_route: Option<PeerHint>,
        invitee: Option<SignatureKey>,
    },
    /// Catch-up replayed back OUR OWN commit — byte-identical to the one we hold
    /// staged. A peer buffered it, i.e. applied it: finalize it now (DEFERRED.md #6c).
    OwnCommitConfirmed,
    Lost {
        committer: IdentityId,
        intent: CommitIntent,
    },
    /// A commit for an epoch we already left (rule R18).
    StaleCommit,
}
