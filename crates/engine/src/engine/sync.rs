//! Sync state and catch-up: behind detection, the syncing flag, deferred sends, and
//! serving/applying store-and-forward batches.

use super::*;

impl<S: EngineStore> Engine<S> {
    /// Whether we are BEHIND on `space`: the highest epoch we have witnessed on an
    /// inbound frame exceeds our current group epoch (a peer committed and we have not
    /// caught up). DERIVED from [`Self::witnessed_epoch`] vs the live group epoch, so it
    /// self-clears the moment an applied commit closes the gap. `false` for a space we
    /// are not an active member of, or one we have never seen a future-epoch frame on.
    ///
    /// SECURITY (engine-1): the witnessed value comes from UNAUTHENTICATED cleartext
    /// framing, so we trust it as a behind-signal ONLY within [`EPOCH_BEHIND_LOOKAHEAD`]
    /// of our current epoch. A value beyond that is crafted/unreachable (no authenticated
    /// commit can reach it under the single-concurrent-commit invariant) and is IGNORED
    /// — it can neither defer our sends nor pin the syncing UI. (The fold in
    /// `process_live` already refuses to store an out-of-window value, so this upper
    /// bound is belt-and-suspenders; kept so a forged value can never wedge us even if a
    /// future fold path changes.)
    pub(super) fn is_behind(&self, space: &SpaceId) -> bool {
        match (self.witnessed_epoch.get(space), self.epoch(space)) {
            (Some(&witnessed), Some(current)) => {
                witnessed > current && witnessed <= current.saturating_add(EPOCH_BEHIND_LOOKAHEAD)
            }
            _ => false,
        }
    }

    /// Whether a PASSIVE same-epoch foreign-commit settle buffer is OPEN for `space`
    /// (HIGH-1, L1/Nit-2): a foreign commit for our CURRENT epoch is buffered and not yet
    /// resolved. While open we are mid-resolution at epoch E and the committers may have
    /// already advanced to E+1, so a send issued now would be encrypted at E and DROPPED
    /// by them — it must DEFER (like a pending commit / being behind), and the space
    /// counts as syncing. A STALE buffer (from an epoch we already advanced past, awaiting
    /// the next tick's discard) does NOT count: its epoch ≠ our current epoch. Always
    /// clears within ≤ one passive window (the resolve/discard `take`s it), so this can
    /// never defer a send permanently.
    pub(super) fn settling_foreign(&self, space: &SpaceId) -> bool {
        matches!(
            self.spaces.get(space),
            Some(SpaceEntry::Active(a))
                if matches!(&a.foreign_settle, Some(s) if s.epoch == a.group.epoch())
        )
    }

    /// Whether `space`'s epoch is IN FLUX: our own commit is pending, we are behind, OR
    /// a passive same-epoch foreign-commit settle buffer is open (HIGH-1). A send issued
    /// while syncing is DEFERRED ([`Self::dispatch_send`]) and the composer shows a
    /// non-blocking indicator (the flip-only [`EngineEvent::SyncStateChanged`]).
    pub fn is_syncing(&self, space: &SpaceId) -> bool {
        self.has_pending_commit(space) || self.is_behind(space) || self.settling_foreign(space)
    }

    /// Emit [`EngineEvent::SyncStateChanged`] for `space` ONLY when [`Self::is_syncing`]
    /// has FLIPPED since the last value we emitted (tracked in [`Self::sync_emitted`]).
    /// Flip-only, like `SpeakingChanged`: never per frame, never twice for the same
    /// state, nothing in steady state. Called wherever the syncing inputs change (a
    /// commit enters/leaves pending, an epoch advances, or we cross into/out of behind).
    pub(super) fn emit_sync_if_changed(&mut self, space: &SpaceId, step: &mut EngineStep) {
        let syncing = self.is_syncing(space);
        let own_change = syncing && self.is_own_change_only(space);
        let now = (syncing, own_change);
        let prev = self
            .sync_emitted
            .get(space)
            .copied()
            .unwrap_or((false, false));
        if now != prev {
            self.sync_emitted.insert(space.clone(), now);
            step.events.push(EngineEvent::SyncStateChanged {
                space: space.clone(),
                syncing,
                own_change,
            });
        }
    }

    /// Whether the ONLY reason `space` is in flux is our own pending commit (a
    /// setting, role, invite or member change we made, waiting out the settle
    /// window), not that we are behind or settling someone else's commit. The app
    /// words the two differently: "Applying a change" versus "Catching up".
    fn is_own_change_only(&self, space: &SpaceId) -> bool {
        self.has_pending_commit(space) && !self.is_behind(space) && !self.settling_foreign(space)
    }

    /// Ask the space for everything we have not applied (e.g. on reconnect).
    /// Emits a single relay-control [`Outbound`] carrying our per-responder
    /// cursors; the runner broadcasts it or sends it point-to-point.
    pub fn request_catch_up(&self, space: &SpaceId) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        self.push_catch_up_request(space, &mut step)?;
        Ok(step)
    }

    /// Encrypt `message` at the space's CURRENT epoch and emit the live
    /// [`Outbound`] (tagged with its id so the runner reports the send outcome) —
    /// UNLESS a local commit is in flight, in which case the message is QUEUED to be
    /// flushed (re-encrypted) once that commit finalizes/resolves and the epoch
    /// advances.
    ///
    /// Why defer: an app frame is encrypted to a specific epoch. If we encrypt at
    /// epoch E while our own add/remove/update commit is pending, a peer that
    /// applies the commit first jumps to E+1 and DROPS our E-frame as stale — the
    /// message is silently eaten, yet our overlay neighbour count made it look sent.
    /// Deferring until the epoch settles (then sending at E+1, the epoch every peer —
    /// including a just-added member — converges to) closes that window. This does
    /// NOT touch the store or emit a local echo; the caller already did.
    pub(super) fn dispatch_send(
        &mut self,
        space: &SpaceId,
        message: Message,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Defer if our OWN commit is in flight OR we are BEHIND (a peer committed and we
        // have not caught up). Either way encrypting now targets a soon-superseded epoch
        // that ahead peers DROP; queue instead and the epoch-advance sites flush at the
        // converged epoch. `is_behind` is DERIVED, so once an applied commit closes the
        // gap the SAME flush re-runs this and the send goes out (still-behind => re-queue,
        // self-correcting across a multi-epoch gap).
        // Also defer while a PASSIVE same-epoch settle buffer is open (HIGH-1, L1): we
        // are mid-resolution at epoch E while the committers may already be at E+1, so a
        // frame encrypted at E would be dropped by them; the resolve's
        // `flush_pending_sends` re-encrypts the queue at the converged epoch.
        let defer = matches!(
            self.spaces.get(space),
            Some(SpaceEntry::Active(a)) if a.pending.is_some()
        ) || self.is_behind(space)
            || self.settling_foreign(space);
        if defer {
            self.queue_send(space, message, now_ms)?;
            return Ok(());
        }
        // Stamped past this epoch's cap (L1): someone pinned the space's clock at
        // the cap, and every member would drop the op now. Wait for the next
        // epoch, which raises the cap, and make one: a self-update (if a commit
        // races it, the tie-break picks one and either advances the epoch). The
        // flush at the epoch advance re-runs this send under the new cap.
        if message.time.logical > self.current_logical_cap(space) {
            self.queue_send(space, message, now_ms)?;
            match self.self_update(space, now_ms) {
                Ok(update) => step.append(update),
                // The send stays queued; the next epoch advance flushes it.
                Err(e) => step.events.push(EngineEvent::Warning(format!(
                    "a message waits for the next epoch (its clock reached the cap), \
                     and the self-update to start one failed: {e}"
                ))),
            }
            return Ok(());
        }

        // A queued send goes out at a LATER epoch than it was checked in, and the
        // roles may have changed meanwhile. Receivers judge it by the epoch it is
        // encrypted in, so re-check here: if we may no longer send it, take our local
        // echo back instead of broadcasting an op every other member would drop.
        if !self.permitted(space, &self.me, &message.content) {
            self.store.remove(space, &message.id)?;
            step.events.push(EngineEvent::MessageDeleted {
                space: space.clone(),
                message: message.id.clone(),
            });
            step.events.push(EngineEvent::Warning(
                "a queued message was dropped: you no longer have permission to send it".into(),
            ));
            return Ok(());
        }
        let origin = message.id.clone();
        let epoch = self
            .epoch(space)
            .ok_or_else(|| EngineError::NotJoined(space.clone()))?;
        // Number the op on our device (docs/sync-model.md D4), keeping its number
        // when this is a resend. A direct conversation has no acknowledgements to
        // read the numbers from, so its ops go out unnumbered.
        // Each numbered op also links to our previous one (rule R16), so a member
        // that missed it can take it from any other member's copy.
        let number = if self.direct.contains_key(space) {
            None
        } else {
            let seq = self.assign_op_seq(space, &origin, epoch, now_ms)?;
            Some(self.link_own_op(space, seq, &message)?)
        };
        let plaintext = encode_numbered(&AppPayload::Chat(message), number)?;
        let mls = {
            let active = match self.spaces.get_mut(space) {
                Some(SpaceEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(space.clone())),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Buffer so we can serve this frame to catch-up peers.
        let op = number.map(|n| OpRef {
            device: self.device_id(),
            seq: n.seq,
        });
        self.relay
            .observe(space, now_ms, FrameTag::app(epoch, op), mls.clone());
        // `encrypt_app` advanced our MLS sender ratchet. Persist it NOW: only
        // commits persisted before, so a restart would rewind the ratchet and the
        // next send would reuse an already-consumed generation (SecretReuseError on
        // every receiver). See `persist_group`.
        self.persist_group(space)?;
        step.push(Outbound {
            space: space.clone(),
            frame: frame_live(&mls),
            origin: Some(origin),
            conversation: None,
        });
        Ok(())
    }

    /// Hold `message` back until the epoch settles ([`Self::dispatch_send`]).
    ///
    /// The queue is memory only, but the op is NUMBERED now, durably (D4): a
    /// restart before the flush loses the queue, yet the op stays in our sent
    /// record, so the first acknowledgement that lacks it makes us send it again
    /// ([`Self::review_sent`]). Its link (rule R16) is made now too, so our ops
    /// stay chained in number order whenever each one is finally encrypted. An op
    /// already queued (a resend fired while it waits) is not queued twice.
    fn queue_send(
        &mut self,
        space: &SpaceId,
        message: Message,
        now_ms: u64,
    ) -> Result<(), EngineError> {
        if !self.direct.contains_key(space) {
            let epoch = self
                .epoch(space)
                .ok_or_else(|| EngineError::NotJoined(space.clone()))?;
            let seq = self.assign_op_seq(space, &message.id, epoch, now_ms)?;
            self.link_own_op(space, seq, &message)?;
        }
        let queue = self.pending_sends.entry(space.clone()).or_default();
        if !queue.iter().any(|m| m.id == message.id) {
            queue.push(message);
        }
        Ok(())
    }

    /// Flush every message queued for `space` while a commit was pending,
    /// re-encrypting each at the space's NOW-CURRENT (post-merge) epoch. Called
    /// from every epoch-advancing path (commit finalize / conflict win/loss / a
    /// foreign commit applied). A no-op if nothing was queued. The messages are
    /// already in the log (local-echoed at send time); this only puts them on the
    /// wire, now at an epoch peers can decrypt.
    pub(super) fn flush_pending_sends(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if let Some(queued) = self.pending_sends.remove(space) {
            for message in queued {
                // `pending` is now None (the commit just merged), so this takes the
                // live-send path and encrypts at the new epoch.
                self.dispatch_send(space, message, now_ms, step)?;
            }
        }
        Ok(())
    }

    /// Whether to (re)flag a behind-detected gap for `space`, rate-limiting so a
    /// burst of future-epoch frames does not spam catch-up. Returns `true` (and
    /// records the decision) when the gap is NEW/larger than one we already flagged,
    /// or when [`BEHIND_REQUEST_COOLDOWN_MS`] has elapsed since the last flag for
    /// this space; `false` otherwise. The mark is cleared on forward progress
    /// (see [`Self::process_live`]), so a fresh strand re-flags immediately.
    pub(super) fn should_flag_behind(
        &mut self,
        space: &SpaceId,
        target_epoch: u64,
        now_ms: u64,
    ) -> bool {
        match self.behind.get_mut(space) {
            Some(mark) => {
                let escalated = target_epoch > mark.target_epoch;
                let cooled =
                    now_ms.saturating_sub(mark.last_request_ms) >= BEHIND_REQUEST_COOLDOWN_MS;
                if escalated || cooled {
                    mark.target_epoch = mark.target_epoch.max(target_epoch);
                    mark.last_request_ms = now_ms;
                    true
                } else {
                    false
                }
            }
            None => {
                self.behind.insert(
                    space.clone(),
                    BehindMark {
                        target_epoch,
                        last_request_ms: now_ms,
                    },
                );
                true
            }
        }
    }

    /// Answer a catch-up request that arrived over the DIRECT space (the runner's
    /// point-to-point carrier). `frame` is the relay-framed request; returns the
    /// relay-framed batch to send BACK to the requester, sized to
    /// [`EngineConfig::catch_up_direct_budget`], or `None` when there is nothing to
    /// send (relaying disabled, or the requester is current).
    pub fn answer_catch_up(
        &self,
        space: &SpaceId,
        frame: &[u8],
    ) -> Result<Option<Vec<u8>>, EngineError> {
        let msg = match decode_frame(frame)? {
            InboundFrame::Relay(msg @ RelayMsg::CatchUpRequest { .. }) => msg,
            _ => return Err(EngineError::UnexpectedFrame("catch-up request")),
        };
        self.serve_catch_up(space, &msg, self.config.catch_up_direct_budget)
    }

    /// Apply a catch-up batch that arrived over the DIRECT space. Replays its
    /// frames in order exactly like [`Self::handle_inbound`] would, and returns a
    /// follow-up request for the same peer when it has more (see
    /// [`CatchUpApplied::follow_up`]).
    ///
    /// The engine cannot tell who sent `frame`: the CALLER must only pass a batch
    /// from a peer it asked (trust-model F1). A forged batch cannot inject content
    /// (MLS authenticates every frame) and can only move the cursor of the
    /// responder run it names, but a caller that applies batches from anyone lets
    /// anyone force replay work.
    pub fn apply_catch_up(
        &mut self,
        space: &SpaceId,
        frame: &[u8],
        now_ms: u64,
    ) -> Result<CatchUpApplied, EngineError> {
        // A batch replays many frames (each a log append + ratchet snapshot) and
        // persists the cursor: coalesce them all into ONE durable sync, exactly as
        // `handle_inbound` does for a gossip-carried batch.
        self.batched(|engine| engine.apply_catch_up_unbatched(space, frame, now_ms))
    }

    pub(super) fn apply_catch_up_unbatched(
        &mut self,
        space: &SpaceId,
        frame: &[u8],
        now_ms: u64,
    ) -> Result<CatchUpApplied, EngineError> {
        let msg = match decode_frame(frame)? {
            InboundFrame::Relay(msg @ RelayMsg::CatchUpBatch { .. }) => msg,
            _ => return Err(EngineError::UnexpectedFrame("catch-up batch")),
        };
        let mut step = EngineStep::default();
        let more = self.replay_catch_up(space, msg, now_ms, &mut step)?;
        let follow_up = if more {
            Some(frame_relay(&self.relay.make_catch_up_request(space))?)
        } else {
            None
        };
        // Replayed commits may have caught us up (flip-only, as in handle_inbound).
        self.emit_sync_if_changed(space, &mut step);
        Ok(CatchUpApplied { step, follow_up })
    }

    /// Refuse a relay message that names a different space than the one it
    /// arrived on: serving it would leak one space's buffer onto another's
    /// carrier, and applying it would move one space's cursor while replaying
    /// its frames against another space's group.
    pub(super) fn check_relay_space(carrier: &SpaceId, msg: &RelayMsg) -> Result<(), EngineError> {
        let named = match msg {
            RelayMsg::CatchUpRequest { space, .. } | RelayMsg::CatchUpBatch { space, .. } => space,
        };
        if named == carrier {
            Ok(())
        } else {
            Err(EngineError::CatchUpSpaceMismatch {
                carrier: carrier.clone(),
                named: named.clone(),
            })
        }
    }

    /// Serve `req` from our buffer under `budget` bytes, returning the framed batch.
    pub(super) fn serve_catch_up(
        &self,
        space: &SpaceId,
        req: &RelayMsg,
        budget: usize,
    ) -> Result<Option<Vec<u8>>, EngineError> {
        Self::check_relay_space(space, req)?;
        match self.relay.handle_request(req, budget)? {
            Some(batch) => Ok(Some(frame_relay(&batch)?)),
            None => Ok(None),
        }
    }

    /// Replay a catch-up batch's new frames IN SEQ ORDER through the SAME live
    /// handling (so a replayed commit advances the epoch BEFORE the app frame
    /// encrypted to it), persist the cursor if it moved, and report whether to
    /// ask the responder for more.
    pub(super) fn replay_catch_up(
        &mut self,
        space: &SpaceId,
        batch: RelayMsg,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<bool, EngineError> {
        Self::check_relay_space(space, &batch)?;
        let applied = self.relay.apply_batch(batch)?;
        for mls in applied.frames {
            self.process_live(space, mls, FrameSource::CatchUp, now_ms, step)?;
        }
        for envelope in applied.direct {
            self.process_direct_envelope(space, &envelope, now_ms, step)?;
        }
        if applied.cursors_changed {
            self.relay.persist_cursors(space, &mut self.store)?;
        }
        Ok(applied.ask_more)
    }

    pub(super) fn push_catch_up_request(
        &self,
        space: &SpaceId,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let req = self.relay.make_catch_up_request(space);
        step.push(Outbound::broadcast(space.clone(), frame_relay(&req)?));
        Ok(())
    }
}
