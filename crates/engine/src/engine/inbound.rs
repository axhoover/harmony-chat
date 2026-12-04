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
        channel: &ChannelId,
        sender_hint: &IdentityId,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.handle_inbound_unbatched(channel, sender_hint, bytes, now_ms))
    }

    /// The body of [`Self::handle_inbound`], run inside its store write batch.
    pub(super) fn handle_inbound_unbatched(
        &mut self,
        channel: &ChannelId,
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
                self.process_live(channel, mls, FrameSource::Live, now_ms, &mut step)?;
            }
            InboundFrame::Relay(msg) => match msg {
                RelayMsg::CatchUpRequest { .. } => {
                    // Answer with the oldest window the requester is missing, sized
                    // to ONE gossip message, broadcast back on the channel. Nothing
                    // to send (opted out, or the requester is current) sends nothing.
                    let budget = self.config.catch_up_gossip_budget;
                    if let Some(batch) = self.serve_catch_up(channel, &msg, budget)? {
                        step.outbound
                            .push(Outbound::broadcast(channel.clone(), batch));
                    }
                }
                RelayMsg::CatchUpBatch { .. } => {
                    // Replay, then ask again if the responder has more (a request
                    // broadcast reaches it the same way its batch reached us).
                    if self.replay_catch_up(channel, msg, now_ms, &mut step)? {
                        self.push_catch_up_request(channel, &mut step)?;
                    }
                }
            },
        }
        // Inbound processing may have flipped the syncing state (we crossed into
        // behind on a future-epoch frame, or an applied/replayed commit caught us up).
        // Flip-only: emits at most once, nothing if the net state is unchanged.
        self.emit_sync_if_changed(channel, &mut step);
        Ok(step)
    }

    /// Explicit, host-driven tick (NO timer): finalize uncontested pending commits
    /// past the settle window, resolve any passive same-epoch foreign-commit settle
    /// buffers past the passive window (HIGH-1), then prune the relay buffer.
    pub fn tick(&mut self, now_ms: u64) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.tick_unbatched(now_ms))
    }

    /// The body of [`Self::tick`], run inside its store write batch.
    pub(super) fn tick_unbatched(&mut self, now_ms: u64) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        // Re-arm commits revived from disk at restart (DEFERRED.md #6c): restart the
        // settle window from now (we could not hear a competitor while down) and
        // re-broadcast, so peers still at the base epoch see it; a peer that already
        // applied it ignores the stale copy. Done once, on the first tick.
        for (channel, entry) in self.channels.iter_mut() {
            if let ChannelEntry::Active(a) = entry {
                if let Some(p) = a.pending.as_mut().filter(|p| p.revived) {
                    p.revived = false;
                    p.issued_at_ms = now_ms;
                    step.outbound.push(Outbound::broadcast(
                        channel.clone(),
                        frame_live(&p.commit_bytes),
                    ));
                }
            }
        }
        let settle = self.config.settle_window_ms;
        let ready: Vec<ChannelId> = self
            .channels
            .iter()
            .filter_map(|(channel, entry)| match entry {
                ChannelEntry::Active(a) => a.pending.as_ref().and_then(|p| {
                    (now_ms.saturating_sub(p.issued_at_ms) >= settle).then(|| channel.clone())
                }),
                ChannelEntry::Joining(_) => None,
            })
            .collect();
        for channel in ready {
            self.finalize_pending(&channel, now_ms, &mut step)?;
        }
        // Resolve every PASSIVE same-epoch foreign-commit settle buffer whose window
        // has elapsed (HIGH-1): apply only the BLAKE3 min-hash AUTHENTIC winner so we
        // converge with the committers even if the loser was delivered first. Disjoint
        // from the finalize sweep above (that handles OUR own pending commit).
        let passive_window = self.config.passive_settle_window_ms;
        let settle_ready: Vec<ChannelId> = self
            .channels
            .iter()
            .filter_map(|(channel, entry)| match entry {
                ChannelEntry::Active(a) => a.foreign_settle.as_ref().and_then(|s| {
                    (now_ms.saturating_sub(s.opened_at_ms) >= passive_window)
                        .then(|| channel.clone())
                }),
                ChannelEntry::Joining(_) => None,
            })
            .collect();
        for channel in settle_ready {
            self.resolve_passive_settle(&channel, now_ms, &mut step)?;
        }
        // Hand the relay the CURRENT roster of every active channel so commit
        // retention can hold a commit until EVERY member (even one that joined but
        // never originated) has acked past it — only the TTL reaps a vanished
        // member. The roster crosses as plain IdentityIds; the relay never parses
        // MLS. App-frame retention stays best-effort and ignores the roster.
        let rosters: HashMap<ChannelId, Vec<IdentityId>> = self
            .channels
            .iter()
            .filter_map(|(channel, entry)| match entry {
                ChannelEntry::Active(a) => Some((channel.clone(), a.group.members())),
                ChannelEntry::Joining(_) => None,
            })
            .collect();
        self.relay.prune(now_ms, &rosters);

        // Sweep stale presence: a member whose last beat aged past the freshness
        // window flips offline (a silent death with no goodbye). Collect first so we
        // do not hold a borrow of `self.presence` while pushing events.
        let mut stale: Vec<(ChannelId, IdentityId)> = Vec::new();
        for (channel, members) in &self.presence {
            for (identity, state) in members {
                if state.online && now_ms.saturating_sub(state.last_seen_ms) > PRESENCE_STALE_MS {
                    stale.push((channel.clone(), identity.clone()));
                }
            }
        }
        for (channel, identity) in stale {
            if let Some(state) = self
                .presence
                .get_mut(&channel)
                .and_then(|m| m.get_mut(&identity))
            {
                state.online = false;
            }
            step.events.push(EngineEvent::PresenceChanged {
                channel,
                identity,
                online: false,
            });
        }

        // Sweep auto-deleted (expired) messages from the durable log, throttled so
        // we do not scan every tick. Each removed message surfaces as a
        // `MessageDeleted` so the UI drops it from the feed. This deletes OUR copy
        // (and every peer runs the same sweep over its own copy); there is no
        // retraction protocol — expiry converges because every peer holds the same
        // author-stamped lifetime.
        if now_ms.saturating_sub(self.last_expiry_sweep_ms) >= EXPIRY_SWEEP_INTERVAL_MS {
            self.last_expiry_sweep_ms = now_ms;
            for (channel, message) in self.store.delete_expired(now_ms)? {
                step.events
                    .push(EngineEvent::MessageDeleted { channel, message });
            }
        }

        // Drive each active channel's media-plane timers: release voice frames whose
        // jitter playout instant has arrived (and declare due losses), and GC stale
        // partial frames. The resulting MediaFrame/MediaLoss events drain onto the
        // step; timeouts never produce outbound datagrams. `handle_timeout` is
        // infallible in practice — a surprise error degrades to a Warning, never a
        // failed tick.
        for (channel, entry) in self.channels.iter_mut() {
            if let ChannelEntry::Active(a) = entry {
                if let Err(e) = a.call_keys.media.handle_timeout(now_ms) {
                    step.events.push(EngineEvent::Warning(format!(
                        "media timeout failed for channel {channel:?}: {e}"
                    )));
                    continue;
                }
                drain_media(channel, &mut a.call_keys, &mut step);
            }
        }
        // Identity v2: remove leaves of devices their account revoked (the
        // designated member does it, one commit per channel at a time).
        for channel in self.active_channels() {
            self.remove_revoked_leaves(&channel, now_ms, &mut step)?;
        }
        Ok(step)
    }

    // === Internals ===

    /// Process one decoded LIVE (MLS) frame: an application message or a handshake
    /// commit (possibly a conflicting one). Split into two phases so the crypto
    /// borrow of `self.channels` is released before touching `self.store` /
    /// `self.relay`.
    pub(super) fn process_live(
        &mut self,
        channel: &ChannelId,
        mls: Vec<u8>,
        source: FrameSource,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Phase 1 — drive crypto (and, on a conflict, the resolver) under the
        // channel borrow; reduce the outcome to an owned `LiveAction`. Also surface the
        // frame's cleartext epoch (if readable) so phase 2 can advance `witnessed_epoch`.
        let (action, witnessed) = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                // Mid-join: we are subscribed to the gossip topic but not yet an MLS
                // member, so live frames we cannot process are EXPECTED here. Drop
                // them silently — surfacing a Warning per frame is just noise during
                // the join window (the Welcome + catch-up bring us current).
                Some(ChannelEntry::Joining(_)) => return Ok(()),
                // Not joining at all: more surprising, but still non-fatal. Surface
                // it (the app logs Warning at debug).
                None => {
                    step.events.push(EngineEvent::Warning(format!(
                        "dropped a live frame for channel {channel:?} we have not joined"
                    )));
                    return Ok(());
                }
            };
            // Read the frame's CLEARTEXT framing (no decryption, no state change). If
            // its epoch is AHEAD of ours we missed a commit and are BEHIND: surface it
            // and trigger catch-up rather than dropping it as a generic undecryptable /
            // wrong-epoch frame. epoch == ours -> process normally; epoch < ours -> fall
            // through (genuinely stale; process_incoming classifies and ignores it). An
            // unreadable header (not a channel protocol message) also falls through to be
            // classified there.
            let local_epoch = active.group.epoch();
            let meta = frame_meta(&mls).ok();
            // SECURITY (engine-1): the cleartext epoch is UNAUTHENTICATED — no signature,
            // MAC, or membership check. The group-id check below is only a CHEAP SANITY
            // FILTER: it rejects a frame whose MLS group id is not this channel's (a
            // genuinely-misrouted or wrong-group frame) before `process_incoming` would
            // raise a wrong-group MLS error and abort a catch-up batch. It is NOT the
            // anti-poison defense — the channel id is PUBLIC, so anyone (member or not)
            // can stamp the correct group id alongside a forged `epoch = u64::MAX`. The
            // REAL defense against a crafted high cleartext epoch is the bounded
            // look-ahead ([`EPOCH_BEHIND_LOOKAHEAD`], applied in the fold below and in
            // `is_behind`): an out-of-window value never marks us behind, defers a send,
            // or pins the syncing UI.
            if let Some(meta) = meta.as_ref() {
                if meta.group_id.as_slice() != active.group.group_id() {
                    step.events.push(EngineEvent::Warning(format!(
                        "dropped a live frame on channel {channel:?} whose MLS group id \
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
                // genuinely very-behind peer (a long absence in an active channel) can be
                // many epochs back and MUST still be able to pull catch-up and recover.
                // Trusting this for the DEFER/UI signal is what the bound guards (in the
                // fold + `is_behind`); a crafted high epoch here only costs one
                // rate-limited catch-up request that finds nothing — never a wedge.
                Some(meta) if meta.epoch > local_epoch => LiveAction::Behind {
                    target_epoch: meta.epoch,
                },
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
                    }) => LiveAction::App {
                        plaintext,
                        sender,
                        sender_device,
                    },
                    Ok(Incoming::MembershipChanged { committer }) => {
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
                        let outcome = resolve_epoch(
                            &mut active.group,
                            local,
                            core::slice::from_ref(&foreign_commit),
                        )?;
                        match (outcome, pending) {
                            (Outcome::LocalWon, Some(p)) => LiveAction::Won {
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
                    // Stale / wrong-epoch commit with nothing pending: the deferred
                    // late-arrival boundary. Log and ignore; state is unchanged.
                    Err(CryptoError::CommitConflict) => {
                        step.events.push(EngineEvent::Warning(format!(
                            "ignored a stale / wrong-epoch commit on channel {channel:?}"
                        )));
                        LiveAction::Nothing
                    }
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
                            "skipped an undecryptable frame on channel {channel:?}"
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
                            "dropped a commit on channel {channel:?}: leaf identity \
                             binding violation (possible impersonation)"
                        )));
                        LiveAction::Nothing
                    }
                    // Our own commit, replayed back (DEFERRED.md #6c). If CATCH-UP served
                    // the very commit we hold staged, a peer buffered it, and peers buffer
                    // a commit only once they APPLIED it (the winner, never a loser or a
                    // still-settling competitor), so the network has it: finalize.
                    // Anything else (a live echo proves nothing; or we no longer hold it:
                    // a corrupt-store discard, a superseded attempt) is a benign skip;
                    // never abort a catch-up batch over it.
                    Err(CryptoError::OwnCommit) => {
                        if matches!(source, FrameSource::CatchUp)
                            && active
                                .pending
                                .as_ref()
                                .is_some_and(|p| p.commit_bytes == mls)
                        {
                            LiveAction::OwnCommitConfirmed
                        } else {
                            step.events.push(EngineEvent::Warning(format!(
                                "skipped our own commit replayed on channel {channel:?}: \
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

        // Phase 2 — apply effects (store / relay / clock / events) with no channel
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
            if let Some(current) = self.epoch(channel) {
                if witnessed > current
                    && witnessed <= current.saturating_add(EPOCH_BEHIND_LOOKAHEAD)
                {
                    let mark = self.witnessed_epoch.entry(channel.clone()).or_insert(0);
                    *mark = (*mark).max(witnessed);
                }
            }
        }
        // Any successful processing means we are no longer behind for THIS frame, so
        // clear the behind RATE-LIMIT mark; a later, higher gap re-arms it.
        if !matches!(action, LiveAction::Behind { .. } | LiveAction::Nothing) {
            self.behind.remove(channel);
        }
        match action {
            LiveAction::Nothing => {}
            LiveAction::Behind { target_epoch } => {
                // Surface the gap (the host/runner reacts by pulling catch-up over
                // the reliable direct channel). Idempotent / rate-limited: re-flag
                // only on a NEW (higher) gap or once the per-channel cooldown elapses,
                // so a burst of future-epoch frames does not spam catch-up.
                if self.should_flag_behind(channel, target_epoch, now_ms) {
                    step.events.push(EngineEvent::BehindDetected {
                        channel: channel.clone(),
                        target_epoch,
                    });
                }
            }
            LiveAction::App {
                plaintext,
                sender,
                sender_device,
            } => {
                // Decrypting this frame advanced our receive ratchet for `sender`.
                // Persist it so a restart does not rewind it and then have to
                // re-ratchet across the whole gap (which can exceed MLS's
                // out-of-order window after a long absence). Done before decode so a
                // malformed/forged payload still records the advance we already made.
                self.persist_group(channel)?;
                // Identity v2: MLS proved the frame came from this leaf, and the
                // leaf's credential was valid when it was seated. The account may
                // since have revoked that device (or retired it by a recovery
                // rotation): drop anything it sends from then on, until its leaf
                // is removed. An account record is exempt, because a revoked
                // device's own record cannot un-revoke it (the merge is a 2P-set)
                // and may carry statements we still lack.
                if !self.device_is_valid(&sender, &sender_device) {
                    let is_account =
                        matches!(decode_payload(&plaintext), Ok(Some(AppPayload::Account(_))));
                    if !is_account {
                        step.events.push(EngineEvent::Dropped {
                            channel: channel.clone(),
                            reason: format!("frame from a revoked device of {sender:?}"),
                        });
                        return Ok(());
                    }
                }
                // One app frame now carries an `AppPayload`; route by variant. A
                // V2 envelope whose KIND we don't understand (a newer peer's
                // feature) decodes to `None` — SKIP it gracefully with a single
                // Warning rather than dropping/erroring. The receive ratchet
                // already advanced + persisted above, so we stay in MLS sync; we
                // just don't store/relay this one frame. A typed decode error
                // (malformed body for a KNOWN kind, or an unparseable version
                // byte) still bubbles via `?`.
                let payload = match decode_payload(&plaintext)? {
                    Some(payload) => payload,
                    None => {
                        step.events.push(EngineEvent::Warning(format!(
                            "skipped unsupported app-payload kind from {sender:?}"
                        )));
                        return Ok(());
                    }
                };
                match payload {
                    AppPayload::Chat(message) => {
                        // Author binding: the self-declared author MUST equal the
                        // MLS-authenticated sender, else drop (don't store/buffer).
                        if message.author != sender {
                            step.events.push(EngineEvent::Dropped {
                                channel: channel.clone(),
                                reason: format!(
                                    "author {:?} != MLS-authenticated sender {:?}",
                                    message.author, sender
                                ),
                            });
                            return Ok(());
                        }
                        // Content-addressing integrity (Item A / engine-2): the wire id
                        // MUST equal blake3 over (author, channel, logical, content) —
                        // the same derivation `message_id` runs on SEND. The store key is
                        // (channel, logical, id) with first-writer-wins append, so a
                        // FORGED id lets a member CENSOR-AND-REPLACE a peer's message
                        // (occupy its slot) or HIJACK a reply/reaction target. Recompute
                        // and DROP on mismatch: with `author` already bound to the
                        // (leaf-bound, CRITICAL-1) MLS sender above, this restores id
                        // uniqueness + content-addressing unconditionally for every
                        // honest peer (which always conforms — no wire change).
                        //
                        // EXEMPTION (decode-only): a `Content::Unknown` placeholder was
                        // rebuilt from a framed `content_kind` THIS build cannot decode
                        // (Compat-M2), so we cannot reconstruct the originator's real
                        // content to recompute its id — accept the wire id verbatim. The
                        // author binding still holds and it renders only as an inert
                        // "unsupported message" placeholder. Residual: a forged-id
                        // placeholder could in principle occupy a slot, but only by
                        // PREDICTING a victim message's exact (logical, content) hash,
                        // which is content-addressed and infeasible to guess (see #93).
                        if !matches!(message.content, Content::Unknown { .. }) {
                            // Nit-7: recompute re-serializes an ALREADY-decoded Content,
                            // so an error here is not expected — but if postcard ever
                            // fails, DROP this one frame gracefully rather than `?`-abort
                            // a whole catch-up batch (mirroring the other receive drops).
                            let expected = match message_id(
                                &message.author,
                                &message.channel,
                                message.time.logical,
                                &message.content,
                            ) {
                                Ok(id) => id,
                                Err(e) => {
                                    step.events.push(EngineEvent::Warning(format!(
                                        "could not recompute message id from {sender:?} on \
                                         channel {channel:?}: {e}; dropping the frame"
                                    )));
                                    return Ok(());
                                }
                            };
                            if expected != message.id {
                                step.events.push(EngineEvent::Dropped {
                                    channel: channel.clone(),
                                    reason: format!(
                                        "message id from {sender:?} does not match its \
                                         content hash (forged content-address)"
                                    ),
                                });
                                return Ok(());
                            }
                        }
                        // Cross-channel binding (LOW-5): the store keys a message by ITS
                        // OWN `message.channel`, so a frame whose embedded channel differs
                        // from the channel it ARRIVED on would be logged into a DIFFERENT
                        // channel than the MLS group that authenticated it — letting a
                        // member of channel A plant a row into channel B's log. The
                        // author/id checks above bind the message to its sender + content
                        // but NOT to the arrival channel (the id hashes `message.channel`,
                        // the sender-controlled embedded value). Require the embedded
                        // channel to equal the arrival channel and DROP otherwise.
                        if message.channel != *channel {
                            step.events.push(EngineEvent::Dropped {
                                channel: channel.clone(),
                                reason: format!(
                                    "message channel {:?} != arrival channel {channel:?} \
                                     (cross-channel binding violation)",
                                    message.channel
                                ),
                            });
                            return Ok(());
                        }
                        // Already past its auto-deletion window on arrival (a live
                        // frame whose lifetime elapsed before it reached us, or a
                        // catch-up replay of an expired message): never log, surface,
                        // or relay it onward. The sender ratchet already advanced above.
                        if message.is_expired(now_ms) {
                            return Ok(());
                        }
                        self.store.append(message.clone())?;
                        self.relay
                            .observe(channel, &sender, now_ms, FrameKind::App, mls);
                        self.clock.observe(message.time.logical);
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
                                .get(channel, target)?
                                .filter(|t| t.author == sender && t.content.is_chat_line()),
                            _ => None,
                        };
                        step.events.push(EngineEvent::MessageReceived(message));
                        if let Some(target) = erase {
                            self.erase_deleted(channel, &target, step)?;
                        }
                        if recent {
                            self.apply_presence(channel, &sender, true, stamp, now_ms, step);
                        }
                    }
                    AppPayload::Profile(record) => {
                        self.handle_profile_record(channel, record, &sender, step)?;
                    }
                    AppPayload::Account(announce) => {
                        self.handle_account_announce(channel, &announce.record, step)?;
                    }
                    AppPayload::Presence(beat) => {
                        // Ephemeral: update the live presence map and surface any
                        // change. NEVER logged, NEVER relay-observed (so catch-up
                        // never replays a stale beat). `sender` is MLS-authenticated,
                        // so presence binds to identity without a transport mapping.
                        // The receive ratchet already advanced + persisted above.
                        self.apply_presence(
                            channel,
                            &sender,
                            beat.online,
                            beat.sent_ms,
                            now_ms,
                            step,
                        );
                    }
                    AppPayload::Version(beat) => {
                        // Ephemeral version advertisement (Compat-M3, #93). Record the
                        // sender's wire generation and surface a FLIP-ONLY
                        // PeerVersionAhead if it is newer than ours. Like presence:
                        // NEVER logged, NEVER relay-observed (so catch-up never replays
                        // a stale version). `sender` is MLS-authenticated, so the
                        // warning binds to a real identity. The receive ratchet already
                        // advanced + persisted above. Deliberately does NOT touch
                        // presence state — a version beat is not a liveness signal.
                        self.apply_peer_version(channel, &sender, beat.protocol, step);
                    }
                    AppPayload::Typing(_) => {
                        // Ephemeral typing beat: surface it (the app times the
                        // indicator with its own clock). NEVER logged, NEVER
                        // relay-observed; not a presence signal either.
                        step.events.push(EngineEvent::Typing {
                            channel: channel.clone(),
                            identity: sender.clone(),
                        });
                    }
                    AppPayload::Status(beat) => {
                        // Ephemeral manual-status overlay. Record it (reorder-guarded
                        // by `sent_ms`) and surface a FLIP-ONLY StatusChanged. Like
                        // presence: NEVER logged, NEVER relay-observed (so catch-up
                        // never replays a stale status). `sender` is MLS-authenticated,
                        // so the overlay binds to a real identity. The receive ratchet
                        // already advanced + persisted above. Deliberately does NOT
                        // touch presence — a status beat is not a liveness signal (the
                        // online dot stays driven by presence alone).
                        //
                        // SECURITY (Item D, audit #3): the caps + control-char rules in
                        // `validate_status_custom` run only on SEND. A malicious member
                        // could ship over-cap / control-bearing text to be rendered
                        // under their name. RE-VALIDATE on receipt and DROP a bad beat
                        // rather than store it raw (honest peers always conform).
                        if let Err(e) = validate_status_custom(&beat.custom) {
                            step.events.push(EngineEvent::Warning(format!(
                                "dropped an invalid status from {sender:?} on channel \
                                 {channel:?}: {e}"
                            )));
                            return Ok(());
                        }
                        self.apply_status(
                            channel,
                            &sender,
                            beat.state,
                            beat.custom,
                            beat.sent_ms,
                            step,
                        );
                    }
                    AppPayload::ScreenShare(beat) => {
                        // Ephemeral screen-share transition (#85a). Record it
                        // (reorder-guarded by `sent_ms`) and surface ScreenShareChanged
                        // so a viewer drops the tile at once on stop. Like presence:
                        // NEVER logged, NEVER relay-observed. `sender` is
                        // MLS-authenticated, so a member can only announce its OWN
                        // share state. Not a liveness signal.
                        self.apply_screen_share(channel, &sender, beat, step);
                    }
                }
            }
            LiveAction::Applied { committer } => {
                // `mls` IS the applied commit's wire bytes. Shared with the passive
                // settle resolve (see [`Self::apply_foreign_commit_effects`]).
                self.apply_foreign_commit_effects(channel, committer, mls, now_ms, step)?;
            }
            LiveAction::Won {
                commit_bytes,
                welcome,
                welcome_route,
            } => {
                // Our own commit won; buffer OUR commit bytes (not the loser's
                // incoming frame) as the epoch-advancing frame.
                self.relay
                    .observe(channel, &self.me, now_ms, FrameKind::Commit, commit_bytes);
                self.persist_group(channel)?;
                // Epoch advanced (our commit won): re-key the call plane.
                self.epoch_advanced(channel, step)?;
                step.events.push(EngineEvent::CommitFinalized {
                    channel: channel.clone(),
                });
                if let Some(bytes) = welcome {
                    step.key_exchange.push(KeyExchange::Welcome {
                        channel: channel.clone(),
                        bytes,
                        route: welcome_route,
                    });
                }
                // Our add finalized: re-announce so the new member learns us
                // (deduped — only fires when the roster actually grew).
                self.maybe_announce(channel, now_ms, step)?;
                // The epoch advanced: flush any sends held back while pending.
                self.flush_pending_sends(channel, now_ms, step)?;
            }
            LiveAction::OwnCommitConfirmed => {
                // The network applied the commit we staged before a restart (a peer
                // buffered it and replayed it to us): it is canonical, so finalize it
                // now rather than waiting out the settle window.
                self.finalize_pending(channel, now_ms, step)?;
            }
            LiveAction::Lost { committer, intent } => {
                // `mls` IS the winning foreign commit (crypto returns the inbound
                // frame verbatim as foreign_commit); buffer it to serve onward.
                self.relay
                    .observe(channel, &committer, now_ms, FrameKind::Commit, mls);
                self.persist_group(channel)?;
                // Epoch advanced (to the winner, though our commit lost): re-key the
                // call plane so we hold the new epoch's base_key + KIDs too.
                self.epoch_advanced(channel, step)?;
                step.events.push(EngineEvent::CommitRejected {
                    channel: channel.clone(),
                    intent,
                });
                // Our commit lost, but the epoch still advanced (to the winner): flush
                // any sends held back while it was pending, at the new epoch. The
                // engine does not auto-re-originate the rolled-back INTENT, but our
                // queued chat sends are not the intent and must not be stranded.
                self.flush_pending_sends(channel, now_ms, step)?;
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
}

/// Phase-1 outcome of [`Engine::process_live`]: an owned summary computed under
/// the channel borrow, applied (store/relay/events) in phase 2 with no borrow.
pub(super) enum LiveAction {
    Nothing,
    /// The frame's cleartext epoch is ahead of ours: we missed a commit.
    Behind {
        target_epoch: u64,
    },
    App {
        plaintext: Vec<u8>,
        sender: IdentityId,
        sender_device: [u8; 32],
    },
    Applied {
        committer: IdentityId,
    },
    Won {
        commit_bytes: Vec<u8>,
        welcome: Option<Vec<u8>>,
        welcome_route: Option<PeerHint>,
    },
    /// Catch-up replayed back OUR OWN commit — byte-identical to the one we hold
    /// staged. A peer buffered it, i.e. applied it: finalize it now (DEFERRED.md #6c).
    OwnCommitConfirmed,
    Lost {
        committer: IdentityId,
        intent: CommitIntent,
    },
}
