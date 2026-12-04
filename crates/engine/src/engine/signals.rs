//! Ephemeral member signals: presence, protocol version, manual status, typing and
//! screen-share beats (never logged, never relay-observed).

use super::*;

impl<S: EngineStore> Engine<S> {
    /// Broadcast an ephemeral presence beat on `channel`: `online` true for a
    /// periodic heartbeat, false for a clean-quit goodbye. Encrypts an
    /// [`AppPayload::Presence`] app frame and emits a single live [`Outbound`] with
    /// NO `origin` (so it carries no send-outcome tracking). It is NOT logged and
    /// NOT observed by the relay — presence is ephemeral and meaningless once stale.
    ///
    /// A no-op (empty step) for a channel we are not an active member of, so the
    /// runner can beat every active channel without pre-checking membership.
    ///
    /// COST: `encrypt_app` advances our MLS application ratchet, so we persist the
    /// group state (same rule as [`Self::send_text`]) to avoid a restart rewinding
    /// it. Each beat therefore costs one ratchet generation + one state snapshot;
    /// see [`PresenceBeat`] for the catch-up interaction this implies.
    pub fn send_presence(
        &mut self,
        channel: &ChannelId,
        online: bool,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let beat = PresenceBeat {
            online,
            sent_ms: now_ms,
        };
        let plaintext = encode_payload(&AppPayload::Presence(beat))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Ok(EngineStep::default()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Ratchet advanced; persist it. NOT appended to the log, NOT relay-observed.
        self.persist_group(channel)?;
        Ok(broadcast_live(channel, &mls))
    }

    /// Broadcast our wire-protocol-version advertisement on `channel` (Compat-M3,
    /// DEFERRED.md #93): encrypts an [`AppPayload::Version`] app frame carrying
    /// [`PROTOCOL_VERSION`] and emits a single live [`Outbound`] with NO `origin`.
    /// Mirrors [`Self::send_presence`] exactly — it is NOT logged and NOT observed by
    /// the relay (ephemeral; a stale version advertisement must never replay to a
    /// catching-up peer), and a no-op (empty step) for a channel we are not an active
    /// member of, so the runner can advertise on every active channel without a
    /// membership pre-check. `now_ms` is accepted for signature symmetry with the
    /// presence/heartbeat plumbing the runner calls it alongside; a version beat
    /// carries no timestamp of its own.
    ///
    /// COST: `encrypt_app` advances our MLS application ratchet, so we persist the
    /// group state (same rule as [`Self::send_presence`]).
    pub fn send_version(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let _ = now_ms; // no per-beat timestamp; param mirrors send_presence
        let plaintext = encode_payload(&AppPayload::Version(VersionBeat {
            protocol: PROTOCOL_VERSION,
        }))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Ok(EngineStep::default()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Ratchet advanced; persist it. NOT appended to the log, NOT relay-observed.
        self.persist_group(channel)?;
        Ok(broadcast_live(channel, &mls))
    }

    /// Broadcast our MANUAL status on `channel`: the chosen [`PresenceState`] + an
    /// optional `custom` message (a presentation overlay on the auto online/offline
    /// dot). Mirrors [`Self::send_presence`] exactly — encrypts an
    /// [`AppPayload::Status`] app frame, emits a single `origin`-less live
    /// [`Outbound`], is NOT logged and NOT relay-observed (ephemeral; a stale status
    /// must never replay to a catching-up peer), and is a no-op (empty step) for a
    /// channel we are not an active member of.
    ///
    /// `custom` is validated against its caps + control-char rule
    /// ([`validate_status_custom`]) BEFORE any ratchet generation; an invalid custom
    /// returns [`EngineError::Status`] and emits nothing.
    ///
    /// COST: `encrypt_app` advances our MLS application ratchet, so we persist the
    /// group state (same rule as [`Self::send_presence`]).
    pub fn send_status(
        &mut self,
        channel: &ChannelId,
        state: PresenceState,
        custom: &str,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        validate_status_custom(custom)?;
        let beat = StatusBeat {
            state,
            custom: custom.to_string(),
            sent_ms: now_ms,
        };
        let plaintext = encode_payload(&AppPayload::Status(beat))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Ok(EngineStep::default()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Ratchet advanced; persist it. NOT appended to the log, NOT relay-observed.
        self.persist_group(channel)?;
        Ok(broadcast_live(channel, &mls))
    }

    /// Broadcast an ephemeral "I am typing" beat on `channel` (see [`TypingBeat`]).
    /// Mirrors [`Self::send_status`]: one `origin`-less live [`Outbound`], NOT logged
    /// and NOT relay-observed, and a no-op (empty step) for a channel we are not an
    /// active member of. The caller throttles how often it beats (the runner sends
    /// at most one per channel every few seconds).
    ///
    /// COST: like every ephemeral beat it advances our MLS application ratchet, so we
    /// persist the group state.
    pub fn send_typing(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let plaintext = encode_payload(&AppPayload::Typing(TypingBeat { sent_ms: now_ms }))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Ok(EngineStep::default()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        self.persist_group(channel)?;
        Ok(broadcast_live(channel, &mls))
    }

    /// Broadcast that we STARTED (`sharing = true`) or STOPPED (`sharing = false`)
    /// sharing our screen on `channel` (DEFERRED.md #85a). The runner calls it once per
    /// transition, never periodically. Mirrors [`Self::send_status`]: encrypts an
    /// [`AppPayload::ScreenShare`] app frame, emits a single `origin`-less live
    /// [`Outbound`], is NOT logged and NOT relay-observed (a stale share state must
    /// never replay to a catching-up peer), and is a no-op (empty step) for a channel
    /// we are not an active member of.
    ///
    /// The step also carries our OWN [`EngineEvent::ScreenShareChanged`] (applied
    /// through the same reorder guard as an inbound beat), so the local UI clears the
    /// self-preview tile on stop as promptly as a viewer clears the remote one.
    ///
    /// COST: `encrypt_app` advances our MLS application ratchet, so we persist the
    /// group state (same rule as [`Self::send_presence`]).
    pub fn send_screen_share(
        &mut self,
        channel: &ChannelId,
        sharing: bool,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let beat = ScreenShareBeat {
            sharing,
            sent_ms: now_ms,
        };
        let plaintext = encode_payload(&AppPayload::ScreenShare(beat))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Ok(EngineStep::default()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Ratchet advanced; persist it. NOT appended to the log, NOT relay-observed.
        self.persist_group(channel)?;
        let mut step = broadcast_live(channel, &mls);
        let me = self.me.clone();
        self.apply_screen_share(channel, &me, beat, &mut step);
        Ok(step)
    }

    /// A snapshot of `channel`'s per-member presence: `(identity, online)` for every
    /// member we have heard a beat from this session. A member we have not heard
    /// from is absent (the UI renders it as unknown). Read-only; ephemeral.
    pub fn presence(&self, channel: &ChannelId) -> Vec<(IdentityId, bool)> {
        self.presence
            .get(channel)
            .map(|members| {
                members
                    .iter()
                    .map(|(id, state)| (id.clone(), state.online))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Apply a liveness signal from `sender` on `channel`: a presence beat
    /// (`online` is the beat's flag) OR a recent chat message (`online = true`).
    /// Updates the live presence map — reorder-guarded by `stamp_ms` (the sender's
    /// wall-clock stamp), so a late older-stamped signal never overrides a newer
    /// state — and emits [`EngineEvent::PresenceChanged`] when the resulting online
    /// state flips or the member is newly seen. Pure in-memory; never logs.
    pub(super) fn apply_presence(
        &mut self,
        channel: &ChannelId,
        sender: &IdentityId,
        online: bool,
        stamp_ms: u64,
        now_ms: u64,
        step: &mut EngineStep,
    ) {
        let members = self.presence.entry(channel.clone()).or_default();
        let changed = match members.get_mut(sender) {
            Some(state) => {
                // Any signal proves liveness now; only a newer-stamped one may flip
                // the online flag.
                state.last_seen_ms = state.last_seen_ms.max(now_ms);
                if stamp_ms >= state.sent_ms {
                    let flipped = state.online != online;
                    state.online = online;
                    state.sent_ms = stamp_ms;
                    flipped
                } else {
                    false
                }
            }
            None => {
                members.insert(
                    sender.clone(),
                    MemberPresence {
                        online,
                        sent_ms: stamp_ms,
                        last_seen_ms: now_ms,
                    },
                );
                true
            }
        };
        if changed {
            step.events.push(EngineEvent::PresenceChanged {
                channel: channel.clone(),
                identity: sender.clone(),
                online,
            });
        }
    }

    /// Record `sender`'s advertised wire-protocol `protocol` on `channel` and emit a
    /// FLIP-ONLY [`EngineEvent::PeerVersionAhead`] when they are on a HIGHER generation
    /// than ours ([`PROTOCOL_VERSION`]) AND we had not already flagged them ahead
    /// (Compat-M3, DEFERRED.md #93). The "ahead" boolean is derived from the recorded
    /// version, so a repeat beat at the same version re-emits nothing — exactly like
    /// [`Self::apply_presence`]'s flip guard. Pure in-memory; never logs/stores/relays.
    ///
    /// The advertised version is self-asserted, so "ahead" is BOUNDED-TRUST: a version
    /// beyond [`MAX_VERSION_LOOKAHEAD`] generations past ours is implausible (a forged
    /// `u32::MAX` would otherwise show an "update to version 4294967295" banner) and is
    /// IGNORED for the banner signal. We still RECORD the raw value; we just do not flag
    /// it ahead. The flip guard uses the same bounded predicate so it stays consistent.
    pub(super) fn apply_peer_version(
        &mut self,
        channel: &ChannelId,
        sender: &IdentityId,
        protocol: u32,
        step: &mut EngineStep,
    ) {
        // A plausible "ahead" version: strictly newer than us, but within a believable
        // window (you do not jump 16 wire generations at once).
        let in_ahead_band =
            |v: u32| PROTOCOL_VERSION < v && v <= PROTOCOL_VERSION + MAX_VERSION_LOOKAHEAD;
        let peers = self.peer_protocols.entry(channel.clone()).or_default();
        let was_ahead = peers
            .get(sender)
            .map(|prev| in_ahead_band(*prev))
            .unwrap_or(false);
        peers.insert(sender.clone(), protocol);
        let ahead = in_ahead_band(protocol);
        if ahead && !was_ahead {
            step.events.push(EngineEvent::PeerVersionAhead {
                channel: channel.clone(),
                identity: sender.clone(),
                peer_protocol: protocol,
            });
        }
    }

    /// Apply an inbound manual [`StatusBeat`] from `sender` on `channel`: record their
    /// `(state, custom)` overlay — reorder-guarded by the beat's `sent_ms`, so a
    /// late-arriving older-stamped beat never overrides a newer one — and emit a
    /// FLIP-ONLY [`EngineEvent::StatusChanged`] when the recorded value actually
    /// changes (or the member is newly seen). Mirrors [`Self::apply_presence`]'s flip
    /// guard. Pure in-memory; never logs/stores/relays.
    pub(super) fn apply_status(
        &mut self,
        channel: &ChannelId,
        sender: &IdentityId,
        state: PresenceState,
        custom: String,
        sent_ms: u64,
        step: &mut EngineStep,
    ) {
        let members = self.status.entry(channel.clone()).or_default();
        let changed = match members.get_mut(sender) {
            Some(prev) => {
                // Only a newer-stamped beat may update; a change is a different
                // (state, custom) pair.
                if sent_ms >= prev.sent_ms {
                    let flipped = prev.state != state || prev.custom != custom;
                    prev.state = state;
                    prev.custom = custom.clone();
                    prev.sent_ms = sent_ms;
                    flipped
                } else {
                    false
                }
            }
            None => {
                members.insert(
                    sender.clone(),
                    MemberStatus {
                        state,
                        custom: custom.clone(),
                        sent_ms,
                    },
                );
                true
            }
        };
        if changed {
            step.events.push(EngineEvent::StatusChanged {
                channel: channel.clone(),
                identity: sender.clone(),
                state,
                custom,
            });
        }
    }

    /// Apply a [`ScreenShareBeat`] from `sender` on `channel` (inbound, or our own
    /// from [`Self::send_screen_share`]) and emit [`EngineEvent::ScreenShareChanged`]
    /// when it is accepted. A beat is accepted when it is the first we have from
    /// `sender` or is stamped STRICTLY later than the last accepted one, so a
    /// late-arriving older "started" never undoes a newer "stopped".
    ///
    /// Unlike [`Self::apply_status`], every accepted beat emits, not only a change of
    /// value. Beats are sent once per transition (never periodically), so this cannot
    /// flood; and if a sharer's "started" beat was lost, its later "stopped" still
    /// reaches the UI instead of being swallowed as a no-change. Pure in-memory; never
    /// logs/stores/relays.
    pub(super) fn apply_screen_share(
        &mut self,
        channel: &ChannelId,
        sender: &IdentityId,
        beat: ScreenShareBeat,
        step: &mut EngineStep,
    ) {
        let members = self.screen_share.entry(channel.clone()).or_default();
        let accepted = match members.get(sender) {
            Some(&(_, last_ms)) => beat.sent_ms > last_ms,
            None => true,
        };
        if !accepted {
            return;
        }
        members.insert(sender.clone(), (beat.sharing, beat.sent_ms));
        step.events.push(EngineEvent::ScreenShareChanged {
            channel: channel.clone(),
            identity: sender.clone(),
            sharing: beat.sharing,
        });
    }
}
