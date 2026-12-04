//! Ephemeral member signals: one [`MemberState`] beat (presence, protocol version,
//! manual status and screen share) and the typing beat. They ride the per-epoch signal lane (`harmony-crypto`'s
//! `seal_signal` / `open_signal`), not the MLS application ratchet: no ratchet step,
//! no group-state write, never logged, never relay-observed.

use super::*;

impl<S: EngineStore> Engine<S> {
    /// Seal `signal` on `channel`'s signal lane and broadcast it: one `origin`-less
    /// live [`Outbound`] tagged `TAG_SIGNAL`. No MLS ratchet step, no group-state
    /// write, never logged, never relay-observed. A no-op (empty step) for a
    /// channel we are not an active member of, so the runner can beat every channel
    /// without a membership pre-check.
    fn send_signal(
        &mut self,
        channel: &ChannelId,
        signal: &Signal,
    ) -> Result<EngineStep, EngineError> {
        let body = encode_signal(signal)?;
        let frame = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a.group.seal_signal(&self.signer, &body)?,
            _ => return Ok(EngineStep::default()),
        };
        let mut step = EngineStep::default();
        step.push(Outbound::broadcast(channel.clone(), frame_signal(&frame)));
        Ok(step)
    }

    /// Set our OWN manual availability and custom message, carried on every
    /// [`MemberState`] beat we send from now on (all channels). `custom` is validated
    /// first ([`validate_status_custom`]); an invalid one returns
    /// [`EngineError::Status`] and changes nothing. Sends nothing: the host follows
    /// with [`Self::send_member_state`] on each channel to announce the change now.
    pub fn set_status(&mut self, state: PresenceState, custom: &str) -> Result<(), EngineError> {
        validate_status_custom(custom)?;
        self.local_status = (state, custom.to_string());
        Ok(())
    }

    /// Broadcast our whole [`MemberState`] on `channel`: `online` true for a heartbeat
    /// (or an immediate announcement of a change), false for a clean-quit goodbye. The
    /// beat carries our manual status ([`Self::set_status`]), whether we share our
    /// screen there ([`Self::send_screen_share`]) and our [`PROTOCOL_VERSION`]. A
    /// [`Signal`] (see [`Self::send_signal`]).
    pub fn send_member_state(
        &mut self,
        channel: &ChannelId,
        online: bool,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let sharing_screen = self
            .screen_share
            .get(channel)
            .and_then(|members| members.get(&self.me))
            .is_some_and(|&(sharing, _)| sharing);
        let (availability, custom) = self.local_status.clone();
        self.send_signal(
            channel,
            &Signal::State(MemberState {
                online,
                availability,
                custom,
                sharing_screen,
                protocol: PROTOCOL_VERSION,
                sent_ms: now_ms,
            }),
        )
    }

    /// Broadcast an "I am typing" beat on `channel` (see [`TypingBeat`]). A
    /// [`Signal`]; the caller throttles how often it beats.
    pub fn send_typing(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_signal(channel, &Signal::Typing(TypingBeat { sent_ms: now_ms }))
    }

    /// Record that we STARTED (`sharing = true`) or STOPPED (`sharing = false`)
    /// sharing our screen on `channel` (DEFERRED.md #85a) and announce it at once with
    /// a [`MemberState`] beat (later heartbeats repeat it). The step also carries our
    /// OWN [`EngineEvent::ScreenShareChanged`] (through the same guard as an inbound
    /// beat), so the local UI clears the self-preview tile on stop as promptly as a
    /// viewer clears the remote one. A no-op for a channel we are not active in.
    pub fn send_screen_share(
        &mut self,
        channel: &ChannelId,
        sharing: bool,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        if !matches!(self.channels.get(channel), Some(ChannelEntry::Active(_))) {
            return Ok(EngineStep::default());
        }
        let mut own = EngineStep::default();
        let me = self.me.clone();
        self.apply_screen_share(channel, &me, sharing, now_ms, &mut own);
        let mut step = self.send_member_state(channel, true, now_ms)?;
        step.append(own);
        Ok(step)
    }

    /// Receive one signal-lane frame on `channel`: open it (decrypt + verify the
    /// sending device's signature), check the device is still valid for its
    /// account, and apply the [`Signal`]. A signal under an epoch we hold no key for
    /// is ignored silently (signals repeat); one that fails authentication is a
    /// [`EngineEvent::Dropped`]. Pure in-memory: nothing is stored or relayed.
    pub(super) fn process_signal(
        &mut self,
        channel: &ChannelId,
        frame: &[u8],
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let opened = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a.group.open_signal(frame),
            _ => return Ok(()),
        };
        let opened = match opened {
            Ok(opened) => opened,
            Err(CryptoError::SignalEpochUnknown(_)) => return Ok(()),
            Err(e) => {
                step.events.push(EngineEvent::Dropped {
                    channel: channel.clone(),
                    reason: format!("signal: {e}"),
                });
                return Ok(());
            }
        };
        let sender = opened.device.identity.clone();
        if !self.device_is_valid(&sender, &opened.device.device_key) {
            step.events.push(EngineEvent::Dropped {
                channel: channel.clone(),
                reason: format!("signal from a revoked device of {sender:?}"),
            });
            return Ok(());
        }
        // An unknown signal kind (a newer peer's) is skipped quietly: it repeats on
        // every beat, so a warning would flood.
        let Some(signal) = decode_signal(&opened.body)? else {
            return Ok(());
        };
        match signal {
            Signal::Typing(_) => step.events.push(EngineEvent::Typing {
                channel: channel.clone(),
                identity: sender,
            }),
            Signal::State(state) => self.apply_member_state(channel, &sender, state, now_ms, step),
        }
        Ok(())
    }

    /// Apply one inbound [`MemberState`] from `sender` on `channel`: its liveness, its
    /// protocol version, its manual status and its screen-share state, each through its
    /// own reorder guard and flip-only event. A member can only announce its OWN state
    /// (the sending device signed it).
    fn apply_member_state(
        &mut self,
        channel: &ChannelId,
        sender: &IdentityId,
        state: MemberState,
        now_ms: u64,
        step: &mut EngineStep,
    ) {
        // SECURITY (Item D): the caps and control-char rules run on send; re-check on
        // receipt so a modified client cannot render over-cap or control-bearing text
        // under its name. The whole beat is dropped: it came from a broken sender.
        if let Err(e) = validate_status_custom(&state.custom) {
            step.events.push(EngineEvent::Warning(format!(
                "dropped an invalid member state from {sender:?} on channel {channel:?}: {e}"
            )));
            return;
        }
        self.apply_presence(channel, sender, state.online, state.sent_ms, now_ms, step);
        self.apply_peer_version(channel, sender, state.protocol, step);
        self.apply_status(
            channel,
            sender,
            state.availability,
            state.custom,
            state.sent_ms,
            step,
        );
        self.apply_screen_share(channel, sender, state.sharing_screen, state.sent_ms, step);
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

    /// Apply `sender`'s manual status (from a [`MemberState`]) on `channel`: record their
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

    /// Apply `sender`'s screen-share state on `channel` (from an inbound
    /// [`MemberState`], or our own from [`Self::send_screen_share`]) and emit
    /// [`EngineEvent::ScreenShareChanged`] when it CHANGES. A member we hold nothing for
    /// counts as not sharing, so a heartbeat from someone who never shared emits
    /// nothing. Reorder-guarded by `sent_ms` (an older beat never undoes a newer one).
    /// Every heartbeat repeats the state, so a lost transition beat is corrected by the
    /// next heartbeat. Pure in-memory; never logs/stores/relays.
    pub(super) fn apply_screen_share(
        &mut self,
        channel: &ChannelId,
        sender: &IdentityId,
        sharing: bool,
        sent_ms: u64,
        step: &mut EngineStep,
    ) {
        let members = self.screen_share.entry(channel.clone()).or_default();
        let previous = match members.get(sender) {
            Some(&(_, last_ms)) if sent_ms < last_ms => return,
            Some(&(was, _)) => was,
            None => false,
        };
        members.insert(sender.clone(), (sharing, sent_ms));
        if sharing != previous {
            step.events.push(EngineEvent::ScreenShareChanged {
                channel: channel.clone(),
                identity: sender.clone(),
                sharing,
            });
        }
    }
}
