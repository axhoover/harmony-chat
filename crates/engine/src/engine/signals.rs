//! Ephemeral member signals: one [`MemberState`] beat (presence, protocol version,
//! manual status and screen share) and the typing beat. They ride the per-epoch signal lane (`harmony-crypto`'s
//! `seal_signal` / `open_signal`), not the MLS application ratchet: no ratchet step,
//! no group-state write, never logged, never relay-observed.

use super::*;

impl<S: EngineStore> Engine<S> {
    /// Seal `signal` on `space`'s signal lane and broadcast it: one `origin`-less
    /// live [`Outbound`] tagged `TAG_SIGNAL`. No MLS ratchet step, no group-state
    /// write, never logged, never relay-observed. A no-op (empty step) for a
    /// space we are not an active member of, so the runner can beat every space
    /// without a membership pre-check.
    pub(super) fn send_signal(
        &mut self,
        space: &SpaceId,
        signal: &Signal,
    ) -> Result<EngineStep, EngineError> {
        let body = encode_signal(signal)?;
        let frame = match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => a.group.seal_signal(&self.signer, &body)?,
            _ => return Ok(EngineStep::default()),
        };
        let mut step = EngineStep::default();
        step.push(Outbound::broadcast(space.clone(), frame_signal(&frame)));
        Ok(step)
    }

    /// Set our OWN manual availability and custom message, carried on every
    /// [`MemberState`] beat we send from now on (all spaces). `custom` is validated
    /// first ([`validate_status_custom`]); an invalid one returns
    /// [`EngineError::Status`] and changes nothing. Sends nothing: the host follows
    /// with [`Self::send_member_state`] on each space to announce the change now.
    pub fn set_status(&mut self, state: PresenceState, custom: &str) -> Result<(), EngineError> {
        validate_status_custom(custom)?;
        self.local_status = (state, custom.to_string());
        Ok(())
    }

    /// Broadcast our whole [`MemberState`] on `space`: `online` true for a heartbeat
    /// (or an immediate announcement of a change), false for a clean-quit goodbye. The
    /// beat carries our manual status ([`Self::set_status`]), whether we share our
    /// screen there ([`Self::send_screen_share`]) and our [`PROTOCOL_VERSION`]. A
    /// [`Signal`] (see [`Self::send_signal`]).
    pub fn send_member_state(
        &mut self,
        space: &SpaceId,
        online: bool,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // THIS device's share only: a sibling's share (heard on its beat, filed
        // under our own account) is the sibling's to announce.
        let device = self.device_id();
        let sharing_screen = self
            .screen_share
            .get(space)
            .and_then(|members| members.get(&self.me))
            .and_then(|devices| devices.get(&device))
            .is_some_and(|&(sharing, _)| sharing);
        let (availability, custom) = self.local_status.clone();
        self.send_signal(
            space,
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

    /// Broadcast an "I am typing" beat in `channel` of `space` (see [`TypingBeat`]).
    /// A [`Signal`]; the caller throttles how often it beats.
    pub fn send_typing(
        &mut self,
        space: &SpaceId,
        channel: ChannelId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_signal(
            space,
            &Signal::Typing(TypingBeat {
                sent_ms: now_ms,
                channel,
            }),
        )
    }

    /// Broadcast whose screen shares we are watching on `space` (a [`WatchBeat`]):
    /// each sharer named sends us its screen frames, and only them. The caller sends
    /// it at once when the list changes (an empty list to stop) and repeats it while
    /// the list is non-empty, since a sharer forgets a watcher whose beats stop. More
    /// than [`MAX_WATCHED_SHARES`] sharers is [`EngineError::TooManyWatched`]. A
    /// [`Signal`] (see [`Self::send_signal`]).
    pub fn send_watching(
        &mut self,
        space: &SpaceId,
        sharers: &[IdentityId],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        if sharers.len() > MAX_WATCHED_SHARES {
            return Err(EngineError::TooManyWatched(sharers.len()));
        }
        self.send_signal(
            space,
            &Signal::Watching(WatchBeat {
                sharers: sharers.to_vec(),
                sent_ms: now_ms,
            }),
        )
    }

    /// Tell `space` where to dial THIS device for call media (a [`MediaReach`]).
    /// The runner sends it while we are in a call there, so every other call
    /// member can connect to us even when the space's overlay does not link us. A
    /// beat over its caps is [`EngineError::InvalidReach`]. A [`Signal`] (see
    /// [`Self::send_signal`]).
    pub fn send_media_reach(
        &mut self,
        space: &SpaceId,
        reach: MediaReach,
    ) -> Result<EngineStep, EngineError> {
        if !reach.is_valid() {
            return Err(EngineError::InvalidReach);
        }
        self.send_signal(space, &Signal::Reach(reach))
    }

    /// Record that we STARTED (`sharing = true`) or STOPPED (`sharing = false`)
    /// sharing our screen on `space` (DEFERRED.md #85a) and announce it at once with
    /// a [`MemberState`] beat (later heartbeats repeat it). The step also carries our
    /// OWN [`EngineEvent::ScreenShareChanged`] (through the same guard as an inbound
    /// beat), so the local UI clears the self-preview tile on stop as promptly as a
    /// viewer clears the remote one. A no-op for a space we are not active in.
    pub fn send_screen_share(
        &mut self,
        space: &SpaceId,
        sharing: bool,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        if !matches!(self.spaces.get(space), Some(SpaceEntry::Active(_))) {
            return Ok(EngineStep::default());
        }
        let mut own = EngineStep::default();
        let me = self.me.clone();
        let device = self.device_id();
        self.apply_screen_share(space, &me, device, sharing, now_ms, &mut own);
        let mut step = self.send_member_state(space, true, now_ms)?;
        step.append(own);
        Ok(step)
    }

    /// Receive one signal-lane frame on `space`: open it (decrypt + verify the
    /// sending device's signature), check the device is still valid for its
    /// account, and apply the [`Signal`]. A signal under an epoch we hold no key for
    /// is ignored silently (signals repeat); one that fails authentication is a
    /// [`EngineEvent::Dropped`]. Pure in-memory: nothing is stored or relayed.
    pub(super) fn process_signal(
        &mut self,
        space: &SpaceId,
        frame: &[u8],
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let opened = match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => a.group.open_signal(frame),
            _ => return Ok(()),
        };
        let opened = match opened {
            Ok(opened) => opened,
            Err(CryptoError::SignalEpochUnknown(_)) => return Ok(()),
            Err(e) => {
                step.events.push(EngineEvent::Dropped {
                    space: space.clone(),
                    reason: format!("signal: {e}"),
                });
                return Ok(());
            }
        };
        let sender = opened.device.identity.clone();
        if !self.device_is_valid(&sender, &opened.device.device_key) {
            step.events.push(EngineEvent::Dropped {
                space: space.clone(),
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
            Signal::Typing(beat) => step.events.push(EngineEvent::Typing {
                space: space.clone(),
                channel: beat.channel,
                identity: sender,
            }),
            Signal::State(state) => {
                let device = harmony_account::device_id(&opened.device.device_key);
                self.apply_member_state(space, &sender, device, state, now_ms, step)
            }
            Signal::Watching(beat) => {
                // A beat naming more sharers than any honest client sends came from a
                // broken sender: drop it whole.
                if beat.sharers.len() > MAX_WATCHED_SHARES {
                    step.events.push(EngineEvent::Warning(format!(
                        "dropped a watching beat naming {} sharers from {sender:?}",
                        beat.sharers.len()
                    )));
                    return Ok(());
                }
                step.events.push(EngineEvent::WatchBeat {
                    space: space.clone(),
                    watching_us: beat.sharers.contains(&self.me),
                    identity: sender,
                    device: harmony_account::device_id(&opened.device.device_key),
                    sent_ms: beat.sent_ms,
                });
            }
            Signal::Ack(beat) => {
                let device = harmony_account::device_id(&opened.device.device_key);
                self.on_ack_beat(space, device, beat, now_ms, step)?;
            }
            Signal::RepairAsk(ask) => {
                let device = harmony_account::device_id(&opened.device.device_key);
                self.on_repair_ask(space, device, ask, now_ms, step)?;
            }
            Signal::RepairOp(op) => self.on_repair_op(space, op, now_ms, step)?,
            Signal::Reach(reach) => {
                if !reach.is_valid() {
                    step.events.push(EngineEvent::Warning(format!(
                        "dropped a media address beat over its caps from {sender:?}"
                    )));
                    return Ok(());
                }
                step.events.push(EngineEvent::MediaReach {
                    space: space.clone(),
                    identity: sender,
                    device: harmony_account::device_id(&opened.device.device_key),
                    reach,
                });
            }
        }
        Ok(())
    }

    /// Apply one inbound [`MemberState`] from `sender` on `space`: its liveness, its
    /// protocol version, its manual status and its screen-share state, each through its
    /// own reorder guard and flip-only event. A member can only announce its OWN state
    /// (the sending device signed it).
    fn apply_member_state(
        &mut self,
        space: &SpaceId,
        sender: &IdentityId,
        device: DeviceId,
        state: MemberState,
        now_ms: u64,
        step: &mut EngineStep,
    ) {
        // SECURITY (Item D): the caps and control-char rules run on send; re-check on
        // receipt so a modified client cannot render over-cap or control-bearing text
        // under its name. The whole beat is dropped: it came from a broken sender.
        if let Err(e) = validate_status_custom(&state.custom) {
            step.events.push(EngineEvent::Warning(format!(
                "dropped an invalid member state from {sender:?} on channel {space:?}: {e}"
            )));
            return;
        }
        self.apply_presence(
            space,
            sender,
            device,
            state.online,
            state.sent_ms,
            now_ms,
            step,
        );
        self.apply_peer_version(space, sender, state.protocol, step);
        self.apply_status(
            space,
            sender,
            device,
            state.availability,
            state.custom,
            state.sent_ms,
            step,
        );
        self.apply_screen_share(
            space,
            sender,
            device,
            state.sharing_screen,
            state.sent_ms,
            step,
        );
    }

    /// A snapshot of `space`'s per-member presence: `(identity, online)` for every
    /// member we have heard a beat from this session. A member we have not heard
    /// from is absent (the UI renders it as unknown). Read-only; ephemeral.
    pub fn presence(&self, space: &SpaceId) -> Vec<(IdentityId, bool)> {
        self.presence
            .get(space)
            .map(|members| {
                members
                    .iter()
                    .map(|(id, devices)| (id.clone(), devices.values().any(|d| d.online)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Apply a liveness signal from `sender` on `space`: a presence beat
    /// (`online` is the beat's flag) OR a recent chat message (`online = true`).
    /// Updates the live presence map — reorder-guarded by `stamp_ms` (the sender's
    /// wall-clock stamp), so a late older-stamped signal never overrides a newer
    /// state — and emits [`EngineEvent::PresenceChanged`] when the resulting online
    /// state flips or the member is newly seen. Pure in-memory; never logs.
    // The beat's source (space, account, device) plus its fields and the step.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_presence(
        &mut self,
        space: &SpaceId,
        sender: &IdentityId,
        device: DeviceId,
        online: bool,
        stamp_ms: u64,
        now_ms: u64,
        step: &mut EngineStep,
    ) {
        // Per DEVICE, shown per account as a join (docs/sync-model.md, F4).
        let devices = self
            .presence
            .entry(space.clone())
            .or_default()
            .entry(sender.clone())
            .or_default();
        let was = (!devices.is_empty()).then(|| devices.values().any(|d| d.online));
        match devices.get_mut(&device) {
            Some(state) => {
                // Any signal proves liveness now; only a newer-stamped one may flip
                // the online flag.
                state.last_seen_ms = state.last_seen_ms.max(now_ms);
                if stamp_ms >= state.sent_ms {
                    state.online = online;
                    state.sent_ms = stamp_ms;
                }
            }
            None => {
                devices.insert(
                    device,
                    MemberPresence {
                        online,
                        sent_ms: stamp_ms,
                        last_seen_ms: now_ms,
                    },
                );
            }
        }
        let account_online = devices.values().any(|d| d.online);
        if was != Some(account_online) {
            step.events.push(EngineEvent::PresenceChanged {
                space: space.clone(),
                identity: sender.clone(),
                online: account_online,
            });
        }
        // Which devices count for the shown status depends on who is online.
        self.refresh_status_view(space, sender, step);
    }

    /// Recompute the status `sender` shows on `space` from its devices' beats
    /// ([`account_status_view`]) and emit [`EngineEvent::StatusChanged`] if it
    /// differs from what was last shown.
    pub(super) fn refresh_status_view(
        &mut self,
        space: &SpaceId,
        sender: &IdentityId,
        step: &mut EngineStep,
    ) {
        let presence = self.presence.get(space).and_then(|m| m.get(sender));
        let Some(account) = self.status.get_mut(space).and_then(|m| m.get_mut(sender)) else {
            return;
        };
        let view = account_status_view(&account.devices, |device| {
            presence
                .and_then(|p| p.get(device))
                .is_some_and(|p| p.online)
        });
        if view != account.shown {
            account.shown = view.clone();
            if let Some((state, custom)) = view {
                step.events.push(EngineEvent::StatusChanged {
                    space: space.clone(),
                    identity: sender.clone(),
                    state,
                    custom,
                });
            }
        }
    }

    /// Record `sender`'s advertised wire-protocol `protocol` on `space` and emit a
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
        space: &SpaceId,
        sender: &IdentityId,
        protocol: u32,
        step: &mut EngineStep,
    ) {
        // A plausible "ahead" version: strictly newer than us, but within a believable
        // window (you do not jump 16 wire generations at once).
        let in_ahead_band =
            |v: u32| PROTOCOL_VERSION < v && v <= PROTOCOL_VERSION + MAX_VERSION_LOOKAHEAD;
        let peers = self.peer_protocols.entry(space.clone()).or_default();
        let was_ahead = peers
            .get(sender)
            .map(|prev| in_ahead_band(*prev))
            .unwrap_or(false);
        peers.insert(sender.clone(), protocol);
        let ahead = in_ahead_band(protocol);
        if ahead && !was_ahead {
            step.events.push(EngineEvent::PeerVersionAhead {
                space: space.clone(),
                identity: sender.clone(),
                peer_protocol: protocol,
            });
        }
    }

    /// Apply `sender`'s manual status (from a [`MemberState`]) on `space`: record their
    /// `(state, custom)` overlay — reorder-guarded by the beat's `sent_ms`, so a
    /// late-arriving older-stamped beat never overrides a newer one — and emit a
    /// FLIP-ONLY [`EngineEvent::StatusChanged`] when the recorded value actually
    /// changes (or the member is newly seen). Mirrors [`Self::apply_presence`]'s flip
    /// guard. Pure in-memory; never logs/stores/relays.
    // The beat's source (space, account, device) plus its fields and the step.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_status(
        &mut self,
        space: &SpaceId,
        sender: &IdentityId,
        device: DeviceId,
        state: PresenceState,
        custom: String,
        sent_ms: u64,
        step: &mut EngineStep,
    ) {
        let account = self
            .status
            .entry(space.clone())
            .or_default()
            .entry(sender.clone())
            .or_default();
        match account.devices.get_mut(&device) {
            // Only a newer-stamped beat of the same device may update it.
            Some(prev) if sent_ms < prev.sent_ms => return,
            Some(prev) => {
                prev.state = state;
                prev.custom = custom;
                prev.sent_ms = sent_ms;
            }
            None => {
                account.devices.insert(
                    device,
                    MemberStatus {
                        state,
                        custom,
                        sent_ms,
                    },
                );
            }
        }
        self.refresh_status_view(space, sender, step);
    }

    /// Apply `sender`'s screen-share state on `space` (from an inbound
    /// [`MemberState`], or our own from [`Self::send_screen_share`]) and emit
    /// [`EngineEvent::ScreenShareChanged`] when it CHANGES. A member we hold nothing for
    /// counts as not sharing, so a heartbeat from someone who never shared emits
    /// nothing. Reorder-guarded by `sent_ms` (an older beat never undoes a newer one).
    /// Every heartbeat repeats the state, so a lost transition beat is corrected by the
    /// next heartbeat. Pure in-memory; never logs/stores/relays.
    pub(super) fn apply_screen_share(
        &mut self,
        space: &SpaceId,
        sender: &IdentityId,
        device: DeviceId,
        sharing: bool,
        sent_ms: u64,
        step: &mut EngineStep,
    ) {
        // Per device; the account shares while ANY of its devices does, so a
        // sibling's beat never ends another device's share (docs/sync-model.md, F4).
        let devices = self
            .screen_share
            .entry(space.clone())
            .or_default()
            .entry(sender.clone())
            .or_default();
        if let Some(&(_, last_ms)) = devices.get(&device) {
            if sent_ms < last_ms {
                return;
            }
        }
        let previous = devices.values().any(|&(on, _)| on);
        devices.insert(device, (sharing, sent_ms));
        let now = devices.values().any(|&(on, _)| on);
        if now != previous {
            step.events.push(EngineEvent::ScreenShareChanged {
                space: space.clone(),
                identity: sender.clone(),
                sharing: now,
            });
        }
    }
}
