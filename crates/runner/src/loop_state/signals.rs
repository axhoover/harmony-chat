//! Signal-lane beats: presence heartbeats, the protocol version, manual status, goodbye on quit, and the typing throttle.

use super::*;

/// Signal-lane beat throttles and our own manual status.
pub(crate) struct SignalState {
    /// Minimum gap since last activity before the periodic sweep re-beats a channel
    /// (see [`LoopState::on_presence_tick`]).
    pub(crate) presence_interval: Duration,
    /// Minimum gap before the periodic sweep RE-advertises our protocol version on a
    /// channel (see [`LoopState::beat_channel`] / [`should_send_version`]). The version is
    /// constant for the session, so unlike presence it need not ride every heartbeat.
    pub(crate) version_interval: Duration,
    /// Per-channel wall-clock ms of the last presence beat WE sent there. Drives the
    /// periodic throttle (with [`LoopState::last_self_msg_ms`]) and the reply-handshake
    /// debounce.
    pub(crate) last_beat_ms: HashMap<ChannelId, u64>,
    /// Per-channel wall-clock ms of the last protocol-VERSION beat WE sent there.
    /// Throttles the periodic version re-advertisement (the version never changes
    /// mid-session, so re-sending it on every presence heartbeat is wasted app frames
    /// + MLS ratchet generations). A (re)connect re-advertises regardless.
    pub(crate) last_version_ms: HashMap<ChannelId, u64>,
    /// Per-channel wall-clock ms of the last manual-STATUS beat WE sent there. Throttles
    /// the periodic status re-advertisement on the SAME cadence as the version beat
    /// (status rarely changes): a status CHANGE broadcasts immediately via
    /// [`LoopState::broadcast_status`], a (re)connect re-advertises, and the quiet sweep only
    /// repeats it at [`LoopState::version_interval`] so a quiet channel stops doubling frames.
    pub(crate) last_status_ms: HashMap<ChannelId, u64>,
    /// Our OWN current manual presence state (Active/Away/Dnd), broadcast on each status
    /// beat. Defaults to [`PresenceState::Active`]; updated by [`Command::SetStatus`].
    pub(crate) status_state: PresenceState,
    /// Our OWN current custom status message (empty = none), broadcast alongside
    /// [`LoopState::status_state`]. Validated/capped before it is stored (see the
    /// `SetStatus` handler).
    pub(crate) status_custom: String,
    /// Per-channel wall-clock ms of the last chat message WE sent there. A message
    /// announces our liveness, so it defers the next periodic heartbeat.
    pub(crate) last_self_msg_ms: HashMap<ChannelId, u64>,
    /// Per-channel wall-clock ms of the last typing beat WE sent there (the throttle
    /// anchor for [`Command::Typing`]; see [`should_send_typing`]).
    pub(crate) last_typing_ms: HashMap<ChannelId, u64>,
}

/// Pure decision for whether to (re)advertise our protocol version on a channel
/// (Compat-M3 throttle): send when `force` (a (re)connect — a newly-reached peer must
/// learn our version), when we have NEVER beaten the version there (`last_ms` is
/// `None`), or when at least `interval_ms` has elapsed since the last version beat.
/// Deterministic with no I/O — unit-tested directly. See [`LoopState::beat_channel`].
pub(crate) fn should_send_version(
    last_ms: Option<u64>,
    now_ms: u64,
    interval_ms: u64,
    force: bool,
) -> bool {
    if force {
        return true;
    }
    match last_ms {
        None => true,
        Some(last) => now_ms.saturating_sub(last) >= interval_ms,
    }
}

/// Pure decision for whether a keystroke on a channel should send a typing beat:
/// yes when we have never beaten there, when at least `interval_ms` passed since the
/// last beat, or when we sent a message after it (receivers clear the indicator on
/// that message, so the next draft must announce itself again at once).
pub(crate) fn should_send_typing(
    last_typing_ms: Option<u64>,
    last_message_ms: Option<u64>,
    now_ms: u64,
    interval_ms: u64,
) -> bool {
    match last_typing_ms {
        None => true,
        Some(last) => {
            now_ms.saturating_sub(last) >= interval_ms
                || last_message_ms.is_some_and(|sent| sent >= last)
        }
    }
}

impl LoopState {
    /// Broadcast one presence beat on `channel` and record that we announced there
    /// (so the periodic sweep and reply debounce see it). The engine emits an
    /// `origin`-less live [`Outbound`] (no send-outcome tracking); a beat that
    /// cannot reach the overlay is simply lost — fine for an ephemeral signal.
    ///
    /// `force_version` forces the protocol-version beat alongside an ONLINE presence
    /// beat: a (re)connect passes `true` (so a peer we newly reach learns our version
    /// immediately); the periodic sweep passes `false` and the version then rides at
    /// most once per [`Self::version_interval`] (the version never changes
    /// mid-session, so re-advertising it every heartbeat is wasted app frames).
    pub(crate) async fn beat_channel<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: &ChannelId,
        online: bool,
        force_version: bool,
    ) {
        let now = now_ms();
        match engine.send_presence(channel, online, now) {
            Ok(step) => {
                // Only an "online" beat counts as an activity timestamp; a goodbye is
                // a teardown signal.
                if online {
                    self.signals.last_beat_ms.insert(channel.clone(), now);
                }
                self.drain(step).await;
            }
            Err(e) => tracing::warn!(error = %e, ?channel, "presence beat failed"),
        }
        // Advertise our wire-protocol version alongside an ONLINE heartbeat
        // (Compat-M3, DEFERRED.md #93): one extra skippable app frame so peers learn
        // our generation and an OLDER build can warn its user to update. Skipped on a
        // goodbye (`!online`) — we are leaving. THROTTLED on the periodic sweep
        // (`force_version == false`) to [`Self::version_interval`] so a quiet channel
        // stops doubling presence traffic; a (re)connect (`force_version == true`)
        // always re-advertises. Ephemeral like presence: never logged, never
        // relay-observed.
        if online {
            let interval = self.signals.version_interval.as_millis() as u64;
            let last = self.signals.last_version_ms.get(channel).copied();
            if should_send_version(last, now, interval, force_version) {
                match engine.send_version(channel, now) {
                    Ok(step) => {
                        self.signals.last_version_ms.insert(channel.clone(), now);
                        self.drain(step).await;
                    }
                    Err(e) => tracing::warn!(error = %e, ?channel, "version beat failed"),
                }
            }
            // Re-advertise our MANUAL status on the SAME throttle as the version beat
            // (status rarely changes; an actual CHANGE broadcasts immediately via
            // `broadcast_status`). A (re)connect (`force_version`) re-advertises so a
            // newly-reached peer learns it; the quiet sweep repeats it at most once per
            // `version_interval`. Ephemeral like presence — never logged/relayed.
            let last = self.signals.last_status_ms.get(channel).copied();
            if should_send_version(last, now, interval, force_version) {
                match engine.send_status(
                    channel,
                    self.signals.status_state,
                    &self.signals.status_custom,
                    now,
                ) {
                    Ok(step) => {
                        self.signals.last_status_ms.insert(channel.clone(), now);
                        self.drain(step).await;
                    }
                    Err(e) => tracing::warn!(error = %e, ?channel, "status beat failed"),
                }
            }
        }
    }

    /// Periodic presence sweep: heartbeat each active channel we have NOT announced
    /// on (a sent message or beat) within [`Self::presence_interval`]. A channel we
    /// are actively chatting on is skipped — the messages already prove we are here.
    pub(crate) async fn on_presence_tick<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = now_ms();
        let gap = self.signals.presence_interval.as_millis() as u64;
        for channel in engine.active_channels() {
            let last = self
                .signals
                .last_beat_ms
                .get(&channel)
                .copied()
                .unwrap_or(0)
                .max(
                    self.signals
                        .last_self_msg_ms
                        .get(&channel)
                        .copied()
                        .unwrap_or(0),
                );
            if now.saturating_sub(last) >= gap {
                // The periodic sweep does NOT force the version beat — it rides at most
                // once per `version_interval`, so a quiet channel stops doubling frames.
                self.beat_channel(engine, &channel, true, false).await;
            }
        }
    }

    /// Broadcast a clean-quit goodbye (offline beat) on every active channel.
    pub(crate) async fn broadcast_goodbye<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        for channel in engine.active_channels() {
            // A goodbye is `!online`, so no version beat rides it regardless of `force`.
            self.beat_channel(engine, &channel, false, false).await;
        }
    }

    /// Broadcast our CURRENT manual status (the just-set [`Self::status_state`] +
    /// [`Self::status_custom`]) on every active channel NOW — the immediate push when
    /// the user changes their status, distinct from the throttled re-advertise in
    /// [`Self::beat_channel`]. Records the send time so the periodic sweep does not
    /// redundantly re-send it. The custom was already validated by the `SetStatus`
    /// handler, so `send_status` should not reject it here.
    pub(crate) async fn broadcast_status<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = now_ms();
        for channel in engine.active_channels() {
            match engine.send_status(
                &channel,
                self.signals.status_state,
                &self.signals.status_custom,
                now,
            ) {
                Ok(step) => {
                    self.signals.last_status_ms.insert(channel.clone(), now);
                    self.drain(step).await;
                }
                Err(e) => tracing::warn!(error = %e, ?channel, "status beat failed"),
            }
        }
    }

    /// The reply half of the presence handshake: for every channel where `step`
    /// reports a peer that just came ONLINE, announce ourselves back (so the
    /// newcomer learns us promptly) — debounced per channel so a burst of peers
    /// appearing at once coalesces into a single reply. A no-op if we are offline on
    /// the channel (the beat is simply lost). Engine-driven beats here are NOT bound
    /// by the periodic gap; this is what makes presence snappy on (re)connect.
    pub(crate) async fn reply_to_new_presence<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        step: &EngineStep,
    ) {
        let now = now_ms();
        // Distinct channels with a peer that flipped online this step.
        let mut channels: Vec<ChannelId> = Vec::new();
        for event in &step.events {
            if let EngineEvent::PresenceChanged {
                channel,
                online: true,
                ..
            } = event
            {
                if !channels.contains(channel) {
                    channels.push(channel.clone());
                }
            }
        }
        for channel in channels {
            let last = self
                .signals
                .last_beat_ms
                .get(&channel)
                .copied()
                .unwrap_or(0);
            if now.saturating_sub(last) >= PRESENCE_REPLY_DEBOUNCE_MS {
                // A peer just came online: reply with presence AND force the version
                // beat so the newcomer (a peer we newly reach) learns our generation.
                // This is event-driven, not the quiet sweep, so it does not contribute
                // to the per-heartbeat doubling the throttle removes.
                self.beat_channel(engine, &channel, true, true).await;
            }
        }
    }
}
