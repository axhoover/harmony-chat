//! Signal-lane beats: member-state heartbeats (presence, manual status, screen share and
//! protocol version in one beat), the goodbye on quit, and the typing throttle.

use super::*;

/// Signal-lane beat throttles and our own manual status.
pub(crate) struct SignalState {
    /// Minimum gap since last activity before the periodic sweep re-beats a channel
    /// (see [`LoopState::on_presence_tick`]).
    pub(crate) presence_interval: Duration,
    /// Per-channel wall-clock ms of the last member-state beat WE sent there. Drives
    /// the periodic throttle (with [`LoopState::last_self_msg_ms`]) and the
    /// reply-handshake debounce.
    pub(crate) last_beat_ms: HashMap<ChannelId, u64>,
    /// Per-channel wall-clock ms of the last chat message WE sent there. A message
    /// announces our liveness, so it defers the next periodic heartbeat.
    pub(crate) last_self_msg_ms: HashMap<ChannelId, u64>,
    /// Per-channel wall-clock ms of the last typing beat WE sent there (the throttle
    /// anchor for [`Command::Typing`]; see [`should_send_typing`]).
    pub(crate) last_typing_ms: HashMap<ChannelId, u64>,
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
    /// Broadcast our whole member state on `channel` (online, manual status, screen
    /// share and protocol version, in one signal-lane beat) and record that we
    /// announced there (so the periodic sweep and reply debounce see it). The engine
    /// emits an `origin`-less live [`Outbound`] (no send-outcome tracking); a beat
    /// that cannot reach the overlay is simply lost, which is fine: the next
    /// heartbeat repeats the whole state.
    pub(crate) async fn beat_channel<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: &ChannelId,
        online: bool,
    ) {
        let now = now_ms();
        match engine.send_member_state(channel, online, now) {
            Ok(step) => {
                // Only an "online" beat counts as an activity timestamp; a goodbye is
                // a teardown signal.
                if online {
                    self.signals.last_beat_ms.insert(channel.clone(), now);
                }
                self.drain(step).await;
            }
            Err(e) => tracing::warn!(error = %e, ?channel, "member-state beat failed"),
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
                self.beat_channel(engine, &channel, true).await;
            }
        }
    }

    /// Broadcast a clean-quit goodbye (offline beat) on every active channel.
    pub(crate) async fn broadcast_goodbye<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        for channel in engine.active_channels() {
            self.beat_channel(engine, &channel, false).await;
        }
    }

    /// Announce a change of our manual status on every active channel NOW (the
    /// engine already holds the new value, see [`Engine::set_status`]), rather than
    /// waiting for the next heartbeat.
    pub(crate) async fn broadcast_status<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        for channel in engine.active_channels() {
            self.beat_channel(engine, &channel, true).await;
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
                // A peer just came online: reply with our whole state so the newcomer
                // learns our presence, status, share state and version at once.
                self.beat_channel(engine, &channel, true).await;
            }
        }
    }
}
