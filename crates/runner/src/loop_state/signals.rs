//! Signal-lane beats: member-state heartbeats (presence, manual status, screen share and
//! protocol version in one beat), the goodbye on quit, and the typing throttle.

use super::*;

/// Signal-lane beat throttles and our own manual status.
pub(crate) struct SignalState {
    /// Minimum gap since last activity before the periodic sweep re-beats a space
    /// (see [`LoopState::on_presence_tick`]).
    pub(crate) presence_interval: Duration,
    /// Per-space wall-clock ms of the last member-state beat WE sent there. Drives
    /// the periodic throttle (with [`LoopState::last_self_msg_ms`]) and the
    /// reply-handshake debounce.
    pub(crate) last_beat_ms: HashMap<SpaceId, u64>,
    /// Per-space wall-clock ms of the last chat message WE sent there. A message
    /// announces our liveness, so it defers the next periodic heartbeat.
    pub(crate) last_self_msg_ms: HashMap<SpaceId, u64>,
    /// Per-space wall-clock ms of the last typing beat WE sent there (the throttle
    /// anchor for [`Command::Typing`]; see [`should_send_typing`]).
    pub(crate) last_typing_ms: HashMap<SpaceId, u64>,
}

/// Pure decision for whether a keystroke on a space should send a typing beat:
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
    /// Broadcast our whole member state on `space` (online, manual status, screen
    /// share and protocol version, in one signal-lane beat) and record that we
    /// announced there (so the periodic sweep and reply debounce see it). The engine
    /// emits an `origin`-less live [`Outbound`] (no send-outcome tracking); a beat
    /// that cannot reach the overlay is simply lost, which is fine: the next
    /// heartbeat repeats the whole state.
    pub(crate) async fn beat_space<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
        online: bool,
    ) {
        // A deleted space is hidden while it relays its deletion: nobody is
        // shown online there (DEFERRED.md #119).
        if online && engine.space_deletion(space).is_some() {
            return;
        }
        let now = now_ms();
        match engine.send_member_state(space, online, now) {
            Ok(step) => {
                // Only an "online" beat counts as an activity timestamp; a goodbye is
                // a teardown signal.
                if online {
                    self.signals.last_beat_ms.insert(space.clone(), now);
                }
                self.drain(step).await;
            }
            Err(e) => tracing::warn!(error = %e, ?space, "member-state beat failed"),
        }
    }

    /// Periodic presence sweep: heartbeat each active space we have NOT announced
    /// on (a sent message or beat) within [`Self::presence_interval`]. A space we
    /// are actively chatting on is skipped — the messages already prove we are here.
    pub(crate) async fn on_presence_tick<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = now_ms();
        let gap = self.signals.presence_interval.as_millis() as u64;
        for space in engine.active_spaces() {
            let last = self
                .signals
                .last_beat_ms
                .get(&space)
                .copied()
                .unwrap_or(0)
                .max(
                    self.signals
                        .last_self_msg_ms
                        .get(&space)
                        .copied()
                        .unwrap_or(0),
                );
            if now.saturating_sub(last) >= gap {
                self.beat_space(engine, &space, true).await;
            }
        }
    }

    /// Broadcast a clean-quit goodbye (offline beat) on every active space.
    pub(crate) async fn broadcast_goodbye<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        for space in engine.active_spaces() {
            self.beat_space(engine, &space, false).await;
        }
    }

    /// Announce a change of our manual status on every active space NOW (the
    /// engine already holds the new value, see [`Engine::set_status`]), rather than
    /// waiting for the next heartbeat.
    pub(crate) async fn broadcast_status<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        for space in engine.active_spaces() {
            self.beat_space(engine, &space, true).await;
        }
    }

    /// The reply half of the presence handshake: for every space where `step`
    /// reports a peer that just came ONLINE, announce ourselves back (so the
    /// newcomer learns us promptly) — debounced per space so a burst of peers
    /// appearing at once coalesces into a single reply. The debounce grows with
    /// the roster ([`crate::presence_reply_debounce_ms`]) so a large space's
    /// arrivals do not cost every member a flood of beats. A no-op if we are offline on
    /// the space (the beat is simply lost). Engine-driven beats here are NOT bound
    /// by the periodic gap; this is what makes presence snappy on (re)connect.
    pub(crate) async fn reply_to_new_presence<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        step: &EngineStep,
    ) {
        let now = now_ms();
        // Distinct spaces with a peer that flipped online this step.
        let mut spaces: Vec<SpaceId> = Vec::new();
        for event in &step.events {
            if let EngineEvent::PresenceChanged {
                space,
                online: true,
                ..
            } = event
            {
                if !spaces.contains(space) {
                    spaces.push(space.clone());
                }
            }
        }
        for space in spaces {
            let last = self.signals.last_beat_ms.get(&space).copied().unwrap_or(0);
            let debounce = crate::presence_reply_debounce_ms(engine.members(&space).len());
            if now.saturating_sub(last) >= debounce {
                // A peer just came online: reply with our whole state so the newcomer
                // learns our presence, status, share state and version at once.
                self.beat_space(engine, &space, true).await;
            }
        }
    }
}
