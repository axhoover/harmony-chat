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
    /// Per-space wall-clock ms at which the roster grew (another member's commit
    /// added someone) and we have not beaten since: the next presence sweep beats
    /// there once [`MEMBER_ADDED_BEAT_DELAY_MS`] has passed. A newcomer's own
    /// arrival beat can reach us while we are still one epoch behind (before we
    /// apply its add), and is then dropped; without this nobody answered it and
    /// the newcomer and we saw each other as "unknown" until the 5-minute
    /// heartbeat (seen with four instances).
    pub(crate) owed_beat_ms: HashMap<SpaceId, u64>,
    /// The app is in the background ([`Command::SetForeground`]): we said goodbye, and
    /// no "online" beat goes out until it comes back.
    pub(crate) in_background: bool,
    /// The app is off the screen ([`Command::SetForeground`] with `false`) but we stay
    /// online because a call is running (an iPhone keeps a call's app alive in the
    /// background). When the last call ends we say goodbye then.
    pub(crate) off_screen: bool,
}

/// How long after the roster grows before we beat there (see
/// [`SignalState::owed_beat_ms`]): long enough for the newcomer to finish its
/// join and subscribe to the space.
pub(crate) const MEMBER_ADDED_BEAT_DELAY_MS: u64 = 5_000;

/// Pure: whether a beat owed since `owed_ms` (see [`SignalState::owed_beat_ms`])
/// is due at `now_ms`, given our last beat on the space at `last_beat_ms`. A beat
/// sent after the roster grew already answered the newcomer.
pub(crate) fn owed_beat_due(owed_ms: u64, last_beat_ms: Option<u64>, now_ms: u64) -> bool {
    let answered =
        last_beat_ms.is_some_and(|last| last >= owed_ms.saturating_add(MEMBER_ADDED_BEAT_DELAY_MS));
    !answered && now_ms.saturating_sub(owed_ms) >= MEMBER_ADDED_BEAT_DELAY_MS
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
        // In the background we said goodbye: a heartbeat must not undo it.
        if online && self.signals.in_background {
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
        for space in beat_spaces(engine) {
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
            let owed = self.signals.owed_beat_ms.get(&space).copied();
            let owed_due = owed.is_some_and(|owed| {
                owed_beat_due(owed, self.signals.last_beat_ms.get(&space).copied(), now)
            });
            if owed_due || now.saturating_sub(last) >= gap {
                self.beat_space(engine, &space, true).await;
            }
            if owed.is_some_and(|owed| now.saturating_sub(owed) >= MEMBER_ADDED_BEAT_DELAY_MS) {
                self.signals.owed_beat_ms.remove(&space);
            }
        }
    }

    /// Broadcast a clean-quit goodbye (offline beat) on every active space.
    pub(crate) async fn broadcast_goodbye<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        for space in beat_spaces(engine) {
            self.beat_space(engine, &space, false).await;
        }
    }

    /// The app left the screen (`foreground = false`) or came back: say goodbye on
    /// every active space and hold the heartbeats, or beat online everywhere again.
    pub(crate) async fn set_foreground<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        foreground: bool,
    ) {
        self.signals.off_screen = !foreground;
        if !foreground {
            // A phone may be stopped by its OS while off the screen, with no
            // shutdown: write what still waits for a throttle now (R17).
            self.flush_personal_now(engine).await;
        }
        if foreground {
            self.signals.in_background = false;
            for space in engine.active_spaces() {
                self.beat_space(engine, &space, true).await;
            }
        } else if !self.call.media_spaces.is_empty() {
            // In a call the phone keeps running (its audio session holds the app in
            // the background), and the others still hear us: stay online until the
            // call ends ([`Self::goodbye_if_off_screen`]).
            tracing::info!("app left the screen during a call; staying online");
        } else {
            self.signals.in_background = true;
            self.broadcast_goodbye(engine).await;
        }
    }

    /// After a call ended: if the app is off the screen and no call is left, say the
    /// goodbye [`Self::set_foreground`] held back for the call.
    pub(crate) async fn goodbye_if_off_screen<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        if self.signals.off_screen
            && !self.signals.in_background
            && self.call.media_spaces.is_empty()
        {
            self.signals.in_background = true;
            self.broadcast_goodbye(engine).await;
        }
    }

    /// Announce a change of our manual status on every active space NOW (the
    /// engine already holds the new value, see [`Engine::set_status`]), rather than
    /// waiting for the next heartbeat.
    pub(crate) async fn broadcast_status<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        for space in beat_spaces(engine) {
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

/// The spaces we beat on: every active space but direct conversations, whose
/// frames ride other spaces and where presence would cost an envelope per beat.
fn beat_spaces<S: RunnerStore>(engine: &Engine<S>) -> Vec<SpaceId> {
    engine
        .active_spaces()
        .into_iter()
        .filter(|s| !engine.is_direct(s))
        .collect()
}
