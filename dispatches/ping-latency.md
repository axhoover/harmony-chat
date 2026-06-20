DISPATCH — Feature: call-scoped ping / latency display (free RTT from media connections)

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement + run `cargo xtask ci` to GREEN, then
STOP — no commit/push/git. File-edit + cargo tools only. The CallView display is build-and-run
(DEFERRED #16) — compile + clippy-clean + unit-test the pure bits, and note what a human verifies
live. If ambiguous, choose conservatively, implement, note it.

== Context ==
harmony-chat is a P2P E2E Rust group chat; channel == MLS group. Read CLAUDE.md (the two planes;
attestation). STUDY:
- `crates/transport/src/iroh.rs`: `media_connections: Mutex<HashMap<IdentityId, MediaConn>>`
  (keyed BY IdentityId), `connect_media` / `send_media_frame` / `disconnect_media`. The held
  `MediaConn` wraps an `iroh::endpoint::Connection`, which has `.rtt() -> Duration`.
- `crates/runner/src/loop_state.rs`: `media_peers: HashMap<ChannelId, HashSet<IdentityId>>` (who
  we have a media connection to per channel), the select!/timer loop (presence sweep, mix pump),
  and how runner-emitted events (e.g. SpeakingChanged, PeerVersionAhead) flow to the app.
- `crates/app/src/main.rs`: `CallView` + the reusable `Participant` tile; `state.rs` Ui signals;
  the event pump.

SETTLED design = CALL-SCOPED RTT, free, no new protocol: read iroh's `Connection.rtt()` from the
existing per-peer media connection (which only exists during a call) and show it per participant.
Latency to non-call members (message-plane gossip, multi-hop) is deliberately NOT shown (would
need an app-level ping = traffic). No fork.

== Work items ==

1) transport (crates/transport/src/iroh.rs)
   - Add `pub fn media_rtt(&self, to: &IdentityId) -> Option<Duration>`: lock media_connections,
     look up `to`, return its `Connection.rtt()` (None if no connection). Pure read, no I/O.
     (A bulk `media_rtts(&self) -> Vec<(IdentityId, Duration)>` is fine too if cleaner for the
     runner's poll — your call.) Add a small transport test if feasible (a connected pair has
     Some(rtt); an absent peer is None) — if the test harness can't easily form a media
     connection, skip and note it.

2) engine types (crates/engine/src/types.rs)
   - Add `EngineEvent::PeerRtt { channel: ChannelId, identity: IdentityId, rtt_ms: u32 }`,
     documented as RUNNER-emitted (the engine never sees transport RTT), periodic (not per
     change). Mirror the SpeakingChanged / PeerVersionAhead doc style.

3) runner (crates/runner/src/loop_state.rs)
   - Add a periodic RTT poll (~2 s; a new timer in the select! loop, or piggyback an existing
     ~1-2 s tick — mirror the presence-sweep/mix-pump timer pattern). On each tick, for every
     channel with an ACTIVE call and each identity in `media_peers[channel]`, query
     `transport.media_rtt(id)`; if Some(d), emit `EngineEvent::PeerRtt { channel, identity,
     rtt_ms: d.as_millis() as u32 }` to the app. Only poll when there is at least one active call
     (no work otherwise). Per-tick emission is fine (CallView re-renders ~every 2 s — negligible);
     do NOT emit for peers with no connection.

4) app (crates/app/src/{main.rs,state.rs,assets/main.css})
   - Ui state: `rtt: Signal<HashMap<IdentityId, u32>>` (per-peer ms; call-scoped). Event-pump arm
     for PeerRtt → upsert. Clear a channel's entries on end-call / leave / when a participant
     drops (or just let stale entries be overwritten; clear the whole map when no call is active).
   - CallView `Participant` tile: show the ping (e.g. "45 ms") for that identity when present,
     small + muted near the name. Absent (no RTT yet, or self) → show nothing.
   - CSS: a small `.participant-rtt` muted label.

== Tests ==
- Pure: a tiny helper formatting/clamping rtt_ms → label if you add one; otherwise the transport
  media_rtt test (above) + the build-and-run acceptance cover it. Keep non-test code panic-free.

== Acceptance (build + run) ==
In a call, each remote participant tile shows an estimated ping that updates every ~2 s; it
disappears when the call ends; no ping is shown for message-only (non-call) members.

== Docs ==
- CLAUDE.md / DEFERRED.md: note call-scoped ping is shown from iroh Connection.rtt() on the media
  connections (free, no new protocol); message-plane (non-call) latency is NOT shown (would need
  an app-level ping — deliberately not added).

== Standards ==
No unwrap/expect/panic in non-test code — typed errors, `?` (the transport lock + rtt read must
not panic). No new dependency. Two-plane separation intact (this only READS the media
connection's RTT; no engine/media-core change). Run `cargo xtask ci` until GREEN, then STOP —
leave everything UNCOMMITTED for the orchestrator (no git).

== Final summary to print ==
Files changed; new symbols (media_rtt, EngineEvent::PeerRtt, the rtt Ui signal, the poll timer);
test names; the `cargo xtask ci` result; what a human verifies live (ping shows per call
participant, updates, clears on end-call); and any conservative choice to double-check (esp. the
poll cadence + where the timer hooks into the loop).
