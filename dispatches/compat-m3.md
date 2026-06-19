DISPATCH — Refinement phase, Compat-M3: protocol-version skew warning (#93)

== AUTOMATION NOTE (read first) ==
You are a fresh, headless instance run by an orchestrator. Scope: implement this dispatch and
run `cargo xtask ci` until it is GREEN, then STOP. Do NOT commit, do NOT push, do NOT touch git
at all — the orchestrator reviews your working-tree changes, re-runs the gates, and commits. You
have file-edit + cargo tools only. If you hit a genuine design ambiguity the dispatch doesn't
resolve, make the most conservative choice, implement it, and note it clearly in your final
summary for the orchestrator (do not block).

== Context ==
harmony-chat is a P2P, E2E-encrypted, serverless group chat in Rust. A channel == an MLS group.
Read CLAUDE.md (the cross-version compat contract + the AppEnvelope wire codec added in
Compat-M1/M2; the AppPayload rail; presence) and DEFERRED.md #93 first. Verify every symbol
against the actual tree before editing — the repo is the source of truth (grep the symbols;
line numbers drift).

This is Compat-M3, the LAST rung of the #93 cross-version ladder. M1 made unknown top-level
AppPayload KINDS skippable; M2 made unknown Content variants degrade to a placeholder. M3 adds
the human-facing half: peers exchange their wire-protocol VERSION, and the UI shows a
non-blocking "a peer is on a newer version — update" banner. Receiver-side only (no
down-conversion). Commit nothing.

== Settled design (build exactly this) ==
- A new SKIPPABLE AppPayload kind carries the sender's protocol version, so it rides Compat-M1's
  envelope-skip: a pre-M3 peer simply SKIPS it (never breaks). Do NOT add a field to PresenceBeat
  (that would itself break cross-version presence decode — the very problem #93 fixes).
- A monotonic `PROTOCOL_VERSION: u32` constant in the engine = the current wire-protocol
  generation. Set it to a sensible current value (2, reflecting the V2 envelope / content-ext
  era) and DOCUMENT that it is BUMPED on every future wire-format change. Comparing versions is
  the whole mechanism: if a peer advertises a version > ours, they have a newer wire we may not
  fully understand → warn the local user to update.
- Like presence/speaking, the surfaced signal is FLIP-ONLY (emit only on a newly-detected
  state change, never per beat).
- M3 ships the MACHINERY; no warning fires today (every current peer is the same version) — it
  fires once a future change bumps PROTOCOL_VERSION in a mixed deployment. Exercise it in tests
  with a synthetic higher-version beat (exactly how M1/M2 shipped their envelopes ahead of need).

== Work items (by crate) ==

1) core-types (crates/core-types/src/message.rs)
   - Add `pub struct VersionBeat { pub protocol: u32 }` (Clone, Copy, Debug, PartialEq, Eq,
     Serialize, Deserialize) — the payload announcing a sender's wire-protocol version. Document
     it rides the AppPayload rail like PresenceBeat: ephemeral, never logged, never relayed for
     store-and-forward.
   - Add `Version(VersionBeat)` as a new `AppPayload` variant (append; AppPayload variants are
     not content-addressed, but keep additive order tidy). Mirror the Presence variant's docs.

2) engine (crates/engine/src/engine.rs)
   - `pub const PROTOCOL_VERSION: u32 = 2;` with a doc: bump on every wire-format change; it is
     the value advertised in a VersionBeat and compared against inbound ones.
   - Registry: add `const KIND_VERSION: u32 = 4;` to the append-only AppEnvelope kind registry
     (KIND_CHAT=0/PROFILE=1/PRESENCE=2/CHAT_EXT=3/VERSION=4); encode_payload maps
     AppPayload::Version -> (KIND_VERSION, postcard(VersionBeat)); decode_envelope maps it back.
     (An older peer that doesn't know KIND_VERSION already returns Ok(None) and skips it — verify
     no other change is needed for that path.)
   - `pub fn send_version(&mut self, channel: &ChannelId, now_ms: u64) -> Result<EngineStep,
     EngineError>` mirroring `send_presence`: encode AppPayload::Version(VersionBeat{ protocol:
     PROTOCOL_VERSION }) and emit ONE live Outbound (broadcast). NEVER relay.observe it (ephemeral,
     like presence).
   - Receive: in process_live's app-frame routing, handle AppPayload::Version(beat): record the
     sender's protocol per (channel, identity) in a new in-memory map, and if beat.protocol >
     PROTOCOL_VERSION AND this is a newly-detected "ahead" state for that identity, push a
     FLIP-ONLY `EngineEvent::PeerVersionAhead { channel, identity, peer_protocol }`. Never log,
     never store, never relay (mirror the Presence arm exactly). A Version beat is also a liveness
     signal? No — keep it minimal: do NOT touch presence state from it.
   - Add `EngineEvent::PeerVersionAhead { channel: ChannelId, identity: IdentityId,
     peer_protocol: u32 }` (engine/src/types.rs), documented as runner/engine-emitted, flip-only.
   - leave_channel: drop the per-channel version map (like the other per-channel state).

3) runner (crates/runner/src/{lib.rs,loop_state.rs})
   - Send a Version beat on the SAME cadence/triggers the runner already sends a presence beat
     (e.g. on overlay (re)connect and the periodic presence sweep). Reuse the presence plumbing:
     wherever the runner calls the engine's presence send, also call `engine.send_version(..)` and
     drain it. Keep it cheap — one extra app frame alongside presence.
   - The runner's event_router already forwards unknown EngineEvents to the app (catch-all), so
     PeerVersionAhead reaches the app with no extra runner code — CONFIRM that and add nothing
     unless the router exhaustively matches.

4) app (crates/app/src/{main.rs,state.rs,assets/main.css})
   - Track a set of channels (or peers) for which a newer-version peer was detected: a
     `version_ahead: Signal<HashSet<ChannelId>>` (or a small map) in Ui.
   - Event-pump arm for EngineEvent::PeerVersionAhead -> mark it; ChannelLeft -> clear it.
   - Render a NON-BLOCKING, dismissible banner (near the channel header or composer) when the
     selected channel has a newer-version peer: e.g. "A peer is on a newer version of Harmony —
     update to stay compatible." Muted/info styling; never blocks input. CSS in main.css.

== Tests (deterministic engine tests REQUIRED; GUI is build-and-run) ==
- core-types: VersionBeat / AppPayload::Version round-trip.
- engine:
  1. Round-trip: encode_payload(Version) -> decode_payload == Some(Version(beat)).
  2. A synthetic inbound Version beat with protocol > PROTOCOL_VERSION emits exactly ONE
     PeerVersionAhead (flip-only: a second identical beat emits nothing); a beat with protocol <=
     PROTOCOL_VERSION emits nothing.
  3. The Version beat is NOT logged and NOT relay-observed (assert no store append / no buffered
     frame), mirroring presence.
  4. An OLDER peer's decode (a frame with an UNKNOWN AppEnvelope kind) still returns Ok(None) /
     skips — i.e. KIND_VERSION is skippable (you can assert decode of a kind-99 frame is Ok(None),
     which already holds from M1; just confirm KIND_VERSION doesn't regress it).

== Docs ==
- CLAUDE.md: note PROTOCOL_VERSION + the version-beat (new skippable KIND_VERSION) + the
  flip-only PeerVersionAhead, and the rule "bump PROTOCOL_VERSION on every wire-format change."
- DEFERRED.md #93: mark Compat-M3 DONE; #93 cross-version compat ladder (M1 envelope / M2
  content placeholder / M3 version warning) is COMPLETE for the receiver-skip + warn design;
  note that sender-side down-conversion / capability negotiation remains the deferred upgrade
  (ties #61), and the in-app auto-UPDATE itself is still #94 (gated on public repo + packaging).

== Standards ==
No unwrap/expect/panic in non-test code — typed thiserror, bubble with `?`. Engine stays sans-io
+ pure (new tests need no network/clock/crypto). Run `cargo xtask ci` until GREEN. Do NOT add a
dependency. Then STOP — leave everything UNCOMMITTED for the orchestrator (no git).

== Final summary to print ==
List the files changed, the new symbols (PROTOCOL_VERSION, KIND_VERSION, VersionBeat,
AppPayload::Version, EngineEvent::PeerVersionAhead, send_version), the test names added, the
`cargo xtask ci` result, and any conservative choice you made that the orchestrator should
double-check.
