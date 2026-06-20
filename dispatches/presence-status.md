DISPATCH — Feature: presence states + custom status + offline alerts

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement + run `cargo xtask ci` to GREEN, then
STOP — no commit/push/git. File-edit + cargo tools only. UI is build-and-run (DEFERRED #16):
compile + clippy-clean + unit-test the pure bits, note what a human verifies live. If ambiguous,
choose conservatively, implement, note it.

== Context ==
harmony-chat is a P2P E2E Rust group chat; channel == MLS group. Read CLAUDE.md (the AppPayload
rail; the cross-version compat ladder — adding presence info MUST ride a NEW SKIPPABLE kind, not
a field on PresenceBeat, or it breaks cross-version presence decode, #93). STUDY:
- `crates/core-types/src/message.rs`: `PresenceBeat { online, sent_ms }`, `AppPayload`
  (Chat/Profile/Presence/Version), and how the VERSION beat was added as a skippable kind.
- `crates/engine/src/engine.rs`: the AppEnvelope kind registry (KIND_CHAT=0/PROFILE=1/PRESENCE=2
  /CHAT_EXT=3/VERSION=4), `send_presence`/`send_version`, `apply_presence` (+ its flip-only
  `EngineEvent::PresenceChanged`), and how presence is recorded per (channel, identity).
- `crates/runner/src/{lib.rs,loop_state.rs}`: `set_profile`/`set_ttl`/`set_volume` Command +
  RunnerHandle pattern; `beat_channel` (where presence/version are advertised); the goodbye path.
- `crates/app/src/main.rs`: the members sidebar (presence dot: online/offline/unknown), the user
  menu, `build_feed` (the grey call system lines = the model for an offline feed line), and
  `state.rs`/`settings.rs`.

SETTLED design: a manual PRESENCE STATE (Active / Away / DND) + an optional custom status
message, carried on a NEW SKIPPABLE kind (compat-safe; old peers just see the plain online dot).
Auto online/offline (the existing heartbeat) still decides reachability; the manual state is a
PRESENTATION overlay shown only while a peer is online. Plus: an online→offline transition
surfaces a subtle "X went offline" feed line. This is DISTINCT from the existing
`ProfileRecord.status` (a profile bio) — do NOT conflate them.

== Work items ==

1) core-types (message.rs)
   - `pub enum PresenceState { Active, Away, Dnd }` (Clone, Copy, PartialEq, Eq, Debug, Serde;
     Active = the default / no override).
   - `pub struct StatusBeat { pub state: PresenceState, pub custom: String, pub sent_ms: u64 }` —
     ephemeral like PresenceBeat (never logged, never relay-observed; `sent_ms` is the reorder
     tiebreak). Doc the `custom` cap (reuse STATUS_MAX_* or a small cap; validate length).
   - `AppPayload::Status(StatusBeat)` variant. Round-trip tests.

2) engine (engine.rs + types.rs)
   - `const KIND_STATUS: u32 = 5;` (append-only registry); encode AppPayload::Status ->
     (KIND_STATUS, postcard(beat)); decode back. Old peers skip KIND_STATUS (M1 envelope) — verify.
   - Record status per (channel, identity) in memory (mirror the presence map), reorder-guarded by
     sent_ms. Emit a FLIP-ONLY `EngineEvent::StatusChanged { channel, identity, state, custom }`
     when it changes. NEVER log / store / relay (mirror apply_presence).
   - `pub fn send_status(&mut self, channel, state: PresenceState, custom: &str, now_ms) ->
     Result<EngineStep, EngineError>` (validate custom length) — mirror send_presence/send_version.
   - Drop the per-channel status map on leave_channel.

3) runner (lib.rs + loop_state.rs)
   - Hold the local user's current status (state + custom), defaulting to Active/empty. Add
     `Command::SetStatus { state, custom, reply }` + `RunnerHandle::set_status(...)` (mirror
     set_profile): update the stored status and BROADCAST a StatusBeat to every active channel.
   - Advertise the current status on (re)connect and on the presence cadence (alongside the
     presence beat in `beat_channel`) so peers learn it and late joiners get it — reuse the
     version-beat throttle pattern if it helps, but status changes rarely so a connect +
     periodic re-advertise is fine.
   - Forward StatusChanged to the app (event_router catch-all already does — confirm).

4) app (main.rs + state.rs + settings.rs + assets/main.css)
   - SET UI: a status control (in the user menu or near the local avatar) to pick Active/Away/DND
     and type a custom message; on change call `set_status(state, custom)`. PERSIST the choice in
     Settings (e.g. `status_state`, `status_custom`, serde-default) and seed it via set_status on
     start (mirror how the profile/devices are seeded).
   - DISPLAY (members sidebar): per member, combine presence + status — if auto-OFFLINE, show the
     offline dot (manual state ignored, they're gone); if online, color the dot by state
     (Active=green, Away=amber, DND=red) and show the custom message (inline small or as the row
     title/tooltip). Keep `unknown` as today. Hold others' status in a Ui signal updated from
     StatusChanged; clear on offline / leave.
   - OFFLINE ALERT: on an online→offline transition (the existing PresenceChanged online:false),
     append a SUBTLE grey system feed line "X went offline" (model it on the call start/end
     SystemLine in build_feed). Keep it subtle and once-per-transition (no spam); do NOT add an
     "online" line (offline only, per the request).
   - CSS: dot colors for away/dnd, the custom-status label, the status-picker control.

== Tests (pure; UI build-and-run) ==
- core-types: PresenceState / StatusBeat / AppPayload::Status round-trip.
- engine: status encode rides KIND_STATUS and round-trips; StatusChanged is flip-only (a repeat
  identical beat emits nothing; a change emits once); an older peer's unknown kind still
  Ok(None)-skips (no regression). A custom message over the cap is rejected/validated.
- app: a pure helper combining (online, state) -> dot class + label, unit-tested (offline wins
  over a manual state; online shows the state color).

== Docs ==
- CLAUDE.md / DEFERRED.md: presence now carries a manual STATE (Active/Away/DND) + custom message
  on a new skippable KIND_STATUS (compat-safe; distinct from the ProfileRecord bio); offline
  transitions surface a subtle feed line. Note status is ephemeral (cleared on offline) and the
  setter persists their own choice in Settings.

== Standards ==
No unwrap/expect/panic in non-test code — typed errors, `?`. Status rides the MLS app rail
(authenticated to its sender) like presence — never logged/relayed. Adding presence info via a
NEW skippable kind (NOT a PresenceBeat field) keeps it cross-version safe. No new dependency. Run
`cargo xtask ci` until GREEN, then STOP — leave everything UNCOMMITTED for the orchestrator.

== Final summary to print ==
Files changed; new symbols (PresenceState, StatusBeat, AppPayload::Status, KIND_STATUS,
send_status, EngineEvent::StatusChanged, Command::SetStatus / set_status, the status Ui signal +
Settings fields); test names; the `cargo xtask ci` result; what a human verifies live (set
Away/DND + custom, others see the colored dot + message, offline feed line appears, old peer
still shows a plain dot); and any conservative choice to double-check (esp. the offline-line
noise policy + the dot-color combine logic).
