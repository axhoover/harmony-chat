DISPATCH — Refinement phase, #74: persisted per-channel unread (survives restart)

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement this dispatch + run `cargo xtask ci`
to GREEN, then STOP — do NOT commit/push/git. File-edit + cargo tools only. GUI wiring is
build-and-run (DEFERRED #16): make it compile, clippy-clean, and unit-test the PURE bits. If a
point is ambiguous, choose conservatively, implement, and note it in the final summary.

== Context ==
harmony-chat is a P2P E2E Rust group chat; channel == MLS group. Read CLAUDE.md + DEFERRED.md
#74. Grep symbols (line numbers drift).

THE PROBLEM (#74, the unread half): the rail's per-channel UNREAD badge (`Ui.unread:
Signal<HashMap<ChannelId,u32>>`) is IN-SESSION ONLY — it's incremented on live messages to a
non-selected channel (`main.rs` MessageReceived ~L601) and cleared on select (`helpers.rs`
select_channel ~L28). On restart it resets to 0, so unread is forgotten. Make it DURABLE via a
persisted per-channel last-read marker. APP-ONLY: no engine/runner/store/wire change.

== Settled design (build exactly this) ==
- The marker is the last-read Lamport LOGICAL clock per channel, persisted in app Settings
  (unread is a pure UI concern — no protocol surface). Add to `crates/app/src/settings.rs`
  `Settings`:
    pub last_read: BTreeMap<String, u64>,   // key = ChannelId.0 (channel name), value = last-read logical
  with `#[serde(default)]` so existing settings files load unchanged (back-compat). Mirror how
  `volumes`/`channel_order` are declared + defaulted + persisted.
- PURE helper (unit-tested), put it next to the other app helpers:
    fn unread_after(messages: &[Message], last_read_logical: u64, me: &IdentityId) -> u32
  = count of messages where the content is CHAT (Content::Text | File | Mention — NOT Call /
    Reaction / Unknown), author != me, and time.logical > last_read_logical. (Matches today's
    is_chat-and-not-own unread rule; ties at == are treated as read.)
- WATERMARK update (mark-as-read): the marker for a channel = the highest logical the user has
  seen there.
  * select_channel (helpers.rs): set last_read[ch.0] = max time.logical over that channel's
    loaded messages (0 if none), persist Settings, and clear `ui.unread[ch]` (as today).
  * MessageReceived for the CURRENTLY-SELECTED channel: it's read immediately — advance
    last_read[ch.0] to the message's logical and persist. (For a NON-selected channel keep the
    existing in-session `ui.unread` increment unchanged.)
- STARTUP / backfill (compute persisted unread): wherever history is loaded into `ui.messages`
  — the startup repopulation (main.rs ~L496) AND ChannelJoined (~L629) — after inserting the
  sorted history, SEED `ui.unread[ch]` = `unread_after(&history, last_read.get(&ch.0).copied()
  .unwrap_or(0), &me)`. (Today backfill deliberately does NOT mark unread; now it computes it
  from the persisted marker. Do NOT advance last_read on startup — only on view.)
- The rail badge (main.rs ~L1259) reads `ui.unread` unchanged.
- Persisting Settings: reuse the EXISTING settings-save path the app already uses for other
  settings changes (find it — e.g. a `persist_settings`/`settings::save` call). Writing on
  select + on a message-in-the-selected-channel is acceptable at chat scale; if a trivial
  debounce already exists, reuse it, else a direct save is fine. Never panic on a save error
  (log it).

== Tests (pure; GUI is build-and-run) ==
- `unread_after`: counts only chat + not-own + logical > marker; excludes Call/Reaction/Unknown
  and own messages; marker at/above the max → 0; empty history → 0.
- Settings round-trip with the new `last_read` field, AND an OLD settings JSON without the field
  deserializes (serde default → empty map). Mirror the existing settings round-trip test.

== Acceptance (build + run) ==
Messages arrive in channel B while viewing A → B shows an unread badge; restart the app → B
still shows the unread badge (computed from the persisted marker); open B → badge clears and
stays cleared after another restart.

== Docs ==
- DEFERRED.md #74: mark the UNREAD half DONE (durable per-channel last-read marker in Settings;
  unread now survives restart). Leave the OTHER half of #74 (approximate call-presence; silent
  interior call join/leave) as still-deferred — this milestone is ONLY the unread persistence.
- CLAUDE.md: a one-line note if useful (unread persists via Settings.last_read, a per-channel
  last-read logical).

== Standards ==
No unwrap/expect/panic in non-test code — typed errors, `?`. APP-ONLY: do not touch
engine/runner/store/core-types. No new dependency. Run `cargo xtask ci` until GREEN, then STOP —
leave everything UNCOMMITTED for the orchestrator (no git).

== Final summary to print ==
Files changed; new symbols (Settings.last_read, unread_after); test names; the `cargo xtask ci`
result; what a human must verify live (the cross-restart unread + clear-on-open); and any
conservative choice to double-check (esp. the persist frequency + the watermark-on-view logic).
