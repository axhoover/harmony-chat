DISPATCH — Refinement phase: two small efficiency tweaks (substring matching + version-beat throttle)

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement BOTH tasks below + run `cargo xtask ci`
to GREEN, then STOP — do NOT commit/push/git. File-edit + cargo tools only. The two tasks are
INDEPENDENT (different crates/files); keep them cleanly separable. Unit-test the pure bits. If a
point is ambiguous, choose conservatively, implement, and note it in the final summary.

== Context ==
harmony-chat is a P2P E2E Rust group chat; channel == MLS group. Read CLAUDE.md. Grep symbols
(line numbers drift). Both tasks are EFFICIENCY refinements — keep the app streamlined, add no
new dependency, no new wire/protocol surface.

================================================================================
TASK 1 — Substring matching for @-mentions + emoji, with a precomputed emoji index
(crates/app/src/main.rs; DEFERRED.md #15 notes the prefix-only limit)
================================================================================
Today both autocomplete filters are PREFIX-only, and the emoji one re-lowercases all ~3700
shortcodes on every keystroke.
- `filter_mention_candidates` (~L4205): currently
  `.filter(|c| c.name.to_lowercase().starts_with(&q)).take(cap)`. Change to SUBSTRING match
  (`name_lower.contains(&q)`), RANKED so prefix matches come before substring-only matches,
  preserving roster order WITHIN each group, then `take(cap)`. (The roster is small, so no index
  needed here.)
- `filter_emoji_candidates` (~L4313): currently iterates `emojis::iter()` and lowercases each
  shortcode per call. Add a PRECOMPUTED static index built ONCE:
    static EMOJI_INDEX: OnceLock<Vec<(String /*shortcode lowercased*/, String /*glyph*/)>>
  populated from `emojis::iter()` flat-mapping each emoji's `shortcodes()` →
  `(shortcode.to_lowercase(), emoji.as_str().to_string())`. Match `q` (lowercased) via
  `contains`, RANK prefix-first then substring-only, DEDUPE by glyph (one emoji appears once even
  if several of its shortcodes match — keep the first/best-ranked matching shortcode as the
  label), then cap. `EmojiCandidate { glyph, shortcode }` uses the matched shortcode for the label.
- Keep both helpers PURE + case-insensitive. The composer menu UI is UNCHANGED (it just renders
  the returned candidates) — no GUI rewrite.
- TESTS (extend the existing prefix tests): substring matches (e.g. a query that is a SUBSTRING
  but not a prefix of a known name/shortcode is found); prefix is ranked before substring; cap
  respected; emoji dedupe (a multi-shortcode emoji isn't duplicated); case-insensitive.

================================================================================
TASK 2 — Throttle the protocol-version beat (stop re-advertising it every heartbeat)
(crates/runner/src/loop_state.rs + lib.rs; efficiency — undoes Compat-M3's per-beat doubling)
================================================================================
Today `beat_channel` (~L1098) sends BOTH `send_presence` AND `send_version` on EVERY heartbeat
(the periodic quiet-sweep AND ConnectivityUp). The protocol version never changes mid-session, so
re-advertising it every ~5 min wastes app frames + MLS app-ratchet generations.
- Send the version beat on (re)CONNECT always, and on the periodic sweep AT MOST once per a long
  interval. Concretely: add `last_version_ms: HashMap<ChannelId, u64>` to the loop state and a
  `version_interval: Duration` to RunnerConfig (default ~30 min). Give `beat_channel` a
  `force_version: bool` param: ConnectivityUp passes `true` (always re-advertise on connect, so a
  peer we newly reach learns our version); the periodic sweep passes `false`. Factor the decision
  into a PURE helper, e.g. `fn should_send_version(last_ms: Option<u64>, now_ms: u64, interval_ms:
  u64, force: bool) -> bool` (force OR no prior OR interval elapsed) and UNIT-TEST it. When a
  version beat is sent, record `last_version_ms[channel] = now`. Presence behavior is UNCHANGED.
- Net: version still reaches everyone we connect to (covers late joiners on our next connect),
  but quiet channels stop doubling presence traffic. No behavior change a user can see.
- TEST: the pure `should_send_version` (force always sends; non-force respects the interval;
  first-time sends).

== Standards ==
No unwrap/expect/panic in non-test code — typed errors, `?`. No new dependency. APP + RUNNER
only (Task 1 app, Task 2 runner) — do NOT touch engine/core-types/store wire types. Run
`cargo xtask ci` until GREEN, then STOP — leave everything UNCOMMITTED for the orchestrator (no
git).

== Final summary to print ==
For EACH task: files changed, new symbols (EMOJI_INDEX; last_version_ms / version_interval /
should_send_version), test names, and any conservative choice to double-check. Then the overall
`cargo xtask ci` result. Keep the two tasks' changes in their own files so the orchestrator can
commit them separately.
