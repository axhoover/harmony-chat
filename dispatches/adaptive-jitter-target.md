DISPATCH — Hardening #72 (part a): adaptive jitter-buffer target in media-core

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement + run `cargo xtask ci` to GREEN, then
STOP — no commit/push/git. File-edit + cargo tools only. media-core is SANS-IO (no clock/I/O;
time is a caller-supplied now_ms), so this is FULLY deterministically unit-testable — test it
thoroughly. If ambiguous, choose conservatively, implement, note it.

== Context ==
harmony-chat has a sans-io media core. Read CLAUDE.md (media plane; media-core is sans-io) and
DEFERRED.md #72. STUDY `crates/media-core/src/receive.rs` (the voice jitter buffer + its
release-on-timeout logic), `engine.rs` (where voice frames are accepted/released with
`cfg.voice_target_delay_ms`), and `lib.rs` (`voice_target_delay_ms` config + MediaStats).

SCOPE — IMPORTANT: #72 has TWO halves. This dispatch does ONLY part (a), the part that lives in
sans-io media-core and is deterministically testable:
- (a) ADAPTIVE JITTER TARGET: the buffer delay is currently FIXED (`voice_target_delay_ms`), so
  bursty network jitter causes late-drops. Make the effective per-sender target ADAPT to observed
  inter-arrival jitter (widen under jitter, narrow when calm), within bounds.
- (b) CLOCK-DRIFT / ring-fill resampling — DEFERRED, do NOT attempt: that lives in the impure
  device layer (media-cpal playback ring + the fixed-ratio resampler, item 71) and needs LIVE
  audio to verify. Just note in DEFERRED.md that #72(b) remains.

== Settled design (part a only) ==
- Per (sender, voice track), maintain an RFC 3550-style smoothed jitter estimate: on each frame,
  D = |actual_interarrival - expected_interarrival| (use now_ms deltas and the frame's seq/voice
  cadence), J += (D - J) / 16. Derive an EFFECTIVE target delay = clamp(base + K * J, MIN, MAX)
  where base = `voice_target_delay_ms` (now the floor), K a small constant, and MIN/MAX bound it
  (e.g. MIN = base, MAX = base + a cap like 200 ms). Use the effective target for release timing
  instead of the fixed value. Keep it MONOTONE-ish / damped so it doesn't oscillate frame-to-frame.
- Add the cap/constants to MediaConfig (or as documented consts) with sane defaults; do NOT change
  the existing `voice_target_delay_ms` meaning beyond "now the floor/base".
- Optionally surface the current effective delay / a late-drop count in MediaStats if it already
  tracks similar — only if trivial.

== Tests (deterministic — REQUIRED; media-core is sans-io) ==
Drive the buffer with synthetic now_ms + arrival patterns:
- Steady low-jitter arrivals → effective target stays at/near base (no needless added latency).
- Bursty/high-variance arrivals → target WIDENS, so frames that would have late-dropped under the
  fixed delay are now released (assert fewer/zero dropped_late vs the fixed-delay baseline).
- Jitter subsides → target NARROWS back toward base (bounded, damped — assert it converges, no
  oscillation).
- Clamped to [MIN, MAX]; independent per sender.

== Docs ==
- DEFERRED.md #72: part (a) adaptive jitter TARGET done (media-core, deterministic); part (b)
  clock-drift / ring-fill resampling (media-cpal device layer) STILL deferred — needs live audio.
- CLAUDE.md: a one-line note if useful (voice jitter target now adapts to observed jitter).

== Standards ==
No unwrap/expect/panic in non-test code. media-core stays SANS-IO + headless (no real
clock/randomness — only now_ms). Two-plane separation intact. No new dependency. Run
`cargo xtask ci` until GREEN, then STOP — leave everything UNCOMMITTED (no git).

== Final summary to print ==
Files changed; new symbols (the jitter estimate + effective-target logic, any new config consts);
test names; the `cargo xtask ci` result; what part (b) still needs (live audio); and any
conservative choice to double-check (esp. the adaptation constants + anti-oscillation damping).
