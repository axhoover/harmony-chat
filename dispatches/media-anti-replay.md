DISPATCH — Hardening #47: media anti-replay window (per-kid sliding CTR window)

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement + run `cargo xtask ci` to GREEN, then
STOP — no commit/push/git. File-edit + cargo tools only. This is DETERMINISTIC crypto code: unit-
test it thoroughly (no network/clock/real-call needed). If ambiguous, choose conservatively,
implement, note it.

== Context ==
harmony-chat is a P2P E2E Rust group chat with a SEPARATE media plane (SFrame over RustCrypto).
Read CLAUDE.md (the two planes; the media-sframe / media-core boundary; the NONCE-SAFETY notes)
and DEFERRED.md #47. STUDY:
- `crates/media-core/src/protect.rs`: the `FrameProtector` trait (`protect`/`unprotect`),
  `Kid`, `ProtectError`.
- `crates/media-sframe/src/`: `lib.rs` (the real protector + its receive path / `unprotect`),
  `header.rs` (`decode_header` → `(kid, ctr, header_len)`), `error.rs` (SFrame errors).
- DEFERRED #47: "No replay protection — a captured `(KID, CTR)` ciphertext re-injected by a relay
  decrypts again (the receive side is stateless w.r.t. CTR). A real deployment wants a per-
  `(sender, kid)` sliding CTR window." (KID binds to sender via the §7.2 engine binding, so a
  per-KID window IS per-sender.)

GOAL: add a sliding replay window to the SFrame receive path so a re-injected `(kid, ctr)` is
rejected. Defense-in-depth (replay is out of the CURRENT threat model — liveness only), but cheap
and self-contained. media-sframe (+ a media-core error variant) ONLY — no engine/runner/app
change beyond letting the drop propagate like any unprotect failure.

== Settled design (build exactly this) ==
- A per-KID sliding window of width 64. For each KID the receiver tracks the highest accepted CTR
  (`max_ctr`) and a 64-bit bitmask of which of the 64 CTRs below it have been seen. On a frame
  with `(kid, ctr)`:
  * if `ctr > max_ctr`: ACCEPT, shift the window up, set max_ctr = ctr.
  * if `ctr` is within `[max_ctr-63, max_ctr]` and its bit is UNSET: ACCEPT, set the bit
    (in-window reordering is allowed exactly once).
  * if `ctr` is already-seen (bit set) OR `ctr < max_ctr-63` (below the window floor): REJECT as a
    replay.
  (This is the standard IPsec/DTLS/RFC 9605 §9.3 anti-replay window.)
- CHECK ORDER (critical): the replay check + window update happen ONLY AFTER the AEAD decrypt
  AUTHENTICATES the frame. A forged/corrupt frame (fails AEAD) must NOT advance or poison the
  window — otherwise an attacker injecting a high CTR could DoS legit frames. So: decode header →
  AEAD-decrypt/authenticate → on success, replay-check; if replay → drop; else update the window
  and return the plaintext.
- State lives in the SframeProtector's RECEIVE state (per call). Keep it SEPARATE from the
  existing per-(epoch,kid) SEND counter state (the nonce-persist reserve-ahead) — do not entangle
  the two. A new epoch's KID is a fresh window (the §5.2 KID changes per epoch/membership).
- ERROR: add a `ProtectError::Replay` (media-core) returned by `unprotect` on a replayed frame;
  media-core/engine treat it like any unprotect failure (drop the frame, surface a Warning if
  that's the existing pattern) — find how unprotect errors are currently handled and mirror it
  (do NOT crash the call on a replay).

== Tests (deterministic — REQUIRED) ==
A pure window type is easiest to test in isolation; factor the sliding-window logic into a small
struct (e.g. `ReplayWindow { max_ctr, mask }`) with a `check_and_set(ctr) -> bool` (true =
accept) and unit-test it directly:
- first frame accepted; exact replay rejected; in-window reorder accepted once then rejected on
  repeat; a CTR far below the floor rejected; the window slides as CTR advances (an old in-window
  CTR that fell off the floor after sliding is rejected); per-KID windows are independent.
Plus an end-to-end media-sframe test: protect→unprotect a frame, then unprotect the SAME
ciphertext again → `ProtectError::Replay` (and a genuinely new frame still decrypts). Confirm a
frame that FAILS AEAD does not advance the window (a later legit frame still accepts).

== Docs ==
- DEFERRED.md #47: mark the per-KID sliding anti-replay window DONE (width 64, checked post-AEAD);
  note it's defense-in-depth (replay was out of the current threat model).
- CLAUDE.md: a one-line note under the media/NONCE-SAFETY area if useful (receive side now has a
  per-KID anti-replay window).

== Standards ==
No unwrap/expect/panic in non-test code — typed errors, `?`. Two-plane separation intact (no
OpenMLS/engine type into media-sframe). media-sframe is the ONLY media crate that does crypto —
keep the window there (or a pure helper it owns). No new dependency. Run `cargo xtask ci` until
GREEN, then STOP — leave everything UNCOMMITTED for the orchestrator (no git).

== Final summary to print ==
Files changed; new symbols (ReplayWindow, ProtectError::Replay, where the per-KID state lives);
test names; the `cargo xtask ci` result; and any conservative choice to double-check (esp. the
post-AEAD check order and the per-epoch/KID window reset).
