SECURITY RE-AUDIT (READ-ONLY) — the engine receive-path hardening fix (engine-2, engine-1, +2 LOW)

== Your role ==
Independent reviewer verifying a JUST-LANDED batch of engine receive-path security fixes (uncommitted
on `main`). READ-ONLY: no file changes, no git. You MAY read code, run `cargo test`/build, web-search.
Deliverable = a findings report as your final message. Adversarial; cite file:line. Confirm each item
fully closes its vuln, regresses nothing (esp. the M4 deferred-send path), and adds no new issue.

== What was fixed (all in `crates/engine/src/engine.rs` + a small `crypto/src/group.rs` accessor) ==
- **A (HIGH engine-2):** `process_live` Chat arm (~engine.rs:2504) now recomputes
  `message_id(author, channel, logical, content)` and DROPS on mismatch (covers legacy KIND_CHAT AND
  framed KIND_CHAT_EXT — `decode_envelope` folds both into `AppPayload::Chat`). `Content::Unknown`
  placeholders are EXEMPT (can't reconstruct the originator's real-content hash).
- **B (HIGH engine-1):** (1) group_id gate — `FrameMeta` gained `group_id`; `ChannelGroup::group_id()`
  added; a frame whose group_id ≠ the channel's is dropped before witnessed/Behind/process_incoming
  (~engine.rs:2338). (2) self-heal — `witnessed_since_ms` map, RESET on every authenticated epoch
  advance (~2691); `tick` (~2209) decays a gap stalled past `WITNESS_BEHIND_TIMEOUT_MS=30s` back to the
  real epoch, flushes deferred sends, clears syncing.
- **C (LOW):** `LeafIdentityMismatch` → Warning + `LiveAction::Nothing` (graceful drop) in live + batch
  (~2414), not an EngineError abort.
- **D (LOW):** inbound `StatusBeat.custom` re-validated via `validate_status_custom` (~2605).
- Test helpers: `ChannelGroup::spoofed_add_commit_for_test` (pub #[doc(hidden)], crypto) +
  `Engine::spoofed_commit_for_test`.

== Verify (at least) ==
1. **A completeness:** does recompute-and-drop run on EVERY stored chat path (legacy + framed)? Is the
   `Content::Unknown` exemption safe — can a forged-id Unknown placeholder still censor/occupy a real
   message's `(channel, logical, id)` slot, or hijack a reply/reaction target? (Assess the "predict the
   victim's content hash" infeasibility claim.) Does an honest message ever get wrongly dropped (e.g. a
   legitimately-stored variant whose id is computed differently than the receiver recomputes it —
   check the exact bytes hashed match send vs receive: author, channel, logical, postcard(content))?
2. **B group_id gate:** is the comparison correct + applied BEFORE any witnessed/Behind/catch-up
   effect, for every inbound frame? Can a wrong-group frame still cause ANY state change or a batch
   abort? Is `FrameMeta.group_id` populated for all frame kinds it's used on?
3. **B self-heal — the key correctness question:** does the timeout EVER fire for a GENUINE behind peer
   that is actually catching up (i.e. does "reset on every authenticated epoch advance" truly cover
   normal catch-up so M4 isn't regressed)? Conversely, can a malicious member combine a high in-group
   epoch with a trickle of real commits to keep resetting the timer and stall sends indefinitely
   (defeating the self-heal)? Is the 30s-flush-at-old-epoch outcome safe (sends dropped by ahead peers
   — data loss? or just a resend)? Any way the decay corrupts epoch state vs just clearing the gap?
4. **C:** is `LeafIdentityMismatch` dropped gracefully in BOTH the live and catch-up-batch paths, with
   no remaining `?`-abort, and no state change from the spoofed frame?
5. **D:** does the inbound status validation match the send-side caps; is a bad beat dropped (not
   stored raw)?
6. **The test helper `spoofed_add_commit_for_test` (pub #[doc(hidden)] in `crypto`):** does exposing a
   spoofed-commit constructor in the SHIPPED crypto API grant any privilege to a downstream caller, or
   only let them build commits others reject? Should it be behind a `cfg(test)`/`test-util` feature
   instead? (It mirrors the existing `encrypt_*_for_test` exposure.)
7. **Regressions / panic-safety:** no new unwrap/expect/panic on attacker input; the M4 genuine-behind
   defer→flush still works (the build's `genuine_behind_*` test); all existing engine tests green.

== Deliverable ==
VERDICT: do A+B fully close engine-2/engine-1 with no M4 regression + no new stall/abort vector, and
are C/D correct? Findings ranked Critical/High/Medium/Low/Nit — title · file:line · why · fix. Be
explicit about the self-heal edge (#3) and the test-helper exposure (#6). Do not modify files.
