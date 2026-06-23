SECURITY RE-AUDIT (READ-ONLY) — engine fix #2b: bounded epoch look-ahead (item B redone) + LOW-5/Nit-7

== Your role ==
Independent reviewer verifying the REVISED engine receive-path batch (uncommitted on `main`). READ-ONLY:
no file changes, no git. Read code, run `cargo test`/build, web-search. Deliverable = findings report as
your final message. Adversarial; cite file:line. A PRIOR audit confirmed items A (MessageId recompute),
C (LeafIdentityMismatch graceful drop), D (StatusBeat re-validate) are SOUND, and flagged item B
(engine-1) as NOT closed (HIGH-1 timer reset-defeated; MED-2 group_id gate is the public channel id;
MED-3 stale-epoch flush data loss). Item B was REDONE. Focus your review on item B's new mechanism +
the two folded-in fixes; just confirm A/C/D weren't disturbed.

== The revised item B (verify it) — bounded epoch look-ahead ==
`crates/engine/src/engine.rs`: `EPOCH_BEHIND_LOOKAHEAD = 16`. An inbound frame's cleartext epoch is
trusted as a "behind" signal only within `(current, current + 16]`. Two halves:
- **Bounded FOLD** (~engine.rs:2458-2473): `witnessed_epoch` is updated ONLY for a value within the
  window — an out-of-window value (e.g. u64::MAX) is NOT stored. (Deliberate: an unbounded fold of
  u64::MAX would max-pin witnessed forever, and a bounded is_behind read would then be false forever →
  permanently disabling M4 deferral for the channel — a different DoS. Bounding the fold avoids it.)
- **Bounded is_behind** (~engine.rs:787-793): `witnessed > current && witnessed <= current + 16`
  (defense-in-depth).
- REMOVED: `WITNESS_BEHIND_TIMEOUT_MS`, `witnessed_since_ms`, the `tick` self-heal decay, the
  stale-epoch flush. `pending_sends` flush ONLY via a real applied commit. The group_id gate stays as a
  cheap sanity filter (comment now says it is NOT the anti-poison defense). The catch-up TRIGGER
  (`LiveAction::Behind`) is left intentionally unbounded so a genuinely-very-behind peer still recovers.
Also: LOW-5 — Chat arm drops a frame whose `message.channel != arrival channel` (~2588-2602);
Nit-7 — the receive-path `message_id` recompute is a graceful drop on error, not a `?`-abort (~2549-2570).

== Verify (at least) ==
1. **HIGH-1 closed:** confirm there is NO timer/clock left to reset; a u64::MAX frame (right group id)
   never sets is_behind, before OR after any number of interleaved authenticated commits. Trace every
   writer of `witnessed_epoch` — is the fold the only one, and is it bounded on every path?
2. **MED-2 closed:** an epoch above `current+16` is out of window everywhere it matters (fold + read).
   No remaining path trusts an arbitrary cleartext epoch.
3. **MED-3 closed:** confirm NO code path flushes `pending_sends` at a stale epoch; flushes happen ONLY
   at Applied/Won/Lost/finalize (the real converged epoch). The old lossy self-heal test is gone/replaced.
4. **The bounded-FOLD deviation:** is it correct + free of a new issue? Does bounding the fold ever
   DROP a legitimately-needed witnessed update (a genuine peer ahead by ≤16 still folds + defers)? Is
   there any state where a genuine peer ahead by >16 gets WEDGED rather than just not-deferred (it
   should still catch up via the unbounded trigger + send stale-then-resend, never wedge)?
5. **In-window residual:** an epoch within `(current, current+16]` can still mark behind + defer. Can a
   MEMBER abuse this to stall a victim's sends (e.g. inject a fake `current+1` with no real commit)?
   Characterize the worst case: does it ever become a PERMANENT or amplifiable stall, or only a
   liveness delay that clears on the next real commit / the victim's own self_update (sends locally
   logged + resendable)? Confirm it's strictly weaker than the closed u64::MAX wedge and not a new
   safety issue.
6. **M4 not regressed:** a genuine behind within N defers + flushes at the converged epoch on catch-up
   (the kept `genuine_behind_*` tests). The flush sites untouched.
7. **LOW-5 / Nit-7:** cross-channel frame dropped (covers legacy + framed Chat); recompute failure is a
   graceful drop, not a batch abort. A/C/D unchanged + still green.
8. **N=16:** is the value sane (single-concurrent-commit ⇒ tiny genuine gaps), and is the >16 genuine-
   gap deliverability edge acceptable (resendable, not data loss)?
9. **Panic-safety / regressions:** no new unwrap/expect/panic; all engine tests green.

== Deliverable ==
VERDICT: does the bounded look-ahead fully close HIGH-1/MED-2/MED-3 with no new wedge/DoS/data-loss and
no M4 regression, and are LOW-5/Nit-7 correct? Findings ranked Critical/High/Medium/Low/Nit — title ·
file:line · why · fix. Be explicit on #4 (bounded-fold soundness) and #5 (in-window residual worst
case). If clean, say so plainly so it can be committed. Do not modify files.
