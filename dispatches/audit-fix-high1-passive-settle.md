SECURITY RE-AUDIT (READ-ONLY) — fix #3 (HIGH-1): passive-peer settle window for concurrent commits

== Your role ==
Independent reviewer verifying a JUST-LANDED security fix (uncommitted on `main`). READ-ONLY: no file
changes, no git. You MAY read code, run `cargo test`/`cargo xtask ci`, and web-search. Deliverable = a
findings report as your FINAL message. Adversarial mindset; cite `file:line`. Confirm the fix fully
closes HIGH-1, regresses nothing (esp. the catch-up replay + the committer `Conflict` path), and adds no
new divergence/DoS/wedge.

== The vuln being fixed (HIGH-1, from a prior audit) ==
A PASSIVE peer (no local pending commit) applied the FIRST-arriving foreign commit at its current epoch E
immediately (`process_live` → `process_incoming` → `Incoming::MembershipChanged` → `LiveAction::Applied`),
bypassing the BLAKE3 hash tie-break. Under two CONCURRENT commits at E, a relay/network delivering the
LOSER first makes the passive peer advance to a DIFFERENT `E+1` branch than the committers (who converge
on the min-hash winner). This is SILENT + PERMANENT: winner-branch traffic is tagged epoch `E+1` (the
SAME number the diverged peer holds) so it is NOT `Behind`, no catch-up fires, it just `DecryptFailed`s.
Delivery reordering is IN the threat model (the hash tie-break exists precisely to make order irrelevant).

== The fix to verify (engine-only) ==
A passive peer now BUFFERS same-epoch foreign commits over a short settle window
(`passive_settle_window_ms`, new `EngineConfig` field, default ~3 s) and applies only the min-hash
AUTHENTIC winner at `tick`. Expected shape (verify against the actual diff):
  - New `ActiveChannel.foreign_settle: Option<ForeignSettle{ epoch, opened_at_ms, commits: Vec<Vec<u8>> }>`.
  - `process_live` gained a `FrameSource`/`live` discriminator; the new BUFFER arm fires ONLY when
    `source==Live && meta.is_commit && meta.epoch==local_epoch && active.pending.is_none()` — it appends
    raw bytes, dedups, caps, and applies NOTHING (no store/clock/event/observe).
  - `CatchUpBatch` replay passes the NON-live source → commits STILL apply immediately, in seq order.
  - `tick` resolves a ready buffer via `resolve_passive_settle`: if `buffer.epoch != group.epoch()`
    discard (stale); else apply the lowest-hash commit that AUTHENTICATES, by TRIAL IN ASCENDING-HASH
    ORDER using `relay::winner` (skip any that `process_incoming` rejects); run the `LiveAction::Applied`
    effects (observe WINNER, persist, refresh_call_keys, MembershipChanged, maybe_announce,
    flush_pending_sends, emit_sync_if_changed); if none apply, no-op + Warning. Buffer cleared either way.
  - A local commit issued while a buffer is open is refused with `EngineError::CommitInFlight` (item 5).
  - DoS cap `MAX_FOREIGN_SETTLE_COMMITS` with lowest-hash retention (item 6).

== Verify (at least) ==
1. **Convergence (the core claim):** does trial-in-hash-order apply EXACTLY the lowest-hash AUTHENTIC
   commit among the buffered set, and is that identical to what each committer computes via
   `resolve_epoch(local,[foreign])`/`winner` over its authentic competitor set? Trace loser-first AND
   winner-first delivery → same `E+1`. Confirm the resulting group truly converges (roster + an epoch
   secret / cross-decrypt), not just the epoch NUMBER.
2. **Window length is SECURITY-relevant — scrutinize it.** The fix trades "apply first (always wrong
   under reorder)" for "apply min-of-what-arrived-in-window." A legit lower-hash competitor that arrives
   JUST AFTER the window closes is then stale (epoch advanced) → dropped → the passive peer is on a
   different branch than the committers = divergence, triggered by mere LATENCY, not suppression. Assess:
   (a) is the default window long enough that under honest gossip+relay delivery both concurrent commits
   reliably arrive within it? (b) Does the too-short-window failure mode degrade to the ALREADY-DOCUMENTED
   "late lower-hash arrival after finalize" deferred boundary (a known, accepted case), or does it create
   a NEW silent-divergence class the fix fails to acknowledge? (c) Is the value defensible / should it be
   larger? Be specific about the worst case and whether it is honestly documented.
3. **Catch-up NOT buffered (regression):** confirm the `CatchUpBatch` replay applies commits IMMEDIATELY
   and in order — a batch with a commit for E + an app frame at `E+1` must still decrypt the app frame in
   the same `handle_inbound`. Any path where buffering leaks into the batch (stranding catch-up)?
4. **Committer path untouched:** a peer WITH a local pending commit still hits `Incoming::Conflict` →
   `resolve_epoch(local,[foreign])`; the buffer arm is correctly gated on `active.pending.is_none()`.
5. **Forged-commit handling:** an injected same-epoch commit-shaped frame with a crafted LOW hash is
   buffered (unauthenticated peek) but SKIPPED at resolve (fails `process_incoming`), and the authentic
   winner still applies. Confirm the trial loop never APPLIES a forged/non-winning AUTHENTIC commit. Could
   a forged frame cause a `?`-abort of `tick` (must be a graceful skip, like the live-path drops)?
6. **"Apply nothing is safe":** in the all-forged / winner-withheld cases the buffer applies nothing and
   the peer stays at E → genuinely behind → heals via the existing Behind/catch-up. Confirm NO path can
   leave the peer on a non-winning AUTHENTIC branch via reordering alone. Is "stay behind" truly the only
   failure, and does it actually heal (no same-number wedge)?
7. **DoS cap (item 6):** lowest-hash retention — can a flood of low-hash FORGED commits evict the real
   winner and cause divergence, or only "apply nothing → behind → heal"? Can the cap itself be abused
   (unbounded memory before the cap, per-frame work, eviction thrash)? Is buffering on an UNAUTHENTICATED
   peek otherwise free of a new remote-amplification vector (e.g. a non-member opening buffers on many
   channels)?
8. **Local-commit-while-settling (item 5):** is refusing with `CommitInFlight` safe + non-wedging (clears
   after the buffer resolves, ≤ window later)? Any state where the buffer never resolves and the channel
   stays unable to commit (e.g. `tick` not reached, buffer epoch mismatch path)?
9. **State integrity:** a buffered-but-unapplied commit leaves epoch at E, `witnessed_epoch` un-poisoned
   (meta.epoch==current never marks behind), syncing state correct; a mid-trial `process_incoming` error
   leaves NO partial group state; the buffer is always cleared (no leak across epochs); no DOUBLE-APPLY
   when a racing catch-up advances the epoch before `tick` (the `epoch != group.epoch()` discard).
10. **Idempotency / dedup:** byte-identical re-delivery of the same commit doesn't grow the buffer or
    apply twice. A commit already applied (via catch-up) that re-arrives live is stale-dropped, not
    re-buffered into a stale set.
11. **Test quality:** the headline 3-peer loser-first test actually asserts CONVERGENCE on the winner
    (cross-decrypt or roster/secret equality), not merely "epoch advanced". The "catch-up not buffered",
    "epoch-advanced discards buffer", "all-forged is safe", and "local commit refused" tests exist and
    are meaningful. Existing passive-apply tests were FIXED to drive `tick` (not weakened to hide the new
    deferral). No flaky timing assumptions.
12. **Panic-safety / regressions:** no new `unwrap`/`expect`/`panic!` on attacker input; `cargo xtask ci`
    green; no wire-format change / `PROTOCOL_VERSION` bump (receive-side scheduling only).

== Deliverable ==
VERDICT: does the fix fully close HIGH-1 (no same-epoch divergence reachable by REORDERING) with no
catch-up/committer regression, no new DoS/wedge, and an HONESTLY-documented residual boundary (window
length → degrades to the known late-arrival case; suppression + ≥3-competitor still out of scope)?
Findings ranked Critical/High/Medium/Low/Nit — title · file:line · why · fix. Be explicit on #2 (window
length as a divergence knob) and #6 (apply-nothing safety). If clean, say so plainly so it can be
committed. Do not modify files.
