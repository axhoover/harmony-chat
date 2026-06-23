FINAL CONSOLIDATED SECURITY RE-AUDIT (READ-ONLY) — the whole 6-commit hardening campaign on `main`

== Your role ==
Independent reviewer doing the CAPSTONE pass over a completed security-fix campaign before a patch
release (0.1.1). Each fix was already independently audited in isolation; YOUR job is the HOLISTIC pass
the per-fix audits could not do: cross-fix INTERACTIONS, end-to-end REGRESSION, and COMPLETENESS vs the
original findings. READ-ONLY: no file changes, no git writes. You MAY read code, run `cargo test`/`cargo
xtask ci`, and web-search. Deliverable = a findings report as your FINAL message. Adversarial; cite
`file:line`. Do NOT re-derive each fix from scratch (they're audited) — focus on what only a whole-campaign
view reveals.

== The campaign (review the cumulative diff `git log`/the tree; these 6 commits since the 0.1.0 bump) ==
1. `7e70800` CRITICAL-1 — crypto: bind MLS leaf credential == leaf signature key (closes in-group
   impersonation). 4 gates: add_member, pre-merge staged-commit scan, verified_sender_identity, welcome.
2. `ea866a2` HIGH (engine-1 + engine-2) — recompute MessageId on receive + drop mismatch; bounded epoch
   look-ahead (`EPOCH_BEHIND_LOOKAHEAD=16`, fold + is_behind) replacing the rejected self-heal timer; +
   LeafIdentityMismatch graceful drop, StatusBeat re-validate, cross-channel drop.
3. `7b00f81` HIGH-1 — engine passive-peer settle window (`passive_settle_window_ms`, `ForeignSettle`,
   `resolve_passive_settle`, trial-in-hash-order via `relay::winner`); `FrameSource` so catch-up isn't
   buffered; `settling_foreign` folded into is_syncing + dispatch_send defer.
4. `40419f3` MEDIUM×2 — engine: discard an orphaned MLS pending commit on `Engine::new` revive (un-wedge);
   transport: `MEDIA_HANDSHAKE_TIMEOUT` around `run_attestation` at both accept + connect_media.
5. `dcb67a8` LOW — relay: per-channel buffer byte cap (oldest/app-first eviction) + catch-up batch frame
   cap (reject-not-truncate + served cap); media-sframe: `next_ctr` `checked_add` → `CounterExhausted`
   (fail-closed, no CTR-0 wrap).
6. `18d1945` LOW — identity: keystore 0600 + fsync(file+dir) + `create_new` TOCTOU + on-open/reused-tmp
   0600 migration; attestation: corrected "now LIVE" module doc; engine: `MAX_VERSION_LOOKAHEAD=16` clamp
   on a peer's advertised protocol version.

== Focus — interactions & systemic concerns (the point of this pass) ==
1. **Engine receive-path composition.** Fixes 2, 3, 4A, and 6 all touch `process_live` / `Engine::new` /
   the inbound path. Trace ONE inbound frame and ONE restart end-to-end and confirm the layers COMPOSE
   correctly with no ordering bug or double-handling: group-id gate → frame_meta peek → Behind vs
   passive-buffer arm vs process_incoming → witnessed fold (bounded) → MessageId recompute → store; and on
   revive: load_state → discard orphaned pending → derive call keys. Do the `pending` / `foreign_settle` /
   `witnessed_epoch` / `is_behind` / `is_syncing` states stay mutually consistent across all the new arms
   (e.g. can a passive buffer + a discarded-on-revive pending + a bounded-witnessed value ever combine
   into a stuck/contradictory state)?
2. **Same-epoch-fork residual family.** HIGH-1's window residual and 4A's restart-committer divergence are
   both deferred to DEFERRED.md #6. Confirm they are HONESTLY scoped (no NEW same-epoch divergence the
   campaign introduced beyond what #6 documents) and that the fixes don't claim more than they deliver.
3. **The new fail-closed / reject paths as a DoS surface.** Fixes 4B (handshake timeout error), 5
   (`CounterExhausted`, `BatchTooLarge`, buffer eviction), 6 (`AlreadyExists`/`Corrupt` on create). Can any
   new error/drop path be driven by a peer to wedge or amplify (e.g. a graceful drop that should abort, or
   an abort that should be graceful)? Cross-check they all fail in the SAFE direction.
4. **Completeness vs the sweep.** Every CRITICAL/HIGH/MEDIUM from the 5 audits is fixed; the LOWs are
   either fixed or deferred with a DEFERRED.md entry (#6, #101, #102, #103) + branch-only items excluded.
   Is anything from the original findings SILENTLY dropped (fixed-in-name-only, or a finding neither fixed
   nor deferred)? Skim DEFERRED.md #6/#101/#102/#103 for accuracy.
5. **Invariants & boundaries intact.** No wire-format change / `PROTOCOL_VERSION` is still 3 (confirm —
   none of these should have bumped it); the two-plane separation + one-way media-keys bridge untouched;
   the single-concurrent-commit invariant still holds; no new `unwrap`/`expect`/`panic!` in non-test code;
   no heavy dep added to `core-types`; `cargo deny` green.
6. **Test integrity.** The adapted tests (esp. the passive-settle ripple that added `tick`s across
   engine/runner configs) were STRENGTHENED, not weakened to pass; the new security tests assert real
   outcomes. Run `cargo xtask ci` and confirm green.

== Deliverable ==
VERDICT: is the campaign as a whole sound, internally consistent, regression-free, and complete (every
sweep finding fixed-or-deferred) — i.e. SAFE TO TAG 0.1.1? Findings ranked Critical/High/Medium/Low/Nit —
title · file:line · why · fix. Call out explicitly any cross-fix INTERACTION bug (the thing only this pass
can find) and anything from the original sweep that was dropped without a fix or a DEFERRED entry. If
clean, say so plainly so the release can be cut. Do not modify files.
