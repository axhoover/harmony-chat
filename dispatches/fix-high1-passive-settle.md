DISPATCH — SECURITY FIX #3 (HIGH-1): passive-peer settle window for concurrent commits

== AUTOMATION NOTE (read first) ==
Fresh headless instance, ON THE `main` BRANCH (do NOT switch). The working tree already contains the
committed CRITICAL-1 (leaf binding) + engine receive-hardening fixes — build ON them. Implement exactly
the change below, run `cargo xtask ci` (it runs tests with `--test-threads=1`) to GREEN, then STOP — no
commit/push/git. File-edit + cargo tools only. WebSearch/WebFetch are NOT needed (pure engine change).
An independent audit will re-review before commit. Read these first, in order:
  - `crates/engine/src/engine.rs`  — `process_live` (~2303-2452), `handle_inbound` (~2120-2155),
    `tick` (~2165-2200), `finalize_pending` (~2758), the `LiveAction::Applied/Won/Lost` effect arms
    (~2690-2752), the `ActiveChannel`/`PendingCommit` structs (~188-211).
  - `crates/relay/src/resolver.rs` — `resolve_epoch`, `Outcome` (the passive `None` branch picks the
    min-hash winner among foreign competitors — already correct; the bug is the engine never COLLECTS).
  - `crates/relay/src/winner.rs`   — `pub fn winner(&[&[u8]]) -> Option<usize>` (BLAKE3 tie-break;
    returns the index of the lexicographically-smallest commit hash). REUSE this — do not re-implement.
  - `crates/crypto/src/group.rs`    — `frame_meta` returns `FrameMeta { epoch, is_commit, group_id }`
    (an UNAUTHENTICATED cleartext peek); `process_incoming` AUTHENTICATES + APPLIES a commit in one step.
  - `crates/engine/src/config.rs`   — `EngineConfig`, `settle_window_ms` default (30_000).

== The vulnerability (HIGH-1, from audit #2) ==
A PASSIVE peer (one with NO local pending commit) that receives a foreign commit for its CURRENT epoch E
applies it IMMEDIATELY: `process_live` → `process_incoming` → `Ok(Incoming::MembershipChanged)` →
`LiveAction::Applied` → merged at once (engine.rs ~2382 + ~2690). It uses NONE of the coordinator-free
tie-break the resolver exists for.

Now suppose two members issue CONCURRENT commits at epoch E (commit bytes cA, cB). The committers each
converge on the BLAKE3 min-hash winner (each sees exactly one foreign commit → `Incoming::Conflict` →
`resolve_epoch(local, [foreign])` → `winner` picks min — order-independent). But a passive peer applies
whichever arrives FIRST. A relay/network that delivers the LOSER first (delivery REORDERING — in-scope:
the entire hash tie-break exists precisely so delivery order cannot decide the winner) makes the passive
peer merge the loser → it advances to a DIFFERENT `E+1` branch (different roster/keys) than everyone else.

This is SILENT and PERMANENT, NOT self-healing: subsequent winner-branch traffic is tagged epoch `E+1`
— the SAME epoch NUMBER the diverged peer now holds — so `frame_meta.epoch == local_epoch`, it is NOT
`Behind`, no catch-up fires; it just fails to decrypt (`DecryptFailed`, dropped). The peer is stranded
on the loser branch, silently dropping all real traffic. (Verified by tracing: catch-up keys off epoch
NUMBER, so it cannot detect a same-number branch divergence. The buffer below is genuinely necessary.)

== The fix (ENGINE-ONLY) — collect same-epoch commits over a short window, apply the min-hash winner ==
A passive peer must BUFFER same-epoch foreign commits over a short settle window, then apply ONLY the
BLAKE3 min-hash AUTHENTIC winner — converging with the committers. The `resolve_epoch`/`winner`
primitives already exist; the engine just has to stop applying the first-arriving commit.

(1) **New per-channel state** on `ActiveChannel`:
    `foreign_settle: Option<ForeignSettle>` where
    `struct ForeignSettle { epoch: u64, opened_at_ms: u64, commits: Vec<Vec<u8>> }`.
    `epoch` = the contested epoch this buffer collects for; `commits` = raw wire bytes of each DISTINCT
    same-epoch foreign commit seen; `opened_at_ms` = settle anchor. Initialize to `None`.

(2) **Buffer instead of apply — LIVE path ONLY.** `process_live` is reached from TWO call sites
    (`handle_inbound`): `InboundFrame::Live(mls)` (real-time) AND the `CatchUpBatch` replay loop
    (historical). Thread a source discriminator into `process_live` (e.g. add a param
    `source: FrameSource` with `enum FrameSource { Live, CatchUp }`, or a `bool live`); update BOTH real
    call sites (~2134 Live, ~2150 batch) and the test-only injector near ~2051. THE BUFFERING MUST APPLY
    ONLY TO `Live` FRAMES.

    In `process_live`, AFTER the existing group-id sanity gate (~2355) and the `meta.epoch > local_epoch`
    Behind arm (~2375), add a new arm BEFORE the `process_incoming` match, taken ONLY when ALL hold:
      - `source == Live`, AND
      - `meta.is_commit == true`, AND
      - `meta.epoch == local_epoch` (a commit FOR our current epoch — the contested case), AND
      - `active.pending.is_none()` (we are PASSIVE — no local commit of our own).
    On that arm: do NOT call `process_incoming`. Append `mls` to `active.foreign_settle.commits`
    (creating the buffer with `epoch = local_epoch`, `opened_at_ms = now_ms` if `None`); DEDUP
    byte-identical entries; enforce the DoS cap (see (6)). Produce a no-op outcome — no store write, no
    clock tick, no event, no relay observe (the commit is not applied yet; the `MembershipChanged` event
    + relay observe happen at resolve time in (3)). The witnessed-epoch fold is harmless here
    (`meta.epoch == current`, so it never marks behind); leave it as-is.

    EVERYTHING ELSE IS UNCHANGED:
      - `source == CatchUp` (batch replay): commits STILL apply immediately, in seq order — REQUIRED, the
        relay serves the already-resolved WINNING commit per epoch and the next replayed frame is
        encrypted to the post-commit epoch; buffering here would strand the replay. Do NOT buffer.
      - `active.pending.is_some()` (we have our OWN commit in flight): a foreign commit STILL goes through
        `process_incoming` → `Incoming::Conflict` → the existing `resolve_epoch(local, [foreign])` path.
        Do not touch the committer path.
      - App messages, stale (`epoch < current`) commits, `epoch > current` (Behind), unreadable headers:
        all unchanged.

(3) **Resolve at settle expiry — in `tick`.** Extend `tick` (alongside the existing `finalize_pending`
    sweep) to also resolve every active channel whose `foreign_settle` is ready
    (`now_ms.saturating_sub(opened_at_ms) >= self.config.passive_settle_window_ms`). For each ready one,
    in a new `fn resolve_passive_settle(&mut self, channel, now_ms, step)`:
      - Take the buffer. If `buffer.epoch != group.epoch()` (the epoch already advanced via catch-up or
        any other path while we buffered) → the buffer is STALE: DISCARD it, no apply, no error. (This is
        the common heal-via-catch-up race — see the note below.)
      - Else apply the MIN-HASH AUTHENTIC winner by TRIAL IN ASCENDING-HASH ORDER: repeatedly call
        `relay::winner(&remaining_slices)` to get the current lowest-hash index, try
        `group.process_incoming(&that_commit)`; on `Ok(Incoming::MembershipChanged { committer })` it is
        the winner — STOP and run its effects; on ANY `Err` (LeafIdentityMismatch / DecryptFailed /
        CommitConflict / NotAMember) or a non-MembershipChanged result, DROP that candidate and retry
        with the next-lowest. (Do NOT feed the raw buffer straight to `resolve_epoch(None, all)`: a
        forged low-hash commit would win the tie-break, then `apply_winning_commit` would ERROR and the
        honest winner would never be tried. The trial-in-hash-order loop applies the lowest-hash commit
        that AUTHENTICATES — which equals the committers' min over their authentic competitor set, and
        naturally rejects forged injections.)
      - WINNER APPLIED → run exactly the `LiveAction::Applied` effects against the applied commit's bytes:
        `relay.observe(channel, &committer, now_ms, FrameKind::Commit, winning_bytes)` (observe the
        WINNER so catch-up serves it), `persist_group`, `refresh_call_keys`, push
        `EngineEvent::MembershipChanged`, `maybe_announce`, `flush_pending_sends`, then
        `emit_sync_if_changed`. Factor the shared body if cleanly possible, else mirror it.
      - NONE applied (every buffered commit was forged/unauthenticatable) → no apply, push one
        `EngineEvent::Warning`. This is SAFE: the peer stays at E → it is genuinely behind the real
        network epoch → the EXISTING Behind/catch-up path heals it when real `E+1` traffic arrives. The
        load-bearing safety property is: NEVER apply a non-winning AUTHENTIC commit. Applying NOTHING is
        always safe; applying the wrong authentic branch is the bug.
      - Clear `foreign_settle` in every case.

(4) **New config knob `passive_settle_window_ms`** on `EngineConfig` (+ `config.rs` default). Default it
    SHORT — `3_000` (3 s), NOT the 30 s `settle_window_ms`. Rationale (put in a doc comment): the
    committer's 30 s window only FINALIZES an UNCONTESTED pending commit (`finalize_pending`); a
    committer RESOLVES a conflict IMMEDIATELY on the first foreign arrival (the `Conflict` arm), so it
    never waits 30 s for the tie-break. Only the PASSIVE peer must wait, and only long enough to span the
    inter-arrival spread of commits broadcast at ~the same instant (sub-second to a few seconds under
    gossip+relays). Convergence does NOT require the passive window to equal the committer window — the
    committers pin their own commit and resolve pairwise; the passive peer only needs to see both
    competitors before it applies. A short window both converges AND keeps membership-change latency low
    on passive peers (which TODAY apply instantly, so this is the new latency cost — keep it small). The
    deterministic tests must set it tiny (e.g. 1 ms or a few ms) and drive `tick(now)` to fire it.

(5) **Local commit issued WHILE a passive buffer is open (interaction).** If the local user issues a
    commit (`add_member`/`remove_member`/`self_update`) while `foreign_settle.is_some()` for that channel
    at the current epoch, the epoch is ALREADY contested. Refuse the new local commit with the existing
    `EngineError::CommitInFlight` (the channel is mid-resolution) — symmetric with refusing a second
    local commit while one is pending. The user re-issues after the brief settle. (This is the
    smallest-blast-radius choice and preserves the single-concurrent-commit invariant cleanly; do NOT try
    to fold the buffer into a local resolve — that risks the unsolved ≥3-competitor #6 path.) Add a test.

(6) **DoS bound.** We buffer on an UNAUTHENTICATED peek, so a non-member can inject same-epoch
    commit-shaped frames. Cap `foreign_settle.commits` at a small constant (e.g.
    `MAX_FOREIGN_SETTLE_COMMITS = 32`). When full, only accept a new commit if its hash is LOWER than the
    current max in the buffer (evict the max) so a flood of high-hash forged commits cannot evict the
    real low-hash winner. Safety note for the audit: even if the true winner were evicted by lower-hash
    FORGED commits, the worst case is "apply nothing → stay behind → heal via catch-up" (per (3)); the
    peer never applies a non-winning authentic commit. (Reuse `relay::winner` / its `CommitId` hashing to
    compare; do not invent a second hash.)

== Threat-model boundary (document in code comments; the audit will check it is honest) ==
- CLOSES: delivery REORDERING (a relay delivers the loser first within the window). In scope — the hash
  tie-break exists so order cannot decide the winner.
- STILL OUT OF SCOPE (unchanged, already documented in `relay`): SUPPRESSION / WITHHOLDING (a relay
  withholds the winner past the passive window) — a withholding peer costs only liveness; it cannot force
  convergence on a divergent state, because the passive peer applies a non-winner ONLY if an authentic
  loser is delivered WHILE the authentic winner is withheld (= suppression). And the ≥3 concurrent-commit
  partition case (#6) is unchanged — the single-concurrent-commit invariant means ≤2 competitors.

== Why this is correct (state it in the final summary; the audit will verify) ==
The passive peer now picks the lowest-hash AUTHENTIC commit among the same-epoch competitors it observed
in the window — identical to what each committer computes (`winner` over its authentic competitor set) —
so under honest delivery (both competitors arrive within the window) all peers converge on the same
`E+1`. Forged injections are rejected by trial-authentication; an all-forged or winner-withheld buffer
applies nothing and heals via catch-up. The catch-up/batch path is untouched (applies resolved winners
in order). No same-epoch divergence can be reached by reordering alone.

== Tests (deterministic, NO network, NO real I/O; REQUIRED) ==
Use the existing engine test harness + real `Keystore`-backed groups (the leaf-binding fix requires
identity == signer.public(); follow the existing engine tests). Add:
  - **HEADLINE — 3-peer loser-first convergence:** A, B, C all at epoch E. A and B issue CONCURRENT
    commits (e.g. each `self_update`, or each add a distinct member) → cA, cB. Compute their order via
    `relay::winner`; let W = min-hash, L = the other. Deliver to C (PASSIVE) LIVE in LOSER-FIRST order
    (`handle_inbound` Live L, then Live W). Drive `tick(now past passive_settle_window_ms)`. Assert C
    converged on W, NOT L — the STRONG check: after the committers finalize at `E+1`, the winner W (or a
    member on W's branch) sends an app message at `E+1`; C DECRYPTS it; and a message on L's branch does
    NOT decrypt for C. (Roster/epoch-secret equality with W's group is an acceptable alternative.)
  - **Order independence:** winner-first (Live W then Live L) also converges on W.
  - **Forged-commit skip:** inject a forged same-epoch commit-shaped frame with a crafted LOW hash
    (unauthenticatable — random bytes that pass `frame_meta` as a commit at epoch E, or the
    `spoofed_*_for_test` helper) into C's buffer alongside authentic W; C SKIPS the forged one and applies
    authentic W.
  - **Uncontested no-regression:** a single foreign commit still applies after the settle delay, emits
    `MembershipChanged`, and lands C at `E+1` matching the committer.
  - **Catch-up path NOT buffered (regression guard):** a `CatchUpBatch` containing a commit for E
    followed by an app frame encrypted at `E+1` still applies the commit IMMEDIATELY so the app frame
    decrypts in the same `handle_inbound` (i.e. buffering did not leak into the batch path).
  - **Epoch-advanced-before-settle discards buffer:** C buffers L at E, then catches up to `E+1` via
    Behind/catch-up before its window expires; the later `tick` discards the stale buffer with no error
    and no double-apply.
  - **All-forged buffer is safe:** a buffer of only forged commits applies nothing; C stays at E (not
    diverged) and a Warning is emitted.
  - **Local commit refused while settling (item 5):** with a passive buffer open, `self_update` returns
    `CommitInFlight`; it succeeds after the buffer resolves.
  - Keep ALL existing engine + relay tests green.

EXPECTED RIPPLE (handle it, do NOT revert the new behavior): this change makes a PASSIVE peer DEFER a
live foreign commit until the next `tick` past `passive_settle_window_ms`. Existing engine tests that
deliver a live foreign commit and then assert the epoch advanced / membership changed WITHOUT calling
`tick` will now (correctly) see the commit still buffered. FIX EACH SUCH TEST by setting a tiny
`passive_settle_window_ms` in its `EngineConfig` and inserting a `tick(now)` after the live delivery and
before the assertion — do NOT weaken the fix to keep them passing synchronously. (The committer-side
`Conflict`/`resolve_epoch` path is unchanged, so tests exercising a peer WITH its own pending commit are
unaffected; only the no-pending passive-apply tests need the `tick`.)

== Standards ==
Engine crate + the one `EngineConfig` field (and any test configs that construct `EngineConfig` need the
new field — grep for `EngineConfig {` / `..Default::default()` so nothing breaks). NO wire-format change
(this is receive-side scheduling only; honest peers already broadcast identically → no cross-version
break, NO `PROTOCOL_VERSION` bump). No `unwrap`/`expect`/`panic!` in non-test code (typed errors + `?`).
`cargo deny` stays green (no new deps — `relay::winner` is already a dep of `engine`). Run
`cargo xtask ci` until GREEN, then STOP — leave everything UNCOMMITTED (no git). Stay on `main`.

== Final summary to print ==
The new `foreign_settle` buffer + `FrameSource` threading + `resolve_passive_settle` + the
`passive_settle_window_ms` knob (file:line each); the trial-in-hash-order winner selection and why it
matches the committers' `winner` over their authentic set while rejecting forged injections; why
reordering can no longer cause a same-epoch divergence and why "apply nothing" is always safe; that the
catch-up/batch path is untouched (applies resolved winners in order); the local-commit-while-settling
rule (item 5); the DoS cap (item 6); the documented threat-model boundary (reordering closed; suppression
+ ≥3-competitor still out of scope); test names + the `cargo xtask ci` result; and a security self-review.
Plus any conservative choice to double-check (esp. the chosen default window value and whether any
existing test relied on passive peers applying a foreign commit synchronously without a `tick`).
