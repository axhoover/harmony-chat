DISPATCH — SECURITY FIX #2b: replace the epoch self-heal timer with a bounded look-ahead (+ 2 cheap)

== AUTOMATION NOTE (read first) ==
Fresh headless instance, ON THE `main` BRANCH (do NOT switch). The working tree ALREADY contains the
uncommitted "engine receive-path hardening" batch (items A/C/D are SOUND — keep them). This dispatch
REVISES item B (engine-1) per an independent audit + folds in two cheap fixes. Implement, run
`cargo xtask ci` to GREEN, then STOP — no git. WebSearch/WebFetch available. The orchestrator will
re-audit. Read `crates/engine/src/engine.rs` (the uncommitted item-B code) + `crates/crypto/src/group.rs`.

== Why item B is being redone ==
Item B's current mechanism (group_id gate + a 30s `witnessed_since_ms` self-heal timer) does NOT close
engine-1 and adds a data-loss edge:
- The group_id gate is satisfiable by anyone: `group_id == GroupId::from_slice(channel.0.as_bytes())`
  is the PUBLIC channel id, so an attacker trivially sets it and still poisons `witnessed_epoch`.
- The timer resets on EVERY authenticated epoch advance, so a malicious member (or just any committer's
  advance in an active channel, after one poison frame) keeps resetting it → `is_behind` stays true →
  all sends defer FOREVER + the syncing UI is pinned. (HIGH.)
- On timeout the self-heal flushes `pending_sends` at the STALE epoch → ahead peers drop them → silent
  data loss for a genuinely-slow catch-up. (MEDIUM.)

== The fix (item B, structural) — bounded epoch look-ahead ==
Replace the timer-based self-heal with a BOUND on which witnessed epoch is trusted to mark "behind":
- Derive `is_behind` from the witnessed epoch ONLY when it is within a bound of current, i.e.
  `current < witnessed <= current + EPOCH_BEHIND_LOOKAHEAD` (pick a generous-but-finite N — e.g. 8 or
  16; the single-concurrent-commit invariant means genuine gaps are tiny, so N is a safety margin).
  A witnessed epoch ABOVE `current + N` (a crafted/unreachable value like u64::MAX) is IGNORED for
  `is_behind` (it does NOT mark behind, does NOT defer sends, does NOT pin the UI). A genuinely-ahead
  peer within N still marks behind → defers → the EXISTING Applied/Won/Lost/finalize flush
  re-encrypts at the converged epoch when the real commit lands (M4 unchanged, NO regression).
- REMOVE the `witnessed_since_ms` map, `WITNESS_BEHIND_TIMEOUT_MS`, and the `tick` self-heal decay +
  its stale-epoch flush entirely (the look-ahead makes them unnecessary, and they caused MED-3's data
  loss). `pending_sends` are flushed ONLY by a real applied commit closing the gap — never at a stale
  epoch. (You may still keep folding `witnessed_epoch` upward for diagnostics, but `is_behind`/deferral
  must use the bounded value.)
- KEEP the group_id gate as a cheap sanity filter (it harmlessly rejects genuinely-wrong-group frames),
  but DROP/FIX the "stops all non-members" claim in comments — the look-ahead is the real defense.
Result: a crafted unreachable epoch can neither poison `is_behind` nor stall sends (the value is simply
out of the trusted window); a genuine small gap defers + flushes normally; no data-loss flush exists.

== Also fold in (same receive site) ==
- **LOW-5 (cross-channel binding, pre-existing):** in `process_live(channel)`'s Chat arm, after the
  author + id-recompute checks, assert `message.channel == *channel` and DROP (Warning + Ok(())) on
  mismatch — a frame arriving on channel A must not be logged into channel B (store keys by
  `message.channel`). Add a test: a Chat whose `message.channel != arrival channel` is dropped.
- **Nit-7 (graceful recompute):** the new `message_id(...)?` on the receive path — if recompute ever
  errors (postcard re-serialize of an already-decoded Content; not expected), map it to a graceful
  drop (Warning + Ok(())) like the other receive errors, NOT a `?`-abort that could kill a catch-up
  batch.

(Do NOT touch the Unknown-placeholder store key (LOW-4) or the test-helper feature-gating (LOW-6) here
— those go in a later lows batch.)

== Tests (REQUIRED) ==
- Replace/upgrade the item-B tests for the new mechanism:
  - a crafted epoch ABOVE `current + N` (e.g. u64::MAX) does NOT set `is_behind`, does NOT defer sends,
    does NOT pin syncing — and crucially canNOT be sustained by interleaved authenticated commits
    (model the HIGH-1 attack: poison once, then apply real commits — sends must NOT be stuck);
  - a GENUINE behind within N still defers and flushes when the real catch-up commit applies
    (keep/adapt `genuine_behind_defers_then_flushes_on_catch_up_commit`);
  - NO silent data loss: there is no path that flushes `pending_sends` at a stale epoch (the old
    self-heal test must be removed/replaced, not left asserting the lossy behavior).
- LOW-5: cross-channel frame dropped.
- Keep all item A/C/D tests green.

== Standards ==
Engine-crate (+ the existing crypto group_id accessor stays). No wire change. No unwrap/expect/panic in
non-test. `cargo deny` green. `cargo xtask ci` (tests `--test-threads=1`) until GREEN, then STOP —
leave UNCOMMITTED (no git). Stay on `main`.

== Final summary to print ==
The bounded-look-ahead mechanism + the chosen N + the removal of the timer/decay/flush (file:line);
why HIGH-1 (no sustained stall via interleaved commits), MED-2 (crafted epoch out of window), and
MED-3 (no stale-epoch flush) are all closed; that M4 genuine-behind defer→flush is preserved; the
LOW-5 + Nit-7 additions; test names + `cargo xtask ci` result; and a security self-review. Plus any
conservative choice to double-check (esp. the N value + that no genuine catch-up regresses).
