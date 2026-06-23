DISPATCH — SECURITY FIX #5a (LOWs, plane crates): relay buffer/batch caps + SFrame counter fail-closed

== AUTOMATION NOTE (read first) ==
Fresh headless instance, ON THE `main` BRANCH (do NOT switch). Working tree is CLEAN (fixes #1–#4
committed). Implement the THREE small, independent LOW-severity hardenings below, run `cargo xtask ci`
(tests run `--test-threads=1`) to GREEN, then STOP — no commit/push/git. File-edit + cargo tools only.
WebSearch/WebFetch available but not needed. An independent audit re-reviews before commit. These are
DEFENSIVE bounds — keep each minimal and do not change happy-path behavior.

Read first: `crates/relay/src/store_forward.rs` (`observe` ~214, `apply_batch` ~296, the `ChannelBuffer`
/ `Entry` / `FrameKind` types ~98-128), `crates/media-sframe/src/protector.rs` (`next_ctr` ~174-184),
`crates/media-sframe/src/error.rs`.

(Scope note: the sibling SFrame Low-3 — per-epoch `enc_ctr`/`recv_windows`/base-key map growth — is
DEFERRED here on purpose: its fix crosses the one-way `media-keys`↔`media-sframe` bridge and needs its
own focused change. Do NOT touch the per-epoch maps or `media-keys`.)

=================================================================================
== FIX 1 — relay LOW-1: bound the per-channel store-and-forward buffer (mem DoS) ==
=================================================================================
THE ISSUE. `Relay::observe` (`store_forward.rs` ~226) appends every observed frame to
`buf.entries` with NO size bound; entries are reclaimed only by `prune` (acked-by-all OR the 3-day TTL).
A very high-volume channel (or a peer that never acks while staying under TTL) grows the buffer without
limit → memory exhaustion. (NOTE for correctness framing: `observe` is called by the ENGINE only for
frames it SUCCESSFULLY processed or sent — a forged/undecryptable frame never reaches here — so this is a
VOLUME backstop, not a remote injection vector; the cap must not gratuitously break catch-up.)

THE FIX. Add a generous per-channel cap and evict OLDEST-first when exceeded. Prefer a BYTES budget
(frames vary wildly in size) — e.g. `const MAX_BUFFERED_BYTES_PER_CHANNEL: usize = 64 * 1024 * 1024;`
tracked as a running `buffered_bytes` on the per-channel buffer (add on push, subtract on evict/prune so
it stays accurate alongside the existing `prune`). After pushing in `observe`, while
`buffered_bytes > cap`, evict the front (lowest-seq = oldest) entry. To MINIMIZE catch-up damage, evict
oldest BEST-EFFORT app frames (`FrameKind::App`) BEFORE commits: only evict the oldest commit if no app
frame remains to evict and we are still over the cap (a pathological case). Keep `entries` seq-ordered
(it already is). The cap is a backstop ABOVE the TTL: normal use never reaches it; document that hitting
it can drop the very-oldest frames (a peer offline beyond the cap's reach re-syncs the same way it would
past TTL expiry — via a fresh join if it has fallen too far behind). Do NOT change `next_seq`/ack
bookkeeping (only `entries` + the byte counter shrink).

TEST: `observe` past the cap (use a small cap via a test, or push enough bytes) evicts oldest-first,
keeps `buffered_bytes` accurate, prefers evicting app frames over commits, and a recent frame +
unacked commit survive. `prune` still works and the byte counter stays correct after prune.
(If a const cap is awkward to drive in a test, gate the cap behind a field with a tested-small value or
expose a `#[cfg(test)]` setter — but keep the production default the const.)

=================================================================================
== FIX 2 — relay LOW-2: cap the catch-up batch length (attacker-controlled work) ==
=================================================================================
THE ISSUE. `Relay::apply_batch` (`store_forward.rs` ~296) takes the `frames` vec straight off the wire
(a peer's `CatchUpBatch`) and processes ALL of it (`Vec::with_capacity(frames.len())` + a per-frame loop
the engine then feeds to `process_live`). A malicious peer can send an enormous batch → unbounded work /
allocation. (`with_capacity(frames.len())` also pre-sizes from the attacker count.)

THE FIX. Reject an oversized batch: `const MAX_CATCH_UP_BATCH_FRAMES: usize = ...` (pick a sane bound —
catch-up batches are a channel's missed history; a few thousand is generous, e.g. 8192). In `apply_batch`,
if `frames.len() > MAX_CATCH_UP_BATCH_FRAMES`, return a typed error (add a `StoreForwardError` variant
like `BatchTooLarge`) BEFORE sorting/allocating — do not silently truncate (a truncated batch would skip
real history and corrupt the seq mark). Also cap `handle_request`'s SERVED batch the same way (don't
emit a batch larger than the cap; serve the oldest `>since` window up to the cap so a far-behind peer
catches up incrementally over repeated requests rather than in one oversized message) — OR document why
the server side is already bounded if the per-channel buffer cap (Fix 1) makes it moot. Check whether
`decode_frame`/postcard already bounds the decode allocation; if the harm is purely at decode-time, note
it, but still add the `apply_batch` guard as defense in depth.

TEST: an over-cap `CatchUpBatch` is rejected with the new error and applies NOTHING (the local mark is
unchanged); an at-cap batch still applies in order. (And, if you cap `handle_request`, that it serves at
most the cap and the requester catches up across repeated requests.)

=================================================================================
== FIX 3 — SFrame Low-1: fail CLOSED on send-counter exhaustion (no CTR-0 reuse) ==
=================================================================================
THE ISSUE. `SframeProtector::next_ctr` (`protector.rs` ~182) post-increments with `wrapping_add(1)`. At
`u64::MAX` it WRAPS to 0 → the AES-CTR counter restarts at 0 under the SAME `(epoch, kid)` base_key → a
GCM `(key, nonce)` reuse (catastrophic — the very thing the whole nonce-safety design prevents). It is
astronomically unreachable (~2^64 frames), but it fails OPEN.

THE FIX. Make it fail CLOSED: replace `wrapping_add(1)` with `checked_add(1)`, and on overflow return a
new typed error (`SframeError::CounterExhausted`) instead of wrapping. Concretely:
```
let ctr = *slot;
*slot = slot.checked_add(1).ok_or(SframeError::CounterExhausted)?;
Ok(ctr)
```
(This emits counters `0..=u64::MAX-1` then fails closed; the unreachable last value is sacrificed to keep
the slot a clean monotonic high-water — never reused.) Add the `SframeError::CounterExhausted` variant
and map it through `ProtectError` (in `protect`/`seal`'s error path) so the caller sees a clean
send-failure (which, in the field, means "re-key / advance the epoch"), never a silent reuse. Do NOT
change `current_ctr`/`seed_ctr` (the durable reserve-ahead) beyond what the type requires; their
monotonic semantics are unaffected.

TEST: a protector whose `(epoch, kid)` send counter is seeded to `u64::MAX` (via `seed_ctr`) returns
`CounterExhausted`/the mapped `ProtectError` on the next `protect`/`seal` and does NOT emit a frame at
CTR 0 (assert the error, and that a fresh `(epoch, kid)` still seals from 0 normally). Keep the RFC 9605
Appendix C vectors + existing protector tests green.

=================================================================================
== Standards ==
=================================================================================
Crates touched: `relay` (Fixes 1+2) and `media-sframe` (Fix 3) ONLY. No wire-format change, no
`PROTOCOL_VERSION` bump (all receive/send-side internal bounds; the new `StoreForwardError`/`SframeError`
variants are local). No `unwrap`/`expect`/`panic!` in non-test code (typed errors + `?`). `cargo deny`
stays green (no new deps). Run `cargo xtask ci` until GREEN, then STOP — leave UNCOMMITTED (no git). Stay
on `main`.

== Final summary to print ==
Each fix with file:line, the chosen constant/cap values + why they're safe backstops (Fix 1 eviction
order app-before-commit + the catch-up trade-off; Fix 2 reject-not-truncate + whether the server side
was capped; Fix 3 the fail-closed counter + the new error mapped through ProtectError), the new error
variants, the test names, the `cargo xtask ci` result, and a security self-review (relay memory is
bounded; an oversized batch can't exhaust us; an SFrame counter can never wrap to a reused nonce). Plus
any conservative choice to double-check (esp. whether capping the relay buffer can drop a commit a slow
peer still needs, and how Fix 1's app-before-commit eviction mitigates that).
