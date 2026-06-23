SECURITY RE-AUDIT (READ-ONLY) — fix #5a (LOWs): relay buffer/batch caps + SFrame counter fail-closed

== Your role ==
Independent reviewer verifying a JUST-LANDED LOW-severity hardening batch (uncommitted on `main`).
READ-ONLY: no file changes, no git. Read code, run `cargo test`/`cargo xtask ci`, web-search.
Deliverable = a findings report as your FINAL message. Adversarial; cite `file:line`. These are defensive
bounds — confirm each bounds what it claims WITHOUT breaking the happy path (esp. catch-up replay and
nonce-safety).

== The three fixes ==
1. relay LOW-1 — `Relay::observe` now caps the per-channel buffer (bytes budget) and evicts oldest-first,
   app-frames-before-commits. (`store_forward.rs`)
2. relay LOW-2 — `Relay::apply_batch` rejects an over-cap `CatchUpBatch` (new `StoreForwardError`); maybe
   also caps `handle_request`'s served batch. (`store_forward.rs`)
3. SFrame Low-1 — `SframeProtector::next_ctr` uses `checked_add`, returning `SframeError::CounterExhausted`
   (mapped through `ProtectError`) instead of `wrapping_add` (CTR-0 nonce reuse). (`protector.rs`/`error.rs`)

== Verify (at least) ==
1. **Fix 1 — catch-up correctness:** does the byte cap + oldest/app-first eviction keep the running byte
   counter EXACTLY accurate across push + evict + `prune` (no drift, no underflow)? Does eviction ever
   drop a frame that breaks the seq-ordering invariant `apply_batch` relies on, or a commit a slow peer
   genuinely needs in a NON-pathological case (i.e. is the cap generous enough + is app-before-commit
   eviction actually implemented)? Can the cap be driven to 0 / off-by-one empty the buffer wrongly? Is
   the cap a pure backstop (normal traffic never hits it) and is the drop-oldest trade-off documented?
2. **Fix 1 — no new panic / correctness:** subtraction on the byte counter is saturating/checked (no
   underflow panic); `observe`'s return seq + ack bookkeeping unchanged; `relay_enabled == false` path
   (no buffering) unaffected.
3. **Fix 2 — reject not truncate:** an over-cap batch returns the new error and applies NOTHING — crucially
   the local seq MARK is NOT advanced (a truncate/partial-apply would skip real history and desync the
   mark). At-cap batch still applies in order. Is the cap checked BEFORE the sort/allocation? If
   `handle_request` was capped, does a far-behind peer still converge across repeated requests (the served
   window advances), or could it get STUCK never receiving a frame past the cap? If `handle_request` was
   NOT capped, is that justified (buffer cap from Fix 1 bounds it)?
4. **Fix 2 — decode-time:** is the real allocation risk at postcard decode (before `apply_batch`)? If so,
   is the `apply_batch` guard still useful defense-in-depth, and is the decode path itself bounded
   (or noted as a residual)?
5. **Fix 3 — fail-closed correctness:** at `slot == u64::MAX` does `next_ctr` return `CounterExhausted`
   and NEVER emit CTR 0 (or any previously-emitted value)? Confirm the slot never wraps and the error is
   permanent (every subsequent call also errors). Is `CounterExhausted` mapped through `ProtectError` so
   `protect`/`seal` surface a clean send-failure (no panic, no `unwrap`)? Are `current_ctr`/`seed_ctr`
   monotonic semantics preserved? Does the off-by-one (sacrificing the last counter) introduce any issue?
6. **Fix 3 — no happy-path regression:** a fresh `(epoch, kid)` still seals from CTR 0; the RFC 9605
   Appendix C vectors + existing protector/replay tests pass; the durable reserve-ahead (NONCE-SAFETY
   ACTIVE half) still works (seed/current unaffected).
7. **Scope:** only `relay` + `media-sframe` touched; no wire change / `PROTOCOL_VERSION` bump; the SFrame
   Low-3 per-epoch maps were NOT touched (correctly deferred); new error variants are local; `cargo deny`
   green; no panic-family additions.
8. **Test quality:** each fix has a deterministic test that actually exercises the bound (cap eviction
   order + counter accuracy; over-cap batch rejected with mark unchanged; counter exhaustion returns the
   error and never CTR 0). Not flaky.

== Deliverable ==
VERDICT: do the three bounds hold without breaking catch-up replay or nonce-safety, with no new panic and
honest residuals? Findings ranked Critical/High/Medium/Low/Nit — title · file:line · why · fix. Be
explicit on #1 (buffer-cap vs catch-up correctness + byte-counter accuracy), #3 (no truncate / mark
integrity), and #5 (counter never wraps to a reused nonce). If clean, say so plainly so it can be
committed. Do not modify files.
