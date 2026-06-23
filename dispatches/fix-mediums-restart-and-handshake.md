DISPATCH — SECURITY FIX #4 (two MEDIUMs): restart-mid-settle commit wedge + attestation handshake-timeout DoS

== AUTOMATION NOTE (read first) ==
Fresh headless instance, ON THE `main` BRANCH (do NOT switch). The working tree is CLEAN (fixes #1–#3
are committed). Implement the TWO independent fixes below, run `cargo xtask ci` (it runs tests with
`--test-threads=1`) to GREEN, then STOP — no commit/push/git. File-edit + cargo tools only. WebSearch/
WebFetch available (OpenMLS 0.8.1 storage semantics; tokio timeout). An independent audit re-reviews
before commit. The two fixes touch different crates and do not interact — do both.

(Excluded on purpose: the third sweep "medium", identity M1 software-passkey at-rest, lives in
`crates/identity/src/prf_software.rs` which is on the MULTI-DEVICE branch, NOT main. Do NOT touch it.)

============================================================================================
== FIX A — crypto MEDIUM-1: reconcile an orphaned MLS pending commit on restart (un-wedge) ==
============================================================================================
THE BUG. `crypto`'s `ChannelGroup::save_state` (`crates/crypto/src/group.rs` ~588) serializes the ENTIRE
OpenMLS provider storage, and OpenMLS writes a STAGED (un-merged) commit into that provider at
stage-time (`self_update`/`add_member`/`remove_member` → the group's `pending_commit`). So if a peer
stages a commit and the group state is persisted before the commit is merged/discarded (e.g. the app is
closed / crashes during the 30 s settle window), the persisted blob carries `has_pending_commit() ==
true`. On restart, `Engine::new` (`crates/engine/src/engine.rs` ~485) revives each channel via
`ChannelGroup::load_state` but NEVER reconstructs the engine-side `PendingCommit` record (it sets
`pending: None`; the record — commit bytes / intent / welcome — is in-memory only, lost on restart). Now
crypto thinks a commit is in flight while the engine does not: the channel WEDGES — every new
`add_member`/`remove_member`/`self_update` fails (OpenMLS refuses a second pending commit), and nothing
ever finalizes it (`tick`/`finalize_pending` only acts on an engine `PendingCommit`, which is `None`).

THE FIX (engine revive loop). In `Engine::new`, in the `for channel in store.list_channels()?` loop,
right after `let group = ChannelGroup::load_state(&channel, &blob)?;`, reconcile: if
`group.has_pending_commit()` is true, `group.discard_pending_commit()?` (make `group` `mut`). Because
the engine NEVER holds a `PendingCommit` at construction, a surviving crypto pending commit is ALWAYS
orphaned — roll it back to the clean base epoch E. This is safe and correct:
  - The staged commit was never finalized locally. The user's INTENT is lost (they re-issue) — the
    resolver's documented "rollback ≠ intent" rule; do NOT try to reconstruct the intent (the welcome /
    key-package bytes are gone).
  - If the staged commit HAD been broadcast and another peer applied it, that peer advances to E+1; our
    revived peer (now at clean E) will see E+1 on the next inbound frame → the existing Behind/catch-up
    path re-delivers the canonical commit and we converge. So discarding + heal-via-catch-up is correct.
  - Emit nothing (no `EngineStep` exists during construction); a one-line `eprintln`/log is unnecessary.
Add a short comment explaining the orphan-reconciliation invariant: "on revive the engine has no pending
record, so a persisted crypto pending commit is always orphaned and must be discarded to avoid a wedge."

TEST (deterministic, crypto + engine). The realistic way to manufacture a persisted-pending blob is via
the crypto layer (the engine doesn't expose a persist-while-pending path):
  - Build a `ChannelGroup` for an identity whose signer == its IdentityId (the leaf-binding rule; mirror
    the existing crypto/engine test helpers). `self_update` it to STAGE a pending commit; assert
    `has_pending_commit()`. `save_state()` → this blob carries the pending commit (assert: a fresh
    `load_state` of it still reports `has_pending_commit()` — this also documents the OpenMLS behavior).
  - ENGINE-level un-wedge test: seed a `MemoryStore` so `list_channels()` returns the channel and
    `load_state()` returns that pending-carrying blob (use the SAME keystore/identity the group was built
    from so the revived member is real), construct `Engine::new`, then assert: (a) `has_pending_commit`
    (engine) is false AND the revived group has no pending commit, and (b) a fresh `self_update` /
    `add_member` SUCCEEDS (the channel is usable — the wedge is gone). If wiring a real persisted-pending
    blob through `MemoryStore` is impractical, at minimum add the crypto round-trip test above PLUS an
    engine test that drives the reconciliation through whatever the cleanest faithful construction is —
    but prefer the full revive test. Keep all existing tests green.

============================================================================================
== FIX B — attestation M1: bound the media attestation handshake with a timeout (anti-DoS) ==
============================================================================================
THE BUG. `transport`'s `run_attestation` (`crates/transport/src/protocols.rs` ~211) does unbounded
`read_framed` awaits for the peer's challenge + attestation with NO timeout. A slow-loris peer that opens
the control bi-stream (unblocking `accept_bi`) but never (or barely) sends stalls the accept task
FOREVER. On a public `NetMode::Internet` MEDIA_ALPN endpoint an attacker opens many such connections,
each parking an accept task → resource exhaustion. Two call sites are unguarded:
  - inbound accept: `MediaProtocol::accept` → `run_attestation(..)` (`protocols.rs` ~318).
  - outbound dial: `IrohTransport::connect_media` → `run_attestation(..)` (`iroh.rs` ~822).

THE FIX. Wrap EACH `run_attestation(..).await` in `tokio::time::timeout(MEDIA_HANDSHAKE_TIMEOUT, ..)`.
On `Err(Elapsed)`: close the connection (as the failure arms already do — `connection.close(0u32.into(),
b"attestation timed out")`) and return the error (accept: `AcceptError::from_err(..)`; connect_media:
`TransportError::MediaAttestation("handshake timed out".into())` or a dedicated variant). Define ONE
shared constant in `protocols.rs` so both sites agree, and make it short under test so the regression
test is fast:
```
#[cfg(not(test))]
pub(crate) const MEDIA_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
pub(crate) const MEDIA_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(300);
```
(10 s is generous for a real handshake even over a relay; 300 ms keeps the in-crate test snappy. The
transport tests live in `crates/transport/src/tests.rs` — an in-crate `#[cfg(test)] mod tests` — so the
`#[cfg(test)]` value applies to them.) Pick whatever close-code/error wording fits the existing style;
do NOT change `run_attestation`'s signature or the happy path.

(SCOPE: the timeout is the required, contained mitigation — it bounds each handshake task's lifetime. A
global semaphore capping CONCURRENT not-yet-attested handshakes is a further refinement the sweep flagged
as OPTIONAL; do NOT add it here — note it in your summary as deferred so it isn't lost.)

TEST (transport integration; prove the accepter does not hang). Add a test that a STALLED handshake is
reaped within the (test-short) timeout, not held forever:
  - Stand up a server `IrohTransport` (Local mode) with the MEDIA_ALPN handler. From a SECOND raw iroh
    `Endpoint` (build one directly; iroh is already a dep), `connect(server_addr, MEDIA_ALPN)`, then
    `open_bi()` to unblock the server's `accept_bi`, and DELIBERATELY never write the challenge (or write
    nothing). Assert the server reaps it: the connection is closed within ~`MEDIA_HANDSHAKE_TIMEOUT` +
    slack (observe the client side seeing the connection/stream closed, or that no binding is recorded
    and the accept future has resolved) — i.e. it must NOT hang past a generous bound (wrap the
    assertion in an outer `tokio::time::timeout` well under the existing `TEST_TIMEOUT`).
  - Confirm the HAPPY path is unaffected: the existing media/attestation interop tests still pass (a real
    handshake completes far under 300 ms in-crate). If a real raw-endpoint stall test proves
    impractical in the harness, document precisely why and fall back to the narrowest faithful test that
    still exercises the timeout wrapper — but attempt the real one first.

============================================================================================
== Standards (BOTH fixes) ==
============================================================================================
Crates touched: `engine` (Fix A revive + test), `crypto` (Fix A may add only a test; no prod API change
needed — `has_pending_commit`/`discard_pending_commit` already exist), `transport` (Fix B). NO wire-format
change, NO `PROTOCOL_VERSION` bump (both are local/transport behavior). No `unwrap`/`expect`/`panic!` in
non-test code (typed errors + `?`). `cargo deny` stays green (no new deps — `tokio` time is already a
dep; confirm the `time` feature is enabled, add it to `transport`'s `tokio` features if `tokio::time::
timeout`/`Duration` need it, and re-run deny). Run `cargo xtask ci` until GREEN, then STOP — leave
everything UNCOMMITTED (no git). Stay on `main`.

== Final summary to print ==
Fix A: the revive reconciliation (file:line), why an orphaned crypto pending commit always means
discard-on-load, the heal-via-catch-up argument, and the test(s) incl. the crypto round-trip confirming
OpenMLS persists the pending commit. Fix B: the timeout wrapper at both call sites, the shared const (+
the cfg(test) short value), the close/error behavior, the stalled-handshake test, and the noted-deferred
semaphore. The `cargo xtask ci` result and a security self-review (a restart mid-settle no longer wedges;
a slow-loris handshake no longer parks an accept task forever). Plus any conservative choice to
double-check (esp. whether any NORMAL engine flow actually persists a group while a commit is pending —
if you find one, note it; the reconciliation is correct regardless).
