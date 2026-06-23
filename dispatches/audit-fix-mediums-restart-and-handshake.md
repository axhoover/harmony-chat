SECURITY RE-AUDIT (READ-ONLY) — fix #4: restart-mid-settle commit wedge (crypto MEDIUM-1) + attestation handshake-timeout DoS (attestation M1)

== Your role ==
Independent reviewer verifying a JUST-LANDED two-part fix (uncommitted on `main`). READ-ONLY: no file
changes, no git. You MAY read code, run `cargo test`/`cargo xtask ci`, web-search. Deliverable = a
findings report as your FINAL message. Adversarial; cite `file:line`. Confirm each fix closes its vuln,
regresses nothing, and adds no new issue. The two fixes are independent — assess both.

== Fix A — crypto MEDIUM-1: reconcile an orphaned MLS pending commit on restart ==
Vuln: `ChannelGroup::save_state` (`crypto/group.rs`) serializes the whole OpenMLS provider, which holds a
STAGED commit; on restart `Engine::new` revives the group via `load_state` but never reconstructs the
engine `PendingCommit` (it's in-memory only). So crypto can report `has_pending_commit() == true` while
the engine holds none → the channel WEDGES (new commits refused, nothing finalizes).
Fix to verify: `Engine::new`'s revive loop now, after `load_state`, calls `discard_pending_commit()` when
`has_pending_commit()` is true.

Verify (at least):
1. **Reconciliation correctness:** is discard-on-load unconditionally correct (the engine truly never has
   a `PendingCommit` at construction, so any surviving crypto pending commit is always orphaned)? Does
   `discard_pending_commit` leave the group at a CLEAN base epoch E with no partial state (epoch
   unchanged, leaf un-rotated, provider consistent)?
2. **No honest loss/regression:** can this discard ever throw away a commit that SHOULD have survived
   (e.g. one the runner intends to finalize post-restart)? Confirm the engine has no path that persists a
   `PendingCommit` record to be restored alongside the group (so discard is the only safe reconciliation).
3. **Heal-via-catch-up:** if the discarded commit was broadcast and a peer applied it (advanced to E+1),
   does the revived peer reconverge via the existing Behind/catch-up path? Any same-epoch-number
   divergence risk (cf. HIGH-1) — e.g. could the revived peer be at a DIFFERENT E than the network?
4. **Test quality:** does a test actually manufacture a persisted-pending blob (crypto round-trip
   confirming OpenMLS persists the staged commit) AND prove the revived channel is USABLE (a fresh commit
   succeeds), not merely that `has_pending_commit` is false? Is the test deterministic?
5. **Scope:** is the change confined to the revive loop; `discard_pending_commit`/`has_pending_commit`
   used as-is (no crypto API change)?

== Fix B — attestation M1: bound the media attestation handshake with a timeout ==
Vuln: `run_attestation` (`transport/protocols.rs`) does unbounded `read_framed` awaits; a slow-loris peer
that opens the control stream but never completes parks the accept task forever (resource-exhaustion DoS
on a public MEDIA_ALPN endpoint). Two call sites: `MediaProtocol::accept` and `connect_media`.
Fix to verify: both `run_attestation` calls wrapped in `tokio::time::timeout(MEDIA_HANDSHAKE_TIMEOUT, ..)`
(shared const, `#[cfg(test)]` short); on `Elapsed` the connection is closed and an error returned.

Verify (at least):
6. **Both call sites guarded:** inbound accept AND outbound connect_media both time-bounded; on timeout
   the connection is CLOSED (no lingering conn/stream) and nothing is recorded in `VerifiedBindings`.
   Any OTHER unbounded await on the not-yet-attested path (e.g. `accept_bi`/`open_bi` itself, the first
   `accept_uni` before a frame) that still hangs? Is the timeout placed so it covers the whole handshake
   (challenge + attestation read), not just part?
7. **Happy path intact:** a real handshake completes well under the timeout (incl. the in-crate
   `#[cfg(test)]` 300 ms value — confirm a genuine loopback handshake finishes under it, no flaky
   failure); the §7.2 binding semantics + identity-mismatch close are unchanged.
8. **Timeout value:** is the chosen prod value (e.g. 10 s) sane for a relay-mediated handshake (not so
   tight it reaps slow-but-legit peers), and the test value short enough to keep CI fast? Does `Elapsed`
   map to a sensible typed error (no panic, no `unwrap`)?
9. **Test quality:** does a test actually STALL a handshake (a raw iroh endpoint that opens the bi-stream
   and never writes) and prove the accepter is reaped within ~timeout (does NOT hang)? Or, if a narrower
   test was used, is it a faithful exercise of the timeout wrapper? Deterministic / not flaky?
10. **Residual DoS:** with a per-handshake timeout but NO concurrency cap, an attacker can still churn
    many ≤timeout handshakes — is this acceptable/honestly noted as a deferred semaphore refinement, or
    does it leave a sharp remaining amplification? Characterize the residual.
11. **Deps/build:** if `tokio`'s `time` feature was added to `transport`, is `cargo deny` still green
    (no new advisory/license/source)? No new panic-family lint violations.

== Deliverable ==
VERDICT: does Fix A close the restart wedge with no honest-commit loss + correct reconvergence, and Fix B
bound the handshake with no happy-path regression and an honestly-characterized residual? Findings ranked
Critical/High/Medium/Low/Nit — title · file:line · why · fix. Be explicit on #2 (no honest loss), #3
(reconverge / no same-epoch divergence), #6 (every not-yet-attested await bounded), and #10 (residual
DoS). If clean, say so plainly so it can be committed. Do not modify files.
