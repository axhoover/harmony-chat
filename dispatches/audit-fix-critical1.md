SECURITY RE-AUDIT (READ-ONLY) — the CRITICAL-1 fix (MLS leaf credential↔signature-key binding)

== Your role ==
Independent security reviewer verifying a JUST-LANDED CRITICAL fix. READ-ONLY: no file changes, no
git. You MAY read code, run `cargo test`/build, web-search (OpenMLS 0.8.1 API). Deliverable = a
findings report as your final message. Adversarial mindset; cite file:line. Your job: confirm the fix
actually + completely closes the vuln, rejects NO honest path, and introduced no new issue/regression.

== The vuln being fixed (CRITICAL-1) ==
harmony derives each member/sender `IdentityId` from the MLS leaf's BasicCredential bytes
(`crypto/src/wire.rs identity_from_credential`), but nothing verified `credential == leaf
signature_key`. A modified client could be admitted with `credential = victim.IdentityId` +
`signature_key = attacker_key` (valid self-signed leaf) → messages/commits attributed to the VICTIM.
In-group impersonation of any identity.

== The fix to verify (on `main`, uncommitted) ==
`crates/crypto/`: new `verify_leaf_binding(credential, signature_key)` (`wire.rs`) returning
`CryptoError::LeafIdentityMismatch` unless `credential.serialized_content()` (32 bytes) == the leaf
signature_key. Called at FOUR seat-points:
1. `add_member` after `kp.validate` — the joining KeyPackage's leaf (`group.rs` ~355).
2. `process_incoming` StagedCommit arm, PRE-MERGE — `verify_staged_commit_bindings` scans the staged
   commit's update-path leaf + add-proposal leaves + update-proposal leaves, rejecting BEFORE
   `merge_staged_commit` (`group.rs` ~513/639).
3. Sender defense-in-depth — `verified_sender_identity` re-checks the authenticated sender's live leaf
   via `member_at`, epoch-guarded `processed.epoch() == group.epoch()` (`group.rs` ~488/614).
4. `join_from_welcome` — scans the ENTIRE roster (untrusted inviter's ratchet tree) (`group.rs` ~182).
Plus: `members()` + `leaf_node_index_of` now FILTER out any binding-violating leaf; test helpers were
made production-faithful (identity == signer.public()).

== Verify (at least) ==
1. **Completeness — is EVERY leaf-seating path guarded?** Enumerate every way a leaf can enter or
   rotate in the group as harmony uses MLS (own create; add; self_update/update; commit processing;
   Welcome join; external commit/external join if reachable; re-init/branch/PSK if reachable). Map
   each to a gate. Is there ANY path that seats/rotates a leaf the fix does NOT binding-check
   (especially: an external-join commit, a commit that both removes and adds, or a leaf reachable via
   the ratchet tree on Welcome that `members()` wouldn't enumerate)? A single unguarded seat-point
   reopens the vuln.
2. **Pre-merge correctness:** does rejecting in the StagedCommit arm leave NO partial state (epoch
   unchanged, leaf never seated, pending cleared appropriately)? Confirm the staged-commit accessors
   cover exactly the leaves a merge would seat (no leaf merged-but-unchecked).
3. **The helper:** `serialized_content()` decode — is it truly the 32-byte Ed25519 identity for a
   BasicCredential, with non-32-byte / wrong-credential-type rejected (not panicked)? Constant-time
   not required (public values) — confirm.
4. **No honest rejection:** does any production-honest leaf fail the check? (Keystore identity ==
   ed25519 pubkey of its seed; signer.public() == identity.) Confirm the test-helper changes reflect
   honesty, not a masking of a real gap.
5. **The FILTER in members()/leaf_node_index_of:** is silently dropping a binding-violating leaf safe
   and consistent (given gates 1/2/4 should prevent such a leaf existing), or could filtering hide a
   leaf that another code path still acts on (index drift, count mismatch, a sender that maps to a
   filtered leaf)?
6. **Sender epoch-guard:** `processed.epoch() == group.epoch()` — can a legitimate frame be wrongly
   rejected (past-epoch with max_past_epochs=0 is undecryptable anyway — confirm), or a spoofed one
   slip a different-epoch path?
7. **New DoS / error-oracle:** a spoofed commit now → `CryptoError::LeafIdentityMismatch` →
   `EngineError` (fail-closed). Assess: can a malicious member broadcast a spoofed commit to ERROR-OUT
   / wedge honest peers (the build flagged graceful per-frame drop as an engine follow-up)? Severity?
8. **Panic-safety / regressions:** any new unwrap/expect/panic; all existing crypto/relay/store/
   media-keys/engine tests still green; the fix is crate-`crypto`-local + test-helper updates only.

== Deliverable ==
VERDICT: does the fix COMPLETELY close CRITICAL-1 (every leaf-seating path binding-checked, induction
holds) with no honest-path rejection and no new must-fix issue? Findings ranked Critical/High/Medium/
Low/Nit — title · file:line · why · fix. Explicitly list any leaf-seating path you suspect is
unguarded. Note the DoS severity (#7) for the engine follow-up. Do not modify files.
