DISPATCH — SECURITY FIX (CRITICAL-1): bind MLS leaf credential to its signature key (#1)

== AUTOMATION NOTE (read first) ==
Fresh headless instance, ON THE `main` BRANCH (do NOT switch). Implement, run `cargo xtask ci` to
GREEN, then STOP — no commit/push/git. File-edit + cargo tools only. WebSearch/WebFetch ARE available
(use them for the OpenMLS 0.8.1 API: leaf nodes, `Member`, credential + signature key access,
validation hooks). This is a CRITICAL security fix to SHIPPED code; an independent audit will re-review
it after you finish. Implement exactly the fix below; do not change unrelated behavior.

== The vulnerability (confirmed) ==
harmony attributes every message/commit to an `IdentityId` derived from the MLS leaf's
**BasicCredential bytes** (`crates/crypto/src/wire.rs` `identity_from_credential` →
`credential.serialized_content()` as the 32-byte IdentityId; `crates/crypto/src/group.rs`
`leaf_node_index_of` matches members by credential bytes). For honest nodes the design sets
`IdentityId == credential bytes == leaf signature_key` (`wire.rs` `credential_with_key`/signer). BUT
**nothing on the receive side verifies `credential == signature_key`.** OpenMLS validates the leaf
signature against the leaf's OWN signature_key and only checks credential *type/capabilities*, never
credential==key. So a member running a modified client can be admitted (trivial on public channels)
with `BasicCredential = victim.IdentityId` but `signature_key = attacker_key`, self-sign a valid leaf,
and every peer attributes its messages/commits to the VICTIM (the engine's `author == sender` /
`profile.identity == sender` checks then pass against the spoofed identity). No forged signature →
this escapes the "MLS auth rejects forgeries" assumption. = in-group impersonation of ANY identity.

== The fix (per the audit) ==
Enforce, on receipt, that a leaf's credential identity EQUALS its signature key — both are the 32-byte
Ed25519 identity key. Add a helper in `crates/crypto` (e.g. in `wire.rs` or `group.rs`):
`fn verify_leaf_binding(credential, signature_key_bytes) -> Result<(), CryptoError>` that decodes the
BasicCredential's `serialized_content()` to 32 bytes and checks it `==` the leaf's signature_key bytes;
on mismatch return a NEW typed error (e.g. `CryptoError::LeafIdentityMismatch`) — reject, never accept.
Call it at ALL THREE points:
1. **On add** — in `add_member` (`group.rs` ~317-340), AFTER `kp.validate(...)`, verify the joining
   KeyPackage's leaf credential == its leaf signature_key. Reject the add on mismatch.
2. **After every applied commit that introduces or updates leaves** — in `process_incoming`
   (`group.rs` ~456-484) after a commit is applied (add/update/external-join can introduce or rotate a
   leaf), scan the affected leaves (or, simplest + robust, ALL `group.members()`) and verify each;
   reject/error if any leaf violates the binding. (Confirm via the OpenMLS API how to enumerate the
   post-commit leaves + read each leaf's credential + signature_key.)
3. **On the sender, defense-in-depth** — in `process_incoming` where `sender`/`committer` is derived
   from `identity_from_credential(processed.credential())` (`group.rs` ~456-465), verify the sender
   leaf's credential == signature_key before trusting the derived IdentityId.
Also harden `leaf_node_index_of` / any credential→identity mapping so it cannot return a leaf whose
credential≠signature_key (the (1)/(2) gates should already prevent such a leaf existing in the group,
but make the lookup consistent).

Make `verify_leaf_binding` the single source of truth; document WHY (this closes the impersonation gap
OpenMLS does not). No `unwrap`/`expect`/`panic` in non-test code — typed `CryptoError`, bubble with `?`.

== Tests (deterministic, REQUIRED — this is the security fix) ==
- **Happy path unchanged:** honest add/commit/process still succeed; existing crypto + relay + engine
  tests stay green (the binding holds for all honestly-built leaves).
- **Impersonation rejected (the core test):** craft a member whose leaf BasicCredential is a DIFFERENT
  identity than its signature key (i.e. build a KeyPackage/leaf with `credential = identity_A` but a
  signer for `identity_B`), and assert it is REJECTED with `LeafIdentityMismatch` at `add_member`
  (and, if reachable, when such a commit is processed). Use the test helpers / `wire.rs` builders;
  you may need a small test-only path to construct a mismatched leaf (mirror how OpenMLS test code
  builds leaves). If a mismatched leaf genuinely cannot be constructed via the public API, document
  that + still add the positive binding-check unit test on `verify_leaf_binding`.
- A unit test of `verify_leaf_binding` itself: equal → Ok; unequal → `LeafIdentityMismatch`;
  non-32-byte credential → typed error.

== Standards ==
Crate `crypto` only (+ a new `CryptoError` variant). No wire-format change (this is a receive-side
CHECK; honest peers already satisfy it, so it is NOT a cross-version break — a pre-fix peer emits
conformant leaves). `cargo deny` stays green (no new dep). Run `cargo xtask ci` (tests run
`--test-threads=1`) until GREEN, then STOP — leave UNCOMMITTED (no git). Stay on `main`.

== Final summary to print ==
The `verify_leaf_binding` helper + the new `CryptoError` variant; the exact OpenMLS API used to read
each leaf's credential + signature_key and to enumerate post-commit leaves; the three call sites with
file:line; how the impersonation test constructs a mismatched leaf (or why it can't); test names + the
`cargo xtask ci` result; and a security self-review arguing the three gates make
`credential == signature_key` hold for every leaf the group ever trusts, so `identity_from_credential`
is now sound. Plus any conservative choice to double-check (esp. that no honest path is rejected, and
that update/external-join leaf rotations are covered, not just initial adds).
