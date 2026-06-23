SECURITY AUDIT (READ-ONLY) — identity (the keystore: multi-factor unlock, DEK wrapping, seal/open)

== Your role ==
Independent cryptography reviewer of EXISTING shipped code. READ-ONLY: no file changes, no git. You MAY
read code, run `cargo test`/build, web-search. Deliverable = a severity-ranked findings report as your
final message. Adversarial mindset; cite file:line; one concrete fix per finding. Fresh cold audit.

== System context ==
harmony-chat's `crates/identity` is the keystore: a long-term Ed25519 identity key (the public key IS
the `IdentityId`), wrapped at rest. Design: ONE random DEK encrypts the identity privkey; the DEK is
wrapped by swappable UNLOCK FACTORS — Argon2id over a password, or HKDF over a passkey PRF — so every
factor recovers the SAME DEK and `IdentityId` is stable across factors. AEAD = XChaCha20Poly1305 with
AAD = context. (The passkey-PRF factor + the M1 `SoftwarePasskey` and the M2a `create_from_seed`/
`export_signing_seed` pairing primitives are recent; include them.)

== Scope ==
`crates/identity/` — read `src/{lib,secret,crypto,format,prf,prf_software,attest,profile,error}.rs`.
FOCUS: `crypto.rs` (seal/open, derive_pw_kek Argon2id, derive_pk_kek HKDF, build_*_factor, unlock_*,
seal_privkey/recover_signing_key, the AAD construction `wrapped_dek_aad`/`privkey_aad`); the on-disk
`KeystoreFile`/factor format (`format.rs`); `export_signing_seed` + `create_from_seed` (the M2a pairing
seam — the long-term key leaving the keystore); `prf_software.rs` (the persisted software credential).

== Threat model ==
- **At-rest attacker** with the keystore file on disk (the primary threat — the password/passkey is
  the only thing protecting the identity at rest). Offline brute force.
- A MALICIOUS/CORRUPT keystore file (tampering, swapped factors, downgraded params) fed to `open`/unlock.
- A compromised pairing channel handing a bad seed to `create_from_seed` (the seed's authenticity is
  the pairing layer's job, already audited — here assess only that import is otherwise safe).
- Out of scope: a live attacker with the unlocked in-memory keystore.

== Audit checklist (at least) ==
1. **AEAD / AAD binding:** is each wrapped blob's AAD bound to everything it must be (format version,
   identity pubkey, factor id, factor KIND), so a factor/blob can't be confused, swapped, or replayed
   across keystores/factors? Fresh nonce per seal (XChaCha 192-bit random — reuse risk)? Tag handling.
2. **KDF strength + integrity:** Argon2id params (m/t/p) sane + STORED — can an attacker DOWNGRADE the
   stored params to weaken a brute force, or are they authenticated (in the AAD)? HKDF for the passkey
   KEK (salt/info/domain). Is the password/PRF mixing correct?
3. **DEK / privkey wrapping:** does recover_signing_key verify the recovered pubkey == stored identity
   (it should) and reject tampering? Can a corrupt file cause a wrong-but-valid identity, a panic, or
   acceptance of a privkey that doesn't match the IdentityId?
4. **Factor model:** adding/removing factors keeps ONE DEK; can a malicious file present factors that
   unlock a DIFFERENT DEK/identity than claimed? Multi-factor confusion (password factor parsed as
   passkey or vice versa)?
5. **export_signing_seed / create_from_seed (M2a):** the seed is the long-term secret — is it Zeroizing,
   never logged, and is create_from_seed's new keystore sound (fresh DEK, correct AAD, won't clobber)?
6. **prf_software credential at rest:** the persisted software passkey credential (CoseKey + hmac-secret
   seed) — note its at-rest exposure (≈ password; documented) and that it's parsed panic-free.
7. **Zeroization:** DEK/KEK/seed/PRF output zeroized; redacted Debug; no secret via serde/Display/logs.
8. **Parsing panic-safety:** `open`/decode on a malicious file — indexing/unwrap/expect/overflow, and
   error oracles that aid a brute force (does a wrong password leak timing/which-check info? all factor
   failures should collapse to BadPassword/PasskeyRejected).

== Deliverable (final message) ==
Overall VERDICT: is the at-rest protection sound (no param-downgrade / factor-confusion / AAD gap), the
crypto used correctly, and parsing panic-free? Findings ranked Critical/High/Medium/Low/Nit — title ·
file:line · attack sketch · fix. GOOD properties to preserve. Anything you could NOT verify (e.g.
argon2/chacha crate internals). Skimmable. Do not modify files.
