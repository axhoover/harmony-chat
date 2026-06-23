SECURITY AUDIT (READ-ONLY) — media-sframe + media-keys (SFrame AEAD, anti-replay, nonce-safety, base_key bridge)

== Your role ==
Independent cryptography reviewer of EXISTING shipped code. READ-ONLY: no file changes, no git. You MAY
read code, run `cargo test`/build, web-search. Deliverable = a severity-ranked findings report as your
final message. Adversarial mindset; cite file:line; one concrete fix per finding. Fresh cold audit.

== System context ==
harmony-chat's MEDIA plane: real-time voice/screen frames encrypted with SFrame (RFC 9605) AEAD,
keyed from the MLS group. `media-keys` is the ONE bridge: MLS exporter secret → SFrame `base_key`
per epoch + the RFC 9605 §5.2 KID structure. `media-sframe` is the REAL SFrame AEAD (RustCrypto) + a
per-`(epoch,kid)` sliding anti-replay window (#47). **NONCE-SAFETY is THE load-bearing invariant:**
SFrame resets its AES-CTR counter to 0 per `(epoch, kid)`; that is safe ONLY because a fresh MLS epoch
yields a fresh exporter secret → fresh `base_key`, so CTR=0 never recurs under a key that already used
it (GCM nonce reuse is catastrophic). Active half = durable counter RESERVE-AHEAD (reserve-before-use,
persisted) + a fallback forced epoch advance. Passive half = media-keys refuses to redefine an epoch's
base_key; the engine refuses to send under a superseded epoch.

== Scope ==
- `crates/media-sframe/` — read `src/*.rs`. FOCUS: the AEAD seal/open (`protector.rs`), the header
  encode/decode (panic-safety on attacker bytes — flagged as unverified by a prior audit), the nonce/
  CTR construction, and the `ReplayWindow` (width 64, IPsec/DTLS-style; checked ONLY AFTER AEAD auth).
- `crates/media-keys/` — read `src/*.rs`. FOCUS: the MLS-exporter → `base_key` derivation, the §5.2 KID
  structure (epoch low-order-bit width E / `call_epoch_bits`), the per-epoch caching + the refusal to
  redefine an epoch's base_key.
Cross-check the engine's send/receive counter mediation (`media_send_ctr`/`seed_media_send_ctr`) +
the runner's reserve-ahead only as needed to assess nonce-safety end to end.

== Threat model ==
Active network attacker (observe/modify/drop/REPLAY/inject media frames). A malicious peer. Process
crash/restart (the durable-counter angle). Key compromise is out of scope; NONCE-REUSE is the prize —
a single (key, nonce) reuse under GCM/CTR is catastrophic (forgery + plaintext recovery).

== Audit checklist (at least) ==
1. **Nonce/CTR uniqueness (the headline):** trace the AEAD nonce construction. Can the SAME (base_key/
   derived key, CTR) ever recur? Across: a re-used KID within an epoch; an epoch low-bits ROLLOVER
   (the §5.2 E-bit window — can two different full epochs map to the same KID + same base_key?); a
   restart that resumes the counter (is reserve-before-use truly `persisted >= every used value`?); a
   superseded-epoch send. Confirm media-keys REFUSES to redefine an epoch's base_key.
2. **Replay window correctness:** is the window checked strictly AFTER AEAD authentication (so a forged
   high-CTR frame can't advance/poison it)? Off-by-one at the window edge, wraparound of CTR (u32?),
   per-(epoch,kid) isolation, and that a re-injected (kid,ctr) is dropped.
3. **base_key derivation:** correct HKDF/exporter label + length; domain separation; does a wrong/
   stale epoch's key ever get used to open a frame (mixed-epoch decode)? KID→epoch resolution
   ambiguity (the deferred on-wire epoch marker).
4. **§7.2 KID structure:** is the KID bound to the sender as the engine expects (cross-ref the engine
   audit)? Per-track context allocation (always 0 today).
5. **Header parsing panic-safety:** `decode_header` on arbitrary attacker bytes — indexing/slicing/
   unwrap/expect/overflow? (A prior audit could not verify this — verify it now.)
6. **AEAD usage:** correct tag handling, AAD coverage (does the header authenticate?), constant-time,
   no truncation oracle, suite selection.
7. **Determinism/zeroization:** key material zeroized; the RFC 9605 Appendix C test vectors actually
   exercised; any test gap on the nonce-safety / replay invariants.

== Deliverable (final message) ==
Overall VERDICT: is NONCE-SAFETY actually guaranteed (no (key,nonce) reuse path), is the AEAD + replay
window sound, and is the header parsing panic-free on attacker input? Findings ranked Critical/High/
Medium/Low/Nit — title · file:line · attack sketch · fix. GOOD properties to preserve. Anything you
could NOT verify (e.g. RustCrypto AEAD internals). Skimmable. Do not modify files.
