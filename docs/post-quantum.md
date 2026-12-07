# Post-quantum status

What in harmony-chat resists a cryptographically relevant quantum computer (CRQC), what
does not yet, and why. Notation follows [README.md](README.md#notation).

## 1. The threat that matters now

A CRQC running Shor's algorithm breaks every elliptic-curve primitive harmony uses (X25519,
Ed25519, P-256/P-384). Grover's algorithm only gives a quadratic speed-up against symmetric
keys and hashes, so a 256-bit key keeps roughly a 128-bit margin.

The two kinds of primitive age differently:

- **Key exchange / encryption is urgent.** An adversary can record ciphertext today and
  decrypt it once a CRQC exists ("harvest now, decrypt later"). Anything a classical key
  exchange protects today is already exposed to that future adversary.
- **Signatures / authentication can follow later.** Forging a signature needs the CRQC at
  the moment of the attack; a recorded Ed25519 signature does not let anyone retroactively
  impersonate a peer in a session that has already happened. Signatures must be migrated
  before a CRQC exists, not before today's traffic is recorded.

The NSA's 2 December 2026 advisory
([press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/))
asks National Security System owners to "immediately accelerate the transition to
post-quantum cryptography" and to prioritise CNSA 2.0, citing exactly the
harvest-now-decrypt-later risk. It names no algorithms itself; CNSA 2.0 specifies
ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204), AES-256 and SHA-384/512
([CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)).
harmony is not a National Security System, so CNSA 2.0 is a reference point, not a
requirement; section 4 says where harmony deliberately differs.

## 2. Inventory

Every place the code uses public-key or symmetric cryptography, and its quantum status.
"PQ" = secure against a CRQC under standard assumptions. "Hybrid" = secure if EITHER the
post-quantum or the classical component holds.

| Where | Primitive | Protects | Status |
|---|---|---|---|
| MLS key agreement (KeyPackage init keys, leaf keys, UpdatePath, Welcome) — `crates/crypto` | **X-Wing** = ML-KEM-768 + X25519 HPKE KEM (`0x647a`) | all channel messages, epoch secrets, the SFrame `base_key` | **Hybrid PQ** |
| MLS AEAD / KDF — `crates/crypto` | ChaCha20-Poly1305, HKDF-SHA-384 | channel messages | **PQ** (256-bit key) |
| SFrame media AEAD — `crates/media-sframe`, default via `EngineConfig::call_cipher_suite` | AES-256-GCM, HKDF-SHA-512 (RFC 9605 suite `0x0005`) | voice and screen-share frames | **PQ**; the key comes from the MLS exporter, so it inherits the hybrid KEM |
| iroh QUIC / TLS 1.3 key exchange — `crates/transport/src/pq_tls.rs` | **X25519MLKEM768** (`0x11EC`) | file and avatar blob bytes, the channel topic key beside a Welcome, direct frames, catch-up, gossip framing, all metadata | **Hybrid PQ** between harmony peers (Local mode refuses anything else; Internet mode keeps classical groups only as a fallback for non-harmony relay/pkarr HTTPS) |
| iroh QUIC record protection | AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305 (TLS 1.3 suites, ring) | as above | **PQ enough**; AES-128 keeps ~64-bit Grover margin, see section 4 |
| Keystore envelope — `crates/identity` | Argon2id → KEK, XChaCha20-Poly1305, HKDF-SHA-256 | device and root signing seeds at rest | **PQ** (256-bit keys) |
| Topic derivation, content ids, blob addressing | BLAKE3-256 (keyed for topics) | access to the gossip overlay, integrity | **PQ** |
| MLS signatures (KeyPackages, leaf nodes, every commit and application message, GroupInfo) — `crates/crypto` | **Ed25519 + ML-DSA-44** (`harmony-sig`, section 3) | authorship, membership | **Hybrid PQ** |
| Signal lane (presence, typing, member state) — `crates/crypto/src/signal.rs` | **Ed25519 + ML-DSA-44** by the sending leaf | which device sent a beat | **Hybrid PQ** |
| Account log (inception, rotation, recovery), device certificates, revocations — `crates/account` | **Ed25519 + ML-DSA-44** root keys | who belongs to an account | **Hybrid PQ** |
| Signed profiles — `crates/core-types`, `crates/identity` | **Ed25519 + ML-DSA-44** device key | authorship of profiles | **Hybrid PQ** |
| Media attestation (`EndpointId` ↔ device) — `crates/attestation` | **Ed25519 + ML-DSA-44** challenge-response | which device sent a media frame | **Hybrid PQ** |
| iroh endpoint authentication (`EndpointId`, TLS raw public key) | Ed25519 | which endpoint we are talking to | **Classical**, fixed by iroh (section 3) |

The MLS ciphersuite is `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44` from
[draft-ietf-mls-pq-ciphersuites-06](https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.html)
(KEM `0x647a`, KDF HKDF-SHA384, AEAD ChaCha20-Poly1305, signature ML-DSA-44), which
harmony runs with a HYBRID signature in place of plain ML-DSA-44 (section 3). OpenMLS
0.9 implements the suite behind its `draft-ietf-mls-pq-ciphersuites` feature under the
provisional code point `0x0052`; the HPKE KEM is X-Wing
(draft-connolly-cfrg-xwing-kem-06; Barbosa et al.,
[eprint 2024/039](https://eprint.iacr.org/2024/039)) via RustCrypto's `x-wing`/`ml-kem`.
The TLS group is X25519MLKEM768 from
[draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
(now RFC 10024), the same group browsers and Cloudflare deploy; harmony's implementation
interoperates with OpenSSL 3.5's in both directions (checked by hand when it was added).

## 3. Signatures: hybrid Ed25519 + ML-DSA-44

Since protocol 16 (DEFERRED #107) every harmony signature is a hybrid of Ed25519
([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)) and ML-DSA-44
([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), NIST category 2), built in one place,
`crates/sig` (`harmony-sig`). Forging one needs BOTH components broken: a CRQC breaks
Ed25519 but not ML-DSA, and an unexpected lattice break still leaves Ed25519.

The construction (a concatenation hybrid over a domain-separated, prefixed message, in the
spirit of [draft-ietf-lamps-pq-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/)):

```text
seed     : 32 random bytes (the only secret stored)
sk_ed    = Ed25519 seed  BLAKE3-derive_key("harmony-chat 2026-12-06 hybrid signing key ed25519 seed v1", seed)
xi       = ML-DSA-44 xi  BLAKE3-derive_key("harmony-chat 2026-12-06 hybrid signing key ml-dsa-44 seed v1", seed)
pk       = pk_ed (32 B) ‖ pk_ml (1 312 B)                          = 1 344 B
M'       = L ‖ 0x00 ‖ M,   L = "harmony-sig:ed25519+ml-dsa-44:v1"
sig      = Ed25519(sk_ed, M') (64 B) ‖ ML-DSA-44.Sign(sk_ml, M', ctx = L) (2 420 B) = 2 484 B
verify   = Ed25519.verify_strict(pk_ed, M', sig_ed) AND ML-DSA-44.Verify(pk_ml, M', sig_ml, ctx = L)
```

Both halves sign deterministically (ML-DSA's deterministic variant), so the recovery
phrase still rebuilds the account log byte for byte (`docs/identity.md` §3). The label in
both the prefix and ML-DSA's context binds each half to the combination, so neither
component signature can be stripped and reused as a standalone Ed25519 or ML-DSA
signature over the same message. The `harmony-sig` golden-vector test pins the encoding.

**MLS.** OpenMLS has no hybrid signature scheme, so harmony takes the draft suite that
names ML-DSA-44 and gives its signature code point harmony's own meaning: the provider
(`crates/crypto/src/provider.rs`) verifies `MLDSA44` signatures with `harmony-sig`,
refuses every other scheme, and refuses its backend's own signing and key generation;
the only MLS signer is the device's `DeviceSigner`. This is a LOCAL reinterpretation: a
stock MLS client would read harmony leaf keys as malformed ML-DSA-44 keys. harmony has
no such peers; if the IETF assigns a hybrid signature code point, the suite moves to it.

**Why ML-DSA-44 and not -65/-87.** Every MLS message carries one signature. ML-DSA-44 is
the smallest parameter set (2 420 B); ML-DSA-65 is 3 309 B and ML-DSA-87 4 627 B, and the
public keys (which every leaf and credential carries) grow from 1 312 B to 1 952 B / 2 592 B.
The Ed25519 half and the category-3 hybrid KEM already hedge the choice; moving to -65
is a local change in `harmony-sig` plus the size constants in `core-types` if wanted.

**Still classical: iroh endpoint authentication.** iroh authenticates QUIC endpoints with
Ed25519 raw public keys and offers no alternative. That key only names a transport
endpoint: the media attestation binds it to a device with a hybrid signature, and every
frame is MLS ciphertext, so a forged endpoint key can impersonate a network address but
not a person. It depends on upstream and stays open under DEFERRED #107.

**ML-KEM-768, not ML-KEM-1024.** Both hybrids use ML-KEM-768 (NIST category 3) rather than
CNSA 2.0's ML-KEM-1024 (category 5). That is the parameter set the IETF hybrids
standardise; a category-5 MLS suite exists only without the X25519 hedge
(`MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`) and with ML-DSA-87 signatures, nearly
doubling the per-message signature cost of section 4.

**Provisional code points.** The MLS draft has no IANA assignment yet; when it gets one, the
suite id (and possibly details) will change, which is a wire break. With no installed users
that is acceptable, but it must happen in lock-step across all peers.

**TLS record protection may use AES-128-GCM.** The QUIC record suite is negotiated by rustls
from the ring provider's TLS 1.3 list. Grover reduces AES-128 to about 64 bits of
work in theory, but that attack does not parallelise well and is not considered practical;
NIST still lists AES-128 as category 1. Restricting it to AES-256-GCM is a one-line provider
change if wanted.

**Implementation assurance.** ML-KEM, X-Wing and ML-DSA come from RustCrypto's pure-Rust crates,
which are not formally verified. OpenMLS also ships a provider backed by libcrux (formally
verified ML-KEM); switching providers is possible later but would change the
group-state persistence code.

## 4. Costs

Measured with the pinned OpenMLS (bytes). The first column is the plain-Ed25519 X-Wing
suite harmony used at protocol 7 to 15; the second is today's hybrid-signature suite.

| Frame | X-Wing + Ed25519 (`0x004E`) | X-Wing + hybrid Ed25519/ML-DSA-44 (`0x0052`) |
|---|---|---|
| KeyPackage | 2 698 | 16 557 |
| Add commit, 2 / 16 / 64 members | 5 550 / 25 845 / 85 313 | 33 270 / 53 565 / 113 033 |
| Welcome, 2 / 16 / 64 members | 5 630 / 29 157 / 99 279 | 30 936 / 214 601 / 833 795 |
| Self-update commit, 2 / 16 / 64 members | 4 041 / 16 017 / 46 973 | 17 900 / 38 194 / 97 662 |
| Application message, 100 B plaintext | 237 | 2 657 |
| Persisted group state, 64 members | 408 346 | 3 013 759 |

A device credential (account log + root-signed cert, in every leaf) is ~7.8 KB, and a
leaf in the ratchet tree ~13 KB, which is what drives the Welcome and the persisted state.
Every chat message gains ~2.4 KB of signature; a signal beat ~2.4 KB; a profile record
~3.9 KB; an attestation ~10 KB.

Commits ride gossip, so the gossip message cap was raised from iroh-gossip's 4 KiB default
to 256 KiB (`harmony_transport::GOSSIP_MAX_MESSAGE_BYTES`), which keeps add commits
deliverable up to roughly 170 members; the direct carrier that delivers Welcomes is
capped at 4 MiB (`MAX_DIRECT_BYTES`), about 300 members (DEFERRED #108). The catch-up
gossip budget is 128 KiB so a window still holds dozens of signed messages. The TLS
handshake grows by ~2.3 KB per connection.

## References

- NIST, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203), 2024.
- NIST, *Module-Lattice-Based Digital Signature Standard*, [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), 2024.
- M. Ounsworth, J. Gray, M. Pala, J. Klaußner, S. Fluhrer, *Composite ML-DSA for use in X.509 Public Key Infrastructure*, [draft-ietf-lamps-pq-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/).
- S. Josefsson, I. Liusvaara, *Edwards-Curve Digital Signature Algorithm (EdDSA)*, [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032), 2017.
- M. Barbosa, D. Connolly, J. D. Duarte, A. Kaiser, P. Schwabe, K. Varner, B. Westerbaan, "X-Wing: The Hybrid KEM You've Been Looking For", *IACR CiC* 1(1), 2024. [eprint 2024/039](https://eprint.iacr.org/2024/039)
- R. Mahy, R. Barnes, *ML-KEM and Hybrid Cipher Suites for Messaging Layer Security*, [draft-ietf-mls-pq-ciphersuites-06](https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.html), July 2026.
- K. Kwiatkowski, P. Kampanakis, B. Westerbaan, D. Stebila, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*, [draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/) (RFC 10024).
- L. K. Grover, "A fast quantum mechanical algorithm for database search", *STOC 1996*. [arXiv:quant-ph/9605043](https://arxiv.org/abs/quant-ph/9605043)
- P. W. Shor, "Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer", *SIAM J. Comput.* 26(5), 1997. [arXiv:quant-ph/9508027](https://arxiv.org/abs/quant-ph/9508027)
- NSA, *Commercial National Security Algorithm Suite 2.0 FAQ*, [CSI](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF).
