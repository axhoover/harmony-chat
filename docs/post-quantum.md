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
| MLS AEAD / KDF — `crates/crypto` | AES-256-GCM, HKDF-SHA-384 | channel messages | **PQ** (256-bit key) |
| SFrame media AEAD — `crates/media-sframe`, default via `EngineConfig::call_cipher_suite` | AES-256-GCM, HKDF-SHA-512 (RFC 9605 suite `0x0005`) | voice and screen-share frames | **PQ**; the key comes from the MLS exporter, so it inherits the hybrid KEM |
| iroh QUIC / TLS 1.3 key exchange — `crates/transport/src/pq_tls.rs` | **X25519MLKEM768** (`0x11EC`) | file and avatar blob bytes, the channel topic key beside a Welcome, direct frames, catch-up, gossip framing, all metadata | **Hybrid PQ** between harmony peers (Local mode refuses anything else; Internet mode keeps classical groups only as a fallback for non-harmony relay/pkarr HTTPS) |
| iroh QUIC record protection | AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305 (TLS 1.3 suites, ring) | as above | **PQ enough**; AES-128 keeps ~64-bit Grover margin, see section 4 |
| Keystore envelope — `crates/identity` | Argon2id → KEK, XChaCha20-Poly1305, HKDF-SHA-256 | `sk_id` at rest | **PQ** (256-bit keys) |
| Topic derivation, content ids, blob addressing | BLAKE3-256 (keyed for topics) | access to the gossip overlay, integrity | **PQ** |
| MLS signatures (every message and commit), leaf credentials | Ed25519 | authorship | **Classical** (section 3) |
| Identity `IdentityId`, signed profiles | Ed25519 | authorship of profiles | **Classical** (section 3) |
| Media attestation (`EndpointId` ↔ `IdentityId`) — `crates/attestation` | Ed25519 challenge-response | which identity sent a media frame | **Classical** (section 3) |
| iroh endpoint authentication (`EndpointId`, TLS raw public key) | Ed25519 | which endpoint we are talking to | **Classical**, fixed by iroh (section 3) |

The MLS ciphersuite is `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519` from
[draft-ietf-mls-pq-ciphersuites-06](https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.html)
(row TBD2: KEM `0x647a`, KDF HKDF-SHA384, AEAD AES-256-GCM, signature Ed25519). OpenMLS
0.9 implements it behind its `draft-ietf-mls-pq-ciphersuites` feature under the
provisional suite code point `0x004E`; the HPKE KEM is X-Wing
(draft-connolly-cfrg-xwing-kem-06; Barbosa et al.,
[eprint 2024/039](https://eprint.iacr.org/2024/039)) via RustCrypto's `x-wing`/`ml-kem`.
The TLS group is X25519MLKEM768 from
[draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
(now RFC 10024), the same group browsers and Cloudflare deploy; harmony's implementation
interoperates with OpenSSL 3.5's in both directions (checked by hand when it was added).

## 3. What is not post-quantum yet, and why

**Signatures are still Ed25519 everywhere.** Moving them is a larger, separate change:

- The identity model *is* an Ed25519 key: `IdentityId` is the 32-byte public key, the MLS
  BasicCredential carries it, and `verify_leaf_binding` requires
  `credential == signature_key`. An ML-DSA identity would make `IdentityId` a hash of a
  1 312-2 592-byte public key, and every binding check, profile record, attestation and
  stored row that names an identity would change with it.
- OpenMLS's only ML-DSA suites pair it with a non-hybrid or different KEM
  (`MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`, ML-DSA-65/87 with plain
  ML-KEM), and none combine Ed25519 with ML-DSA (no hybrid signature).
- Every MLS application message carries a signature: 64 bytes today, 2 420 (ML-DSA-44) to
  4 627 (ML-DSA-87) bytes with ML-DSA. That is larger than most chat messages.
- iroh authenticates endpoints with Ed25519 raw public keys and offers no alternative; that
  piece depends on upstream.

Because a forged signature needs a CRQC at attack time, this does not expose today's
traffic. It is tracked as DEFERRED #107.

**ML-KEM-768, not ML-KEM-1024.** Both hybrids use ML-KEM-768 (NIST category 3) rather than
CNSA 2.0's ML-KEM-1024 (category 5). That is the parameter set the IETF hybrids
standardise; a category-5 MLS suite exists only without the X25519 hedge
(`MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`) and with ML-DSA-87 signatures, which brings
in every cost above.

**Provisional code points.** The MLS draft has no IANA assignment yet; when it gets one, the
suite id (and possibly details) will change, which is a wire break. With no installed users
that is acceptable, but it must happen in lock-step across all peers.

**TLS record protection may use AES-128-GCM.** The QUIC record suite is negotiated by rustls
from the ring provider's TLS 1.3 list. Grover reduces AES-128 to about 64 bits of
work in theory, but that attack does not parallelise well and is not considered practical;
NIST still lists AES-128 as category 1. Restricting it to AES-256-GCM is a one-line provider
change if wanted.

**Implementation assurance.** ML-KEM and X-Wing come from RustCrypto's pure-Rust crates,
which are not formally verified. OpenMLS also ships a provider backed by libcrux (formally
verified ML-KEM); switching providers is possible later but would change the
group-state persistence code.

## 4. Costs

Measured with the pinned OpenMLS (bytes):

| Frame | Classical suite (`0x0001`) | Hybrid PQ suite (`0x004E`) |
|---|---|---|
| KeyPackage | 328 | 2 698 |
| Add commit, 2 / 16 / 64 members | 761 / 2 016 / 6 022 | 5 550 / 25 845 / 85 313 |
| Welcome, 2 / 16 / 64 members | 874 / 4 200 / 15 040 | 5 630 / 29 157 / 99 279 |
| Self-update commit, 2 / 16 / 64 members | 517 / 1 196 / 3 234 | 4 041 / 16 017 / 46 973 |
| Application message, 100 B plaintext | 237 | 237 |
| Persisted group state, 64 members | 82 785 | 408 346 |

Chat traffic is unchanged; membership changes are ~7-14x larger. Commits ride gossip, so
the gossip message cap was raised from iroh-gossip's 4 KiB default to 256 KiB
(`harmony_transport::GOSSIP_MAX_MESSAGE_BYTES`), which keeps add commits deliverable up to
roughly 200 members (DEFERRED #108). The TLS handshake grows by ~2.3 KB per connection.

## References

- NIST, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203), 2024.
- NIST, *Module-Lattice-Based Digital Signature Standard*, [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), 2024.
- M. Barbosa, D. Connolly, J. D. Duarte, A. Kaiser, P. Schwabe, K. Varner, B. Westerbaan, "X-Wing: The Hybrid KEM You've Been Looking For", *IACR CiC* 1(1), 2024. [eprint 2024/039](https://eprint.iacr.org/2024/039)
- R. Mahy, R. Barnes, *ML-KEM and Hybrid Cipher Suites for Messaging Layer Security*, [draft-ietf-mls-pq-ciphersuites-06](https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.html), July 2026.
- K. Kwiatkowski, P. Kampanakis, B. Westerbaan, D. Stebila, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*, [draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/) (RFC 10024).
- L. K. Grover, "A fast quantum mechanical algorithm for database search", *STOC 1996*. [arXiv:quant-ph/9605043](https://arxiv.org/abs/quant-ph/9605043)
- P. W. Shor, "Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer", *SIAM J. Comput.* 26(5), 1997. [arXiv:quant-ph/9508027](https://arxiv.org/abs/quant-ph/9508027)
- NSA, *Commercial National Security Algorithm Suite 2.0 FAQ*, [CSI](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF).
