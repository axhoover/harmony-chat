# Keys and identity

Every key in harmony-chat: where it comes from, where it lives, what protects it, and what
it is used for. Notation is defined in [the docs index](README.md#notation).

## 1. What "identity" means here

A user *is* an Ed25519 key pair `(sk_id, pk_id)`. The `IdentityId` is the 32 raw bytes of
`pk_id` (`crates/core-types/src/identity.rs`). There is no account server, no username
registry, and no certificate authority:

- The **username** typed at account creation is stored in the clear in `keystore.json` and is
  cosmetic. Nothing checks it for uniqueness or authenticates it.
- The **display name** shown in the UI comes from the user's signed `ProfileRecord`. The
  signature proves the record was written by the holder of `sk_id`; it does not stop two
  identities from both calling themselves "Alice".
- There is **no out-of-band identity verification** (no safety numbers, fingerprints, or QR
  check). In MLS terms the Authentication Service ([RFC 9750](https://www.rfc-editor.org/rfc/rfc9750))
  is trivial: a credential is just the raw public key, and it is accepted on first sight.

A device also has a second, unrelated Ed25519 key pair `(sk_ep, pk_ep)`: the iroh endpoint
key. Its public half is the `EndpointId`. The code keeps the two deliberately separate
(`crates/transport/src/lib.rs`, "Two keys, kept separate") and links them only through the
attestation handshake on the media plane.

## 2. Key hierarchy

```mermaid
flowchart TD
    PW["password"] -->|"Argon2id<br/>m = 19 MiB, t = 2, p = 1, 16-byte salt"| KEKpw["KEK_pw (32 B)"]
    PRF["passkey PRF output<br/>(not wired: stub)"] -.->|"HKDF-SHA256<br/>info = 'harmony-identity passkey kek'"| KEKpk["KEK_pk (32 B)"]
    KEKpw -->|"XChaCha20-Poly1305 wrap"| DEK["DEK (random 32 B)"]
    KEKpk -.->|"XChaCha20-Poly1305 wrap"| DEK
    DEK -->|"XChaCha20-Poly1305 seal"| SKID["sk_id<br/>Ed25519 identity key"]

    SKID -->|"Sig over MLS SignContent<br/>(label 'MLS 1.0 ...')"| MLSSIG["MLS leaf signatures:<br/>KeyPackages, Commits, app messages"]
    SKID -->|"Sig over 'harmony-profile-record:v1' ‖ fields"| PROF["ProfileRecord signature"]
    SKID -->|"Sig over 'harmony-endpoint-attestation-v1' ‖ EndpointId ‖ challenge"| ATT["Media attestation"]

    subgraph MLSGroup["Per channel: MLS group state (OpenMLS)"]
        HPKE["leaf HPKE key (X-Wing: ML-KEM-768 + X25519)<br/>rotated only by our own commits"]
        EPOCH["epoch secret E"]
        ENC["encryption secret → secret tree<br/>→ per-sender ratchets"]
        EXP["exporter secret E"]
        EPOCH --> ENC
        EPOCH --> EXP
        HPKE -->|"decrypts path secrets<br/>in others' commits"| EPOCH
    end

    EXP -->|"MLS-Exporter('SFrame 1.0 Base Key', '', 16)"| BASE["SFrame base_key E"]
    BASE -->|"RFC 9605 HKDF<br/>per KID"| SFK["sframe_key, sframe_salt<br/>per (E, KID)"]

    SKEP["sk_ep<br/>Ed25519 endpoint key"] -->|"QUIC TLS 1.3 handshake<br/>(raw public key)"| QUIC["authenticated QUIC connections<br/>EndpointId = pk_ep"]
```

The dashed edges are designed but not reachable from the app today: unlock is
password-only because `PlatformPrfEvaluator` returns `UnsupportedFactor`
(`crates/identity/src/prf.rs`, DEFERRED #10).

## 3. Key inventory

| Key | Type | Created | Stored | Protected by | Used for | Rotated |
|---|---|---|---|---|---|---|
| `sk_id` | Ed25519 | `Keystore::create`, `OsRng` | `keystore.json`, sealed under DEK | DEK, then KEK | MLS signing; profile signing; media attestation | never (DEFERRED #11) |
| DEK | 256-bit random | `Keystore::create` | `keystore.json`, one wrapped copy per factor | each factor's KEK | sealing `sk_id` | never; stable across password changes |
| `KEK_pw` | 256-bit, Argon2id | derived at unlock | not stored (salt and parameters stored) | the password | wrapping the DEK | on password change (DEK is re-wrapped) |
| `KEK_pk` | 256-bit, HKDF | would be derived at unlock | not stored | the authenticator | wrapping the DEK | not implemented |
| `sk_ep` | Ed25519 | `endpoint_key::load_or_create` | `endpoint_key`, raw 32 bytes | file mode `0600` on Unix only | QUIC/TLS endpoint authentication | never; deleting the file makes a new one |
| QUIC session keys | X25519MLKEM768 (hybrid ML-KEM-768 + X25519) ephemeral TLS 1.3 key exchange | per connection | memory only | nothing | encrypting everything on an iroh connection (blobs, direct frames, gossip, media carrier) | per connection |
| KeyPackage init key | X-Wing (ML-KEM-768 + X25519, HPKE) | `publish_key_package` | OpenMLS storage, in `store.redb` | nothing | decrypting the Welcome | single use |
| Leaf HPKE key | X-Wing (ML-KEM-768 + X25519) | at join, and on own commits with an update path | OpenMLS storage, in `store.redb` | nothing | decrypting path secrets in others' commits | only when *this* member commits |
| Epoch secrets | 48 B (`KDF.Nh` of SHA-384, suite 0x004E) | each commit | OpenMLS storage, in `store.redb` | nothing | message keys, exporter | every epoch |
| SFrame `base_key_E` | 32 B (AES-256-GCM suite 0x0005) | on each epoch change | memory only | process memory, `Zeroizing` | deriving per-KID SFrame keys | every epoch |
| SFrame send counter | u64 | per `(channel, E, KID)` | `store.redb`, reserved in blocks of 1024 | not secret | nonce uniqueness | resets with each new `base_key` |
| Attestation challenge | 32 random bytes | per media handshake | memory only | not secret | freshness | per handshake |
| Blob hash | BLAKE3-256 | per file/avatar | messages, `store.redb`, `blobs/` | MLS encryption while in a message | addressing, and in practice read access to the blob | n/a |

### The keystore file

`keystore.json` (`crates/identity/src/format.rs`, `crates/identity/src/crypto.rs`):

```
cleartext:   format_version, username, identity_pubkey (pk_id), factor list
sealed:      wrapped_privkey = AEAD_DEK(sk_id ; "harmony-identity:privkey" ‖ u32le(version) ‖ pk_id)
per factor:  wrapped_dek     = AEAD_KEK(DEK ; "harmony-identity:wrapped-dek" ‖ u32le(version) ‖ pk_id ‖ factor_id ‖ kind)
             params          = Argon2id { salt, m_cost, t_cost, p_cost }  or  Passkey { salt_pk }
```

AEAD is XChaCha20-Poly1305 with a fresh random 24-byte nonce per seal. The AAD binds each
blob to this keystore's identity and to its factor, so a wrapped DEK cannot be moved to
another factor or another keystore. Writes are atomic (temp file, `fsync`, rename, `fsync`
of the directory) and `0600` on Unix.

The Argon2id cost (19 MiB, 2 passes, 1 lane) matches the minimum in the
[OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id).
[RFC 9106 §4](https://www.rfc-editor.org/rfc/rfc9106#section-4) recommends more memory
(64 MiB or 2 GiB) where it can be afforded. The parameters are stored per factor, so they can
be raised for new factors without breaking old ones.

Because the DEK never changes, **changing the password does not invalidate an older copy of
`keystore.json`**: an attacker who has a backup and the old password can still unlock it.

### One signing key, three signing contexts

`sk_id` signs three kinds of message. They are kept apart by fixed prefixes so a signature
from one context can never verify as another:

| Context | Signed bytes | Code |
|---|---|---|
| MLS | `SignContent` with label `"MLS 1.0 " ‖ label` ([RFC 9420 §5.1.2](https://www.rfc-editor.org/rfc/rfc9420#section-5.1.2)) | OpenMLS, via `crypto::signer_from_identity` |
| Profile | `"harmony-profile-record:v1" ‖ canonical fields` | `ProfileRecord::signing_bytes` |
| Attestation | `"harmony-endpoint-attestation-v1" ‖ EndpointId ‖ challenge` | `attestation::encode_message` |

The attestation signer exposes no "sign arbitrary bytes" method. `Keystore::sign(&[u8])`
does, and is public; today only the profile path calls it, so keeping the contexts
disjoint depends on future callers adding their own prefix.

The MLS signer is built by copying the seed out of the keystore
(`Keystore::export_signing_seed`, returned as `Zeroizing`) into an OpenMLS
`SignatureKeyPair`, which then lives for the session. Whether OpenMLS zeroizes that copy on
drop has not been checked (related: DEFERRED #50).

### How the identity is bound into MLS

Each leaf's `BasicCredential` is exactly the 32 bytes of `pk_id`, and its signature key is
also `pk_id`. OpenMLS checks a leaf's signature against the leaf's own signature key but
never checks that the credential matches it, so harmony adds that check
(`crates/crypto/src/wire.rs`, `verify_leaf_binding`) on every leaf it would trust:

- when adding a member from a KeyPackage,
- on every leaf a received commit adds or updates (`verify_staged_commit_bindings`),
- on every leaf in the ratchet tree of a Welcome.

With that check, `credential = signature key = IdentityId` for every trusted leaf, so the
MLS-authenticated sender of a message can be read straight from its credential.

## 4. Data at rest

The password protects `sk_id` and nothing else. Everything below sits in the data directory
without encryption:

| File | What a reader gets without the password |
|---|---|
| `store.redb` | the full decrypted message history of every channel; the MLS group state of every channel, including epoch secrets and the leaf HPKE private key; cached profiles; learned peer addresses |
| `blobs/` | every file and avatar sent or received |
| `endpoint_key` | the ability to act as this device's iroh endpoint |
| `settings.json` | UI preferences, per-user volume settings, last-read positions |

The MLS state matters most. With a copy of `store.redb`, an attacker who can also observe a
channel's gossip topic (which only requires the channel name) can decrypt current traffic,
and can keep following the group through later commits, because those commits encrypt new
path secrets to this member's leaf HPKE key. That key changes only when this member commits.
They still cannot sign as the user, since `sk_id` stays sealed.

On Unix the keystore and endpoint key are written `0600`; `store.redb` and `blobs/` use the
default umask. On Windows all files use default ACLs.

This is the same trade-off most desktop messengers make, but the README's description of a
passkey-protected identity can suggest more protection than exists. Possible directions are
listed in [trust-model.md](trust-model.md#7-recommendations).

## 5. Forward secrecy and post-compromise security in practice

MLS provides forward secrecy and post-compromise security
([RFC 9420 §16.6](https://www.rfc-editor.org/rfc/rfc9420#section-16.6)), but how much of
each a deployment gets depends on how often members commit.

- **Forward secrecy** holds for traffic in transit: message keys are deleted after use and
  epoch secrets are replaced on each commit. It does not extend to the device itself,
  because every peer keeps the plaintext log in `store.redb` until auto-delete removes it.
- **Post-compromise security** for member X requires X's leaf to be refreshed, which happens
  only when X itself issues a commit carrying an update path. `self_update` always does;
  whether OpenMLS adds a path to add and remove commits by default was not checked here. In
  this codebase a member commits when it admits a joiner, when `RunnerHandle::self_update`
  is called (no UI calls it), or as the fallback after a restart when its SFrame counter
  reservation cannot be restored. There is no periodic `self_update`, so a member who never
  admits anyone may keep the same leaf key indefinitely.

## 6. Lifecycle

| Event | What happens to keys |
|---|---|
| First launch | `sk_id`, DEK, salt generated; `keystore.json` written. `sk_ep` generated; `endpoint_key` written. |
| Unlock | Argon2id over the password; DEK unwrapped; `sk_id` unsealed into memory. MLS signer and attestation signer built from it. |
| Create or join a channel | New MLS group or Welcome; leaf HPKE key created; snapshot saved to `store.redb`. |
| Any commit | New epoch secrets; new SFrame `base_key`; snapshot saved. |
| Leave a channel | Local state for the channel purged. Other members are **not** told and keep encrypting to the departed leaf (DEFERRED #35). |
| Reset account | The app deletes the data directory's contents, including the keystore. The identity is unrecoverable (DEFERRED #11). |
| Lost password | No recovery; the identity is lost. |

## References

- R. Barnes et al., *The Messaging Layer Security (MLS) Protocol*, [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420), 2023.
- B. Beurdouche et al., *The Messaging Layer Security (MLS) Architecture*, [RFC 9750](https://www.rfc-editor.org/rfc/rfc9750), 2025.
- E. Omara et al., *Secure Frame (SFrame)*, [RFC 9605](https://www.rfc-editor.org/rfc/rfc9605), 2024.
- A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106), 2021.
- H. Krawczyk, P. Eronen, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), 2010.
- S. Josefsson, I. Liusvaara, *Edwards-Curve Digital Signature Algorithm (EdDSA)*, [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032), 2017.
- S. Arciszewski, *XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305*, [draft-irtf-cfrg-xchacha](https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/).
- W3C, *Web Authentication Level 3*, [PRF extension](https://www.w3.org/TR/webauthn-3/#prf-extension).
