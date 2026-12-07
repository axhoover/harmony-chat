# Keys and identity

Every key in harmony-chat: where it comes from, where it lives, what protects it, and what
it is used for. Notation is defined in [the docs index](README.md#notation).

## 1. What "identity" means here

Identity v2 ([identity.md](identity.md)) separates the **account** (the person) from its
**devices** (installs). The `IdentityId` is `BLAKE3-derive_key(ctx, postcard(Inception))` of
the account log's first event (`crates/account/src/keys.rs`): 32 bytes, algorithm-independent,
and stable across key rotation. There is still no account server, no username registry, and
no certificate authority:

- The **username** is stored in the clear in `keystore.json` and is cosmetic.
- The **display name** comes from the user's signed `ProfileRecord`, signed by one of the
  account's devices; it does not stop two accounts from both calling themselves "Alice".
- There is **no out-of-band identity verification** between *different* people (no safety
  numbers or QR check). Linking two devices of the *same* account does use a confirmation
  number (identity.md §6.2).

A device also has an iroh endpoint key `(sk_ep, pk_ep)`, unrelated to its device key, linked
to the account only through the media attestation handshake.

## 2. Key hierarchy

```mermaid
flowchart TD
    E["recovery seed E (24 words)<br/>never stored"] -->|"BLAKE3-derive_key(…recovery root key seed v2, E ‖ k)"| RK["root key R_k<br/>Ed25519 + ML-DSA-44"]
    RK -->|"signs inception / rotation k<br/>(commits to H(R_k+1))"| LOG["account log<br/>IdentityId = H(inception)"]
    RK -->|"signs DeviceCert / DeviceRevocation"| CERT["device certificates"]
    PW["password"] -->|"Argon2id"| KEKpw["KEK_pw"]
    KC["OS keychain secret<br/>(stay signed in)"] --> KEKkc["KEK_kc"]
    KEKpw -->|"XChaCha20-Poly1305 wrap"| DEK["DEK"]
    KEKkc -->|"XChaCha20-Poly1305 wrap"| DEK
    DEK -->|"seal"| DK["device key d<br/>Ed25519 + ML-DSA-44"]
    DEK -->|"seal (decision D1)"| RK
    CERT -->|"certifies"| DK
    DK -->|"MLS leaf signature key"| MLS["KeyPackages, commits, messages"]
    DK -->|"signs"| PROF["ProfileRecord, media attestation"]
```

The passkey factor (`KEK_pk`) is still a stub (DEFERRED #10).

## 3. Key inventory

| Key | Type | Created | Stored | Protected by | Used for | Rotated |
|---|---|---|---|---|---|---|
| Recovery seed `E` | 256-bit random | `Keystore::create` | shown once as 24 BIP-39 words; never on disk | the user | deriving every root `R_k` | never |
| Root `R_k` | hybrid Ed25519 + ML-DSA-44 (`harmony-sig`) | derived from `E` | `keystore.json` of every linked device, sealed under DEK | DEK, then KEK | account log events, device certs, revocations | on recovery (`k+1`) |
| Device key `d` | hybrid Ed25519 + ML-DSA-44 (`harmony-sig`), stored as its 32-byte seed | `Keystore::create` / `PendingDevice::generate`, `OsRng` | `keystore.json`, sealed under DEK | DEK, then KEK | MLS signing, profile signing, media attestation | by linking a new device and revoking this one |
| DEK | 256-bit random | keystore creation | `keystore.json`, one wrapped copy per factor | each factor's KEK | sealing `d` and `R_k` | never; stable across password changes |
| `KEK_pw` | 256-bit, Argon2id | derived at unlock | not stored (salt and parameters stored) | the password | wrapping the DEK | on password change |
| `KEK_kc` | 256-bit random | "stay signed in" | OS secret store (`keyring`) | the OS login | wrapping the DEK | each time it is turned on |
| Link secret | 256-bit random | per link code | memory; shown in the code | the people who see the code | link MACs + confirmation number | single use, 5 minutes |
| `sk_ep` | Ed25519 (iroh offers nothing else; DEFERRED #107) | `endpoint_key::load_or_create` | `endpoint_key`, raw 32 bytes | file mode `0600` on Unix only | QUIC/TLS endpoint authentication | never; deleting the file makes a new one |
| KeyPackage init key | X-Wing (HPKE) | `publish_key_package` | OpenMLS storage, in `store.redb` | nothing | decrypting the Welcome | single use |
| Leaf HPKE key | X-Wing | at join, and on own commits with an update path | OpenMLS storage, in `store.redb` | nothing | decrypting path secrets in others' commits | only when *this* device commits |
| Epoch secrets | 48 B (SHA-384) | each commit | OpenMLS storage, in `store.redb` | nothing | message keys, exporter | every epoch |
| SFrame `base_key_E` | 32 B | on each epoch change | memory only | process memory, `Zeroizing` | deriving per-KID SFrame keys | every epoch |
| SFrame send counter | u64 | per `(channel, E, KID)` | `store.redb`, reserved in blocks of 1024 | not secret | nonce uniqueness | resets with each new `base_key` |
| Attestation challenge | 32 random bytes | per media handshake | memory only | not secret | freshness | per handshake |
| Blob hash | BLAKE3-256 | per file/avatar | messages, `store.redb`, `blobs/` | MLS encryption while in a message | addressing, and in practice read access to the blob | n/a |

### The keystore file

`keystore.json` (`crates/identity/src/format.rs`, `crates/identity/src/crypto.rs`), with
`B = IdentityId ‖ device_pubkey`:

```
cleartext:   format_version, username, identity, device_pubkey, account record, factor list
sealed:      wrapped_device_key = AEAD_DEK(d   ; "harmony-identity:device-key" ‖ u32le(version) ‖ B)
             wrapped_root_key   = (k, AEAD_DEK(R_k ; "harmony-identity:root-key" ‖ u32le(version) ‖ B ‖ u32le(k)))
per factor:  wrapped_dek        = AEAD_KEK(DEK ; "harmony-identity:wrapped-dek" ‖ u32le(version) ‖ B ‖ factor_id ‖ kind)
             params             = Argon2id { salt, m_cost, t_cost, p_cost } | Keychain | Passkey { salt_pk }
```

AEAD is XChaCha20-Poly1305 with a fresh random 24-byte nonce per seal. The AAD binds each
blob to this account, this device and its factor, so a wrapped DEK cannot be moved to
another factor, keystore or device. The account record is public and re-verified on every
load; the device's own certificate must be live in it. Writes are atomic (temp file,
`fsync`, rename, `fsync` of the directory) and `0600` on Unix.

The Argon2id cost (19 MiB, 2 passes, 1 lane) matches the minimum in the
[OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id).
[RFC 9106 §4](https://www.rfc-editor.org/rfc/rfc9106#section-4) recommends more memory
(64 MiB or 2 GiB) where it can be afforded. The parameters are stored per factor, so they can
be raised for new factors without breaking old ones.

The keychain factor's KEK is a random 32-byte secret in the OS secret store, under the
entry `hex(identity):hex(device_pubkey[..8]):factor_id`. Turning "stay signed in" off removes
the factor and the entry; "Sign out" removes only the entry (no unlock needed).

Because the DEK never changes, **changing the password does not invalidate an older copy of
`keystore.json`**: an attacker who has a backup and the old password can still unlock it.

### Signing contexts

The device key `d` signs three kinds of message and the root `R_k` signs four; fixed
prefixes keep every context disjoint:

| Key | Context | Signed bytes | Code |
|---|---|---|---|
| `d` | MLS | `SignContent` with label `"MLS 1.0 " ‖ label` ([RFC 9420 §5.1.2](https://www.rfc-editor.org/rfc/rfc9420#section-5.1.2)) | OpenMLS, via `crypto::signer_from_device` |
| `d` | Profile | `"harmony-profile-record:v2" ‖ canonical fields` | `ProfileRecord::signing_bytes` |
| `d` | Attestation | `"harmony-endpoint-attestation-v2" ‖ fields` | `attestation::encode_message` |
| `R_k` | Inception / rotation | `"harmony-account-inception-v1"` / `"harmony-account-rotation-v1" ‖ event` | `crates/account` |
| `R_k` | Device cert / revocation | `"harmony-device-cert-v1"` / `"harmony-device-revocation-v1" ‖ fields` | `crates/account` |

The MLS signer is built by copying the device seed out of the keystore
(`Keystore::export_device_seed`, returned as `Zeroizing`) into an OpenMLS
`SignatureKeyPair`, which then lives for the session. Whether OpenMLS zeroizes that copy on
drop has not been checked (related: DEFERRED #50).

### How the identity is bound into MLS

Each leaf's `BasicCredential` is postcard(`DeviceCredential { log, cert }`): the account log
and the root-signed certificate for this device. Harmony checks it
(`crates/crypto/src/wire.rs`, `verify_leaf_binding`) on every leaf it would trust (adding
from a KeyPackage, every leaf a received commit adds or updates, every leaf of a Welcome's
ratchet tree): the log must verify, the certificate must verify under the log's current
root, and the certified device key must equal the leaf's signature key. The engine then
drops frames from a device its cached account record says is revoked or retired. So the
MLS-authenticated sender of a message is read as `(IdentityId, device key)` straight from a
verified credential.

## 4. Data at rest

The password protects the device key and the account root, and nothing else. Everything below sits in the data directory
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
They still cannot sign as the user, since the device key and root stay sealed.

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
| New account | `E`, `R_0`, `d`, DEK, salt generated; `E` shown once as 24 words; `keystore.json` written with `R_0` and `d`. `sk_ep` generated. |
| Unlock | Argon2id over the password (or the keychain secret); DEK unwrapped; `d` and `R_k` unsealed into memory. MLS and attestation signers built from `d`. |
| Link a device | New device generates `d'`; existing device signs a cert for `d'` with `R_k` and sends the record, `R_k`, channels and history over the link channel. |
| Revoke a device | `R_k` signs a revocation; peers drop that device's frames once they see it; its leaves are removed by a designated member. |
| Recover | `E` re-derives the log and `R_{k+1}`; a rotation event retires every certificate under earlier roots; this device is certified under `R_{k+1}`. |
| Create or join a channel | New MLS group or Welcome; leaf HPKE key created; snapshot saved to `store.redb`. |
| Any commit | New epoch secrets; new SFrame `base_key`; snapshot saved. |
| Leave a channel | A `Leave` is broadcast, then local state for the channel is purged. Members show a "left" line and one designated member commits the removal of every leaf of the account; until it lands, members still encrypt to the departed leaves (DEFERRED #35). |
| Reset account | The app deletes the data directory's contents and the keychain entry. The account survives if another device or the phrase does. |
| Lost password | Link the device again from another device, or recover with the phrase. |

## References

- R. Barnes et al., *The Messaging Layer Security (MLS) Protocol*, [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420), 2023.
- B. Beurdouche et al., *The Messaging Layer Security (MLS) Architecture*, [RFC 9750](https://www.rfc-editor.org/rfc/rfc9750), 2025.
- E. Omara et al., *Secure Frame (SFrame)*, [RFC 9605](https://www.rfc-editor.org/rfc/rfc9605), 2024.
- A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106), 2021.
- H. Krawczyk, P. Eronen, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), 2010.
- S. Josefsson, I. Liusvaara, *Edwards-Curve Digital Signature Algorithm (EdDSA)*, [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032), 2017.
- S. Arciszewski, *XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305*, [draft-irtf-cfrg-xchacha](https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/).
- W3C, *Web Authentication Level 3*, [PRF extension](https://www.w3.org/TR/webauthn-3/#prf-extension).
