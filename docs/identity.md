# Identity v2: accounts, devices, rotation and recovery

Status: **implemented** (December 2026; known limits in §12). Replaces the single-key identity described in
[keys-and-identity.md](keys-and-identity.md) §1–3. Tracks DEFERRED #10, #11, #22, #60, #98
and #99. Since protocol 16 every key here is a hybrid Ed25519 + ML-DSA-44 key (#107, §7). Notation follows the
[docs index](README.md#notation).

## 1. Why change it now

Today a user *is* one Ed25519 key pair `(sk_id, pk_id)` and `IdentityId = pk_id`. The same
key is the MLS leaf signature key, the profile signing key and the media attestation key.
That has four consequences that get more expensive to undo as the app grows:

1. **No second device.** Two devices sharing `sk_id` would share one MLS leaf. MLS needs
   one leaf per ratchet state, so concurrent sends from two devices would collide and
   per-leaf forward secrecy would be lost.
2. **No rotation.** `IdentityId = pk_id`, so replacing a key changes who you are. Every
   stored message, mention, reaction, profile, volume setting and membership names the old id.
3. **No recovery.** Losing `keystore.json` (or its password) loses the identity for good.
4. **Algorithm lock-in.** `IdentityId` is the 32 raw bytes of an Ed25519 key, so ML-DSA
   (#107) cannot be adopted without changing the id's length and meaning everywhere.

Every one of these is a change to what `IdentityId` *means*. Every feature built on top of
it (roles, moderation, DMs, spaces) stores `IdentityId`s, so the cheapest time to change
the meaning is before those features exist.

## 2. Model in one picture

```mermaid
flowchart TD
    subgraph Account["Account (one per person) — IdentityId = H(inception)"]
        INC["Inception event<br/>root key R0, commitment H(R1)"]
        ROT["Rotation event k (recovery)<br/>reveals Rk, commits H(Rk+1), signed by Rk"]
        INC --> ROT
    end
    PHRASE["Recovery phrase (24 words)<br/>= seed E of every root key"] -.->|"derives R_k"| ROT
    R["current root key Rk<br/>(signs device certs + revocations only)"]
    Account --> R
    R -->|"DeviceCert"| D1["device key d1<br/>(laptop)"]
    R -->|"DeviceCert"| D2["device key d2<br/>(desktop)"]
    D1 -->|"MLS leaf signature key"| L1["MLS leaf in each channel"]
    D2 -->|"MLS leaf signature key"| L2["MLS leaf in each channel"]
    D1 -->|"signs"| P["ProfileRecord, media attestation, signals"]
```

Three kinds of key, each with one job:

| Key | Alg (now) | Lives | Signs | How often |
|---|---|---|---|---|
| Root key `R_k` | Ed25519 + ML-DSA-44 hybrid, tagged | each linked device (§6, decision D1), sealed under the keystore DEK | device certificates, device revocations | on link / revoke only |
| Next root key `R_{k+1}` | Ed25519 + ML-DSA-44 hybrid, tagged | **nowhere on disk**; derived from the recovery phrase `E` | the rotation event that recovers the account | once, at recovery |
| Device key `d` | Ed25519 + ML-DSA-44 hybrid | one device only, sealed under the keystore DEK | MLS (KeyPackages, commits, every message), profile records, media attestation, signal lane | every message |

The person is the **account**. A **device** is one install with its own keystore and its
own MLS leaf in every channel. Messages from any of a person's devices are attributed to the
account, the way Signal and Matrix attribute per-device keys to one user.

## 3. Identity

### 3.1 The account log

An account is a short, append-only, self-certifying log in the style of KERI pre-rotation
([Smith, *Key Event Receipt Infrastructure*, arXiv:1907.02143](https://arxiv.org/abs/1907.02143)):

```rust
/// Algorithm-tagged public key. Only the `harmony-sig` hybrid exists (protocol 16);
/// the tag leaves room for another scheme later.
pub enum RootKey { Hybrid(SignatureKey) /* Ed25519 pk (32 B) ‖ ML-DSA-44 pk (1 312 B) */ }

pub struct Inception {
    pub root: RootKey,              // R_0
    pub next: [u8; 32],             // H_next(R_1): commitment to the recovery key
}

pub struct Rotation {
    pub seq: u32,                   // k >= 1
    pub prev: [u8; 32],             // hash of the previous event
    pub root: RootKey,              // R_k; H_next(R_k) MUST equal the previous `next`
    pub next: [u8; 32],             // H_next(R_{k+1})
    pub sig: Vec<u8>,               // by R_k over the event
}

pub struct AccountLog { inception: Inception, inception_sig: Vec<u8>, rotations: Vec<Rotation> }
```

`IdentityId = BLAKE3-derive_key("harmony identity v2", postcard(Inception))`, 32 bytes.
`IdentityId` keeps its type and size, so every call site that stores or compares one is
unchanged; only its derivation changes. It is now algorithm-independent: an account whose
root is ML-DSA has a 32-byte id like any other.

**Rotation is only possible with the pre-committed next key.** A thief who steals a device
(and so the current root `R_k`) cannot rotate the account, because rotation must reveal a
key whose hash was committed in the previous event, and that key can only be derived from
the recovery phrase (§3.2). The owner, holding the phrase, can always rotate the thief out.

A rotation is *recovery*: it ends every device certificate issued under earlier roots
(§3.3). There is no routine "rotate the root for hygiene" operation; root keys sign rarely
and device keys are what get replaced.

Forks: two rotation events at the same `seq` can only exist if the recovery phrase leaked.
The log is then ambiguous and peers keep the event with the lexicographically smallest
hash (the same tie-break the commit resolver uses) and surface a warning. This is the only
case where a leaked phrase is not fixable by the owner, and it is stated in the trust model.

### 3.2 Recovery phrase

At account creation the app draws a 256-bit secret `E` from the OS RNG and shows it once
as a 24-word BIP-39 mnemonic ([BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)).
Every root key is derived from it:
`R_k = harmony_sig::SigningKey::from_seed(BLAKE3-derive_key("… recovery root key seed v2", E ‖ u32le(k)))`. Devices store
only the current root `R_k`, never `E`, so a device cannot derive `R_{k+1}`.

Account events carry no timestamps and hybrid signing is deterministic (Ed25519, and
ML-DSA-44's deterministic variant), so the log up to
any `k` is a pure function of `E`. One phrase lasts the account's lifetime, and recovery
works offline:

1. "Recover account" asks for the phrase and rebuilds the log up to the highest sequence
   it knows (0 on a fresh install), then rotates to the next sequence and certifies itself
   as a new device under that root.
2. Rebuilt events are byte-identical to the ones peers already hold, so this never forks.
   If peers turn out to be at a higher sequence (an earlier recovery), the device is still
   in recovery mode and rotates once more past it, retiring that recovery's devices too.
3. Peers that see the rotation drop every leaf whose certificate predates it (§5.4), and the
   recovered device is re-invited to channels like any new device (§4.3).

The phrase is a backstop for "lost every device" and "a device was stolen". It is never
needed for day-to-day use and never typed on a device except to recover. Since it derives
every root, a leaked phrase is full account compromise; this is stated in §9.

### 3.3 Device certificates and revocation

```rust
pub struct DeviceCert {
    pub identity: IdentityId,
    pub root_seq: u32,              // which root (k) signed it
    pub device_key: SignatureKey,   // hybrid Ed25519 + ML-DSA-44, the MLS leaf signature key
    pub created_ms: u64,
    pub label: String,              // "MacBook", capped, cosmetic
    pub sig: Vec<u8>,               // by R_k over "harmony device cert v1" ‖ fields
}
pub struct DeviceRevocation { identity, root_seq, device_key, revoked_ms, sig }
```

`DeviceId = H(device_key)`, 16 bytes, for display and storage keys.

The device set is a **two-phase set**: a certificate adds a device, a revocation removes
it, and a revocation wins over any certificate for the same key regardless of arrival
order. A device is valid iff:

- its certificate verifies under the root of the same `root_seq` in the account log,
- `root_seq` equals the log's **current** sequence (a rotation retires older certificates),
- no valid revocation for its key is known.

This is a pure fold over a set of signed statements, so it converges in any delivery order
and fits the op model in [core-architecture.md](core-architecture.md) §3.

### 3.4 Account record and propagation

```rust
pub struct AccountRecord {
    pub log: AccountLog,
    pub devices: Vec<DeviceCert>,          // current-root certs only
    pub revocations: Vec<DeviceRevocation>,
}
```

The account record rides the existing record rail, beside `ProfileRecord`: announced on
join, on any change, and to new members; cached durably per identity; merged as the union
of statements (monotone, so a stale record can never undo a newer revocation). The
record is bounded: at most 16 live devices, 256 revocations and 64 rotations per account
(`crates/account/src/lib.rs`).

## 4. MLS: one leaf per device

### 4.1 Credential

Each device's leaf carries a `BasicCredential` whose bytes are
`postcard(DeviceCredential { log: AccountLog, cert: DeviceCert })`. The credential is
**self-contained**: a peer that has never seen the account can verify it with no lookup.
The binding check that replaces today's `verify_leaf_binding` (credential == signature
key) is:

1. `IdentityId` recomputed from `log.inception`; every rotation in `log` verifies.
2. `cert.identity` equals it, `cert.root_seq` is the log's current sequence, and
   `cert.sig` verifies under that root.
3. `cert.device_key` equals the leaf's MLS signature key.
4. The device is not revoked in the locally cached `AccountRecord`.

Steps 1–3 run at the same three seat-time gates as today (KeyPackage add, staged commit,
Welcome tree). Step 4 also runs on every received message (§5.4).

Size: a one-device credential is about 7.8 KB with hybrid keys (an inception with the root
key and its signature, a cert with the device key and the root's signature) and appears
only in KeyPackages, the ratchet tree and commits that add or update a leaf. Application
messages carry a leaf index, not a credential; their per-message cost is the 2 484-byte
hybrid MLS signature ([post-quantum.md](post-quantum.md) §4).

### 4.2 Author binding

The authenticated sender of a message is the leaf; its account is
`DeviceCredential.cert.identity`. Everywhere the engine checks `author == MLS sender`, it
now checks `author == account(sender leaf)`. A person with two devices in a channel is
**one member with two leaves**: `members()` returns accounts, `leaves_of(identity)`
returns the leaves, and "remove member" removes all of that account's leaves in one commit.

### 4.3 Adding a new device to your channels

When device `B` is linked (§6), device `A` (online, already a member) adds `B` to every
channel it is in: `B` sends a KeyPackage per channel over the link connection, `A` issues
one add-commit per channel and sends `B` the Welcome. This reuses the existing
KeyPackage → add-commit → Welcome flow with `A` as the single inviter, so it stays inside
the "at most one concurrent commit per channel" invariant (CLAUDE.md, DEFERRED #5).
Under the Spaces proposal (core-architecture §8) this becomes one add per space instead of
one per channel.

**History.** MLS forward secrecy means `B` cannot decrypt anything sent before its leaf was
added. `A` already holds the plaintext log, so the link transfers it (§6.3, decision D2).

### 4.4 Revoking a device

A revocation is signed by the root, published in the account record, and then:

- every peer immediately refuses application messages, signals and media from that
  device's leaves (step 4 above) — this is the security boundary, and it does not wait
  for a commit;
- the account's other online devices remove the revoked leaves, one remove-commit per
  channel. Any member may also commit the removal of a leaf whose certificate is revoked
  or retired; a commit that does only that is always valid.

## 5. Everything else that names an identity

### 5.1 Profiles

`ProfileRecord` stays per account. It is signed by a **device** key and carries the signing
`DeviceCert`; verifiers check the cert against the cached account record. The record's
`version` is the LWW key, as now. This closes DEFERRED #22: rotation and revocation do not
require re-signing old profiles, because a profile signed by a device that was valid at
the time stays valid until a newer record replaces it.

### 5.2 Media attestation

The attestation binds an `EndpointId` to a **device**, not just an account:
`Attestation { credential: DeviceCredential, sig }`, signed by the device key over
`"harmony-endpoint-attestation-v2" ‖ EndpointId ‖ challenge`. The verifier checks the
credential as in §4.1 and returns `(IdentityId, DeviceId)`. The SFrame KID is already
per leaf (`media-keys::mls_kid`), so the §7.2 sender↔KID binding is per device with no
change. Call tiles, volumes and the speaking ring stay per account; if two of a person's
devices are in the same call the tile shows the active one.

### 5.3 Signal lane

The planned signal lane (core-architecture §5) already maps the sender's leaf to its
identity through the roster and verifies the signature under the leaf key. With v2 that
key is the device key, so nothing in that design changes.

### 5.4 Receive-time checks

On every inbound frame the engine resolves the sender leaf to `(IdentityId, DeviceId)` and
drops the frame if that device is revoked or retired in the cached account record. The
cache is a `BTreeMap<IdentityId, AccountState>` in the engine, persisted by the store.

## 6. Devices: linking, keystore, unlock

### 6.1 Keystore v2

```
cleartext:  format_version = 2, identity, device_id, label, factor list
sealed (DEK): device_key seed, root_key seed (decision D1), account record snapshot
per factor:   wrapped DEK (unchanged envelope design)
```

The envelope design (one DEK, one wrapped copy per unlock factor) is kept. The format
version moves to 2 and the v1 reader is deleted, per the no-backward-compatibility rule.

### 6.2 Linking a device

1. The new device `B` generates its device key, binds a throwaway endpoint for the dedicated
   `harmony/link/1` ALPN, and shows a **link code**:
   `harmony://link/<base64url(postcard(LinkCode { addr, secret }))>`, where `secret` is 32
   random bytes (`crates/transport/src/link.rs`). QR display is not built yet.
2. On device `A`, Settings → Devices takes the code and dials `B` from its own throwaway
   endpoint. With transcript `T = "harmony-link:v1\0" ‖ ep_A ‖ ep_B`, `A` sends
   `BLAKE3-keyed(secret, "dialer" ‖ T)` and `B` answers with the `"listener"` tag; each side
   checks the other's tag in constant time. A wrong code fails closed on both sides; the
   listener accepts one connection and expires after 5 minutes.
3. Both screens show `BLAKE3-keyed(secret, "confirm" ‖ T)` reduced to 6 digits. Because `T`
   names the dialer's endpoint, a third party who dialed with a stolen code shows `B` a
   different number. `B` sends its offer (device key, label); `A`'s user confirms.
4. `A` certifies `B`'s key (announcing the updated record on every channel) and sends the
   grant: the account record, the root (decision D1), the username, the channel list with
   `A`'s address as bootstrap, and its settings, then the history (§6.3). `B`'s user confirms
   the number too before the grant is used; `B` writes its keystore, imports the history and
   joins each channel through §4.3, bootstrapping from `A`.

Both throwaway endpoints use the same TLS providers as the main transport, so the link is
an authenticated QUIC connection with the hybrid post-quantum key exchange from PR #18, plus
the shared secret: the root key never crosses an unauthenticated or classical-only channel.

### 6.3 What else the link carries

The settings file (minus the audio device choice, which is per machine) and the decrypted
message history of every channel (decision D2), in ordered chunks of about 1 MiB. Profile
and custom-emoji caches are not carried: they refill from peers as on any join. Blobs are
fetched lazily by hash as now.

### 6.4 Unlock factors

Password (Argon2id) stays the base factor. Two additions:

- **"Stay signed in"** (DEFERRED #98): an OS-keychain factor whose KEK lives in Windows
  Credential Manager or the Linux Secret Service (`keyring` crate) and, on macOS, in a file
  only the user can read (`<data dir>/signed-in/`, `FileSecretStore`): the macOS Keychain
  identifies an app without an Apple-issued signature by its code hash, so every update asked
  for the keychain password again (docs/trust-model.md F18). Opt-in.
- **Passkey** (DEFERRED #10): kept as a factor type, still stubbed. A synced platform
  passkey on macOS requires the app to declare a `webcredentials` associated domain whose
  `apple-app-site-association` file names the app, and the relying-party id is that domain
  ([Apple, *Supporting passkeys*](https://developer.apple.com/documentation/authenticationservices/supporting-passkeys)).
  The app cannot be its own relying party without owning a domain and shipping a signed
  build, so passkeys move to after packaging and signing (roadmap Tier 3). In v2 a passkey
  only unlocks the local keystore; device linking, not passkey sync, is what carries an
  account to a new device.

## 7. Post-quantum signatures (DEFERRED #107, done at protocol 16)

Every key in this design is a `harmony-sig` hybrid: Ed25519 ‖ ML-DSA-44
([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)), both halves derived from one 32-byte
seed and both required to verify ([post-quantum.md](post-quantum.md) §3). Because
`IdentityId` is a hash of the inception event, it kept its size and meaning; the change
was local to the key types, as this design intended.

- **Root keys** sign the account log, certificates and revocations. A hybrid root grows a
  credential to ~7.8 KB and the largest legal record to ~213 KB, so the record limits are
  now 16 rotations and 32 revocations (`MAX_ROTATIONS`, `MAX_REVOCATIONS`; DEFERRED #110).
- **Device keys** sign every MLS message, signal, profile and attestation. OpenMLS has no
  hybrid scheme, so harmony's provider gives the draft suite's ML-DSA-44 code point the
  hybrid meaning. Cost: ~2.4 KB per message.
- Revocations name a device by its `DeviceId` (a hash of its key), not the 1 344-byte key.
- iroh endpoint keys stay Ed25519 (upstream); attestation binds them to a hybrid device key.

## 8. What this deletes

- `IdentityId = pk_id` and every use of it as a key (`Keystore::export_signing_seed` returns
  the device seed; `attestation::verify` no longer reads a raw key out of the id).
- `crypto::verify_leaf_binding` and `identity_from_credential` in their current form.
- The v1 keystore format and its reader.
- Re-signing questions for profiles (DEFERRED #22).

## 9. Threat model changes

| Event | Before | After |
|---|---|---|
| Device stolen, keystore unlocked | Permanent impersonation | Impersonation until any other device revokes it, or the phrase recovers the account |
| Keystore file + password lost | Identity lost | Recover from phrase, or link from another device |
| Recovery phrase leaked | n/a | Full account compromise: the attacker can derive every future root. Forks resolve by lowest hash and are surfaced; the owner's only remedy is a new account. Stated as an accepted risk. |
| Root key compromised (D1: on every device) | n/a | Attacker can add or revoke devices until the owner recovers with the phrase |
| Classical signature broken (CRQC) | All identities forgeable | Not forgeable: every signature is hybrid with ML-DSA-44 (#107); only iroh endpoint keys, which name no person, stay Ed25519 |

## 10. Decisions (Alex, 2026-12-03)

- **D1. Root key on every linked device.** Any device can link and revoke; the recovery
  phrase is the backstop.
- **D2. History transfers over the link.** A new device gets the decrypted history.
- **D3. Unlock: password + opt-in "stay signed in"** via the OS keychain; passkeys after
  packaging and a domain.

## 11. Implementation plan (one PR, commits per layer)

Sequenced after PR #18 (OpenMLS 0.9 and the crypto changes this builds on) and PR #19.
It conflicts with core-architecture PR B (engine split and op wire) in the engine; whichever
lands second rebases. Recommended order: this PR first, because PR B's op envelope stores
`IdentityId`s and should be written against the final meaning.

1. `identity`: `RootKey`, `AccountLog`, `DeviceCert`, `DeviceRevocation`, `AccountRecord`
   fold, recovery phrase, keystore v2. Pure, deterministic tests.
2. `crypto`: `DeviceCredential` in leaves; the new binding check at all three gates;
   `members()` by account, `leaves_of`, multi-leaf removal.
3. `engine` + `store`: account-record cache and propagation, receive-time revocation
   check, author binding to the account, link-time adds.
4. `attestation` + `transport`: device-level attestation (v2 domain).
5. `runner` + `transport`: link ALPN and handshake, history and settings transfer.
6. `app`: create (with phrase), recover, link a device, device list and revoke,
   "stay signed in".
7. Docs: rewrite keys-and-identity.md and trust-model.md for v2; close DEFERRED #10/#11/
   #22/#60/#98/#99 or update them; keep #107.

## 12. Known limits (as implemented)

- **Leaf credentials are not refreshed after a rotation.** A device that rotates in place
  keeps its old credential in existing leaves; peers accept it through the account record,
  but an MLS Update carrying the new credential is not built (DEFERRED #109).
- **Account records are announced inline**, capped at `MAX_MESSAGE_CONTENT_BYTES` (3 KiB), so
  a record with many devices or revocations is not announced; it needs the blob
  rail (DEFERRED #110).
- **The designated remover must be online.** A revoked device's frames are dropped at once,
  but its leaves leave a channel only when that channel's designated member commits
  (DEFERRED #111).
- **Recovery is offline-first.** `Keystore::recover` rotates one past the highest sequence it
  knows, which is 0 on a fresh install. If an earlier recovery already rotated further, the
  new device's certificate sits under a retired root, so peers drop its frames, and the app
  does not yet re-run recovery against the newer log it then learns (DEFERRED #112).
