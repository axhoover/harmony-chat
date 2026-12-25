# Trust model

What harmony-chat tries to protect, against whom, what it assumes, and where it currently
falls short. Notation is defined in [the docs index](README.md#notation); the flows referred
to here are traced in [protocol-flows.md](protocol-flows.md) and the keys in
[keys-and-identity.md](keys-and-identity.md).

> **Status.** The project is an unaudited prototype (DEFERRED #1). This document describes
> the model the code implements, including its gaps. It is not a claim that the model has
> been verified.

## 1. Security goals

| ID | Goal | Mechanism |
|---|---|---|
| G1 | Only current channel members can read channel messages. | MLS application encryption ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)). |
| G2 | A message attributed to account X was written by one of X's devices that X currently certifies. | MLS signature; leaf credential = device certificate under X's current root, checked on every trusted leaf; engine drops `message.author ≠ sender` and frames from devices that are not valid under X's known account record. |
| G3 | A message cannot be altered, moved to another channel, or given another message's id. | MLS AEAD; engine checks `message.channel` and recomputes `MessageId`. |
| G4 | All members agree on the membership and key schedule. | MLS commits plus the coordinator-free tie-break in `relay`. |
| G5 | Only current members can hear or see a call, and media attributed to X came from X. | SFrame keyed from the MLS exporter; attested media connections; KID-to-sender check; anti-replay window. |
| G6 | Members who were offline receive what they missed, in an order they can decrypt. | Store-and-forward catch-up. |
| G7 | The device key and account root are useless to someone who copies the device's files without the password (or the OS-keychain secret, if "stay signed in" is on). | Envelope-encrypted keystore. |
| G9 | Losing a device does not lose the account, and a stolen device can be cut off. | Device revocation by any other device; recovery phrase rotation ([identity.md](identity.md) §3). |
| G8 | Profiles (name, colour, avatar reference) are written only by their owner. | Hybrid Ed25519 + ML-DSA-44 signature over the record; record identity must equal MLS sender. |

Explicit non-goals today: hiding *who* talks to whom (metadata privacy), resisting a peer
that withholds or reorders traffic (DEFERRED #4), protecting data on an unlocked or
compromised device, and protecting message history at rest.

## 2. Assumptions

- A1. The user's operating system and the app binary are not compromised.
- A2. OpenMLS, iroh, rustls/ring, RustCrypto (including `ml-kem`, `x-wing` and `ml-dsa`), and `ed25519-dalek` are correct.
- A2a. For confidentiality against a future quantum adversary: ML-KEM-768 *or* X25519 holds
  (both MLS and transport key agreement are hybrids). Authentication assumes Ed25519 *or*
  ML-DSA-44 holds (every signature is a hybrid), except iroh endpoint authentication, which
  is Ed25519 only and names an endpoint, not a person ([post-quantum.md](post-quantum.md), DEFERRED #107).
- A3. Users obtain invite links over a channel they trust, and the inviter they reach is the
  person they meant to reach. Nothing in the app checks this (section 6, F2).
- A4. Channel names are not secret, and should be assumed to be guessable.
- A5. At least one member stays online often enough for others to catch up within the
  3-day buffer TTL.
- A6. Members are honest enough not to sabotage the channel. Several insider attacks below
  are possible and undetected (section 5).

## 3. Actors and what each is trusted for

| Actor | Trusted for | Not trusted for |
|---|---|---|
| **Your own app and device** | everything | n/a |
| **A channel member** (honest) | relaying and buffering frames; answering catch-up; admitting newcomers; serving file bytes | the content of anything it relays (MLS verifies it); ordering (Lamport clock is advisory) |
| **The inviter** (the member whose address is in the invite link) | delivering a Welcome into the *real* channel | nothing else; after joining it is an ordinary member |
| **A malicious member** | n/a | everything except what MLS enforces cryptographically (section 5) |
| **A non-member who knows a channel name** | n/a | anything; can still read ciphertext and membership metadata and inject unauthenticated control messages (section 5) |
| **iroh relay servers, DNS/pkarr, the network path** | delivering packets (availability) | content; they see endpoint ids, IP addresses, sizes, timing |
| **Someone with a copy of the data directory** | n/a | anything; today they get the full message history and MLS state, not the signing key ([keys-and-identity.md §4](keys-and-identity.md#4-data-at-rest)) |

## 4. Trust boundaries

```mermaid
flowchart LR
    subgraph Device["Trust boundary: your device"]
        subgraph Unlocked["Requires the password"]
            SK["device key + account root"]
        end
        subgraph Plain["Readable by anyone with file access"]
            DB["store.redb<br/>history + MLS secrets"]
            BL["blobs/"]
            EK["endpoint_key"]
        end
        APP["app + runner + engine"]
        APP --- SK
        APP --- DB
    end
    subgraph Group["Trust boundary: MLS group members"]
        M1["member"]
        M2["member"]
    end
    subgraph Topic["Anyone who knows the channel name"]
        O["non-member on the gossip topic,<br/>or anyone with a member's address"]
    end
    subgraph Infra["Network infrastructure"]
        RL["iroh relays · DNS/pkarr · ISPs"]
    end
    APP <-->|"MLS ciphertext (app messages)<br/>MLS plaintext (commits)<br/>unauthenticated relay control"| M1
    APP <-->|"SFrame over attested QUIC"| M2
    O -->|"read ciphertext + commits<br/>send CatchUpRequest / CatchUpBatch / KeyPackage<br/>fetch blobs by hash"| APP
    RL -. "metadata only" .- APP
```

Inside the MLS boundary the code authenticates everything it acts on, with three exceptions
that cross the boundary unauthenticated: relay control messages (`TAG_RELAY`), the `from`
address in every direct-channel envelope, and the iroh-blobs and profile servers.

## 5. What each party can do

✔ = can, ✘ = cannot (cryptographically prevented), ◐ = partly or under conditions.

| Capability | Non-member who knows the name | Malicious member | Network / relay | File-access attacker |
|---|---|---|---|---|
| Read message content | ✘ (◐ by joining, F2) | ✔ from its join onward | ✘ | ✔ history; ◐ live traffic (F4) |
| Read past messages from before it joined | ✘ | ✘ | ✘ | ✔ |
| See who is in a channel, and joins/leaves | ✔ (plaintext commits, DEFERRED #2) | ✔ | ◐ if it can see gossip | ✔ |
| Send a message as someone else | ✘ | ✘ | ✘ | ✘ (no device key) |
| Pretend to be someone else by display name | ◐ after joining | ✔ (F9) | ✘ | ✘ |
| Add a member | ✘ (◐ it can add *itself*, F2) | ✔ | ✘ | ✘ |
| Remove any member | ✘ | ✔ via the runner API, no UI (F6) | ✘ | ✘ |
| Break offline catch-up for a member | ✘ (F1, fixed) | ◐ only cursors for runs it names; they self-heal (F1) | ◐ by dropping traffic | n/a |
| Make members broadcast large batches | ✔ (F7) | ✔ | ✘ | n/a |
| Fill a member's learned-peer list | ✔ (F5) | ✔ | ✘ | n/a |
| Fetch file bytes | ◐ given the hash (F3) | ✔ | ✘ | ✔ |
| Scramble message order permanently | ✘ | ✔ (F8) | ✘ | n/a |
| Always win concurrent membership races | ✘ | ✔ (F10) | ✘ | n/a |
| Split the group onto divergent branches | ✘ | ◐ via timing (DEFERRED #6) | ◐ via delay or partition | n/a |
| Send media as another member | ✘ | ✘ (attested KID check) | ✘ | ✘ |
| Learn which identity owns an endpoint | ✔ (F11) | ✔ | ✘ | ✔ |
| Withhold traffic | ✔ | ✔ | ✔ | n/a |

## 6. Findings

Severity: **High** breaks a security goal in section 1 for a low-cost attacker or in normal
operation; **Medium** breaks one under realistic conditions; **Low** is limited in effect or
needs an insider; **Info** is a documented design property worth stating. "New" means not
covered in DEFERRED.md at the time of writing.

| ID | Severity | Summary | Goal | New? |
|---|---|---|---|---|
| F1 | High (fixed) | Catch-up cursor compared different peers' sequence numbers and trusted unauthenticated batches | G6 | new |
| F2 | Medium | Any member admits any KeyPackage automatically; an invite link is not a secret | G1 | new as stated |
| F3 | Medium | File and avatar bytes are not encrypted and are served to anyone with the hash | G1 | partly (#21 covers avatars) |
| F4 | Medium | `store.redb` holds history and live MLS secrets unencrypted | G1, G7 | new |
| F5 | Low | Direct-channel `from` addresses are trusted and stored without limit | availability | new |
| F6 | Low | No roles: any member can remove any other | G4 | new |
| F7 | Medium | A gossip `CatchUpRequest` from anyone makes every member broadcast a batch | availability | new |
| F8 | Low (fixed) | A member can pin everyone's Lamport clock at `u64::MAX` | G3 (ordering) | new |
| F9 | Medium | No identity verification; display names can collide | G2 (as perceived) | new |
| F10 | Low | The commit tie-break can be ground by a committer | G4 (fairness) | new |
| F11 | Low | Profile and media servers reveal an endpoint's identity to anyone | privacy | new |
| F12 | Low | A Welcome's `GroupId` is not checked against the requested channel | G4 | new |
| F13 | Low | Changing the password does not revoke old keystore copies | G7 | new |
| F14 | Info | Plaintext commits leak membership | privacy | #2 |
| F15 | Info | Leaving does not remove your leaf (FIXED, best-effort) | G1 | #35 |
| F16 | Info | Same-epoch forks are not detected | G4 | #6 |
| F17 | Info | Channel names collide globally on gossip | privacy | #105 |

### F1. Catch-up cursor (High, new; FIXED)

**Status: fixed.** Cursors are now keyed per `(channel, responder run)`: every start of
every peer mints a random 16-byte `RelayInstance`, batches name it, and requests carry one
cursor per instance (`crates/relay/src/store_forward.rs`). A batch also carries `after`
(the cursor it was served from, so a batch that would leave a gap is ignored) and `head`
(the run's highest seq, so an impossible cursor resets instead of sticking). The runner
applies a direct-channel batch only from the QUIC-authenticated endpoint it sent a request
for that channel within 60 s, and answers a request only to its authenticated sender
(`crates/runner/src/catch_up.rs`); gossip is members-only since #105. A member can still
set the cursor of a run it names, which only costs a re-fetch. The text below describes the
original defect.


**What.** A requester keeps one high-water mark per channel (`Relay::local_mark`). Each
responder numbers frames with its *own* counter (`ChannelBuffer::next_seq`), in its own
receive order, and that counter restarts at 0 whenever the responder restarts, because
buffers are memory-only. `apply_batch` sets `local_mark = max(local_mark, max seq in batch)`
regardless of who sent the batch (`crates/relay/src/store_forward.rs`).

**Consequences.**

1. *Honest peers, normal operation.* If B catches up from A (A's counter at 5 000) and later
   from C (C restarted, counter at 300), B requests `since = 5000` and C returns nothing. B
   silently misses C's frames.
2. *Attack.* A `CatchUpBatch` is plaintext and unauthenticated, and the runner applies one
   even if it never asked (`crates/runner/src/loop_state/mod.rs`, `on_direct`). Anyone who knows
   the channel name and a member's address (for example from any invite link) can send
   `CatchUpBatch { seq: u64::MAX }`. The member's mark becomes `u64::MAX`, is persisted, and
   every later catch-up request returns nothing. Live delivery still works; offline recovery
   is permanently broken for that channel on that device.

**Evidence.** Both cases were reproduced with a throwaway test against `harmony-relay` (not
committed): a batch from a second relay with lower sequence numbers applied 0 of 3 frames,
and a forged `u64::MAX` batch caused a later honest batch of 5 frames to apply 0.

**Fix direction.** Key the cursor per responder (`(channel, responder) → seq`) or replace it
with something responder-independent, such as the requester's current epoch plus a set or
digest of `MessageId`s it holds. Only apply a batch that answers an outstanding request to
that peer. Note that frames inside a batch are MLS-authenticated, so a forged batch cannot
inject content; the damage is all to the cursor.

### F2. Automatic admission (Medium, new as stated; mitigated by invites v2, DEFERRED #117)

> **Status (invites v2):** an invite link now carries the seed of an invite key; a member admits
> only a KeyPackage signed by a key the space's context lists (live, not used up), and the
> context is agreed per epoch in the MLS group context. Invites expire (7 days by default), can
> be limited in uses, revoked, or put in approval mode, where a member must approve each new
> account. `SpaceId` is random, so a name alone reaches nothing. What remains: an open invite
> still admits anyone holding the link until it expires or is revoked, and any member may
> create, revoke or approve (roles are the next step), and a member can still add any
> KeyPackage itself (a foreign Add is not checked against an invite). Without roles any member
> can also reset an invite's `uses`, extend its expiry or un-revoke it.
>
> **Metadata:** commits are MLS public messages, so the whole space context (name,
> description, domain, invite labels, invite key ids, approved account ids) is readable by
> anyone holding the space's topic key, including a removed member until the key changes.
> Invite key ids are hashes of public keys, so they do not reveal an invite's seed. Rosters
> were already visible the same way; approved ids and labels are new.
>
> **Clocks:** expiry is judged by the admitting member's clock. Pruning (by the editing
> member's clock) waits `INVITE_PRUNE_GRACE_MS` (7 days) past expiry, so a clock running
> ahead by less than that cannot delete invites that are still valid for others. A join ends
> only when EVERY contact in the link refused it, so one skewed or hostile contact cannot end
> it. The text below describes the state before invites v2.

`on_key_package` adds any valid KeyPackage for a channel the receiving peer is in
(`crates/runner/src/loop_state/membership.rs`). An invite link holds only the channel name and the
inviter's address (`crates/app/src/invite.rs`), and the channel name is the MLS `GroupId`
and determines the gossip topic. So:

- Anyone who has any invite link, or who knows a channel's name and any member's address,
  can join and read everything sent from then on.
- Forwarding an invite link cannot be revoked.
- Members get no prompt and no notice beyond the new name appearing in the member list.

This matches the CLAUDE.md description "public channels everyone can join", but the
consequence for confidentiality is not stated anywhere: **a channel is only as private as
its least careful member's copy of the invite link.** For private channels the fix is an
admission decision: a per-channel secret in the invite (and in the topic derivation, which
also closes #105), or a prompt on the inviter's side.

### F3. Unencrypted blobs (Medium; DEFERRED #21 covers avatars only)

`serve_blob` stores plaintext, and `BlobsProtocol::new(&blobs, None)` serves any hash to any
endpoint (`crates/transport/src/iroh.rs`). The hash is the only thing standing between an
outsider and a file. It is sent inside MLS-encrypted messages, so outsiders do not normally
learn it, but it is not a secret in the cryptographic sense: anyone who sees it once (a
former member, a log, a support screenshot) can fetch the file from any peer that holds it,
indefinitely. Fix direction: encrypt each file under a random key carried in the
MLS-protected `FileRef` (so the hash addresses ciphertext), and/or restrict blob serving to
attested channel members.

### F4. Unencrypted local store (Medium, new)

See [keys-and-identity.md §4](keys-and-identity.md#4-data-at-rest). The password protects the
signing key only. With `store.redb` an attacker reads all history and can keep decrypting
the channel's traffic until the victim's leaf is rotated, which rarely happens (§5 there).
Fix direction: encrypt the store (or at least the MLS snapshot) under a key wrapped by the
existing DEK, and add a periodic `self_update`.

### F5. Trusted `from` addresses (Low, new)

Every `KxEnvelope` carries a self-asserted `from: PeerAddr`. The runner stores it as a
learned peer for the channel (`learn_peer`, persisted to `CHANNEL_PEERS`) on any KeyPackage,
Welcome, CatchUpRequest, or CatchUpBatch, with no check that `from.endpoint_pubkey` equals
the authenticated QUIC peer and no cap on the list (`remember_peer`). The list drives
reconnects, catch-up fan-out, file-provider selection, and media dialing, so a flood of fake
addresses wastes dials and can make `resolve_provider` pick an attacker's endpoint (bytes are
still hash-verified). Fix: require `from.endpoint_pubkey == sender`, record peers only after
an authenticated exchange, and cap the list.

### F6. No roles (Low, new)

MLS lets any member commit a Remove for any other, and `Engine::remove_member` /
`RunnerHandle::remove_member` expose it. The app has no button for it, but a modified client
can remove anyone, and honest peers will apply the commit. The same is true of adds. If the
product needs owners or moderators, the policy must be enforced by every receiver when it
validates a commit.

### F7. Catch-up amplification (Medium, new)

When a `CatchUpRequest` arrives on **gossip**, `Engine::handle_inbound` answers with a
broadcast of up to 8 192 buffered frames. Every member on the topic does this, and the request
is unauthenticated, so one small packet from a non-member makes every member broadcast its
buffer to the whole topic. Fix: answer gossip requests only from members (sign the request,
or move catch-up entirely onto the direct channel with an attested requester), and
rate-limit per requester.

### F8. Lamport clock saturation (Low, new; FIXED)

**Status: fixed** (December 2026 audit, [security-audit-2026-12.md](security-audit-2026-12.md)
A3): an op stamped past `MAX_LOGICAL` ($2^{48}$) is dropped on receipt and skipped in a history
bundle, before the clock observes it. That fix was incomplete (logic review L1, 2026-12-25):
an op stamped exactly AT the cap was accepted and pinned every receiver's engine-wide clock,
after which all their ops were dropped by everyone, in every space. Now each space has its own
clock and the cap is per sending epoch, `logical_cap(e)` $= (e+1) \cdot 2^{32}$; a pinned
clock costs one self-update commit (docs/sync-model.md R7). The text below describes the
original defect.


`LamportClock::observe` takes `max(local, remote) + 1`, saturating
(`crates/ordering/src/lib.rs`), and the engine observes every authenticated message's
`logical` without bounds. One message from a member with `logical = u64::MAX` pins every
peer's clock there; afterwards every message has the same logical time and display order
falls back to `MessageId`, which is effectively random. Fix: reject a `logical` too far
ahead of the receiver's clock.

### F9. No identity verification (Medium, new)

See [keys-and-identity.md §1](keys-and-identity.md#1-what-identity-means-here). Two members
can both be "Alice". Users cannot compare keys. Fix direction: show a short fingerprint of
the `IdentityId` in the profile card, flag duplicate display names in a channel, and offer a
verify-in-person flow.

### F10. Grindable tie-break (Low, new)

The winner of a commit race is the commit with the smaller `H(wire bytes)`. A committer can
regenerate its commit (fresh HPKE randomness changes the bytes) until the hash is small, and
so win every race it enters. This does not let it do anything a member cannot already do; it
only removes the "no favoured member" property for a dishonest one.

### F11. Endpoint-to-identity linkage (Low, new)

The profile server answers whoever asks, and on the media ALPN both sides send their
attestation, which names their `IdentityId`, to any peer that completes the challenge step.
Anyone with an `EndpointId` can therefore learn which identity runs it. Combined with
DNS/pkarr publication of endpoint addresses in internet mode, this links identities to IP
addresses. Fix direction: have the dialer attest first and the accepter only answer
dialers it expects.

### F12. Welcome group id not checked (Low, new)

`Engine::join_from_welcome` does not compare the Welcome's `GroupId` with the channel name
it published a KeyPackage for. Later frames for the real channel would fail the group-id
gate, so the joiner would simply be stuck, but the check is cheap and makes the failure
explicit.

### F13. Password change does not revoke old copies (Low, new)

The DEK is stable, so an old `keystore.json` still opens with the old password. Re-sealing
the device key and root under a fresh DEK on password change would fix it.

### F18. Identity v2 trade-offs (accepted)

Decided with the design in [identity.md](identity.md) §9–10:

- **The root key is on every linked device** (decision D1), so any one stolen, unlocked
  device can certify or revoke devices until the owner recovers with the phrase.
- **A leaked recovery phrase is full account compromise**: it derives every future root.
- **"Stay signed in"** puts a keystore-unlocking secret in the OS secret store, so an
  attacker with the user's OS session unlocks the keystore without the password. On
  macOS the secret is a file in the data folder (`signed-in/`, readable only by the user)
  rather than the Keychain, because the Keychain knows an ad-hoc-sealed app only by its
  code hash and asked for the keychain password after every update (2026-12-11, as in
  Alex's FreeTube fork). The cost: any program running as the user can read that file
  without the Keychain's "allow?" prompt. Someone who wants the stronger protection leaves
  "stay signed in" off and types the password.
- **Revocation is not instant**: peers drop a revoked device's frames once they hold the
  updated record, which reaches them through channels they share with the account; leaves
  are removed later by the designated member (DEFERRED #111).
- **Link codes** grant nothing alone: a third party who dials with a seen code shows the new
  device a different confirmation number, and the existing device only sends the root after
  its own user confirms.

### F14 to F17. Already tracked

Plaintext commits leak membership (DEFERRED #2); leaving now broadcasts a `Leave` and one
member removes the leaver's leaves, but that is best-effort, and until the removal lands members
keep encrypting to them (#35); same-epoch forks are not detected (#6); channel names
collide globally on gossip (#105). These are restated in section 5 so the capability table is
complete.

The December 2026 whole-app audit, with its findings and fixes, is in
[security-audit-2026-12.md](security-audit-2026-12.md).

## 7. Recommendations

In rough priority order, considering effort:

1. ~~Fix F1: per-responder or epoch-based catch-up cursor; apply only solicited batches.~~ Done.
2. Decide what "public channel" means (F2). If any channels should be private, put a random
   per-channel secret in the invite, derive the gossip topic and `GroupId` from it (also fixes
   F17/#105), and consider an inviter-side admit prompt.
3. Authenticate relay control and direct-channel metadata: check `from` against the QUIC peer
   (F5), answer catch-up only for members and only on the direct channel (F7).
4. Encrypt file blobs with per-file keys carried in the MLS message (F3).
5. Encrypt the local store under the DEK, and add a periodic `self_update` for
   post-compromise security (F4).
6. Show identity fingerprints and flag duplicate names (F9).
7. Cheap hardening: bound inbound `logical` (F8), check the Welcome `GroupId` (F12),
   re-seal on password change (F13).

With backward compatibility no longer required (see [protocol-flows.md §10](protocol-flows.md#10-legacy-compatibility-paths-slated-for-removal)),
items 2 and 4 can change the wire format directly, without migration code.

## References

- R. Barnes et al., *The Messaging Layer Security (MLS) Protocol*, [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420), 2023, §16 (Security Considerations).
- B. Beurdouche et al., *The Messaging Layer Security (MLS) Architecture*, [RFC 9750](https://www.rfc-editor.org/rfc/rfc9750), 2025: the roles of the Delivery Service and Authentication Service, which harmony distributes across all peers.
- E. Omara et al., *Secure Frame (SFrame)*, [RFC 9605](https://www.rfc-editor.org/rfc/rfc9605), 2024, §7.2 (sender authentication) and §9 (security considerations).
- H. Böck, A. Zauner, S. Devlin, J. Somorovsky, P. Jovanovic, "Nonce-Disrespecting Adversaries: Practical Forgery Attacks on GCM in TLS", *WOOT 2016*. [eprint 2016/475](https://eprint.iacr.org/2016/475)
- A. Shostack, *Threat Modeling: Designing for Security*, Wiley, 2014 (the actor/boundary structure used here).
