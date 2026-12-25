# Protocol flows

Step-by-step traces of every network interaction, as sequence diagrams, followed by the
wire formats. Every step names the function that performs it. Notation is defined in
[the docs index](README.md#notation); the components are described in
[system-overview.md](system-overview.md).

Two facts shape almost every flow below:

1. **A channel is an MLS group whose `GroupId` is the channel name**
   (`crates/crypto/src/group.rs`, `ChannelGroup::create`), and its gossip topic is
   `TopicId = H("harmony-channel-topic:v1\0" ‖ ChannelId)` (`crates/transport/src/lib.rs`,
   `channel_topic`). Neither contains a secret, so anyone who knows the name can find the
   topic (DEFERRED #105).
2. **MLS needs one agreed order of Commits, and there is no server to impose it.** Every
   membership change is therefore staged as a *pending* commit, broadcast, and held for a
   settle window before it is merged; collisions are resolved by a hash tie-break
   (section 5).

## 1. Creating a channel

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant App
    participant R as Runner
    participant E as Engine
    participant T as Transport
    U->>App: Create channel "general"
    App->>R: RunnerHandle::create_channel
    R->>E: Engine::create_channel
    Note over E: ChannelGroup::create<br/>GroupId = "general", one leaf (us)<br/>credential = DeviceCredential { log, cert }, signature key = device key
    E->>E: persist MLS snapshot (store.redb)
    E-->>R: EngineStep { ChannelJoined }
    R->>T: join_channel(topic("general"), bootstrap = [])
    R-->>App: ChannelJoined event
```

The founder is the only member and the only peer on the topic until someone joins.

## 2. Invite and join

An invite link is `harmony://join/` ‖ base64url(postcard(`Invite { version: 2, space, secret,
name, contacts: Vec<PeerAddr> }`)) (`crates/app/src/invite.rs`). Since invites v2 (DEFERRED #117)
`space` is a random 32-byte `SpaceId`, `secret` is the 32-byte seed of an INVITE KEY (a
`harmony-sig` hybrid Ed25519 + ML-DSA-44 key pair), and `name` is only a display hint. The
contacts are the inviter first, then up to three members it recently learned; each `PeerAddr` is
an `EndpointId`, direct socket addresses, and relay URL. The link holds no `IdentityId` and no
topic key.

**The space context.** Every space carries a `SpaceContext { meta, invites, approved, roles }`
in MLS group-context extension `0xF0A1` (`[1] ‖ postcard`, `crates/engine/src/engine/space_context.rs`),
listed in the group's RequiredCapabilities so every leaf must support it. All members therefore
agree on it per epoch, and a joiner receives it inside its Welcome. `invites` lists each live
invite's `InviteKey` (BLAKE3 id of the hybrid public key), creator, expiry, use limit, use count,
approval flag and label. A member changes it with a GroupContextExtensions commit
(`Engine::edit_space_context`, a `ContextEdit` applied to the context as it stands when staged,
so a commit that loses its epoch is re-originated by the runner without undoing the winner's
change). Every foreign change passes `authorize_context_change` before it is merged (the roles
hook; today it only refuses invalid contexts and any change to `roles`).

**Admission.** The joiner's KeyPackage request carries `InviteProof { key, public, signature }`,
a hybrid signature over `"harmony-invite-join:v1\0" ‖ space ‖ BLAKE3(KeyPackage)`, so the proof
admits exactly that device. The admitter runs `Engine::admission`: a new device of an existing
member account needs no invite; otherwise the proof must verify and the invite must be listed,
unexpired and not used up (`Admit`), or flagged for approval (`NeedsApproval`), else `Refused`.
An admitted add bumps the invite's `uses` (and consumes an approval) INSIDE the add commit, so
the count is agreed with the membership change. A held joiner gets `JoinPending`; the admitter
logs an `Admission::Request` op (content kind 8) that every member's model folds into a pending
list; `ContextEdit::Approve` lets any member admit the account on its next ask; a logged
`Admission::Decline` hides the request. A refused joiner gets `JoinRefused { reason }`.

**Preview card.** Before joining, a link holder may send `CardRequest { space, proof }`, the
proof signed over `"harmony-invite-card:v1\0" ‖ space ‖ requester EndpointId`. A member answers
only that authenticated endpoint, only for a live invite, with `SpaceCard { meta, members }`.

Since DEFERRED #8 the joiner asks ONE contact at a time and keeps asking (moving on when a
contact is unreachable, backing off after a full round, resuming after a restart with the same
persisted KeyPackage) until a Welcome arrives; "I" below is whichever contact admitted it. The
admitter keeps the Welcome in a durable mailbox and redelivers it until it arrives (at most 7
days), at once when the same joiner endpoint asks again. Leaving (DEFERRED #35) broadcasts a
logged `Leave`; one designated member then commits the removal of the leaver's account leaves,
as for a revoked device.

```mermaid
sequenceDiagram
    autonumber
    participant J as Joiner (runner + engine)
    participant I as Inviter (any member)
    participant M as Other members
    Note over J: User pastes invite link
    J->>J: Transport::join_channel(topic, bootstrap = [inviter])
    J->>J: Engine::publish_key_package → KeyPackage signed by this device's key
    J->>I: direct/0: KxEnvelope { from: J's PeerAddr, KeyPackage }
    Note over I: on_direct → on_key_package<br/>read IdentityId from KeyPackage (unverified)<br/>skip if already a member<br/>queue, then pump_invites (one add at a time)
    I->>I: Engine::add_member → validate KeyPackage, verify the device credential: cert under the log's current root, certified key == signature key
    Note over I: pending commit staged, Welcome held
    I->>M: gossip: TAG_LIVE ‖ Commit (MLS PublicMessage, plaintext)
    Note over M: passive settle window (3 s), then apply commit<br/>verify every new leaf's device credential
    Note over I: settle window (30 s) passes with no competing commit
    I->>I: Engine::tick → finalize_pending → merge commit, epoch E → E+1
    I->>J: direct/0: KxEnvelope { from: I's PeerAddr, Welcome } (to the "from" address J supplied)
    J->>J: Engine::join_from_welcome<br/>decrypt Welcome with KeyPackage init key<br/>verify every leaf's device credential
    J->>I: direct/0: CatchUpRequest (since = local mark)
    I->>J: direct/0: CatchUpBatch (buffered frames)
    J->>M: gossip: profile announce (MLS application message)
    M->>J: gossip: profile re-announce (each member saw the roster grow)
```

What is and is not checked along the way:

- **Any member admits a joiner that proves a live invite.** `on_key_package`
  (`crates/runner/src/loop_state/membership.rs`) runs `Engine::admission` first and re-checks it
  when the queued add is issued. Without approval mode there is still no prompt: a leaked link
  admits anyone until it expires, is used up or is revoked.
- **The Welcome goes to the address the joiner claimed** (`KxEnvelope.from`), not to the
  authenticated QUIC peer. Only the holder of the KeyPackage's private init key can use the
  Welcome, so this is not a confidentiality problem, but the `from` address is also stored
  as a "learned peer" without verification (see [trust-model.md](trust-model.md#6-findings)).
- **The joiner trusts whoever answers.** `join_from_welcome` accepts a Welcome for any
  channel it has a pending KeyPackage for. It checks leaf bindings but does not compare the
  Welcome's `GroupId` to the channel name it asked for.
- **Join latency is at least the 30 s settle window**, because the Welcome is only released
  when the add commit is finalized.
- **New members cannot read history from before they joined.** MLS gives them only the
  current epoch's secrets. Catch-up still replays older ciphertext to them; those frames
  fail to decrypt and are dropped.

## 3. Sending a chat message

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant App
    participant R as Runner
    participant E as Engine
    participant T as Transport (gossip)
    participant P as Peer engine
    U->>App: types text
    App->>R: RunnerHandle::send_op(Content::Post)
    R->>E: Engine::send_op(channel, content, lifetime, now_ms)
    Note over E: reject if Content::validate fails or postcard(Content) > 3072 bytes<br/>logical = Lamport tick<br/>id = MessageId(author, channel, logical, content)
    alt commit pending or behind (witnessed epoch > current)
        E->>E: queue in pending_sends (local echo now, encrypt later)
    else
        E->>E: plaintext = 0x03 ‖ postcard(AppEnvelope { KIND_CHAT, postcard(WireMessage) })
        E->>E: MLS encrypt → PrivateMessage at epoch E
    end
    E->>E: append to log, Relay::observe (buffer for others)
    E-->>R: EngineStep { outbound: TAG_LIVE ‖ ciphertext, events: local echo }
    R->>T: broadcast(topic, frame)
    T->>P: gossip delivery
    Note over P: Engine::handle_inbound<br/>frame_meta: group id must match, epoch read from header<br/>MLS decrypt + verify signature → authenticated sender<br/>author := sender, channel := arrival channel,<br/>id := MessageId over the received bytes<br/>Lamport observe, append to log, Relay::observe
    P-->>P: EngineEvent::Message → GUI
```

A message longer than `MAX_MESSAGE_CONTENT_BYTES` (3072) is sent by the app as a
`message.txt` file instead (DEFERRED #7). A content kind the receiver does not know
becomes a placeholder instead of being dropped (section 9).

## 4. Offline catch-up (store-and-forward)

Every online member buffers every frame it observes for a channel (commits and application
messages in one sequence, in its own receive order), up to 3 days or 64 MiB per channel
(`crates/relay/src/store_forward.rs`). A returning peer pulls what it missed.

```mermaid
sequenceDiagram
    autonumber
    participant B as Returning peer
    participant A as Online member (buffering)
    Note over B: reconnect, or just joined
    B->>B: Relay::make_catch_up_request → cursors[channel]<br/>(one per responder run, most recent first, ≤ 16)
    B->>B: CatchUpAsks::record(channel, A's endpoint)
    B->>A: direct/0: KxEnvelope { from, CatchUpRequest { channel, cursors } }
    Note over A: drop unless from.endpoint == QUIC peer<br/>Relay::handle_request: since = cursors[A.instance] (0 if absent,<br/>0 if above A's head); oldest frames > since<br/>that fit 512 KiB (direct) or 3 968 B (gossip)
    A->>B: direct/0: KxEnvelope { from, CatchUpBatch { channel, instance, head, after, frames, more } }
    Note over B: drop unless A is a peer we asked (≤ 60 s)<br/>Relay::apply_batch: reset cursor if > head;<br/>ignore if after > cursor; cursor = last seq
    loop each new frame in seq order
        B->>B: process_live (commits advance the epoch before the messages encrypted under it)
    end
    B->>B: persist cursors[channel]
    opt more && cursor advanced
        B->>A: direct/0: next CatchUpRequest (repeat)
    end
```

If the runner has no recorded bootstrap peer for the channel, the request is broadcast on
gossip instead; every member with something to send broadcasts a gossip-sized batch back,
and a requester that advanced on a `more` batch broadcasts the next request
(`crates/engine/src/engine.rs`, `handle_inbound`). Members that are not asking also see
those batches; one that starts past their own cursor is ignored, never applied with a gap.

Pruning: an application frame is dropped once every identity that has originated on the
channel has been seen originating past it; a commit is dropped only once every current
roster member has (implicit acknowledgement via `Relay::observe`, keyed by the
MLS-authenticated sender). The 3-day TTL is the backstop.

A `seq` is only meaningful within the responder run that assigned it: each run of each
peer's relay has a random 16-byte `RelayInstance` (minted at every start), and a requester
keeps one cursor per `(channel, instance)`. A restarted responder is a new instance, so its
fresh low numbers are never compared with a cursor for its previous run or for another
peer (trust-model.md, finding F1, fixed). Losing a cursor only re-fetches frames already
applied, which replay skips harmlessly.

## 5. Membership change and commit conflict resolution

Only commits conflict (`add_member`, `remove_member`, `self_update`). The engine refuses a
second local commit while one is pending (`EngineError::CommitInFlight`), so each peer has
at most one commit in flight per channel.

```mermaid
sequenceDiagram
    autonumber
    participant X as Member X
    participant Y as Member Y
    participant P as Passive member P
    Note over X,Y: both at epoch E
    X->>X: stage commit Cx (pending)
    Y->>Y: stage commit Cy (pending)
    X->>Y: gossip: Cx
    Y->>X: gossip: Cy
    X->>P: gossip: Cx
    Y->>P: gossip: Cy
    Note over X: process_incoming(Cy) → Incoming::Conflict<br/>resolve_epoch: winner = argmin H(wire bytes)
    Note over Y: same computation, same winner
    alt H(Cx) < H(Cy)
        X->>X: LocalWon: merge Cx → E+1
        Y->>Y: LocalLost: discard Cy, apply Cx → E+1
    else
        X->>X: LocalLost: discard Cx, apply Cy → E+1
        Y->>Y: LocalWon: merge Cy → E+1
    end
    Note over P: buffers foreign commits for epoch E for 3 s,<br/>then applies only the min-hash authentic one
```

- `crypto` detects the collision (`Incoming::Conflict`); `relay::resolve_epoch` picks the
  winner with `relay::winner` (`crates/relay/src/winner.rs`). Neither guesses.
- The loser's *commit* is rolled back; its *intent* is not retried automatically.
- An uncontested commit is merged after the 30 s settle window (`Engine::tick`).
- **Known boundaries** (all in DEFERRED #6): three or more competitors, a partition where
  each side commits several times, and a winning commit that reaches a passive peer after its
  3 s window.
- A commit staged before a restart is saved with the group state (with what it was for) and
  resumed on relaunch: re-broadcast, settle window restarted, and finalized at once if
  catch-up replays it back (the network already applied it). See DEFERRED #6c.
  In each case peers can end up on different branches with the same epoch number, and
  nothing currently detects that.

## 6. Profiles

A `ProfileRecord { identity, device_key, version, display_name, color, status, updated_ms, avatar, signature }`
is signed by one of its owner's devices: `signature = Sig_d("harmony-profile-record:v2" ‖ canonical fields)`,
verified against the owner's account record
(`crates/core-types/src/profile.rs`). It travels two ways:

```mermaid
sequenceDiagram
    autonumber
    participant A as Owner A
    participant B as Member B
    participant Q as Any peer
    A->>B: gossip: MLS app message, KIND_PROFILE, ProfileRecord
    Note over B: accept only if record.identity == MLS sender,<br/>verify_profile (signature), field caps,<br/>version > cached version
    B->>B: cache in store.redb
    Q->>A: profile/0 request: IdentityId of A
    A->>Q: 0x01 ‖ postcard(A's own ProfileRecord)
    Note over Q: verify_profile before caching
    Q->>A: iroh-blobs: fetch avatar by AvatarRef.hash
```

Each peer's profile server holds only its owner's record (the runner publishes only
`PublishOwnProfileRecord`), and answers any requester that connects
(`crates/transport/src/protocols.rs`, `ProfileProtocol`).

## 7. Files and avatars

Bytes never travel on gossip or through store-and-forward. Only a reference does.

```mermaid
sequenceDiagram
    autonumber
    participant A as Author
    participant B as Recipient
    A->>A: Transport::serve_blob(bytes) → hash = H(bytes) (BLAKE3)
    A->>B: gossip: MLS app message, Content::Post { attachments: [FileRef { hash, size, name, mime }] }
    Note over B: download reconciler (docs/sync-model.md R1):<br/>relay file buffer, else learned peers in turn, with backoff
    B->>A: iroh-blobs: GET hash
    A->>B: BLAKE3-verified stream of the blob
    B->>B: store in blobs/, render via harmony-file://
```

- The blob is **not encrypted** at the application layer. It is protected in transit by
  QUIC, but the iroh-blobs server (`BlobsProtocol::new(&blobs, None)`) has no access
  control, so any endpoint that learns the hash can fetch the plaintext from any peer that
  holds it ([trust-model.md, finding F3](trust-model.md#6-findings)).
- Integrity is end to end: iroh-blobs verifies BLAKE3 incrementally, so a provider cannot
  substitute different bytes for a hash.
- A periodic GC keeps only hashes the engine still references.

## 8. Voice and screen-share calls

Call presence (`Content::Call`) rides the message plane like a chat message. The media
itself rides a separate, attested connection per peer pair and direction.

```mermaid
sequenceDiagram
    autonumber
    participant A as Caller A
    participant B as Member B
    A->>B: gossip: Content::Call(Start or Join)
    Note over A: media_connect_members: for each roster member,<br/>try each learned address for the channel
    A->>B: QUIC connect, ALPN harmony/media/0
    A->>B: challenge cA (32 random bytes)
    B->>A: challenge cB
    A->>B: Attestation { credential(A), Sig_d(A)("harmony-endpoint-attestation-v2" ‖ EndpointId(A) ‖ cB) }
    B->>A: Attestation { credential(B), Sig_d(B)("harmony-endpoint-attestation-v2" ‖ EndpointId(B) ‖ cA) }
    Note over A,B: each verifies against the connection's authenticated remote EndpointId<br/>and its own challenge, then records EndpointId ↔ (IdentityId, device).<br/>The dialer also checks the device is the one it meant to reach.
    loop every 20 ms (voice) or every frame (screen)
        A->>A: Opus or H.264 encode → Engine::send_media → SFrame protect
        A->>B: one QUIC uni-stream per frame
        Note over B: sender = attested device<br/>KID must equal KID(device) for this epoch<br/>AEAD open, anti-replay window (64)<br/>jitter buffer or in-order screen release
    end
```

SFrame keys (`crates/media-keys`, `crates/engine/src/engine.rs`):

- `base_key_E = MLS-Exporter("SFrame 1.0 Base Key", "", Nk)` for epoch `E`
  ([RFC 9605 §5.2](https://www.rfc-editor.org/rfc/rfc9605#section-5.2)), with the default
  suite `AES_256_GCM_SHA512_128` (`Nk = 32`).
- `KID = (context << (S + E_bits)) + (leaf_index << E_bits) + (E mod 2^E_bits)`, with
  `context = 0`, `E_bits = 8`, and `S` the smallest width with `group_size ≤ 2^S`.
- Every member of the channel derives the same `base_key_E`. The per-sender split comes only
  from the KID, so the KID check against the *attested* sender is what stops one member
  from sending media as another.
- The send counter per `(channel, E, KID)` is reserved durably in blocks of 1024 before use,
  so a restart never reuses a counter under the same key (CLAUDE.md "NONCE-SAFETY").

## 9. Wire formats

### Gossip frame (per channel topic)

```
frame      = tag ‖ body
tag 0x00   TAG_LIVE:  body = TLS-serialized MLSMessage
                      Commit    → PublicMessage (plaintext, signed; PURE_PLAINTEXT policy)
                      app data  → PrivateMessage (encrypted)
tag 0x01   TAG_RELAY: body = postcard(RelayMsg)
                      CatchUpRequest { channel, cursors: [CatchUpCursor { instance: [u8; 16], seq: u64 }] }  (≤ 16)
                      CatchUpBatch   { channel, instance: [u8; 16], head: u64, after: u64,
                                       frames: [BufferedFrame { seq: u64, bytes }], more: bool }
                      A batch is byte-bounded to its carrier (≤ 3 968 B on gossip).
```

Relay control messages are **not** encrypted or signed (`crates/relay/src/wire.rs`).

### MLS application plaintext (inside a PrivateMessage)

```
0x03 ‖ postcard(AppEnvelope { kind: u32, body: Vec<u8> })
```

Any other leading byte is a typed decode error; no older form is read.

| `kind` | Name | `body` | Logged / relayed |
|---|---|---|---|
| 0 | `KIND_CHAT` | `WireMessage { time, lifetime_ms, content_kind: u32, content_body: Vec<u8> }` | yes |
| 1 | `KIND_PROFILE` | `postcard(ProfileRecord)` | cached; relayed best-effort |
| 2 | `KIND_ACCOUNT` | `postcard(AccountAnnounce)` | cached; relayed |

`content_kind` (`codec::content_kinds`): 0 `Post`, 1 `Edit`, 2 `Delete`, 3 `Reaction`,
4 `Emoji`, 5 `Call`, 6 `Leave` (empty body). An unknown envelope `kind` is skipped with a
warning; an unknown `content_kind`, or a body that does not decode canonically, becomes a
stored `Content::Unknown` placeholder. `PROTOCOL_VERSION` is 16.

### Signal lane (`TAG_SIGNAL` = 0x02)

Ephemeral member state (presence, version, status, screen share, typing) does not ride the
MLS application ratchet. Its frame, sealed by `crates/crypto/src/signal.rs`:

```
k_sig[E] = MLS-Exporter("harmony signal v1", group_id, 32)
frame    = u64be(E) ‖ u32be(leaf) ‖ nonce[24] ‖ XChaCha20-Poly1305_{k_sig[E]}(sig[2484] ‖ body ; aad)
aad      = "harmony-signal-aad:v1" ‖ u64be(len gid) ‖ gid ‖ u64be(E) ‖ u32be(leaf)
sig      = Sig_leaf("harmony-signal-sig:v1" ‖ u64be(len gid) ‖ gid ‖ u64be(E) ‖ u32be(leaf) ‖ body)
body     = 0x01 ‖ postcard(AppEnvelope { kind, body })   kinds: 0 Presence, 1 Version, 2 Status,
                                                          3 ScreenShare, 4 Typing
```

The receiver accepts epoch `E` = current, or the previous epoch from a device that still
has a leaf now; verifies `sig` under the leaf's key in that epoch's roster; drops a revoked
device; and never buffers or logs the frame.

### Message identity

The wire carries no id, author or channel. The receiver takes the author from the
MLS-authenticated sender, the channel from the group the frame arrived on, and computes:

```
MessageId = H("harmony-message-id:v2" ‖ author ‖ u64le(len(channel)) ‖ channel ‖ u64le(logical)
              ‖ u32le(content_kind) ‖ u64le(len(content_body)) ‖ content_body)
```

(`crates/engine/src/engine/codec.rs`, `message_id_raw`). The sender computes the same value
for its local echo, so no check is needed and none can be bypassed.

### Direct channel (`harmony/direct/0`)

```
postcard(KxEnvelope { from: PeerAddr, artifact: KxArtifact })
KxArtifact = KeyPackage { space, bytes, invite: Option<InviteProof>, name, note }
           | Welcome { space, bytes, topic_key }
           | CatchUpRequest { space, frame } | CatchUpBatch { space, frame }
           | JoinRefused { space, reason } | JoinPending { space }
           | CardRequest { space, proof } | CardResponse { space, card }
```

`from` is self-asserted. Two paths compare it to the QUIC peer's authenticated `EndpointId`:
a catch-up request is answered only when they match, and a mailbox Welcome is redirected to a
new `from` only when it, the authenticated sender and the Welcome's original destination are
the same endpoint (DEFERRED #8). A first KeyPackage still routes its Welcome to the claimed
`from` (`crates/runner/src/lib.rs`, `KxEnvelope`).

### Media

```
attestation control stream: u32be(len) ‖ payload, payload ≤ 1024 bytes, 10 s timeout
media frame stream:         SFrame header (KID, CTR) ‖ AEAD ciphertext ‖ tag, ≤ 1 MiB
```

## 10. Legacy compatibility paths slated for removal

As of 2026-12-02 the project is being refreshed with **no backward compatibility**: there are
no deployed installs to stay compatible with, so new work may change the wire and storage
formats freely. The paths below exist only to interoperate with older builds or read older
databases, and are candidates for deletion. They are listed so that new designs target the
simplified format rather than extending these.

| Path | Where | What it is for | Target design |
|---|---|---|---|
| Version beat and skew banner (`KIND_VERSION`, `PROTOCOL_VERSION`, `PeerVersionAhead`) | `engine`, `runner`, `app` | warn when a peer runs a newer protocol | optional; a single version byte may suffice |
| Deferred `ProfileRecord` signing-input migration (DEFERRED #25) | `crates/core-types/src/profile.rs` | waits for a record version bump to avoid invalidating stored signatures | can be done now |

The V1/V2 frame forms, the dual chat path, the legacy row decode and the expiry backfill
were removed in the core-architecture PR B (frame version 3, store `SCHEMA_VERSION` 1).
Removing the remaining paths is code work for the threads that own those features; this
table only marks them. Several fixes in [trust-model.md §7](trust-model.md#7-recommendations) (per-channel
secrets in the topic and `GroupId`, encrypted blobs) also become simpler without a
migration story.

## References

- R. Barnes et al., *The Messaging Layer Security (MLS) Protocol*, [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420), 2023.
- E. Omara et al., *Secure Frame (SFrame): Lightweight Authenticated Encryption for Real-Time Media*, [RFC 9605](https://www.rfc-editor.org/rfc/rfc9605), 2024.
- L. Lamport, "Time, Clocks, and the Ordering of Events in a Distributed System", *Communications of the ACM* 21(7), 1978. [doi:10.1145/359545.359563](https://doi.org/10.1145/359545.359563)
- J. Leitão, J. Pereira, L. Rodrigues, "Epidemic Broadcast Trees" (Plumtree), *SRDS 2007*; and "HyParView: a membership protocol for reliable gossip-based broadcast", *DSN 2007*. These are the protocols `iroh-gossip` implements.
- J. O'Connor et al., *BLAKE3*, [specification](https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf), 2020.
