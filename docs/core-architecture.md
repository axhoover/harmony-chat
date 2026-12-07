# Core architecture: target design and migration plan

Status: **proposed** (December 2026). This document describes where the core of
harmony-chat should go so that Discord-class features (many channels, edits, pins,
threads, roles, typing, rich presence) can be added cheaply on a purely peer-to-peer
substrate. It does not describe shipped behaviour; [ARCHITECTURE.md](../ARCHITECTURE.md)
and the other files in this folder do. Notation follows [docs/README.md](README.md).

The project is a refresh with no installed users (decision of 2026-12-02), so this
design breaks wire and storage compatibility on purpose and deletes the compat layer
instead of extending it. Security invariants (nonce safety, sender binding, author ==
MLS sender, bytes never propagate, at most one concurrent commit) are kept unchanged.

---

## 1. What strains today

Measured at `main` = `8f0cc60`:

| Hot spot | Size | Symptom |
|---|---|---|
| `engine/src/engine.rs` | 4 858 lines, one `impl Engine` | Membership, sync, chat, presence, profiles, files, calls and the wire codec share one file and one struct. Every feature thread edits it, so parallel work conflicts. |
| `runner/src/loop_state.rs` (before D2) | 4 393 lines | One `LoopState` with ~90 methods; `Command` has one variant per feature verb. |
| `app/src/main.rs` | 7 161 lines | Holds protocol-adjacent folds (`fold_reactions`, `build_feed`, custom-emoji fold, unread) next to view code. |

**Cost of one new feature.** Adding a logged feature (for example a reaction) touches six
places in four crates: a `Content` variant (`core-types`), an `encode_chat_body` /
`decode_framed_content` arm and a `send_*` method (`engine`), a `Command` variant and a
`RunnerHandle` method (`runner`), and a fold plus view (`app`). Adding an ephemeral feature
(presence, version, status, screen-share, typing) adds an `AppPayload` variant, a
`KIND_*` constant, a `send_*` and an `apply_*` method, an `EngineEvent` variant and a
runner timer.

**Two wire paths.** Chat content rides either the legacy `KIND_CHAT` body
(`postcard(Message)`) or the framed `KIND_CHAT_EXT` body (`WireMessage`), chosen per
`Content` variant, plus a read-only `APP_PAYLOAD_V1` decoder. With no deployed peers,
the dual path is pure cost.

**Ephemeral beats are expensive.** Each presence, version, status or screen-share beat is
an MLS application message: `encrypt_app` advances the sender's ratchet and
`persist_group` rewrites the whole serialized group state to redb
(`engine.rs`, `send_presence`). A member therefore pays one ratchet step and one group-state
write per beat, per channel, and receivers burn a ratchet generation too. Typing
indicators (in flight in another thread) multiply this.

**Group state is rewritten whole.** The serialized OpenMLS state is one blob per channel,
rewritten on every ratchet step. Measured with real OpenMLS and redb
(`engine/examples/core_perf.rs`, profiling thread, 2026-12-03), for group size `G`:

| `G` | 2 | 10 | 50 | 128 |
|---|---|---|---|---|
| group-state blob | 7 KB | 18 KB | 64 KB | 143 KB |
| bytes written per sent message | 72 KB | 96 KB | 192 KB | 320 KB |
| bytes written per presence beat | 20 KB | 44 KB | 140 KB | 268 KB |

At `G = 50`, `persist_group` is 34% of send+receive CPU, Ed25519 sign+verify 33% and log
append 12%. Write cost per message therefore grows linearly in `G`.

**The read model is rebuilt in the GUI.** Reactions, custom emoji, unread counts and the
feed are folded in `app` from the full message list. That logic cannot be tested without
the GUI crate, cannot be reused by a headless client or bot, and is recomputed rather
than updated incrementally. Measured per inbound message (feed window 150, 10% reactions):
`build_feed` costs 0.27 ms at 1k history and 2.0 ms at 10k (of which `fold_reactions`
1.5 ms), linear in history, so a 2,000-message catch-up burst at 10k history costs seconds
of UI work unless renders coalesce.

---

## 2. Target layering

```
  app (Dioxus)            renders views; holds only UI state
    │  ViewEvent / queries
  runner                  async shell: services, timers, carriers; owns Engine + Model
    │            │
  engine        model     engine: sans-io protocol kernel (MLS, commits, sync, codec)
    │            │        model:  pure folds from the op log to read models (NEW crate)
    ├── crypto, relay, store, ordering, media-keys, ...
  core-types              ops, signals, records, ids (wire vocabulary)
```

Three rules define the layers:

1. **`engine` knows the protocol, not the features.** It encrypts, orders, persists,
   replicates and authenticates *ops* and *signals* generically. It validates an op only
   where validation is needed for safety (size cap, author == MLS sender, content address).
   It has no per-feature `send_*` method for logged features.
2. **`model` knows the features, not the protocol.** It is a pure crate
   (`harmony-model`, depends only on `core-types`) that folds ops into per-channel read
   models and emits deltas. Every feature's semantics (what an edit means, who may delete,
   how reactions count) lives here, with deterministic unit tests.
3. **`runner` wires, `app` draws.** The runner owns one `Engine` and one `Model`, feeds every
   applied op to the model, and forwards model deltas to the app. The app keeps only UI
   state (selection, drafts, scroll, open popovers).

---

## 3. Wire model: ops, records, signals, control

Every frame on a channel's gossip topic is one of four classes. Today they are mixed in
one `AppPayload` enum; the target separates them because they have different delivery,
storage and crypto needs.

| Class | Examples | Encrypted by | Logged | Store-and-forward | Ordered |
|---|---|---|---|---|---|
| **Control** | MLS commits, proposals, catch-up request/batch | MLS handshake / relay framing | group state | yes (commits) | epoch chain |
| **Op** | post, edit, delete, react, emoji def, call join/leave, pin | MLS application message | yes | yes | Lamport + id |
| **Record** | signed `ProfileRecord`, account log records (identity v2, PR #21) | MLS application message | cache (LWW) | no | LWW by record version |
| **Signal** | member state (presence, status, protocol version, screen-share), typing | signal lane (§5) | never | never | LWW by `sent_ms` per sender |

### 3.1 The op envelope

All logged content becomes one type. It replaces `Message`, `Content`, `WireMessage`,
`KIND_CHAT` and `KIND_CHAT_EXT`.

```rust
/// core-types. One logged, content-addressed, replicated operation.
pub struct Op {
    pub id: OpId,                    // H(domain ‖ header ‖ kind ‖ body), see below
    pub channel: ChannelId,
    pub author: IdentityId,          // MUST equal the authenticated MLS sender
    pub lamport: u64,
    pub wall_ms: u64,                // display only, never used for ordering
    pub lifetime_ms: Option<u64>,    // auto-delete window; not part of the id
    pub kind: OpKind,                // u16, append-only registry
    pub body: Vec<u8>,               // postcard of the kind's body type
}
```

`OpId = H("harmony-op:v1" ‖ len(channel) ‖ channel ‖ author ‖ lamport_le ‖ kind_le ‖ body)`.
The receiver recomputes `OpId` from the decoded fields and drops a mismatch, so the id is
self-certifying (today the framed path trusts the header's id). Keeping `body` as opaque
bytes inside the envelope means a peer that does not know `kind` still stores, orders,
replicates and expires the op, and the model renders an "unsupported" placeholder for it;
this is the only forward-compat mechanism we keep, because it is free.

Initial kind registry. The key consolidation is that one `Post` replaces `Text`,
`Mention`, `Reply` and `File`, since a Discord message is text plus optional mentions,
reply target and attachments.

| `OpKind` | Body | Fold rule (in `model`) |
|---|---|---|
| 0 `Post` | `{ text, mentions: Vec<IdentityId>, reply_to: Option<OpId>, attachments: Vec<FileRef> }` | Inserted at `(lamport, id)`. |
| 1 `Edit` | `{ target: OpId, text, mentions }` | Applies only if `author == target.author`; the edit with max `(lamport, id)` wins. |
| 2 `Delete` | `{ target: OpId }` | Applies only if `author == target.author` (moderators later, §8). Tombstone dominates every edit and reaction of the target. The engine also erases the target's bytes from the log. |
| 3 `React` | `{ target: OpId, emoji: EmojiRef, add: bool }` | Key `(target, emoji, author)`; max `(lamport, id)` per key wins. |
| 4 `EmojiDef` | `{ name, image: FileRef, add: bool }` | Name owned by the `Add` with min `(lamport, id)`; only the owner's `Remove` frees it. |
| 5 `Call` | `{ join: bool }` | Feed line only. |
| 6 | reserved for the membership work's `Leave` | |
| 7 `Channel` | `Create { name }` / `Rename { target, name }` / `Delete { target }` (as built in E; this table planned it as `ChannelMeta`) | See §8 "As built". |
| 8.. | reserved: `Pin`, `ThreadOpen`, `Role`, ... | |

**Fold rules are functions of the op set, not of arrival order.** Every rule above picks a
winner by min or max over `(lamport, id)`, which is a total order. A model built from any
permutation of the same ops is therefore identical, so catch-up batches, live frames and
restarts can apply ops in whatever order they arrive and incremental application is
correct. This is a hard requirement for every future op kind and is checked by a
permutation property test in `model`.

The app-frame plaintext becomes `[FRAME_V3] ‖ postcard(AppFrame)` with
`enum AppFrame { Op(Op), Profile(ProfileRecord), Account(AccountRecord) }` (the account record replaces PR #21's `KIND_ACCOUNT`). `APP_PAYLOAD_V1`, `APP_PAYLOAD_V2`,
`AppEnvelope`, `WireMessage`, `KIND_*`, `CONTENT_KIND_*` and `Content::Unknown` are
deleted. `MAX_MESSAGE_CONTENT_BYTES` becomes a cap on `body` per kind; the gossip frame cap
is 256 KiB after the post-quantum change, so the 3 KiB text cap can be revisited (§9).

### 3.2 Engine surface

The per-feature methods (`send_text`, `send_text_with_lifetime`, `send_mention`,
`send_reaction`, `send_custom_emoji`, `send_reply`, `send_call_event`, and the in-flight
`send_edit` / `send_delete`) collapse to:

```rust
impl<S> Engine<S> {
    pub fn send_op(&mut self, channel: &ChannelId, kind: OpKind, body: Vec<u8>,
                   lifetime_ms: Option<u64>, now_ms: u64) -> Result<EngineStep, EngineError>;
    pub fn send_signal(&mut self, channel: &ChannelId, signal: Signal, now_ms: u64)
                   -> Result<EngineStep, EngineError>;
}
```

Typed helpers (`Post::new(...).into_op_body()`) live in `core-types` so callers never
hand-encode postcard. Engine-side checks that a feature still needs (for example
`validate_custom_emoji` before sending) move to a per-kind `validate(kind, body)` table in
`core-types`, run by the engine on send and by the model on receive.

`EngineEvent::MessageReceived(Message)` / `MessageSent` / `MessageDeleted` become
`OpApplied { op, origin: Local | Remote }`, `OpSendState { id, state }` and `OpErased { id }`.

---

## 4. State model: the `harmony-model` crate

```rust
pub struct Model { channels: HashMap<ChannelId, ChannelModel>, members: MemberDirectory }

impl Model {
    pub fn apply_op(&mut self, op: &Op) -> Vec<Delta>;         // idempotent per OpId
    pub fn erase(&mut self, channel: &ChannelId, id: &OpId) -> Vec<Delta>;
    pub fn apply_signal(&mut self, ch: &ChannelId, from: &IdentityId, s: &Signal) -> Vec<Delta>;
    pub fn window(&self, ch: &ChannelId, before: Option<Cursor>, n: usize) -> Vec<PostView>;
}
```

`ChannelModel` holds the posts index ordered by `(lamport, id)`, the per-target revision,
tombstone and reaction state, the channel emoji set, the unread watermark and the per-member
signal state. `Delta` is a small enum (`PostInserted`, `PostChanged`, `PostRemoved`,
`EmojiSetChanged`, `MemberChanged`, `UnreadChanged`) that the runner forwards to the app.

What moves in: `fold_reactions`, `custom_emoji::fold_custom_emoji`,
`helpers::unread_after`, the revision fold (`revisions.rs`, being added by the app-polish
thread), the online/offline transition logic behind "X went offline", and the data half
of `build_feed` (grouping, reply previews). The app keeps the visual half.

**Lazy loading.** The model does not need the whole log in memory. It loads a window of
posts plus every op that targets a post in that window, using a store index
(§6, `targets`). Scrolling up asks for the previous window.

*As built (D3):* the model is per channel: `ChannelModel::{build, apply, erase}` over
`Message`s, with `apply` idempotent per id and both returning `Delta`s (`PostInserted`,
`PostChanged`, `PostRemoved`, `EmojiSetChanged`, `CallsChanged`). It keeps a small index of
the channel's ops by what they fold onto (per target post: its edits, deletes and
reactions, each keyed by `OrderKey`; plus the emoji and call ops) and recomputes only the
touched target. The batch folds stay as the reference, and
`incremental_apply_and_erase_match_the_batch_folds_in_any_order` checks the two agree over
random orders of applies, erases and re-applies. The app keeps one model per channel next
to its message list (`helpers::{set_channel_history, add_channel_message,
remove_channel_message}` change both together) and `build_feed` reads it, so a render no
longer folds the whole channel: at 10,000 messages one render went from 3.7 ms to 0.8 ms
in release (`inbound_message_cost_probe`). Not done yet: member signal state, unread and
the `Delta` forwarding stay in the app, and lazy windows wait until channels outgrow
memory (the app still holds each channel's whole log).

---

## 5. Signal lane: ephemeral state without the MLS ratchet

Signals are member-state broadcasts that must be confidential to the channel and
authentic to the sender, but need neither per-message forward secrecy nor durable state.
They move off the MLS application ratchet onto a stateless lane keyed from the epoch.

**Key.** Per epoch `E`, `k_sig[E] = MLS-Exporter("harmony signal v1", channel, 32)`.
Derived alongside the SFrame base key in the existing epoch-transition hook. The label is
distinct from SFrame's, so the keys are independent.

**Frame.**

```
SignalFrame = E ‖ leaf ‖ n ‖ AEAD_{k_sig[E]}( postcard(SignedSignal) ; aad = "harmony-signal" ‖ channel ‖ E ‖ leaf )
SignedSignal = { body: Signal, sent_ms, sig = Sig_{sk_id}("harmony-signal-sig:v1" ‖ channel ‖ E ‖ postcard(body) ‖ sent_ms) }
```

AEAD is XChaCha20-Poly1305 with a fresh random 192-bit nonce `n`, so the lane holds no
counter and needs no persistence (the chance of any nonce collision after 2^48 frames
under one key is below 2^-96). The receiver maps `leaf` to its `IdentityId` through the MLS
roster at epoch `E` and verifies `sig` under that identity, so a member cannot forge
another member's state (a group-shared key alone would allow that). Stale or replayed
signals are rejected by the per-sender `sent_ms` LWW guard that presence already uses;
cross-epoch replay fails because `k_sig[E]` differs per epoch.

**Body.**

```rust
pub enum Signal {
    State(MemberState),          // replaces Presence, Version, Status, ScreenShare beats
    Typing { active: bool },     // replaces the in-flight KIND_TYPING beat
}
pub struct MemberState {
    pub online: bool, pub availability: PresenceState, pub custom: Option<String>,
    pub sharing_screen: bool, pub protocol: u32,
}
```

One `MemberState` beat replaces up to four separate MLS messages. It is sent on change
and on the existing heartbeat cadence.

*As built (D3):* `Signal::State(MemberState { online, availability, custom,
sharing_screen, protocol, sent_ms })` and `Signal::Typing(TypingBeat { sent_ms })`, signal
kinds 5 and 4 (0 to 3 retired). The engine holds our own status (`set_status`) and per-channel
share state (`send_screen_share`), so `send_member_state` always sends the whole state; the
runner's separate version and status re-advertise throttles are gone. `MemberState` is
frozen so `protocol` stays readable by every later build: new member-state information gets
a new signal kind. `PROTOCOL_VERSION` 13.

**Cost, per beat.** Today: one MLS encrypt (sender ratchet step), one full group-state
serialization and redb write at the sender, and one ratchet step at every receiver. After:
one hybrid Ed25519 + ML-DSA-44 signature and one XChaCha20-Poly1305 encryption at the sender, one verify and
one decrypt at each receiver, and no disk write anywhere.

**Trade-offs, stated.** Signals have per-epoch, not per-message, forward secrecy: a member
who later leaks `k_sig[E]` exposes that epoch's presence and typing traffic. Signatures are
the hybrid Ed25519 + ML-DSA-44 of the identity scheme (DEFERRED #107, protocol 16), ~2.5 KB a beat; the
encryption is 256-bit symmetric, so harvest-now-decrypt-later is not a concern. The relay
gets a separate `RelayMsg::Signal` frame type, which store-and-forward never buffers.

**With multi-device identity (draft PR #21, `docs/identity.md`).** If `IdentityId` becomes
an account hash with one MLS leaf per device, `sk_id` above is the sending device's
signing key: the receiver takes the leaf's device credential at epoch `E`, verifies `sig`
under that device key, and attributes the signal to the account the credential names.
`MemberState` is then per device, and the model merges an account's devices (online if any
device is online). Ops are unaffected: `author` is the account, checked against the
sender leaf's credential.

**As built (PR C).** The frame is `E ‖ leaf ‖ nonce ‖ AEAD(sig ‖ body)` with the
signature inside the ciphertext and both the AAD and the signature bound to the MLS group
id, `E` and `leaf`; it travels as a `TAG_SIGNAL` relay frame rather than a `RelayMsg`
variant. The previous epoch is accepted only from a device that still has a leaf now.
The beats keep their separate kinds for now (merging into `MemberState` moved to PR D).
`docs/protocol-flows.md` §9 has the exact byte layout.

This is the only change in this plan that adds cryptographic construction. It needs the
same scrutiny as the attestation protocol (DEFERRED #1) and is listed for the trust-model
document.

---

## 6. Storage

* **Schema version.** One `meta` table holds `SCHEMA_VERSION`. On mismatch the store
  refuses to open with a typed error and the app offers to wipe the data directory. No
  migrations and no backfills (the legacy `Message` decode path and the expiry-index
  backfill marker are deleted).
* **Tables.** `ops: (channel, lamport, id) → Op`, `op_by_id: id → (channel, lamport)`,
  `targets: (channel, target_id, id) → ()` for edits, deletes and reactions, and the existing
  `expiry_index`. Every op-removal path removes the row from all four in one transaction
  (the same rule CLAUDE.md states for `expiry_index`).
* **Unchanged.** Group state with its pending-commit record, relay marks, topic keys, media
  counters, peers and profiles keep their current tables and `WriteBatch` semantics (one
  fsync per entry point).
* **Signals are never stored.** This removes the per-beat group-state write.
* **Per-key MLS storage.** Replace the whole-blob group-state save with an OpenMLS
  `StorageProvider` backed by a redb table keyed by OpenMLS storage key, so a ratchet step
  writes only the entries it changed, inside the caller's `WriteBatch`. This makes the write
  cost per message roughly independent of `G` (today linear, table in §1). The
  pending-commit record stays in the same transaction as the group entries it describes,
  preserving the #6c guarantee. This touches `crypto` and `store`, so it is sequenced
  with the post-quantum work.
* **One redb transaction per batch.** Inside a `WriteBatch` every trait write is still its
  own (non-durable) redb commit, about 26 KB of overhead each; a 2,000-message catch-up
  writes about 53 MiB. The batch should hold ONE `WriteTransaction` open and route all of
  its reads and writes through it, so one engine entry point is one redb commit. Effects
  still leave only after `end_batch` succeeds.
* **Blob-reference index.** `referenced_blob_hashes` decodes the whole history today
  (32 ms at 50k messages). A `blob_refs: hash → refcount` table maintained on op insert and
  erase answers it without a scan and keeps blob GC cheap.

*As built (B2):* the MLS state is stored per OpenMLS storage entry (`group_entries`, keyed
`space ‖ openmls key`, plus a `groups` list), but `crypto` keeps the in-memory OpenMLS
provider rather than a provider that writes to redb: `SpaceGroup::state_delta` compares the
provider's map with a copy of what was last persisted and returns only the changed and removed
entries, which the engine writes and then `mark_persisted`. This keeps `crypto` free of the
database and `store` free of OpenMLS, catches every change whichever OpenMLS path made it, and
costs a second in-memory copy of the state plus a byte comparison per save (31 µs at
`G = 128`). An application message changes only the message-secrets entry (about 2 KB at
`G = 2`, 3.5 KB at 32). A store batch is one redb write transaction that every read in the
batch also goes through; a backend error in any write rolls the whole batch back, and the
engine then makes each group written in it do a full rewrite on its next save. `blob_refs` is
keyed `space ‖ hash` so the keep-set stays per active space. Store schema 4 (3 when written; E took 3 first). Measured with
`core_perf` and `msg_perf` (bytes from `/proc/self/io` `wchar`, which includes redb's own
page writes, about 38 KB per commit here):

| | before | after |
|---|---|---|
| bytes written per sent message, `G = 2` | 103 KB | 39 KB |
| bytes written per sent message, `G = 128` | 1,095 KB | 43 KB |
| store writes for a 2,000-message catch-up, `G = 2` / 50 | 68.3 / 69.5 MiB | 0.9 / 1.0 MiB |
| `referenced_blob_hashes`, 50k messages | 35.3 ms | 0.1 ms |
| durable commits per send / receive | 1 / 1 | 1 / 1 |

---

## 7. Engine, effects and runner structure

### 7.1 Engine modules

`engine.rs` is split by concern into `impl Engine` blocks in separate files. The struct
and invariants do not change.

| Module | Owns |
|---|---|
| `engine/mod.rs` | `Engine` struct, construction, revival, write batching, accessors |
| `lifecycle.rs` | create, join from Welcome, leave, KeyPackage publish |
| `commit.rs` | add/remove/self-update, settle windows, finalize, resolver glue, pending-commit persistence |
| `inbound.rs` | `handle_inbound`, `process_live`, behind detection |
| `sync.rs` | catch-up serve/apply, deferred sends and flush |
| `ops.rs` | `send_op`, op validation, receive path, erase and expiry sweep |
| `signals.rs` | signal lane send/receive, member-state LWW |
| `profile.rs`, `files.rs` | records, avatar and file effects |
| `call.rs` | call keys, media lane, SFrame counter reserve |
| `codec.rs` | `AppFrame` and `SignalFrame` encode/decode |

### 7.2 Effects

`EngineStep` grows one lane per feature (`outbound`, `key_exchange`, `profile_io`,
`file_io`, `media`). It becomes `events` plus one ordered `effects: Vec<Effect>`, where
`Effect` names the carrier: `Broadcast`, `Direct` (key exchange, catch-up),
`BlobFetch`, `BlobServe`, `Media`. A new feature that needs a carrier adds an `Effect`
variant only if it needs a new carrier, which is rare.

*As built (D2):* the variants are `Broadcast`, `KeyExchange`, `Profile`, `File` and
`Media`. They name the feature rather than the bare carrier (`BlobFetch` / `Direct`)
because the runner must know where a fetched blob's bytes go back to (avatar vs file vs
record). The inner `ProfileEffect` / `FileEffect` enums keep that, and the runner
dispatches the list in order with one `match`. Tests read typed views
(`step.outbound()`, `step.key_exchange()`, ...).

### 7.3 Runner services and event streams

`LoopState` is split into services, each a struct with its own state and an
`on_command` / `on_tick` / `on_event`, owned by a thin loop: `membership` (create, join,
invites, key exchange), `sync` (catch-up scheduling, reconnect), `signals` (heartbeat,
typing throttle), `profiles`, `files`, `call` (voice, mixer, VAD, ping) and `screen`.
`Command` and `RunnerHandle` are grouped the same way, and the logged-feature verbs reduce
to `RunnerHandle::send_op`.

The single `mpsc<EngineEvent>` to the app splits in two:

* **State stream** (lossless, bounded): model `Delta`s, channel and membership events,
  sync state, errors.
* **Media stream** (lossy, newest-wins per sender): `ScreenFrame`, `SpeakingChanged`,
  `PeerRtt`. A slow GUI then drops stale video segments instead of delaying chat.

*As built (D2):* the state stream is an UNBOUNDED mpsc rather than a bounded one, because a
bounded lossless channel would either block the protocol loop on a slow GUI or drop
events again; state events are small and the app always drains them. The media stream
(`harmony_runner::MediaEvents`) keeps the newest `SpeakingChanged` / `PeerRtt` per
`(channel, identity)`, holds at most 120 screen segments / 32 MiB, and on overflow cuts
the oldest sender back to its newest queued keyframe (or drops it and skips its P-frames
until the next keyframe), so the app never gets a P-frame whose reference it lost. Raw
voice `MediaFrame` / `MediaLoss` (already played by the runner) keep the newest 64. The app
pump `select!`s over both, preferring the state stream. The services are one module per
service under `runner/src/loop_state/`, each with its own state struct (`MembershipState`,
`SyncState`, `SignalState`, `CallState`, `ScreenState`); `on_command` / `on_tick` stay in
the loop and route to them. Grouping `Command` the same way was not done: it would rename
every command for no behaviour change.

---

## 8. Spaces (decided: one MLS group per server)

Discord groups channels into servers with shared membership and roles. Today a channel is
an MLS group with its own gossip topic, topic key and catch-up stream, so joining a server
of `n` channels would cost `n` KeyPackages, `n` add-commits and `n` Welcomes from an online
inviter, and post-quantum commits are 5 to 85 KB each.

Alex chose (2026-12-03) **Space = one MLS group**: one group, one topic,
one catch-up stream and one key schedule per space; a channel becomes a `channel_id`
field of each op inside the space (the `Op.channel` field above already carries it).
Channels are created by a `ChannelMeta` op, so they cost nothing in MLS. Roles that
gate membership (who may add, remove or change roles) live in an application-defined MLS
group-context extension (RFC 9420 §12.1.7, `GroupContextExtensions` proposal), so they are
fixed per epoch and every member agrees on them exactly as it agrees on the roster; the
engine refuses to apply a commit whose committer lacks the needed role in the current
epoch's extension. Roles that only gate ops (who may pin or delete others' posts) are
checked by the `model` fold against that same extension. A private channel later becomes a separate MLS
group scoped to the space. The cost is that every member receives all traffic of the space,
which is fine at the group sizes MLS targets here (DEFERRED #108 notes the ~200-member
commit-size limit).

The rejected alternatives were one group per channel with a client-side folder, and
deferring. With identity v2 (PR #21), linking or revoking a device is one commit per group,
so per-server groups also keep device management cheap.

**As built (PR E).** The MLS-group concept is now called a *space* throughout the code
(`SpaceId`, `SpaceModel`, `create_space`, `join_space`, `EngineEvent::SpaceJoined`, ...); the
rename was scripted so it can be re-run on top of other
branches. Inside a space:

- `ChannelId([u8; 32])` names a channel. `ChannelId::GENERAL` (all zeros) is built in, is
  always listed first, and can be neither renamed nor deleted. Any other channel's id is the
  id of the `ChannelChange::Create` op that made it (`ChannelId::created_by`), so ids are
  unforgeable and need no allocation.
- `Content::Channel(ChannelChange { Create { name } | Rename { target, name } | Delete
  { target } })` is content kind 7 (6 is reserved for the membership work's `Leave`). Names are
  validated by `validate_channel_name` (trimmed, 1 to 30 characters, no control characters)
  on send and on fold.
- Only `Post` carries a channel (`Post.channel`). Edits, deletes and reactions follow their
  target; custom emoji and calls stay space-wide (one call per space for now).
  `TypingBeat` carries the channel being typed in.
- The fold (`harmony_model::fold_channels`, kept incrementally in `SpaceModel::channels`) is
  order-independent: creates are collected first, then a `Rename` or `Delete` counts only
  when its author created the target; the newest rename by `OrderKey` wins and a delete is
  permanent. A rename or delete that arrives before its create still applies.
- A post in a deleted or unknown channel is kept and replicated but not shown. Unread and
  mention counts are per channel (`unread_in_channel`, `mentions_in_channel`); the app keeps
  one last-read watermark per (space, channel) and sums them for the space's badge.

**History for new members (protocol 16).** A joiner can decrypt nothing from before its
first epoch, and nothing used to re-send space state, so a newcomer saw only `#general`
and an empty feed. When an add finalizes, the admitter now seals a *state bundle* to the
new epoch and sends it beside the Welcome: every live space-state op
(`Content::is_space_state`: channels and custom emoji today, and every later state kind
such as pins or the space profile), plus the newest 500 other ops within a byte budget,
each as `(author, WireMessage)`. The seal (`crypto/src/bundle.rs`) is the signal-lane
construction under its own exporter label: confidential to that epoch's members and signed
by the admitting device. The joiner recomputes each id from the wire bytes and appends what
it lacks. It trusts the admitter for that history, because the ops carry no signature of
their original authors; per-op author signatures would remove that trust at about 2.5 KB
per op once signatures are hybrid ML-DSA, so they were not taken.

Not yet built: roles in a group-context extension (all channel management is
creator-only until roles land), private channels as separate groups, per-channel voice,
channel categories and ordering, and lazy windows. `PROTOCOL_VERSION` 14, store schema 3.

---

## 9. Adding a feature after this lands

A new logged feature (example: pins):

1. `core-types`: add `OpKind::Pin = n`, a `PinBody`, and its validator entry.
2. `model`: add the fold (set-based rule) and its permutation test, plus a `Delta`.
3. `app`: render it and call `send_op`.

No change in `engine`, `runner`, `store`, `relay` or the wire codec. A new ephemeral feature
adds a `Signal` variant, a model handler and a view. A new carrier (rare) adds an `Effect`
variant and a runner service.

---

## 10. Migration plan

Each step is one PR, sequenced after the in-flight post-quantum (#18), profiling (#20),
app-polish and identity v2 (#21) PRs so that no two threads rewrite the same file at once.

| PR | Contents | Behaviour change |
|---|---|---|
| A | This document. | none |
| B | **Engine modules + one chat wire path.** Mechanical split of `engine.rs` (§7.1); one framed `KIND_CHAT` body `(content_kind, content_body)` with receiver-derived id, author and channel; delete the V1/V2 forms, the dual chat path, the `Content::Unknown` id exemption, the legacy row decode and the expiry backfill; store schema version gate. `PROTOCOL_VERSION` 10. | wire + storage break (allowed) |
| B2 | **Per-key MLS storage** (§6): OpenMLS `StorageProvider` over redb, dirty-entry writes in the batch; one redb transaction per `WriteBatch`; `blob_refs` index. Coordinated with the post-quantum thread (`crypto`). | storage break |
| C | **Signal lane.** `k_sig` derivation, sealed frames on `TAG_SIGNAL`, all five beats (presence, version, status, screen share, typing) on the lane with their own kind registry; the beat envelope kinds deleted. Merging the beats into one `MemberState` moved to D, where the runner's beat scheduling becomes a service. `PROTOCOL_VERSION` 11. | wire break |
| D1 | **Ops + model.** One `Post` kind for text/file/mention/reply; `content_kinds` renumbered to the §3.1 registry; a generic `send_op` replacing every `send_*`; the per-kind `Content::validate` table (engine on send, model on receive); store `id` and `targets` indexes with order-independent delete erasure; the new `harmony-model` crate with the reaction, revision, custom-emoji, call and unread folds moved out of `app`, checked by a permutation test. `PROTOCOL_VERSION` 12, store schema 2. | wire + storage break |
| D2 | **Effects + runner services.** `EngineStep { events, effects }` with one ordered `Effect` list (§7.2); the runner loop split into service modules, each owning its state; the app event stream split into a lossless state stream and a lossy media stream (§7.3). | runner/app API change |
| D3 | **Incremental model.** The incremental per-channel `ChannelModel` with `Delta`s (§4), kept by the app as ops land; the beats merged into one `MemberState` (§5). Lazy windows deferred. `PROTOCOL_VERSION` 13. | app API change + wire break |
| E | **Spaces** (§8): the MLS group renamed to a space; channels as `ChannelChange` ops (kind 7) inside it; `Post.channel`; per-channel feed, typing, unread and mentions. Roles deferred. `PROTOCOL_VERSION` 14, store schema 3. | wire + storage break |

After E, the planned features land as op kinds: pins, threads, channel categories,
roles and moderation. (Offline invites, DEFERRED #8, landed without a key-package directory: multi-contact invites, durable joins and a Welcome mailbox.)

Each PR keeps `cargo xtask ci` green and adds tests with every behaviour change, per
CLAUDE.md. PR B rewrote CLAUDE.md's rules about frozen `Content` indices, the dual chat
path and the version beat to describe the `content_kinds` registry instead.

**Why B stopped short of the full `Op` type.** B already gives the op envelope's security
properties (the wire carries no id, author or channel; ids are hashed over the wire bytes;
unknown kinds are placeholders that keep their id). Collapsing `Message`/`Content` into
`Op` and adding `send_op` touches every `send_*` method and every app fold, which is the
same code PR D moves into `harmony-model`, so it lands there once instead of twice.

**What D1 kept from today's types, and why.** D1 did not rename `Message`/`MessageId` to
`Op`/`OpId`, and the op body is still a typed `Content` enum with a `Content::Unknown { kind,
raw }` fallback rather than opaque bytes. The typed body already gives what §3.1 wanted from
opaque bytes: an unknown kind is stored, ordered, replicated, expired and hashed to the sender's
id like any other op. The rename would touch every file for no behaviour change. `send_op` takes a
`Content` rather than `(OpKind, Vec<u8>)`, so callers never hand-encode postcard. The `harmony-model`
folds are batch functions over a channel's ops (`ChannelModel::build`); the incremental `Model`
with `Delta`s and lazy windows (§4) is D2, together with the event-stream split that feeds it.

## 11. Open questions

1. Whether signal-lane per-epoch forward secrecy (§5) is acceptable for typing and
   presence. The recommendation is yes; message content keeps MLS per-message secrecy.
2. Whether to raise the 3 KiB inline text cap now that gossip frames carry 256 KiB.
   Raising it to, for example, 16 KiB would remove most `message.txt` fallbacks; catch-up
   byte budgets already bound batch sizes.
