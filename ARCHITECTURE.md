# Architecture

How harmony-chat fits together — the two planes, the crate layering, the path a
message and a voice frame each take end to end, and the durable design decisions
behind each crate. Read [CLAUDE.md](CLAUDE.md) for the house rules you must follow
when changing code, and [DEFERRED.md](DEFERRED.md) for what is deliberately unbuilt.
Sequence diagrams, the key inventory, and the trust model live in [docs/](docs/README.md).

---

## The two-plane model

harmony-chat is two parallel, independent stacks that share an identity but nothing
else:

- **The message plane** carries chat, channel membership, profiles, presence, and
  files. It is reliable, ordered, store-and-forward, and built on MLS over
  iroh-gossip. Everything is encrypted to the channel's MLS group before it leaves
  the engine.
- **The media plane** carries real-time voice (and, later, screen) frames. It is
  lossy, latency-first, and built on SFrame over per-frame attested QUIC streams.
  It is keyed *from* the message plane's MLS group but otherwise touches none of it.

The split is deliberate: real-time media has the opposite requirements to chat
(drop-don't-wait vs. never-lose-never-reorder), so it gets its own sans-io core,
its own crypto (SFrame, not MLS message encryption), and its own transport rail.
The only bridge is `media-keys`, which turns the MLS group's exporter secret into
SFrame keys.

Both planes are **serverless**: peers connect directly over iroh (QUIC, hole-punched,
relay-assisted). As long as one other peer is online, activity propagates. There is
no hosted message server — every online peer is a partial delivery service.

---

## Crate layering

Crates form a clean dependency DAG (arrows point to dependencies). Nothing below
ever depends on anything above it.

```
                              app  (Dioxus desktop GUI)
                               │
              ┌────────────────┼────────────────┐
              ▼                ▼                 ▼
           runner ─────────► engine          media-cpal
        (async shell)    (sans-io core)      (cpal devices)
          │   │   │         │  │  │  │            │
          │   │   │         │  │  │  │            ▼
          │   │   │         │  │  │  │         media-io ──┐ (Opus codec + device seam)
          │   ▼   ▼         ▼  ▼  ▼  ▼                    │
          │ transport    relay store media-keys           │
          │   │   │        │    │     │  │                │
          │   ▼   │        ▼    │     │  ▼                │
          │ attestation   crypto│    media-sframe         │
          │   │   │        │    │     │  │                │
          ▼   ▼   ▼        ▼    ▼     ▼  ▼                │
        identity        ordering   media-core ◄───────────┘
              │                         │
              └────────► core-types ◄───┘  (pure domain types; no heavy deps)
```

| Layer | Crates | Role |
|-------|--------|------|
| Foundation | `core-types`, `ordering`, `media-io` | Pure types & algorithms, no I/O |
| Identity & crypto | `identity`, `crypto`, `attestation`, `media-sframe`, `media-keys` | Keys, MLS, SFrame, the MLS→SFrame bridge |
| State & transport | `store`, `relay`, `transport`, `media-core` | Persistence, store-and-forward, network, media engine |
| Cores | `engine`, `media-cpal` | The sans-io message core; the real audio devices |
| Shell | `runner` | Async glue: owns the engine, drives transport, schedules timers |
| UI | `app` | Thin Dioxus GUI over the runner handle |

**The sans-io discipline.** `engine` and `media-core` are *pure*: no sockets, no
clock, no randomness, no async. Time enters only as a caller-supplied `now_ms`. They
consume opaque inbound bytes and emit opaque outbound bytes + events + timer
requests. All the impure work (sockets, disk, the wall clock, codecs, devices) lives
in `runner` / `transport` / `media-cpal`. This is what makes the cores deterministically
testable offline.

---

## How a text message flows, end to end

1. **App → runner.** The user types and the GUI builds a `Content::Post` and calls `RunnerHandle::send_op`.
2. **Runner → engine.** The runner forwards it to `Engine::send_op`, which validates it
   (`Content::validate`), wraps it
   in an `AppPayload::Chat`, encrypts the bytes to the channel's MLS group (`crypto`),
   appends it to the durable log (`store`), local-echoes it, and returns an
   `EngineStep` whose ordered `effects` hold an `Effect::Broadcast` with the ciphertext.
3. **Runner → transport.** The runner `drain`s the step and broadcasts each outbound
   frame over the channel's iroh-gossip topic.
4. **Transport → peers.** Online peers receive the gossip frame; offline peers are
   covered by store-and-forward (`relay`) — an online peer buffers the ordered,
   encrypted stream and replays it when the offline peer returns.
5. **Peer engine.** The receiving runner feeds the opaque frame to
   `Engine::handle_inbound`, which decrypts via MLS, orders it by Lamport clock
   (`ordering`), persists it, and emits an `EngineEvent::Message`.
6. **Event → app.** The runner relays the event up the lossless state stream;
   the GUI renders it (markdown + emoji at view time only — the wire stays plain text).

Membership changes (add/remove/self-update) ride the same rail but produce MLS
*Commits*, which must be globally ordered — see the conflict resolver below.

## How a voice frame flows, end to end

1. **Capture → codec.** A 20 ms tick pulls one mic frame (`media-cpal` →
   `AudioSource`), Opus-encodes it (`media-io`) to opaque bytes.
2. **Runner → engine.** The runner calls `Engine::send_media(channel, voice_track,
   bytes, …)`. The engine SFrame-encrypts the whole frame with the channel's
   per-epoch SFrame key (`media-sframe`, keyed by `media-keys` off the MLS exporter),
   fragments if needed (it won't — frames ride whole), and returns `OutboundMedia`
   (recipients + datagram) on the step's `media` lane.
3. **Runner → transport.** The runner dispatches each `OutboundMedia` over the
   **attested** media carrier: one QUIC uni-stream per frame to each recipient
   (`transport::send_media_frame`). The connection was mutually attested at call
   setup (`attestation`), binding the iroh endpoint key to the messaging identity.
4. **Peer transport.** The receiver's media accept-loop reads the whole frame and
   tags it with the **authenticated** sender identity (from the attestation binding).
5. **Peer engine.** `Engine::handle_media_inbound(space, sender, frame, now_ms)`
   checks the SFrame KID against the sender's expected KID (§7.2 binding), decrypts,
   runs the receive policy (voice jitter buffer), and emits
   `EngineEvent::MediaFrame`.
6. **Decode → playback.** The runner Opus-decodes the frame (`media-io`) and pushes
   PCM to the speaker (`media-cpal` → `AudioSink`).

---

## Message plane — design records

### `core-types` — pure domain
The shared vocabulary: `IdentityId` (an account: the hash of its log's inception event), `DeviceId`
(one device of an account), `ChannelId`, `Message`
+ content-addressed `MessageId`, `Content` (text/file), `AppPayload` (the versioned
`Chat | Profile | Presence` app-rail envelope), and the signed `ProfileRecord` +
`AvatarRef`. No heavy deps. Field caps (name/status lengths, avatar/file size limits)
and their validators live here so every crate enforces the same limits.

### `account` + `identity` — accounts, devices, the keystore (identity v2)
`account` is the pure model (docs/identity.md): a KERI-style account log whose roots derive
from a recovery phrase with pre-rotation, root-signed device certificates and revocations
folded into an `AccountState`, and the self-contained `DeviceCredential` every MLS leaf and
media attestation carries. `identity` is the keystore around it: this device's key and the
account root sealed under a DEK, wrapped per unlock factor (password; an OS-keychain
"stay signed in" secret; a passkey PRF, still stubbed). **A passkey is not the messaging
key**: WebAuthn only signs challenges, so it would merely gate the keystore. Also hosts the
real `AttestationSigner` and `sign_profile`/`verify_profile`. A new device gets the account
by LINKING from an existing one (`transport::link`, `runner::link`).

### `crypto` — the OpenMLS wrapper (a space == an MLS group)
The only crate that changes if the group model is ever swapped. Each space is one MLS
group (RFC 9420); the channels inside a space are op streams in that group and cost no
commit (see *Spaces and channels* below). **`crypto` detects commit conflicts; it never hides them
by guessing.** `add_member`/`remove_member`/`self_update` each leave a *pending* commit
(staged, requiring an explicit `merge_pending`); a foreign commit arriving for the same
epoch while one is pending surfaces as `Incoming::Conflict`, not an error. It also
exposes an opaque additive surface for the media bridge (`export_secret`,
`current_epoch`, `own_leaf_index`, …) that leaks no OpenMLS type. The ciphersuite is the
post-quantum `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44` (X-Wing KEM), run with a
hybrid Ed25519 + ML-DSA-44 signature (`harmony-sig`) through harmony's own OpenMLS provider; see
[docs/post-quantum.md](docs/post-quantum.md).

### `relay` — commit-conflict resolver + store-and-forward
Two jobs. (1) **Resolver:** concurrent MLS commits collide (no central orderer), so the
winner is the competing commit whose BLAKE3 hash over its exact wire bytes is
lexicographically smallest — every peer hashes identical bytes and picks the same
winner with no coordinator. The resolver rolls back the *failed commit*, not the user's
*intent* (re-originating is the caller's choice). (2) **Store-and-forward:** every online
peer buffers the ordered encrypted stream and replays it to peers that were offline.
Commits in that buffer also go to disk (the store's `RELAY_COMMITS`) and are re-buffered
at startup, so a commit (an ownership transfer, a deletion, a kick) made while every
other member was offline still reaches them after its author restarts (DEFERRED.md #119).

### `depot` — the optional always-on relay folder (docs/relay.md)
A space may name one WebDAV folder (a Nextcloud share link) in its context. Every member
writes its chat frames there, sealed under a key derived from the topic key, one
append-only run folder per writer, and reads everyone else's; acks drive pruning. The
folder is a dumb mailbox: commit order comes from a server-clock window plus the same
min-hash rule as the resolver (`Engine::apply_depot_frames`), and authority still comes
only from MLS. `harmony-depot` holds the sealing, layout, reader cursors, prune plan and
the WebDAV client; the runner's `depot` service drives it. Joins can go through it too
(docs/relay.md §8): an invite may carry the relay link, the joiner leaves its request in
the invite's own join folder (`harmony_depot::join`), a member admits it through the
usual admission checks after claiming it (`depot_join` service), and the Welcome waits
there with the topic key sealed under the Welcome epoch's exporter.

### `ordering` — Lamport clock
Pure, deterministic causal ordering of the display log by logical clock + `MessageId`
tie-break. No wall-clock time.

### `store` — durable log + persisted MLS state
A `redb`-backed durable, ordered message log plus persisted MLS group state (one row per
OpenMLS storage entry, so a ratchet step rewrites only the entry it changed), relay marks
and buffered commits,
learned-peer address books, and the profile cache. Defines the
`MessageLog`/`GroupStateStore`/`RelayMarkStore`/`SpacePeerStore`/`SpaceTopicStore`/`ProfileStore`
traits; ships a `RedbStore` and an in-memory `MemoryStore` for tests. A `WriteBatch`
runs several writes in ONE redb write transaction, committed durably at its end (atomic
on disk; a failed write rolls the batch back); the engine batches each send/receive/tick
call, so a chat message costs one commit and one fsync, synced before its outbound frame
leaves.

### `transport` — iroh endpoint, gossip, blobs, media carrier
The network. iroh-gossip topics per channel (message rail; each topic is keyed by the
channel's random `TopicKey`, handed to joiners with the Welcome — DEFERRED.md #105), a direct ALPN for
key-exchange/bootstrap, iroh-blobs for content-addressed file/avatar bytes, and the
attested per-frame media carrier (see media plane). The transport endpoint key is a
**separate** Ed25519 key from the messaging `IdentityId`, persisted across restarts so
a connection string survives a restart. `NetMode` (`HARMONY_NET=local|internet`) picks
loopback-only vs. iroh's public relays + discovery; relayed traffic leaks metadata
only (every frame is already ciphertext). Every connection's TLS 1.3 handshake uses the
post-quantum hybrid group X25519MLKEM768 (`pq_tls.rs`), and the gossip message cap is
256 KiB so post-quantum MLS commits fit.

### `engine` — the headless message core (sans-io)
Wires it all together with no I/O. Owns channel lifecycle, message send/receive,
membership commits + conflict finalization, the durable log, profiles, presence, files,
and the media call-keys/lane (below). Produces an `EngineStep` (events plus one ordered list of
`Effect`s: broadcasts, key exchange, profile/file blob operations, media datagrams) that the runner dispatches, and
consumes opaque inbound bytes + `now_ms`. Testable against in-memory fakes.

### `runner` — the async shell
The single owner of the engine (no locks). Drives the transport, schedules timers
(catch-up, presence, expiry sweeps, media playout), manages the connectivity lifecycle
and learned-peer reconnect, and dispatches every `EngineStep` effect in order. Holds **zero
protocol logic** — it is the dumb pump between async I/O and the pure core. Exposes a
`RunnerHandle` (commands in) and two event streams out to the app: a lossless, unbounded
STATE stream (`events()`: chat, membership, sync, profiles, files) and a lossy MEDIA stream
(`media_events()`: speaking, ping, screen and raw media frames; newest-wins per participant,
and a screen sender that overflows is cut back to a keyframe), plus display-only view-models
so the GUI never sees a protocol type. The loop is split into services under
`crates/runner/src/loop_state/` (`membership`, `sync`, `signals`, `call`, `screen`,
`profiles`, `files`), each owning its state.

### `app` — the Dioxus desktop GUI
Thin. Drives the `RunnerHandle`, renders the event stream. A rail of spaces with
unread/call indicators and the selected space's channels under it, message feed (markdown + emoji rendered at view time, wire stays
a post's plain text), member list with presence, profile cards, a settings popup, and
the call controls. Holds no protocol logic and never sees a `ProfileRecord`. What it shows (edits, deletes,
reactions, the custom-emoji set, call lines, unread counts) comes from the pure,
order-independent folds in `harmony-model`. The app keeps one incremental
`SpaceModel` per space and feeds it each op as it lands (`apply`) or is erased
(`erase`); each call recomputes only the post (or the emoji set, or the call state) that
op touches and returns `Delta`s naming what changed, so a render never re-folds the
space. A permutation test checks it against the batch folds over any order of applies
and erases.

### Spaces and channels
A space is one MLS group: one gossip topic, one catch-up stream, one key schedule. Its
channels are folded from logged `Content::Channel` ops (content kind 7), so creating,
renaming or deleting a channel is an ordinary post-sized op, not a commit. `#general`
(`ChannelId::GENERAL`) always exists; any other channel's id is the id of the op that
created it. Only a `Post` names a channel; edits, deletes and reactions follow their
target, while custom emoji and the call stay space-wide. Creating, renaming
or deleting a channel needs the Manage channels permission, which every member's engine
checks before the op is logged (see Roles below); the fold (`harmony_model::fold_channels`)
applies the newest rename and any delete regardless of arrival order. Typing beats
carry the channel, and the app keeps unread and mention watermarks per channel. The
trade-off: every member of a space receives all its channels' traffic, which is fine at
the group sizes MLS commits allow here (DEFERRED.md #108). Private channels (a separate
group scoped to the space), roles and per-channel voice are deferred
(DEFERRED.md #116).

### Signed profiles + avatars
A self-verifying `ProfileRecord` (name/colour/status/avatar-ref, last-writer-wins,
detached hybrid Ed25519 + ML-DSA-44 signature over a canonical encoding) rides the `AppPayload` rail and is cached
durably. **CORE INVARIANT: avatar/file *bytes* never propagate.** Only the record and
its content-addressed `AvatarRef`/`FileRef` (BLAKE3 hash + size + mime) travel; the
bytes move solely via an explicit, on-demand iroh-blobs fetch keyed by hash. The GUI
renders a held avatar from the LOCAL `harmony-file` asset protocol by hash (a webview-only
read of the local blob store, never the network), so the bytes are never re-propagated and
each avatar is decoded once however many feed lines show it.

### Presence
Per-member online/offline, driven by an ephemeral `Signal::State(MemberState)` heartbeat on the
**signal lane** (`crypto/src/signal.rs`: a per-epoch MLS-exporter key, XChaCha20-Poly1305,
signed by the sending device; confidential to the channel, authentic to the sender).
Event-driven (beat on reconnect, on first message, on learning a peer came online) with
a periodic sweep; a staleness timeout flips a quiet member offline. Beats are never
logged and never buffered for catch-up, and since protocol 11 they cost no MLS ratchet
step and no disk write. Since protocol 13 one beat carries the member's whole state:
online, manual status, screen share and protocol version (typing has its own beat), so
a receiver that missed a change converges at the next heartbeat.

### Message auto-deletion
Per-message `lifetime_ms` (author-stamped, `None` = forever). Every peer deletes once
the window elapses; the engine drops already-expired inbound frames, sweeps the durable
log on a throttled tick, and the store migrates pre-feature rows transparently. Not part
of the content-addressed `MessageId`.

### Files
A post's `attachments` carry only `FileRef` metadata; bytes move via the same on-demand blob
fetch as avatars (the CORE INVARIANT, generalized), now over a durable on-disk
`FsStore`. Blob GC is **protect-callback** based: a periodic sweep keeps only the
hashes the engine still references (live message files + cached avatars) and reaps the
rest, so an expired/left-channel file's bytes are reclaimed within ~one GC cycle.

### Markdown + emoji rendering (display-only)
A pure, view-time transform in the app: `render(&str) -> Vec<Block>`, total and
panic-free. No `dangerous_inner_html`; link-scheme allowlist (http/https/mailto only);
raw HTML rendered literally; emoji shortcodes substituted only in text runs. Zero wire
change.

---

## Media plane — design records

### `media-core` — the sans-io media engine (the message plane's `engine` analogue)
Pure: no I/O, no clock, no codec, no real crypto, no network/MLS types. Frames and
routes already-encrypted bytes. Owns MTU-bounded fragmentation/reassembly (a 12-byte LE
header), the voice jitter buffer (drop-old + emit a `Loss` for shell-side PLC), the
"latest complete frame" screen policy, per-call roster/epoch state, and
identical-ciphertext mesh fan-out (SFrame is symmetric within an epoch, so it never
re-encrypts per recipient — that bandwidth win is the point). The SFrame AEAD is
injected behind the `FrameProtector` trait.

### `media-sframe` — real SFrame AEAD (RFC 9605)
The real crypto the `FrameProtector` stood in for: a hand-rolled SFrame over RustCrypto,
validated byte-for-byte against the RFC's Appendix C vectors. All five cipher suites, the
key schedule, header codec, GCM + CTR-HMAC AEAD; constant-time tag compare; key material
zeroized. The send-side **owns the per-`(epoch,kid)` CTR** (starts at 0, post-incremented)
so each `(KID, CTR)` is used once. **Sender↔KID binding:** `unprotect` requires the
header's KID to equal the roster's expected `sender_kid` before any key use, blocking one
member from stamping another's KID.

### `media-keys` — the MLS-exporter → SFrame `base_key` bridge
The only crate that touches both `crypto` (OpenMLS) and `media-sframe` (SFrame); neither
side learns of the other. Derives `base_key = MLS-Exporter("SFrame 1.0 Base Key", …,
AEAD.Nk)` per epoch and implements the RFC 9605 §5.2 KID structure
(`KID = (context << (S+E)) + (sender_index << E) + (epoch mod 2^E)`) from real MLS leaf
indices. Caches one `base_key` per epoch with a reorder-window eviction. **NONCE-SAFETY
(passive half):** refuses to redefine an epoch's `base_key` with different bytes.

### `attestation` — endpoint ↔ identity binding
A pure, sans-io challenge-response that produces an authenticated `EndpointId ↔
(IdentityId, device)` binding, closing the media plane's sender-auth gap (RFC 9605 §7.2): SFrame has
no per-sender auth, the transport authenticates only the iroh *endpoint* key, and that is a
**separate** key from the messaging identity. Mutual handshake (both sides prove and
verify), domain-separated so an attestation can never collide with an MLS-signed message,
and a `VerifiedBindings` store the carrier consults to resolve an authenticated sender.
Bespoke and unaudited.

### `engine` — call-keys + media lane
On every epoch-establishing transition (create/join/commit-finalize/foreign-apply/restart)
the engine derives the epoch `base_key` into an engine-**owned** `SframeProtector`,
recomputes the local + per-peer KIDs from live leaf indices, and drives the per-channel
`media-core` `MediaEngine` into lockstep (epoch, local KID, roster). `send_media` /
`handle_media_inbound` move opaque frames. **NONCE-SAFETY (send-side staleness guard):**
`send_media` refuses to encrypt under a superseded epoch.

### `transport` — the media carrier
A persistent per-peer connection over `MEDIA_ALPN`, **mutually attested on setup**,
carrying one unidirectional QUIC stream per media frame (the MoQ pattern — whole frame per
stream, so no fragmentation). `MediaInbound.sender` is the **authenticated** identity from
the attestation binding, never a self-asserted claim. Per-direction two-connection model
(A dials B to send; B dials A to send). Only raw `[u8;32]`/`[u8;64]` cross between transport
and attestation — never a dalek/iroh key type (they pin different dalek majors).

### `media-io` — Opus codec + device seam
Sans-io, synchronous. Turns PCM (`&[i16]`) ↔ opaque Opus bytes via a stateful `VoiceCodec`
(`OpusVoiceCodec` = real libopus, 48 kHz/mono/VoIP @ 24 kbps, encode/decode/PLC-conceal),
and defines the `AudioSource`/`AudioSink` device seam with deterministic synthetic backends
(`ToneSource`/`RecordingSink`) for offline tests. libopus is the one allowed C dependency
(no production-grade pure-Rust Opus exists; the pure-RustCrypto rule is about *crypto* only).

### `media-cpal` — real audio devices
The impure device half: real default mic/speaker over `cpal`, with resampling for non-48 kHz
hardware and live device-change recovery + device selection. The `cpal::Stream` is `!Send`,
so each source/sink runs the stream on a dedicated `std::thread` and hands the runner only a
`Send` `rtrb` ring end + stop flag; format/downmix/upmix conversion and ring-pumping are
unit-tested headlessly (CI has no audio devices). Implements the runner's `MediaBackend`.

### `media-screen` (`harmony-screen`) — the sender-side screen-share shell
> **Superseded in part (M2):** the encoder is now inter-frame (periodic IDR every `2*fps` frames
> plus P-frames, VideoToolbox on macOS, openh264 elsewhere), capture also runs on Windows (WGC), and
> `media-core` delivers screen frames in order, dropping forward to the next keyframe on a gap. See
> the screen-share bullets in [CLAUDE.md](CLAUDE.md). The M1 description below is kept for history.

The impure SCREEN half (milestone screen-share, M1), the screen analogue of `media-io`+`media-cpal`:
a `ScreenCapture` seam (real macOS `MacScreenCapture` over ScreenCaptureKit — downscaled GPU-side to
≤720p BGRA — plus a deterministic `SyntheticScreenCapture` test pattern for offline tests), an
ALL-INTRA H.264 encoder (`openh264`, every frame a forced IDR), and a hand-rolled fragmented-MP4
muxer that turns each frame's Annex-B NALs into ONE self-contained MSE segment (`ftyp+moov+moof+mdat`).
ALL-INTRA + self-contained-per-frame is the load-bearing M1 choice: any single frame both
(re)initializes and decodes, so the existing media-plane "latest complete frame" delivery (newer-seq
wins; reorder/loss harmless) needs NO change, and there is no init-segment-delivery or late-joiner
handshake. Cross-platform except the capture (macOS-only; no `cpal`, so it does not collide with
`media-cpal`'s `alsa` link). Names no MLS/gossip/iroh/SFrame type; raw frames in, opaque fMP4 bytes
out. The receiver decodes nothing in Rust — it renders via `<video>` + Media Source Extensions.

### `runner` — media assembly + capture/playback loop (+ screen-share loop)
Dispatches `EngineStep.media` over the attested carrier, feeds inbound frames back with the
authenticated sender, reconciles per-call media connections with the live MLS roster, and
runs the 20 ms capture→encode→send and receive→decode→playback loops behind an injected
`MediaBackend`. For screen share it runs a parallel `SCREEN_SHARE_FPS` capture→encode→`send_media`
loop behind an injected `ScreenBackend` (`spawn_with_screen`), on the SAME `CALL_SCREEN_TRACK` +
`ensure_media_ready` nonce-safety gate as voice, and translates each inbound screen-track
`MediaFrame` into a runner-emitted `EngineEvent::ScreenFrame` for the GUI (the heavy fMP4 bytes
move once; the engine never interprets them). **NONCE-SAFETY (active half):** on process restart a revived channel resumes
at an MLS epoch under which media may already have been sent. The runner persists the SFrame
send counter per `(channel, epoch, kid)` in blocks of `RESERVE_BLOCK` (1024), writing each block
durably BEFORE using it, and resumes past the reservation on restart, so CTR never repeats under
the unchanged `base_key`. Only when no reservation can be restored does it fall back to gating
the first send on one forced `self_update`. The trigger is process restart, **not** transient
reconnect (reconnect keeps the running CTR — `ConnectivityUp` is deliberately the wrong hook).

---

## Invariants every change must respect

- **NONCE-SAFETY.** A fresh MLS epoch ⇒ fresh exporter secret ⇒ fresh `base_key` ⇒ CTR=0 is
  safe again. The passive half (`media-keys` redefine-guard + engine staleness guard) and the
  active half (durable counter reserve-ahead across restarts, with a forced epoch advance only
  as the fallback) together ensure
  `(key, nonce)` never repeats. GCM nonce reuse is catastrophic for authenticity.
- **§7.2 sender↔KID binding.** A media frame's SFrame KID must match the KID expected for its
  authenticated sender. The transport's attestation is the anchor that makes the sender
  authentic; the engine's `unprotect` enforces the match.
- **Two-plane separation.** `media-core` names no MLS/gossip/store/iroh type; `media-sframe`
  names no OpenMLS type; `crypto` names no SFrame type. The only bridge is `media-keys`.
- **Avatar/file bytes never propagate.** Only content-addressed refs travel; bytes move solely
  via explicit on-demand blob fetch, which streams them into the local blob store (never
  into app memory), and render from the local `harmony-file` asset protocol (inline
  image/video and avatars) or stream to disk via **Save…** (other file types). The GUI
  tracks only which hashes are held locally (`has_file`), never the bytes.
- **`crypto` surfaces commit conflicts; it never guesses an order.** `relay` resolves them
  deterministically by hash.
- **Sans-io cores stay pure.** No I/O, clock, or randomness in `engine`/`media-core`/the pure
  media crates; time enters only as `now_ms`.
