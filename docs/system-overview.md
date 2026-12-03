# System overview

What harmony-chat is made of, how the pieces depend on each other, what runs where at
runtime, and what each device keeps on disk. For the per-crate design rationale see
[ARCHITECTURE.md](../ARCHITECTURE.md); for the protocols see [protocol-flows.md](protocol-flows.md).
Notation is defined in [the docs index](README.md#notation).

## 1. System context

harmony-chat has no server of its own. Each user runs the desktop app, and the apps talk
to each other directly over [iroh](https://www.iroh.computer/) (QUIC with hole punching).
The only third-party infrastructure involved is what iroh uses in `HARMONY_NET=internet`
mode (the default): n0's public relay servers, used when a direct path cannot be punched,
and DNS/pkarr address lookup, used to find a peer by its `EndpointId`.

```mermaid
flowchart LR
    subgraph DeviceA["User A's device"]
        A["harmony app<br/>(Dioxus desktop)"]
    end
    subgraph DeviceB["User B's device"]
        B["harmony app"]
    end
    subgraph DeviceC["User C's device"]
        C["harmony app"]
    end
    subgraph N0["Third-party infra (internet mode only)"]
        R["iroh relay servers<br/>(n0 public relays)"]
        D["DNS / pkarr<br/>address lookup"]
    end
    A <-->|"QUIC: gossip, direct, blobs,<br/>profile, media"| B
    B <--> C
    A <--> C
    A -. "fallback path when<br/>hole punching fails" .-> R
    R -.-> B
    A -. "publish / resolve<br/>EndpointId → address" .-> D
    A <-->|"mDNS (same LAN)"| B
```

The relays and the lookup service see metadata (endpoint ids, IP addresses, sizes, timing)
but never plaintext: every channel frame is MLS ciphertext and every media frame is SFrame
ciphertext before it reaches the transport (see [trust-model.md](trust-model.md#3-actors-and-what-each-is-trusted-for)).
`HARMONY_NET=local` binds loopback only, with relays and discovery disabled
(`crates/transport/src/iroh.rs`, `IrohTransport::spawn_with_blobs`).

## 2. The two planes

The system is two parallel stacks that share one identity and nothing else.

| | Message plane | Media plane |
|---|---|---|
| Carries | chat, reactions, replies, files (as references), profiles, presence, status, version beats, membership changes | voice (Opus) and screen share (H.264 in fragmented MP4) |
| Requirement | never lose, never reorder, deliver to offline peers later | latency first, drop rather than wait |
| Encryption | MLS ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) application messages | SFrame ([RFC 9605](https://www.rfc-editor.org/rfc/rfc9605)), keyed from the MLS exporter |
| Transport | iroh-gossip topic per channel, plus direct QUIC streams for key exchange and catch-up | one long-lived, attested QUIC connection per peer pair and direction, one uni-stream per frame |
| Sender authentication | MLS signature per message | the attested connection, plus the SFrame KID check |
| Sans-io core | `engine` | `media-core` |

The only crate that touches both MLS and SFrame is `media-keys`, which derives the SFrame
`base_key` from the MLS exporter secret.

## 3. Crate dependency graph

This graph is generated from the `[dependencies]` sections of each `Cargo.toml` (dev-dependencies
excluded). An arrow `X --> Y` means "X depends on Y".

```mermaid
flowchart TD
    app["app<br/>(Dioxus GUI)"]
    runner["runner<br/>(async shell)"]
    engine["engine<br/>(sans-io message core)"]
    transport["transport<br/>(iroh, gossip, blobs, media carrier)"]
    mediacpal["media-cpal<br/>(real audio devices)"]
    screen["screen<br/>(capture + H.264 + fMP4)"]
    mediaio["media-io<br/>(Opus + PCM mix)"]
    relay["relay<br/>(conflict resolver + store-and-forward)"]
    store["store<br/>(redb log + MLS snapshots)"]
    crypto["crypto<br/>(OpenMLS wrapper)"]
    identity["identity<br/>(keystore + signers)"]
    attestation["attestation<br/>(endpoint ↔ identity proof)"]
    mediakeys["media-keys<br/>(MLS exporter → SFrame)"]
    mediasframe["media-sframe<br/>(RFC 9605 AEAD)"]
    mediacore["media-core<br/>(sans-io media engine)"]
    ordering["ordering<br/>(Lamport clock)"]
    coretypes["core-types<br/>(pure domain types)"]

    app --> runner
    app --> engine
    app --> transport
    app --> identity
    app --> store
    app --> mediacpal
    app --> screen
    app --> coretypes

    runner --> engine
    runner --> transport
    runner --> store
    runner --> mediaio
    runner --> screen
    runner --> coretypes

    mediacpal --> runner
    mediacpal --> mediaio

    engine --> crypto
    engine --> relay
    engine --> store
    engine --> identity
    engine --> ordering
    engine --> mediacore
    engine --> mediakeys
    engine --> mediasframe
    engine --> coretypes

    transport --> attestation
    transport --> coretypes

    relay --> crypto
    relay --> store
    relay --> coretypes

    identity --> attestation
    identity --> coretypes

    mediakeys --> crypto
    mediakeys --> mediasframe
    mediakeys --> mediacore

    mediasframe --> mediacore
    mediacore --> coretypes
    crypto --> coretypes
    store --> coretypes
    attestation --> coretypes
```

Points worth noticing, because they differ from the hand-drawn diagram in
[ARCHITECTURE.md](../ARCHITECTURE.md#crate-layering):

- `media-cpal` depends on `runner` (it implements the runner's `MediaBackend` trait),
  not the other way round. The app wires the two together.
- `runner` does not depend on `identity` or `attestation`. The app builds the
  attestation signer from the unlocked keystore and hands it to `transport` as a trait
  object (`crates/app/src/main.rs`, `IrohTransport::spawn_with_blobs`).
- `ordering` has no dependencies at all, and only `engine` uses it.
- `relay` depends on `crypto` (its resolver drives `crypto`'s opaque-bytes primitives)
  and on `store` (to persist catch-up marks).
- `screen` and `media-io` depend on no other harmony crate.

### Third-party crates that carry security weight

| Crate (pinned version) | Used by | For |
|---|---|---|
| `openmls =0.9.2`, `openmls_rust_crypto =0.6.0`, `openmls_basic_credential =0.6.0` (feature `draft-ietf-mls-pq-ciphersuites`) | `crypto`, `media-keys` | MLS groups, post-quantum hybrid ciphersuite `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519` (see [post-quantum.md](post-quantum.md)) |
| `rustls =0.23.47` (ring) + `ml-kem =0.3.4` | `transport` | the hybrid X25519MLKEM768 TLS 1.3 key exchange on every iroh connection (`crates/transport/src/pq_tls.rs`) |
| `iroh =1.0.0`, `iroh-gossip =0.101.0`, `iroh-blobs =0.103.1` | `transport` | QUIC endpoint, gossip overlay, BLAKE3-verified blob transfer |
| `ed25519-dalek 2.2.0` | `identity`, `attestation`, `transport` | identity, profile, and attestation signatures |
| `argon2`, `chacha20poly1305`, `hkdf` | `identity` | keystore envelope encryption |
| `aes-gcm =0.10.3` (plus RustCrypto HMAC/SHA-2) | `media-sframe` | SFrame AEAD (default suite AES-256-GCM) |
| `redb =4.1.0` | `store` | the local database (not encrypted, see [keys-and-identity.md](keys-and-identity.md#4-data-at-rest)) |
| `opus =0.3.1` (vendored libopus, C) | `media-io` | voice codec |
| `openh264 =0.9.3` (vendored, C) | `screen` | software H.264 encoder |

## 4. Runtime structure

One app process holds one unlocked identity. Inside it:

```mermaid
flowchart TB
    subgraph UI["Dioxus UI (app crate)"]
        GUI["Views + state signals"]
        FA["harmony-file:// and harmony-screen://<br/>custom protocols for the webview"]
    end
    subgraph RunnerTask["Runner: one tokio task, owns the Engine by value"]
        Loop["select! loop:<br/>gossip frames · direct frames · media frames<br/>commands · 1 s tick · internal work"]
        Eng["Engine (sans-io)<br/>crypto · relay · store · ordering · media-core"]
        Loop -->|"inbound bytes + now_ms"| Eng
        Eng -->|"EngineStep:<br/>outbound · key_exchange · effects · events"| Loop
    end
    subgraph Workers["Other threads"]
        Mic["cpal input thread<br/>(rtrb ring)"]
        Spk["cpal output thread<br/>(rtrb ring)"]
        Scr["screen-share worker thread<br/>(capture + encode)"]
    end
    subgraph Net["IrohTransport (tokio tasks)"]
        Router["Router: gossip · harmony/direct/0 · iroh-blobs<br/>harmony/profile/0 · harmony/media/0"]
    end
    GUI -->|"RunnerHandle commands (mpsc + oneshot)"| Loop
    Loop -->|"EngineEvent stream (mpsc)"| GUI
    Loop <--> Router
    Mic --> Loop
    Loop --> Spk
    Scr -->|"bounded channel of fMP4 segments"| Loop
    FA -->|"blob reads by hash"| Router
```

- **One owner, no locks.** A single tokio task owns the `Engine` and runs the `select!` loop
  (`crates/runner/src/lib.rs`, `crates/runner/src/loop_state.rs`). Every `EngineStep` passes
  through one `drain` helper that dispatches its lanes.
- **The engine is sans-io.** It never reads a clock, socket, or RNG; time enters as `now_ms`.
  Its MLS provider is the exception for randomness: `openmls_rust_crypto` generates HPKE and
  path secrets internally.
- **Timers live in the runner.** Defaults (`crates/runner/src/lib.rs`): tick 1 s, catch-up
  retry 400 ms, send-ack timeout 5 s, presence heartbeat 5 min, presence sweep 60 s,
  version beat 30 min, file fetch timeout 20 s. The engine's commit settle window is 30 s
  and its passive settle window 3 s (`crates/engine/src/config.rs`).
- **Audio and screen run off the loop.** `cpal` streams are `!Send`, so each runs on its own
  thread and exchanges PCM with the loop through lock-free rings. Screen capture and encode
  run on a per-share worker thread and send finished segments back over a bounded channel.

## 5. iroh protocols registered on the endpoint

All five share one iroh endpoint (one `EndpointId`) and are registered on one `Router`
(`crates/transport/src/iroh.rs`).

| ALPN | Shape | Carries | Who may connect |
|---|---|---|---|
| `iroh-gossip` | broadcast overlay, one topic per channel, `TopicId = H("harmony-channel-topic:v1\0" ‖ ChannelId)` | live MLS frames and relay control messages, tagged `0x00` / `0x01` | anyone who knows the channel name |
| `harmony/direct/0` | one bidirectional stream per connection, payload ≤ 1 MiB, 1-byte ack | `KxEnvelope { from, artifact }`: KeyPackage, Welcome, CatchUpRequest, CatchUpBatch | anyone |
| `iroh-blobs` | BLAKE3-verified content fetch by hash | file and avatar bytes | anyone who knows a hash |
| `harmony/profile/0` | request = 32-byte `IdentityId`, response = presence byte ‖ signed record | `ProfileRecord` | anyone |
| `harmony/media/0` | long-lived connection, mutual attestation handshake first, then one uni-stream per frame (≤ 1 MiB) | SFrame-protected media frames | anyone can connect, but frames flow only after a successful mutual attestation |

The "who may connect" column is the transport-level answer. What a non-member can actually
learn or cause through each of these is analysed in [trust-model.md](trust-model.md#5-what-each-party-can-do).

## 6. On-disk layout

Everything lives in one data directory: the platform data dir from the `directories` crate,
or `HARMONY_DATA_DIR` if set (`crates/app/src/paths.rs`).

| Path | Contents | Protection at rest |
|---|---|---|
| `keystore.json` | the identity private key, sealed under a random DEK; the DEK wrapped once per unlock factor | XChaCha20-Poly1305 under an Argon2id-derived KEK; file mode `0600` on Unix |
| `endpoint_key` | the iroh transport secret key (32 bytes) | none beyond file mode `0600` on Unix |
| `store.redb` | decrypted message log, MLS group-state snapshots, catch-up marks, SFrame counter reservations, profile cache, learned peer addresses | **none** (plaintext redb file, default permissions) |
| `blobs/` | iroh-blobs `FsStore`: file attachments and avatars you sent or fetched | none |
| `avatars/` | the runner's copy of your own avatar | none |
| `settings.json` | UI settings: theme, per-user volumes, last-read markers, status, audio devices | none |
| `custom.css` | optional user stylesheet | none |

The consequences for confidentiality are discussed in
[keys-and-identity.md](keys-and-identity.md#4-data-at-rest).

## 7. Where the documentation and the code disagree

Found while writing these documents. Each is a documentation bug, not a code bug.

| Document | Says | Code does |
|---|---|---|
| [README.md](../README.md) "Identity via passkey" | a platform passkey unlocks the key | unlock is password-only; `PlatformPrfEvaluator` returns `UnsupportedFactor` (`crates/identity/src/prf.rs`, DEFERRED #10) |
| [ARCHITECTURE.md](../ARCHITECTURE.md) `runner` section and invariants | active nonce safety forces one `self_update` on restart | the default is durable counter reserve-ahead; the forced epoch advance is only the fallback (`crates/runner/src/lib.rs`, `RESERVE_BLOCK`) |
| [ARCHITECTURE.md](../ARCHITECTURE.md) `media-screen` section | screen share is all-intra, "latest complete frame" | screen share is inter-frame with a periodic IDR and in-order delivery (M2) |
| [CLAUDE.md](../CLAUDE.md) compat bullets | `MessageId` is BLAKE3 over `postcard(Content)` | `MessageId = H("harmony-message-id:v1" ‖ author ‖ len(channel) ‖ channel ‖ logical ‖ postcard(content))` (`crates/engine/src/engine.rs`, `message_id`) |
| `crates/transport/src/lib.rs` module docs | "No store-and-forward, no offline buffering, no engine wiring" | the crate is wired; that note predates the relay milestone |

The README and ARCHITECTURE entries are corrected alongside these documents; the CLAUDE.md and `transport` module-doc entries are left for a follow-up.
