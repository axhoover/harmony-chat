# harmony-chat

A peer-to-peer, end-to-end-encrypted group chat in Rust — **no hosted server**.
Peers connect directly; as long as one other peer is online, messages propagate.

> ⚠️ **Status: working prototype, unaudited.** Text channels, signed profiles +
> avatars, file attachments, per-member presence, and two-party voice calls all
> function end to end. The crypto (MLS envelope, conflict resolver, relay framing,
> SFrame media keying, endpoint↔identity attestation) is bespoke and **has had no
> adversarial review** — not safe to rely on for anything sensitive. See
> [DEFERRED.md](DEFERRED.md) for the known gaps.

## What it is

- **Serverless.** Direct peer-to-peer connections over [iroh](https://www.iroh.computer/)
  (QUIC, hole-punching, relay-assisted fallback). No central message server; every
  online peer is a partial delivery service.
- **Group end-to-end encryption.** Each public channel is an
  [MLS](https://www.rfc-editor.org/rfc/rfc9420.html) group (RFC 9420) via
  [OpenMLS](https://github.com/openmls/openmls) — forward secrecy and
  post-compromise security for everyone in the channel.
- **Offline delivery.** If A messages a channel while B is offline, online peers
  buffer the encrypted, ordered stream and replay it to B when B returns.
- **Password-protected identity (passkey planned).** A password (Argon2id) unlocks
  a locally-stored long-term key. Passkey unlock via the WebAuthn PRF extension is
  designed but not wired yet (DEFERRED.md #10).
- **Real-time voice.** Two-party voice calls ride a separate media plane: Opus over
  SFrame (RFC 9605) over attested QUIC streams, keyed from the channel's MLS group.

## Design notes (the interesting parts)

Three deliberate, non-obvious choices:

1. **MLS, not raw Signal, for channels.** The Signal protocol is pairwise; MLS is
   built for groups. The trade-off: MLS assumes all members apply group changes
   ("Commits") in the same order, and a serverless network has no central
   orderer — so concurrent Commits must be detected and resolved. That conflict
   resolution is the core engineering challenge here (`crypto` detects, `relay`
   resolves by a coordinator-free hash tie-break).
2. **The passkey unlocks the identity; it isn't the identity.** WebAuthn
   credentials can only sign challenges, not perform key agreement, so the actual
   messaging key is a long-term Ed25519 keypair the passkey gates access to.
3. **Two planes, not one.** Real-time media has the opposite requirements to chat
   (drop-don't-wait vs. never-lose-never-reorder), so voice rides a separate,
   parallel stack with its own crypto (SFrame) and transport (per-frame QUIC
   streams), keyed *from* the MLS group but otherwise independent of it.

## Architecture

A Cargo workspace of small, independently-testable crates, in a clean dependency
DAG (foundation at the bottom; nothing below depends on anything above). For the
full picture — how it all comes together, end-to-end flow traces, and the design
rationale per crate — see **[ARCHITECTURE.md](ARCHITECTURE.md)**.

**Message plane** (chat, membership, profiles, presence, files):

| Crate        | Responsibility                                                  |
|--------------|-----------------------------------------------------------------|
| `core-types` | Pure domain types (message, channel, identity, profile, time)   |
| `identity`   | Long-term Ed25519 keys + passkey-gated keystore unlock          |
| `crypto`     | OpenMLS wrapper; surfaces (never hides) commit conflicts        |
| `ordering`   | Lamport clock & causal ordering (pure, well-tested)             |
| `store`      | Durable, ordered message log + persisted MLS state (redb)       |
| `relay`      | Commit-conflict resolver + store-and-forward for offline peers  |
| `transport`  | iroh endpoint, gossip channels, blob transfer, media carrier    |
| `engine`     | Headless sans-io client core wiring everything together         |
| `runner`     | Async shell: owns the engine, drives transport, schedules timers|

**Media plane** (real-time voice):

| Crate          | Responsibility                                                |
|----------------|---------------------------------------------------------------|
| `media-core`   | Sans-io media engine (framing, jitter buffer, fan-out)        |
| `media-sframe` | Real SFrame AEAD (RFC 9605), validated against the RFC vectors|
| `media-keys`   | Bridges the MLS exporter secret → per-epoch SFrame keys       |
| `attestation`  | Authenticated endpoint↔identity binding (RFC 9605 §7.2)       |
| `media-io`     | Opus voice codec + the audio device seam                      |
| `media-cpal`   | Real `cpal` microphone/speaker backend                        |

**Shell:** `app` — the Dioxus desktop GUI (thin; drives the runner handle).

### How it comes together

Two parallel stacks sharing only identity. The **message plane** flows
`app → runner → engine` (encrypt to MLS, order, persist) `→ transport`
(gossip) `→ peer engine` (decrypt, order, persist) `→ event → app`; offline
peers are covered by `relay` store-and-forward. The **media plane** flows
`mic → media-io` (Opus) `→ engine.send_media` (SFrame, keyed via `media-keys`)
`→ transport` (attested per-frame QUIC stream) `→ peer engine.handle_media_inbound`
(verify §7.2 binding, decrypt) `→ media-io` (Opus decode) `→ speaker`. The cores
(`engine`, `media-core`) are **sans-io**: no sockets, clock, or randomness — time
enters only as a caller-supplied `now_ms` — which is what makes them
deterministically testable offline. See [ARCHITECTURE.md](ARCHITECTURE.md).

## Tech stack

- Networking: [iroh](https://www.iroh.computer/), `iroh-gossip`, `iroh-blobs` (pinned exact; 1.0-rc)
- Group crypto: [OpenMLS](https://github.com/openmls/openmls) (RFC 9420)
- Media crypto: hand-rolled SFrame (RFC 9605) over RustCrypto
- Voice: [`opus`](https://crates.io/crates/opus) (libopus) + [`cpal`](https://crates.io/crates/cpal)
- Passkeys: [`webauthn-rs`](https://github.com/kanidm/webauthn-rs) / [`passkey-rs`](https://github.com/1Password/passkey-rs)
- Storage: [`redb`](https://github.com/cberner/redb)
- UI: [Dioxus](https://dioxuslabs.com/) (`dioxus-desktop`)

## Getting started

```bash
git clone https://github.com/axhoover/harmony-chat
cd harmony-chat
cargo build              # resolves & fetches dependencies on first run
cargo test --workspace
cargo run -p harmony-app # launches the desktop GUI
```

Dev loop (run before every commit): `cargo fmt`, `cargo clippy --workspace -- -D
warnings`, `cargo test --workspace`, `cargo deny check advisories bans sources
licenses`.

Releases are built and published by CI when the workspace version changes on `main`, and
installed apps update themselves from them (unsigned builds, approved once on first launch); see
[docs/releasing.md](docs/releasing.md).

To try a two-peer call on one machine, run two instances with separate data dirs in
`internet` mode — see the bring-up checklist in [CLAUDE.md](CLAUDE.md).

## Roadmap

**Done:** passkey-gated identity · one MLS channel between online peers · persistence +
causal ordering · store-and-forward for offline peers · multiple public channels ·
Discord-like Dioxus UI · markdown + emoji rendering · file/image/video attachments ·
signed profiles + avatars · per-member presence · invite links · per-message
auto-deletion · two-party voice calls.

**Deferred (see [DEFERRED.md](DEFERRED.md)):** multi-commit partition healing ·
key rotation / device management · offline key-package directory · group-call audio
mixing · screen share · acoustic echo cancellation · custom emoji picker · a full
security audit.

## Security

Experimental and unaudited. The MLS commit-ordering, store-and-forward, and bespoke
media-keying layers are exactly where subtle security bugs live; treat all guarantees
as unverified until reviewed. See [DEFERRED.md](DEFERRED.md) §"Security / correctness",
and [docs/trust-model.md](docs/trust-model.md) for the trust model and open findings.

## System documentation

[docs/](docs/README.md) holds the system overview, protocol sequence diagrams, key
inventory, and trust model.

## License

Dual-licensed under MIT or Apache-2.0, at your option.
