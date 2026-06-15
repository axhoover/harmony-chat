# harmony-chat

A peer-to-peer, end-to-end-encrypted group chat in Rust — **no hosted server**.
Peers connect directly; as long as one other peer is online, messages propagate.

> ⚠️ **Status: early scaffold / experimental.** Not feature-complete, not
> audited, not safe to rely on for anything sensitive yet. Crate stubs compile;
> the protocol is not implemented.

## What it is

- **Serverless.** Direct peer-to-peer connections over [iroh](https://www.iroh.computer/)
  (QUIC, hole-punching, relay-assisted fallback). No central message server.
- **Group end-to-end encryption.** Each public channel is an
  [MLS](https://www.rfc-editor.org/rfc/rfc9420.html) group (RFC 9420) via
  [OpenMLS](https://github.com/openmls/openmls) — forward secrecy and
  post-compromise security for everyone in the channel.
- **Public channels.** Everyone can join any channel; no separate servers.
- **Offline delivery.** If A messages a channel while B is offline, online peers
  buffer the encrypted, ordered stream and replay it to B when B returns.
- **Identity via passkey.** A platform passkey (Touch ID / Windows Hello) unlocks
  a locally-stored long-term key — the app is its own Relying Party.

## Design notes (the interesting parts)

Three deliberate, non-obvious choices:

1. **MLS, not raw Signal, for channels.** The Signal protocol is pairwise; MLS is
   built for groups. The trade-off: MLS assumes all members apply group changes
   ("Commits") in the same order, and a serverless network has no central
   orderer — so concurrent Commits must be detected and resolved. That conflict
   resolution is the core engineering challenge here.
2. **The passkey unlocks the identity; it isn't the identity.** WebAuthn
   credentials can only sign challenges, not perform key agreement, so the actual
   messaging key is a long-term Ed25519 keypair the passkey gates access to.
3. **Store-and-forward replays an *ordered* stream.** An offline peer also missed
   group-state changes, so catching up means replaying causally-ordered frames,
   not forwarding a single ciphertext. Ordering uses logical (Lamport) clocks,
   not wall-clock time.

## Architecture

A Cargo workspace of small, independently-testable crates:

| Crate        | Responsibility                                             |
|--------------|------------------------------------------------------------|
| `core-types` | Pure domain types (message, channel, identity, time)       |
| `identity`   | Long-term keys + passkey-gated keystore unlock             |
| `crypto`     | OpenMLS wrapper (group lifecycle, encrypt/decrypt)         |
| `ordering`   | Lamport clock & causal ordering (pure, well-tested)        |
| `transport`  | iroh endpoint, gossip channels, blob transfer             |
| `relay`      | Store-and-forward for offline peers                        |
| `store`      | Durable, ordered message log + persisted MLS state         |
| `engine`     | Headless client core wiring everything together           |
| `app`        | Desktop UI (egui) — Discord-like message feed              |

## Tech stack

- Networking: [iroh](https://www.iroh.computer/), `iroh-gossip`, `iroh-blobs`
- Group crypto: [OpenMLS](https://github.com/openmls/openmls) (RFC 9420)
- Passkeys: [`webauthn-rs`](https://github.com/kanidm/webauthn-rs) / [`passkey-rs`](https://github.com/1Password/passkey-rs)
- Storage: `redb` or `rusqlite`
- UI: [`egui`/`eframe`](https://github.com/emilk/egui)

## Getting started

```bash
git clone https://github.com/axhoover/harmony-chat
cd harmony-chat
cargo build            # resolves & fetches dependencies on first run
cargo test --workspace
cargo run -p harmony-app   # boots the (headless) engine; UI is TODO
```

Dev loop: `cargo fmt`, `cargo clippy --workspace -- -D warnings`, `cargo test`.

## Roadmap

Text channels first, correctly, before anything below:

- [ ] Passkey unlock + long-term identity
- [ ] One MLS channel end-to-end between two online peers
- [ ] Persistence + causal ordering of the message log
- [ ] Store-and-forward for offline peers
- [ ] Multiple public channels
- [ ] Discord-like UI: usernames, per-user colors, channel list
- [ ] Markdown formatting + emoji
- [ ] File messages (images / video) via iroh-blobs
- [ ] Profile pictures + user-uploaded custom emoji
- [ ] Voice chat / screen share (not propagated; likely WebRTC/Jitsi-style)

## Security

Experimental and unaudited. The MLS commit-ordering and store-and-forward layers
are exactly where subtle security bugs live; treat all guarantees as
unverified until reviewed.

## License

Dual-licensed under MIT or Apache-2.0, at your option.
