# CLAUDE.md — house rules for harmony-chat

You are working on **harmony-chat**: a peer-to-peer, end-to-end-encrypted,
serverless group chat written in Rust. Read this before making changes.

## What this is
- No hosted server. Peers connect directly (iroh). As long as one other peer is
  online, activity propagates.
- Public channels everyone can join. **A channel == an MLS group (RFC 9420)**,
  via OpenMLS.
- Offline delivery is store-and-forward: online peers buffer and later replay
  the ordered, encrypted stream to peers that were offline.

## Crate map (who owns what — keep these boundaries)
- `core-types`  — pure domain types (message/channel/identity/time). NO heavy deps.
- `identity`    — long-term Ed25519 keys + passkey-gated keystore unlock.
- `crypto`      — OpenMLS wrapper. The ONLY crate that changes if we swap the
                  channel model (e.g. to Signal Sender Keys).
- `ordering`    — Lamport clock & causal order. Pure, deterministic, well-tested.
- `transport`   — iroh endpoint, iroh-gossip channels, iroh-blobs files.
- `relay`       — store-and-forward (every online peer = partial Delivery Service).
- `store`       — durable, ordered message log + persisted MLS state (redb/sqlite).
- `engine`      — headless client core that wires it all together.
- `app`         — egui/eframe UI. Thin: it drives `engine`, holds no protocol logic.
- `xtask`       — dev task runner.

## The three things this design gets wrong if you're not careful
1. **MLS needs a single agreed Commit order; we have no central orderer.**
   Concurrent Commits WILL collide. `crypto` must surface
   `CryptoError::CommitConflict`; `relay` + `ordering` resolve it
   (propose-and-commit, deterministic tie-break, re-apply losers). Never hide a
   conflict by guessing.
2. **A passkey is NOT the messaging key.** WebAuthn credentials only sign
   challenges; they can't do key agreement. The passkey unlocks a locally-stored
   long-term Ed25519 key. The app is its own Relying Party.
3. **Store-and-forward replays an ORDERED stream, not one blob.** An offline
   peer missed group-state changes too and needs them in causal order to decrypt
   what follows.

## Coding standards
- No `unwrap()` / `expect()` / `panic!` in non-test code. Return typed errors
  (`thiserror`) and bubble with `?`.
- `ordering`, `relay`, and the `crypto` conflict path MUST have deterministic
  unit tests that run with no network and no real crypto. Add a test with every
  behavior change.
- Keep `engine` headless and testable against in-memory fakes of the
  `Transport` / `MessageLog` traits.
- Keep heavy deps (iroh, OpenMLS, webauthn) OUT of `core-types`.
- Run before every commit: `cargo fmt`, `cargo clippy --workspace -- -D warnings`,
  `cargo test --workspace`.

## Dependency policy
- Add the fast-moving crates with `cargo add` so versions are real, not guessed.
- **Pin iroh / iroh-gossip / iroh-blobs to EXACT versions** — it's at 1.0-rc and
  the API is still moving (note `NodeId` -> `EndpointId`).
- This is an application: **commit `Cargo.lock`.**

## Scope discipline
Build the spec in order: identity+unlock -> one MLS channel end-to-end between
two online peers -> persistence -> store-and-forward for offline peers ->
multiple channels -> UI polish. Do not start voice/video/file/emoji features
until text channels are correct. Flag, don't silently work around, anything that
touches the three hard problems above.
