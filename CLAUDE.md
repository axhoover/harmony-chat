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
- `relay`       — commit-conflict RESOLVER (milestone 1, done) + store-and-forward
                  (milestone 2; every online peer = partial Delivery Service).
- `store`       — durable, ordered message log + persisted MLS state (redb/sqlite).
- `engine`      — headless client core that wires it all together.
- `app`         — egui/eframe UI. Thin: it drives `engine`, holds no protocol logic.
- `xtask`       — dev task runner.

## The three things this design gets wrong if you're not careful
1. **MLS needs a single agreed Commit order; we have no central orderer.**
   Concurrent Commits WILL collide. `crypto` surfaces the collision (NEVER hides
   it by guessing); `relay` resolves it. See "Commit-conflict resolver" below for
   how the resolver is built and what it deliberately does NOT do yet.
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

## Markdown + emoji rendering (`harmony-app`, DISPLAY-ONLY)
A pure VIEW-TIME feature. **Zero protocol change:** messages stay on the wire as
plain `Content::Text`; we reinterpret that text only when rendering.
- `crates/app/src/render/markdown.rs` is the PURE, unit-tested transform:
  `render(&str) -> Vec<Block>` (an `Inline`/`Block` model). Total and panic-free —
  no I/O, no Dioxus, no `Result`. Worst case degrades to a single text node.
- `crates/app/src/render/mod.rs` is the THIN Dioxus mapping: model -> TYPED rsx
  elements. It builds elements only.
- Deps (EXACT pins, in `harmony-app`): `pulldown-cmark =0.13.3`
  (`default-features = false`), `emojis =0.8.2`, `open =5.3.5`.
- **Safety invariants (enforced in `markdown.rs`, so the view stays dumb):**
  - NO `dangerous_inner_html`, NEVER generate an HTML string.
  - Link scheme ALLOWLIST: only `http` / `https` / `mailto` become clickable
    `Inline::Link`; any other scheme (`javascript:`, `data:`, `file:`, …) is
    dropped to plain text. Links render as click-handled `span`s (not `<a href>`)
    that open in the SYSTEM browser via `open::that` — the webview never navigates.
  - Raw HTML renders as LITERAL characters; never interpreted.
  - Images: alt text only, NO fetch, no image node.
  - Emoji `:shortcode:` substitution happens ONLY in text runs, never inside inline
    code or code blocks.
- **Links display shortened, target full.** A bare `http(s)://…` url in prose is
  auto-linkified (at a word boundary, never inside code or an existing link); any
  link whose visible text IS its url (autolink / `[url](url)`) displays as `host/…`
  but still opens the full url (shown on hover via `title`). Custom `[label](url)`
  text is left untouched.
- Headings render as BOLD inline text (no large block heading) to protect chat
  layout. Soft line breaks render as real newlines (chat preserves Shift+Enter
  newlines; the composer is a `textarea` where Enter sends, Shift+Enter inserts a
  newline). Tables / tasklists / footnotes are OUT of scope (see DEFERRED.md).

## Commit-conflict resolver (`harmony-relay`, milestone 1)
Only COMMITS conflict (add_member / remove_member / self_update each advance the
MLS epoch, which must be one linear chain). Application/chat messages do NOT
conflict — `harmony-store` orders them for display by logical clock + MessageId;
that is not the resolver's concern.

- **`crypto` detects, `relay` resolves.** `add_member` / `remove_member` /
  `self_update` all leave a PENDING commit (return the bytes; require an explicit
  `merge_pending()`); `has_pending_commit()` / `discard_pending_commit()` expose
  and roll back that staged commit. When `process_incoming` sees a foreign commit
  for the same epoch while a local commit is pending, it returns
  `Incoming::Conflict { foreign_commit }` (the foreign wire bytes) — NOT an error.
  `CryptoError::CommitConflict` is reserved for a stale / wrong-epoch commit with
  nothing pending.
- **Tie-break (coordinator-free).** Winner = the competing commit whose BLAKE3
  hash over its exact tls-serialized wire bytes is lexicographically smallest.
  Every peer hashes identical bytes, so every peer picks the same winner with no
  coordinator and no favored member. `relay::winner` is pure and crypto-free;
  `relay::resolve_epoch` orchestrates it over `crypto`'s primitives.
- **Rollback ≠ intent.** The resolver rolls back the failed COMMIT, not the
  user's INTENT. A loser (`Outcome::LocalLost`) discards its commit and applies
  the winner; RE-originating the intent on the new epoch is the CALLER's choice.
  The resolver never auto-retries.
- **Finalization timing is out of scope.** `resolve_epoch` is an explicit call;
  WHEN a peer has seen all competitors (settle window / timers) is engine/transport
  policy, milestone 2.

### Threat model (resolver)
- Injection / forged frames: IGNORED — MLS authentication rejects them inside
  `crypto` before they reach `relay`.
- Suppression / malicious reordering by a relaying peer: OUT of the current threat
  model. A withholding peer only costs liveness (it cannot force convergence on a
  divergent state); covered later, if ever.

### Threat model (transport / iroh network relays)
NOTE: "iroh relays" here are NETWORK relays (hole-punch / fallback relay servers),
a different thing from the `harmony-relay` crate above (a commit resolver +
store-and-forward).
- iroh network relays are NO LONGER hard-disabled in the app. `transport` now has
  two presets (`NetMode`, selected by `HARMONY_NET=local|internet`, default
  `internet`): `Local` keeps `RelayMode::Disabled` (loopback-only, zero internet);
  `Internet` enables iroh's default public (n0) relays plus mDNS + DNS/pkarr
  discovery. So in the default mode some peers' traffic may transit n0's relay
  servers when a direct path can't be punched.
- This costs METADATA only, never confidentiality: every frame is already MLS
  ciphertext before it reaches `transport` (the same opaque-bytes boundary as
  before). A relay sees endpoint ids, sizes, and timing — not plaintext, and not
  the messaging identity (the iroh endpoint key is a transport key, distinct from
  the MLS credential). A self-hosted or pinned relay set, and onion-style metadata
  hardening, are later work; for now this is an accepted, documented exposure.

### Deferred boundary (documented, NOT handled — do not "fix" silently)
A competing commit for epoch E that arrives AFTER this peer finalized E (it is
already at E+1) is treated as stale (wrong-epoch `CommitConflict`) and dropped.
Correct for a single concurrent conflict. The case where that late arrival had a
LOWER hash — and would have won had we waited — is the multi-commit /
partition-healing scenario this milestone explicitly does NOT solve.
