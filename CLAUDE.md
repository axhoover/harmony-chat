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
- `engine`      — headless client core that wires it all together (MESSAGE plane).
- `media-core`  — headless real-time MEDIA plane core (voice/screen). Sans-io like
                  `engine`: no I/O, no clock, no codec, no real crypto. SEPARATE from
                  and PARALLEL to the message plane. See "Two-plane model" below.
- `media-sframe`— REAL SFrame (RFC 9605) AEAD over RustCrypto, plus a drop-in
                  `FrameProtector` for `media-core`. The ONLY media-plane crate that
                  does crypto; `media-core` is UNCHANGED. See "Real SFrame" below.
- `media-keys`  — the MLS-exporter -> SFrame `base_key` BRIDGE. The ONLY crate that
                  touches BOTH `crypto` (OpenMLS) and `media-sframe` (SFrame): it
                  derives the per-epoch `base_key` (RFC 9605 §5.2), implements the
                  §5.2 KID structure, and provides a cached `BaseKeyProvider`. No
                  OpenMLS type reaches `media-sframe`; no SFrame label reaches
                  `crypto`. See "MLS-exporter media key bridge" below.
- `attestation` — PURE, sans-io protocol binding a transport `EndpointId` to an
                  `IdentityId` (domain-separated Ed25519 challenge-response). Closes
                  the media plane's sender-auth gap (RFC 9605 §7.2). Names NO
                  transport/iroh/MLS/media type (`EndpointId` is an opaque `[u8;32]`);
                  the real signer lives in `identity`. See "Endpoint↔Identity
                  attestation" below.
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
  `cargo test --workspace`, and `cargo deny check advisories bans sources licenses`
  (the exact set CI runs via `EmbarkStudios/cargo-deny-action`; needs
  `cargo install cargo-deny --locked`). Adding a new dependency can introduce a new
  license/advisory that passes the other three but fails CI — catch it locally.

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

## Two-plane model + the media plane (`harmony-media-core`, milestone `media-core`)
Voice/video calls ride a SECOND plane, separate from and parallel to everything
above. The MESSAGE plane (`engine` + gossip + store-and-forward + MLS) carries chat,
membership, and profiles. The MEDIA plane (`media-core`) carries real-time
voice/screen frames over (eventually) iroh QUIC datagrams. `media-core` is the
message plane's `engine` ANALOGUE and shares its discipline:
- **Sans-io / pure.** No sockets, no codec, no capture, no file access, no async, no
  real clock (time enters ONLY as a caller-supplied `now_ms`), no randomness.
- **No real crypto.** The SFrame AEAD is INJECTED behind the `FrameProtector` trait;
  `media-core` only frames and routes already-encrypted bytes.
- **Touches NEITHER the message plane NOR the network.** It names no MLS / gossip /
  store / iroh type. It consumes opaque inbound datagram bytes + `now_ms` and emits
  opaque outbound datagrams, ready plaintext frames, and timer requests.
- Deps: `harmony-core-types` (reuses `IdentityId` as `PeerId`) + `thiserror` only.
  Lib denies the panic family (`unwrap`/`expect`/`panic`/indexing) and forbids
  `unsafe`. Determinism: all OUTPUT ordering is BTree-ordered (no `HashMap` iteration).

- **Public API (poll-based, quinn/rustls style — as SHIPPED).**
  `MediaEngine<P: FrameProtector>` is GENERIC over the injected protector and takes it
  in `new(local: PeerId, local_kid: Kid, cfg: MediaConfig, protector: P)` (the only
  deviation from the handoff's 3-arg sketch — the protector must be injected). Control
  is fed externally (NO call setup/negotiation here — that rides the message plane
  later): `set_epoch`, `add_peer(peer, kid)` / `remove_peer`, `add_local_track(track,
  kind)` / `remove_local_track`. Send: `send_frame(track, payload, keyframe, now_ms)`.
  Receive: `handle_inbound(sender, datagram, now_ms)` (sender comes from the
  authenticated transport). Time: `handle_timeout(now_ms)` + `poll_timeout() ->
  Option<u64>`. Drain outputs after every call: `poll_outbound() ->
  Option<OutboundMedia { recipients: Vec<PeerId>, datagram }>` and `poll_event() ->
  Option<MediaEvent>` (`Frame { sender, track, frame_seq, keyframe, payload }` |
  `Loss { sender, track, missing_seq }`). `stats() -> MediaStats` exposes silent-drop
  counters (`incomplete_dropped`, `late_dropped`). `Kid(u64)`, `TrackId(u8)`,
  `TrackKind { Voice, Screen }`. Typed errors: `MediaCoreError` (`MalformedDatagram`,
  `Reassembly`, `Fragmentation`, `UnknownTrack`, `UnknownPeer`, `Protect`,
  `RosterEmpty`) and `ProtectError`. ADDITIVE accessors (milestone `engine-media-lane`,
  so a host that OWNS the injected protector can re-key it as the epoch advances):
  `protector(&self) -> &P` / `protector_mut(&mut self) -> &mut P` (the engine does
  `media.protector_mut().provider_mut().insert_epoch(..)`) and `local_kid(&self) -> Kid`
  / `set_local_kid(&mut self, Kid)` (the §5.2 KID changes every epoch). Chosen over a
  concrete `insert_epoch` passthrough, which would force `media-core` to name
  `MlsBaseKeyProvider` and cycle back to `media-keys`.

- **`FrameProtector` seam (the ONLY crypto, injected).** `protect(epoch, kid,
  plaintext) -> Vec<u8>` / `unprotect(epoch, sender_kid, ciphertext) -> Vec<u8>`.
  Order of operations on SEND: `protect` the WHOLE encoded frame -> fragment the
  ciphertext under the MTU -> prepend the header per fragment. Send uses the LOCAL
  kid; receive uses the SENDER's kid (looked up from the roster — `add_peer` carries
  it). The current epoch (not a per-frame value — the header carries none yet) keys
  both directions, so a host must advance every participant's epoch together. The
  test-only `FakeProtector` (behind `#[cfg(test)]` / `feature = "test-util"`) is an
  AEAD-SHAPED stub (XOR keystream + a deterministic tag over `(epoch, kid, plaintext)`)
  — NOT real crypto; it exercises the failure path (wrong epoch/kid -> tag mismatch).

- **Wire format (fixed 12-byte LE header, then one SFrame-ciphertext fragment).**
  `[0]=version 0x01; [1]=track_id; [2]=flags (bit0=keyframe, bit1=frame_end, rest
  reserved=0); [3]=reserved 0; [4..6]=frag_count u16 LE (>=1); [6..8]=frag_index u16
  LE (<frag_count); [8..12]=frame_seq u32 LE (per-(sender,track) monotonic); [12..]=
  payload`. The `sender` is NOT in the header — it comes from the authenticated
  transport. Reassembly keys on `(sender, track_id, frame_seq)`; usable fragment
  payload = `max_datagram_payload - 12`. Decoding never panics / never indexes OOB
  (array destructuring + checked slices); reserved bits are ignored on read.

- **Receive policies.** VOICE (`TrackKind::Voice`) is a jitter buffer: a decrypted
  frame is held until `arrival + voice_target_delay_ms`, then released in `frame_seq`
  order. DROP-OLD: a frame whose playout position has already passed is discarded, not
  released late. A gap that comes due emits `MediaEvent::Loss` (shell-side PLC) and
  playout continues. SCREEN (`TrackKind::Screen`) is "latest complete frame": a
  completed frame is emitted immediately, a newer keyframe supersedes older
  still-incomplete frames, and a fragment for an already-emitted/older frame is
  ignored. BOTH GC in-progress frames older than `incomplete_frame_deadline_ms` on
  `handle_timeout`.

- **Mesh fan-out.** One `send_frame` => the SAME ciphertext fragment to every current
  peer (one `OutboundMedia` per fragment, `recipients` = the whole sorted roster). The
  engine NEVER re-encrypts per recipient — SFrame is symmetric within the epoch, and
  that bandwidth win is the point.

- **Track-kind namespace (a documented simplification).** A `TrackId`'s `TrackKind`
  is call-GLOBAL: `add_local_track` teaches both "I send this track" and "this track
  id is voice/screen on the wire", and inbound frames look up their kind by track id.
  So a peer can only receive a kind it has itself registered. Negotiated per-sender
  track descriptions are DEFERRED (DEFERRED.md); the call agrees a shared layout.

- **Security boundary.** ONLY the whole-frame SFrame AEAD authenticates media. The
  12-byte fragmentation header is NOT end-to-end authenticated, so tampering a
  fragment makes the AEAD fail and the frame drop — header tampering by a relaying
  peer is a LIVENESS attack only, already out of the project threat model
  (suppression/reordering == liveness). The transport (iroh QUIC) encrypts the header
  hop-by-hop on the wire. Real SFrame (RFC 9605) keyed from the MLS exporter secret,
  and the QUIC-datagram transport, are later milestones (DEFERRED.md).

## Real SFrame AEAD (`harmony-media-sframe`, milestone `media-sframe`)
The real crypto the media plane's `FakeProtector` stood in for: a PURE, hand-rolled
SFrame (RFC 9605) over RustCrypto, validated BYTE-FOR-BYTE against the RFC's own
Appendix C test vectors. `media-core` is **UNCHANGED** — this is a pure additive crate
that implements `media-core`'s existing `FrameProtector` trait (which, with `Kid`, was
already `pub`). It is the ONLY media-plane crate that does cryptography.

- **Discipline.** `#![forbid(unsafe_code)]` + the panic-family denies. No network, no
  real clock, NO randomness on the core path (AES-CTR starts at counter 0 and is fully
  deterministic). Key material (`base_key`, derived `sframe_key`/`sframe_salt`) is
  zeroized on drop (`zeroize::Zeroizing`). Deps (EXACT pins, matching the lock): `aes
  =0.8.4`, `ctr =0.9.2`, `aes-gcm =0.10.3` (default-features off, `["aes","alloc"]`),
  `hmac =0.12.1`, `sha2 =0.10.9`, `hkdf =0.12.4`, `subtle =2.6.1`, `zeroize =1.9.0` +
  `harmony-media-core` + `thiserror`. NO OpenMLS / iroh / async here.

- **Cipher suites (all five, RFC §4.5 Table 1).** `CipherSuite` =
  `Aes128CtrHmacSha256Tag{80,64,32}` (0x0001–0x0003), `Aes128GcmSha256Tag128` (0x0004),
  `Aes256GcmSha512Tag128` (0x0005). The suite is a CONSTRUCTION-time constant (all peers
  share it; NOT on the wire — decrypt takes it as a parameter). Protector **default =
  0x0004** (`AES_128_GCM_SHA256_128`). `id()`/`from_id()`/`nh/nka/nk/nn/nt()`.

- **Key schedule (RFC §4.4.2, byte-exact).** `sframe_secret = HKDF-Extract(salt = "",
  IKM = base_key)` (empty salt = `Hkdf::new(None, base_key)`, i.e. `Hash.Nh` zero bytes
  per RFC 5869); then `sframe_key`/`sframe_salt = HKDF-Expand(sframe_secret, "SFrame 1.0
  Secret key "/"... salt " ++ KID_be8 ++ suite_be2, Nk/Nn)`. The labels keep the trailing
  space; KID is the FULL 8-byte big-endian integer (NOT the compact header form); suite
  is 2 bytes BE. Hash is SHA-256 for suites 0x0001–0x0004, SHA-512 for 0x0005.

- **Header codec (RFC §4.3).** Config byte `X|K(3)|Y|C(3)`; a value `0..=7` rides the
  field with its flag clear, else the flag is set, the field holds `byte_len - 1`, and
  the value is appended big-endian (min bytes), KID first then CTR. Panic-free decode
  (checked `.get`, fold-based BE).

- **AEAD.** `nonce = sframe_salt XOR be(CTR, 12)`. AAD = the on-wire header bytes (see
  empty-metadata decision). GCM suites call AES-GCM directly (tag appended). The
  CTR-HMAC synthetic AEAD (RFC §4.5.1) is encrypt-then-MAC: `enc_key=key[..16]`,
  `auth_key=key[16..48]`, `initial_counter = nonce ++ 0x00000000`, ct = AES-128-CTR,
  `tag = trunc(HMAC-SHA256(auth_key, be(len aad,8)‖be(len ct,8)‖be(Nt,8)‖nonce‖aad‖ct),
  Nt)`. Decrypt compares the tag in CONSTANT TIME (`subtle::ConstantTimeEq`) and only
  decrypts after auth (RFC §4.4.4).

- **DECISION — empty metadata / AAD.** The `FrameProtector` path passes empty SFrame
  `metadata`, so the AEAD AAD is EXACTLY the SFrame header bytes. (The low-level
  `sframe_encrypt`/`_decrypt` take a `metadata: &[u8]` so the Appendix C.3 vectors,
  which use non-empty metadata, validate; the protector just always passes `&[]`.)

- **DECISION — CTR ownership (RFC §4.4.1, §7.4).** `SframeProtector` OWNS the send-side
  counter per `(epoch, kid)` behind a `Mutex<BTreeMap>` starting at 0, post-incremented
  each `protect` (lock poisoning → typed `CounterLockPoisoned`, never unwrap). So each
  `(KID, CTR)` is used exactly once and key+nonce never repeat. The RECEIVE side has NO
  CTR state — the CTR comes from the header.

- **DECISION — sender↔KID binding (RFC §7.2 rationale).** SFrame has no per-sender
  authentication; the iroh transport authenticates the sender, which is what makes the
  KID trustworthy. So `unprotect(epoch, sender_kid, ct)` requires the header's KID to
  equal the roster's expected `sender_kid` BEFORE any key use (typed `KidMismatch`).
  This blocks member A from stamping member B's KID.

- **Public API.** Low-level stateless (map 1:1 onto C.2/C.3): `sframe_encrypt(suite,
  base_key, kid, ctr, metadata, pt) -> header‖ct`, `sframe_decrypt(suite, base_key,
  metadata, ct) -> SframeOpen{kid,ctr,plaintext}`, `encode_header`/`decode_header`.
  Injected `BaseKeyProvider::base_key(epoch, kid) -> Option<&[u8]>` (MLS-exporter
  population is DEFERRED) + an `InMemoryBaseKeys` helper. `SframeProtector::new(suite,
  keys)` implements `media-core::FrameProtector`; typed `seal`/`open` expose the
  `SframeError` surface (`ShortInput`, `MalformedHeader`, `UnknownSuite`,
  `MissingBaseKey`, `AuthFailure`, `KidMismatch`, `CounterLockPoisoned`, …), mapped onto
  `ProtectError` for the trait. 12 deterministic offline acceptance tests (C.1 header,
  C.2 AEAD, C.3 SFrame, key schedule, GCM/CTR-HMAC tamper, CTR advance, binding,
  wrong-key, determinism, + a `MediaEngine`-with-`SframeProtector` interop frame).

## MLS-exporter media key bridge (`harmony-media-keys`, milestone `media-keys`)
The bridge that turns an MLS group's key schedule into SFrame media keys (closes the
"`base_key` is injected" gap, DEFERRED.md #45). It is the ONLY crate that touches BOTH
`harmony-crypto` (OpenMLS) and `harmony-media-sframe` (SFrame); each side stays
ignorant of the other. Deps: `harmony-crypto` + `harmony-media-sframe` +
`harmony-media-core` + `zeroize` + `thiserror`. `#![forbid(unsafe_code)]` + the
panic-family denies; no async, no network; secret material is `Zeroizing` end to end.

- **Part A — additive `harmony-crypto` surface (no OpenMLS type crosses out).** New
  `ChannelGroup` methods return OPAQUE values only: `export_secret(label: &[u8],
  context: &[u8], length: usize) -> Result<Zeroizing<Vec<u8>>, CryptoError>`
  (the caller owns the label/context meaning; non-UTF-8 label -> typed error),
  `current_epoch() -> u64`, `own_leaf_index() -> u32`, `leaf_index_of(&IdentityId) ->
  Option<u32>`, `group_size() -> u32`. `crypto` learns NOTHING about SFrame (no SFrame
  label/type there). The private `LeafNodeIndex` helper was renamed `leaf_node_index_of`;
  the public `leaf_index_of` is the `u32` form. Existing crypto tests unchanged + green.

- **PINNED OpenMLS exporter (verified against openmls-0.8.1 source).** The real method is
  `MlsGroup::export_secret<C: OpenMlsCrypto>(&self, crypto: &C, label: &str, context:
  &[u8], key_length: usize) -> Result<Vec<u8>, ExportSecretError>` (RFC 9420 §8.5;
  `src/group/mls_group/exporting.rs`). Note: label is `&str` (we accept `&[u8]` and
  reject non-UTF-8), the FIRST arg is the crypto provider (we pass `self.provider.crypto()`),
  it errors `KeyLengthTooLong` for `length > u16::MAX` and `GroupStateError(UseAfterEviction)`
  if the group is inactive. We wrap the returned `Vec<u8>` in `Zeroizing`.

- **Part B — `harmony-media-keys`.**
  - **Exporter seam (injectable, deterministic tests).** `trait EpochExporter { fn
    export(&self, label: &[u8], context: &[u8], length: usize) ->
    Result<Zeroizing<Vec<u8>>, ExportError>; }`. `MlsEpochExporter<'a>` wraps
    `&ChannelGroup` and forwards to `export_secret` (flattening `CryptoError` to a
    string so no OpenMLS/crypto type leaks). A `#[cfg(test)]` `FakeExporter` returns
    fixed bytes and RECORDS each `(label, context, length)`.
  - **`base_key` derivation (RFC 9605 §5.2).** `derive_base_key(exporter, suite) ->
    Result<Zeroizing<Vec<u8>>, MediaKeysError>` calls `export(b"SFrame 1.0 Base Key",
    b"", suite.nk())`. `SFRAME_BASE_KEY_LABEL` is the ONLY SFrame-specific string in the
    bridge — it lives here, NOT in `crypto`.
  - **§5.2 KID structure (PURE integer codec).** `KID = (context << (S+E)) +
    (sender_index << E) + (epoch mod (1 << E))`, `E` = epoch reorder-window bits (app
    constant), `S` = `s_bits_for(group_size)` = smallest `S` with `group_size <= 2^S`,
    `context` defaults to 0. `s_bits_for`, `encode_kid`, `mls_kid` are FALLIBLE
    (`Result`, NOT the bare integers the handoff sketched) so `BadGroupSize` (size 0)
    and `KidFieldOverflow` (a field wider than its width, or widths > 64 bits) are
    typed errors, never panics — the only panic-free way to satisfy the acceptance
    tests. `decode_kid` is total/infallible and recovers only the low-`E` epoch bits.
    Validated against RFC 9605 Figure 9 golden vectors (E=4,S=6: ep14/idx3->0x3e,
    ep16/idx2/ctx2->0x820, ep17/idx51->0x331, …).
  - **One `base_key` per epoch (per §5.2).** `MlsBaseKeyProvider::new(suite, e_bits)`
    caches `BTreeMap<epoch, Zeroizing<Vec<u8>>>` and implements
    `media-sframe::BaseKeyProvider`. `base_key(epoch, _kid)` looks up by the FULL epoch
    ALONE (`media-core`'s `set_epoch` value); per-sender keying happens downstream in
    `media-sframe::derive_key_salt(KID, base_key)`. Resolving an epoch from a KID's
    low-`E` bits is deliberately NOT done — across a rollover an evicted epoch and its
    replacement share those bits, so a low-bit match could return a wrong-epoch key;
    that needs an on-wire epoch/generation marker (DEFERRED.md #41). A miss is an honest
    `None` (caller treats as `MissingBaseKey`, buffer-or-drop per RFC §4.4.4).
  - **Window eviction (§5.2 reorder window).** `insert_epoch` keeps at most the newest
    `1 << e_bits` epochs AND drops any other cached epoch sharing the new epoch's low-`E`
    bits (the rollover rule). `BTreeMap` keeps it deterministic.

- **NONCE-SAFETY INVARIANT (document + enforce).** `media-sframe`'s encryptor resets CTR
  to 0 per `(epoch, kid)`. That is safe ONLY because each fresh MLS epoch yields a fresh
  exporter secret -> fresh `base_key` -> fresh `sframe_key`, so CTR=0 never recurs under a
  key that already used it (GCM nonce reuse is catastrophic for authenticity — Böck et
  al., WOOT 2016, https://eprint.iacr.org/2016/475). THIS milestone enforces the PASSIVE
  half: `insert_epoch` refuses to redefine an epoch's `base_key` with DIFFERENT bytes
  (`EpochKeyConflict`); an identical re-insert is a no-op `Ok`. The ACTIVE half — forcing
  an MLS epoch advance on any process restart / reconnect / state reload BEFORE sending
  media — is a RUNNER responsibility (DEFERRED.md), NOT implemented here.

- **Errors.** `ExportError { Mls(String) }` (narrow exporter-seam error). `MediaKeysError
  { Export(#[from] ExportError), EpochKeyConflict, BadGroupSize, KidFieldOverflow }`.

- **Tests (10, deterministic + offline; 1-8 & 10 pure, 9 real-OpenMLS).** §5.2 KID golden
  vectors + round-trip; `s_bits_for` + `BadGroupSize`; `KidFieldOverflow`; `derive_base_key`
  inputs (label/empty-context/nk) for GCM-128 (nk=16) and CTR-HMAC (nk=48); insert guard;
  window eviction; `base_key` hit/miss; end-to-end through a REAL `SframeProtector` for two
  synthetic senders (distinct sender_index -> distinct KID -> distinct sframe_key, both
  decrypt, binding rejects a mismatched KID); determinism. TEST 9 (real OpenMLS) builds a
  2-member group, asserts both members derive the SAME `base_key` at a shared epoch, computes
  KIDs from real leaf indices, and round-trips a frame — it mints RANDOM Ed25519 signers (so
  key BYTES vary per run) but every assertion is on a deterministic OUTCOME, so it is a
  normal (non-ignored) test; `openmls` is a TEST-ONLY dev-dependency of `media-keys` (the
  production surface keeps OpenMLS out of the crate).

## Engine-side call-key wiring (`harmony-engine`, milestone `engine-call-keys`)
Wires the MLS key schedule into per-channel SFrame call-key state, ENGINE-SIDE. On
every epoch-establishing transition the engine derives the epoch `base_key` (RFC 9605
§5.2) into an engine-OWNED `SframeProtector` and recomputes the local KID + per-peer
expected-KID map from live leaf indices. **NO media frames move yet** — this is the
"keys are ready, carrier not yet built" end state. The runner is UNCHANGED; the
runner<->engine boundary is untouched. The engine now depends on `harmony-media-keys`
+ `harmony-media-sframe` (it already depended on `harmony-crypto`); NO OpenMLS type
crosses the engine's public surface (Part A already guarantees this via opaque bytes),
and the only NEW public surface is two `EngineConfig` fields.

- **Per-channel call-key state (`CallKeys`, a field on the private `ActiveChannel`).**
  Holds `suite: CipherSuite`, `e_bits: u32`, `protector: SframeProtector<MlsBaseKeyProvider>`
  (the engine OWNS it — its per-`(epoch,kid)` send CTR and its base-key cache live for
  the channel's whole life), `local_kid: Kid` (for the future `protect`), and
  `peer_kids: BTreeMap<IdentityId, Kid>` (each member's expected KID for the future
  `unprotect` §7.2 binding check; INCLUDES self, harmless). Built (empty) when a channel
  becomes active, then derived for the initial epoch. DROPPED entirely on
  `leave_channel` (no stale keys). DORMANT this milestone: derived + kept current, but
  nothing in non-test code consumes it.

- **Config constants (in `EngineConfig`; MUST be identical across all peers).**
  `call_cipher_suite: CipherSuite` (default `Aes128GcmSha256Tag128` = 0x0004; NOT on the
  wire, so a per-deployment constant; sizes the exported `base_key` via `nk()`) and
  `call_epoch_bits: u32` (the §5.2 epoch reorder-window width `E`, default 8 => a
  256-epoch window; folded into every KID so it shapes the wire). `context` is always 0
  (one logical stream per sender; per-track `context` is DEFERRED #54). `CipherSuite` is
  re-exported from the engine as `CallCipherSuite`.

- **Derivation hook points (the `derive_call_keys` free fn, run at EVERY epoch advance).**
  `current_epoch` -> `base_key = derive_base_key(MlsEpochExporter::new(group), suite)`
  (the SFrame label lives in `media-keys`, never the engine) -> `provider_mut().insert_epoch`
  -> recompute `local_kid = mls_kid(own_leaf_index, epoch, 0, group_size, e_bits)` and
  `peer_kids` from `members()`/`leaf_index_of`. Called from: `create_channel`,
  `join_from_welcome`, `Engine::new` revival (restart), and in `process_live` /
  `finalize_pending` for `LiveAction::Applied` (foreign commit), `::Won` + uncontested
  finalize (own commit), and `::Lost` (epoch still advanced to the winner). Wrapped by
  the `refresh_call_keys(&mut self, …)` helper, which is **BEST-EFFORT**: a derivation
  failure surfaces as an `EngineEvent::Warning` and NEVER aborts the message-plane path
  (its state is already committed) — leaf indices are stable across epochs, so only each
  KID's epoch field changes. `Engine::new` derives best-effort with no step to warn into
  (dormant; re-derives on the next advance). Derivation errors are the typed
  `EngineError::MediaKeys(#[from] MediaKeysError)`. App frames advance only the ratchet,
  not the epoch — they do NOT re-key.

- **Dormant read surface.** `pub(crate) fn call_keys(&self, channel) ->
  Option<(&SframeProtector<MlsBaseKeyProvider>, Kid /*local*/, &BTreeMap<IdentityId, Kid>)>`
  (`#[allow(dead_code)]` — no non-test caller yet). The frame milestone widens it. Tests
  for it are IN-CRATE (`src/call_keys_tests.rs`) because `pub(crate)` is unreachable from
  the `tests/` integration crate.

- **media-sframe additive (no OpenMLS/media-keys dep added).** `SframeProtector<K>` gained
  generic `provider(&self) -> &K` / `provider_mut(&mut self) -> &mut K`. This RESOLVES
  DEFERRED #52 engine-side: the handoff sketched a `SframeProtector<MlsBaseKeyProvider>::
  insert_epoch` passthrough, but a concrete-type method would force `media-sframe` to name
  `MlsBaseKeyProvider` => a dependency CYCLE (media-keys already depends on media-sframe).
  The generic `provider_mut` keeps `media-sframe` provider-agnostic; the engine (which
  depends on both) does `protector.provider_mut().insert_epoch(epoch, base_key)`,
  preserving the provider's passive nonce-safety redefine-guard. `protect`/`unprotect`
  stay on `&self` (interior-mut CTR) — the engine OWNS the provider, so
  `BaseKeyProvider::base_key`'s `-> Option<&[u8]>` borrow stays clean; NO `Arc<RwLock>`.

- **NONCE-SAFETY: only the PASSIVE half is here.** The provider still refuses to redefine
  an epoch's `base_key` with different bytes. The ACTIVE half — forcing an MLS epoch
  advance so CTR=0 only ever rides a FRESH key — belongs to the FRAME milestone and MUST
  be wired to PROCESS RESTART / state reload, **NOT** transient reconnect (a reconnect
  leaves the running protector's in-memory CTR intact, so `Internal::ConnectivityUp` is
  the WRONG hook). See DEFERRED.md #51.

- **Tests (11, in-crate, deterministic + offline; non-ignored despite real-MLS RNG).**
  Initial epoch (base_key len == `nk`, `local_kid`); own commit advances + re-keys, prior
  epoch retained; membership add maps `peer_kids` + the binding invariant
  (`A.peer_kids[B] == B.local_kid`); foreign-commit convergence to a byte-identical
  `base_key`; cross-member round-trip both directions; binding rejection (wrong/stale
  sender_kid); window eviction (`E=2`) -> evicted-epoch decrypt is `MissingBaseKey`;
  `leave_channel` drops state; suite-length (GCM-128 -> 16, CTR-HMAC -> 48; asserted on
  the cached length since `FakeExporter` is private to `media-keys`); public-surface
  boundary; KID-layout determinism.

## Engine media lane (`harmony-engine`, milestone `engine-media-lane`)
Wires `media-core`'s `MediaEngine` into `harmony-engine` as the per-channel MEDIA-PLANE
sans-io core, fed by the call-key `SframeProtector` from the previous milestone. Frames
now MOVE through the engine (decoupled from `engine-call-keys`' dormant keys), but still
as OPAQUE bytes + injected `now_ms`: **NO transport, NO datagram I/O, NO Opus, NO
capture.** Fully deterministic + offline. The runner is UNCHANGED except for a new,
intentionally-UNCONSUMED `EngineStep.media` lane (dispatch is the runner milestone,
DEFERRED.md #55). NO OpenMLS / `media-core` / `media-sframe` INTERNAL type crosses the
engine's public surface — only opaque bytes + `ChannelId`/`IdentityId`/`TrackId`.

- **Protector ownership (the central design choice; DEFERRED.md #56 resolved).**
  `MediaEngine::new` takes its `FrameProtector` BY VALUE, so the per-channel `MediaEngine`
  is now the HOME of the engine-owned `SframeProtector`. `CallKeys` (on `ActiveChannel`)
  holds `media: MediaEngine<SframeProtector<MlsBaseKeyProvider>>` + `peer_kids` + `suite`
  + `e_bits` (the bare `protector`/`local_kid` fields are GONE — the local KID lives
  inside `MediaEngine`). The protector's per-`(epoch,kid)` send CTR and its base-key cache
  thus persist for the channel's whole life (the CTR never rewinds across sends). On an
  epoch advance the new `base_key` is pushed in via
  `media.protector_mut().provider_mut().insert_epoch(epoch, base_key)`.
- **Additive `media-core` accessors (chosen over the handoff's `MediaEngine::insert_epoch`
  sketch).** `MediaEngine<P>` gained `protector(&self) -> &P` / `protector_mut(&mut self)
  -> &mut P` and `local_kid(&self) -> Kid` / `set_local_kid(&mut self, Kid)`. A concrete
  `insert_epoch` passthrough could NOT stay generic without `media-core` naming
  `MlsBaseKeyProvider` and cycling back to `media-keys` (which already depends on
  `media-core`); the generic `protector_mut` mirrors `SframeProtector::provider_mut` and
  keeps `media-core` sans-io / crypto-agnostic. `set_local_kid` is REQUIRED because the
  §5.2 KID folds the epoch's low bits, so the local KID changes every epoch.
- **Lifecycle = the call-key hooks, EXTENDED (`derive_call_keys` now also drives the media
  engine).** At every epoch-establishing transition (create / join / own-commit finalize /
  foreign-commit apply / restart revival) `derive_call_keys` derives `base_key`, inserts
  it, recomputes `local_kid` + `peer_kids` from live leaf indices, then drives the owned
  `MediaEngine` into lockstep: `set_epoch(epoch)`, `set_local_kid(local_kid)`, and a roster
  re-sync (diff `peer_kids` old↔new → `remove_peer` for departed members, `add_peer` for
  everyone EXCEPT self with their new-epoch KID — every member is re-keyed each epoch since
  all KIDs fold the epoch). The roster EXCLUDES self (`send_frame` fans out to the roster
  and we never send to ourselves). `leave_channel` drops `CallKeys` entirely (no retained
  protector/CTR). `derive_call_keys` stays BEST-EFFORT (a failure warns and leaves the
  media epoch LAGGING — exactly what the staleness guard catches).
- **MediaConfig constants (engine-level, fixed this milestone).**
  `MEDIA_MAX_DATAGRAM_PAYLOAD = 1100` (headroom under a ~1200 B QUIC datagram minus
  `media-core`'s 12 B header; the runner milestone will set it from the real
  `max_datagram_size`, #40/#55), `MEDIA_VOICE_TARGET_DELAY_MS = 80`,
  `MEDIA_INCOMPLETE_FRAME_DEADLINE_MS = 1000` (documented defaults). Built by `media_config()`.
- **New public surface.** `send_media(channel, track, payload, keyframe, now_ms) ->
  EngineStep` (SFrame-`protect` the whole frame, fragment, fan out), `handle_media_inbound(
  channel, sender, datagram, now_ms) -> EngineStep` (reassemble + `unprotect` + deliver),
  `add_local_track`/`remove_local_track(channel, track[, kind])`, and
  `media_poll_timeout(channel) -> Option<u64>` (when the runner should next `tick`).
  `EngineStep` gains `media: Vec<OutboundMedia>` (recipients = `Vec<IdentityId>` + opaque
  datagram bytes). `EngineEvent` gains `MediaFrame { channel, sender, track, frame_seq,
  keyframe, payload }` and `MediaLoss { channel, sender, track, missing_seq }`.
  `OutboundMedia` / `TrackId` / `TrackKind` are re-exported from the engine. `EngineError`
  gains `MediaCore(#[from] MediaCoreError)` and `MediaKeysStale(ChannelId)`. `Engine::tick`
  drives every active channel's `handle_timeout` + drains its events/outbound (so a voice
  frame whose jitter playout instant arrives is released on a tick).
- **Staleness guard (the ACTIVE nonce-safety precursor; DEFERRED.md #51/#58).** `send_media`
  MUST NOT encrypt under a superseded epoch. If the media epoch != `group.current_epoch()`
  (a prior best-effort derive lagged), it attempts ONE fresh `refresh_call_keys`; if still
  behind it returns `EngineError::MediaKeysStale` and emits NOTHING — never panics, never
  sends on stale keys. (The remaining ACTIVE half — forcing an MLS epoch advance on PROCESS
  RESTART before any send — is the runner's, #58.)
- **Binding (asserted end-to-end).** `handle_media_inbound` passes the authenticated
  `sender` down; the protector's `unprotect` rejects any frame whose SFrame KID != the
  KID expected for that sender (`peer_kids`, RFC 9605 §7.2). A forged / wrong-KID /
  non-roster / malformed datagram yields NO `MediaFrame` and a soft `EngineEvent::Warning`
  (a LIVENESS drop), never an abort.
- **Mid-rekey straggler (accepted, DEFERRED.md #41/#53).** The lane is single-epoch
  (`media-core` keys off its CURRENT epoch; the wire header carries none), so a frame
  produced at epoch E fed to a receiver already at E+1 fails `unprotect` and drops
  gracefully. The OLD epoch's `base_key` is still RETAINED in the provider window
  (provable at the protector level) — only the lane can't select it without an on-wire
  epoch marker (#53).
- **Tests (11, in-crate, deterministic + offline; real crypto, real-MLS RNG so
  non-ignored).** Lane round-trip; multi-fragment reassembly (3 KB → ≥3 datagrams);
  binding rejection (non-roster + wrong-KID) through the lane; epoch change mid-call
  (new-epoch frame decrypts, old-epoch `base_key` retained in-window); membership
  add/remove updates `OutboundMedia.recipients`; voice drop-old + loss-on-gap surfaced as
  events; `tick` releases due voice + GCs stale incomplete frames; staleness guard (a
  `#[cfg(test)]` forced-derive-failure hook manufactures the lag a real OpenMLS group never
  produces); `leave_channel` makes `send_media`/`handle_media_inbound` typed `NotJoined`
  no-ops; determinism (structural outcome identical across runs — KEYS are random, so raw
  ciphertext is not asserted); boundary (only opaque bytes + Id/Track types). In-crate
  because they reach the `pub(crate)` `call_keys` accessor + the test hook.

## Endpoint↔Identity attestation (`harmony-attestation`, milestone `harmony-attestation`)
A PURE, sans-io protocol that produces an AUTHENTICATED `EndpointId <-> IdentityId`
binding. It closes the media plane's sender-authentication gap (RFC 9605 §7.2): SFrame
has no per-sender auth, and `handle_media_inbound`'s binding check TRUSTS the `sender:
IdentityId` it is handed — but the only value the transport authenticates is the
connection's `EndpointId`, a SEPARATE Ed25519 key from the messaging `IdentityId` (iroh
endpoint key vs. MLS credential), and nothing binds them. This crate is the binding.
LIVE wiring is DEFERRED (pairs with the datagram milestone, DEFERRED.md #55); this
milestone is the pure protocol + store + the identity-crate signer.

- **Discipline.** `#![forbid(unsafe_code)]` + the panic-family denies; no transport/iroh,
  no network, no clock, NO real RNG on the core path. `EndpointId` is an opaque `[u8;32]`
  (it IS the endpoint ed25519 pubkey, but the crate names no transport type). Deps:
  `harmony-core-types` (`IdentityId`) + `ed25519-dalek =2.2.0` (verify only — same pin as
  `identity`, so the workspace resolves one dalek) + `serde` + `postcard =1.1.3` +
  `thiserror`. All output ordering is `BTreeMap`-deterministic.

- **Protocol (golden-tested encoding).** Signed message
  `M = ATTEST_DOMAIN || endpoint_id (32) || challenge (32)` — a fixed 95-byte raw
  concatenation (no TLS framing). `ATTEST_DOMAIN = b"harmony-endpoint-attestation-v1"`
  (31 bytes; carries the `v1` token). `endpoint_id` is the PROVER's own endpoint id (the
  verifier reconstructs `M` from the connection's authenticated `remote_id()`);
  `challenge` is 32 fresh bytes chosen by the VERIFIER. The domain is a fixed constant,
  NOT an `encode_message` parameter — it can never be chosen per call.

- **Artifact (opaque postcard bytes across boundaries).** `Attestation { identity_id:
  [u8;32], signature: [u8;64] }` — and DELIBERATELY NOT the endpoint or challenge; the
  verifier supplies its `remote_id()` and its own challenge when checking. `to_bytes`/
  `from_bytes` (postcard; `MalformedArtifact` on bad input, never a panic). The 64-byte
  signature uses the `sig64` serde glue (serde derives arrays only to len 32).

- **Verify (pure).** `verify(att, endpoint_id, challenge) -> Result<IdentityId,
  AttestError>`: `VerifyingKey::from_bytes` (malformed/non-canonical point ->
  `MalformedKey`) -> reconstruct `M` -> `verify_strict` (REQUIRED over `verify`: rejects
  non-canonical `R` and small-order `A`, RFC 8032). Properties: **channel binding** (the
  endpoint is the connection's authenticated `remote_id()`, so a peer can't claim an
  identity for a connection whose transport key it lacks); **freshness/replay** (the
  verifier-chosen challenge fails a replayed/stale attestation); **possession** (the sig
  must verify under the claimed identity). Because the artifact echoes NEITHER endpoint
  NOR challenge, wrong-endpoint and stale-challenge are cryptographically indistinguishable
  from a wrong-key/tampered sig — all collapse to `BadSignature` (documented decision; the
  handoff's sketched `EndpointMismatch`/`StaleChallenge` variants are intentionally NOT
  separate, since splitting them would require echoing the fields and weakening the
  binding). `AttestError = { MalformedKey, BadSignature, MalformedArtifact, IdentityConflict }`.

- **Cross-protocol domain separation (verified against openmls 0.8.1).** The `IdentityId`
  key is ALSO the MLS signature key, so attestation messages MUST be disjoint from MLS's
  signed-content space. MLS signs `tls_serialize(SignContent { label = "MLS 1.0 " + Label,
  content })` (`src/ciphersuite/signature.rs::SignContent::new`, `const LABEL_PREFIX =
  "MLS 1.0 "` in `src/ciphersuite/mod.rs`): every MLS-signed byte string carries the
  literal `"MLS 1.0 "` right after a TLS length prefix. `ATTEST_DOMAIN` contains NO
  `"MLS 1.0 "` substring and sits at offset 0 with no length framing, so no MLS
  `SignContent` serialization can equal a valid attestation `M`. Asserted by the
  `cross_protocol_domain_separation` test (incl. a real signature over an MLS-style
  message failing to verify as an attestation).

- **Sans-io mutual handshake (pure state machine).** `AttestationHandshake` runs a MUTUAL
  exchange (both sides prove AND verify): `start(&mut ChallengeSource) -> (Self,
  HandshakeOut::Challenge)`; `on_peer_challenge(peer_challenge, local_endpoint_id, &signer)
  -> HandshakeOut::Attestation` (signs OUR endpoint under the peer's challenge);
  `on_peer_attestation(&att, peer_endpoint_id) -> Result<IdentityId, _>` (verifies against
  the challenge WE chose); `is_complete()` once we have verified the peer AND sent our
  attestation. No I/O, no clock — the transport shuttles `HandshakeOut` as opaque bytes
  and feeds `remote_id()` in.

- **Seams (injectable; real impls outside the pure crate).** `trait AttestationSigner {
  attest(endpoint_id, challenge) -> Attestation; identity() -> IdentityId; }` — the ONLY
  signing surface; it builds the domain-tagged `M` INTERNALLY (no "sign arbitrary bytes"
  method). The REAL impl is `harmony-identity`'s `Keystore` (`crates/identity/src/attest.rs`):
  it signs `encode_message(..)` with the long-term key, so the long-term key can sign
  NOTHING but a domain-tagged attestation through this surface (no general `sign(bytes)`
  added). `trait ChallengeSource { fresh_challenge() -> [u8;32]; }` — the real CSPRNG impl
  lives in the (deferred) shell; the pure crate names no RNG and ships only `#[cfg(test)]`
  fakes (fixed-key signer, seeded challenge).

- **`VerifiedBindings` (the surface the datagram rail consumes).** Bidirectional,
  `BTreeMap`-backed: `record(endpoint, identity)` (CONFLICT GUARD — a DIFFERENT identity
  for an already-bound endpoint -> `IdentityConflict`, map UNCHANGED, mirroring the
  `media-keys` insert guard; identical re-record is a no-op; an identity rotating to a NEW
  endpoint drops its old one, keeping a clean bijection), `identity_for(endpoint)` (inbound:
  `remote_id()` -> `sender: IdentityId` for `handle_media_inbound`), `endpoint_for(&identity)`
  (outbound: route `OutboundMedia` recipients), `forget_endpoint(endpoint)` (on disconnect).
  A LIVE store is populated ONLY from successful handshakes.

- **Per-connection property + limit.** The binding is valid for the CONNECTION's life only:
  an endpoint-key rotation (reconnect on a new transport key) requires RE-attestation.

- **Tests (13, deterministic + offline; fixed keys + fake challenges).** Golden encoding;
  round-trip; endpoint mismatch; stale challenge; identity possession; malformed key (no
  panic); tampered + non-canonical sig; cross-protocol separation; mutual handshake; replay;
  `VerifiedBindings` record/lookup/conflict/rotation/forget; determinism + postcard
  round-trip; malformed artifact. Test 13 (the signer oracle) lives IN `harmony-identity`
  (`attest.rs`): the keystore attests, it verifies, and the SAME signature does NOT verify
  over the un-prefixed bytes — proving the signer only ever signs domain-tagged content.

- **Caveat (added to DEFERRED.md "unaudited crypto").** Standard challenge-response /
  channel-binding construction, but bespoke and UNAUDITED — review before real use.

## Transport media carrier (`harmony-transport`, milestone `transport-media-carrier`)
The real-time MEDIA rail on the transport: a persistent per-peer connection over a
new `MEDIA_ALPN`, mutually ATTESTED on setup (binding `EndpointId <-> IdentityId`),
carrying ONE unidirectional QUIC stream PER MEDIA FRAME (the MoQ pattern iroh
recommends for real-time media). Frames are opaque bytes; the receiver yields each
tagged with the AUTHENTICATED sender `IdentityId`. This is the LIVE half of
`harmony-attestation` (closes the transport part of DEFERRED #59) and the carrier
half of the frame milestone (DEFERRED #55). Loopback-tested. `transport` gains a dep
on `harmony-attestation` ONLY; it depends on NEITHER `engine` NOR `media-core`. The
engine/runner assembly that feeds these into `handle_media_inbound` / dispatches
`EngineStep.media` is the SEPARATE next milestone (DEFERRED #55).

- **`MEDIA_ALPN = b"harmony/media/0"`; persistent attested connection lifecycle.**
  Unlike the one-shot `DIRECT_ALPN`, the `MediaProtocol` handler is LONG-LIVED: it
  attests the connection ONCE (accepter role), then loops `accept_uni() ->
  read_to_end(MAX_MEDIA_FRAME_BYTES) -> emit MediaInbound { sender, frame }` for the
  connection's whole life, and `forget_endpoint`s the binding when the connection
  closes. An oversize/malformed single frame `stop()`s THAT stream and continues (a
  liveness loss, not fatal). `MAX_MEDIA_FRAME_BYTES = 1 MiB` is the wire cap (whole
  frame per stream => NO MTU fragmentation; the runner milestone sets the engine
  `MediaConfig.max_datagram_payload` LARGE so `media-core` never fragments, #55).

- **Per-direction TWO-connection model (documented simplification).** One connection
  per DIRECTION: the dialer SENDS uni frames, the accepter RECEIVES. For A<->B media
  both ways, A dials B (A->B) and B dials A (B->A); mutual attestation runs on EACH
  connection regardless of direction. Collapsing to one bidirectional connection per
  pair (with simultaneous-dial dedup) is DEFERRED.

- **Mutual attestation on setup (over ONE control bi stream, BEFORE any frame).**
  `run_attestation` drives `harmony-attestation`'s `AttestationHandshake` over a
  single bi control stream opened FIRST (dialer `open_bi`, accepter `accept_bi`; the
  dialer's first write unblocks the accepter). Both sides prove AND verify:
  `start -> Challenge`, `on_peer_challenge -> Attestation` (signed over OUR endpoint
  id + the peer's challenge), `on_peer_attestation` (verified against the connection's
  authenticated `remote_id()` + the challenge WE chose). Wire framing: length-prefixed
  (4-byte BE length) postcard messages, pinned by a golden test. The challenge source
  is `EndpointChallenges` — fresh 32 bytes from iroh's CSPRNG (`SecretKey::generate()`
  bytes), so NO extra RNG dep. On `is_complete()` the binding is recorded in a
  transport-owned `Arc<Mutex<VerifiedBindings>>`; on ANY `AttestError`/stream error the
  connection is CLOSED and nothing is recorded. The injected signer is
  `Arc<dyn AttestationSigner + Send + Sync>` (`DynSigner`) — the real impl is
  `harmony-identity`'s `Keystore::attestation_signer()` (an owned `KeystoreAttestationSigner`
  carved out of the keystore so it is `'static`-shareable without owning the keystore,
  which the engine owns). `on_peer_challenge<S>` was relaxed to `S: ?Sized` so the
  trait object drives it.

- **VerifiedBindings population + the sender resolution it backs.** A binding is
  recorded ONLY from a successful handshake and is valid for the CONNECTION's life
  (a transport-key rotation needs re-attestation). The accepter resolves the frame's
  `sender: IdentityId` from `run_attestation`'s return (== `identity_for(remote_id())`,
  RFC 9605 §7.2) — so `MediaInbound.sender` is AUTHENTICATED, not a self-asserted
  claim. `disconnect_media` and the accept-loop exit both `forget_endpoint`.

- **Opaque-frame / whole-stream carrier + bounded in-flight.** `send_media_frame(to,
  frame)` resolves the cached connection (by recipient `IdentityId`), `open_uni`s,
  writes the WHOLE frame, `finish`es — FIRE-AND-FORGET (no remote-delivery await; it
  is real-time). Retained send streams are bounded per peer
  (`MEDIA_MAX_INFLIGHT_STREAMS = 64`): exceeding the cap `reset`s the OLDEST (crude
  FIFO backpressure; that frame may be lost — acceptable). `connect_media(to, expected)`
  dials+attests and verifies the attested identity == `expected` (else closes +
  `MediaIdentityMismatch` — a wrong/stale/spoofed address is liveness-only, never a
  media leak). `subscribe_media()` is single-consumer (mirrors `subscribe`).

- **The dalek bytes-only boundary (load-bearing).** `harmony-attestation` pins
  `ed25519-dalek =2.2.0`; iroh/noq pull a DIFFERENT dalek major (the workspace resolves
  both 2.x and 3.0-rc). ONLY `[u8; 32]`/`[u8; 64]` raw bytes cross between transport and
  attestation — NEVER an iroh/noq or dalek key/signature type. `remote_id().as_bytes()`
  is the `[u8; 32]` fed to attestation. The test signer is `ed25519-dalek =2.2.0`, a
  DEV-dependency only (production injects the trait object, so non-test transport names
  no dalek type).

- **Surface.** `connect_media(&PeerAddr, IdentityId) -> Result<(), _>`,
  `send_media_frame(IdentityId, Vec<u8>) -> Result<(), _>`, `subscribe_media() ->
  mpsc::Receiver<MediaInbound>`, `disconnect_media(IdentityId)`. `MediaInbound { sender:
  IdentityId, frame: Vec<u8> }`. `spawn`/`spawn_with_blobs` gained an
  `attestation_signer: DynSigner` parameter (all call sites updated). New
  `TransportError`: `MediaAttestation(String)`, `MediaIdentityMismatch`,
  `NoMediaConnection`, `MediaFrameTooLarge`. 11 loopback tests (attested round-trip,
  multi-frame + 64 KB intact, identity mismatch, garbled-handshake survival,
  bidirectional, send-before-connect, frame-too-large survival, disconnect, golden
  framing, bounded in-flight, single-consumer inbox).

## Runner media assembly (`harmony-runner`, milestone `runner-media-assembly`)
The runner now wires the MEDIA plane end to end: it dispatches the engine's
`EngineStep.media` over the transport's attested per-frame-stream carrier, feeds inbound
frames back into the engine with the AUTHENTICATED sender, manages per-call media
connections across the connectivity lifecycle, and enforces the ACTIVE nonce-safety
invariant. After this, media frames move end to end through the REAL stack
(engine → attested QUIC stream → engine → event); only capture/codec/playback remain
(DEFERRED.md #43/#57). The runner stays the DUMB dispatcher — all protocol logic is in
the engine; NO `media-core`/`media-sframe`/openmls INTERNAL type crosses into it (it
shuttles opaque frame bytes + `ChannelId`/`IdentityId`/`TrackId` only).

- **No fragmentation (engine sizing).** `EngineConfig.media_max_datagram_payload` (NEW
  field, default `MEDIA_MAX_DATAGRAM_PAYLOAD` = 1 MB) sizes `media-core`'s
  `max_datagram_payload`. Deliberately LARGE: the carrier rides one WHOLE frame per QUIC
  uni stream (the MoQ pattern), so `media-core` never fragments — one `send_media` => one
  `OutboundMedia` => one stream. MUST stay `<=` the transport's `MAX_MEDIA_FRAME_BYTES`
  (1 MiB). Fragmentation-specific engine tests set it small (`config_fragmenting()`); a
  64 KB screen keyframe rides one stream in production.

- **Minimal call concept (the LIGHTER path; full call UI/signalling is out of scope).**
  `RunnerHandle::start_call(channel)` / `end_call(channel)` / `send_media(channel, track,
  payload, keyframe)`; `RunnerError::MediaRekeying(ChannelId)` is a SOFT, transient send
  refusal (below). `start_call` marks the channel media-active (`LoopState.media_channels`),
  registers the DEFAULT SHARED TRACK LAYOUT (`CALL_VOICE_TRACK` = `TrackId(0)`,
  `CALL_SCREEN_TRACK` = `TrackId(1)` — the negotiation stand-in, DEFERRED #42; every peer
  registers the SAME layout so a sender's track kind matches receivers' expectations, since
  `media-core`'s track-kind namespace is call-global), and dials every current other member.
  `TrackId`/`TrackKind` re-exported as `MediaTrackId`/`MediaTrackKind`. The app keeps only
  the existing trace/no-op `MediaFrame`/`MediaLoss` arms (no playback/capture).

- **Outbound dispatch (`dispatch_media`, mirrors `dispatch_*_effect`).** `drain` gained a
  `for out in step.media { self.dispatch_media(out) }` lane after `file_io`. `dispatch_media`
  sends the SAME opaque (already-SFrame-encrypted) datagram to each `recipient` via
  `transport.send_media_frame` as a DETACHED, fire-and-forget task (real-time — a slow/failed
  send must never block the `select!` loop). A recipient without an attested connection yet
  (`NoMediaConnection`) drops the frame (still establishing; media is loss-tolerant) — trace,
  not an error.

- **Per-call connection lifecycle.** A media connection must be attested before frames flow.
  `media_connect_members` resolves each member `IdentityId -> PeerAddr` from the learned-peer
  address book — which holds addresses with NO identity binding (the endpoint key is distinct
  from the messaging identity, items 14/17) — so it tries EVERY learned candidate and lets
  `connect_media`'s attestation accept the one that proves the expected identity and reject the
  rest. The address hint is thus SELF-ASSERTED / liveness-only; ATTESTATION is what makes it
  safe (a wrong/stale/spoofed address closes with `MediaIdentityMismatch` => a benign "member
  unreachable for media", never a media leak). Connections are reconciled with the live MLS
  roster every `tick` (`sync_all_media_connections`: a `MembershipChanged` event carries no
  identity, so the runner diffs `media_peers` vs `members()` — dial added, `disconnect_media`
  departed) and re-established on `Internal::ConnectivityUp` for a media-active channel (a
  reconnect may have dropped the connection; `connect_media` re-attests + replaces).
  TRANSPORT-only re-establish NEVER advances the MLS epoch, so reconnect never triggers the
  nonce-safety re-key. `end_call`/`leave_channel` drop tracks + `disconnect_media` every peer.
  Per-direction TWO-connection model (A dials B to SEND; receiving is automatic via the
  transport accept loop once B dials A) — both peers `start_call`.

- **Inbound (`subscribe_media` -> `handle_media_inbound`).** A `MediaInbound { sender, frame }`
  receiver is taken once at spawn and routed into the `select!`. The carrier already
  AUTHENTICATED `sender` (RFC 9605 §7.2 via attestation), so the runner passes it straight
  through; the engine's own §7.2 binding check then rejects a sender not in the channel roster
  (a soft `Warning`, never an abort). CHANNEL ATTRIBUTION: a `MediaInbound` carries sender +
  frame but NO channel (the carrier ships opaque frames). The runner attributes it to the
  media-active channel where `sender` is a MEMBER (`attribute_media_channel`) — unambiguous for
  the single-concurrent-call mode; several concurrent media calls would need an on-wire channel
  tag (a transport follow-up; we never guess by trial-decrypting every channel, and pick
  deterministically if several match). Media timers are serviced by a precise `select!` branch
  (`next_media_deadline` from `Engine::media_poll_timeout` over the media-active channels, via
  `sleep_until_opt`) so a due voice frame releases promptly between the coarse periodic ticks;
  `on_media_tick` = `engine.tick` + drain.

- **ACTIVE nonce-safety — finally ENFORCED (DEFERRED.md #51/#58 DONE).** A channel revived
  from the persisted store at RESTART resumes at an MLS epoch under which media may already
  have been sent; the fresh in-memory `SframeProtector` resets its CTR to 0, so reusing that
  epoch's `base_key` would replay a `(key, nonce)` pair — catastrophic for GCM authenticity
  (Böck et al., WOOT 2016). At STARTUP the runner records every revived channel's epoch in
  `media_rekey_pending`; `ensure_media_ready` (called from `start_call` and every `send_media`)
  GATES sending until that epoch ADVANCES (a fresh epoch => fresh exporter secret => fresh
  `base_key` => CTR 0 safe), forcing exactly ONE `self_update` (guarded by `has_pending_commit`)
  and returning `MediaRekeying` until it finalizes. The trigger is PROCESS RESTART, NOT transient
  reconnect (reconnect keeps the running protector's CTR — `ConnectivityUp` is deliberately the
  WRONG hook and does not populate the pending set). Lazy (forced on the first call after a
  restart, not blanket at startup) so a restart with no call never churns the epoch — same
  safety, less cost. The engine's own `MediaKeysStale` guard does NOT cover this (the persisted
  epoch is "current" from the engine's view), so the runner gate is REQUIRED.

- **Tests (6 loopback, real transport + attestation + SFrame; SCREEN frames for deterministic
  on-receipt delivery; helpers SEND CONTINUOUSLY until a frame arrives, mirroring a real call
  over an async-establishing connection).** End-to-end frame (authenticated sender + identical
  payload through the full stack); 64 KB whole-frame (no fragmentation); non-member sender
  dropped (binding/attribution) while a real member's frames still flow; member added mid-call
  receives frames (roster-diff dial); active nonce-safety on restart (`send_media` refused with
  `MediaRekeying` until exactly one forced epoch advance, then allowed); media burst does not
  block the loop (detached dispatch — a normal `send_text` still round-trips). Existing
  engine/runner/transport suites stay green (the two engine fragmentation tests now opt into a
  small MTU).

## Voice codec + audio I/O (`harmony-media-io`, milestone `media-io`)
The FIRST impure capture/codec/playback SHELL of the media plane — deliberately tiny
and fully OFFLINE. The media plane is already end-to-end functional through OPAQUE
BYTES (runner `send_media(channel, track, Vec<u8>, keyframe)` -> SFrame -> attested
QUIC stream -> `EngineEvent::MediaFrame { …, payload: Vec<u8> }`); the ONLY missing
piece below that `Vec<u8>` was capture/codec/playback (DEFERRED #43/#57). This crate
turns PCM <-> opaque Opus bytes and defines the device-capture/playback SEAM behind
traits, with DETERMINISTIC SYNTHETIC backends (the same injection pattern `media-core`
used for `FrameProtector` / `FakeProtector`). It touches NOTHING else: no runner,
engine, app, transport, or media-plane crate changed this milestone.

- **Crate boundary / discipline.** `crates/media-io` = `harmony-media-io`. Sans-io and
  SYNCHRONOUS (no async, no network, no real clock — a tone generator's phase is a pure
  function of an internal sample index). It names NO harmony domain type — it deals only
  in raw PCM (`&[i16]`) and opaque packet bytes (`Vec<u8>`) — so it has NO
  `harmony-core-types` dep. `#![forbid(unsafe_code)]` + the panic-family denies
  (`unwrap`/`expect`/`panic`/`indexing_slicing`); typed `MediaIoError` bubbled with `?`.
  Deps (EXACT pins): `opus =0.3.1` (SpaceManiac/opus-rs — safe libopus bindings; pulls a
  C `audiopus_sys`/`cmake` libopus build, which is EXPECTED and fine: no production-grade
  pure-Rust Opus encoder exists, and the pure-RustCrypto rule is about CRYPTO only) +
  `thiserror`. cargo-deny stays green with NO `deny.toml` change (libopus is BSD-3-Clause,
  already allow-listed; cmake/audiopus_sys/pkg-config are MIT/Apache).

- **Audio format (fixed constants, each documented).** `SAMPLE_RATE_HZ = 48_000` (Opus
  operates internally at 48 kHz), `CHANNELS = 1` (mono voice; stereo deferred — exposed as
  a plain `usize`, NOT `opus::Channels`, so no `opus` type crosses the public surface),
  `FRAME_MS = 20`, `FRAME_SAMPLES = 960` (= `48_000 * 20 / 1000`, the WebRTC/Discord 20 ms
  frame; encode/decode operate on EXACTLY this), `MAX_PACKET_BYTES = 1500` (per-frame cap /
  encode scratch size), `VOICE_BITRATE_BPS = 24_000` (a common Discord/WebRTC voice point).

- **`VoiceCodec` seam (the M2-loop-generic trait).** `encode(&mut self, pcm: &[i16]) ->
  Result<Vec<u8>>` (`pcm.len()` MUST == `FRAME_SAMPLES`, else typed `FrameSize`, never OOB);
  `decode(&mut self, packet: &[u8], out: &mut [i16]) -> Result<usize>` (`out.len()` MUST be
  >= `FRAME_SAMPLES`, else `OutputTooSmall`; a malformed packet -> `Codec`); `conceal(&mut
  self, out: &mut [i16]) -> Result<usize>` (PLC for the `MediaLoss` slot, via libopus
  empty-packet decode). Encoder/decoder are STATEFUL (inter-frame prediction) -> `&mut self`.
  `OpusVoiceCodec { enc, dec }` is the production impl (48k/Mono/Voip @ 24 kbps); every
  `opus::Error` is flattened to `MediaIoError::Codec(String)` (no `opus` type on the public
  surface). It is `Send` (libopus state pointers; opus `Encoder`/`Decoder` are `Send`) but
  NOT `Sync` — give each direction/stream its own codec.

- **Device seam (`AudioSource`/`AudioSink`; real cpal impls are M3, NOT here).**
  `AudioSource::next_frame(&mut self) -> Option<Vec<i16>>` (next `FRAME_SAMPLES`-long frame,
  or `None` when exhausted/stopped — the poll shape matches sans-io; M3's cpal impl drains a
  capture ring). `AudioSink::play_frame(&mut self, pcm: &[i16])` (consume one decoded frame;
  M3 pushes a playback ring). The traits ship now; the real backends are a later milestone.

- **Synthetic backends + `test-util` feature.** Behind `#[cfg(any(test, feature =
  "test-util"))]` (NOT `#[cfg(test)]`-only — the M2 runner-loop tests need them):
  `ToneSource { freq_hz, amplitude, frames_remaining, sample_index }` impl `AudioSource`
  (deterministic CONTINUOUS-phase sine for a fixed frame count, then `None`; pure index math,
  bit-identical across runs), `RecordingSink { frames }` impl `AudioSink` (appends each frame
  in order; `frames()`/`frame_count()`/`rms()` helpers), and a `frames_rms` free fn. Mirrors
  `media-core`'s `FakeProtector`/`test-util`.

- **Errors.** `MediaIoError = { Codec(String), FrameSize { expected, got }, OutputTooSmall {
  needed, got } }` — no panics anywhere.

- **Tests (9, deterministic + offline; assert OUTCOME not golden Opus bytes — Opus output is
  build/version-specific, so round-trip QUALITY like `media-keys`).** Tone round-trip energy
  preserved (frame count + RMS in a generous band, NOT silence); silence -> ~silence; encode
  determinism (two fresh encoders, same PCM -> byte-identical — guards OUR wrapper, the one
  legit byte-exact assertion); wrong-length encode -> `FrameSize`; too-small decode out ->
  `OutputTooSmall`; garbage packet -> `Codec`; `conceal` -> full frame, never errors; full
  synthetic pipeline (`ToneSource -> encode -> decode -> RecordingSink`) reproduces the tone
  through the `AudioSource`/`AudioSink` trait objects (the M2 loop in miniature).

- **NEXT (M2/M3, DEFERRED #57/#43).** Real cpal audio devices + device selection (M3); the
  runner encode/decode loop wiring `VoiceCodec`/`AudioSource`/`AudioSink` between capture and
  `send_media` / between `MediaFrame` and playback (M2 — DONE below); AEC/AGC/noise-suppression;
  the screen video codec. The app still logs `MediaFrame`/`MediaLoss` at trace; no playback/call
  UI yet.

## Runner media loop (`harmony-runner`, milestone `runner-media-loop`)
Wires the voice codec into the runner's capture/playback loops, driven by a SYNTHETIC,
injected audio backend and proven END TO END through the REAL
`send_media`->SFrame->attested QUIC stream->`MediaFrame` stack. Still fully OFFLINE: NO
cpal / real devices / app changes (that is M3). Voice track ONLY (`CALL_VOICE_TRACK`).
NO engine/transport/media-core/media-sframe changes; the only non-runner change is an
additive `PartialOrd`/`Ord` derive on `core-types::ChannelId` (its inner `String` is
already `Ord`) so the per-call I/O map can be a deterministic `BTreeMap`.

- **Backend injection (mirrors the transport's `DynSigner`, NOT in `RunnerConfig`).** New
  public `trait MediaBackend: Send + Sync { fn capture(&self) -> Box<dyn AudioSource +
  Send>; fn playback(&self) -> Box<dyn AudioSink + Send>; }` and `pub type DynMediaBackend
  = Arc<dyn MediaBackend>`; `AudioSource`/`AudioSink` are re-exported from
  `harmony-media-io`. `Runner::spawn_with_media(engine, transport, config, media_backend:
  Option<DynMediaBackend>)` is the new entry; the existing `Runner::spawn` delegates to it
  with `None`, so EVERY current `spawn` call site (app + all tests) is unchanged. `None` =>
  no capture/playback loop and byte-for-byte-unchanged behavior. The backend is kept OFF
  the `Clone + Debug` `RunnerConfig` (it is neither).

- **Per-call I/O state (`MediaCallIo` on `LoopState`).** `media_io: BTreeMap<ChannelId,
  MediaCallIo>` where `MediaCallIo { encoder: OpusVoiceCodec, decoders: BTreeMap<IdentityId,
  OpusVoiceCodec>, source: Box<dyn AudioSource + Send>, sink: Box<dyn AudioSink + Send> }`.
  ONE encoder per call (the local mic), one decoder per REMOTE sender created LAZILY on its
  first `MediaFrame` (Opus is stateful per stream; `OpusVoiceCodec` is `Send` but NOT `Sync`,
  so each direction/stream gets its own). The codec is the REAL `OpusVoiceCodec` (deterministic
  offline) — only the DEVICE (source/sink) is injected. `media_io[channel]` is built by
  `do_start_call` ONLY when `media_backend.is_some()`; with no backend the map stays empty and
  every loop below is a cheap no-op. A `OpusVoiceCodec::new()` failure WARNS and leaves the call
  audio-less (never aborts `start_call`). NOTE: adding the non-`Sync` codec/device boxes made
  `LoopState` non-`Sync`, so three startup-only `&self` async methods (`restore_own_profile`,
  `reserve_own_avatar`, `build_view`) became `&mut self` (they are only ever called in `&mut`
  contexts) — required for the spawned `run_loop` future to stay `Send`.

- **Capture loop (20 ms cadence).** A `capture_ticker = interval(FRAME_MS)` adds a `select!`
  branch `_ = capture_ticker.tick() => on_capture_tick`. `on_capture_tick` returns immediately
  if `media_io` is empty (no-backend / no-call no-op). Otherwise, PER channel: pull ONE
  `source.next_frame()`, `encoder.encode` it (phase 1, only borrows `media_io`), then gate +
  send (phase 2, no `media_io` borrow held across the `await`): run the SAME
  `ensure_media_ready` nonce-safety gate as the explicit send (a closed gate DROPS the frame —
  voice is loss-tolerant, do not buffer), then `engine.send_media(channel, CALL_VOICE_TRACK,
  &bytes, /*keyframe=*/false, now_ms())` -> `drain`. Voice frames are NEVER keyframes; an
  `encode`/`send` error WARNS and drops that frame, never aborting the loop. Collect-then-send
  is the documented borrow workaround (cannot hold `&mut media_io` across the send/drain await).

- **Inbound playback (intercept in `drain`, THEN still forward).** Before `drain_events`,
  `play_media_events(&step.events)` scans for VOICE-track events: a `MediaFrame` get-or-creates
  the per-`sender` decoder, decodes into an EXACTLY-`FRAME_SAMPLES` (960) stack buffer (libopus
  treats `out.len()` as the max frame size — NOT an oversized reused buffer), and
  `sink.play_frame(&out[..n])`; a `MediaLoss` runs `decoder.conceal` (Opus PLC) -> `play_frame`,
  but ONLY if a decoder already exists (a loss before any frame is a no-op). Decode/conceal
  errors WARN and drop (a liveness loss). The events are STILL forwarded to the app afterward,
  unchanged (a future "who's talking" indicator will use them). No real multi-sender PCM mixing
  yet (decode-per-sender -> sink; a mixer is M3).

- **Lifecycle.** `do_start_call` inserts `media_io[channel]` (when a backend is present) AFTER
  the existing track-register + dial. `do_end_call` drops `media_io[channel]` (stopping that
  call's capture + playback); `do_leave` reaches it via `do_end_call`, and the per-tick
  `sync_all_media_connections` "channel left" branch drops it defensively too.

- **Tests (4 loopback, real transport+attestation+SFrame+codec, SYNTHETIC devices, in
  `tests/runner.rs`).** Headline — a 440 Hz tone captured by A's `ToneSource` arrives at B's
  observable `SharedSink` as decoded frames with non-silent RMS (energy asserted, not Opus
  bytes — build-specific) AND B sees a VOICE `MediaFrame` whose authenticated `sender` is A;
  teardown via `end_call` and (separately) `leave_channel` both freeze B's playback (capture
  stopped); and the no-backend path (plain `Runner::spawn`) still round-trips an explicit
  `send_media`. `harmony-media-io` is a dev-dependency with `features = ["test-util"]` so
  `ToneSource`/`frames_rms` reach the test.

- **NEXT (M3, DEFERRED #57/#43).** Real cpal capture/playback backends + device selection;
  multi-sender PCM mixing; the app Call UI + live two-process bring-up; AEC/AGC/noise-suppression;
  the screen video codec.

## Live audio (`harmony-media-cpal` + app call UI, milestone `media-live`)
The REAL device backend (cpal microphone/speaker) + the in-app voice Call/Mute/self-test UI
+ a documented two-process bring-up. After this, two people on macOS with HEADPHONES hold a
LIVE two-way voice call. NO engine/media-core/media-sframe/media-keys change. TARGET: macOS
first; **2-person voice only** (exactly one remote sender per sink => NO PCM mixer).

- **New crate `harmony-media-cpal` (the impure device half).** Deps (EXACT pins, verified
  against source): `cpal =0.18.1`, `rtrb =0.3.4` (wait-free SPSC ring), `harmony-media-io`,
  `harmony-runner` (to impl its `MediaBackend` — the orphan rule forbids the app doing it),
  `thiserror`, `tracing`. `#![forbid(unsafe_code)]` + the panic-family denies in OUR code
  (cpal uses `unsafe` internally; ours does not). It IS impure (real device I/O on OS threads)
  — that is the point. cpal 0.18 API points VERIFIED & used: `SampleRate`/`ChannelCount` are
  plain `u32`/`u16` (not newtypes), `build_{input,output}_stream` take a 4th `timeout:
  Option<Duration>` arg, `SupportedStreamConfigRange::try_with_sample_rate`, `cpal::SAMPLE_RATE_48K`.

- **THE `cpal::Stream` is `!Send` constraint (the #1 trap, handled).** cpal deliberately makes
  `Stream` `!Send`, so it can NEVER be a field of the value crossing into the async runner
  (`MediaBackend::capture/playback` return `Box<dyn …+Send>`). PATTERN: each `CpalAudioSource`/
  `CpalAudioSink` spawns a DEDICATED `std::thread` that builds the stream, `play()`s it, and
  PARKS — the `Stream` lives ONLY on that thread. The runner-facing value holds ONLY the Send
  `rtrb` ring end + a stop `Arc<AtomicBool>` + the `JoinHandle`; on `Drop` it sets stop, unparks,
  and joins (the thread drops the stream, stopping the device). `new()` blocks on a `std::mpsc`
  until the thread reports the stream came up (or a typed `MediaCpalError`).

- **`CpalAudioSource` (mic) / `CpalAudioSink` (speaker).** Source: opens the DEFAULT input at
  48 kHz, prefers the fewest channels, DOWNMIXES to mono + converts the device format (f32/i16/
  u16) to `i16` in the callback, pushes into a ~0.5 s ring (overflow => drop); `next_frame`
  pops exactly `FRAME_SAMPLES` (960) or `None`. Sink: DEFAULT output at 48 kHz, `play_frame`
  pushes mono `i16` (full ring => drop a late frame); the output callback pops one mono sample
  per frame, UPMIXES (duplicates) across channels, and writes SILENCE on underrun — never
  blocks, never panics. NON-48 kHz device => loud warn + DEGRADE to its default rate (resampling
  is deferred, audio will be wrong-pitched). The pure conversion + ring-pump logic (`convert`/
  `pump`) is unit-tested headlessly (f32<->i16 round-trip/clip, u16<->i16, stereo downmix, mono
  upmix, `FRAME_SAMPLES` chunking, overflow=drop, underrun=silence). MANUAL: the real-device
  path has NO automated test (CI has no audio); it is validated by the bring-up checklist below.

- **`CpalBackend: harmony_runner::MediaBackend` (+ mute).** `new(muted: Arc<AtomicBool>)`;
  `capture()` hands the source a clone of `muted` (raised => the source drains its backlog and
  yields `None`, gating the mic with NO runner round-trip — the app's Mute button flips the
  atomic). A device-open failure DEGRADES to a silent null source/sink (logged), so a call never
  fails outright over an unavailable device.

- **Runner additions (small, additive).** SELF-MONITOR ("hear myself", NO network):
  `RunnerHandle::start_self_test()/stop_self_test()` build a `SelfTestIo { source, sink, codec }`
  from the injected backend (no-op + warn with no backend), serviced IN `on_capture_tick`
  (pull mic -> encode -> decode -> play LOCALLY) so a user can prove real mic+codec+speaker on
  one machine. It contends with a live call for the one device, so it is meant for use while NOT
  in a call (documented). CALL STATS: per-call `CallStats { frames_sent/recv, bytes_sent/recv,
  decode_errors }` (a plain `Copy` struct — no media-internal type crosses), counted in
  `on_capture_tick` (sent) + `play_media_events` (recv/errors), read via
  `RunnerHandle::call_stats(channel)`, and logged as an INFO heartbeat ~every 2 s while any call
  is active. Inserted on `start_call`, dropped on `end_call`/leave. Two synthetic-backend
  loopback tests cover both (self-monitor energy round-trip; sent/recv counters climb both ways).

- **App (the GUI only drives the handle).** Builds `CpalBackend::new(muted)` with a session-owned
  `Arc<AtomicBool>` and injects it via `Runner::spawn_with_media` (replacing the old `spawn`).
  Channel-header `CallControls`: a 📞 Call button when idle; an "● in call" indicator + Mute
  toggle (flips the shared atomic + a UI mirror) + End when active. Settings → Audio: an "Audio
  self-test" toggle. The `MediaFrame`/`MediaLoss` event arms stay trace-only (no decoded PCM in
  the GUI; the runner owns playback). App dep added: `harmony-media-cpal` only (the Mute flag is
  a plain `std::sync::Arc<AtomicBool>`; no `harmony-media-io` dep needed in the GUI).

- **Constraints (this milestone; see DEFERRED.md follow-ups).** macOS-first; 2-person voice only
  (a 3rd concurrent speaker would interleave-garble one sink — the mixer is deferred); DEFAULT
  device only (no picker); 48 kHz REQUIRED (no resampling); HEADPHONES assumed (no AEC/AGC/NS).
  Clock drift between two machines slowly under/overruns the playback ring (silence/drop) —
  acceptable for bring-up, adaptive resampling deferred.

- **Manual live bring-up checklist (the acceptance evidence for the device path — CI has no
  audio, so this is human-run on macOS with HEADPHONES on both ends).**
  1. SELF-TEST (one instance): launch (`cargo run -p harmony-app`), unlock, open Settings →
     Audio → "Start self-test", speak — you hear yourself at ~one-frame latency. Validates real
     mic + Opus + speaker with ZERO network. Stop it before step 2 (it shares the one device).
  2. TWO-WAY CALL (two instances, `HARMONY_NET=internet`, SEPARATE data dirs so keystores/stores
     don't collide: `HARMONY_DATA_DIR=/tmp/harmony-a cargo run -p harmony-app` and `…-b` in a
     second terminal): A creates a channel, shares its invite link; B joins via the link. Both
     press 📞 Call. With
     headphones on both, confirm two-way voice. Watch the `harmony_runner` INFO "call stats"
     heartbeat (~2 s): `frames_sent`/`frames_recv` climbing on BOTH sides, `decode_errors` ~0.
  3. MUTE / END: Mute on A → B hears silence; Unmute → resumes. End on A → audio stops + media
     connections tear down; End on B too. Re-Call works.
  4. Note any drift/underrun/permission issues. macOS prompts for mic permission on first capture
     (expected); grant it. If a device isn't 48 kHz the log warns and audio is wrong-pitched (#71).

- **WHAT REMAINS (DEFERRED.md #57 + new items).** N-party PCM mixer (group calls); AEC/AGC/
  noise-suppression; the SCREEN video codec; adaptive jitter / clock-drift handling; mid-call
  device hot-swap; cross-OS. (Resampling #71, device-change recovery, and the device picker #70
  are now DONE — see the robustness milestone below.) #57 stays OPEN until screen ships.

## Device-layer robustness (`harmony-media-cpal` + app, milestone `media-live-robustness`)
Hardens the brittle cpal device layer exposed during live testing: resamples ANY device rate
to/from the codec's 48 kHz (no more wrong-pitched Bluetooth), rebuilds the stream on a device
change (no more capture freeze after an A2DP↔HFP switch), and lets the user pick a separate
mic + speaker (headphones break the echo path — still NO AEC). macOS-first; 2-person voice
only. NO engine/transport/media-core/media-sframe change; the only non-media-cpal changes are
the app's Settings device dropdowns + two serde `Settings` fields.

- **Part A — native-rate ring + runner-thread resampling (`crates/media-cpal/src/resample.rs`).**
  The realtime cpal callback stays trivial — it converts device format ↔ mono `i16` and
  pushes/pops the ring at the device's NATIVE rate; `RING_CAPACITY` is now `ring_capacity(rate)`
  = ~0.5 s at that rate (not a fixed 48 kHz count). Resampling runs on the RUNNER thread (alloc
  is fine there) inside `CpalAudioSource::next_frame` / `CpalAudioSink::play_frame`, NEVER in the
  callback. `rubato =3.0.0` (`default-features = false` drops the FFT resampler — realfft/rustfft/
  num-complex — we use only the cheap polynomial `Async::new_poly` cubic). CAPTURE is a
  FIXED-OUTPUT resampler (`FixedAsync::Output`, chunk_size = `FRAME_SAMPLES` 960): it emits
  exactly 960 at 48 kHz per call and reports the varying native input it needs via
  `input_frames_next()` — `next_frame` pops exactly that many native samples when the ring holds
  them. PLAYBACK is FIXED-INPUT (`FixedAsync::Input`, chunk_size 960): 960 in → variable native
  out (scratch sized to `output_frames_max()`). rubato works on `f32`; we convert `i16`↔`f32`
  around it (mono = 1 channel, wrapped in `audioadapter`'s `InterleavedSlice`). **Passthrough at
  48 kHz is EXACT**: `needs_resampling(rate)` is `false` at 48 kHz and the source/sink skip rubato
  entirely (pop/push 960 directly). `max_resample_ratio_relative = 1.0` (FIXED ratio; no drift
  correction — that is the deferred adaptive-jitter item). rubato 3.0 API points VERIFIED against
  source: the 3.x reorg uses the `audioadapter` buffer traits (`rubato::audioadapter::{Adapter,
  AdapterMut}`, `rubato::audioadapter_buffers::direct::InterleavedSlice`); `process_into_buffer`
  recomputes `needed_input_size` each call (so `input_frames_next()` really does vary);
  `Async<f32>: Send` (its `InnerResampler` supertrait is `Send`) so it crosses into `Box<dyn
  AudioSource + Send>`. 6 pure offline tests (native→48k always 960; 48k→native length
  ratio-correct; passthrough decision; sine energy round-trip; 16 kHz + 44.1 kHz handled;
  wrong-length playback frame errors).

- **Part B — device-change recovery (the rebuild loop; `source.rs`/`sink.rs`).** cpal's error
  callback (device unplugged / Bluetooth profile switch) now raises a `rebuild: Arc<AtomicBool>`
  instead of logging-and-dying. THE RING TRAP: rtrb is SPSC and the cpal callback OWNS its ring
  end, so a rebuilt stream needs a FRESH ring. The device thread builds the ring and hands the
  runner-facing end (`Consumer` for capture / `Producer` for playback) back over a
  `std::sync::mpsc` channel on EACH (re)build, tagged with the negotiated `sample_rate`; the
  runner-facing struct holds `current: Option<…>` + the `mpsc::Receiver` and `next_frame`/
  `play_frame` first drain `try_recv()` to swap to the newest end (rebuilding the resampler when
  the rate changed; stale buffered audio is dropped — the device changed) before reading. The
  device thread loops: build ring → send the end → build+play stream (its `on_err` sets `rebuild`)
  → `park_until_stop_or_rebuild` (200 ms steps) → on rebuild: drop the stream, RE-RESOLVE the
  device (the selected one, falling back to default if gone), small backoff, loop. A persistent
  failure (no device at all) retries on an exponential backoff capped at 2 s (`next_backoff`,
  `interruptible_sleep` — never a hot spin); meanwhile `next_frame` is `None` / `play_frame` is a
  no-op. This REPLACES the old build-once-park-until-stopped. The first build still blocks `new()`
  via a `ready` channel (`Ok(DeviceInfo)`/`Err`); subsequent rebuilds are silent recovery.
  MANUAL test only (CI has no devices) — in the bring-up checklist.

- **Part C — device selection (`device.rs` + app).** `media-cpal` exposes
  `input_devices()`/`output_devices() -> Vec<String>` (cpal 0.18 has NO `DeviceTrait::name` — the
  name is `Display`, i.e. `device.to_string()`; VERIFIED against source). `CpalAudioSource::new` /
  `CpalAudioSink::new` gained a `device: Option<String>` (open the named device by `to_string()`
  match, else default — `resolve_input_device`/`resolve_output_device` via the pure, unit-tested
  `device_name_matches`). `CpalBackend::new(muted, devices: Arc<Mutex<DeviceSelection>>)` where
  `DeviceSelection { input: Option<String>, output: Option<String> }` (None = system default);
  `capture()`/`playback()` read the CURRENT selection, so a Settings change takes effect on the
  NEXT call (mid-call hot-swap deferred). Mirrors the existing shared-`muted` pattern. The app's
  serde `Settings` gained `input_device`/`output_device: Option<String>` (`#[serde(default)]` —
  a legacy file lacking them loads as `None`); the session owns the `Arc<Mutex<DeviceSelection>>`
  (seeded from Settings at `build_session`, passed to `CpalBackend::new`), and Settings → Audio
  has two device dropdowns ("System default" + the enumerated names) that update the shared
  selection AND persist. The GUI stays thin (reads device names, writes the selection — no
  audio/protocol logic).

- **OUT OF SCOPE (still DEFERRED).** NO AEC/AGC/noise-suppression (#69 — headphones + device
  separation is the feedback fix); NO 3+-party mixing (#68); NO video/screen (#67); NO clock-drift
  / adaptive resampling (#72, fixed-ratio only); NO mid-call device hot-swap (selection applies on
  the next call); cross-OS deferred.

- **Manual bring-up checklist additions (human-run on macOS; CI has no audio).**
  1. RESAMPLING: with a non-48 kHz device (Bluetooth headphones for OUT, built-in mic for IN),
     hold a call — voice is correctly PITCHED (not chipmunk/slow), no feedback (separate
     mic+speaker breaks the echo path).
  2. DEVICE-CHANGE RECOVERY: mid-call, unplug/switch the output (or toggle a Bluetooth headset) —
     audio resumes within ~1 s WITHOUT a restart (`frames_sent`/`recv` keep climbing; watch for
     the "rebuilt after a device change" INFO log).
  3. DEVICE SELECTION: Settings → Audio → pick a specific Microphone + Speaker; start a call and
     confirm those devices are used (the selection applies on the NEXT call start).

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

## Signed user profiles + avatars (milestone 1A, HEADLESS)
A signed, self-verifying `ProfileRecord` (`core-types`) now also carries an
optional avatar, fetchable out of channel. The record propagates; the image bytes
do not.

- **CORE INVARIANT — avatar BYTES never propagate.** What MAY propagate / be
  cached: `ProfileRecord`s and their fields (`identity`, `version`,
  `display_name`, `color`, `status`, `updated_ms`, and the `AvatarRef`
  = hash/size/mime). Image BYTES move ONLY via an explicit, on-demand
  `transport::fetch_blob` (triggered by a refresh / click). They are NEVER in
  gossip, store-and-forward, the `ProfileRecord`, or the ALPN profile response.
  Any code path that puts avatar bytes on the propagation path is a bug.
- **Types (`core-types`).** `AvatarMime { Png, Webp }` (stable `signing_tag()`
  bytes — never renumber); `AvatarRef { hash:[u8;32] (BLAKE3 of NORMALIZED bytes),
  size:u32, mime }`; `ProfileRecord.avatar: Option<AvatarRef>`. Decision: we
  EXTENDED the existing record (kept `color` + `version`, reused `ProfileStore`)
  rather than forking a second profile type.
- **Field caps (enforced in `core-types::validate_profile_fields` /
  `ProfileRecord::validate`, typed `ProfileError`, never panic).** `display_name`:
  1..=64 scalar values (`chars().count()`) AND <=256 UTF-8 bytes, non-empty after
  trim, no control chars. `status`: 0..=140 scalars AND <=560 bytes, no control
  chars. Counts are by SCALAR; the byte ceilings only bound wire/signing size.
  `color` is `#rrggbb`. `MAX_AVATAR_BYTES = 256 KiB`; `AVATAR_TARGET_DIM = 256`.
- **Signing input (unchanged scheme, extended).** `ProfileRecord::signing_bytes`
  is the hand-rolled, length-delimited `b"harmony-profile-record:v1" || …`. The
  avatar is appended (1-byte present-marker, then hash‖size‖mime tag) ONLY when
  `Some`, so avatar-less records keep byte-identical signing input and their old
  signatures stay valid. Sign via `identity::Keystore::sign_profile` (validates
  then signs); verify via `identity::verify_profile` (binds to the `IdentityId`
  = the Ed25519 verifying-key bytes; no commitment, no carried key).
- **Blob primitive (`transport`, wraps iroh-blobs `=0.103.0`, leaks nothing).**
  `serve_blob(bytes) -> [u8;32]` adds + PINS (own-blob tag) and returns the BLAKE3
  hash. `fetch_blob(provider, hash, expected_len) -> Vec<u8>` downloads from one
  peer; rejects if `expected_len` exceeds the cap up front, bao-verifies the stream
  against `hash`, and re-checks length + hash; unknown hash -> typed error.
  `read_blob(hash)` reads local bytes. GC TAG SCHEME: served own blobs are pinned
  under `OWN_BLOB_TAG_PREFIX‖hash`; FETCHED remote blobs are left UNtagged
  (collectable cache under the store's GC/TTL backstop). The store is in-memory
  (`MemStore`) this milestone — fetched avatars re-fetch after a restart.
- **Profile pull ALPN (`transport`).** `PROFILE_ALPN = b"harmony/profile/0"`:
  request = 32 identity bytes, response = present-marker ‖ opaque postcard record
  bytes (or `0` for unknown). `publish_profile_record(id, bytes)` /
  `fetch_profile(provider, id)`. Record ONLY — never avatar bytes.
- **Engine additions (still sans-io).** Intents: `set_profile(.., avatar:
  Option<AvatarRef>, ..)`, `refresh_profile(identity, PeerHint)`. Inbound (from
  runner): `on_profile_record_received(bytes, PeerHint)`,
  `on_avatar_fetched(hash, bytes)`, `on_avatar_fetch_failed(hash, reason)`. New
  effect lane `EngineStep.profile_io: Vec<ProfileEffect>` =
  `PublishOwnProfileRecord | RequestProfileRecord{identity,peer} |
  FetchAvatar{provider,avatar}`. New event `EngineEvent::AvatarUpdated{identity,
  hash}` (bytes verified + available). `PeerHint(Vec<u8>)` is OPAQUE peer
  addressing the engine echoes without interpreting (it has no transport types;
  the runner encodes/decodes a `PeerAddr`). Receive path verifies sig + fields +
  avatar-size cap (reject BEFORE any fetch) + last-writer-wins; the MLS-rail
  caches the ref but does NOT auto-fetch bytes (only the explicit pull, which
  carries a provider, does).
- **Runner (impure shell).** Image normalization lives HERE (`image =0.25.10`,
  default-features off): decode behind an 8 MiB pre-decode guard, downscale to
  256², re-encode PNG, reject if > cap, `serve_blob` -> `AvatarRef`. Maps the
  three `ProfileEffect`s to `publish_profile_record` / `fetch_profile` /
  `fetch_blob` (the latter two as detached tasks that feed results back via the
  internal channel). `RunnerHandle`: `set_profile_with_avatar`, `refresh_profile`,
  `avatar_bytes(hash)` (the existing 3-arg `set_profile` stays, avatar = None).

## Profile UI (milestone 1B, `harmony-app` + `harmony-runner`)
The GUI surface for 1A: an own-profile editor (name/status/colour/avatar) and
click-to-view peer profiles. The GUI holds ZERO protocol logic and never sees a
`ProfileRecord`.

- **Display-only view-model (the GUI boundary, in `harmony-runner`).**
  `ProfileView { identity, display_name, status, color, avatar: Option<AvatarImage> }`
  and `AvatarImage { mime, bytes }` carry render data ONLY — by construction NO
  signature / version / `updated_ms` / `PeerHint` / transport / iroh / openmls /
  postcard types. A destructuring test (`view_model_is_display_only`) is the
  compile-time purity guard. `RawImage { bytes, mime_hint }` is the GUI's staged
  upload. The avatar BYTES on a `ProfileView` are the endpoint of a fetch/serve
  (the 1A CORE INVARIANT holds): the GUI renders them as a self-contained base64
  `data:{mime};base64,…` URI (`app::profile::avatar_data_uri`, pure + golden-tested)
  so the webview makes no network request and never re-propagates them. No avatar →
  a fallback circle in the profile colour with the first display-name initial.
- **App↔runner surface (EXTENDED, not replaced).** Same `RunnerHandle` + single
  `mpsc::Receiver<EngineEvent>` stream. New handle methods:
  `set_own_profile(name, status, color, avatar_source: Option<RawImage>)` (the
  editor; a validation failure returns the core-types typed error for the GUI to
  render — the caps are NOT re-implemented in the GUI), `profile_view(id)` /
  `profile_views()` (build the view-model: cached record + any held avatar bytes),
  and `open_peer_profile(id) -> OpenedProfile { view, refreshing }` (cached view +
  whether a refresh fired). The view-model events stay the EXISTING
  `EngineEvent::ProfileUpdated` (text fields) + `AvatarUpdated { identity, hash }`
  (hash only — the engine never holds bytes, so the GUI rebuilds the view via a
  read-through). NEW soft event `EngineEvent::ProfileRefreshFailed { identity,
  reason }` is RUNNER-emitted (the card's "couldn't refresh" affordance), never a
  hard error.
- **Avatar bytes are fetched, not click-only.** The in-channel announce rail caches
  an `AvatarRef` but never fetches the image (1A invariant, unchanged). So the
  RUNNER auto-fetches: on every peer `ProfileUpdated` it sees off the wire (live
  frame or catch-up batch) AND on a profile open, it calls
  `Engine::fetch_avatar_if_missing(identity, provider)` — which emits `FetchAvatar`
  ONLY when we hold the ref but not the bytes, INDEPENDENT of record freshness. (The
  1A pull path fetched only on a strictly-NEWER record, so a peer that already had
  your record from the announce never pulled the image — the silent "avatar won't
  propagate" bug.) The provider is `resolve_provider` (a learned peer on a shared
  channel); the author serves its own bytes, so this works whenever the author is
  reachable (a hub's avatar reaches every spoke). Spoke→spoke in a pure star still
  can't fetch (no shared path, fetched bytes are not re-relayed) — an accepted v1
  limit.
- **Avatar tri-state (`set_own_profile`).** `avatar_source: None` KEEPS the current
  avatar (a text edit must never drop the picture); `Some` replaces it. Internally
  the `SetProfile` command carries `AvatarChange { Keep | Clear | Set(bytes) }`;
  `Keep` re-attaches the existing `AvatarRef`, so editing name/colour/status
  re-signs the same avatar into the bumped record. (The legacy 3-arg `set_profile`
  is `Clear`; `set_profile_with_avatar` is `Set`.)
- **PeerHint resolution (no identity↔endpoint map exists — the endpoint key is
  distinct from the MLS identity).** `open_peer_profile` resolves a provider as the
  first learned `PeerAddr` of a channel where the target is a member
  (`first_learned_peer`, pure + unit-tested). The profile responder serves any
  cached record, so a shared-channel peer is a valid provider; if none is
  resolvable (offline/unknown) it returns the cached view and fires NO fetch.
- **Own-avatar re-serve shim (stopgap pending FsStore, DEFERRED.md #24).** The blob
  store is in-memory, so a restart wipes served avatars. `RunnerConfig.avatar_dir`
  (the app sets `<data_dir>/avatars`) persists OUR normalized avatar bytes keyed by
  hex hash on `set_profile`; on startup `restore_own_profile` re-publishes the
  persisted own record to the profile responder AND re-serves its avatar bytes from
  disk (typed log + skip if the file is missing or mis-hashes; never panics) so a
  restarted peer answers pulls for itself before any edit.
- **Deps (EXACT pins, `harmony-app`).** `rfd =0.17.2` (already in the lock via
  dioxus-desktop; the native "Choose image…" picker uses only `AsyncFileDialog`),
  `base64 =0.22.1` (already present; also builds the data URI). Dioxus is `=0.7.9`.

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
