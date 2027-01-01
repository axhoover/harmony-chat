# CLAUDE.md — house rules for harmony-chat

You are working on **harmony-chat**: a peer-to-peer, end-to-end-encrypted,
serverless group chat written in Rust. Read this before making changes. For how the
system fits together (the two planes, end-to-end flow traces, and the design
rationale per crate) see **[ARCHITECTURE.md](ARCHITECTURE.md)**; for what is
deliberately unbuilt see **[DEFERRED.md](DEFERRED.md)**.

## What this is
- No hosted server. Peers connect directly (iroh). As long as one other peer is
  online, activity propagates.
- Spaces everyone with an invite can join. **A space == an MLS group (RFC 9420)**,
  via OpenMLS; its CHANNELS are op streams inside that one group (no MLS cost).
- Offline delivery is store-and-forward: online peers buffer and later replay
  the ordered, encrypted stream to peers that were offline.
- Real-time voice rides a SECOND, parallel **media plane** (SFrame over attested
  QUIC streams, keyed from the MLS group). See the two-plane note below.

## Crate map (who owns what — keep these boundaries)
Message plane:
- `core-types`  — pure domain types (message/channel/identity/profile/time, the `SignatureKey`). NO heavy deps.
- `sig`         — `harmony-sig`: THE signature scheme, hybrid Ed25519 + ML-DSA-44 (both must verify),
                  derived from one 32-byte seed, deterministic. Every signature in harmony (MLS, signals,
                  account log, certs, revocations, profiles, attestation) is made and checked here.
- `account`     — PURE identity-v2 account model (no I/O): the KERI-style account log (inception,
                  pre-rotation, recovery), root-signed device certs + revocations, `AccountRecord` merge,
                  and the self-contained `DeviceCredential` an MLS leaf / attestation carries.
- `identity`    — the keystore: this device's key, the account root (on every linked device), the
                  recovery phrase, unlock factors (password / OS-keychain "stay signed in" / passkey stub);
                  the real attestation signer.
- `crypto`      — OpenMLS wrapper. The ONLY crate that changes if we swap the
                  channel model (e.g. to Signal Sender Keys).
- `ordering`    — Lamport clock & causal order. Pure, deterministic, well-tested.
- `store`       — durable, ordered message log + persisted MLS state (redb). Auto-delete uses a
                  secondary `expiry_index` (range-scanned by the sweep, not a full MESSAGES scan) — ANY new MESSAGES-removal path MUST
                  also clean that message's index entry (see DEFERRED.md #33). Writes are
                  individually durable EXCEPT inside a `WriteBatch` (begin/end): the engine wraps
                  each hot entry point (`send_*`, `handle_inbound`, `apply_catch_up`, `tick`, `resend`) in one, so a
                  sent/received message costs ONE fsync, made before the step (and its outbound
                  frame) is returned — keep effects out of a batch until `end_batch` succeeds.
                  A batch is ONE redb write transaction (begun at its first write, committed by
                  the outermost `end_batch`; every read inside the batch goes through it, via
                  `with_read_txn!`), so it is atomic on disk; a backend error in any of its writes
                  rolls the WHOLE batch back and `end_batch` returns the error. Every store write
                  goes through `RedbStore::write`, never its own `begin_write` (a second write
                  transaction would deadlock against the open batch).
                  MLS group state is stored PER OpenMLS STORAGE ENTRY (`group_entries`, keyed
                  `space ‖ openmls key`), not as one blob: `crypto` diffs the provider's map
                  against a copy of what was last persisted (`SpaceGroup::state_delta` /
                  `mark_persisted`), so a message writes only the message-secrets entry (~2 KB),
                  not the whole state (which grows with member count). Mark a delta persisted only
                  after its write succeeded; a batch that fails to commit makes every group written
                  in it `forget_persisted` (next save is full).
                  Inside a batch the engine's `persist_group` only MARKS the space dirty; its
                  changed entries are written ONCE per dirty space just before `end_batch`
                  (`flush_dirty_groups`). A just-staged commit is the exception
                  (`persist_staged` writes at once so a failure can still roll it back).
                  A channel's group state is saved TOGETHER with the engine's record of any commit
                  staged in it (`save_state(space, GroupStateWrite, pending_commit)`, one txn), so a
                  restart RESUMES an in-flight commit instead of discarding it (DEFERRED.md #6c).
                  `fork_points` (`space ‖ epoch` → the group state as that epoch began, the last 4
                  epochs, ≤ 3 days) lets the engine roll back to heal a split (sync rule R18); a
                  point left by a change of leaves or context is never revived, so it keeps no state.
                  `blob_refs` (`space ‖ hash` → count) answers `MessageLog::blob_hashes` for the
                  blob GC keep-set without decoding the history.
- `relay`       — commit-conflict RESOLVER + store-and-forward (every online peer =
                  partial Delivery Service).
- `depot`       — `harmony-depot`: the optional always-on RELAY FOLDER of a space (docs/relay.md;
                  "Relay" in the UI, not the `relay` crate above). Sealing under a topic-key-derived key,
                  the folder layout (one append-only run folder per writer + per-device ack files), reader
                  cursors, the pure prune plan, and a WebDAV client (no redirects, size caps). The runner's
                  `loop_state/depot.rs` service drives it; the engine applies what it reads with
                  `Engine::apply_depot_frames`.
- `transport`   — iroh endpoint, iroh-gossip channels, iroh-blobs files, media carrier.
- `engine`      — headless sans-io client core that wires it all together.
- `model`       — `harmony-model`: PURE, order-independent folds of a channel's op log into what a
                  person sees (edits/deletes, reactions, the custom-emoji set, call lines, unread +
                  mentions). Depends on `core-types` only; the app renders its output.
- `runner`      — async shell: owns the engine, drives transport, schedules timers. NO protocol logic.
                  The loop is split into SERVICES under `src/loop_state/` (`membership`, `sync`,
                  `signals`, `call`, `screen`, `profiles`, `files`), each owning its state struct; a
                  new feature's runner work goes in its service, not in `mod.rs`. Every `EngineStep`
                  is `{ events, effects }`, dispatched IN ORDER by the one `drain` (an `Effect` names
                  its carrier; add a variant only for a new carrier). The app gets TWO streams: the
                  lossless, unbounded STATE stream (`RunnerHandle::events`) and the lossy MEDIA
                  stream (`RunnerHandle::media_events`: speaking, ping, screen, raw media). A new
                  high-rate, call-scoped event goes on the media stream (`media_stream::is_media_event`)
                  with an explicit drop policy; anything a person must not miss stays on state.

Media plane (SEPARATE from and PARALLEL to the message plane):
- `media-core`  — headless real-time media core. Sans-io like `engine`: no I/O, no
                  clock, no codec, no real crypto, no MLS/gossip/iroh type.
- `media-sframe`— REAL SFrame (RFC 9605) AEAD over RustCrypto, a drop-in
                  `FrameProtector` for `media-core`. The ONLY media crate that does crypto.
- `media-keys`  — the MLS-exporter → SFrame `base_key` BRIDGE. The ONLY crate touching
                  BOTH `crypto` (OpenMLS) and `media-sframe` (SFrame): derives the
                  per-epoch `base_key` + the RFC 9605 §5.2 KID structure. No OpenMLS type
                  reaches `media-sframe`; no SFrame label reaches `crypto`.
- `attestation` — PURE, sans-io protocol binding a transport `EndpointId` to an
                  `IdentityId` (domain-separated hybrid-signature challenge-response). Closes the
                  media plane's sender-auth gap (RFC 9605 §7.2). Names NO transport/iroh/
                  MLS/media type; the real signer lives in `identity`.
- `media-io`    — Opus voice codec + the `AudioSource`/`AudioSink` device seam + the pure
                  N-party PCM `mix` (saturating sum) + the `VoiceProcessor` (echo cancellation,
                  noise suppression, auto gain; pure-Rust WebRTC APM via `sonora`, #69). Sans-io.
- `media-cpal`  — REAL `cpal` microphone/speaker backend (impure). Implements `runner`'s `MediaBackend`.
- `screen`      — `harmony-screen`: the impure SENDER-side SCREEN-SHARE shell (milestone
                  screen-hwencode, M2 hardware/perf). macOS ScreenCaptureKit capture → INTER-FRAME
                  H.264 (a GOP with a periodic IDR every `2*fps` frames and P-frames between) →
                  a hand-rolled fragmented-MP4 muxer → one MSE-appendable segment per frame (a
                  keyframe carries the init `ftyp+moov+moof+mdat`; a P-frame is a `moof+mdat`
                  fragment), shipped on `CALL_SCREEN_TRACK` via the existing `send_media` with the
                  encoder's REAL per-frame `keyframe` bit. The encoder backend is the `H264Encode`
                  TRAIT: macOS picks the VideoToolbox HARDWARE encoder (`encode_vt`, scoped
                  `#[allow(unsafe_code)]`; VideoToolbox is C, so no libswift rpath) and Windows a
                  Media Foundation HARDWARE encoder transform (`encode_mf`: NVENC / AMF / Quick Sync
                  through the driver, BGRA→NV12 in `nv12.rs`, all COM on one owned thread, async
                  MFT events with a 500 ms deadline) when one opens, else the software openh264
                  `H264Encoder` (the only backend on Linux); a hardware encoder that FAILS
                  mid-share is replaced by openh264 for the rest of the share
                  (`ScreenEncoder::fall_back_to_software`). All emit identical Annex-B (SPS+PPS
                  inline before each IDR) so the muxer is backend-agnostic. Default is
                  "Original" (the source's own size, ≤ 3840x2160) / 30 fps, bitrate from pixel rate.
                  The codec + muxer are cross-platform; CAPTURE runs on macOS (`ScreenCaptureKit`,
                  `capture_mac.rs`) AND Windows (Windows.Graphics.Capture / WGC, `capture_win.rs` —
                  the crate's SECOND `unsafe`/FFI island for the D3D11 staging-texture copy/Map +
                  WinRT↔D3D11 interop, scoped `#[allow(unsafe_code)]`, audited blocks). Windows
                  capture has NO permission prompt (unlike macOS TCC), captures any monitor or one
                  window (the share picker, #86a); a whole MONITOR is captured through DXGI
                  Desktop Duplication (`capture_dda.rs`, recreated on `DXGI_ERROR_ACCESS_LOST`,
                  so it follows a game into EXCLUSIVE full screen, which WGC cannot; the pointer
                  is drawn in by the pure `pointer.rs`), with WGC as its fallback; runs on a dedicated WinRT-apartment thread, and shares the
                  `target_dimensions`/`even` helpers (now in `scale.rs`). Linux capture (PipeWire)
                  stays deferred. The receiver renders via a native `<video>` + Media Source
                  Extensions (the WEBVIEW decodes H.264; nothing in Rust does), so a non-capturing
                  peer (Linux) can still VIEW a share. Implements `runner`'s `ScreenBackend`.
                  Names NO MLS/gossip/iroh/SFrame type; raw frames in, opaque segment bytes out.

Shell / tooling:
- `app`         — Dioxus (`dioxus-desktop`) GUI. Thin: it drives `runner`, holds no protocol logic.
                  It writes a LOG FILE, `<data dir>/logs/harmony.log` (`logfile.rs`; 5 MB × 3 files, a week
                  at most, never sent anywhere). Every line passes `logfile::scrub` (links, IPs, ids, the
                  home folder); still NEVER log message text, names, keys, invite codes, relay links or
                  passwords. Settings → Advanced → "Detailed network logging" (off by default, this device
                  only) adds iroh/noq debug lines and keeps addresses and ids. The app's tracing target is
                  `harmony::…` (the binary's crate name), not `harmony_app`.
- `scrub`       — `harmony-scrub`: PURE, lossless removal of identifying METADATA from a photo or
                  video before it is sent (no I/O, no decoder, `thiserror` only). JPEG / PNG / WebP /
                  GIF are rebuilt without Exif, XMP, IPTC, comments and thumbnails, keeping pixels,
                  the colour profile and a one-tag Exif ORIENTATION (so photos stay upright); MP4 /
                  MOV and HEIC / AVIF are cleaned IN PLACE (same size, no re-encode: metadata boxes
                  become `free`, creation dates zeroed, Exif/XMP items emptied). A format it cannot
                  clean (TIFF, camera RAW, JPEG XL, a malformed file) is an ERROR, never a silent
                  pass-through; a camera telemetry track (GPS in GoPro/drone video) is a RESIDUAL.
                  The app's `media_prep` runs it on every attached photo/video and asks the sender
                  before sending anything it could not clean; on macOS a HEIC is first converted to
                  JPEG by the OS (`sips`), elsewhere it is cleaned and sent as HEIC (DEFERRED.md #122).
- `updater`     — `harmony-updater`: the UPDATE MANIFEST (unsigned by Alex's choice; trusted via HTTPS to
                  GitHub, docs/releasing.md), the verified staged download (size + SHA-256) and the per-OS in-place install. NO
                  networking (the app fetches and feeds it bytes) and NO protocol crate: it depends on
                  none of the planes. EVERY decision about what may be installed lives here.
- `sim`         — `harmony-sim`: TEST-ONLY multi-device SIMULATOR (docs/simulator.md). Real engines
                  (real MLS, relay buffer, `MemoryStore`) for several accounts and linked devices over an
                  in-memory network; a seeded schedule of posts, delays, lost frames, offline gaps,
                  restarts, catch-ups and commits, then a heal and a check of P1/P3/P4. `Sim` also drives
                  directed situations step by step. `tests/known_gaps.rs` asserts the gaps open TODAY
                  (the PR that closes one flips its test); `seeded.rs` holds what must pass now, and the
                  PR that closes a gap switches its dimension on there. Nothing depends on it.
- `xtask`       — dev task runner (`ci`) + release tooling (`release-manifest`, `release-verify`),
                  which reuses `updater`'s manifest code so what CI publishes is by construction what
                  the app accepts.

## The three things this design gets wrong if you're not careful
1. **MLS needs a single agreed Commit order; we have no central orderer.**
   Concurrent Commits WILL collide. `crypto` surfaces the collision (NEVER hides
   it by guessing); `relay` resolves it. See "Commit-conflict resolver" below for
   how the resolver is built and what it deliberately does NOT do yet.
2. **A passkey is NOT the messaging key.** WebAuthn credentials only sign
   challenges; they can't do key agreement. The passkey unlocks a locally-stored
   long-term signing key. (Passkeys are dropped for now, 2026-12-06.) The app is its own Relying Party.
3. **Store-and-forward replays an ORDERED stream, not one blob.** An offline
   peer missed group-state changes too and needs them in causal order to decrypt
   what follows.

## Coding standards
- No `unwrap()` / `expect()` / `panic!` in non-test code. Return typed errors
  (`thiserror`) and bubble with `?`. (The panic family is denied via
  `[workspace.lints.clippy]` in the root `Cargo.toml`, applied crate-wide.)
- `ordering`, `relay`, and the `crypto` conflict path MUST have deterministic
  unit tests that run with no network and no real crypto. Add a test with every
  behavior change.
- Keep the sans-io cores (`engine`, `media-core`) headless and testable against
  in-memory fakes (the `Transport` / `MessageLog` / `FrameProtector` traits). No
  I/O, no clock, no randomness — time enters only as a caller-supplied `now_ms`.
- Keep heavy deps (iroh, OpenMLS, webauthn) OUT of `core-types`.
- Run before every commit: `cargo fmt`, `cargo clippy --workspace -- -D warnings`,
  `cargo test --workspace`, and `cargo deny check advisories bans sources licenses`
  (the exact set CI runs via `EmbarkStudios/cargo-deny-action`; needs
  `cargo install cargo-deny --locked`). Adding a new dependency can introduce a new
  license/advisory that passes the other three but fails CI — catch it locally.
  Shortcut: `cargo xtask ci` runs this exact set fail-fast in one command.

## Preventing bugs (docs/preventing-bugs.md, 2026-12-25)
Almost every bug so far was found AFTER merge (GUI test rounds, reading code against a
model, the security audit, Alex), not by the ~1,100 tests: they never set up the situation
that broke. `docs/preventing-bugs.md` groups those bugs by cause. The rules:
- **Every bug fix starts with a failing test** that reproduces it (not only sync bugs), and
  the test name says what the user would have seen.
- **Prefer one test of an invariant over many examples.** A new test should cover a
  situation the suite does not set up yet (below), not repeat one it does.
- **Before opening a PR, answer the questions in `.github/pull_request_template.md`** for the
  change. Each is a group of past bugs:
  1. *Device or account?* Run it in your head with one person on TWO linked devices. Anything
     a device does or holds is keyed by `DeviceId` (see Sync model below).
  2. *Which carrier?* Does it still work if the op arrives by catch-up, the relay folder, a
     newcomer bundle, link history or a direct route, or arrives late? Obligations are
     level-triggered.
  3. *Lifecycle?* Quit, crash or restart halfway; offline throughout; removed, left, rejoined;
     a fresh store and a reopened one.
  4. *Who enforces it?* Every receiver, from agreed state only, also against a HOSTILE member
     sending what an honest client never sends. Test limits at limit−1, limit and limit+1.
  5. *Other builds?* What an older build does with it (skip, placeholder, or silently drop
     fields when it re-encodes). Bump `PROTOCOL_VERSION` / `SCHEMA_VERSION` as required.
  6. *App?* A command that must reach the runner is spawned with `spawn_forever` when the
     component that starts it can close (edit box, confirm, picker: cancelled three times).
- **A PR that bumps `PROTOCOL_VERSION` gets an adversarial review** (`/security-review` or an
  equivalent pass, findings in the PR) before it is marked ready.

## Dependency policy
- Add the fast-moving crates with `cargo add` so versions are real, not guessed.
- **Pin iroh / iroh-gossip / iroh-blobs to EXACT versions** — it's at 1.0-rc and
  the API is still moving (note `NodeId` -> `EndpointId`).
- This is an application: **commit `Cargo.lock`.**

## Platform support (cross-OS)
All wire protocol and cores are OS-agnostic; only the impure shell (`app`, `runner`,
`media-cpal`) touches the OS. Status per target:
- **macOS — reference / fully tested.** Two-person + cross-OS voice works live (cpal→CoreAudio,
  real SFrame over attested QUIC). N-party (3+) group voice now MIXES on playback (below).
  The device path is hand-tested here. **Screen share (inter-frame, M2) can ORIGINATE on macOS
  AND Windows** (ScreenCaptureKit / WGC capture); the encode/mux/render pipeline is validated end
  to end by unit tests, the live P-frame rendering + recovery path is hand-tested via the Part D
  screen-share checklist below (the webview MSE rendering of deltas cannot be CI-verified).
- **Windows — CI-built; real audio + screen share human-tested via the Part D checklist below.**
  cpal→WASAPI (shared-mode default is f32, covered by `media-cpal/src/convert.rs`). Screen-share
  capture is DXGI Desktop Duplication for a monitor and Windows.Graphics.Capture / WGC for a window
  (`capture_dda.rs` / `capture_win.rs`), encoded by a Media Foundation hardware encoder when one
  opens (software openh264 otherwise) — the Share control shows on Windows; the live WGC path is hand-tested
  (CI has no display). No build blockers known.
- **iPhone (iOS) — trial, CI-checked only (docs/ios.md).** The same app built with `dx serve
  --platform ios --device` from a Mac with a free Apple account; no wire, engine or store
  difference. Off on iOS: `rfd` (a `file_dialog` stand-in picks nothing), `arboard` (webview
  clipboard), `keyring` ("stay signed in" is a file, as on macOS), `notify-rust`, the update
  check, mDNS (raw multicast needs Apple's entitlement) and screen capture/watching. Voice
  calls work: `media-cpal`'s `ios_session.rs` (its one `unsafe` island, scoped
  `#[allow(unsafe_code)]`) sets the `AVAudioSession` to PlayAndRecord/VoiceChat with
  DefaultToSpeaker + AllowBluetoothHFP while a call's source/sink is open (the default
  category has NO microphone), and the app asks for the microphone before joining. The app
  says goodbye when it leaves the screen (`RunnerHandle::set_foreground`), except during a
  call (`background_modes = ["audio"]` keeps it running; goodbye when the call ends). Swipes (left on a
  message = reply, right = back to the drawer) are `crates/app/src/touch.rs`, injected on iOS
  only; they only press existing buttons, and a test checks the classes they press still exist. CI's `ios` job runs
  clippy for `aarch64-apple-ios`; keep new OS-specific code compiling there. Built and run on a
  real iPhone 12 (iOS 27, 2026-12-24): the window is NOT given the desktop size on iOS (it put the
  page in a 1280x800 frame), the keyboard inset is re-measured for a second after each viewport or
  focus change, the keyboard's form bar is hidden (`ios_keyboard.rs`, the app's one `unsafe`: it
  swaps `-[WKContentView inputAccessoryView]` for nil), and tapping or dragging the feed hides the
  keyboard. An iOS 27 SDK build traps at launch (no UIScene in tao); docs/ios.md has the stopgap. iroh must stay
  at 1.6 or later: 1.0's `netwatch`/`netdev` do not build for iOS with `libc` >= 0.2.190.
- **Linux — CI-built + unit-tested only; real-device audio is DEFERRED** (no test machine; see
  DEFERRED.md). cpal→ALSA compiles and unit tests pass in CI, but no one has driven a live call.

CI matrix (`.github/workflows/ci.yml`): `clippy` and `test` run on a `matrix.os` of
`[ubuntu-latest, windows-latest, macos-latest]` (`fail-fast: false`); `ios` runs clippy for
`aarch64-apple-ios` on `macos-15`; `fmt` and `deny` stay on
`ubuntu-latest` only (OS-independent). Linux installs GTK/WebKit + ALSA/opus headers via the
`./.github/actions/linux-deps` composite (gated `if: runner.os == 'Linux'`); macOS/Windows need
no apt.

**libopus is built VENDORED from source** on macOS/Windows: `opus =0.3.1` → `audiopus_sys 0.2.2`
tries `pkg-config` first, then falls back to compiling the bundled libopus via the `cmake` crate.
cmake + a C/C++ toolchain are preinstalled on the GitHub macOS/Windows runners, so no system
libopus is needed there. Linux uses the system `libopus-dev`. If a vendored build ever fails, fix
the cmake/toolchain discovery — do NOT swap the `opus` crate (pinned `=0.3.1`).

The bundled libopus ships a `CMakeLists.txt` with a pre-3.5 `cmake_minimum_required`, which CMake
4.x (on the runners + recent Homebrew/winget) hard-errors on. `.cargo/config.toml` sets
`CMAKE_POLICY_VERSION_MINIMUM = "3.5"` to shim it — needed for ANY macOS/Windows build without a
system libopus (CI and local), so keep it.

**`harmony-screen` build story (screen-share milestone).** `openh264 =0.9.3` builds Cisco's
OpenH264 VENDORED from source (`openh264-sys2`'s `cc` build) and — unlike libopus — needs NO nasm
or cmake (it skips the x86 assembly), so it compiles clean on all three CI runners with no extra
toolchain. Capture is `screencapturekit =7.0.1` (Apple-framework bindings, macOS-only, no cpal — so
it does NOT collide with `media-cpal`'s `alsa` link the way `scap` would). `screencapturekit`'s
Swift bridge references `@rpath/libswiftCore.dylib`; `.cargo/config.toml` adds `/usr/lib/swift` as
an rpath for both macOS triples so any binary linking `harmony-screen` (its tests AND the `harmony`
app) loads the system Swift runtime at launch. If `harmony-screen` ever fails to RUN on macOS with
`Library not loaded: @rpath/libswiftCore.dylib`, that rpath is the fix — keep it.

### Per-OS manual audio checklist (Part D — CI has no devices; a human must run this)
Real-device audio cannot be CI-verified. After CI is green, a human runs this on the target OS:

**Windows:**
1. Grant mic access: Settings → Privacy & security → Microphone → enable **"Let desktop apps
   access your microphone"** (the Windows analogue of macOS TCC). Without it, capture is silent.
2. Two instances on one box: separate `HARMONY_DATA_DIR` each, same VOICE channel (speaker icon in the
   channel list; a new space has "General"), both Join → audio
   both ways. (Native-rate device open lets them share one device; we never force 48 kHz.)
3. **Cross-OS interop (headline):** one macOS + one Windows instance in the SAME call over
   `HARMONY_NET=internet`. Wire protocol is identical, so it exercises both audio backends at once.
4. Device picker: WASAPI devices listed in Settings → Audio, selectable, and the choice sticks
   across a restart.
5. Device-change recovery: unplug / switch the output device mid-call → capture/playback recover
   within ~1 s (error-callback → rebuild flag → re-resolve, in `media-cpal` device/source/sink).
6. **Echo cancellation (#69):** both instances on SPEAKERS (no headphones), Settings → Audio → Echo
   cancellation ON (the default): the far end must NOT hear itself back after ~1 s of talking (AEC3
   converging). Turn it OFF mid-call → the echo returns at once; back ON → gone again within ~1 s.
   Noise suppression: a fan / keyboard near the mic is audibly quieter on the far end at High than Off.

**Linux:** real-device audio is DEFERRED (no test machine). Leave it CI-built + unit-tested only;
do NOT claim it works. When a machine is available, mirror the Windows checklist (ALSA/PulseAudio
device names will be noisy — see DEFERRED.md).

**Identity v2 / device linking (CI has no GUI — a human MUST run this once per release):**
1. Fresh data dir → **New account** → the 24-word recovery phrase shows ONCE; "I wrote it down" enters.
2. Second instance (separate `HARMONY_DATA_DIR`) → **Link to an existing account** → a `harmony://link/…`
   code shows. On the first instance: Settings → Devices → paste → both screens show the SAME 6-digit
   number → confirm on both. The new instance opens with the same channels and their history and posts
   as the same person; Settings → Devices lists both.
3. A wrong / expired (>5 min) code fails cleanly on both sides; "No, cancel" on either side aborts.
4. Remove the second device from the first: the second shows "This device was signed out"; peers stop
   showing its messages; "Erase this device and quit" wipes it.
5. **Stay signed in** checked → relaunch skips the password (macOS: a user-only file in
   `<data dir>/signed-in/`, never the Keychain, so updates ask nothing / Windows Credential
   Manager / Linux Secret Service); Settings → Devices → "Sign out and quit" → relaunch asks again.
6. **Recover with phrase** on a fresh data dir with the phrase from step 1, then rejoin a channel by
   invite → once the old devices see the rotated record (they share that channel) they are signed out.

**Accessibility (CI checks contrast and markup, but no screen reader runs in CI, so a human
runs this once per release):**
1. Keyboard only (no mouse): create an account, join a space, send, edit (Up in an empty
   composer), reply/react/delete via arrow keys + R / + / Delete on a message, switch
   channels (Alt+Up/Down, Ctrl/Cmd+K), open and close Settings, start/leave a call, open a
   member's volume menu (Shift+F10), share a screen. Focus is always visible and never lost
   when a dialog closes. F6 cycles spaces → messages → composer → members.
2. **VoiceOver (macOS):** the rotor lists the landmarks (navigation, main, complementary) and
   the channel heading; an incoming message in the open channel is spoken once ("Alex:
   lunch?"); a mention elsewhere interrupts; a catch-up burst is ONE line ("14 new messages
   in #general"); every button has a spoken name; mute reads "Mute microphone, pressed".
3. **NVDA (Windows):** the same script; the message list moves with Up/Down in focus mode.
4. **Windows High Contrast on:** presence dots (shapes), selection, focus ring and the
   speaking ring are all still visible.
5. OS "reduce motion" on: the typing dots and syncing pulse are still; "increase contrast"
   (macOS) switches to the high-contrast palette.
6. Ctrl/Cmd + to 200% and the largest text size: nothing clipped or overlapping at a
   1280px-wide window.
7. **Orca (Linux):** best effort; note what works.

**Screen share (macOS, inter-frame M2 — CI has no display + cannot verify webview MSE rendering of
P-frames, so a human MUST run this):**
1. **Screen-recording permission:** the FIRST time you press Share, macOS shows its
   screen-recording prompt (System Settings → Privacy & Security → Screen Recording — the
   analogue of the mic TCC gate). Grant it (you may need to relaunch). Until granted, no frames flow.
   The picker checks first (`harmony_screen::capture_access`): without the permission it shows
   "Harmony isn't allowed to record your screen" and **Ask macOS for permission**
   (`request_capture_access`: `tccutil reset ScreenCapture <own bundle id>`, only from the
   bundle, then the system prompt). After an UPDATE of an ad-hoc sealed build this is the
   expected path (macOS keeps the grant against the old build's code hash); with the
   optional self-signed release identity (docs/releasing.md) the grant survives updates.
2. Two instances in one channel + call (separate `HARMONY_DATA_DIR` each). On instance A press
   **Share screen** (monitor icon in the call controls) → the PICKER opens (#86a): "Screens" then "Windows", each with a thumbnail (filled in
   within a second or two; macOS 13 shows placeholders). Pick the screen, or one window, and press
   Share (or double-click a card). Closing the picker with Cancel starts nothing. With a window
   shared, the watcher sees ONLY that window (move another window over it: the watcher still sees
   the shared one); resize it and the picture follows at the window's NEW shape (never stretched:
   on Windows the stream restarts at the new size); close it and the share ENDS
   by itself (A's button flips back with a notice; B's tile reverts).
   A's OWN tile shows a self-PREVIEW of what it's sharing; on B's call view A's tile switches from
   avatar to a live `<video>` within ~1 s, ~12 fps. **Inter-frame (M2): the video must render
   SMOOTHLY with deltas — no per-frame flash/backtrack and no smear that clears at the next
   keyframe** (the JS appends every segment in order, one at a time, and the init only when it
   changes; re-init-per-frame would flash, a dropped or reordered P-frame smears).
3. **Mid-call joiner re-sync (M2):** with A already sharing, have B JOIN the call (or A start sharing
   while B watches) → B's `<video>` must start within **≤ ~2 s** (it waits for A's next periodic IDR;
   a P-frame seen before the first keyframe is undecodable and is held/skipped, not rendered garbled).
4. **Loss recovery (M2):** under packet loss (e.g. flaky network, or kill+restore a peer's path
   briefly), a dropped P-frame freezes the picture, then it RECOVERS at the next keyframe (≤ ~2 s) —
   it must never render corrupt/blocky macroblocks indefinitely (media-core drops to the next
   keyframe rather than feeding the decoder a P-frame with a missing reference).
5. **Bandwidth (M2):** inter-frame should use **noticeably LESS** bandwidth than M1 all-intra for a
   mostly-static screen (compare call-stats bytes/s while idle vs. while scrolling) — the whole point.
6. **Self-feedback:** A's own tile rings (speaking indicator) when A talks — confirms the mic is
   live, even with no remote peer.
7. **Watcher controls (call stage):** on B, opening the voice channel shows the black call STAGE
   with A's share in focus at its own aspect (an ultrawide share is letterboxed, never stretched)
   and the other tiles in a strip below (hideable); the layout button switches to the grid. The
   channel's chat is a closed side panel (badge for new posts). **Full screen** (button or
   double-click) covers the WHOLE monitor, controls fade after ~2.5 s, Esc leaves. Opening a text
   channel during the call shows a draggable MINI PLAYER that snaps to a corner and remembers it;
   the picture keeps playing through every switch (no wait for a keyframe).
8. **Stop:** press **Stop sharing** (crossed-out monitor icon) on A; A's tile on B reverts to the avatar AT ONCE (the
   explicit stop signal, #85a; it falls back to the ~2 s idle-timeout only if that signal is lost).
   A's own self-preview tile also clears at once.
9. End-call / leave / A going offline also drops A's video tile.
9b. **Watching (protocol v27):** with auto-watch OFF on B (Settings → Voice & video), B's tile for A
    shows a Watch button and call stats show no screen bytes reaching B; Watch → video within ~1 s
    (a forced keyframe), and A's own tile reads "1 watching"; hover → Stop watching → the tile goes
    back to the Watch button and A reads no watchers. **Adaptive bitrate:** throttle A's upload
    (e.g. macOS Network Link Conditioner at ~2 Mbps) while sharing a busy screen: within a few
    seconds A's log shows "screen share bitrate retuned" downward and B's picture stays live
    (softer, not frozen); lift the limit and it climbs back over the next ~10-60 s.
10. **Cross-OS view:** a LINUX peer (no capture support) still SEES a macOS/Windows peer's share
    (render is the cross-platform `<video>`/MSE path); it just cannot originate one (the Share
    control is hidden where capture is unsupported).

**Screen share (Windows, WGC — CI has no display + cannot verify webview MSE rendering, so a human
MUST run this). Mirrors the macOS checklist; the Windows-specific deltas:**
1. **No permission prompt:** unlike macOS TCC, WGC has NO screen-recording gate — the FIRST press of
   **Share screen** starts flowing frames immediately (no relaunch). If a yellow capture border appears,
   that is Windows' WGC indicator; we disable it best-effort (`SetIsBorderRequired(false)`), but an
   older Windows build may still show it (acceptable). A whole-monitor share uses Desktop
   Duplication, which shows no border.
1b. **Hardware encoder + exclusive full screen:** the log names the encoder ("screen encode: Media
   Foundation HW", with the driver's encoder name); a busy game shared at Original size stays near
   30 fps. Share the whole monitor, then put a game into EXCLUSIVE full screen and back: the
   watcher's picture follows the game (at most a short freeze while Windows switches modes), never a
   black or frozen tile.
2. **Originate from Windows:** two instances in one channel + call → on the Windows instance press
   Share → the picker lists every monitor + app window (with thumbnails); share a monitor, then one
   window (same expectations as macOS item 2, including the auto-stop on close). The watcher's
   tile switches avatar→`<video>` within ~1 s and renders SMOOTHLY with deltas (no per-frame flash).
3. **Cross-OS headline:** a Windows SHARER + a macOS WATCHER (and vice-versa) over
   `HARMONY_NET=internet` — the wire/keying/carrier/MSE path is identical, so a macOS peer decodes a
   Windows-captured share and a Windows peer decodes a macOS one.
4. **Mid-call re-sync / loss recovery / stop:** same as macOS items 3/4/8 (periodic IDR re-syncs a
   late joiner ≤ ~2 s; a dropped P-frame freezes then recovers at the next keyframe; Stop reverts the
   tile at once via the explicit stop signal, #85a).
5. **Downscale sanity:** on a high-DPI / >720p monitor the shared video must look correct (the v1 CPU
   nearest-neighbour downscale to the capped height) — no skew/tearing/wrong-aspect (a stride-handling
   bug in the staging-texture row copy would show as a sheared image).
6. **Echo cancellation:** same as the Windows audio item 6 above (speakers, no echo with AEC on).

## Releases and in-app updates (docs/releasing.md, DEFERRED.md #94)
- **A release is cut BY HAND (Alex, 2026-12-10): Actions → release → Run workflow on `main`, with a
  bump of `patch` (default) / `minor` / `major`.** Merges do NOT release. The version is the newest
  PUBLISHED release moved up by that bump (`cargo xtask release-next`, unit-tested), or
  `[workspace.package] version` if that was set higher by hand; a pushed `v<x.y.z>` tag on main
  releases that exact version. Nothing is committed (`main` only takes PRs): the build jobs stamp the
  version into `Cargo.toml` before building, so `Cargo.toml` may lag the released number. Versions are
  exactly `major.minor.patch` (`harmony_updater::Version` is strict; a suffix would be refused by the app).
- **The GitHub release IS the update feed, and there is NO release signing key (Alex, 2026-12-08,
  as in their FreeTube fork).** Builds are unsigned (approved once on first launch) and
  `harmony-update.json` (version + per-target asset name, size, SHA-256) is NOT signed: the trust
  anchor is HTTPS to GitHub plus everyone who can publish a release on the repo, so GitHub account
  and branch-protection hygiene IS update security (trade-off written up in docs/releasing.md). Do
  not re-add a key without asking Alex. Build jobs have a read-only token; only `publish` writes the
  release; releases are built only from `main`. Load-bearing rules, unit-tested in `harmony-updater`
  and `crates/app/src/updates.rs`: every update request and redirect stays on HTTPS to a GitHub host
  (`updates::is_github_host`); install only a STRICTLY NEWER version; never take a URL or a path from
  a manifest or a server response (URLs are built from the manifest's version + a validated file
  name); cut a download off at the promised size and keep it only if size and SHA-256 match; verify
  the staged file AGAIN right before installing.
- **Asset names are a contract** between the workflow and `harmony_updater::target::asset_name`
  (`Harmony-<v>-<target>.<ext>`); so is the macOS bundle identifier (`install::BUNDLE_IDENTIFIER` ==
  `crates/app/Dioxus.toml` `[bundle] identifier`, checked by the workflow before it publishes).
- **macOS code identity:** releases are sealed ad hoc unless the OPTIONAL self-signed identity
  secrets (`MACOS_SIGNING_P12`, `scripts/macos-signing-cert.sh`) are set; that certificate only
  keeps TCC permissions (screen recording, mic) across updates. It is NOT an update key: never
  let the updater trust it.
- **Only a release build replaces itself** (`HARMONY_RELEASE_BUILD` set at compile time by the
  workflow → `updates::RELEASE_BUILD`). `cargo run` and a `.deb` install only ever show a link.
- The install order in the app is: put the new version in place, THEN shut the session down, THEN
  start the new version and exit (two processes must not open the store at once).
- The per-OS install (bundle swap / AppImage rename / MSI helper script) cannot be CI-verified: a human
  runs the hand test in docs/releasing.md after the first release and after any change to
  `crates/updater/src/install.rs`.

## Scope discipline
The original build-order spec (identity+unlock → one MLS channel → persistence →
store-and-forward → multiple channels → UI → media plane) is complete. The discipline
that still binds new work:
- **Keep the crate boundaries above** — especially the two-plane separation and the
  one-way `media-keys` bridge (no OpenMLS type into `media-sframe`; no SFrame label
  into `crypto`).
- **The app-frame wire is ONE versioned, kind-tagged envelope (frame version 3, protocol v12).**
  The post-decrypt plaintext is `[FRAME_VERSION=3] ‖ postcard(AppEnvelope { kind: u32, body })`
  (`crates/engine/src/engine/codec.rs`, the ONLY app-frame decoder; `relay` forwards opaque
  ciphertext and `store` logs typed `Message`s). Envelope kinds are an APPEND-ONLY registry
  (`KIND_CHAT`=0 / `KIND_PROFILE`=1 / `KIND_ACCOUNT`=2; 3 to 7 were the beats, now retired to the
  signal lane below; `KIND_OP`=8 is a chat op with its per-device number, read only since
  `KIND_LINKED_OP`=9 added its link, see the acknowledgements rule below): never reorder or renumber, and new
  wire info rides a NEW kind, NEVER a positional field on an existing wire struct. A kind this build
  does not know is SKIPPED (`decode_numbered` → `Ok(None)`, one `Warning`, the ratchet still
  advances). The version byte is the hard boundary: any other value is a typed error, and no older
  frame form is read (refresh rule: no deployed peers).
- **Every logged message rides `KIND_CHAT` (or `KIND_OP`, numbered) as `WireMessage { time, lifetime_ms, content_kind,
  content_body }`, and the RECEIVER derives its id, author and space.** `content_kind` is from
  the append-only `codec::content_kinds` registry (`POST`=0 / `EDIT`=1 / `DELETE`=2 /
  `REACTION`=3 / `EMOJI`=4 / `CALL`=5 / `LEAVE`=6 / `CHANNEL`=7 / `ADMISSION`=8 / `PIN`=9 / `VOTE`=10 / `POLICY`=11 / `MODERATE`=12 / `PERSONAL`=13; renumbered at protocol v12 when
  Text/File/Mention/Reply merged into ONE `Post { text, mentions, reply_to, attachments, channel }`);
  a new `Content` variant takes
  the next number and adds an arm to `encode_content` + `decode_content`, plus a row in
  `Content::validate` (the per-kind rules: non-empty post, ≤ `MAX_POST_ATTACHMENTS` files, ≤
  `MAX_MENTIONS`, valid file refs, valid custom emoji, a sane unicode glyph). Every send goes through
  ONE engine entry point, `Engine::send_op(space, Content, lifetime_ms, now_ms)`, which refuses
  `Unknown` and anything `validate` rejects BEFORE any clock tick / ratchet step / local echo, and
  applies the edit/delete ownership check; the receiving folds (`harmony-model`) skip an op that
  fails `validate`, so both ends agree on what counts. The `Content` enum's own
  order is a STORAGE detail (behind the store's schema version), not a wire contract. The author is
  the MLS-authenticated sender's account, the channel is the group the frame arrived on, and
  `MessageId = BLAKE3("harmony-message-id:v2" ‖ author ‖ len‖channel ‖ logical ‖ content_kind ‖
  len‖content_body)` over the WIRE bytes (`message_id_raw`), so author binding, channel binding
  and content addressing hold BY CONSTRUCTION (nothing to check, nothing to forge). An unknown
  `content_kind`, or a body that does not decode CANONICALLY (re-encode must equal the bytes),
  becomes `Content::Unknown { kind, raw }`: a visible "unsupported message" placeholder that is
  stored, forwarded, and hashes to the sender's id. `Content::Unknown` is DECODE-ONLY:
  `encode_payload` refuses to send it (`EngineError::UnsendableContent`). A new NESTED variant
  inside an existing body (e.g. a new `EmojiRef` inside `Reaction`) makes that body non-decodable
  on an older peer, so it degrades to the placeholder too.
- **Ephemeral member state rides the SIGNAL LANE, not the MLS application ratchet (since protocol v11).**
  Since protocol v13 there are TWO signals: `Signal::State(MemberState { online, availability,
  custom, sharing_screen, protocol, sent_ms })`, a member's WHOLE ephemeral state in one beat
  (presence, manual status, screen share and protocol version), and `Signal::Typing(TypingBeat)`;
  protocol v27 added `Signal::Watching(WatchBeat)` (see the watchers rule below) and protocol 29
  `Signal::Reach(MediaReach)` (where to dial a device for a call, see the call rule below), and
  protocol 30 `Signal::Ack(AckBeat)` (what a device holds, see the acknowledgements rule below).
  They are encoded as `[SIGNAL_VERSION=1] ‖ postcard(AppEnvelope { kind, body })` with their own
  append-only registry (`codec::signal_kinds`: `TYPING`=4 / `STATE`=5 / `WATCHING`=6 / `REACH`=7 / `ACK`=8 / `REPAIR_ASK`=9 / `REPAIR_OP`=10; 0 to 3 were the separate
  presence/version/status/screen-share beats, RETIRED, never reused; an unknown kind is skipped
  quietly). `MemberState` is FROZEN so every later build can still read `protocol`: new member-state
  information rides a NEW signal kind, never a new field. The beat is sent on every heartbeat
  (`Engine::send_member_state`, from the runner's `beat_space`: periodic sweep, (re)connect,
  reply handshake), at once on a change (`Engine::set_status` + a beat; `Engine::send_screen_share`),
  and with `online = false` as the goodbye; a receiver that missed a change converges within one
  heartbeat. Each field keeps its own reorder guard and FLIP-ONLY event (`apply_member_state` →
  `PresenceChanged` / `PeerVersionAhead` / `StatusChanged` / `ScreenShareChanged`); a beat with an
  invalid `custom` is dropped whole with a `Warning`. Signals are sealed by `crypto::SpaceGroup::seal_signal`
  (`crates/crypto/src/signal.rs`): key = MLS exporter `"harmony signal v1"` per epoch,
  XChaCha20-Poly1305 with a random 192-bit nonce (no counter, no persistence), and a hybrid Ed25519 + ML-DSA-44
  signature (`harmony-sig`) by the sending leaf's key inside the ciphertext, bound to group id, epoch and leaf. The
  frame goes out as `TAG_SIGNAL`=0x02 (`relay::frame_signal`), which store-and-forward NEVER
  buffers. `open_signal` verifies under the leaf's key in that epoch's roster (one member cannot
  forge another's state), rejects our own leaf, accepts the PREVIOUS epoch only from a device that
  still has a leaf now (a removed member cannot keep talking), and returns
  `CryptoError::SignalEpochUnknown` for anything else (ignored: signals repeat). The engine then
  checks `device_is_valid` (revocation) and applies the beat. A beat costs one
  signature + one AEAD and NO ratchet step, NO group-state write and NO fsync on either side
  (`tests/durability.rs::signals_cost_no_disk_writes`). Forward secrecy for signals is per EPOCH,
  not per message (accepted for ephemeral state; chat keeps MLS's). This is the one new
  cryptographic construction in the core plan: treat changes to it like the attestation protocol.
- **Peers advertise a protocol VERSION and the UI warns on skew.**
  `harmony_engine::PROTOCOL_VERSION: u32` (= 32) is this build's wire generation; **BUMP IT ON
  EVERY WIRE-FORMAT CHANGE** (a new envelope or signal kind, a new `content_kinds` entry, any change
  to an existing wire struct). It is advertised as `MemberState::protocol` on every member-state
  beat (never logged, never relay-observed). On receipt the engine
  records the sender's version per `(channel, identity)` and, when it is `> PROTOCOL_VERSION` and
  NEWLY ahead, emits a FLIP-ONLY `EngineEvent::PeerVersionAhead`; the app shows it as the
  top bar's dismissible "Update available" status chip. Receiver-side only (capability negotiation stays deferred, #93/#61).
- **The store refuses a database from another schema (`store::SCHEMA_VERSION`).** `RedbStore::open`
  stamps a new database with `SCHEMA_VERSION` in the `meta` table and refuses any other version,
  or an unversioned database that holds data, with `StoreError::SchemaMismatch`. There are NO
  migrations or backfills: **BUMP `SCHEMA_VERSION` on any change to a stored layout**, including
  any change to `Message`/`Content` (stored as postcard). (= 15 still: `Content::Personal` is the LAST variant so stored rows keep their encoding, and a stored `JoinTicket` without `followed` reads as not followed (`decode_join_ticket`); direct conversations added only new rows, and `decode_space_context` reads a stored context that predates `SpaceContext.direct` or `SpaceContext.parent` as `None`; 15: the relay file buffer limits `DepotConfig::{media_mb, media_file_mb}` in the stored group context; 14: relay joins (`JoinTicket.{relay, topic_check}`, relay-routed mailbox Welcomes and pending-add routes); 13: `CallEvent::{Join, Leave}(ChannelId)` and `SpaceContext::banned`; 12: the `RELAY_COMMITS` durable commit buffer; 11: `CallEvent::{JoinIn, LeaveIn}`; 10: `Content::Moderate` and `ChannelChange::Private`; 9: 32-byte `SpaceId` keys,
  `Content::Admission`, the `JoinTicket` membership slot; 8: pins, poll votes, `Post.{thread,poll}`, channel topics/arrangement and `Content::Policy`; 7: the `CHANNEL_LINES` + `SPACE_META` indexes behind lazy history windows; 6: hybrid Ed25519 + ML-DSA-44
  tables, `MESSAGE_IDS` (id → logical, so `get`/`remove` never scan), `TARGETS` (target → the edits,
  deletes and reactions that name it, `MessageLog::targeting`) and `BLOB_REFS` (blob hash → how many
  messages reference it, `MessageLog::blob_hashes`); and per-entry MLS group state (`GROUPS` +
  `GROUP_ENTRIES`). Like `expiry_index`, EVERY MESSAGES-removal path must clean all of them;
  `redb_store::LogTables` keeps the row and all six indexes (now also `CHANNEL_LINES` and `SPACE_META`) in one write and is the only way the
  store touches them.)
- **Leaving notifies the other members, and ONE member removes the leaver (#35).** `do_leave` first
  broadcasts a logged `Content::Leave` (content kind `LEAVE`=6, empty body) via
  `Engine::announce_leave`, which is NEVER deferred and NOT echoed (the log is about to be purged),
  then keeps the overlay up for `LEAVE_FLUSH_GRACE` so gossip can hand it on. Leaving is per ACCOUNT:
  a receiver marks every leaf of the author's account as DEPARTING (`Engine::on_leave_op`), and the
  author's other devices get `EngineEvent::AccountLeftSpace` and leave quietly (no second `Leave`).
  Departing leaves are removed by the SAME single designated member as revoked ones
  (`remove_revoked_leaves`), so leaving adds no concurrent commit (#5). The departing set is durable
  (`MembershipSlot::Departures`) because the `Leave` is processed once (MLS refuses a replayed frame),
  and every epoch advance prunes it (`prune_departures`). An inviter QUEUES a KeyPackage from a seated
  device that is departing (a returning device) until the old leaf is gone, instead of skipping it as a
  reconnect. `harmony-model` folds each `Leave` into a "left the space" line (`Departures`).
- **Invites v2: random space ids, a space CONTEXT in the MLS group context, invite KEYS (#117).**
  `SpaceId([u8; 32])` is random (OS RNG, `RunnerHandle::create_space(name)`); a name is display
  only. `SpaceContext { meta, invites, approved, roles }` rides group-context extension
  `crypto::SPACE_CONTEXT_EXTENSION` (0xF0A1, `[1] ‖ postcard`, listed in RequiredCapabilities):
  every member agrees on it per epoch and a joiner gets it in the Welcome. Change it ONLY with
  `Engine::edit_space_context(ContextEdit)` (a normal pending commit; the runner queues edits behind
  the in-flight gate and re-originates one whose commit lost); every foreign change passes the
  crypto `ContextGuard` → `authorize_context_change` before merge (THE roles hook; `roles` is opaque
  here). An invite link carries a 32-byte seed of a `harmony-sig` hybrid key; the context lists its
  `InviteKey` (BLAKE3 id of the public key). A joiner's KeyPackage request carries an `InviteProof`
  signed over the space and BLAKE3(KeyPackage); `Engine::admission` decides Admit / NeedsApproval /
  Refused (a new device of a member account needs no invite) and the runner re-checks at issue time;
  `Engine::add_member_admitted` bumps `uses` and consumes the approval INSIDE the add commit. Approval
  mode logs `Content::Admission(Request)` (folded by `harmony-model::fold_join_requests`) and a member
  approves with `ContextEdit::Approve`. The joiner keeps a durable `JoinTicket` (MembershipSlot 3).
  A link holder can fetch a `SpaceCard` preview with a proof over its own endpoint id.
  Discovery has NO global index: the app's Discover dialog lists invite links posted in your
  spaces, and a space's claimed `SpaceMeta.domain` is shown only when that domain's
  `_harmony.<domain>` TXT records list the space (`core-types::domain`, looked up by
  `transport::lookup_domain`); a domain's records may also publish invite links. A domain
  label grants nothing in the space.
- **A space's PICTURE is `SpaceMeta.icon`, a `FileRef` in the agreed context.** Set with
  `RunnerHandle::set_space_icon` (Manage space, a `SetMeta` context edit): the person frames
  the picture in the app's crop step (`app/src/picture_crop.rs`, shared with the profile
  picture; the webview shows only the runner's `picture_preview`), and the runner cuts that
  `SquareCrop` from the upright original, scales it and re-encodes it to an 8-bit 256 px PNG
  (`runner/src/picture.rs`) BEFORE serving it, so no metadata of the original travels. `SpaceMeta::validate` → `validate_space_icon` (PNG / WebP / JPEG, ≤
  `MAX_SPACE_ICON_BYTES` = 256 KiB) runs on every context, so every member refuses a commit
  with any other icon. Only the reference rides the commit; members fetch the bytes from
  learned peers of the space or the relay's file buffer (`loop_state/space_icons.rs`), and
  `Engine::referenced_blob_hashes` / `space_blob_hashes` include it. The app shows it in
  the rail (`nav::SpaceAvatar` / `space_icon_src`) once held, initials until then.
- **Roles and permissions live in the space context; the ENGINE gates every logged op (#118).**
  The context's `roles` slot holds `[ROLES_VERSION=1] ‖ postcard(RoleTable)` (`core-types/src/roles.rs`,
  PURE): one `owner` (every permission, rank 0), `roles` in RANK order (highest first), `everyone`
  (what a member with no role may do), and per-account assignments. `Permissions` is a `u64` bit set
  with APPEND-ONLY bits (never renumber; `ADMINISTRATOR` implies all). The founder's
  `create_space` writes `RoleTable::founded_by(me)`; an EMPTY slot means "everyone may do
  everything", and a slot this build cannot read is `RoleTable::sealed()` (nothing that needs a
  permission is allowed). Change it ONLY with `ContextEdit::Roles(RolesEdit)` through
  `edit_space_context`; every member's `authorize_context_change` re-derives what the COMMITTER
  could do under the OLD table (`RoleTable::authorize_change`: Manage roles, only strictly BELOW
  your own rank, never granting a permission you lack, role ids never reused, only the owner
  transfers ownership) and also gates the rest of the context (Manage space for the name, Create
  invites / Manage invites, Admit members for approvals). A logged op needs
  `roles::permission_for(&Content)` (the ONE table: add a row with every new `Content` variant):
  `send_op` refuses with `EngineError::NotPermitted`, a queued send is re-checked when it is
  flushed, and the INBOUND path drops an op its author was not allowed to send (never stored, a
  `Warning`). An op is judged by the roles of the epoch it was SENT in (`Engine::permitted_at`):
  a message decrypts in its own epoch, or in the PREVIOUS one while `crypto::SpaceGroup` keeps
  it (in memory, `PAST_EPOCH_KEEP_MS` = 10 minutes, docs/sync-model.md D1; OpenMLS's own
  `max_past_epochs` stays 0, so no message write grows), judged by THAT epoch's context and
  roster, so every member judges an op against the SAME table whichever side of a commit it
  arrives on: an op in the log WAS permitted, and `harmony-model` folds need no role knowledge.
  A ban also drops the target's previous-epoch frames (`banned_since`), and a previous-epoch
  op must ALSO come from an account still seated and be allowed by the CURRENT roles
  (`Engine::still_permitted`, logic review L13), so a kick or demotion takes effect at once.
  NEVER derive authority from folded ops (a newcomer's history bundle carries no author
  signatures); authority is the MLS group context only. A moderator removes someone else's message
  with `Content::Moderate { target, author }` (kind `MODERATE`=12): `permitted` checks
  `RoleTable::may_moderate` (Manage messages AND a strictly higher rank than `author`, so never
  the owner's or a higher role's post), and the removal counts only against a target whose REAL
  author is `author` (engine erasure, `already_deleted`, and the `harmony-model` folds), so it
  erases like a `Delete` and hides in either arrival order. The app's Roles dialog
  (`app/src/roles_ui.rs`) only hides controls; it decides nothing.
- **Bans live in the space context (`SpaceContext::banned`, protocol v23).** `ContextEdit::Ban(
  BanEntry { account, by, at_ms })` / `Unban(account)`; `Engine::ban_member` / `unban_member`, or
  the app's Space settings → Members. `authorize_context_change`: a NEW ban needs
  `RoleTable::may_ban` (`BAN_MEMBERS` = bit 16 and a strictly higher rank; never oneself or the
  owner) and `by` == the committer; an existing entry never changes in place; lifting one needs
  `BAN_MEMBERS`. `edit_space_context` puts every banned account that still has a leaf into the
  SAME commit as Remove proposals (`SpaceGroup::update_space_context_removing`), so no epoch has
  the account banned yet seated, and `authorize_commit` lets anyone remove a leaf of an account
  banned in the new context. `authorize_commit` refuses ANY add of a leaf (new account or new
  device) of an account banned in the old OR new context, and `SpaceContext::admission` /
  `Engine::admission` refuse with `InviteRefusal::Banned` before approvals or the new-device
  path; a banned account cannot be approved (`SpaceContext::validate`). So a ban holds whatever
  path a KeyPackage takes (direct, relay folder), enforced by every member. A ban does not reach
  the space's private channels (each is its own space).
- **Every member checks WHOM a commit adds or removes (`authorize_commit`, #118).** The crypto
  guard (`crypto::ContextGuard`) runs on EVERY foreign commit, before the merge and before the
  conflict tie-break, with a `CommitChange` (old and new context, committer, `added` leaves with
  whether the account is new, `removed` accounts) built only from the commit and the agreed group
  state. A NEW account must be covered by an approval the same commit consumes, by the ONE invite
  use it counts, or by the committer's Admit members; an invite use or a dropped approval with no
  matching add is refused; a removal needs `RoleTable::may_remove` (one's own account's devices,
  or Remove members (`KICK_MEMBERS`) plus a strictly higher rank; the owner's leaves only by the
  owner). So invites and kicks are enforced by every member, not by the admitter's honesty. The
  engine applies the SAME rule to its own adds and to `Engine::remove_member` (the kick) so an
  honest client never makes a commit its peers refuse, and the designated remover of revoked /
  departed leaves (`remove_revoked_leaves`) is chosen among members who MAY remove them. An OWNER
  of a space with other members cannot leave (`EngineError::OwnerMustTransfer`): transfer first.
  The rule must stay deterministic: no clock, no local knowledge (revocations, departures).
  Before the guard, crypto refuses a commit whose update path moves the committer's leaf to
  ANOTHER account (RFC 9420 §5.3.1; OpenMLS does not check it), that carries any proposal but
  Add / Remove / GroupContextExtensions, or that changes a group-context extension other than the
  space context (`SpaceGroup::verify_commit_shape`), so `added` is the ONLY way a new account
  enters. Each space has its OWN Lamport clock, and an op stamped past `logical_cap(e)` =
  (e + 1) · 2^32 for the epoch e it was SENT in is dropped on receipt (live, catch-up, relay,
  bundle) and never observed (trust-model F8, logic review L1; protocol 28). The rule depends
  only on the op and the agreed epoch, so every member drops the same ops: never make it
  depend on what a receiver has seen. A member who stamps an op AT the cap pins that space's
  clocks for one epoch: our send past it waits in `pending_sends` and stages a self-update
  (`Engine::dispatch_send`), whose epoch raises the cap (TLA+ `spec/tla/Clocks.tla`).
  Ownership goes only to an account seated after the commit (`authorize_owner`), and a commit
  that removes an account's LAST leaf also drops its role assignments (`without_roles_of_gone`;
  every member refuses one that keeps them, `ContextRefusal::RolesKept`; Alex 2026-12-25:
  roles do not survive a kick or a leave). A build refuses to EDIT a context it cannot
  re-encode byte for byte (`context_fully_read` → `EngineError::ContextNeedsUpdate`): a newer
  build's context fields are appended at the END of `SpaceContext`, read past by older builds,
  and never dropped by them (Alex 2026-12-25).
- **The owner can hand a space over or DELETE it, and neither needs anyone else online (#119).**
  Ownership moves by `RolesEdit::TransferOwnership` (owner only, a normal roles commit). A
  deletion is `ContextEdit::Delete(SpaceDeletion { by, at_ms })` (`Engine::delete_space`,
  `RunnerHandle::delete_space`): `authorize_context_change` lets only the OWNER set
  `SpaceContext::deleted`, in their own name, and refuses ANY later change to a deleted
  context; `authorize_commit` refuses every add, and `SpaceContext::admission` /
  `Engine::admission` refuse every join (`InviteRefusal::SpaceDeleted`). On applying it (now, or
  whenever a member catches up) the engine erases the space's log (`clear_space`, in
  `epoch_advanced`), refuses and drops every op in it (`permitted` → `EngineError::SpaceDeleted`)
  and emits `EngineEvent::SpaceDeleted` once. The app hides the space at once; the runner keeps
  it joined, hidden and silent (no beats), for the relay retention window measured from the
  earlier of `at_ms` and first sight (`pump_deleted_spaces`), so members who were offline still
  pull the deletion, then forgets it locally (`do_leave(.., notify = false)`, no `Leave` op).
  Private channels are their own spaces and are not deleted with the parent.
  **A deletion outlives the space (sync rule R14, logic review L10).** The deleting commit
  carries the owner's SIGNED notice (`SpaceContext::deletion_notice`, appended last; a
  `harmony_account::DeletionNotice` signed with `Keystore::sign_deletion_notice`, made by
  `Engine::deletion_edit`), and `authorize_context_change` refuses a deletion without a valid
  one naming the committer and the same `at_ms` (`ContextRefusal::DeletionNotice`). Applying a
  deletion keeps a TOMBSTONE (`MembershipSlot::Tombstone`: notice + a query key derived from
  the topic key) that `leave_space` never deletes. The runner's `loop_state/deletion_query.rs`
  asks remembered peers of every held space (`KxArtifact::DeletionQuery`, proof =
  keyed-BLAKE3 of our endpoint under the query key, answered only to that authenticated
  endpoint); `Engine::apply_deletion_notice` accepts only a notice for THIS space from a
  still-valid device of the owner in OUR role table, from a peer we asked, then deletes and
  forgets the space at once. Never serve a tombstone without the proof, and never accept a
  notice that is not the owner's.
- **COMMIT frames in the store-and-forward buffer are DURABLE (#119).** Every commit the relay
  buffers goes through `Engine::observe_commit`, which also appends it to the store's
  `RELAY_COMMITS` (`RelayMarkStore::append_relay_commit`), and every prune that drops commits
  trims the durable rows to the relay's count (commits always leave oldest first, so the rows
  kept are the newest). `Relay::load_commits` re-buffers them at startup with fresh seqs and
  their ORIGINAL `buffered_at_ms` (the TTL still counts from then). Without it, an admin change
  made while everyone else was offline died with its author's restart. Application frames stay
  memory-only. A tick that prunes nothing must write nothing.
- **A PRIVATE channel is a space of its own, linked from its parent (#118).** Only an MLS group
  keeps content from members who are not in it, so a private channel is a separate space; the
  parent only logs a pointer, `ChannelChange::Private { space, invited, contacts }` (needs Manage
  channels; `harmony_model::ChannelList::private()` folds the links into `PrivateLink`s: invitees
  united, newest contacts win). The pointer admits NOBODY: the private channel's own context
  must hold an approval for the account (`ContextEdit::Approve`), and the invitee joins it with
  no invite (`join_space(child, contacts)`). The app (`app/src/private_channels.rs`) approves and
  links in one action, OFFERS an invitation as a Join / Decline row (`invitations`; never again
  after leaving or declining, `Settings.private_left`) and joins only on the person's click
  (`accept_invitation`: a link can come from a newcomer's history bundle, which skips the Manage
  channels gate, so nothing may dial its contacts or join its space unasked), and lists a linked space UNDER its parent (not in the rail)
  only when one of the people who linked it holds Manage space in it, so nobody can tuck
  someone else's space under this one. Parent members can see that a private channel exists and
  who was invited, not its name or content. Never decide access from the link fold.
  **A private channel follows its parent's membership (logic review L9, Alex 2026-12-25).** Its
  agreed context names the parent (`SpaceContext::parent`, set by
  `RunnerHandle::create_private_channel` → `Engine::create_space_in`, never changed:
  `ContextRefusal::Parent`). The runner's `loop_state/private_follow.rs` (level-triggered)
  leaves the private channels of a parent we are no longer in (handing an owned one to the
  highest-ranked member still in the parent first), and removes from a private channel anyone
  missing from its parent (banned there too after a parent ban): one designee among those who
  may remove them, at once for a parent ban, after `ABSENCE_GRACE_MS` otherwise. These are
  ordinary kicks and bans of the private channel under its OWN roles; what nobody there may
  remove (a misbehaving owner) is reported. Members of a deleted parent leave its private
  channels once they forget the parent.
- **Calls live in VOICE CHANNELS; a member is in one per space (protocol v20, ENFORCED since v23;
  Alex chose Discord-style separate voice channels on 2026-12-08).** A channel has a KIND fixed
  by the op that created it: `ChannelChange::Create` makes a text channel,
  `ChannelChange::CreateVoice` a voice channel (`ChannelKind`, `ChannelView::kind`,
  `ChannelList::is_voice`; `#general` is text). A voice channel is a channel like any other (id,
  name, feed, rename, delete, arrange) that also holds a call. `CallEvent::{Join, Leave}(ChannelId)`
  names the voice channel; one naming `#general` fails `Content::validate`. The ENGINE refuses to
  send a `Join` in anything but a listed voice channel (`Engine::is_voice_channel`, a fold of the
  space-meta ops; `EngineError::NotAVoiceChannel`; a `Leave` may name any non-general channel so a
  member can leave a voice channel deleted under them), and `harmony_model::fold_calls` IGNORES a
  join in a channel that is not a listed voice channel (it does not even move its author), so
  every view agrees whatever a modified sender logs; the inbound path does not drop such an op
  (that would depend on arrival order). `RunnerHandle::start_call(space, channel)` checks the kind
  first and joins a room (ending a call in another channel of that space first); there is no
  `#general` room. The app shows calls only in voice channels and gives every space it founds a
  "General" voice channel (`helpers::add_default_voice_channel`). CLICKING a voice
  channel's row joins its call (Discord-style; never on launch or keyboard navigation),
  and the app is in ONE call at a time (joining leaves a call in another space); on a
  phone or narrow window `nav::CallStrip` under the top bar carries Mute and Leave. `harmony_model::fold_calls`
  keeps `rooms` (who is in which channel's call) and opens/closes call lines PER ROOM; a line
  shows in the feed of the channel its event names (`store::feed_channel`). The MEDIA
  plane is unchanged and still per SPACE (one key schedule, one set of media connections): the
  runner learns each member's room from the logged call ops (`call::note_call_op`, newest op
  per author by `harmony_model::CallOrderKey` = (author's wall clock, logical, id), the
  key `fold_calls` uses too, because a device back from being away joins with a stale Lamport
  clock, sync rule R8 / L19) and DROPS inbound voice and screen frames from a member known
  to be in another room (`LoopState::drop_other_rooms`), before decode, mix or display. A room
  is a courtesy, NOT a confidentiality boundary: every member of the space holds the media
  keys and a member in any call still receives the frames. Use a private channel (its own
  space, so its own call and keys) when a call must be private. CALL OPS NEVER RIDE A STATE
  BUNDLE (`engine::bundle::travels_in_bundle`: the builder leaves them out and the receiver
  drops them), so every call op in the store arrived under MLS from its author and a bundle
  cannot forge "X moved to another room" to silence X; members in a call log their join again
  when a new account joins the space (`CallFollowUps::announce`) so the newcomer still sees the
  call. Rooms are per ACCOUNT, not per device (an op names its author's account), so an
  account is in a call on ONE device (Alex 2026-12-25, like Discord): when another device of
  our account logs a NEWER join (any room, ours included), this device hangs up WITHOUT
  logging a leave (`call::call_takeover`, `EngineEvent::CallMovedToAnotherDevice`); a newer
  leave from another of our devices (it left a call it had lost to us) is answered by logging
  our join again. Never log a leave while our account's newest call op is another device's join.
- **A space may have ONE always-on relay folder (`SpaceContext.depot`, protocol v22, docs/relay.md).**
  It is a dumb WebDAV mailbox, never a member and never an authority: frames from it are
  processed like gossip (MLS decrypt, sender binding, roles gate). Changing it needs Manage space
  (`ContextEdit::SetDepot`, checked in `authorize_context_change`). SAFETY RULES (Alex, 2026-12-11),
  never relax them: a Nextcloud ACCOUNT URL (`/remote.php/`) is refused by `DepotConfig::validate`
  (only a folder SHARE LINK, user `anonymous`, `nextcloud_share_config`); every client refuses to
  write into a folder holding anything but Harmony's entries (`DepotClient::check_root`,
  `DepotError::NotDedicated`), and the app saves only after `RunnerHandle::test_depot` passes;
  the HTTP client never follows redirects; `DepotConfig`'s `Debug` hides the password. Files are
  sealed under a key derived from the TOPIC key, with the path as AAD. Commits read from the
  folder apply only after `DEPOT_COMMIT_WINDOW_MS` of SERVER time since the epoch's first stored
  commit, min hash wins. While the relay works the folder is the commit SEQUENCER
  (docs/sync-model.md D2, `Engine::set_commit_sequencer`, set by the runner from
  `DepotLink::healthy`): commits from gossip or catch-up are ignored, our own commit is final
  only when the folder picks it (the runner hands our uploaded commits back with their stored
  time), and a folder winner beats our pending commit whatever the hashes
  (`relay::adopt_sequenced`). A failing relay hands commits back to the gossip rule.
  `DepotMode::DepotOnly` skips gossip for chat frames and catch-up WHILE
  THE RELAY WORKS (a failing relay falls back to peers, which is how a member who missed a link
  change learns the new one); a healthy relay also stands in for the periodic catch-up. Pruning
  (`plan_prune`, pure) NEVER drops a file holding a commit just for age: it stays until every
  roster device has read it (`depot_frame_is_commit`), so a long-absent device can still follow
  the group; only the size cap (`DepotConfig::max_mb`, oldest first, commit files last) beats
  that. A removed member keeps the share link (availability, not confidentiality: docs/relay.md
  §7). Residuals: DEFERRED.md #120.
  **Joins through the relay (protocol v24, docs/relay.md §8).** An invite link (version 3) may
  carry the relay link (`DepotAccess`; on by default per invite, Alex 2026-12-23, with a switch
  for public links). The joiner leaves its request in the invite's own join folder
  (`harmony_depot::join`, names and seal key from space id + invite key id); members scan the
  live invites' folders (`loop_state/depot_join.rs`), run the SAME `Engine::admission` and add
  path as a direct request, CLAIM before adding (5 s settle) so two members do not both add,
  and write the Welcome from the durable mailbox (`WelcomeRoute::Relay`). The topic key NEVER
  goes into the folder in the clear: it rides sealed under the Welcome epoch's exporter
  (`KeyExchange::Welcome::newcomer_key`, `Engine::join_from_sealed_welcome`). Statuses and
  claims in a join folder are unauthenticated hints: never end a join or decide anything on one.
  Anyone who sees a joiner's KeyPackage can welcome it into a FAKE group, so EVERY invite link
  carries `topic_check` (`RunnerHandle::invite_check`, `harmony_depot::topic_check`) and the
  joiner accepts a Welcome (direct or relay) only if its topic key matches (join kept pending).
  **Files through the relay (protocol v25, docs/relay.md §9).** The folder also holds a FILE
  BUFFER (`harmony_depot::media`, runner `loop_state/depot_media.rs`, its own detached job so a
  big upload never holds up messages): the sender puts each sent file there in sealed 3 MiB
  chunks plus a manifest written LAST, and every member's client downloads the buffered files
  a live message of the space references. Its budget (`DepotConfig::media_mb`, 0 = off) is
  APART from the message cap so files never push out messages or commits; a file over
  `media_file_mb` stays peer to peer; over the budget the OLDEST files go first (Alex,
  2026-12-24); a file goes once every roster device lists it in its ack (`AckFile::media`),
  or after the retention. NEVER trust a buffered file: download only a hash a live message
  references, stream it into the blob store (`IrohTransport::import_blob_stream`), keep it
  only if its BLAKE3 hash matches, and delete one that fails (a former member still has the
  seal key). Avatar/file bytes still never ride gossip, store-and-forward or a record.
- **Direct messages ride SHARED SPACES (protocol 26, docs/direct-messages.md, DEFERRED.md #123).**
  Only between accounts that share a space (Alex, 2026-12-24); a note to self is the one-account
  case. A conversation is its own MLS group: a space whose `SpaceContext.direct` names its
  accounts. That context never changes (`authorize_context_change` refuses), only the parties'
  devices may commit, be added or be removed (`authorize_commit`), and nobody joins by invite.
  It has NO gossip topic: every frame of it (`Engine::route_direct`, which the runner calls on
  every effect `drain` parks for a conversation) rides a `TAG_DIRECT`=0x03 ENVELOPE on up to 3
  route spaces both accounts are in, with a proof MAC under the route's per-epoch exporter
  `"harmony direct carrier v1"` (members only; checked before a carrier buffers it in the
  relay's DIRECT LANE: memory, 14 days, 8 MiB per space, apart from the space's buffer). The
  body is sealed under the conversation key K (requester-chosen, never in a route space's
  clear) behind a daily per-route tag. First contact is a REQUEST sealed to the recipient's
  LEAF keys in a route space (`SpaceGroup::seal_direct`) and needs `SEND_DIRECT_MESSAGES`
  (bit 17) there, checked by both sides; accept creates the group and Welcomes the requester.
  Linked devices learn conversations from SIBLING notices (every note to self of the account is
  joined, even a second one two devices started apart; `direct_with` names the lowest id) and are added only by a device of
  their own account. No shared space left: frames wait in the record's outbox
  (`DirectWaiting`) and go when there is one again (Alex chose this "pause", 2026-12-24).
  `RunnerHandle::spaces` leaves conversations out; they get no beats or catch-up of their own.
  With a relay on a route, envelopes are also uploaded to that folder, and an active conversation
  BORROWS that relay under keys derived from K (`Engine::direct_relay`; its own directory, acks and
  file buffer), so messages and files reach someone who is never online with anyone. An envelope
  whose route epoch we no longer hold a carrier key for is read if it is ours, never carried on.
  Never give a conversation a topic of its own or put K, a request or a body anywhere a route
  member can read it.
- **Offline invites: several contacts, durable joins, a Welcome mailbox (#8).** An invite link is
  `Invite { version, space, secret, name, contacts, relay, topic_check }`: our address plus up to 3 recently learned members
  (`RunnerHandle::invite_contacts`, `MAX_INVITE_CONTACTS`). Any member admits a joiner on its own, so
  the joiner's `JoinRetry` (`runner/src/loop_state/invites.rs`) asks ONE contact at a time (never
  several at once: racing adds collide), moves on when one is unreachable (`OUTREACH_TIMEOUT`), waits
  `JOIN_WELCOME_WAIT` after a delivered request, and backs off per full round. The engine persists the
  KeyPackage and its private keys (`MembershipSlot::PendingJoin`; `publish_key_package` re-emits the
  SAME KeyPackage while joining; a failed Welcome restores the join from disk), the contacts are the
  learned peers, and `resume_membership` restarts both at launch. The admitter keeps each Welcome it
  issues in a durable MAILBOX (`KeyExchange::Welcome::invitee` names the device;
  `MembershipSlot::WelcomeMailbox`, flushed after every loop handler) and redelivers it every
  `MAILBOX_RETRY_INTERVAL` for `MAILBOX_TTL_MS`, and at once when the joiner asks again. Only an ask
  from the SAME QUIC-authenticated endpoint the Welcome is addressed to may redirect it, so a replayed
  KeyPackage cannot pull the Welcome or topic key elsewhere. A join completes once the joiner and any
  listed member are online at the same time; with no overlap it cannot (no always-on peer).
- **Presence carries a MANUAL STATE + custom message (presence-status).**
  A member's manual availability (`PresenceState::{Active,Away,Dnd}` in `core-types`) + an optional
  capped, control-char-free `custom` message rides every `MemberState` beat (`availability`,
  `custom`). It is
  a PRESENTATION overlay on the AUTO online/offline dot the heartbeat decides — shown only while a peer is
  ONLINE (offline/unknown wins; manual state is ignored when they are gone). DISTINCT from the signed
  `ProfileRecord.status` bio (durable self-description); status is EPHEMERAL — like presence/version it is
  NEVER logged and NEVER relay-observed, reorder-guarded by `sent_ms`, and drives a FLIP-ONLY
  `EngineEvent::StatusChanged { space, identity, state, custom }` (`apply_status`, dropped on
  `leave_space`). The ENGINE holds our local choice (`Engine::set_status`, validated); the runner
  sets it on `Command::SetStatus`/`RunnerHandle::set_status` and beats every active channel at once
  (`broadcast_status`); every later heartbeat repeats it. The app persists the choice in `Settings.{status_state,status_custom}`
  (serde-default), seeds it via `set_status` on start, colours the members-sidebar dot
  (`helpers::member_dot`: Active=green/Away=amber/Dnd=red, offline-wins) + shows the custom line. Presence changes
  put NOTHING in the chat feed (no "went offline"/"online" lines; Alex, 2026-12-24): the dot is enough.
  See DEFERRED.md #96.
- **Screen-share start/stop rides the member-state signal on the message plane (#85a).** The runner
  calls `Engine::send_screen_share` on a successful start, and on stop / end-call / leave while
  sharing: the engine records our share state for that channel and sends a `MemberState` beat at
  once (`sharing_screen`); every later heartbeat repeats it. Never logged, never relay-observed. The
  engine applies it reorder-guarded by `sent_ms` and emits `EngineEvent::ScreenShareChanged` only on
  a CHANGE (a member never seen counts as not sharing), so a lost transition is corrected by the next
  heartbeat; our own send also carries our own event. The app drops the sender's `<video>` tile at
  once on `false` and ignores that sender's frames for `SCREEN_STOP_GRACE_MS` (a straggler frame can land
  after the stop, since the video rides the media plane); a `true` lifts the grace. The idle-timeout
  stays as the fallback.
- **A screen share goes ONLY to its WATCHERS, and its bitrate adapts (protocol v27, DEFERRED.md #84).**
  A viewer says whose shares it watches with `Signal::Watching(WatchBeat { sharers, sent_ms })`
  (`signal_kinds::WATCHING`=6, ≤ `MAX_WATCHED_SHARES`; `Engine::send_watching`,
  `RunnerHandle::set_watching`): at once on a change (empty = stopped) and every
  `WATCH_BEAT_INTERVAL_MS` while non-empty; ending the call or leaving sends the empty beat. The
  engine surfaces each beat as `EngineEvent::WatchBeat { device, watching_us, sent_ms, .. }`, which
  the runner consumes (`loop_state/watch.rs`, never forwarded): `ShareAudience` holds the watching
  DEVICES (reorder-guarded by `sent_ms`, forgotten after `WATCHER_TIMEOUT_MS` or when no longer a
  media peer), and `on_screen_segment` sends each frame with `Engine::send_media_to(.., Some(audience))`
  (`media-core`'s `send_frame_to`; the frame still takes its `frame_seq`, so a left-out device sees a
  gap and waits for a keyframe). Nobody watching: no frame leaves the device (only the self-preview).
  A new watcher sets `ShareControl::keyframe`, and the worker forces an IDR (at most one per
  `FORCED_KEYFRAME_MIN_GAP`). Voice likewise goes only to media peers NOT known to be in another room
  (`voice_recipients`). Watching is a courtesy, not access control: every call member still holds
  the keys. ADAPTIVE BITRATE: once a second `LinkMonitor` judges each watcher's link from the QUIC
  connection's own counters (`IrohTransport::media_link_stats`: loss, round trip above its best) and
  our queued sends to it (`CallState::send_backlog`); `RateController` steps the encoder down a
  fixed ladder (`RATE_LADDER_PERMILLE`, floor `MIN_SHARE_BITRATE_BPS`; resolution and fps stay fixed
  because the viewer's MSE player keeps ONE init segment) when at least half the watchers are
  congested, and back up after a clear spell, doubling its wait after a step-up that failed. A
  single watcher whose queue backs up past `PAUSE_BACKLOG` is PAUSED until it drains and a keyframe
  comes round. The worker applies `ShareControl::bitrate_bps` through `H264Encode::set_bitrate`
  (VideoToolbox retunes live; openh264 rebuilds with the same SPS/PPS and opens on an IDR). The app
  derives what it watches (`app/src/watching.rs`: auto-watch setting `Settings.auto_watch_shares`,
  default on, plus a per-share Watch / Stop watching pick), ignores frames from shares it does not
  watch, and shows the sharer how many watch (`EngineEvent::ShareWatchers`, runner-emitted).
- **A space holds CHANNELS, folded from `Content::Channel` ops (protocol v14).** A space is one
  MLS group (one topic, one catch-up stream, one key schedule); a channel inside it costs NO
  commit. `ChannelId([u8; 32])`: `ChannelId::GENERAL` (all zeros) is built in, listed first, and
  can be neither renamed nor deleted (`ContentError::GeneralChannel`); any other channel's id IS
  the id of its `ChannelChange::Create` op (`ChannelId::created_by`), so it is content-addressed
  and unforgeable. `ChannelChange::{Create { name }, Rename { target, name }, Delete { target }}`
  (content kind `CHANNEL`=7); names pass `validate_channel_name` (trimmed, 1 to
  `MAX_CHANNEL_NAME_CHARS` = 30 chars, no control chars) on send AND on fold. ONLY `Post` carries a
  channel (`Post.channel`, default GENERAL); edits, deletes and reactions follow their target,
  custom emoji are space-wide, a call names its channel (see the call-per-channel rule below), and `TypingBeat.channel`
  names where someone types. The fold (`harmony_model::fold_channels`, kept incrementally as
  `SpaceModel::channels`) collects creates FIRST, then honours every logged rename/delete (the ENGINE
  already refused one from a member without Manage channels, see roles below); the newest rename by `OrderKey` wins, a delete is
  permanent, and either still applies when it arrives before its create. `ChannelChange::Topic
  { target, topic }` (≤ `MAX_CHANNEL_TOPIC_CHARS` = 120) and `ChannelChange::Arrange { target,
  category, rank }` (protocol v17) follow the same newest-wins rule and need Manage channels too
  (`#general` cannot be arranged and stays first). The list is ordered
  `#general`, uncategorized, then each category (placed at its first channel's `(rank, create
  order)`), and by `(rank, create order)` inside a group. A post in a deleted or
  unknown channel is stored and replicated but never shown. Unread and mentions are PER CHANNEL
  (`unread_in_channel` / `mentions_in_channel` over the engine's unread lines; one read mark (R17)
  per (space, channel) and sums listed channels for the rail badge). Offline notices
  and unsupported placeholders render in `#general`; a call line renders in its call's channel. The app's long-paste fallback uses
  `MAX_POST_TEXT_BYTES` (the content cap less room for the channel id and other post fields).
- **A newcomer gets the space's STATE and recent HISTORY in a sealed bundle beside its Welcome
  (protocol v17).** A joiner cannot decrypt anything from before its first epoch, so when an add
  finalizes the admitter builds `engine::bundle`: EVERY live op whose `Content::is_space_state()`
  is true (channels, custom emoji; ANY new state-bearing kind MUST be added there or newcomers never
  see it) plus the newest `NEWCOMER_HISTORY_OPS` (500) other ops, within a byte budget, each as
  `(author, WireMessage)`. It is sealed to the NEW epoch by `crypto::SpaceGroup::seal_bundle`
  (`crates/crypto/src/bundle.rs`: the signal-lane construction with its own exporter label
  `"harmony state bundle v1"` and domains, current epoch only, ≤ 768 KiB) and rides
  `KeyExchange::Welcome.state` → `KxArtifact::Welcome.state`. The joiner calls
  `Engine::apply_state_bundle` right after `join_from_welcome`: it opens the bundle (another leaf
  of its current epoch, valid device), RECOMPUTES every id from the wire bytes, skips what it holds,
  what expired and what is already deleted, appends the rest, and emits one
  `EngineEvent::HistoryShared { from, count }`. TRUST: the joiner learns which member vouched for
  the bundle, but the ops carry no signature of their original authors, so that member could
  invent history; the app names it ("shared with you by X"). Never treat bundle history as
  MLS-authenticated, and NEVER derive authorization (roles, bans, private-channel membership)
  from a fold a bundle can feed (DEFERRED.md #116). A space can switch post history off with
  `Content::Policy(PolicyChange::ShareHistory(false))` (content kind `POLICY`=11, space state):
  a member with Manage space may switch it off and it stays off (`harmony_model::fold_policy`;
  `send_op` refuses `ShareHistory(true)`); the bundle then carries state ops only. The runner
  drops the bundle when Welcome + bundle would exceed one direct message
  (`welcome_state_that_fits`).
- **Pins, polls and threads are logged ops folded in `harmony-model` (protocol v17).**
  `Content::Pin(PinChange { target, op })` (content kind `PIN`=9) pins/unpins a live post; per
  target the pin op with the greatest `OrderKey` wins; pinning and unpinning need Manage messages.
  A poll is a `Post` with `poll: Some(PollSpec { options (2..=10, ≤ 55 chars), multi })` whose
  text is the question; `Content::Vote(Vote { poll, choices })` (`VOTE`=10, choices strictly
  increasing) is single-writer per `(poll, voter)`: the newest vote that FITS the poll counts,
  an empty one withdraws, and a vote lives as long as its poll. A thread reply is a `Post` with
  `thread: Some(root)`, where root is a top-level post of the SAME channel; `send_op` checks
  all of this and the folds re-check it. Thread replies stay out of the channel feed and its
  unread count (mentions still count). Pins are space STATE (`is_space_state`), so newcomers
  get them, plus the pinned posts themselves, in the state bundle.
- **Message search is LOCAL and pure (`harmony_model::search`).** The log is already decrypted on
  this device, so a search never leaves it: `parse_query` (words, `"phrases"`, `from:` / `in:` /
  `has:file|image|link|poll` / `is:pinned|thread` / `@me`), `SearchQuery::resolve` (names to ids
  by substring) and `search(ops, model, query, limit)` (newest first by `OrderKey`; current text of
  edited posts; deleted posts and posts in deleted channels never match). A linear scan of the
  in-memory history; a persisted index is deferred until histories outgrow it.
- **What a person sees is a PURE FOLD of the op log, in `harmony-model`.** Edits, deletes,
  reactions, the custom-emoji set, call lines and unread/mention counts are folded by
  `harmony_model::SpaceModel::build(ops)` and its helpers (`fold_revisions`, `fold_custom_emoji`,
  `unread_after`, ...), which the app calls and never re-implements. Every fold is ORDER-INDEPENDENT:
  it sorts by `OrderKey = (logical, MessageId)` (call ops by `CallOrderKey`, the author's wall
  clock first, R8) or keeps a per-key max, so two peers that hold the
  same set of ops show the same thing whatever order the ops arrived in. `tests.rs::
  every_fold_is_independent_of_arrival_order` checks this over random permutations; any new fold
  MUST be added to it. The crate depends on `core-types` only (no I/O, no engine).
- **Reactions ride the `Content::Reaction` rail, folded in `harmony-model` (M3).** A reaction is a
  logged `Content::Reaction(Reaction { target, emoji: EmojiRef, op: ReactionOp })` that
  rides `AppPayload::Chat(Message)` exactly like `Content::Call`, so it INHERITS the
  content-addressed id, local echo, defer-behind-pending-commit, store-and-forward, AND
  the author==MLS-sender binding for free — the engine NEVER folds or interprets it
  (it is sent with `send_op`; the receive path is unchanged).
  Each `(target, emoji, reactor)` key is SINGLE-WRITER (only the reactor mutates its own
  entry), so the fold (`harmony_model::SpaceModel`'s `reactions`) is "the op with the largest
  `OrderKey` per key wins: Add means reacted, Remove means not" and converges with NO conflict
  resolution / version field. Chips, toggle and picker stay APP-SIDE. `EmojiRef` is the ABSTRACTION reactions key off (not a raw
  `String`): an append-only enum, `Unicode(String)`=0 / `Custom { name, image: FileRef }`=1.
- **Custom emoji are a channel-SHARED set, folded APP-SIDE (#90).** Any member adds one with a logged
  `Content::Emoji(EmojiChange { name, image: FileRef, op })` (content kind `EMOJI`=4), sent with NO lifetime; the image is a blob served by the adder and
  auto-fetched by the others (the download reconciler, `loop_state/file_wants.rs`), never inline. `harmony_model::fold_custom_emoji` folds the log
  in `OrderKey` order: the FIRST `Add` of a name wins, and only that
  owner's `Remove` (same image) frees it. Uses are SELF-DESCRIBING: a reaction carries
  `EmojiRef::Custom { name, image }`, so it renders without the set; message text stays plain
  `:name:` and the DISPLAY-ONLY `render::markdown::apply_custom_emoji` pass swaps in the image for
  names in the set whose image is held (never in code; built-in shortcodes win). EVERY side runs
  `validate_custom_emoji` (`[a-z0-9_]{2,32}`, PNG/GIF/WebP/JPEG, ≤ 256 KiB): the engine before
  sending, the runner before serving/fetching, the app before showing. Images are kept by the blob GC
  via `referenced_blob_hashes`.
- **Edit and delete-for-everyone are logged `Content`, folded in `harmony-model`.**
  `Content::Edit { target, text, mentions }` (content kind `EDIT`=1) and `Content::Delete {
  target }` (`DELETE`=2) ride `AppPayload::Chat` like reactions, so they inherit the
  author==MLS-sender binding, local echo and store-and-forward. `send_op` refuses
  (`EngineError::NotRevisable`) an edit/delete whose target is missing/expired, someone else's, or
  (edit) not a post with text; each inherits the target's REMAINING lifetime so revised text never
  outlives the original. The fold (`harmony_model::fold_revisions`) only honours an edit/delete whose author IS the target's
  author; the newest edit by Lamport clock wins; a delete hides its target in either arrival order.
  On a delete from the target's author the ENGINE also erases the target and that author's edits of
  it from the local log (`Engine::erase_deleted`, one `MessageDeleted` each), keeping the `Delete` row
  so a later redelivery stays hidden. Erasure is ORDER-INDEPENDENT: a `Delete` that lands before its
  target erases whatever the `TARGETS` index already holds, and a target or edit that lands after a
  matching `Delete` is never stored (`Engine::already_deleted`, checked in the inbound path). Erasure is best-effort: it cannot reach copies a peer saved
  elsewhere, and relay buffers still replay the old ciphertext (which then folds away).
- **Typing indicators ride the signal lane.** `Signal::Typing(TypingBeat { sent_ms, channel })` is never
  logged nor relay-observed, like presence. The runner throttles
  beats per channel (`should_send_typing`: at most one per `TYPING_BEAT_INTERVAL_MS`, re-armed by our
  own send); the engine surfaces each received beat as `EngineEvent::Typing` (per beat, not
  flip-only — each renews the indicator); the app shows a member for `TYPING_SHOW_MS` after their
  newest beat and clears them when their message lands. `Settings.show_typing` turns OUR beats off.
- **The composer autocomplete is ONE shared two-trigger menu** (app-only, `crates/app`).
  `@` lists members and `:` lists emoji shortcodes through the SAME `AcItem` rows + keyboard
  nav + open/close; only the candidate SOURCE and the INSERTION differ (a member inserts
  `@Name ` and records an id for the send; an emoji inserts the unicode GLYPH into the post's
  plain text). Keep the pure helpers (`active_*_query` / `filter_*_candidates`) reusable —
  M3's react picker reuses `filter_emoji_candidates` (maps a chosen glyph straight to an
  `EmojiRef::Unicode`), though as a click-only popover, not the keyboard-nav composer menu.
- **A send DEFERS on a pending commit OR being BEHIND; the syncing event is FLIP-ONLY (M4).**
  `Engine::dispatch_send` queues a chat send into `pending_sends` (already local-echoed) when
  EITHER our own commit is pending OR `is_behind` — derived as `witnessed_epoch > current`, where
  `witnessed_epoch` is the highest epoch seen on any inbound frame's cleartext framing (updated in
  `process_live`). It SELF-CLEARS the instant an applied commit closes the gap, so the EXISTING
  flush at the Applied/Won/Lost/finalize sites re-encrypts the queue at the converged epoch (a
  multi-epoch gap re-queues and the next applied commit retries — self-correcting). `is_syncing =
  has_pending_commit || is_behind` drives `EngineEvent::SyncStateChanged { space, syncing }`,
  which is FLIP-ONLY (emitted via `emit_sync_if_changed` only when the state changes, never per
  frame — like `SpeakingChanged`). The app shows it as the top bar's "Catching up…" status chip;
  the textarea + Send stay usable (a queued send rides the existing "Sending…" path). Do NOT repurpose the `behind`
  rate-limit map for this — it is cleared on any successful frame and is NOT a durable behind signal.
- **A message over `MAX_MESSAGE_CONTENT_BYTES` rides the BLOB rail, not gossip (#7).** Gossip
  frames were capped at ~4 KiB when this was built (the cap is now 256 KiB, raised for post-quantum
  commits — DEFERRED.md #108 — but the 3072-byte inline chat limit was kept), so an over-cap chat message is not broadcast inline: the app sends a long
  paste as a `message.txt` attachment via the EXISTING `send_file` path (Discord-style), and the
  engine HARD-GUARDS it — `send_op` rejects any content whose postcard size exceeds
  `MAX_MESSAGE_CONTENT_BYTES` (`core-types`, = 3072) with `EngineError::MessageTooLarge`, before
  any clock tick / ratchet generation / local echo. No new transport protocol (transport-level
  fragmentation was deliberately NOT taken). See DEFERRED.md #7.
- **Files go out through the UPLOAD TRAY, as ONE post with the text (app `upload_tray.rs`).**
  The "+" menu (several at once), a drop on the chat and a paste into the message box all STAGE
  files above the composer (per channel, session-only, ≤ `MAX_POST_ATTACHMENTS`); `media_prep`
  cleans each photo/video WHEN STAGED (one it cannot clean waits in `ui.unclean_uploads` for
  "Attach anyway"). Send hands text, mentions, reply and every staged file to
  `RunnerHandle::send_post_with_files` (sizes checked first, every blob served, ONE `send_op`;
  `send_file` is its one-file case). A caption too long to fit beside the refs goes as its own
  post first (`fits_in_one_post`, an over-estimate). WebKitGTK gives a pasted picture no data, so
  on Linux the paste listener asks Rust to read it from the native clipboard (arboard
  `image-data`, Linux-only feature).
- **Per-channel UNREAD is a READ MARK that names ops by number (#74, sync rule R17, protocol 32).**
  A Lamport watermark misses a post written offline (it lands late with a LOW time; logic review
  L2), so the engine keeps per channel a `ReadMark { logical, devices }` (`core-types/src/read_mark.rs`):
  per author DEVICE the ranges of op numbers read (R2's numbers), and a Lamport floor only for ops
  with no number or from a device the mark does not name. `Engine::mark_read` (the app calls
  `RunnerHandle::mark_read` whenever a channel is VIEWED) absorbs every op held and names every
  roster device; badges count `Engine::unread_lines` (`RunnerHandle::unread_lines`), never a
  Lamport comparison. Marks merge by UNION (never newest-wins) and follow the person: the runner
  (`loop_state/read_marks.rs`) writes them into the note to self as `PersonalKey::ReadMark`
  (10 s throttle, 30-day lifetime) and unions the person's marks back, emitting
  `EngineEvent::ReadMarkChanged` so the app recounts. A live arrival never adds one to a
  badge: the app has the engine count the channel again (`schedule_badge_recount`), so the
  live badge equals the one a restart shows. Direct conversations' ops carry no number:
  their floor is the newest line someone else wrote, and their marks travel too. `Settings.last_read` now only SEEDS a
  channel's mark once (`seed_read_mark`) and still drives the "new since" divider.
- **A space shows at most ONE status, in plain words (redesign R1, `crates/app/src/status.rs`).**
  Reachability, catch-up and a newer peer fold through the pure `status::space_status` into one
  top-bar chip that is SILENT while all is normal; protocol detail (the MLS epoch) lives only in
  the "About this space" popover. Do not add a permanent "connected"/"encrypted" badge or a lock
  icon to the chrome: indicator research says a sentence beats an icon and an always-on badge
  trains people to stop looking. The same fold decides whether an unsent message reads
  "Waiting for a peer" or "Sending…" (R8). Feed grouping, day dividers and the "new since you
  were last here" divider are pure rules in `crates/app/src/feed.rs`, applied by `build_feed`.
  A member's account events show as LOCAL, session-only feed lines (R7, `state::NoticeKind` /
  `FeedNotice`): a rotated root ("account key changed"), revoked devices, and an
  `AccountForked` as a highlighted warning (`role="alert"`). A newly linked device gets no line.
- **The app meets WCAG 2.2 AA, and tests hold it there (`crates/app/src/a11y.rs`, `keyboard.rs`).**
  Everything is app-side and display-only (no wire, engine or store change). New UI MUST:
  use `button` / `a` for anything clickable (never `onclick` on a `div`/`span`/`li` unless
  it is a scrim, a mouse-only duplicate marked `aria-hidden`, or made operable by hand with
  `tabindex` + `onkeydown`); give an icon-only button an `aria-label`; never write
  `outline: none` (one global `:focus-visible` ring in `--focus`); reveal a hover-only
  control on `:focus-within` too; size fonts in `rem` (the root is `14px * --text-scale`);
  colour accent TEXT with `--accent-text`, field outlines with `--border-strong`, filled
  danger buttons with `--danger-bg`; and render a member-chosen colour through
  `a11y::name_style` (two readable variants the theme picks between). A dialog or popup
  gets `role` + `aria-labelledby`/`aria-label`, an `a11y::FocusScope` inside it (focus in,
  Tab trapped for dialogs, arrows for menus, focus returned to the opener on close) and an
  Escape handler. Screen-reader news goes through `a11y::announce` (queued, flushed every
  400 ms, a burst of grouped messages summarised as a count by the pure `summarize`); the
  feed is `role="log"` with `aria-live="off"` so channel switches and "show older" stay
  silent. Root hooks the Settings UI writes: `--text-scale`, `data-motion`,
  `data-contrast`, `data-underline-links`, `data-name-colors`, `--letter-spacing`,
  `--word-spacing`, `--line-height`; the OS media queries (`prefers-reduced-motion`,
  `prefers-contrast`, `forced-colors`) apply when the person has not chosen. Global keys
  live in ONE listener (`keyboard::GLOBAL_KEYS_JS`) and are listed in `keyboard::SHORTCUTS`
  (keep both in step); single-letter keys act only on a focused message line (2.1.4).
  The `a11y` tests fail CI on a contrast regression in any palette, an `outline: none`, a
  hover reveal without a focus twin, a px font size, or a click-only element.
  Controls wear LINE ICONS from `crates/app/src/icons.rs` (`Icon { name: IconName::… }`, inline
  SVG in `currentColor`, always `aria-hidden`), never emoji: the control carries the name. Emoji
  stay only where people send them (messages, reactions). A message's actions are ONE floating
  `.msg-toolbar`; the channel and member lists are resizable and foldable (`layout.rs`, widths in
  `Settings.{channel,members}_pane_*`, a keyboard-operable `separator` handle on each).
- **Settings live in `crates/app/src/settings_ui/`, and every row is in the search index.**
  Two dialogs share one `Frame` (search box + grouped nav + one scrolling pane): your settings
  (`user.rs` Account sections, `app.rs` App sections) and a space's settings (`space.rs`, from the
  space's right-click menu). A setting is a `Row { id: "…" }` (label beside control) or a
  `Block { id: "…" }` (full width) whose label, hint and search keywords come from
  `settings_ui::index::ENTRIES`, never from the rsx; `index::tests::every_row_id_in_the_sections_is_indexed`
  fails if a rendered id is not indexed or an indexed id is not rendered. Preferences are app-only
  (`settings.rs`, a JSON file) and change through `update_settings` (which persists). Accessibility
  preferences reach CSS as root hooks (`Settings::root_hooks`: `data-motion`, `data-contrast`,
  `data-underline-links`, `data-name-colors`, `--text-scale`, `--line-height`, `--letter-spacing`,
  `--word-spacing` on `<html>`). Notifications (`notify.rs`): a pure `decide` (notify level with
  per-space override, Do not disturb, catch-up age, focus, per-space throttle) then an OS
  notification (`notify-rust`) and a WebAudio chime; the rail hides badges by level.
- **The app loads a WINDOW of each channel, never a whole space (lazy history).** On start and on
  join (`helpers::load_space_window`) it reads the space-wide ops (`Engine::space_meta`: channel,
  custom-emoji and call ops, `store::is_space_meta`) and the newest `HISTORY_PAGE_LINES` feed lines
  of each listed channel with the ops that target them (`Engine::history_page`, served by the
  store's `CHANNEL_LINES` index; `store::feed_channel` decides which channel's feed a message is a
  line of). "Show older messages" loads the next page once the loaded lines are all shown
  (`load_older_page`, cursor = the oldest loaded line's `(logical, id)`). Badges are recomputed
  from each channel's lines past its watermark (`channel_lines_after`, capped at
  `BADGE_SCAN_LINES`). A reply's quoted target outside the window rides beside the page
  (`HistoryPage::reply_targets` → `ui.reply_targets`), never as a line. A new kind of feed line or
  space-wide op MUST get an arm in `feed_channel` / `is_space_meta` (exhaustive matches).
- **Chat renders markdown DISPLAY-ONLY (app-side, `crates/app/src/render`).** The wire stays
  a post's plain `text`; `render::markdown` is a PURE, panic-free transform (text → `Block` tree),
  mapped to TYPED rsx elements (NEVER an HTML string / `dangerous_inner_html`). It now renders GFM
  **tables** (`Block::Table { aligns, head, rows }` + per-column `Align`) and read-only **task
  lists** (`Inline::TaskMarker(bool)` → a disabled checkbox); footnotes stay deferred (#18). Any
  new markdown feature MUST keep the transform TOTAL and the view element-only.
  Discord-style `||spoilers||` are `Inline::Spoiler` (paired per inline level by
  `apply_spoilers`; the hidden content is `inert` until clicked), and every one-line preview
  (notification, reply quote, inbox, screen-reader announcement) goes through `hide_spoilers`.
- **Channel gossip topics are KEYED by a per-channel random secret (#105).** `transport::space_topic`
  = `BLAKE3-keyed(TopicKey, "harmony-space-topic:v3\0" ‖ space id)` — never derive a topic from
  the id alone. The founder's runner mints the 32-byte `TopicKey` (OS RNG) on create; it is persisted via
  `store::SpaceTopicStore` BEFORE the group state (so a revived member always has it) and deleted by
  `Engine::leave_space`; it reaches a joiner ONLY inside the direct-channel `KxArtifact::Welcome`
  (never in an invite link). A joiner subscribes the overlay on Welcome and holds the join step until
  the first neighbour. A member with no stored key is refused (`RunnerError::MissingTopicKey`), never
  put on a fallback topic. See DEFERRED.md #105.
- **Catch-up cursors are keyed by RESPONDER RUN, and batches are BYTE-BOUNDED (F1 + #103).** A
  relay `seq` is only meaningful within the run that assigned it, so `Engine::new` takes a
  `RelayInstance` that MUST be fresh per construction (`harmony_runner::fresh_relay_instance`, OS
  RNG); requesters keep one cursor per `(channel, instance)` (≤ `MAX_CATCH_UP_CURSORS`, LRU) and
  persist them via `RelayMarkStore`. A batch carries `instance`/`head`/`after`/`more`: never apply
  one that would leave a gap (`after` > our cursor), reset an impossible cursor (> `head`), and
  serve every window within the carrier's byte budget (`catch_up_gossip_budget` /
  `catch_up_direct_budget`), following `more`. The runner applies a DIRECT batch only from an
  endpoint it asked (`catch_up::CatchUpAsks`) and answers a request only to its authenticated
  sender. Losing a cursor must only ever cause a re-fetch, never a skip.
- **Flag, don't silently work around,** anything that touches the three hard problems
  above or the invariants below.

- **Identity v2: an ACCOUNT has many DEVICES, each its OWN MLS leaf (docs/identity.md).** `IdentityId`
  = BLAKE3 of the account log's inception (NOT a public key). Every device has its own hybrid Ed25519 + ML-DSA-44 key,
  certified by the account's current ROOT; the leaf's `BasicCredential` is postcard(`DeviceCredential
  { log, cert }`), verified on every leaf we trust (add, commit, Welcome) and the leaf signature key MUST
  equal the cert's device key. Messages are authored by the ACCOUNT (any of its leaves); media, SFrame
  KIDs, attestation and the transport media map are keyed per `DeviceId`. Account records (log + certs +
  revocations) ride `KIND_ACCOUNT`=2, broadcast + relay-observed like profiles, and are cached in the
  engine (`AccountStore`); the cache is the RECEIVE-TIME boundary: a frame whose signing device is not
  Valid under the sender's known record is DROPPED (account records themselves are exempt so a
  revocation can arrive). Revoked leaves are removed by ONE designated member (the lowest-leaf valid
  device of the affected account, else the lowest overall) to keep the single-concurrent-commit
  invariant. Linking (`transport::link` + `runner::link`) is a one-shot PQ-TLS channel authenticated by
  a code secret + a 6-digit confirmation number; it carries the cert, the record, the ROOT (decision D1),
  the channel list and the HISTORY (D2). `PROTOCOL_VERSION` 8→9. Never trust an identity that did not
  come from a verified credential, and never let a device's leaf in without a live cert.
  **Verify a person (R11):** `harmony_account::safety_code(a, b)` = 12 groups of 5 digits over the
  two SORTED `IdentityId`s (symmetric; fixed test vector cross-checked in Python), derived SLOWLY:
  BLAKE3 derive-key (`"harmony-chat 2026-12-07 verify-a-person safety code v2"`), then
  `SAFETY_CODE_ROUNDS` (2^16) chained keyed-BLAKE3 rounds, then a keyed XOF, so grinding an
  inception to match the leading groups costs 2^16 more per try. Comparing it out of band proves
  both sides see the same pair of accounts, since every leaf is bound to its `IdentityId` by the
  verified credential. The app keeps the "verified" mark locally (`Settings.verified`), memoizes
  the code per pair, and drops the mark on `AccountForked` AND on a root rotation (a thief with
  the phrase rotates silently; the feed asks to verify again). The badge is an SVG icon
  (`verify::VerifiedBadge`) and peers' display names have check-like characters stripped at
  ingest (`verify::displayable`), so no name can imitate it. Changing the derivation makes two
  builds disagree: bump the context string.

- **A person's spaces follow them to every device (sync rule R12, protocol 29).** Each device
  records what the PERSON did in the account's note to self, as `Content::Personal(PersonalEntry
  { key: PersonalKey::Space(id), value })` (content kind `PERSONAL`=13, no lifetime; `PersonalKey`
  is an append-only family; read marks and settings joined it in R17, below): joined (≤ 3 contacts, the
  topic check) when it founds a space or a join of the person's own completes, left on every
  leave (`do_leave`); a device alone in its account writes none. The engine accepts one ONLY in a note to self whose context names the author
  alone (`permitted`, on send, inbound and in the bundle), and it travels in that note's newcomer
  bundle as state. `harmony_model::fold_personal`: per key, the NEWEST entry wins by
  `harmony_model::PersonalOrderKey` = (author's wall clock, logical, id); the engine stamps an
  entry just after every entry for that key it holds (`Engine::personal_wall_clock`, no bound),
  so a change made after seeing another wins over it (Alex 2026-12-30, L22).
  The runner's `loop_state/linked_spaces.rs` (level-triggered) joins, with no invite, a space an
  entry says joined that this device is not in (a FOLLOWED join, `JoinTicket::followed`, which
  records nothing on completion; the app's link-time joins are followed too), and quietly leaves
  one an entry says left. Never record "joined" just because a device is in a space (a stale
  device would undo a leave made elsewhere), and never act on a space with a write of ours waiting.
- **A person's SETTINGS follow them too (sync rule R17, protocol 32).** `PersonalKey::{Verified,
  Volume, Notify, PrivateLeft}` entries in the note to self, newest per key by `PersonalOrderKey` (`fold_personal` →
  `PersonalState::settings`). The app owns the settings (`app/src/settings_sync.rs`): a change
  goes out with `RunnerHandle::set_personal`; the runner (`loop_state/settings.rs`) writes it
  (newest per key, 10 s) and reports each key's winner as `EngineEvent::PersonalSettings
  { entries, synced }`, minus keys it is still writing; the app applies them (PURE `apply`) and,
  when `synced`, writes every local setting the report lacks (`missing`). A verified mark names
  the account LOG HEAD (`PersonalValue::Verified(Some(head))`, `AccountLog::head_hash`, read when
  the safety-code comparison starts and checked again when it matches,
  `Settings.verified_heads`): a device shows it only while its own view has that head, so a
  rotation ends it everywhere with NO write; a fork may keep the head, so the device that sees
  one always writes `Verified(None)`. Never sync a mark without the head it was made at.
  A newcomer bundle of a note to self carries only each personal key's NEWEST entry.
- **Ops are numbered per DEVICE and acknowledged EXPLICITLY (sync rule R2, D4/D5, protocol 30).**
  `Engine::dispatch_send` gives every chat op our device's next number in the space
  (`KIND_OP` = `[FRAME_VERSION] ‖ AppEnvelope { 8, NumberedOp { seq, wire } }`; the id still
  hashes the `WireMessage` alone); a resend keeps the number, and leaving keeps the counter
  (`MembershipSlot::DeliveryCounter`, also in `DeliveryOut`) so a rejoin never reuses one. Each
  tracked op is its OWN `SentOpStore` row, so a send writes that row and the counter, never every
  op still tracked (it was one record, ~340 KB per send at 4,096 tracked); the review of
  what we sent judges only the ops an acknowledgement or the clock could change
  (`delivery::review_plan`, checked against a full review by a randomized test). Every carrier that decrypts an
  op records `(device, seq)` in `MembershipSlot::DeliveryIn` BEFORE any check that drops it; a
  number past the next expected one (or past a device's own advertised head) asks for
  catch-up (`EngineEvent::GapDetected`). Each device sends `Signal::Ack(AckBeat { sent_ms,
  epoch, held })` from `Engine::tick` (2 s after a change, every 60 s). The relay buffer drops
  a frame ONLY when every roster device that needs it holds it (`Relay::prune` with the
  engine's `HoldJudge`; `FrameTag` carries the epoch and op number), or past the TTL: NEVER
  because a device sent something (F2b). The author marks an op Received on the first other
  device's ack (`EngineEvent::MessageDelivered`, which overrides a failed send in the app)
  and resends it under the current epoch to a device whose fresh ack lacks it. A resend of
  an op we already hold is not surfaced again. Direct conversations are not numbered.
  **Repair from any member's copy (R16, protocol 31).** Every numbered op (Leave included)
  travels as `KIND_LINKED_OP`=9 (`LinkedOp { seq, prev, wire }`): `prev` is the chain value
  (`codec::op_chain`) of the device's previous op, and every holder records each op's link
  in the store (`OpLinkStore`, table `op_links`, deleted with the space). A device missing
  ops in an INNER gap of another device's numbers asks one holder (`Signal::RepairAsk`=9),
  which serves them from its log (`Signal::RepairOp`=10, one op per signal); an op is taken
  ONLY if the next op we hold links to it (`repair::links_to`: id, number and own link hash
  to its `prev`, same author, lower Lamport time), so the serving member is never trusted.
  Taken ops pass expiry and erasure and are judged by the CURRENT roles (never from a
  banned account). Never take a served op without that link check.
- **A call member is dialed where it says it is (R13, protocol 29).** Each device in a call sends
  `Signal::Reach(MediaReach { endpoint, relay_url, direct_addrs, sent_ms })` every 10 s
  (`loop_state/reach.rs`): ONLY the relay url when it has a relay (no IP to members outside the
  call's network path), direct addresses only without one. `media_connect_members` tries the
  member's own fresh reach first, and every call member we hold no media connection to is
  redialed every `REACH_REDIAL_MS`, so a failed first dial no longer leaves two members silent.

## Sync model (docs/sync-model.md, Alex 2026-12-24)
`docs/sync-model.md` is THE reference for how state moves between devices: per kind of data,
who may write it, the carriers that deliver it, its merge rule, the properties P1 to P9 every
device must reach, and the configuration dimensions they must survive. The TLA+ modules in
`spec/tla` (run by `spec/tla/check.sh`, CI job `tla`) check the rules that are easy to get
wrong (acknowledgements, downloads, commit winners) against their expected outcomes.
- **Any change that touches syncing updates it in the same PR**: a new carrier, a new kind of
  replicated state, a merge or winner rule, an acknowledgement or prune rule, a download or
  fetch trigger, a new membership or lifecycle state. Update the inventory row, the follow-up
  table, the configuration dimensions, and the TLA+ module when it models the rule (add a
  configuration for the OLD behaviour when the change fixes a bug, expected to fail).
- **Level-triggered, never hung off one carrier.** An obligation ("download this file",
  "fetch this icon") is a predicate over the device's own state, driven to true by one
  reconciler, never a side effect of one arrival path: the same op can come by gossip,
  catch-up, the relay folder, a newcomer bundle, link history or a direct-message route.
  Files and custom emoji images: `runner/src/loop_state/file_wants.rs` (want set = files a
  live op references, allowed by the carrier-independent policy `auto_downloads`, not held;
  provider rotation with backoff; full rescan at start, on join, and every 10 minutes).
  Profile pictures: `runner/src/loop_state/avatars.rs` (R19: every cached profile's picture,
  OUR OWN included since another of our devices may have set it, until held; never hung off
  a record's arrival). A profile is the ACCOUNT's: sign a new version only for a real edit,
  and the app takes the account's record into its settings (`app/src/own_profile.rs`).
- **Per device, not per account**, for anything a device does or holds: acknowledgements
  (`Signal::Ack`, per `DeviceId`), soft state (presence, status, screen share
  per device; the account view is a join), leaves, media keys. Authorship stays per account.
- **A tie must break the same way everywhere**: order by a total key that includes a hash
  (`(logical, id)` for ops, `(version, H(record))` for profiles), never by arrival.
- Bugs found by reading code against the model are reproduced with a failing test before
  they are fixed.
- **A change to a sync rule runs the simulator** (`cargo test -p harmony-sim`, and a wider
  sweep with `SIM_SEEDS=1..50 cargo test -p harmony-sim --test seeded -- --ignored
  --nocapture`); a fix for a gap in `known_gaps.rs` flips that test and switches the
  dimension on in `seeded.rs`.

## The two planes & design records
Voice/video calls ride a media plane that is SEPARATE from and PARALLEL to the message
plane (`engine` + gossip + store-and-forward + MLS). The full design rationale for both
planes — every crate, the keying chain, the carrier, the call loop — lives in
**[ARCHITECTURE.md](ARCHITECTURE.md)**. These are the load-bearing invariants any change
MUST preserve:

- **POST-QUANTUM KEY EXCHANGE AND SIGNATURES everywhere (docs/post-quantum.md).** Channels use the MLS
  suite `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44` (X-Wing KEM; `crypto::CIPHERSUITE`,
  OpenMLS feature `draft-ietf-mls-pq-ciphersuites`), SFrame defaults to AES-256-GCM (0x0005) keyed
  from that group's exporter, and transport TLS uses X25519MLKEM768 (above). Never reintroduce a
  classical-only key agreement or a 128-bit-key default. Every SIGNATURE is `harmony-sig`'s hybrid
  Ed25519 + ML-DSA-44 (protocol 16): OpenMLS has no hybrid scheme, so `crypto::HarmonyProvider`
  verifies the suite's ML-DSA-44 code point as the hybrid and refuses every other scheme and its own
  signing; the only MLS signer is `DeviceSigner`. Never add a signature that bypasses `harmony-sig`.
  The one classical signature left is iroh's Ed25519 endpoint key (DEFERRED.md #107). Sizes: a leaf
  ~13 KB, a KeyPackage ~16.5 KB, +2.4 KB per chat message, a Welcome ~834 KB at 64 members, hence the
  256 KiB gossip and 4 MiB direct caps (#108).
- **NONCE-SAFETY.** SFrame resets its AES-CTR counter to 0 per `(epoch, kid)`; that is
  safe ONLY because a fresh MLS epoch yields a fresh exporter secret → fresh `base_key`,
  so CTR=0 never recurs under a key that already used it (GCM nonce reuse is catastrophic
  — Böck et al., WOOT 2016). Enforced in two halves: PASSIVE (`media-keys` refuses to
  redefine an epoch's `base_key`; the engine refuses to send under a superseded epoch) and
  ACTIVE. The ACTIVE half is now DURABLE COUNTER RESERVE-AHEAD (milestone
  media-nonce-persist), so the first call after launch starts INSTANTLY: the runner
  persists the SFrame SEND counter per `(channel, epoch, kid)` and on restart RESUMES it
  past every used value, so CTR 0 never recurs even though the persisted epoch's `base_key`
  is unchanged. **The load-bearing invariant: the durable reservation is ALWAYS `>=` every
  counter ever used for that `(epoch, kid)`, because we persist the next block BEFORE using
  it (RESERVE-BEFORE-USE).** Mechanics: the runner reserves a block (`RESERVE_BLOCK`, 1024)
  ahead, durably writes it (one `redb` txn, via the `store`'s `MediaCounterStore`) before
  emitting any frame in it, and refills at a watermark; a clean shutdown rewrites the exact
  counter so only a crash burns the (≤ `RESERVE_BLOCK`) tail. The engine mediates
  (`media_send_ctr` / `seed_media_send_ctr`); the `media-sframe` protector just holds +
  monotonically seeds the in-memory counter (`current_ctr` / `seed_ctr`, forward-only).
  The forced ONE MLS epoch advance is kept ONLY as the FALLBACK when the reservation is
  unrestorable (a legacy DB, or no media sent at the revived epoch) — a missing counter
  must NEVER risk a reuse, it just costs the rare slow path. The trigger for BOTH halves is
  restart/state-reload, **NOT** transient reconnect — `ConnectivityUp` is deliberately the
  WRONG hook.
- **§7.2 sender↔KID binding.** A media frame's SFrame KID must equal the KID expected for
  its AUTHENTICATED sender. The transport's `attestation` handshake is the anchor that makes
  the sender authentic; the engine's `unprotect` enforces the match. Never trust a
  self-asserted media sender. The receive path ALSO runs a per-`(epoch, kid)` sliding
  anti-replay window (width 64, RFC §9.3, `media-sframe`'s `ReplayWindow`), checked ONLY
  AFTER the AEAD authenticates so a forged high-CTR frame can't poison it — a re-injected
  `(kid, ctr)` is dropped (`ProtectError::Replay`). Defense-in-depth (replay = liveness, out
  of the threat model); kept SEPARATE from the send-side nonce-reserve counter. See DEFERRED.md #47.
- **Two-plane separation.** `media-core` names no MLS/gossip/store/iroh type; `media-sframe`
  names no OpenMLS type; `crypto` names no SFrame type. The only bridge is `media-keys`.
- **Avatar/file BYTES never propagate.** Only content-addressed refs (`AvatarRef`/`FileRef`
  = BLAKE3 hash + size + mime) travel on the wire; bytes move solely via explicit on-demand
  iroh-blobs fetch. Inline image/video render in the GUI via the `harmony-file` custom asset
  protocol (`crates/app/src/file_asset.rs`) — bytes streamed by hash from the local blob store,
  HTTP `Range`-capable, alongside `harmony-screen`; on LINUX a `<video>` instead loads from a loopback
  HTTP server (`crates/app/src/video_stream.rs`: 127.0.0.1, random port, a 256-bit secret path prefix,
  GET/HEAD only, streamed in 1 MiB steps) because WebKitGTK cannot play media from a custom URI scheme
  (WebKit bug 146351); an image or video the webview cannot decode falls back to the Save card; a `Range` request reads ONLY that span off
  disk (transport `read_blob_range` → iroh-blobs `export_ranges`, runner `Command::ReadBlobRange`),
  capped per `206` to a 4 MiB window, so a large `<video>` seeks without buffering the whole file
  (#24); avatars render from the SAME `harmony-file` path keyed by their hash (the runner's
  `AvatarImage` is a ref, not bytes), so one person's avatar is loaded + decoded ONCE however many
  times it appears; other file types show a card whose **Save…** streams them to disk. The app holds
  only a SET of held hashes (`ui.files_held`, filled via the runner's metadata-only `has_file`), never
  file bytes, so a received file never costs its size in app memory. The native **Save…**
  path streams the SAME way — `save_file_to_disk` reads the blob in `SAVE_CHUNK_BYTES` (4 MiB) steps
  (`read_blob_range` → incremental `write_all`), never buffering the whole file (#24). The RECEIVE
  path is streamed too: `IrohTransport::fetch_file` pulls the blob INTO THE STORE (bao-verified,
  aborted once it exceeds the `FileRef` size) and returns no bytes; the runner reports throttled
  `EngineEvent::FileProgress` and fails a fetch only on a STALL (`FILE_FETCH_TIMEOUT` with no
  progress), not on total time. A no-`Range` read (an `<img>`) is refused above `MAX_UNRANGED_READ_BYTES`. Any path that
  puts avatar/file bytes on the propagation path (gossip, store-and-forward, a record) is a bug.
- **Sans-io cores stay pure** (see Coding standards). `crypto` surfaces commit conflicts; it
  never guesses an order — `relay` resolves them deterministically by hash.
- **N-party voice mixes on PLAYBACK, in the SHELL.** Capture/send was already N-ready (one mic
  fans out to the whole MLS roster). Playback is the mixer: `media-io::mix_gained` (a pure
  per-stream gain → saturating i32→i16 sum; `mix`/`mix_into` stay for the no-gain/test paths)
  plus, in `runner`, a per-sender PCM STAGING FIFO and a fixed ~20 ms MIX-PUMP (`on_mix_tick`)
  that pops one decoded frame per remote sender, mixes them, and plays ONE combined frame. The
  playback path is now **stage → gain+mix → sink**. Mixing MUST stay shell-side: `media-core`
  deals only in opaque encoded frames and never sees PCM, so mixing happens AFTER decode. Keep
  the per-sender `OpusVoiceCodec` decoders (Opus is stateful per stream); mix only the decoded
  PCM. The pump is a dedicated clock, decoupled from media-core's per-sender jitter-buffer
  release timing (the staging FIFO absorbs the misalignment). Saturating sum is v1 — perceptual
  limiting/AGC for many loud speakers is deferred (DEFERRED.md). Self-test is single-stream and
  bypasses the mixer. **The per-sender voice jitter TARGET adapts** to observed interarrival jitter:
  `media-core` (sans-io) holds an RFC 3550 smoothed estimate and widens the playout hold from the
  `voice_target_delay_ms` FLOOR up to `+voice_max_adaptive_delay_ms` (deterministically tested), so
  bursty jitter late-drops less. Clock-drift / ring-fill resampling stays deferred (DEFERRED.md #72b).
- **Voice processing (AEC / noise suppression / AGC, #69) is CAPTURE-side and LOCAL, in the SHELL.**
  Each `MediaCallIo` (and the self-test) owns a `media-io::VoiceProcessor` (sonora, pure-Rust WebRTC
  APM). Its echo REFERENCE is exactly what the mix pump hands the sink: `on_mix_tick` calls
  `analyze_render` on the mixed frame (or on silence when nobody talks, so the render timeline never
  stalls) BEFORE `play_frame`; `on_capture_tick` calls `process_capture` on the mic frame BEFORE the
  self-VAD and the Opus encode. A new playback path MUST feed `analyze_render` too, or AEC loses the
  far end. Settings change live (`set_voice_processing`); nothing reaches the wire or `media-core`.
- **Call-UI features are PLAYBACK-side and LOCAL** (milestone call-ui): they never touch
  capture, the wire, the engine's decrypt, or any peer. Two ride the mix pump:
  - **Per-user volume** is RUNNER-OWNED (a `volumes: BTreeMap<IdentityId, f32>`, set via
    `RunnerHandle::set_volume` → `Command::SetVolume`, mirroring `set_ttl`/`set_profile` — NOT a
    shared `Arc`). GLOBAL across channels; absent/`1.0` = unchanged, `0.0` = locally mute that
    speaker, `~2.0` = boost. Applied AT THE MIX (`mix_gained`) so it scales how loud a sender is
    to THIS listener only. The app persists it per-identity-hex in `Settings.volumes` and seeds
    it via `set_volume` on call start.
  - **Deafen** is RUNNER-OWNED as well (`RunnerHandle::set_deafened` → `CallState.deafened`): the
    mix pump plays nothing while it is set and still hands SILENCE to `analyze_render`, so AEC's
    render timeline never stalls. The app's user panel (Mute / Deafen beside Settings,
    Ctrl/Cmd+Shift+D) also mutes the mic on deafen and restores the earlier mute on undeafen;
    unmuting while deafened undeafens too (Discord's rule).
  - **Active-speaker detection** is computed RUNNER-SIDE on the PRE-gain decoded energy (so "is
    talking" reflects reality even if you turned that person down to 0): a pure debounced VAD
    (`speaking_next`, ~500 RMS threshold + ~250 ms silent-hold) flips a per-sender state and the
    RUNNER emits `EngineEvent::SpeakingChanged { space, identity, speaking }` ONLY on a flip
    (never per tick — a per-tick event would flood the UI channel). The engine never sees PCM.
  The GUI's call STAGE (`crates/app/src/stage.rs`, Discord-style) shows the call in the main
  area when its voice channel is open: one `StageTile` per participant (avatar or share video,
  name, speaking ring, LIVE, a small PING; volume via the member menu), a focus layout (the
  share at its own aspect, others in a strip) or a grid, a control bar, and the channel's chat
  as a closed side panel. In another channel the SAME component turns into a mini player, and
  full screen is the same component covering the window: only CSS classes change, so a share's
  `<video>` element is never recreated (a new one would wait ~2 s for the next keyframe).
- **Per-participant call PING is read FREE off the media connection's RTT — call-scoped, no new
  protocol** (milestone call-ping; DEFERRED.md #95). Each call tile shows an estimated RTT
  ("45 ms") read from iroh's EXISTING per-path estimate on the attested MEDIA connection
  (`IrohTransport::media_rtt` → the SELECTED path's `Path::rtt()`, falling back to any open path) —
  no extra traffic, no ping packet, no wire kind. The runner POLLS it ~every 2 s while a call is
  active (`LoopState::poll_media_rtt`, piggybacked on `on_tick`) and emits a RUNNER-emitted,
  PERIODIC `EngineEvent::PeerRtt { space, identity, rtt_ms }` (the engine never sees transport
  RTT — like `SpeakingChanged`, a shell-side event; unlike it, periodic not flip-only). The media
  connection exists ONLY during a call, so the ping is inherently CALL-SCOPED: it clears on
  end-call / leave. Latency to a NON-CALL (message-plane-only) member is DELIBERATELY NOT shown —
  gossip is multi-hop store-and-forward with no direct link to measure, so an app-level ping would
  add traffic for a metric of dubious meaning (DEFERRED.md #95).
- **Screen share rides the EXISTING screen track, INTER-FRAME (periodic IDR + P-frames), rendered
  via `<video>`/MSE; the encoder is HW (VideoToolbox) on macOS and runs OFF the loop** (milestone
  screen-hwencode, M2 hardware/perf). The wire/track/keying/carrier/MSE path are UNCHANGED —
  only the per-frame `keyframe` bit VARIES: a frame is captured (`harmony-screen`, macOS
  ScreenCaptureKit), encoded INTER-FRAME H.264 (a GOP with a PERIODIC IDR every `2*fps` frames and
  P-frame deltas between), muxed to one fragmented-MP4 segment (a KEYFRAME carries the init
  `ftyp+moov+moof+mdat`; a P-frame is a `moof+mdat` fragment — a hand-rolled muxer), and shipped
  on `CALL_SCREEN_TRACK` via the same `send_media` path voice uses, carrying the encoder's REAL
  per-frame `keyframe` flag. **The encoder backend is the `H264Encode` TRAIT: macOS prefers the
  VideoToolbox HARDWARE encoder (`encode_vt`), Windows a Media Foundation hardware encoder
  (`encode_mf`), falling back to software openh264 (also mid-share, if the hardware one fails); ALL
  emit the same Annex-B (SPS+PPS inline before each IDR) so the muxer is backend-agnostic.** Default
  is Original size / 30 fps (bitrate from pixel rate, ~4.5 Mbps at 1080p30). Two things make inter-frame safe: (a) the PERIODIC IDR (≤ ~2 s) is the
  loss-/join-RECOVERY mechanism — a receiver that lost a reference or joined mid-GOP re-syncs at the
  next IDR (NO keyframe-on-request feedback channel this milestone); (b) media-core delivers screen
  frames IN ORDER (`ScreenReceiver`): completed frames release in ascending `frame_seq`, and a gap
  whose deadline passes DROPS forward to the next buffered keyframe (a P-frame is undecodable without
  its predecessors), surfacing a `MediaLoss` — this REPLACED M1's "latest complete frame" policy.
  **Capture+encode run OFF the runner loop on a per-share WORKER THREAD** (`run_screen_worker`,
  spawned by `do_start_screen_share` behind an injected `ScreenBackend`): the worker owns the capture
  + `ScreenEncoder`, paces at `SCREEN_SHARE_FPS`, and ships finished segments over a bounded channel
  back to `on_screen_segment` — the loop's ONLY screen work is the engine-touching gate+send (same
  `ensure_media_ready` nonce-safety check as voice, then `send_media`). Stop is an `AtomicBool` set on
  `ScreenShareIo::drop` (detached, not joined — a join could deadlock a worker parked in a bounded
  send); a per-share `generation` stamp drops late segments from a replaced/stopped worker. Each
  inbound screen-track `MediaFrame` becomes a runner-emitted `EngineEvent::ScreenFrame` (the heavy
  bytes move ONCE; the engine never interprets them). The GUI feeds those segments to a per-sender
  `<video>` in its `StageTile` via a `harmony-screen` custom protocol + a JS Media Source
  manager in `mode="sequence"` that appends every segment STRICTLY in order, one append at a
  time (fetches overlap; a lost one makes it wait for the next keyframe, never append past a
  gap), and the init (detected structurally from a keyframe segment) only when it CHANGES —
  the WEBVIEW decodes H.264; nothing in Rust does. `screen_manager_test.js` runs it under Node
  against a fake SourceBuffer (`screen::tests`). Capture runs
  on macOS (ScreenCaptureKit) AND Windows (WGC, `capture_win.rs`, software openh264); the Share
  control shows where capture is supported (`SCREEN_SHARE_SUPPORTED` =
  macOS||Windows) and hides on Linux. The cross-platform `<video>` path means a non-capturing peer
  (Linux) can still VIEW a share. Linux PipeWire capture, 1080p/60, Windows/Linux hardware encode,
  then adaptive bitrate are the NEXT steps (DEFERRED.md #81/#80/#84/#85). Enhancements, all LOCAL: a
  self-PREVIEW (the runner emits a local `ScreenFrame`
  for our own segments) + a self mic speaking ring (a per-channel `self_vad` over our captured PCM,
  kept separate from the remote VAD); and the watcher's call stage (focus / grid layouts, mini player,
  full screen covering the window, see `stage.rs` above).
  **What to share is picked in the app's SHARE PICKER (#86a, `crates/app/src/share_picker.rs`):**
  `harmony_screen::list_sources` (every display, then normal titled windows of OTHER apps) +
  `source_thumbnail` (SCScreenshotManager on macOS 14+, GDI PrintWindow/BitBlt on Windows) run on a
  plain thread and stream into the modal; the pick is a `ShareSourceId::{EntireScreen, Display,
  Window}` passed to `RunnerHandle::start_screen_share(channel, source)` → `ScreenBackend::capture
  (source, ..)` (which now returns `Result`, so a vanished window fails the start). The share is
  started with `spawn_forever`, NEVER a task of the picker's scope (closing the modal would cancel
  it — the footgun that sank the first picker). A source that ENDS by itself
  (`ScreenCapture::ended`: the window closed, the display unplugged) makes the worker send an end
  marker; the runner stops the share and emits the LOCAL `EngineEvent::ScreenShareEnded`. A frame
  of a new size (a window resized mid-share; Windows recreates the frame pool at the new size and
  sizes each frame from its content) restarts the stream at that size (`ScreenEncoder::encode_frame`
  rebuilds encoder + muxer; the next keyframe's init names the new size), so nothing is stretched;
  macOS keeps its configured size and ScreenCaptureKit letterboxes. Settings → Screen-share
  resolution "Original" (`max_height` 0) sends the source's own size, capped to OpenH264's
  3840x2160 (`scale::target_dimensions`). OpenH264 never skips frames (`skip_frames(false)`:
  motion used to drop most of them), and the worker re-sends the last frame after
  `SCREEN_REPEAT_AFTER` (1 s) without a new one (a still screen, or a game in EXCLUSIVE full
  screen, which WGC cannot capture), so watchers never time a live share out. Separate-OS-window pop-out and desktop-audio capture stay deferred (DEFERRED.md #85/#86).

## Commit-conflict resolver (`harmony-relay`)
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

### System-wide invariant: AT MOST ONE concurrent commit per channel (DEFERRED.md #5)
The entire commit + KeyExchange design assumes a channel resolves at most ONE concurrent
commit at a time. This is load-bearing, NOT incidental — several layers lean on it, so
write it down before building anything that could violate it:
- **Engine:** a second local commit is refused while one is pending (`EngineError::
  CommitInFlight`) — this peer never has two of its own commits in flight at once.
- **Resolver:** `winner` / `resolve_epoch` converge exactly TWO competitors at one epoch
  (local vs one foreign) by hash tie-break. A pile-up or a late lower-hash arrival after
  finalize splits the space for a while; R18 heals it afterwards (the boundary below).
- **KeyExchange routing ("exactly one inviter"):** the KeyPackage → add-commit → Welcome
  flow assumes a SINGLE inviter completes a given add; two inviters concurrently adding the
  same member is not reconciled.
Do NOT add a feature that issues or relies on multiple concurrent commits per channel
without first solving multi-commit partition healing (#6).

### Threat model (resolver)
- Injection / forged frames: IGNORED — MLS authentication rejects them inside
  `crypto` before they reach `relay`.
- Suppression / malicious reordering by a relaying peer: OUT of the current threat
  model. A withholding peer only costs liveness (it cannot force convergence on a
  divergent state); covered later, if ever.

### Threat model (transport / iroh network relays)
NOTE: "iroh relays" here are NETWORK relays (hole-punch / fallback relay servers),
a different thing from the `harmony-relay` crate above.
- iroh network relays are NOT hard-disabled. `transport` has two presets (`NetMode`,
  via `HARMONY_NET=local|internet`, default `internet`): `Local` keeps relays disabled
  (loopback-only); `Internet` enables iroh's default public (n0) relays plus mDNS +
  DNS/pkarr discovery. So in the default mode some traffic may transit n0's relays when a
  direct path can't be punched.
- **Every iroh connection uses the post-quantum HYBRID TLS 1.3 group X25519MLKEM768**
  (`transport/src/pq_tls.rs`, ML-KEM-768 + X25519 on the ring provider). `Local` mode offers ONLY
  that group (so the loopback tests prove the PQ handshake); `Internet` puts it first and keeps
  classical groups solely as a fallback for non-harmony relay/pkarr HTTPS. Blob bytes, the topic key
  beside a Welcome, and catch-up ride this layer, so do NOT add a classical-only path.
- This costs METADATA only, never confidentiality: every frame is already MLS ciphertext
  before it reaches `transport`. A relay sees endpoint ids, sizes, and timing — not
  plaintext, and not the messaging identity (the iroh endpoint key is a transport key,
  distinct from the MLS credential). A self-hosted/pinned relay set and onion-style metadata
  hardening are later work; for now this is an accepted, documented exposure.

### Late commits: healing a split (sync rule R18, DEFERRED.md #6d, Alex 2026-12-26)
A competing commit for epoch E that arrives AFTER this peer finalized E (it is
already at E+1) is NOT simply dropped any more (`LiveAction::StaleCommit` →
`Engine::consider_fork`, `engine/fork.rs`). Every device keeps a durable FORK POINT
(group state as the epoch began + the commit it left by; the state only when that commit was
a key refresh, the only kind a rollback may undo) for its last
`FORK_KEEP_EPOCHS` (4) epochs, ≤ `FORK_KEEP_MS` (3 days), in the store's
`fork_points` table. The late commit is checked at E's fork point like a live one
(`SpaceGroup::fork_from`, guard included); if it wins E (`fork_winner`: the smaller
hash, the settle window's rule) the device rolls back to E and replays it, abandoned
own commits come back as `CommitRejected`, and ops sent after E are re-dated so the D4
resend delivers them. A rollback ONLY EVER UNDOES KEY REFRESHES (security review
2026-12-26): refuse it unless every abandoned commit changed neither the leaves nor the
context (`ForkPoint::changed`), since any seated member can grind an old-epoch commit;
NEVER let it win when its committing DEVICE has no leaf now or is revoked, its account
is banned, or the relay folder picked the commit we took (`ForkPoint::by_folder`, D2
stays authoritative). Never DROP an old-epoch commit that could not be judged or placed
yet (a revive within `FORK_RETRY_MS`, no applicable fork point, a failed settle window):
keep it (`fork_deferred` / `fork_unplaced`, ≤ 16 per space) and replay it after the wait or
a switch, oldest epoch first, since catch-up hands a commit over only once. Residual boundary: a split found later than 4 epochs / 3 days, or whose losing side changed members, roles or settings, stays split. The fork
points keep those epochs' secrets on disk (forward-secrecy cost, accepted by Alex).
