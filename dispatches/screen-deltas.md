DISPATCH — Heavy lane M1: inter-frame screen coding (#80 screen-deltas)

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement + run `cargo xtask ci` to GREEN, then
STOP — no commit/push/git. File-edit + cargo tools only. THIS MILESTONE IS HEAVILY
LIVE-VERIFIED: the actual webview MSE rendering of P-frames cannot be checked headlessly. So:
make every PURE part deterministically tested (muxer box structure, media-core in-order delivery,
encoder GOP/keyframe cadence), keep it compiling + clippy-clean, and write a crisp "what a human
MUST verify live" list. If a design point is ambiguous, choose conservatively, implement, note it.

== Context ==
harmony-chat screen share is ALL-INTRA H.264 today (every frame a self-contained
`ftyp+moov+moof+mdat` fMP4 segment), ~720p/12fps/2.5 Mbps, rendered via `<video>` + MSE in
`mode="sequence"`. Read CLAUDE.md (the screen-share section + two-plane rules) and DEFERRED.md #80
(+ #67, #84, #85). STUDY:
- `crates/screen/src/encode.rs` (`EncodeConfig`, `H264Encoder`, all-intra forcing, `EncodedFrame
  { keyframe }`), `mux.rs` (`Fmp4Muxer` — already has an `init: Option<Vec<u8>>` but prepends it
  to EVERY segment), `pipeline.rs` (`ScreenEncoder::encode` → segment bytes).
- `crates/media-core/src/receive.rs` (the "latest complete frame" SCREEN buffer + `Release` /
  `DeliverOutcome`; the `keyframe` flag is already plumbed) and `lib.rs` (`TrackKind::Screen`).
- `crates/runner/src/loop_state.rs` (the screen-share tick → `do_send_media(.., keyframe)` and the
  inbound `ScreenFrame` event).
- `crates/app/src/screen.rs` (the JS MSE manager: `mode="sequence"`, `appendBuffer`, the
  `harmony-screen` asset protocol).

GOAL: switch screen from all-intra to INTER-FRAME (P-frames) so 1080p/60 becomes feasible later.
This milestone keeps the CURRENT 720p/12fps (prove the delta pipeline; the resolution/fps bump is
the NEXT milestone) and the SOFTWARE openh264 encoder. Wire/keying/carrier/track are UNCHANGED
(still `send_media(CALL_SCREEN_TRACK, bytes, keyframe)`; the `keyframe` flag now VARIES per frame).

SETTLED design (decided with the product owner):
- PERIODIC keyframes (IDR every ~2 s = `2 * fps` frames); NO keyframe-on-request feedback channel
  this milestone (a lost reference or a mid-stream joiner recovers at the next IDR, ≤ ~2 s freeze).
- media-core gains an IN-ORDER screen delivery mode (drop-to-next-keyframe on a gap), replacing
  "latest complete frame" for `TrackKind::Screen`.
- SOFTWARE openh264 (off-thread encode is the NEXT milestone, #85b).

== Work items ==

1) screen/encode.rs — GOP instead of all-intra
   - Configure openh264 for inter-frame: an IDR interval of `2 * fps` frames (periodic keyframe),
     P-frames between. (Drop the every-frame-force-IDR; set the GOP/IDR period; keep
     RateControlMode::Bitrate.) `EncodedFrame.keyframe` must now report the ENCODER's real per-frame
     IDR flag (true on IDR, false on P), not a constant. Keep `EncodeConfig` at the current
     720p/12fps/2.5 Mbps for THIS milestone (the bump is next).

2) screen/mux.rs + pipeline.rs — init-segment + media-fragments
   - Emit the fMP4 INIT segment (`ftyp+moov`, with `mvex` for fragments) attached to each KEYFRAME
     segment, and a media FRAGMENT (`moof+mdat`) for each frame. Concretely: a KEYFRAME segment =
     `ftyp+moov+moof+mdat` (self-init, so a viewer who catches any keyframe can (re)initialize); a
     P-frame segment = `moof+mdat` only. (This is why periodic IDR + init-at-keyframe is the joiner/
     loss-recovery mechanism.) The pipeline/`EncodedFrame`→segment API must surface per segment
     whether it's a keyframe (carries init) or a fragment. Keep monotonic fMP4 sequence numbers /
     baseMediaDecodeTime across fragments so MSE plays them continuously.
   - Test (pure): a keyframe segment contains ftyp+moov+moof+mdat; a P-frame segment is moof+mdat
     only; fragment sequence numbers increase.

3) media-core/receive.rs — in-order screen delivery (drop-to-keyframe)
   - For `TrackKind::Screen`, replace "latest complete frame" with IN-ORDER release: release
     completed frames in ascending `frame_seq`; track the next-expected seq. On a GAP (a missing
     seq whose deadline passed), DROP forward until the next `keyframe == true` frame, then resume
     from it (a P-frame with a missing reference is useless; only a keyframe re-syncs). A
     `Release`/`MediaLoss` still surfaces so the shell can react. Keep voice (jitter buffer)
     UNCHANGED.
   - Deterministic tests: in-order frames release in order; a dropped P-frame causes a drop-to-next-
     keyframe (frames between are discarded, the keyframe + following release); reordered-within-
     reach frames still assemble; a keyframe always re-syncs the stream.

4) runner — per-frame keyframe flag
   - The screen tick already calls `do_send_media(.., keyframe)`; pass the encoder's REAL per-frame
     `EncodedFrame.keyframe` (true only on IDR) instead of a constant true. The inbound `ScreenFrame`
     event already carries `keyframe`; ensure it reflects the real flag end-to-end.

5) app/screen.rs — MSE: (re)init on a keyframe, append fragments
   - In the JS manager: when a segment is a KEYFRAME (self-init: contains ftyp/moov), (re)initialize
     the SourceBuffer / append the init+keyframe (this is how a viewer starts or recovers); for a
     P-frame segment, just `appendBuffer` the fragment in order. The first keyframe a viewer sees
     starts playback; a later keyframe after a gap recovers it. Keep `mode="sequence"`. The
     `ScreenFrame` event/`ScreenStore` may need to carry the keyframe flag so the JS knows; thread it
     through (the event already has `keyframe`).

== Tests ==
- Pure/deterministic (REQUIRED): the muxer box-structure test, the media-core in-order/drop-to-
  keyframe tests, and an encoder test that an IDR appears every `2*fps` frames with P-frames between
  (assert the keyframe cadence on a synthetic capture).
- The webview MSE rendering is BUILD-AND-RUN (note it).

== Docs ==
- DEFERRED.md #80: inter-frame coding shipped (periodic IDR ~2 s, init-at-keyframe + media
  fragments, media-core in-order/drop-to-keyframe). Note what's NEXT: 1080p/60 + off-thread encode
  (#85b), then VideoToolbox if software can't sustain it, then adaptive bitrate (#84).
- CLAUDE.md: update the screen-share section — no longer all-intra; inter-frame with periodic IDR;
  media-core screen delivery is now in-order (drop-to-keyframe).

== Standards ==
No unwrap/expect/panic in non-test code — typed errors, `?`. Two-plane separation intact (screen
names no MLS/gossip/SFrame type; raw frames in, opaque segments out). Keep the wire/keying/carrier
UNCHANGED. No new dependency (openh264 already present). Run `cargo xtask ci` until GREEN, then STOP
— leave everything UNCOMMITTED for the orchestrator (no git).

== Final summary to print ==
Files changed; new symbols (GOP/IDR config, the init/fragment muxer split, the in-order screen
buffer); test names; the `cargo xtask ci` result; and a CRISP live-check list (screen renders with
deltas at 720p/12fps; a mid-call joiner gets video within ~2 s; a simulated loss recovers at the
next keyframe; bandwidth drops vs all-intra) + any conservative choice to double-check (esp. the
fMP4 fragment timing/sequence + the MSE re-init-on-keyframe).
