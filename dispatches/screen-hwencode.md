DISPATCH — Heavy lane M2: hardware encode (VideoToolbox) + off-thread encode pipeline, 1080p30 default

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement, run `cargo xtask ci` to GREEN, then
STOP — no commit/push/git. File-edit + cargo tools only. WebSearch/WebFetch ARE available for THIS
run — USE them to confirm the VideoToolbox / objc2 API precisely (VTCompressionSession setup,
CMSampleBuffer NAL/parameter-set extraction, the objc2-video-toolbox / objc2-core-media /
objc2-core-video crate APIs + versions). This milestone is HEAVILY LIVE-VERIFIED (real HW encode +
webview rendering can't be checked headlessly): make every PURE part deterministically tested, keep
it compiling + clippy-clean + cargo-deny-clean, and write a crisp "what a human MUST verify live"
list. If a design point is ambiguous, choose conservatively, implement, and note it. NEVER ship
broken or unsafe FFI — see the VideoToolbox fallback clause.

== Context ==
harmony-chat screen share is INTER-FRAME H.264 (periodic IDR every 2*fps frames + P-frames),
software openh264, muxed to fMP4 segments, shipped on CALL_SCREEN_TRACK, rendered via <video>+MSE.
Read CLAUDE.md (the screen-share section + the two-plane rules + dependency policy) and DEFERRED.md
(#80 done, #85b off-thread, #84 adaptive bitrate). STUDY:
- crates/screen/src/encode.rs — `EncodeConfig { fps, bitrate_bps }` (+ `idr_interval = 2*fps`),
  `EncodedFrame { annexb: Vec<u8>, keyframe: bool }`, the CONCRETE `H264Encoder` (openh264;
  emits Annex-B, `usage_type(ScreenContentRealTime)`, `SpsPpsStrategy::ConstantId`).
- crates/screen/src/pipeline.rs — `ScreenEncoder { encoder: H264Encoder, muxer: Fmp4Muxer }`,
  `encode_frame(&RawFrame) -> Result<Option<EncodedSegment>>`. The MUXER consumes Annex-B.
- crates/screen/src/mux.rs — `Fmp4Muxer::new(w,h,fps)`, `segment(annexb, keyframe)`.
- crates/screen/src/frame.rs — `RawFrame { width, height, format: PixelFormat::{Rgba,Bgra}, data }`.
- crates/screen/src/capture_mac.rs + capture.rs — `ScreenCapture` seam; mac SCStream config
  (current scaled size ~1152x720 @ 12fps).
- crates/runner/src/loop_state.rs — `ScreenShareIo { capture: Box<dyn ScreenCapture+Send>,
  encoder: ScreenEncoder }` in `screen_io: BTreeMap<ChannelId, ScreenShareIo>`; `on_screen_tick`
  (the INLINE capture→encode→gate→send loop, ~line 2359); `do_start_screen_share` (~2290);
  the `select!` (~line 520) with `screen_ticker`; the `screen_diag` trace points (KEEP them).
- crates/runner/src/lib.rs — `SCREEN_SHARE_FPS` (=12), `ScreenBackend`/`ScreenCapture` seam.

GOAL (one milestone, three parts):
A. Encoder TRAIT seam in `screen`, with the openh264 impl AND a macOS VideoToolbox HARDWARE impl,
   selected HW-if-available-else-software at construction. The muxer stays UNCHANGED.
B. Move capture+encode OFF the runner's select! loop onto a dedicated per-share worker thread; the
   loop keeps only the engine-touching gate+send.
C. New default quality: 1080p / 30 fps / ~4.5 Mbps.

The wire / keying / carrier / track / MSE path are UNCHANGED — still opaque fMP4 segments +
`send_media(.., keyframe)`. Only the encoder backend, the threading, and the res/fps default change.

== Work items ==

A) ENCODER TRAIT + VideoToolbox HW encoder (crates/screen)
1) In encode.rs introduce a trait, e.g.:
     pub trait H264Encode: Send {
         fn encode(&mut self, frame: &RawFrame) -> Result<EncodedFrame, ScreenError>;
         fn config(&self) -> EncodeConfig;
     }
   Make the existing openh264 `H264Encoder` implement it (keep it as the SOFTWARE backend). The
   `EncodedFrame { annexb, keyframe }` contract is the seam: ALL backends emit Annex-B
   (start-code-delimited NALs, SPS+PPS inline immediately before each IDR), so the muxer needs ZERO
   changes.
2) New module encode_vt.rs (macOS-gated, `#[cfg(target_os = "macos")]`): `VideoToolboxEncoder`
   implementing `H264Encode` via a `VTCompressionSession` (H.264):
   - Properties: RealTime = true; AllowFrameReordering = false (no B-frames → matches the P-only
     Baseline chain); ProfileLevel = Baseline AutoLevel (or ConstrainedBaseline); AverageBitRate =
     cfg.bitrate_bps; MaxKeyFrameInterval = cfg.idr_interval(); MaxKeyFrameIntervalDuration ≈ 2.0 s.
     Force a keyframe on the first frame.
   - Per frame: RawFrame (RGBA/BGRA) → CVPixelBuffer (BGRA) → VTCompressionSessionEncodeFrame →
     CMSampleBuffer. NORMALIZE the output to Annex-B INSIDE this encoder: read the AVCC
     length-prefixed NALs from the sample's block buffer and convert each to a 0x00000001 start-code
     NAL; on a sync sample, PREPEND the SPS + PPS (from the CMVideoFormatDescription via
     CMVideoFormatDescriptionGetH264ParameterSetAtIndex) as Annex-B so every IDR self-inits the
     decoder (mirrors openh264's ConstantId). Detect keyframe = the sample is a sync sample (the
     attachment `kCMSampleAttachmentKey_NotSync` is absent/false). VTCompressionSessionEncodeFrame
     is async via a callback — collect outputs (an mpsc/Mutex-Vec) and CompleteFrames as needed so
     `encode()` returns this frame's bytes in order.
   - Bindings: PREFER maintained crates consistent with the existing objc2 tree that
     `screencapturekit` already pulls (e.g. objc2-video-toolbox / objc2-core-media / objc2-core-video
     / objc2-core-foundation). `cargo add` REAL versions; pin per CLAUDE.md dependency policy; ensure
     `cargo deny check advisories bans sources licenses` still passes (a new dep can add a
     license/advisory — the most likely CI-only failure; catch it). Link the VideoToolbox framework.
     VideoToolbox is C (NOT Swift), so no libswiftCore rpath is needed.
   - NO openh264/VTCompressionSession type on the module's PUBLIC surface; errors flatten to
     `ScreenError::Encode`. No unwrap/expect/panic in non-test; keep `unsafe` minimal + audited.
3) `ScreenEncoder::new(width, height, cfg)` selects the backend into `Box<dyn H264Encode>`:
   - macOS: try `VideoToolboxEncoder::new(w,h,cfg)`; Ok → use it + `tracing::info!("screen encode:
     VideoToolbox HW")`; Err → fall back to `H264Encoder::new(cfg)` + `tracing::warn!("screen
     encode: software openh264 (VideoToolbox unavailable: {e})")`.
   - non-macOS: always `H264Encoder` (openh264).
   `encode_frame` is otherwise unchanged (still feeds Annex-B to the muxer).
4) FALLBACK CLAUSE: VideoToolbox is the headline. BUT if a safe, cargo-deny-passing binding cannot
   be integrated within the gate, STILL deliver the trait seam + off-thread (B) + 1080p30 (C), keep
   openh264 as the only backend, and document VideoToolbox as the immediate next step. Do NOT ship
   half-working/unsafe FFI to "land" it.

B) OFF-THREAD ENCODE PIPELINE (crates/runner)
1) Today `on_screen_tick` does capture.next_frame() + encoder.encode_frame() INLINE on the select!
   loop (blocking it; the ticker is MissedTickBehavior::Skip, so a slow encode drops frames AND
   stalls voice/timers). Move capture+encode to a dedicated std::thread per sharing channel.
2) `do_start_screen_share`: build the capture + `ScreenEncoder` and MOVE them into a spawned worker
   thread that owns them. The worker loop: pace at the target fps (Instant-based); pull the latest
   captured frame (capture.next_frame() returns the latest-or-None — backpressure is at the INPUT:
   skip raw frames if behind, NEVER drop encoded output, which would break the GOP reference chain);
   encode; send `(ChannelId, EncodedSegment)` to the runner over a `tokio::sync::mpsc::Sender`
   (clone per worker). A bounded channel (depth ~4): if full, the worker blocks briefly (natural
   backpressure onto capture). The worker exits when signaled (an `Arc<AtomicBool>` stop flag or a
   dropped control sender); on exit it drops the capture (stopping it).
3) Replace the screen `screen_ticker` arm in `select!` with a receiver arm:
     Some((channel, seg)) = self.screen_rx.recv() => state.on_screen_segment(channel, seg, &mut engine).await
   `on_screen_segment` does ONLY what must touch the engine — the SAME steps `on_screen_tick`'s
   Phase 2 did per segment: `ensure_media_ready` gate, `reserve_media_ahead` nonce reserve,
   `engine.send_media(channel, CALL_SCREEN_TRACK, &bytes, keyframe, now_ms())` + drain, and the
   local self-preview `EngineEvent::ScreenFrame { frame_seq: 0, .. }`. KEEP the `screen_diag`
   send-side trace point here. Capture+encode no longer run on the loop at all.
4) `ScreenShareIo` now holds the worker handle + stop flag (not capture/encoder directly).
   `do_stop_screen_share` / leave / end-call signal the worker to stop + join (or detach-on-drop);
   removing it from `screen_io` must reliably stop the thread. Preserve the existing "stop on
   leave/end/offline" behavior. The single `screen_rx` receiver lives in LoopState; each worker
   holds a cloned sender (dropped on stop).
5) The gate/reserve/send/engine stay on the runner thread (they are NOT Send to the worker). Only
   capture+encode are off-thread.

C) 1080p30 DEFAULT
1) `EncodeConfig::default()` → fps = 30, bitrate_bps = 4_500_000. (`idr_interval` auto = 60.)
2) `SCREEN_SHARE_FPS` 12 → 30 (the worker pace + capture target fps).
3) Capture target resolution → 1080p: capture at height 1080 (or the display's native height if
   smaller), width = display-aspect-preserved, BOTH EVEN (the encoder requires even dims). Wire this
   into the mac capture config (capture_mac) + `do_start_screen_share`. Keep the muxer timescale/fps
   consistent with 30.

== Tests (pure/deterministic, REQUIRED) ==
- encode.rs: the existing openh264 periodic-IDR-cadence test stays green (now via the trait).
- encode_vt.rs (`#[cfg(target_os = "macos")]`): a test that `VideoToolboxEncoder` encodes a
  synthetic moving RawFrame sequence and produces Annex-B whose FIRST frame is an IDR carrying
  SPS+PPS, with a periodic IDR at ≈ 2*fps and P-frames between (mirror the openh264 test). Prefer it
  to RUN on the macOS CI runner (VTCompressionSession works software-backed if no HW); if it cannot
  run headlessly, `#[ignore]` it with a clear reason but still construct + encode ONE frame to prove
  the path compiles/links.
- runner off-thread plumbing: a deterministic test using `SyntheticScreenCapture` + the software
  encoder (no devices/macOS): start the worker, assert it emits `EncodedSegment`s in order with the
  expected keyframe cadence, and that the stop signal joins the thread cleanly. Proves the pipeline
  without a display.
- mux.rs tests stay green UNCHANGED (proves VT-normalized Annex-B feeds the same muxer).

== Docs ==
- DEFERRED.md: mark #85b (off-thread encode) + the macOS hardware-encode item SHIPPED — VideoToolbox
  H.264 behind the `H264Encode` trait with openh264 fallback; per-share off-thread encode; 1080p30
  default. Note NEXT: Windows/Linux HW (Media Foundation / VAAPI) + adaptive bitrate (#84) remain.
- CLAUDE.md screen-share section: encoder is now HW-accelerated on macOS (VideoToolbox) with a
  software openh264 fallback behind a trait; encode runs OFF the runner loop on a per-share worker
  thread; default is 1080p30. The two-plane rule + the wire/keying/carrier-unchanged invariant hold.

== Standards ==
No unwrap/expect/panic in non-test code — typed errors, `?`. Two-plane separation intact (screen
names no MLS/gossip/SFrame type; raw frames in, opaque segments out). Wire/keying/carrier/track/MSE
UNCHANGED. New deps via `cargo add` (real, pinned) and `cargo deny` MUST pass. Run `cargo xtask ci`
until GREEN, then STOP — leave everything UNCOMMITTED for the orchestrator (no git).

== Final summary to print ==
Files changed; new symbols (the `H264Encode` trait, `VideoToolboxEncoder`, the worker-thread
pipeline, the `on_screen_segment` arm); whether VideoToolbox landed or fell back (+ which binding
crates + versions added); test names + the `cargo xtask ci` result; and a CRISP live-check list:
(1) the "VideoToolbox HW" log line appears on macOS; (2) CPU during a share is noticeably LOWER than
software; (3) 1080p30 looks sharp + smooth, bandwidth ~0.5 MB/s on a mostly-static screen; (4) voice
+ UI stay smooth even under heavy screen motion (off-thread win); (5) the M1 checks still hold
(mid-call joiner ≤2s, loss recovers at next IDR). Plus any conservative choice to double-check.
