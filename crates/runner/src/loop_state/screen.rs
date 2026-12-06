//! Screen share: the per-share capture/encode worker, its segment hand-off to the loop, and the start/stop signal.

use super::*;

/// Screen share: the capture backend, per-share workers and the next share's quality.
pub(crate) struct ScreenState {
    /// The injected screen-capture backend, or `None` (no screen share possible). When
    /// `Some`, [`LoopState::do_start_screen_share`] builds a [`ScreenShareIo`] and spawns the
    /// per-share encode worker; when `None` (the default) `screen_io` stays empty and behavior
    /// is unchanged.
    pub(crate) screen_backend: Option<DynScreenBackend>,
    /// Per-channel screen-share sender state for channels WE are currently sharing on
    /// (the worker-thread handle + its stop flag + generation). Inserted by
    /// [`LoopState::do_start_screen_share`], dropped (signalling the worker to stop, which stops
    /// capture) on `stop_screen_share` / `end_call` / leave. Empty without a screen backend.
    pub(crate) screen_io: BTreeMap<ChannelId, ScreenShareIo>,
    /// Sender half of the per-share worker → loop segment channel (milestone
    /// screen-hwencode). Each worker holds a CLONE; the single receiver is owned by
    /// [`run_loop`] and drained into [`LoopState::on_screen_segment`]. Bounded
    /// ([`SCREEN_SEGMENT_BUFFER`]).
    pub(crate) screen_tx: mpsc::Sender<ScreenSegmentMsg>,
    /// Monotonic counter handing each started share a unique `generation` (stamped on its
    /// segments) so late segments from a detached prior worker are dropped. See
    /// [`ScreenShareIo::generation`].
    pub(crate) screen_generation: u64,
    /// The screen-share quality (capture resolution + frame rate) applied to the NEXT share.
    /// Set via [`Command::SetScreenQuality`] (the app seeds it from settings on start + on
    /// change); read by [`LoopState::do_start_screen_share`]. Defaults to 1080p/30.
    pub(crate) screen_quality: ScreenQuality,
}

/// Per-channel SCREEN-SHARE sender state (milestone screen-hwencode): the handle to the
/// dedicated per-share ENCODE WORKER thread. Present ONLY while THIS peer is sharing its
/// screen on the channel (between [`RunnerHandle::start_screen_share`] and `stop`).
///
/// Capture + encode no longer run on the runner's `select!` loop — a slow 1080p encode would
/// stall voice/timers. Instead [`Self::do_start_screen_share`] spawns a worker that OWNS the
/// capture + [`ScreenEncoder`], paces itself at [`SCREEN_SHARE_FPS`], and sends each finished
/// [`EncodedSegment`] back over a channel; the loop's only screen work is the engine-touching
/// gate+send ([`Self::on_screen_segment`]). Dropping this struct signals the worker to stop
/// (its [`Drop`] sets `stop`); the worker then drops its capture (stopping the macOS
/// `SCStream`). Independent of [`MediaCallIo`] — screen share has no audio/decoders/mixer.
pub(crate) struct ScreenShareIo {
    /// Set to signal the worker thread to exit (on stop / end-call / leave / replace). The
    /// worker checks it each pacing iteration and on a send.
    pub(crate) stop: Arc<AtomicBool>,
    /// Monotonic per-share id. Stamped on every segment the worker emits and checked in
    /// [`Self::on_screen_segment`], so a few late segments from a DETACHED prior worker (after
    /// a stop, or a restart on the same channel) are dropped instead of mixed into the new
    /// share's stream.
    pub(crate) generation: u64,
    /// The worker join handle. Held only so it is dropped (DETACHED) on stop — we never join
    /// on the async loop (the worker may be parked in a bounded-channel send, which would
    /// deadlock a join). The `stop` flag + the receiver draining let it exit promptly.
    pub(crate) _handle: std::thread::JoinHandle<()>,
}

impl Drop for ScreenShareIo {
    fn drop(&mut self) {
        // Signal the worker to stop; it exits on its next pacing check / send and drops its
        // capture. We detach (do not join) — see the field doc.
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// One encoded screen segment shipped from a per-share encode worker back to the runner loop
/// (milestone screen-hwencode). Carries the sharing `channel` + the worker's `generation` (a
/// stale-frame guard) alongside the [`EncodedSegment`].
pub(crate) struct ScreenSegmentMsg {
    pub(crate) channel: ChannelId,
    pub(crate) generation: u64,
    /// The encoded frame, or `None` as the worker's LAST message when the capture source
    /// ended by itself (the shared window closed): the loop then stops the share.
    pub(crate) segment: Option<EncodedSegment>,
}

/// Bounded depth of the per-share worker → runner segment channel. ~4 frames of slack: deep
/// enough to ride out a brief loop hiccup, shallow enough that the worker applies natural
/// backpressure onto capture (it blocks briefly when full) rather than building latency.
pub(crate) const SCREEN_SEGMENT_BUFFER: usize = 4;

/// Run one screen-share's capture→encode loop on a dedicated thread (milestone
/// screen-hwencode). OWNS the `capture` + `encoder`; paces at `fps` (Instant-based); pulls the
/// LATEST captured frame each tick (backpressure is at the INPUT — a slow encode just skips
/// stale raw frames, it never drops an ENCODED frame, which would break the GOP reference
/// chain); and sends each finished segment over `tx` stamped with `generation`. Exits when
/// `stop` is set or the receiver is gone, dropping the capture (stopping the stream).
pub(crate) fn run_screen_worker(
    channel: ChannelId,
    generation: u64,
    mut capture: Box<dyn ScreenCapture + Send>,
    mut encoder: ScreenEncoder,
    fps: u32,
    tx: mpsc::Sender<ScreenSegmentMsg>,
    stop: Arc<AtomicBool>,
) {
    let frame_dur = Duration::from_millis(1000 / fps.max(1) as u64);
    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        if capture.ended() {
            // The shared window closed (or its display went away): no frame will come again.
            // Tell the loop so it stops the share, then exit.
            tracing::info!(?channel, "screen capture source ended");
            let _ = tx.blocking_send(ScreenSegmentMsg {
                channel: channel.clone(),
                generation,
                segment: None,
            });
            break;
        }
        // Latest-or-None: the capture is latest-wins, so we always encode the freshest frame
        // and simply skip a tick when nothing new arrived (screen unchanged / not ready).
        if let Some(frame) = capture.next_frame() {
            match encoder.encode_frame(&frame) {
                Ok(Some(segment)) => {
                    let msg = ScreenSegmentMsg {
                        channel: channel.clone(),
                        generation,
                        segment: Some(segment),
                    };
                    // Bounded send: blocks briefly if the runner is behind (natural
                    // backpressure). Err = receiver dropped (loop gone) → exit.
                    if tx.blocking_send(msg).is_err() {
                        break;
                    }
                }
                Ok(None) => {} // encoder skipped this frame (rate control)
                Err(e) => {
                    tracing::warn!(error = %e, ?channel, "screen encode failed; frame dropped")
                }
            }
        }
        // Pace to the target fps (the capture/encode time already counts toward the budget).
        if let Some(rem) = frame_dur.checked_sub(started.elapsed()) {
            std::thread::sleep(rem);
        }
    }
    tracing::debug!(?channel, "screen encode worker stopped");
    // `capture` + `encoder` drop here, stopping the capture stream.
}

/// Translate inbound SCREEN-track [`EngineEvent::MediaFrame`]s into the GUI-facing
/// [`EngineEvent::ScreenFrame`] (milestone screen-share), passing every other event
/// through unchanged. Consuming the vec by value lets the (potentially ~MB) fMP4 `payload`
/// MOVE into `ScreenFrame.data` rather than be cloned. Voice [`EngineEvent::MediaFrame`]s
/// (on [`CALL_VOICE_TRACK`]) are left as-is — they were already staged for playback by
/// [`LoopState::play_media_events`] and are forwarded as before.
pub(crate) fn map_screen_frames(events: Vec<EngineEvent>) -> Vec<EngineEvent> {
    events
        .into_iter()
        .map(|event| match event {
            EngineEvent::MediaFrame {
                channel,
                sender,
                track,
                frame_seq,
                keyframe,
                payload,
                ..
            } if track == CALL_SCREEN_TRACK => {
                // SCREEN-DIAG (temporary): inbound seq + keyframe. A JUMP in frame_seq is a
                // dropped frame; a `keyframe=true` after a jump is a drop-to-keyframe re-sync
                // (the "reset"). Pair with the send-side log to see where frames die.
                tracing::info!(
                    target: "screen_diag",
                    ?channel, frame_seq, keyframe, bytes = payload.len(),
                    "screen frame <- recv"
                );
                EngineEvent::ScreenFrame {
                    channel,
                    sender,
                    frame_seq,
                    keyframe,
                    data: payload,
                }
            }
            // SCREEN-DIAG (temporary): media-core reported a screen GAP (a frame never
            // arrived in time) — this is what triggers the drop-to-keyframe re-sync.
            EngineEvent::MediaLoss {
                ref track,
                missing_seq,
                ..
            } if *track == CALL_SCREEN_TRACK => {
                tracing::info!(target: "screen_diag", missing_seq, "screen frame LOST (gap)");
                event
            }
            other => other,
        })
        .collect()
}

impl LoopState {
    /// Start sharing our screen on `channel` (milestone screen-hwencode). Requires an active
    /// call there (the screen track is registered at [`Self::do_start_call`]) and an injected
    /// [`ScreenBackend`]. Builds the capture + a hardware-or-software [`ScreenEncoder`] sized
    /// to the capture's dimensions, then MOVES both onto a dedicated worker thread
    /// ([`run_screen_worker`]) that captures+encodes OFF the runner loop and ships segments
    /// back over [`Self::screen_tx`]; the loop's only per-frame work is the engine-touching
    /// [`Self::on_screen_segment`]. Idempotent — a re-start drops and replaces any prior
    /// share (its [`ScreenShareIo::drop`] signals the old worker to stop; its later segments
    /// are filtered by the bumped `generation`).
    pub(crate) fn do_start_screen_share<S: RunnerStore>(
        &mut self,
        engine: &Engine<S>,
        channel: ChannelId,
        source: ShareSourceId,
    ) -> Result<(), RunnerError> {
        let Some(backend) = self.screen.screen_backend.clone() else {
            tracing::warn!(
                ?channel,
                "screen share requested but no screen backend configured"
            );
            return Err(RunnerError::Screen("no screen backend configured".into()));
        };
        // Screen frames ride the call's attested media connections + registered screen
        // track, so a call must be active first.
        if !self.call.media_channels.contains(&channel) || engine.epoch(&channel).is_none() {
            return Err(RunnerError::Screen(
                "no active call on this channel; start the call first".into(),
            ));
        }
        let quality = self.screen.screen_quality;
        let capture = backend
            .capture(source, quality.max_height, quality.fps)
            .map_err(|e| {
                tracing::warn!(error = %e, ?channel, ?source, "screen capture unavailable");
                RunnerError::Screen(e)
            })?;
        let (w, h) = capture.dimensions();
        let cfg = EncodeConfig {
            fps: quality.fps,
            bitrate_bps: quality.bitrate_bps(w, h),
        };
        // Build the encoder up front so a backend/init failure is reported synchronously (and
        // the capture is dropped) rather than dying silently on the worker thread.
        let encoder = match ScreenEncoder::new(w, h, cfg) {
            Ok(encoder) => encoder,
            Err(e) => {
                tracing::warn!(error = %e, ?channel, "screen encoder init failed; not sharing");
                return Err(RunnerError::Screen(e.to_string()));
            }
        };

        let generation = self.screen.screen_generation.wrapping_add(1);
        self.screen.screen_generation = generation;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let tx = self.screen.screen_tx.clone();
        let worker_channel = channel.clone();
        let handle = std::thread::Builder::new()
            .name("harmony-screen-encode".into())
            .spawn(move || {
                run_screen_worker(
                    worker_channel,
                    generation,
                    capture,
                    encoder,
                    quality.fps,
                    tx,
                    worker_stop,
                )
            })
            .map_err(|e| RunnerError::Screen(format!("could not spawn encode worker: {e}")))?;

        // Inserting drops any prior entry → signals the old worker to stop (its later segments
        // are filtered by the new `generation`).
        self.screen.screen_io.insert(
            channel.clone(),
            ScreenShareIo {
                stop,
                generation,
                _handle: handle,
            },
        );
        tracing::info!(
            ?channel,
            width = w,
            height = h,
            fps = quality.fps,
            "screen share started (off-thread encode)"
        );
        Ok(())
    }

    /// Stop sharing our screen on `channel`: drop the [`ScreenShareIo`] (its `Drop` signals
    /// the worker to stop, which drops its capture, stopping the stream), then broadcast the
    /// stop so viewers drop our tile at once (DEFERRED.md #85a). Idempotent — a no-op (and
    /// no beat) if not sharing there.
    pub(crate) async fn do_stop_screen_share<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
    ) {
        if self.screen.screen_io.remove(&channel).is_some() {
            tracing::info!(?channel, "screen share stopped");
            self.announce_screen_share(engine, &channel, false).await;
        }
    }

    /// Broadcast a screen-share transition on `channel` over the message plane
    /// ([`Engine::send_screen_share`]; DEFERRED.md #85a) and drain the step, which also
    /// carries our own `ScreenShareChanged` for the local UI. Best-effort: a failure only
    /// means viewers fall back to the idle timeout, so it is logged, never surfaced.
    pub(crate) async fn announce_screen_share<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: &ChannelId,
        sharing: bool,
    ) {
        match engine.send_screen_share(channel, sharing, now_ms()) {
            Ok(step) => self.drain(step).await,
            Err(e) => tracing::warn!(error = %e, ?channel, sharing, "screen-share beat failed"),
        }
    }

    /// Handle one encoded screen segment delivered from a per-share worker thread (milestone
    /// screen-hwencode). This is the ONLY screen work left on the runner loop — capture +
    /// encode now run on the worker. Does exactly what the old inline tick's per-segment phase
    /// did: drop stale segments (generation guard), run the post-restart nonce-safety gate +
    /// the SFrame counter reserve-before-use, ship the bytes on [`CALL_SCREEN_TRACK`] via the
    /// same `send_media` -> `drain` path voice uses (carrying the REAL per-frame keyframe
    /// flag), and emit the local self-preview event.
    pub(crate) async fn on_screen_segment<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        msg: ScreenSegmentMsg,
    ) {
        let ScreenSegmentMsg {
            channel,
            generation,
            segment,
        } = msg;
        // Generation guard: a detached prior worker (after stop / restart on the same channel)
        // may emit a few buffered segments; drop anything not from the CURRENT share.
        if self.screen.screen_io.get(&channel).map(|io| io.generation) != Some(generation) {
            return;
        }
        // The source ended by itself (the shared window closed): stop the share as if the
        // user had pressed Stop, and tell the app why its Share button flipped back.
        let Some(segment) = segment else {
            self.do_stop_screen_share(engine, channel.clone()).await;
            self.drain_events(vec![EngineEvent::ScreenShareEnded { channel }]);
            return;
        };
        let me = engine.identity().clone();
        // Same post-restart nonce-safety gate as voice: a closed gate drops this frame.
        if !self.ensure_media_ready(engine, &channel).await {
            return;
        }
        // Reserve-before-use: persist the counter reservation ahead of this frame; a failed
        // durable write drops the frame rather than risk a nonce reuse.
        if !self.reserve_media_ahead(engine, &channel) {
            return;
        }
        // Inter-frame coding: the wire keyframe bit VARIES — true on the periodic IDR (a
        // self-contained init+media segment), false on a P-frame fragment. Receivers use it
        // for in-order, drop-to-keyframe delivery + MSE init.
        let EncodedSegment { keyframe, bytes } = segment;
        // SCREEN-DIAG (temporary): per-frame size + keyframe, to see motion spikes vs the
        // ~1 MB carrier cap and the IDR cadence. Remove once the inter-frame reliability
        // is dialed in (DEFERRED.md #80).
        tracing::info!(
            target: "screen_diag",
            ?channel, keyframe, bytes = bytes.len(),
            "screen frame -> send_media"
        );
        match engine.send_media(&channel, CALL_SCREEN_TRACK, &bytes, keyframe, now_ms()) {
            Ok(step) => {
                self.drain(step).await;
                // Local SELF-PREVIEW: render our own screen in our own tile so the sharer can
                // see what they are sharing. We do not receive our own frames over the wire, so
                // the runner emits a local `ScreenFrame` for ourselves (sender = us) — the same
                // GUI path a remote viewer uses. Moves `bytes` (no clone).
                self.drain_events(vec![EngineEvent::ScreenFrame {
                    channel: channel.clone(),
                    sender: me.clone(),
                    frame_seq: 0,
                    keyframe,
                    data: bytes,
                }]);
            }
            Err(e) => tracing::warn!(error = %e, ?channel, "screen send_media failed"),
        }
    }
}
