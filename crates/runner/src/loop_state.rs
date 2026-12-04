//! The async event loop: `LoopState` (everything the loop owns besides the engine
//! and its input streams), the `select!` driver (`run_loop`), and all the per-event
//! handlers. The runner's command surface, config, and view-models live in `lib.rs`;
//! this module is the impure machine they drive.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use harmony_core_types::{
    validate_custom_emoji, AvatarRef, CallEvent, ChannelId, Content, DeviceId, FileRef, IdentityId,
    MessageId, PresenceState, ProfileRecord, ReactionOp,
};
use harmony_engine::{
    Engine, EngineEvent, EngineStep, FileEffect, KeyExchange, OutboundMedia, ProfileEffect,
    TrackId, TrackKind,
};
use harmony_media_io::{mix_gained, OpusVoiceCodec, VoiceCodec, FRAME_MS, FRAME_SAMPLES};
use harmony_screen::{EncodeConfig, EncodedSegment, ScreenCapture, ScreenEncoder};
use harmony_transport::{
    DirectFrame, IncomingFrame, IrohTransport, MediaInbound, PeerAddr, Transport,
};

use crate::*;

/// Per-call audio I/O for ONE media-active channel.
/// Present ONLY when a [`MediaBackend`] was injected; with no backend the runner's
/// `media_io` map stays empty and no capture/playback loop runs.
///
/// One `encoder` per call (the local mic stream) and one `decoder` per remote
/// `sender` — Opus carries inter-frame state, so each direction/stream needs its own
/// codec (and `OpusVoiceCodec` is `Send` but NOT `Sync`). Decoders are created LAZILY
/// on the first [`EngineEvent::MediaFrame`] from a sender. The `source`/`sink` are the
/// injected device seam; dropping this whole struct (on `end_call` / leave) stops both.
pub(crate) struct MediaCallIo {
    /// The single local-mic encoder for this call.
    encoder: OpusVoiceCodec,
    /// Per-remote-sender decoders, created on first frame (Opus is stateful per stream).
    decoders: BTreeMap<DeviceId, OpusVoiceCodec>,
    /// Per-remote-sender decoded-PCM STAGING FIFO (milestone media-mixer). Instead of
    /// playing each decoded/concealed frame straight to the sink — which interleaves and
    /// garbles 2+ simultaneous speakers — [`LoopState::play_media_events`] pushes the
    /// frame here, and the mix pump ([`LoopState::on_mix_tick`]) pops ONE per sender each
    /// ~20 ms, saturating-sums them, and plays the single combined frame. A short bounded
    /// FIFO (drop-oldest past [`VOICE_STAGING_CAP`]) absorbs the small misalignment
    /// between media-core's per-sender release timing and the fixed mix cadence; it never
    /// blocks. A departed sender's entry is pruned on roster shrink (see
    /// [`LoopState::sync_all_media_connections`]).
    staged: BTreeMap<DeviceId, VecDeque<Vec<i16>>>,
    /// The account each remote device in [`Self::staged`] belongs to (from the
    /// engine's media events), so per-person volume and the speaking indicator,
    /// which the UI keys by account, can be applied per device stream.
    owners: BTreeMap<DeviceId, IdentityId>,
    /// The injected capture source (the mic). Polled once per 20 ms capture tick.
    source: Box<dyn AudioSource + Send>,
    /// The injected playback sink (the speaker). Fed ONE mixed frame per mix-pump tick.
    sink: Box<dyn AudioSink + Send>,
}

impl MediaCallIo {
    /// Get-or-create the per-`sender` Opus decoder (lazily, Opus being stateful per
    /// stream). `None` only if libopus construction failed (logged) — the frame is
    /// then dropped. Takes the `decoders` field directly (not `&mut self`) so the
    /// caller can borrow the disjoint `staged` field afterward.
    fn ensure_decoder<'a>(
        decoders: &'a mut BTreeMap<DeviceId, OpusVoiceCodec>,
        sender: &DeviceId,
    ) -> Option<&'a mut OpusVoiceCodec> {
        if !decoders.contains_key(sender) {
            match OpusVoiceCodec::new() {
                Ok(dec) => {
                    decoders.insert(*sender, dec);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "voice decoder init failed; frame dropped");
                    return None;
                }
            }
        }
        decoders.get_mut(sender)
    }

    /// Push one decoded/concealed frame onto `sender`'s staging FIFO, dropping the
    /// OLDEST frame first if the shallow [`VOICE_STAGING_CAP`] bound is hit (a late
    /// frame, never a block). Takes the `staged` field directly so it composes with a
    /// disjoint `decoders` borrow at the call site.
    fn push_staged(
        staged: &mut BTreeMap<DeviceId, VecDeque<Vec<i16>>>,
        sender: &DeviceId,
        frame: &[i16],
    ) {
        let fifo = staged.entry(*sender).or_default();
        if fifo.len() >= VOICE_STAGING_CAP {
            fifo.pop_front();
        }
        fifo.push_back(frame.to_vec());
    }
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
    stop: Arc<AtomicBool>,
    /// Monotonic per-share id. Stamped on every segment the worker emits and checked in
    /// [`Self::on_screen_segment`], so a few late segments from a DETACHED prior worker (after
    /// a stop, or a restart on the same channel) are dropped instead of mixed into the new
    /// share's stream.
    generation: u64,
    /// The worker join handle. Held only so it is dropped (DETACHED) on stop — we never join
    /// on the async loop (the worker may be parked in a bounded-channel send, which would
    /// deadlock a join). The `stop` flag + the receiver draining let it exit promptly.
    _handle: std::thread::JoinHandle<()>,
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
    pub(crate) segment: EncodedSegment,
}

/// Bounded depth of the per-share worker → runner segment channel. ~4 frames of slack: deep
/// enough to ride out a brief loop hiccup, shallow enough that the worker applies natural
/// backpressure onto capture (it blocks briefly when full) rather than building latency.
pub(crate) const SCREEN_SEGMENT_BUFFER: usize = 4;

/// Upper bound on the clean-quit goodbye broadcast in the shutdown path. Together
/// with [`TASKS_SHUTDOWN_TIMEOUT`] and the transport's own bounded teardown, this
/// keeps a shutdown from ever hanging on an unresponsive peer.
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(2);

/// Upper bound on aborting and reaping the detached helper tasks on shutdown.
const TASKS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Backoff delays BEFORE each retry of a key-exchange direct dial ([`LoopState::direct_send`]).
/// The first attempt fires immediately; on failure each entry is the wait before the next try,
/// so this `[1s, 2s, 4s, 8s]` schedule is FIVE attempts total (1 + 4 retries) over ≈ 15 s.
///
/// # Why retry a handshake dial at all
/// The KeyPackage/Welcome handshake is two detached direct dials (joiner→host, then host→joiner).
/// A freshly (re)joined peer can be transiently UNREACHABLE: under [`NetMode::Internet`] the
/// reply-to address carried in a [`KxEnvelope`] may be address-poor until iroh's EndpointId
/// discovery (mDNS/pkarr) + relay assignment converge for that endpoint. `connect` FUSES the
/// carried addr with discovery, so a short bounded retry lets the peer become reachable instead
/// of stranding the Welcome on a single timed-out dial — the failure mode where a host could
/// reverse-dial a joiner that was not yet discoverable and lose the convergence race. The
/// schedule is bounded so a permanently-gone peer is eventually given up on (logged once).
const DIRECT_SEND_BACKOFF: &[Duration] = &[
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
];

/// Rate-limits one fetch's progress reports (DEFERRED.md #24): the first report, the
/// final one (`received >= total`), and otherwise at most one per `interval`. Pure
/// apart from the caller-supplied `now`, so it is unit-tested deterministically.
struct ProgressThrottle {
    interval: Duration,
    last: Option<Instant>,
}

impl ProgressThrottle {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            last: None,
        }
    }

    /// Whether a report of `received` of `total` bytes at `now` should go out. Records
    /// `now` as the last report time when it returns `true`.
    fn should_report(&mut self, now: Instant, received: u64, total: u64) -> bool {
        let due = received >= total
            || self
                .last
                .is_none_or(|last| now.saturating_duration_since(last) >= self.interval);
        if due {
            self.last = Some(now);
        }
        due
    }
}

/// Fetch one file blob into the local store (DEFERRED.md #24), reporting throttled
/// progress as [`Internal::FileProgress`] and giving up when the transfer makes NO
/// progress for [`FILE_FETCH_TIMEOUT`] (a stall bound, not a total bound, so a large
/// file on a slow link still finishes). Returns the outcome to feed back to the loop.
/// Progress is sent with `try_send`: a report dropped on a full channel only costs a
/// UI tick, never the fetch.
async fn fetch_file_with_progress(
    transport: &IrohTransport,
    addr: &PeerAddr,
    file: &FileRef,
    internal: &mpsc::Sender<Internal>,
) -> Internal {
    let hash = file.hash;
    let total = file.size;
    let start = Instant::now();
    let elapsed_ms =
        |at: Instant| u64::try_from(at.duration_since(start).as_millis()).unwrap_or(u64::MAX);
    // Milliseconds since `start` of the last progress report from the transport.
    let last_progress_ms = std::sync::atomic::AtomicU64::new(0);
    let mut throttle = ProgressThrottle::new(FILE_PROGRESS_INTERVAL);
    let fetch = transport.fetch_file(addr, hash, total, |received| {
        let now = Instant::now();
        last_progress_ms.store(elapsed_ms(now), Ordering::Relaxed);
        if throttle.should_report(now, received, total) {
            let _ = internal.try_send(Internal::FileProgress {
                hash,
                received,
                total,
            });
        }
    });
    let stall_ms = u64::try_from(FILE_FETCH_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    let stalled = async {
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tick.tick().await;
            let idle =
                elapsed_ms(Instant::now()).saturating_sub(last_progress_ms.load(Ordering::Relaxed));
            if idle >= stall_ms {
                return last_progress_ms.load(Ordering::Relaxed) == 0;
            }
        }
    };
    tokio::select! {
        result = fetch => match result {
            Ok(()) => Internal::FileFetched { hash },
            Err(e) => Internal::FileFetchFailed {
                hash,
                reason: e.to_string(),
            },
        },
        never_started = stalled => Internal::FileFetchFailed {
            hash,
            reason: if never_started {
                "timed out (sender may be offline)".to_string()
            } else {
                "the download stalled".to_string()
            },
        },
    }
}

/// Run one screen-share's capture→encode loop on a dedicated thread (milestone
/// screen-hwencode). OWNS the `capture` + `encoder`; paces at `fps` (Instant-based); pulls the
/// LATEST captured frame each tick (backpressure is at the INPUT — a slow encode just skips
/// stale raw frames, it never drops an ENCODED frame, which would break the GOP reference
/// chain); and sends each finished segment over `tx` stamped with `generation`. Exits when
/// `stop` is set or the receiver is gone, dropping the capture (stopping the stream).
fn run_screen_worker(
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
        // Latest-or-None: the capture is latest-wins, so we always encode the freshest frame
        // and simply skip a tick when nothing new arrived (screen unchanged / not ready).
        if let Some(frame) = capture.next_frame() {
            match encoder.encode_frame(&frame) {
                Ok(Some(segment)) => {
                    let msg = ScreenSegmentMsg {
                        channel: channel.clone(),
                        generation,
                        segment,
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

/// Local audio self-monitor ("hear myself") state. Pulls mic
/// PCM, encodes, decodes, and plays it back LOCALLY — NO network — so a user can
/// confirm their real mic + codec + speaker work before joining a call. One
/// [`OpusVoiceCodec`] suffices (its encoder/decoder states are independent). Built
/// from the injected [`MediaBackend`]; absent when self-test is off or no backend.
/// It contends with a real call for the single device, so it is meant to be used
/// while NOT in a call (documented on [`RunnerHandle::start_self_test`]).
pub(crate) struct SelfTestIo {
    source: Box<dyn AudioSource + Send>,
    sink: Box<dyn AudioSink + Send>,
    codec: OpusVoiceCodec,
}

/// Everything the loop owns besides the engine and its input streams.
pub(crate) struct LoopState {
    pub(crate) transport: Arc<IrohTransport>,
    pub(crate) events: mpsc::Sender<EngineEvent>,
    pub(crate) internal_tx: mpsc::Sender<Internal>,
    /// Per-channel: where to send the Welcome once our add-commit finalizes (the
    /// invitee's reply address, learned from their KeyPackage envelope). At most
    /// one entry per channel — set when an add is issued, cleared when its Welcome
    /// routes — because invites are serialized one at a time (see
    /// [`Self::pending_invites`]).
    pub(crate) welcome_dest: HashMap<ChannelId, PeerAddr>,
    /// Per-channel gossip [`TopicKey`] (DEFERRED.md #105) for every channel whose
    /// overlay we are subscribed to: exactly the key handed to
    /// [`IrohTransport::join_channel`], so the key we give a newcomer in its
    /// Welcome is always the topic we are actually on. Set on create, rejoin and
    /// Welcome; cleared on leave. The durable copy lives in the store.
    pub(crate) topic_keys: HashMap<ChannelId, TopicKey>,
    /// Per-channel join step from a Welcome, held until the just-subscribed
    /// overlay gets its first neighbour (see [`Self::on_welcome`]).
    pub(crate) held_joins: HashMap<ChannelId, EngineStep>,
    /// Per-channel FIFO of join requests not yet issued. Drained one add at a time
    /// (a finalized commit frees the next), so two concurrent joiners never collide
    /// over the single per-channel Welcome route. See [`Self::pump_invites`].
    pub(crate) pending_invites: HashMap<ChannelId, VecDeque<PendingInvite>>,
    /// Per-channel: where to send the KeyPackage we are about to publish (the
    /// inviter, i.e. the first bootstrap peer of a join).
    pub(crate) keypackage_dest: HashMap<ChannelId, PeerAddr>,
    /// Per-channel: the bootstrap peers to request catch-up from point-to-point
    /// (see [`KxArtifact`]). Recorded on (re)join.
    pub(crate) catch_up_peers: HashMap<ChannelId, Vec<PeerAddr>>,
    /// The direct catch-up requests we sent, so a direct batch is applied only
    /// from a peer we asked (trust-model F1; see [`crate::catch_up`]).
    pub(crate) catch_up_asks: crate::catch_up::CatchUpAsks,
    /// Detached helper tasks (connectivity-gated catch-up waiters, direct sends).
    /// Owned here so shutdown can abort them — no leaks.
    pub(crate) tasks: JoinSet<()>,
    pub(crate) connectivity_timeout: Duration,
    pub(crate) catch_up_attempts: u32,
    pub(crate) catch_up_interval: Duration,
    pub(crate) send_ack_timeout: Duration,
    pub(crate) local_addr: PeerAddr,
    /// Where our OWN normalized avatar bytes are persisted for cross-restart
    /// re-serve (see [`Self::reserve_own_avatar`]). `None` disables the shim.
    pub(crate) avatar_dir: Option<std::path::PathBuf>,
    /// Minimum gap since last activity before the periodic sweep re-beats a channel
    /// (see [`Self::on_presence_tick`]).
    pub(crate) presence_interval: Duration,
    /// Minimum gap before the periodic sweep RE-advertises our protocol version on a
    /// channel (see [`Self::beat_channel`] / [`should_send_version`]). The version is
    /// constant for the session, so unlike presence it need not ride every heartbeat.
    pub(crate) version_interval: Duration,
    /// Per-channel wall-clock ms of the last presence beat WE sent there. Drives the
    /// periodic throttle (with [`Self::last_self_msg_ms`]) and the reply-handshake
    /// debounce.
    pub(crate) last_beat_ms: HashMap<ChannelId, u64>,
    /// Per-channel wall-clock ms of the last protocol-VERSION beat WE sent there.
    /// Throttles the periodic version re-advertisement (the version never changes
    /// mid-session, so re-sending it on every presence heartbeat is wasted app frames
    /// + MLS ratchet generations). A (re)connect re-advertises regardless.
    pub(crate) last_version_ms: HashMap<ChannelId, u64>,
    /// Per-channel wall-clock ms of the last manual-STATUS beat WE sent there. Throttles
    /// the periodic status re-advertisement on the SAME cadence as the version beat
    /// (status rarely changes): a status CHANGE broadcasts immediately via
    /// [`Self::broadcast_status`], a (re)connect re-advertises, and the quiet sweep only
    /// repeats it at [`Self::version_interval`] so a quiet channel stops doubling frames.
    pub(crate) last_status_ms: HashMap<ChannelId, u64>,
    /// Our OWN current manual presence state (Active/Away/Dnd), broadcast on each status
    /// beat. Defaults to [`PresenceState::Active`]; updated by [`Command::SetStatus`].
    pub(crate) status_state: PresenceState,
    /// Our OWN current custom status message (empty = none), broadcast alongside
    /// [`Self::status_state`]. Validated/capped before it is stored (see the
    /// `SetStatus` handler).
    pub(crate) status_custom: String,
    /// Per-channel wall-clock ms of the last chat message WE sent there. A message
    /// announces our liveness, so it defers the next periodic heartbeat.
    pub(crate) last_self_msg_ms: HashMap<ChannelId, u64>,
    /// Per-channel wall-clock ms of the last typing beat WE sent there (the throttle
    /// anchor for [`Command::Typing`]; see [`should_send_typing`]).
    pub(crate) last_typing_ms: HashMap<ChannelId, u64>,
    /// `now_ms` of the last blob GC keep-set push to the transport (throttle anchor).
    pub(crate) last_protect_refresh_ms: u64,
    /// Channels with an ACTIVE local media call (set by [`Self::do_start_call`], cleared
    /// by [`Self::do_end_call`] / leave). Drives outbound dispatch, inbound channel
    /// attribution, and which channels get media connections established.
    pub(crate) media_channels: HashSet<ChannelId>,
    /// Per-media-active-channel: the OTHER DEVICES we have dialed a media connection to
    /// (each MLS leaf is its own media peer), with the account each belongs to. Diffed
    /// against the live roster each tick (and on reconnect) so a new device is connected
    /// and a departed one is `disconnect_media`'d. Excludes this device (but includes our
    /// own other devices).
    pub(crate) media_peers: HashMap<ChannelId, BTreeMap<DeviceId, IdentityId>>,
    /// ACTIVE nonce-safety gate (DEFERRED.md): channels revived from the
    /// persisted store at STARTUP, mapped to their persisted MLS epoch. Media MUST NOT
    /// be sent on such a channel until its epoch advances past this (a fresh epoch =>
    /// fresh `base_key` => SFrame CTR=0 safe). Cleared once the epoch has advanced;
    /// populated ONLY at startup (a restart), never on reconnect.
    pub(crate) media_rekey_pending: HashMap<ChannelId, u64>,
    /// ACTIVE nonce-safety (milestone media-nonce-persist): the in-memory mirror of the
    /// DURABLE SFrame send-counter reservation, keyed by `(channel, epoch)` (one local
    /// KID per `(channel, epoch)`). Holds the last value persisted via
    /// [`Engine::save_media_counter`]; the send path refills + re-persists a fresh
    /// [`RESERVE_BLOCK`] BEFORE the live counter reaches it (reserve-before-use), so the
    /// persisted reservation is ALWAYS `>=` every counter ever used. Seeded at startup
    /// from the loaded reservation (instant call start); a fresh epoch starts a fresh
    /// reservation. An old-epoch entry is harmless and left to be overwritten.
    pub(crate) media_reserved: BTreeMap<(ChannelId, u64), u64>,
    /// The injected audio device backend, or `None` (no capture/playback loop). When
    /// `Some`, [`Self::do_start_call`] builds a [`MediaCallIo`] per call and the 20 ms
    /// capture tick + inbound-playback interception run; when `None` (the
    /// [`Runner::spawn`] default) `media_io` stays empty and behavior is unchanged.
    pub(crate) media_backend: Option<DynMediaBackend>,
    /// Per-media-active-channel audio I/O (BTree for deterministic iteration). Populated
    /// by [`Self::do_start_call`] ONLY when [`Self::media_backend`] is `Some`; an entry is
    /// dropped (stopping its capture/playback) on `end_call` / leave.
    pub(crate) media_io: BTreeMap<ChannelId, MediaCallIo>,
    /// Per-identity PLAYBACK gain (milestone call-ui), set via
    /// [`RunnerHandle::set_volume`]. GLOBAL across channels; an absent entry means unity
    /// ([`DEFAULT_VOLUME`]). Applied at the mix in [`Self::on_mix_tick`] — a purely
    /// local, listening-side preference that never touches capture, the wire, or any
    /// peer. `0.0` locally mutes that speaker; `~2.0` boosts.
    pub(crate) volumes: BTreeMap<IdentityId, f32>,
    /// Per-channel, per-sender-DEVICE debounced ACTIVE-SPEAKER state (milestone call-ui;
    /// an account is speaking while any of its devices is, see [`Self::on_mix_tick`]),
    /// driven from the PRE-gain decoded energy each [`Self::on_mix_tick`]. A flip emits
    /// [`EngineEvent::SpeakingChanged`] (never per tick). An entry is created on the
    /// first frame from a sender and pruned when their staging is dropped (roster shrink
    /// / `end_call`). Empty without an audio backend (no PCM exists to measure).
    pub(crate) speaking: BTreeMap<ChannelId, BTreeMap<DeviceId, VadState>>,
    /// Per-channel debounced SELF active-speaker state, driven from our OWN captured mic
    /// energy each [`Self::on_capture_tick`] (so the user gets feedback their mic is live).
    /// Kept SEPARATE from [`Self::speaking`] (which on_mix_tick owns for remote senders) so
    /// the two VADs never fight over our identity. A flip emits a self
    /// [`EngineEvent::SpeakingChanged`]; pruned on `end_call` / leave.
    pub(crate) self_vad: BTreeMap<ChannelId, VadState>,
    /// The local audio self-monitor ("hear myself"), or `None` when off. Built from
    /// [`Self::media_backend`]; serviced in [`Self::on_capture_tick`], bypassing the
    /// network entirely. See [`SelfTestIo`].
    pub(crate) self_test: Option<SelfTestIo>,
    /// The injected screen-capture backend, or `None` (no screen share possible). When
    /// `Some`, [`Self::do_start_screen_share`] builds a [`ScreenShareIo`] and spawns the
    /// per-share encode worker; when `None` (the default) `screen_io` stays empty and behavior
    /// is unchanged.
    pub(crate) screen_backend: Option<DynScreenBackend>,
    /// Per-channel screen-share sender state for channels WE are currently sharing on
    /// (the worker-thread handle + its stop flag + generation). Inserted by
    /// [`Self::do_start_screen_share`], dropped (signalling the worker to stop, which stops
    /// capture) on `stop_screen_share` / `end_call` / leave. Empty without a screen backend.
    pub(crate) screen_io: BTreeMap<ChannelId, ScreenShareIo>,
    /// Sender half of the per-share worker → loop segment channel (milestone
    /// screen-hwencode). Each worker holds a CLONE; the single receiver is owned by
    /// [`run_loop`] and drained into [`Self::on_screen_segment`]. Bounded
    /// ([`SCREEN_SEGMENT_BUFFER`]).
    pub(crate) screen_tx: mpsc::Sender<ScreenSegmentMsg>,
    /// Monotonic counter handing each started share a unique `generation` (stamped on its
    /// segments) so late segments from a detached prior worker are dropped. See
    /// [`ScreenShareIo::generation`].
    pub(crate) screen_generation: u64,
    /// The screen-share quality (capture resolution + frame rate) applied to the NEXT share.
    /// Set via [`Command::SetScreenQuality`] (the app seeds it from settings on start + on
    /// change); read by [`Self::do_start_screen_share`]. Defaults to 1080p/30.
    pub(crate) screen_quality: ScreenQuality,
    /// Per-media-active-channel observability counters. Inserted
    /// by [`Self::do_start_call`], dropped on `end_call` / leave, surfaced via
    /// [`RunnerHandle::call_stats`], and logged as an INFO heartbeat on [`Self::on_tick`].
    pub(crate) call_stats: BTreeMap<ChannelId, CallStats>,
    /// `now_ms` of the last call-stats heartbeat log (throttle anchor, ~2 s cadence).
    pub(crate) last_stats_log_ms: u64,
    /// `now_ms` of the last per-participant media-RTT poll (throttle anchor, ~2 s
    /// cadence). Gates [`Self::poll_media_rtt`] in [`Self::on_tick`] so the call-scoped
    /// ping refreshes roughly every [`RTT_POLL_INTERVAL_MS`] while a call is active.
    pub(crate) last_rtt_poll_ms: u64,
}

/// Real wall clock as milliseconds since the Unix epoch — the impure time source
/// fed INTO every engine call so the engine itself stays deterministic.
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// === Active-speaker detection (milestone call-ui) ===
//
// A pure, debounced voice-activity decision over the PRE-gain decoded energy of each
// remote sender's frame, run once per mix tick in `on_mix_tick`. It surfaces "who is
// talking" without flooding the UI: state flips to SPEAKING the instant energy crosses
// the threshold, and back to SILENT only after a hold window of continuous sub-threshold
// audio — so it does not flicker in the gaps between words.

/// RMS energy threshold (on the i16 sample scale, 0..32767) above which a decoded voice
/// frame counts as speech. Comfortably above the codec's near-silence floor (silence
/// round-trips to RMS < ~100) yet well below normal speech (RMS in the high hundreds to
/// thousands), so background hiss does not register but real talking does.
pub(crate) const SPEAKING_RMS_THRESHOLD: f32 = 500.0;

/// How long (ms) energy must stay below [`SPEAKING_RMS_THRESHOLD`] before a speaker is
/// declared SILENT again. ~250 ms spans the natural gaps between words/syllables, so the
/// indicator holds steady through a sentence instead of strobing. (12–13 mix ticks at the
/// 20 ms pump cadence.)
pub(crate) const SPEAKING_HOLD_MS: u64 = 250;

/// Per-sender debounced active-speaker state. `Default` is "silent, never heard loud".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VadState {
    /// Whether this sender currently counts as speaking.
    pub(crate) speaking: bool,
    /// Wall-clock ms of the last frame whose energy was at/above threshold; the anchor
    /// for the silent-hold window. `0` until the first loud frame.
    pub(crate) last_loud_ms: u64,
}

/// RMS (root-mean-square) energy of a decoded PCM frame on the i16 scale. `0.0` for an
/// empty frame. Accumulates squares in `f64` so a full 960-sample peak frame never
/// overflows (960 · 32767² ≈ 1e12, far inside f64's exact-integer range).
pub(crate) fn frame_rms(frame: &[i16]) -> f32 {
    if frame.is_empty() {
        return 0.0;
    }
    let sumsq: f64 = frame.iter().map(|&s| f64::from(s) * f64::from(s)).sum();
    (sumsq / frame.len() as f64).sqrt() as f32
}

/// Pure, debounced VAD step: given the prior `state`, this slot's frame `energy` (RMS),
/// and `now_ms`, return the next state and whether `speaking` FLIPPED. A frame at/above
/// [`SPEAKING_RMS_THRESHOLD`] flips to (or holds) speaking and refreshes the loud anchor;
/// a sub-threshold frame keeps speaking only until [`SPEAKING_HOLD_MS`] has elapsed since
/// the last loud frame, then drops to silent. Deterministic — no clock, no I/O — so it is
/// unit-tested against a synthetic energy sequence.
pub(crate) fn speaking_next(state: VadState, energy: f32, now_ms: u64) -> (VadState, bool) {
    let loud = energy >= SPEAKING_RMS_THRESHOLD;
    let mut next = state;
    if loud {
        next.last_loud_ms = now_ms;
    }
    next.speaking = if loud {
        true
    } else {
        // Hold the speaking state through brief gaps; drop it once the silence persists.
        state.speaking && now_ms.saturating_sub(next.last_loud_ms) < SPEAKING_HOLD_MS
    };
    let changed = next.speaking != state.speaking;
    (next, changed)
}

/// The startup decision for one revived channel's SFrame send counter (milestone
/// media-nonce-persist): resume instantly from a durable reservation, or fall back to
/// the post-restart epoch advance when none is restorable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MediaRestore {
    /// A durable reservation `R` survived: seed the send counter to it (it is `>=` every
    /// counter used pre-restart) and send immediately — no epoch advance.
    ResumeAt(u64),
    /// No restorable reservation: arm the conservative forced epoch advance (the
    /// [`RunnerError::MediaRekeying`] gate) before any media send.
    GateRekey,
}

/// Pure startup decision: a loaded reservation resumes the counter; its absence falls
/// back to the epoch advance. Deterministic with no I/O — the nonce-safety fallback
/// test drives it directly. A missing reservation must NEVER risk a reuse; it just
/// costs the (rare) slow path. See [`LoopState::restore_media_counters`].
pub(crate) fn media_restore_action(loaded: Option<u64>) -> MediaRestore {
    match loaded {
        Some(reserved) => MediaRestore::ResumeAt(reserved),
        None => MediaRestore::GateRekey,
    }
}

/// Pure decision for whether to (re)advertise our protocol version on a channel
/// (Compat-M3 throttle): send when `force` (a (re)connect — a newly-reached peer must
/// learn our version), when we have NEVER beaten the version there (`last_ms` is
/// `None`), or when at least `interval_ms` has elapsed since the last version beat.
/// Deterministic with no I/O — unit-tested directly. See [`LoopState::beat_channel`].
pub(crate) fn should_send_version(
    last_ms: Option<u64>,
    now_ms: u64,
    interval_ms: u64,
    force: bool,
) -> bool {
    if force {
        return true;
    }
    match last_ms {
        None => true,
        Some(last) => now_ms.saturating_sub(last) >= interval_ms,
    }
}

/// Fold per-device speaking state into per-account state: an account is speaking
/// while ANY of its devices is. Devices whose owner is unknown are skipped.
pub(crate) fn speaking_accounts(
    vad: &BTreeMap<DeviceId, VadState>,
    owners: &BTreeMap<DeviceId, IdentityId>,
) -> BTreeMap<IdentityId, bool> {
    let mut out: BTreeMap<IdentityId, bool> = BTreeMap::new();
    for (device, state) in vad {
        if let Some(owner) = owners.get(device) {
            let entry = out.entry(owner.clone()).or_insert(false);
            *entry |= state.speaking;
        }
    }
    out
}

/// Pure decision for whether a keystroke on a channel should send a typing beat:
/// yes when we have never beaten there, when at least `interval_ms` passed since the
/// last beat, or when we sent a message after it (receivers clear the indicator on
/// that message, so the next draft must announce itself again at once).
pub(crate) fn should_send_typing(
    last_typing_ms: Option<u64>,
    last_message_ms: Option<u64>,
    now_ms: u64,
    interval_ms: u64,
) -> bool {
    match last_typing_ms {
        None => true,
        Some(last) => {
            now_ms.saturating_sub(last) >= interval_ms
                || last_message_ms.is_some_and(|sent| sent >= last)
        }
    }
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

/// Sleep until `deadline`, or park forever if `None`. The media-poll branch of the
/// `select!` uses this so it fires exactly when a media-active channel next needs
/// `tick` servicing (a due voice frame / loss / GC; see
/// [`LoopState::next_media_deadline`]) and otherwise never wakes the loop.
pub(crate) async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending::<()>().await,
    }
}

/// The one tokio task. Owns the engine by value; `select!`s over every input and
/// routes each to a handler that ends in [`LoopState::drain`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_loop<S: RunnerStore>(
    mut engine: Engine<S>,
    mut state: LoopState,
    mut commands: mpsc::Receiver<Command>,
    mut inbound: mpsc::Receiver<IncomingFrame>,
    mut direct: mpsc::Receiver<DirectFrame>,
    mut media: mpsc::Receiver<MediaInbound>,
    mut internal: mpsc::Receiver<Internal>,
    mut screen_rx: mpsc::Receiver<ScreenSegmentMsg>,
    tick_interval: Duration,
) {
    let mut ticker = tokio::time::interval(tick_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Periodic presence sweep, on its own interval. The first tick fires
    // immediately (tokio's default), announcing us online on any already-active
    // channel as soon as the loop runs (e.g. channels revived after a restart).
    let mut presence_ticker = tokio::time::interval(PRESENCE_CHECK_INTERVAL);
    presence_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // The voice capture cadence: one 20 ms frame per tick (milestone
    // runner-media-loop). It runs unconditionally but [`LoopState::on_capture_tick`]
    // returns immediately when no media call has an audio backend, so a no-backend
    // runner (the app today, all existing tests) does no per-tick work.
    let mut capture_ticker = tokio::time::interval(Duration::from_millis(FRAME_MS as u64));
    capture_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // The voice MIX-PUMP cadence: one mixed playout frame per 20 ms tick (milestone
    // media-mixer). A fixed, regular clock — decoupled from media-core's irregular
    // per-sender release timing — pops one staged frame per remote sender, mixes them,
    // and plays ONE combined frame. Runs unconditionally but [`LoopState::on_mix_tick`]
    // returns immediately when no call has an audio backend (`media_io` empty), so a
    // no-backend runner pays nothing. Separate from `capture_ticker` so capture and
    // playout pace independently.
    let mut mix_ticker = tokio::time::interval(Duration::from_millis(FRAME_MS as u64));
    mix_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Screen-share capture+encode no longer runs on this loop (milestone screen-hwencode):
    // each share owns a worker thread that paces itself at SCREEN_SHARE_FPS and sends finished
    // segments over `screen_rx`. The loop's only screen work is the engine-touching
    // [`LoopState::on_screen_segment`], driven by the receiver arm below — so a slow 1080p
    // encode can never stall voice/timers, and a runner with no active share pays nothing.

    // Restore our own profile to the in-memory transport state a restart wiped:
    // re-publish the persisted record to the profile responder (so peers can pull it
    // before any edit) and re-serve its avatar bytes from disk. BEFORE serving any
    // request. Read the engine synchronously so the await holds no `&Engine` borrow.
    let own_profile = engine.own_profile().zip(engine.own_profile_answer());
    state.restore_own_profile(own_profile).await;
    // Publish the initial blob GC keep-set BEFORE the store's first GC run (one
    // interval out), so revived files/avatars are protected from the first sweep.
    state.refresh_protected_blobs(&engine);

    // ACTIVE nonce-safety (CLAUDE.md): every channel revived from the persisted store
    // resumed at a possibly-already-used MLS epoch, whose `base_key` is unchanged. The
    // DEFAULT fix is now DURABLE COUNTER RESERVE-AHEAD: resume the SFrame send counter
    // from the persisted reservation (>= every counter ever used) so media may be sent
    // INSTANTLY with no epoch advance. The forced epoch advance is kept ONLY as the
    // FALLBACK for a channel whose reservation is unrestorable (a legacy DB, or no media
    // ever sent at this epoch). See [`LoopState::restore_media_counters`].
    state.restore_media_counters(&mut engine);

    loop {
        // The earliest instant any media-active channel next needs servicing (a due
        // voice frame, a due loss, or a GC). Recomputed each iteration; `None` (no
        // call) parks the branch on `pending()`. This drives `tick` precisely from
        // `media_poll_timeout` between the coarse periodic ticks.
        let media_deadline = state.next_media_deadline(&engine);
        tokio::select! {
            command = commands.recv() => match command {
                None => break, // every handle dropped
                Some(Command::Shutdown) => break,
                Some(command) => state.on_command(&mut engine, command).await,
            },
            // `Some(..)` guard: a `None` (closed) stream simply disables this
            // branch rather than looping hot; the command channel drives exit.
            Some(frame) = inbound.recv() => state.on_inbound(&mut engine, frame).await,
            Some(blob) = direct.recv() => state.on_direct(&mut engine, blob).await,
            Some(inbound_media) = media.recv() => state.on_media_inbound(&mut engine, inbound_media).await,
            Some(work) = internal.recv() => state.on_internal(&mut engine, work).await,
            _ = ticker.tick() => state.on_tick(&mut engine).await,
            _ = presence_ticker.tick() => state.on_presence_tick(&mut engine).await,
            _ = capture_ticker.tick() => state.on_capture_tick(&mut engine).await,
            _ = mix_ticker.tick() => state.on_mix_tick(),
            // Encoded screen segments arriving from per-share worker threads (off-loop
            // capture+encode). A `None` (all senders dropped — only on shutdown) disables
            // this branch rather than looping hot.
            Some(msg) = screen_rx.recv() => state.on_screen_segment(&mut engine, msg).await,
            _ = sleep_until_opt(media_deadline) => state.on_media_tick(&mut engine).await,
        }
    }

    // Best-effort goodbye: tell every channel we are going offline BEFORE we tear
    // the transport down, so peers flip our dot immediately instead of waiting for
    // the staleness sweep.
    // BOUNDED: a gossip send queue backed up behind a stalled peer must not keep us
    // from exiting; the goodbye is only a hint (peers fall back to the staleness sweep).
    if tokio::time::timeout(GOODBYE_TIMEOUT, state.broadcast_goodbye(&mut engine))
        .await
        .is_err()
    {
        tracing::warn!(timeout = ?GOODBYE_TIMEOUT, "goodbye broadcast timed out on shutdown");
    }
    // CLEAN SHUTDOWN nonce-safety: persist the EXACT current send counter per active
    // channel so a graceful restart resumes with ZERO wasted counters (only a CRASH
    // burns the reserved tail). The exact counter is still `>=` every used value (it is
    // the next-to-emit), so it is a safe reservation.
    state.persist_media_counters_on_shutdown(&mut engine);
    // Clean teardown: abort detached helpers, then close the transport.
    // Bounded too: `JoinSet::shutdown` aborts every helper and then awaits each one,
    // so a helper parked in non-cancellable work would otherwise hold the exit. Past
    // the deadline the set is dropped, which aborts whatever is left.
    if tokio::time::timeout(TASKS_SHUTDOWN_TIMEOUT, state.tasks.shutdown())
        .await
        .is_err()
    {
        tracing::warn!(timeout = ?TASKS_SHUTDOWN_TIMEOUT, "helper tasks did not stop in time");
    }
    // The transport bounds its own teardown (router, then endpoint close).
    state.transport.shutdown().await;
}

impl LoopState {
    // === Input handlers (each ends in `drain`) ===

    async fn on_command<S: RunnerStore>(&mut self, engine: &mut Engine<S>, command: Command) {
        match command {
            Command::CreateChannel { channel, reply } => {
                let _ = reply.send(self.do_create(engine, channel).await);
            }
            Command::JoinChannel {
                channel,
                bootstrap,
                reply,
            } => {
                let _ = reply.send(self.do_join(engine, channel, bootstrap).await);
            }
            Command::LeaveChannel { channel, reply } => {
                let _ = reply.send(self.do_leave(engine, channel).await);
            }
            Command::SendText {
                channel,
                text,
                lifetime_ms,
                reply,
            } => {
                let now = now_ms();
                let result = match engine.send_text_with_lifetime(&channel, &text, lifetime_ms, now)
                {
                    Ok(step) => {
                        // A sent message announces our liveness, so it defers the
                        // next periodic heartbeat on this channel.
                        self.last_self_msg_ms.insert(channel.clone(), now);
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::SendMention {
                channel,
                text,
                mentions,
                lifetime_ms,
                reply,
            } => {
                let now = now_ms();
                let result = match engine.send_mention(&channel, &text, mentions, lifetime_ms, now)
                {
                    Ok(step) => {
                        // Like any send, an @-mention announces our liveness, so it
                        // defers the next periodic heartbeat on this channel.
                        self.last_self_msg_ms.insert(channel.clone(), now);
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::SendReaction {
                channel,
                target,
                emoji,
                op,
                reply,
            } => {
                let now = now_ms();
                let result = match engine.send_reaction(&channel, target, emoji, op, now) {
                    Ok(step) => {
                        // A reaction is a liveness signal too (it rides the chat rail
                        // like any send), so it defers the next periodic heartbeat —
                        // matching SendText / SendMention.
                        self.last_self_msg_ms.insert(channel.clone(), now);
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::SendReply {
                channel,
                reply_to,
                text,
                mentions,
                lifetime_ms,
                reply,
            } => {
                let now = now_ms();
                let result = match engine.send_reply(
                    &channel,
                    reply_to,
                    &text,
                    mentions,
                    lifetime_ms,
                    now,
                ) {
                    Ok(step) => {
                        // Like any send, a reply announces our liveness, so it
                        // defers the next periodic heartbeat on this channel —
                        // matching SendText / SendMention.
                        self.last_self_msg_ms.insert(channel.clone(), now);
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::EditMessage {
                channel,
                target,
                text,
                mentions,
                reply,
            } => {
                let result = match engine.send_edit(&channel, target, &text, mentions, now_ms()) {
                    Ok(step) => {
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::DeleteForEveryone {
                channel,
                target,
                reply,
            } => {
                let result = match engine.send_delete(&channel, target, now_ms()) {
                    Ok(step) => {
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::Typing { channel } => {
                let now = now_ms();
                if should_send_typing(
                    self.last_typing_ms.get(&channel).copied(),
                    self.last_self_msg_ms.get(&channel).copied(),
                    now,
                    crate::TYPING_BEAT_INTERVAL_MS,
                ) {
                    match engine.send_typing(&channel, now) {
                        Ok(step) => {
                            self.last_typing_ms.insert(channel, now);
                            self.drain(step).await;
                        }
                        Err(e) => tracing::debug!("typing beat failed: {e}"),
                    }
                }
            }
            Command::AddCustomEmoji {
                channel,
                name,
                file,
                reply,
            } => {
                let _ = reply.send(self.do_add_custom_emoji(engine, channel, name, file).await);
            }
            Command::RemoveCustomEmoji {
                channel,
                name,
                image,
                reply,
            } => {
                let result = match engine.send_custom_emoji(
                    &channel,
                    &name,
                    image,
                    ReactionOp::Remove,
                    now_ms(),
                ) {
                    Ok(step) => {
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::SendFile {
                channel,
                file,
                lifetime_ms,
                reply,
            } => {
                let _ = reply.send(self.do_send_file(engine, channel, file, lifetime_ms).await);
            }
            Command::FetchFile {
                channel,
                message,
                reply,
            } => {
                let _ = reply.send(self.do_fetch_file(engine, channel, message).await);
            }
            Command::FileBytes { hash, reply } => {
                let _ = reply.send(self.transport.read_blob(hash).await);
            }
            Command::HasFile { hash, reply } => {
                let _ = reply.send(self.transport.has_blob(hash).await);
            }
            Command::AddMember {
                channel,
                key_package,
                reply,
            } => {
                let result = match engine.add_member(&channel, &key_package, now_ms()) {
                    Ok(step) => {
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::RemoveMember {
                channel,
                identity,
                reply,
            } => {
                let result = match engine.remove_member(&channel, &identity, now_ms()) {
                    Ok(step) => {
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::SelfUpdate { channel, reply } => {
                let result = match engine.self_update(&channel, now_ms()) {
                    Ok(step) => {
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::StartCall { channel, reply } => {
                let _ = reply.send(self.do_start_call(engine, channel).await);
            }
            Command::EndCall { channel, reply } => {
                self.do_end_call(engine, channel).await;
                let _ = reply.send(Ok(()));
            }
            Command::SendMedia {
                channel,
                track,
                payload,
                keyframe,
                reply,
            } => {
                let result = self
                    .do_send_media(engine, channel, track, payload, keyframe)
                    .await;
                let _ = reply.send(result);
            }
            Command::StartScreenShare { channel, reply } => {
                let result = self.do_start_screen_share(engine, channel.clone());
                if result.is_ok() {
                    self.announce_screen_share(engine, &channel, true).await;
                }
                let _ = reply.send(result);
            }
            Command::StopScreenShare { channel, reply } => {
                self.do_stop_screen_share(engine, channel).await;
                let _ = reply.send(());
            }
            Command::StartSelfTest { reply } => {
                self.do_start_self_test();
                let _ = reply.send(());
            }
            Command::StopSelfTest { reply } => {
                if self.self_test.take().is_some() {
                    tracing::info!("audio self-test stopped");
                }
                let _ = reply.send(());
            }
            Command::CallStats { channel, reply } => {
                let _ = reply.send(self.call_stats.get(&channel).copied());
            }
            Command::History { channel, reply } => {
                // Filter out already-expired messages for display: the engine's
                // durable sweep is throttled, so a message past its lifetime may
                // still be in the log between sweeps — never show it.
                let now = now_ms();
                let history = engine.history(&channel).map(|msgs| {
                    msgs.into_iter()
                        .filter(|m| !m.is_expired(now))
                        .collect::<Vec<_>>()
                });
                let _ = reply.send(history.map_err(RunnerError::Engine));
            }
            Command::Epoch { channel, reply } => {
                let _ = reply.send(engine.epoch(&channel));
            }
            Command::Channels { reply } => {
                let _ = reply.send(engine.active_channels());
            }
            Command::Members { channel, reply } => {
                let _ = reply.send(engine.members(&channel));
            }
            Command::Presence { channel, reply } => {
                let _ = reply.send(engine.presence(&channel));
            }
            Command::SetTtl { ttl_ms, reply } => {
                engine.set_ttl_ms(ttl_ms);
                let _ = reply.send(());
            }
            Command::SetScreenQuality { quality, reply } => {
                // Applies to the NEXT share (the encoder/capture are built at start). A
                // local knob — no wire/engine effect.
                self.screen_quality = quality;
                let _ = reply.send(());
            }
            Command::SetVolume {
                identity,
                gain,
                reply,
            } => {
                // Local playback preference only; clamp out negatives. Unity is the
                // implicit default, so store unity as an absence to keep the map small.
                let gain = gain.max(0.0);
                if (gain - DEFAULT_VOLUME).abs() < f32::EPSILON {
                    self.volumes.remove(&identity);
                } else {
                    self.volumes.insert(identity, gain);
                }
                let _ = reply.send(());
            }
            Command::SetStatus {
                state,
                custom,
                reply,
            } => {
                // Validate the custom length up front (before storing) so an over-cap
                // value is rejected without mutating our stored status. A valid value
                // is stored and broadcast to every active channel now.
                let result = match harmony_core_types::validate_status_custom(&custom) {
                    Ok(()) => {
                        self.status_state = state;
                        self.status_custom = custom;
                        self.broadcast_status(engine).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(harmony_engine::EngineError::from(e))),
                };
                let _ = reply.send(result);
            }
            Command::SetProfile {
                display_name,
                color,
                status,
                avatar,
                reply,
            } => {
                let result = self
                    .do_set_profile(engine, display_name, color, status, avatar)
                    .await;
                let _ = reply.send(result);
            }
            Command::RefreshProfile {
                identity,
                peer,
                reply,
            } => {
                let step = engine.refresh_profile(&identity, encode_peer(&peer));
                self.drain(step).await;
                let _ = reply.send(Ok(()));
            }
            Command::ReadBlob { hash, reply } => {
                let _ = reply.send(self.transport.read_blob(hash).await);
            }
            Command::ReadBlobRange {
                hash,
                offset,
                len,
                reply,
            } => {
                // Collapse a read error to None (handler 404s), mirroring ReadBlob.
                let _ = reply.send(
                    self.transport
                        .read_blob_range(hash, offset, len)
                        .await
                        .ok()
                        .flatten(),
                );
            }
            Command::Profile { identity, reply } => {
                let _ = reply.send(engine.profile(&identity));
            }
            Command::Profiles { reply } => {
                let _ = reply.send(engine.profiles());
            }
            Command::ProfileView { identity, reply } => {
                let record = engine.profile(&identity);
                let _ = reply.send(self.build_view(record).await);
            }
            Command::ProfileViews { reply } => {
                let records = engine.profiles();
                let mut views = Vec::with_capacity(records.len());
                for record in records {
                    if let Some(view) = self.build_view(Some(record)).await {
                        views.push(view);
                    }
                }
                let _ = reply.send(views);
            }
            Command::OpenPeerProfile { identity, reply } => {
                let opened = self.do_open_peer_profile(engine, identity).await;
                let _ = reply.send(opened);
            }
            Command::Resend {
                channel,
                message,
                reply,
            } => {
                let _ = reply.send(self.do_resend(engine, channel, message).await);
            }
            Command::Delete {
                channel,
                message,
                reply,
            } => {
                let _ = reply.send(self.do_delete(engine, channel, message).await);
            }
            Command::CertifyDevice {
                device_key,
                label,
                reply,
            } => {
                let _ = reply.send(self.do_certify_device(engine, device_key, &label).await);
            }
            Command::RevokeDevice { device_key, reply } => {
                let result = match engine.revoke_device(device_key, now_ms()) {
                    Ok(step) => {
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::Devices { reply } => {
                let keystore = engine.keystore();
                let _ = reply.send(crate::OwnDevices {
                    this_device: keystore.device_key(),
                    holds_root: keystore.holds_root(),
                    devices: keystore.account().live_devices(),
                });
            }
            // Exit is handled by the select loop; never dispatched here.
            Command::Shutdown => {}
        }
    }

    async fn on_inbound<S: RunnerStore>(&mut self, engine: &mut Engine<S>, frame: IncomingFrame) {
        // The transport sender is an untrusted endpoint id, never the author; the
        // engine ignores this hint (authorship comes from MLS). We pass it
        // through unchanged so the contract is explicit.
        let hint = IdentityId(frame.sender);
        match engine.handle_inbound(&frame.channel, &hint, &frame.bytes, now_ms()) {
            Ok(step) => {
                // An in-channel profile announce caches the avatar ref but does not
                // fetch bytes; pull them now so the avatar appears without a click.
                self.auto_fetch_avatars(engine, &step);
                // A file message just arrived live: fetch its bytes from the author
                // (the sender is presumably online — exactly when to auto-pull).
                self.auto_fetch_files(engine, &step);
                // A peer that just came online (via a beat OR a fresh message) should
                // learn us back: reply with our own beat (debounced).
                self.reply_to_new_presence(engine, &step).await;
                self.drain(step).await;
            }
            Err(e) => {
                tracing::warn!(error = %e, channel = ?frame.channel, "skipped a bad inbound frame");
            }
        }
    }

    async fn on_direct<S: RunnerStore>(&mut self, engine: &mut Engine<S>, blob: DirectFrame) {
        // `blob.sender` is the QUIC-authenticated remote endpoint id (a transport
        // key, not a messaging identity); `from` inside the envelope is only what
        // the sender claims as its reply-to address.
        let envelope: KxEnvelope = match postcard::from_bytes(&blob.payload) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(error = %e, "undecodable direct envelope; skipped");
                return;
            }
        };
        let KxEnvelope { from, artifact } = envelope;
        match artifact {
            KxArtifact::KeyPackage { channel, bytes } => {
                // Remember the newcomer's address so we can re-dial it on a later
                // reconnect (this is how a founder learns its members).
                self.learn_peer(engine, &channel, from.clone());
                // A newcomer wants in. Dedup reconnects and serialize concurrent
                // invites before issuing any add (see `on_key_package`).
                self.on_key_package(engine, channel, bytes, from).await;
            }
            KxArtifact::Welcome {
                channel,
                bytes,
                topic_key,
            } => {
                self.learn_peer(engine, &channel, from);
                self.on_welcome(engine, channel, bytes, topic_key).await;
            }
            KxArtifact::CatchUpRequest { channel, frame } => {
                // Answer ONLY to the endpoint that authenticated this connection:
                // the reply-to address is self-reported, and replying to a
                // different one would let anyone aim our history batches at a
                // third party.
                if from.endpoint_pubkey != blob.sender {
                    tracing::warn!(channel = ?channel, "catch-up request whose reply-to is not its sender; dropped");
                    return;
                }
                // A (re)joining peer is pulling history from us — remember its
                // (possibly new) address so we can re-dial it later.
                self.learn_peer(engine, &channel, from.clone());
                // Send the batch STRAIGHT BACK to it (not via broadcast), so the
                // answer does not depend on the mesh. Nothing to send sends nothing.
                match engine.answer_catch_up(&channel, &frame) {
                    Ok(Some(batch)) => {
                        self.direct_send(
                            from,
                            KxArtifact::CatchUpBatch {
                                channel,
                                frame: batch,
                            },
                        );
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, channel = ?channel, "could not answer catch-up request");
                    }
                }
            }
            KxArtifact::CatchUpBatch { channel, frame } => {
                // Apply only an answer to a request we sent THIS authenticated
                // endpoint for THIS channel (trust-model F1): anyone with our
                // address can open a direct connection, and a batch's cursor
                // fields are unauthenticated.
                if !self
                    .catch_up_asks
                    .answers_ours(&channel, blob.sender, Instant::now())
                {
                    tracing::warn!(channel = ?channel, "unsolicited catch-up batch; dropped");
                    return;
                }
                if from.endpoint_pubkey != blob.sender {
                    tracing::warn!(channel = ?channel, "catch-up batch whose reply-to is not its sender; dropped");
                    return;
                }
                // The answer to our catch-up came from a member — remember it.
                self.learn_peer(engine, &channel, from.clone());
                tracing::debug!(
                    channel = ?channel,
                    bytes = frame.len(),
                    "catch-up: received batch"
                );
                match engine.apply_catch_up(&channel, &frame, now_ms()) {
                    Ok(applied) => {
                        // A replayed batch may carry profile announces; fetch their
                        // avatars too (the ref-only announce never pulls bytes).
                        self.auto_fetch_avatars(engine, &applied.step);
                        self.drain(applied.step).await;
                        // The responder has more: pull the next window from it.
                        if let Some(request) = applied.follow_up {
                            self.send_catch_up_request(&channel, from, request);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, channel = ?channel, "could not apply catch-up batch");
                    }
                }
            }
        }
    }

    /// Feed one inbound media frame from the attested carrier into the engine. The
    /// carrier already authenticated `sender` (RFC 9605 §7.2 binding via attestation),
    /// so the runner trusts it verbatim and passes it straight through — the engine's
    /// own §7.2 check then rejects a sender that is not in the channel's roster.
    ///
    /// CHANNEL ATTRIBUTION: a [`MediaInbound`] carries sender + frame but NO channel
    /// (the carrier ships opaque frames). We attribute it to the media-active channel
    /// where `sender` is a member. With a single concurrent call this is unambiguous;
    /// concurrent calls on multiple channels would need an on-wire channel tag (a
    /// transport follow-up, DEFERRED). We never guess by trial-decrypting every channel.
    async fn on_media_inbound<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        inbound: MediaInbound,
    ) {
        let MediaInbound { sender, frame, .. } = inbound;
        let channel = match self.attribute_media_channel(engine, &sender) {
            Some(channel) => channel,
            None => {
                tracing::trace!(
                    "inbound media frame from a sender with no media-active channel; dropped"
                );
                return;
            }
        };
        match engine.handle_media_inbound(&channel, sender, &frame, now_ms()) {
            Ok(step) => self.drain(step).await,
            Err(e) => {
                tracing::warn!(error = %e, channel = ?channel, "media inbound rejected");
            }
        }
    }

    /// Attribute an inbound media frame (whose `sender` the carrier authenticated) to a
    /// media-active channel: the one where `sender` is a member. Returns `None` when no
    /// media-active channel has `sender` as a member (e.g. a stray frame after we ended
    /// our call). If several match (concurrent calls — not the intended single-call
    /// mode), picks the smallest channel id deterministically and warns.
    fn attribute_media_channel<S: RunnerStore>(
        &self,
        engine: &Engine<S>,
        sender: &DeviceId,
    ) -> Option<ChannelId> {
        let matches: Vec<ChannelId> = self
            .media_channels
            .iter()
            .filter(|channel| engine.device_owner(channel, sender).is_some())
            .cloned()
            .collect();
        if matches.len() > 1 {
            tracing::warn!(
                "inbound media sender is in {} concurrent media-active channels; \
                 attributing deterministically (needs an on-wire channel tag)",
                matches.len()
            );
        }
        // Deterministic pick among matches (the single-call mode has exactly one).
        matches.into_iter().min_by(|a, b| a.0.cmp(&b.0))
    }

    async fn on_internal<S: RunnerStore>(&mut self, engine: &mut Engine<S>, work: Internal) {
        match work {
            Internal::CatchUp(channel) => match engine.request_catch_up(&channel) {
                Ok(step) => {
                    let peers = self
                        .catch_up_peers
                        .get(&channel)
                        .cloned()
                        .unwrap_or_default();
                    if peers.is_empty() {
                        // No recorded bootstrap (e.g. a founder): fall back to the
                        // broadcast path.
                        self.drain(step).await;
                    } else {
                        // Deliver the request point-to-point to each bootstrap
                        // peer; each answers directly. The request's only effect is
                        // the outbound frame(s); there are no events to surface.
                        tracing::debug!(
                            channel = ?channel,
                            peers = peers.len(),
                            "catch-up: sending request point-to-point"
                        );
                        for out in step.outbound {
                            for peer in &peers {
                                self.send_catch_up_request(
                                    &out.channel,
                                    peer.clone(),
                                    out.frame.clone(),
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, channel = ?channel, "catch-up request failed");
                }
            },
            Internal::OverlayReady(channel) => self.on_overlay_ready(channel).await,
            Internal::SendOutcome {
                channel,
                message,
                ok,
                reason,
            } => {
                let event = if ok {
                    // Reached a live overlay.
                    EngineEvent::MessageSent { channel, message }
                } else {
                    // Surfaced as failed; a resend re-encrypts from the log (the
                    // message is still there) at the current epoch.
                    tracing::debug!(channel = ?channel, "send failed to reach a live overlay");
                    EngineEvent::MessageSendFailed {
                        channel,
                        message,
                        reason: reason.unwrap_or_default(),
                    }
                };
                self.drain_events(vec![event]);
            }
            Internal::ProfilePulled { provider, bytes } => {
                match engine.on_profile_record_received(&bytes, provider) {
                    Ok(step) => self.drain(step).await,
                    Err(e) => {
                        tracing::warn!(error = %e, "could not ingest pulled profile record")
                    }
                }
            }
            Internal::AvatarFetched { hash, bytes } => {
                let step = engine.on_avatar_fetched(hash, &bytes);
                self.drain(step).await;
                // The freshly-fetched avatar is referenced (a cached profile); keep it.
                // Just this hash: a full recompute decodes the whole message log.
                self.transport.protect_blob(hash);
            }
            Internal::AvatarFetchFailed { hash, reason } => {
                let step = engine.on_avatar_fetch_failed(hash, reason);
                self.drain(step).await;
            }
            Internal::FileProgress {
                hash,
                received,
                total,
            } => {
                self.drain_events(vec![EngineEvent::FileProgress {
                    hash,
                    received,
                    total,
                }]);
            }
            Internal::FileFetched { hash } => {
                // Protect the freshly-fetched file before the next GC could sweep it.
                // Just this hash: a full recompute decodes the whole message log.
                self.transport.protect_blob(hash);
                let step = engine.on_file_fetched(hash);
                self.drain(step).await;
            }
            Internal::FileFetchFailed { hash, reason } => {
                let step = engine.on_file_fetch_failed(hash, reason);
                self.drain(step).await;
            }
            Internal::ProfileRefreshFailed { identity, reason } => {
                // Soft: the cached view stays; the GUI just shows "couldn't refresh".
                self.drain_events(vec![EngineEvent::ProfileRefreshFailed { identity, reason }]);
            }
            Internal::ConnectivityUp(channel) => {
                // We just (re)connected to this channel's overlay: announce we are
                // online right away rather than waiting for the periodic sweep, and
                // FORCE the version beat so a peer we newly reach learns our generation.
                self.beat_channel(engine, &channel, true, true).await;
                // If a call is active here, the media connection(s) may have dropped
                // with the overlay — re-dial + re-attest every current other member.
                // `connect_media` replaces a live connection, so this is safe to repeat.
                // It is TRANSPORT-only (no MLS commit), so it NEVER advances the epoch:
                // reconnect must not trigger the post-restart nonce-safety re-key (that
                // is a process-RESTART concern, DEFERRED.md).
                if self.media_channels.contains(&channel) {
                    let members: Vec<(DeviceId, IdentityId)> = engine.peer_devices(&channel);
                    self.media_connect_members(&channel, members.iter().map(|(d, _)| *d));
                    self.media_peers
                        .insert(channel.clone(), members.into_iter().collect());
                }
            }
        }
    }

    async fn on_tick<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        // Reap finished helper tasks without blocking (keeps the JoinSet small).
        while self.tasks.try_join_next().is_some() {}
        match engine.tick(now_ms()) {
            Ok(step) => self.drain(step).await,
            Err(e) => tracing::warn!(error = %e, "tick failed"),
        }
        // A finalized membership commit (above) frees the next queued add per
        // channel — issue it now so serialized joiners drain one tick at a time.
        self.pump_all_invites(engine).await;
        // Keep each active call's media connections in step with its live roster: dial
        // a newly-added member, `disconnect_media` a departed one (a membership change
        // surfaces as an event but carries no identity, so we diff the roster here).
        self.sync_all_media_connections(engine);
        // Periodically refresh the blob GC keep-set so an expired file (just swept
        // above) drops out and its bytes are reclaimed on the store's next GC.
        let now = now_ms();
        if now.saturating_sub(self.last_protect_refresh_ms) >= PROTECT_REFRESH_INTERVAL_MS {
            self.last_protect_refresh_ms = now;
            self.refresh_protected_blobs(engine);
        }
        // Call-stats heartbeat (~every 2 s while any call is active): a one-line INFO
        // per active call so the manual bring-up can watch sent/recv climb both ways.
        if !self.call_stats.is_empty()
            && now.saturating_sub(self.last_stats_log_ms) >= CALL_STATS_LOG_INTERVAL_MS
        {
            self.last_stats_log_ms = now;
            for (channel, stats) in &self.call_stats {
                tracing::info!(
                    ?channel,
                    frames_sent = stats.frames_sent,
                    frames_recv = stats.frames_recv,
                    bytes_sent = stats.bytes_sent,
                    bytes_recv = stats.bytes_recv,
                    decode_errors = stats.decode_errors,
                    "call stats"
                );
            }
        }
        // Call-ping poll (~every 2 s while any call is active): read each participant's
        // existing media-connection RTT and surface it to the call UI. No-op with no
        // active call. FREE — it reads an estimate iroh already maintains (no traffic,
        // no new protocol); message-plane-only members have no media connection, so
        // they are never pinged.
        if !self.media_channels.is_empty()
            && now.saturating_sub(self.last_rtt_poll_ms) >= RTT_POLL_INTERVAL_MS
        {
            self.last_rtt_poll_ms = now;
            self.poll_media_rtt();
        }
    }

    /// Poll the per-participant media-connection RTT for every active call and emit one
    /// [`EngineEvent::PeerRtt`] per peer we currently hold an attested connection to
    /// (milestone call-ping). CALL-SCOPED + FREE: it reads iroh's existing connection
    /// RTT estimate ([`IrohTransport::media_rtt`]) — no extra traffic, no new protocol —
    /// and a media connection exists ONLY during a call, so message-plane-only members
    /// never get a ping. A no-op when no call is active (`media_channels` empty). We emit
    /// only for peers `media_rtt` returns `Some` for (a connection still being dialed
    /// has none yet). Per-tick emission is fine — the call view re-renders cheaply and
    /// the estimate drifts each sample anyway.
    fn poll_media_rtt(&mut self) {
        let mut events: Vec<EngineEvent> = Vec::new();
        for channel in &self.media_channels {
            let Some(peers) = self.media_peers.get(channel) else {
                continue;
            };
            for (device, identity) in peers {
                if let Some(rtt) = self.transport.media_rtt(device) {
                    events.push(EngineEvent::PeerRtt {
                        channel: channel.clone(),
                        identity: identity.clone(),
                        rtt_ms: rtt.as_millis() as u32,
                    });
                }
            }
        }
        self.drain_events(events);
    }

    /// Broadcast one presence beat on `channel` and record that we announced there
    /// (so the periodic sweep and reply debounce see it). The engine emits an
    /// `origin`-less live [`Outbound`] (no send-outcome tracking); a beat that
    /// cannot reach the overlay is simply lost — fine for an ephemeral signal.
    ///
    /// `force_version` forces the protocol-version beat alongside an ONLINE presence
    /// beat: a (re)connect passes `true` (so a peer we newly reach learns our version
    /// immediately); the periodic sweep passes `false` and the version then rides at
    /// most once per [`Self::version_interval`] (the version never changes
    /// mid-session, so re-advertising it every heartbeat is wasted app frames).
    async fn beat_channel<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: &ChannelId,
        online: bool,
        force_version: bool,
    ) {
        let now = now_ms();
        match engine.send_presence(channel, online, now) {
            Ok(step) => {
                // Only an "online" beat counts as an activity timestamp; a goodbye is
                // a teardown signal.
                if online {
                    self.last_beat_ms.insert(channel.clone(), now);
                }
                self.drain(step).await;
            }
            Err(e) => tracing::warn!(error = %e, ?channel, "presence beat failed"),
        }
        // Advertise our wire-protocol version alongside an ONLINE heartbeat
        // (Compat-M3, DEFERRED.md #93): one extra skippable app frame so peers learn
        // our generation and an OLDER build can warn its user to update. Skipped on a
        // goodbye (`!online`) — we are leaving. THROTTLED on the periodic sweep
        // (`force_version == false`) to [`Self::version_interval`] so a quiet channel
        // stops doubling presence traffic; a (re)connect (`force_version == true`)
        // always re-advertises. Ephemeral like presence: never logged, never
        // relay-observed.
        if online {
            let interval = self.version_interval.as_millis() as u64;
            let last = self.last_version_ms.get(channel).copied();
            if should_send_version(last, now, interval, force_version) {
                match engine.send_version(channel, now) {
                    Ok(step) => {
                        self.last_version_ms.insert(channel.clone(), now);
                        self.drain(step).await;
                    }
                    Err(e) => tracing::warn!(error = %e, ?channel, "version beat failed"),
                }
            }
            // Re-advertise our MANUAL status on the SAME throttle as the version beat
            // (status rarely changes; an actual CHANGE broadcasts immediately via
            // `broadcast_status`). A (re)connect (`force_version`) re-advertises so a
            // newly-reached peer learns it; the quiet sweep repeats it at most once per
            // `version_interval`. Ephemeral like presence — never logged/relayed.
            let last = self.last_status_ms.get(channel).copied();
            if should_send_version(last, now, interval, force_version) {
                match engine.send_status(channel, self.status_state, &self.status_custom, now) {
                    Ok(step) => {
                        self.last_status_ms.insert(channel.clone(), now);
                        self.drain(step).await;
                    }
                    Err(e) => tracing::warn!(error = %e, ?channel, "status beat failed"),
                }
            }
        }
    }

    /// Periodic presence sweep: heartbeat each active channel we have NOT announced
    /// on (a sent message or beat) within [`Self::presence_interval`]. A channel we
    /// are actively chatting on is skipped — the messages already prove we are here.
    async fn on_presence_tick<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = now_ms();
        let gap = self.presence_interval.as_millis() as u64;
        for channel in engine.active_channels() {
            let last = self
                .last_beat_ms
                .get(&channel)
                .copied()
                .unwrap_or(0)
                .max(self.last_self_msg_ms.get(&channel).copied().unwrap_or(0));
            if now.saturating_sub(last) >= gap {
                // The periodic sweep does NOT force the version beat — it rides at most
                // once per `version_interval`, so a quiet channel stops doubling frames.
                self.beat_channel(engine, &channel, true, false).await;
            }
        }
    }

    /// Broadcast a clean-quit goodbye (offline beat) on every active channel.
    async fn broadcast_goodbye<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        for channel in engine.active_channels() {
            // A goodbye is `!online`, so no version beat rides it regardless of `force`.
            self.beat_channel(engine, &channel, false, false).await;
        }
    }

    /// Broadcast our CURRENT manual status (the just-set [`Self::status_state`] +
    /// [`Self::status_custom`]) on every active channel NOW — the immediate push when
    /// the user changes their status, distinct from the throttled re-advertise in
    /// [`Self::beat_channel`]. Records the send time so the periodic sweep does not
    /// redundantly re-send it. The custom was already validated by the `SetStatus`
    /// handler, so `send_status` should not reject it here.
    async fn broadcast_status<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = now_ms();
        for channel in engine.active_channels() {
            match engine.send_status(&channel, self.status_state, &self.status_custom, now) {
                Ok(step) => {
                    self.last_status_ms.insert(channel.clone(), now);
                    self.drain(step).await;
                }
                Err(e) => tracing::warn!(error = %e, ?channel, "status beat failed"),
            }
        }
    }

    /// The reply half of the presence handshake: for every channel where `step`
    /// reports a peer that just came ONLINE, announce ourselves back (so the
    /// newcomer learns us promptly) — debounced per channel so a burst of peers
    /// appearing at once coalesces into a single reply. A no-op if we are offline on
    /// the channel (the beat is simply lost). Engine-driven beats here are NOT bound
    /// by the periodic gap; this is what makes presence snappy on (re)connect.
    async fn reply_to_new_presence<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        step: &EngineStep,
    ) {
        let now = now_ms();
        // Distinct channels with a peer that flipped online this step.
        let mut channels: Vec<ChannelId> = Vec::new();
        for event in &step.events {
            if let EngineEvent::PresenceChanged {
                channel,
                online: true,
                ..
            } = event
            {
                if !channels.contains(channel) {
                    channels.push(channel.clone());
                }
            }
        }
        for channel in channels {
            let last = self.last_beat_ms.get(&channel).copied().unwrap_or(0);
            if now.saturating_sub(last) >= PRESENCE_REPLY_DEBOUNCE_MS {
                // A peer just came online: reply with presence AND force the version
                // beat so the newcomer (a peer we newly reach) learns our generation.
                // This is event-driven, not the quiet sweep, so it does not contribute
                // to the per-heartbeat doubling the throttle removes.
                self.beat_channel(engine, &channel, true, true).await;
            }
        }
    }

    // === Command helpers ===

    async fn do_create<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
    ) -> Result<(), RunnerError> {
        // Mint the channel's random gossip topic key (#105) and persist it BEFORE
        // the group state exists, so a crash can never revive a member without
        // its key. Creating over a channel we already hold fails in the engine
        // (`AlreadyJoined`); restore whatever key was stored so that refusal
        // cannot clobber the existing channel's topic.
        let topic_key = generate_topic_key()?;
        let prior = engine.topic_key(&channel)?;
        engine.save_topic_key(&channel, &topic_key.0)?;
        let step = match engine.create_channel(&channel) {
            Ok(step) => step,
            Err(e) => {
                let restored = match prior {
                    Some(prior) => engine.save_topic_key(&channel, &prior),
                    None => engine.delete_topic_key(&channel),
                };
                if let Err(restore) = restored {
                    tracing::warn!(error = %restore, channel = ?channel, "could not restore topic key after a failed create");
                }
                return Err(e.into());
            }
        };
        // Subscribe the overlay (we are the founder: no bootstrap peers) so we
        // can receive joiners' traffic and serve catch-up. On failure, roll the
        // just-created channel back (this also deletes its key).
        if let Err(e) = self.transport.join_channel(&channel, &topic_key, &[]).await {
            if let Err(rollback) = engine.leave_channel(&channel) {
                tracing::warn!(error = %rollback, channel = ?channel, "could not roll back a channel whose overlay failed");
            }
            return Err(e.into());
        }
        self.topic_keys.insert(channel.clone(), topic_key);
        self.watch_connection(channel.clone());
        self.drain(step).await;
        Ok(())
    }

    async fn do_join<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
        bootstrap: Vec<PeerAddr>,
    ) -> Result<(), RunnerError> {
        // Build the dial set: peers PERSISTED for this channel (members learned in
        // prior sessions) ∪ the caller's bootstrap. This is what lets a reconnect —
        // including a FOUNDER, which has no inviter — actively re-dial known members
        // and re-form the mesh, instead of waiting to be rediscovered.
        for peer in self.load_persisted_peers(engine, &channel) {
            self.remember_peer(&channel, peer);
        }
        for peer in &bootstrap {
            self.remember_peer(&channel, peer.clone());
        }
        let dial = self
            .catch_up_peers
            .get(&channel)
            .cloned()
            .unwrap_or_default();
        self.persist_peers(engine, &channel);

        // Already a member (e.g. a restart revived us): re-subscribe the overlay
        // under the channel's persisted topic key, then pull anything we missed
        // once connectivity exists. No key-package dance.
        if engine.epoch(&channel).is_some() {
            let topic_key = engine
                .topic_key(&channel)?
                .map(TopicKey)
                .ok_or_else(|| RunnerError::MissingTopicKey(channel.clone()))?;
            self.transport
                .join_channel(&channel, &topic_key, &dial)
                .await?;
            self.topic_keys.insert(channel.clone(), topic_key);
            self.watch_connection(channel.clone());
            tracing::debug!(
                channel = ?channel,
                peers = dial.len(),
                "reconnect (already a member): re-subscribed overlay, scheduling catch-up"
            );
            self.schedule_catch_up(channel);
            return Ok(());
        }

        // Fresh join: we do NOT know the channel's topic key yet — it arrives with
        // our Welcome (#105) — so the overlay is subscribed in `on_welcome`, not
        // here. Key exchange rides the direct channel and needs no overlay.
        //
        // The FIRST caller-provided bootstrap peer is our inviter.
        // Sending the KeyPackage to exactly one peer avoids several members racing
        // to add us.
        let inviter = bootstrap
            .into_iter()
            .next()
            .ok_or_else(|| RunnerError::NoInviter(channel.clone()))?;
        self.keypackage_dest.insert(channel.clone(), inviter);
        let step = engine.publish_key_package(&channel)?;
        self.drain(step).await;
        Ok(())
    }

    /// Complete a fresh join from an inviter's Welcome + the channel's gossip
    /// topic key (#105). Order is crash-safe: the key is persisted BEFORE the
    /// engine writes the group state, so a revived member always has it; a
    /// failed join deletes the key it just saved. The overlay is subscribed
    /// before the join step is drained, because that step broadcasts.
    async fn on_welcome<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
        welcome: Vec<u8>,
        topic_key: TopicKey,
    ) {
        // A Welcome for a channel we are already in is stale or bogus. Never let
        // it overwrite the topic key of a channel we hold.
        if engine.epoch(&channel).is_some() {
            tracing::warn!(channel = ?channel, "welcome for a channel we are already in; ignored");
            return;
        }
        if let Err(e) = engine.save_topic_key(&channel, &topic_key.0) {
            tracing::warn!(error = %e, channel = ?channel, "could not persist topic key; welcome not applied");
            return;
        }
        let step = match engine.join_from_welcome(&channel, &welcome, now_ms()) {
            Ok(step) => step,
            Err(e) => {
                if let Err(del) = engine.delete_topic_key(&channel) {
                    tracing::warn!(error = %del, channel = ?channel, "could not drop topic key of a failed join");
                }
                tracing::warn!(error = %e, channel = ?channel, "could not join from welcome");
                return;
            }
        };
        let dial = self
            .catch_up_peers
            .get(&channel)
            .cloned()
            .unwrap_or_default();
        if let Err(e) = self
            .transport
            .join_channel(&channel, &topic_key, &dial)
            .await
        {
            // We are a member (state persisted with its key); a restart re-subscribes.
            tracing::warn!(error = %e, channel = ?channel, "joined from welcome but could not subscribe the overlay");
        }
        self.topic_keys.insert(channel.clone(), topic_key);
        self.watch_connection(channel.clone());
        // The overlay was only subscribed just now (the key arrived with this
        // Welcome), so we have no gossip neighbour yet: anything broadcast —
        // ours or a member's — before the mesh forms is lost. HOLD the join step
        // (its `ChannelJoined` + inline catch-up) until the overlay connects or
        // `connectivity_timeout` passes, then drain it and pull history (see
        // `on_overlay_ready`). The engine is already a member and keeps
        // processing inbound frames meanwhile; `ChannelJoined` reloads history.
        self.held_joins.insert(channel.clone(), step);
        let transport = Arc::clone(&self.transport);
        let internal = self.internal_tx.clone();
        let wait = self.connectivity_timeout;
        self.tasks.spawn(async move {
            match tokio::time::timeout(wait, transport.wait_joined(&channel)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, channel = ?channel, "overlay wait failed after welcome")
                }
                Err(_) => {
                    tracing::debug!(channel = ?channel, "no overlay neighbour yet after welcome; proceeding")
                }
            }
            let _ = internal.send(Internal::OverlayReady(channel)).await;
        });
    }

    /// Release a join held by [`Self::on_welcome`] once its overlay connected (or
    /// the wait timed out): drain the held step, then pull missed history.
    pub(crate) async fn on_overlay_ready(&mut self, channel: ChannelId) {
        let Some(step) = self.held_joins.remove(&channel) else {
            return; // left meanwhile
        };
        self.drain(step).await;
        // The inline catch-up request from `join_from_welcome` rides gossip and
        // may not reach an existing member; the scheduled one delivers
        // point-to-point. Both idempotent.
        self.schedule_catch_up(channel);
    }

    /// Leave `channel`: tear down the transport overlay, drop ALL per-channel
    /// routing state we hold for it, then have the engine purge its local state
    /// (which emits [`EngineEvent::ChannelLeft`]). Transport teardown happens FIRST
    /// so no further frames for the channel arrive while the engine drops it.
    async fn do_leave<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
    ) -> Result<(), RunnerError> {
        // Stop receiving/broadcasting on the overlay.
        self.transport.leave_channel(&channel).await;
        // Tear down any active call on this channel (drop tracks, disconnect peers).
        self.do_end_call(engine, channel.clone()).await;
        self.media_rekey_pending.remove(&channel);
        // Drop the in-memory send-counter reservations for this channel (all epochs).
        // The durable rows are now irrelevant — a re-join is a fresh group/epoch.
        self.media_reserved.retain(|(c, _epoch), _| c != &channel);
        // Forget every per-channel routing entry (catch-up peers, invite routing).
        self.catch_up_peers.remove(&channel);
        self.catch_up_asks.forget_channel(&channel);
        self.topic_keys.remove(&channel);
        self.held_joins.remove(&channel);
        self.welcome_dest.remove(&channel);
        self.keypackage_dest.remove(&channel);
        self.pending_invites.remove(&channel);
        // Purge the engine's local state for the channel; emits ChannelLeft (the
        // engine also drops any messages still queued behind a pending commit).
        let step = engine.leave_channel(&channel)?;
        self.drain(step).await;
        Ok(())
    }

    /// Upload a custom emoji (DEFERRED.md #90): validate the name and image BEFORE
    /// serving anything, serve (and pin) the image as a blob, then send the
    /// [`Content::Emoji`] add carrying only its [`FileRef`]. Blob work happens here (the
    /// impure shell); the engine only ever sees the metadata.
    async fn do_add_custom_emoji<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
        name: String,
        file: RawFile,
    ) -> Result<(), RunnerError> {
        let mime = mime_for_name(&file.name);
        let size = file.bytes.len() as u64;
        // Validate name, type and size BEFORE serving, so an invalid emoji never
        // lands in the blob store. The real hash is filled in once served.
        let provisional = FileRef {
            hash: [0; 32],
            size,
            name: file.name.clone(),
            mime: mime.clone(),
        };
        harmony_core_types::validate_custom_emoji(&name, &provisional)
            .map_err(|e| RunnerError::Engine(harmony_engine::EngineError::CustomEmoji(e)))?;
        let hash = self.transport.serve_blob(file.bytes).await?;
        // Protect the just-served image before the next GC could sweep it (the
        // periodic full refresh drops it again if the send never lands).
        self.transport.protect_blob(hash);
        let image = FileRef {
            hash,
            size,
            name: file.name,
            mime,
        };
        let step = engine
            .send_custom_emoji(&channel, &name, image, ReactionOp::Add, now_ms())
            .map_err(RunnerError::Engine)?;
        self.drain(step).await;
        Ok(())
    }

    /// Serve a staged file as a (pinned, durable) blob, then send a `Content::File`
    /// message carrying only its [`FileRef`]. Blob work happens HERE (the impure
    /// shell); the engine only ever sees the metadata. The size cap is checked up
    /// front so we never serve an oversize blob.
    async fn do_send_file<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
        file: RawFile,
        lifetime_ms: Option<u64>,
    ) -> Result<(), RunnerError> {
        let size = file.bytes.len() as u64;
        if size == 0 || size > harmony_core_types::MAX_FILE_BYTES {
            return Err(RunnerError::File(format!(
                "file is {size} bytes (must be 1..={})",
                harmony_core_types::MAX_FILE_BYTES
            )));
        }
        let mime = mime_for_name(&file.name);
        // Serve (and pin) the bytes; the engine only ever sees the resulting ref.
        let hash = self.transport.serve_blob(file.bytes).await?;
        // Protect the just-served blob before the next GC could sweep it (the
        // periodic full refresh drops it again if the send never lands).
        self.transport.protect_blob(hash);
        let file_ref = FileRef {
            hash,
            size,
            name: file.name,
            mime,
        };
        let now = now_ms();
        match engine.send_file(&channel, file_ref, lifetime_ms, now) {
            Ok(step) => {
                // A sent file announces our liveness too (defers the next beat).
                self.last_self_msg_ms.insert(channel.clone(), now);
                self.drain(step).await;
                Ok(())
            }
            Err(e) => Err(RunnerError::Engine(e)),
        }
    }

    /// Click-to-fetch the bytes of the file attached to `message`: resolve a provider
    /// from the message AUTHOR's shared-channel membership (the author serves the
    /// blob), then ask the engine to emit the fetch. A no-op if the message is
    /// unknown, already held, or no provider is reachable.
    async fn do_fetch_file<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
        message: MessageId,
    ) -> Result<(), RunnerError> {
        let author = engine.message(&channel, &message)?.map(|m| m.author);
        if let Some(author) = author {
            if let Some(peer) = self.resolve_provider(engine, &author) {
                let step = engine.fetch_file_if_missing(&channel, &message, encode_peer(&peer))?;
                self.drain(step).await;
            }
        }
        Ok(())
    }

    /// Apply a profile change, normalizing + serving the avatar image first when one
    /// is supplied. Image work happens HERE (the impure shell), never the engine;
    /// the engine receives only the resulting [`AvatarRef`].
    async fn do_set_profile<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        display_name: String,
        color: String,
        status: String,
        avatar: AvatarChange,
    ) -> Result<(), RunnerError> {
        let avatar = match avatar {
            // Re-attach the current ref so a text-only edit never drops the picture.
            AvatarChange::Keep => engine.own_profile().and_then(|profile| profile.avatar),
            AvatarChange::Clear => None,
            AvatarChange::Set(image) => {
                let (bytes, mime) = normalize_avatar_image(&image)?;
                let size = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                // Serve (and pin) the normalized bytes; the engine only ever sees
                // the resulting reference — bytes never enter the engine.
                let hash = self.transport.serve_blob(bytes.clone()).await?;
                // Persist the normalized bytes keyed by their content hash, so a
                // restart can re-serve them after the in-memory blob store is wiped
                // (stopgap pending FsStore, DEFERRED.md). Best-effort: a write
                // failure is logged, never fatal.
                self.persist_own_avatar(&hash, &bytes);
                Some(AvatarRef { hash, size, mime })
            }
        };
        let step = engine.set_profile(&display_name, &color, &status, avatar, now_ms())?;
        self.drain(step).await;
        Ok(())
    }

    // === Profile view-model (the GUI boundary) ===

    /// Build the display-only [`ProfileView`] from an already-read cached `record`:
    /// its render fields plus the avatar REF if we hold its bytes locally (a
    /// metadata-only presence check — the bytes are not read here; the GUI loads
    /// them by hash through the `harmony-file` asset protocol). `None` if `record`
    /// is `None`. Nothing here re-propagates avatar bytes.
    ///
    /// Takes the OWNED record (not `&Engine`) on purpose: the loop reads the engine
    /// synchronously and hands the result here, so this `.await`s without holding a
    /// `&Engine` borrow across it (which would make the loop future non-`Send`,
    /// since `Engine` is `Send` but not `Sync`).
    async fn build_view(&mut self, record: Option<ProfileRecord>) -> Option<ProfileView> {
        let record = record?;
        let avatar = match record.avatar {
            Some(reference) => {
                self.transport
                    .has_blob(reference.hash)
                    .await
                    .then_some(AvatarImage {
                        mime: reference.mime,
                        hash: reference.hash,
                        size: reference.size,
                    })
            }
            None => None,
        };
        Some(ProfileView {
            identity: record.identity,
            display_name: record.display_name,
            status: record.status,
            color: record.color,
            avatar,
        })
    }

    /// Open a peer's profile: build its cached [`ProfileView`] for instant render,
    /// then (best-effort) fire exactly one out-of-band refresh if a provider peer is
    /// resolvable from shared-channel membership. No resolvable peer ⇒ no fetch.
    async fn do_open_peer_profile<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        identity: IdentityId,
    ) -> OpenedProfile {
        // Read the cached record synchronously, then resolve a provider (a learned
        // peer on a channel where `identity` is a member).
        let record = engine.profile(&identity);
        let refreshing = match self.resolve_provider(engine, &identity) {
            Some(peer) => {
                let hint = encode_peer(&peer);
                // Pull the latest record...
                let step = engine.refresh_profile(&identity, hint.clone());
                self.drain(step).await;
                // ...AND, independently of record freshness, fetch the avatar bytes
                // if we hold only the ref (the common case: the ref arrived via the
                // in-channel announce, which never fetches the image). Without this a
                // pull-on-click of an already-cached record is a no-op and the avatar
                // never appears.
                let step = engine.fetch_avatar_if_missing(&identity, hint);
                self.drain(step).await;
                true
            }
            None => false,
        };
        let view = self.build_view(record).await;
        OpenedProfile { view, refreshing }
    }

    /// Resolve ONE provider peer for an out-of-band profile/avatar pull for
    /// `identity`: the first peer we have learned on a channel where `identity` is a
    /// member. (The transport endpoint key is distinct from the messaging identity,
    /// so we cannot address the identity directly; the profile responder serves any
    /// cached record, and the author serves its own avatar bytes — a shared-channel
    /// peer is the best available provider.) `None` if none is known (the caller then
    /// performs no fetch). Synchronous, so it holds no `&Engine` across an await.
    fn resolve_provider<S: RunnerStore>(
        &self,
        engine: &Engine<S>,
        identity: &IdentityId,
    ) -> Option<PeerAddr> {
        let member_channels: Vec<ChannelId> = engine
            .active_channels()
            .into_iter()
            .filter(|channel| engine.is_member(channel, identity))
            .collect();
        first_learned_peer(&member_channels, &self.catch_up_peers)
    }

    /// For every peer `ProfileUpdated` in `step` (a record accepted off the wire),
    /// fetch its avatar bytes from a resolvable provider IF we hold the ref but not
    /// the image. The in-channel announce rail caches the ref WITHOUT fetching bytes
    /// (see [`Engine::fetch_avatar_if_missing`]), so this is what makes a peer's
    /// avatar appear without an explicit click. Dispatches only the resulting
    /// blob-fetch effects — no events, no recursion (the result rejoins via the
    /// internal channel and emits `AvatarUpdated`). Fetches at most once per unheld
    /// avatar (`available_avatars` gates re-announces).
    fn auto_fetch_avatars<S: RunnerStore>(&mut self, engine: &mut Engine<S>, step: &EngineStep) {
        let identities: Vec<IdentityId> = step
            .events
            .iter()
            .filter_map(|event| match event {
                EngineEvent::ProfileUpdated { identity, .. } => Some(identity.clone()),
                _ => None,
            })
            .collect();
        for identity in identities {
            if let Some(peer) = self.resolve_provider(engine, &identity) {
                let step = engine.fetch_avatar_if_missing(&identity, encode_peer(&peer));
                for effect in step.profile_io {
                    self.dispatch_profile_effect(effect);
                }
            }
        }
    }

    /// For every file message just RECEIVED LIVE in `step`, fetch its bytes from a
    /// provider resolved from the author's shared-channel membership, IF we do not
    /// already hold them. Mirrors [`Self::auto_fetch_avatars`]. Catch-up (history)
    /// files are deliberately NOT auto-fetched — the user clicks the placeholder to
    /// pull an old (possibly large) file on demand. Dispatches only the blob-fetch
    /// effects; the bytes rejoin via the internal channel and emit `FileAvailable`.
    fn auto_fetch_files<S: RunnerStore>(&mut self, engine: &mut Engine<S>, step: &EngineStep) {
        let me = engine.identity().clone();
        // The event carries the logged FileRef, so no log lookup is needed. A remote
        // peer's file, or the image of a custom emoji it added or reacted with.
        let files: Vec<(FileRef, IdentityId)> = step
            .events
            .iter()
            .filter_map(|event| match event {
                EngineEvent::MessageReceived(message) if message.author != me => {
                    // A file attachment, or a custom-emoji image (#90) from the
                    // channel's emoji set or a reaction. An emoji is fetched only if it
                    // validates (an oversize or non-image ref is never pulled).
                    let file = match &message.content {
                        Content::File(file) => Some(file),
                        Content::Emoji(change) => Some(&change.image)
                            .filter(|image| validate_custom_emoji(&change.name, image).is_ok()),
                        Content::Reaction(reaction) => reaction
                            .emoji
                            .custom()
                            .filter(|(name, image)| validate_custom_emoji(name, image).is_ok())
                            .map(|(_, image)| image),
                        _ => None,
                    };
                    file.map(|file| (file.clone(), message.author.clone()))
                }
                _ => None,
            })
            .collect();
        for (file, author) in files {
            if let Some(peer) = self.resolve_provider(engine, &author) {
                let step = engine.fetch_file_ref_if_missing(file, encode_peer(&peer));
                for effect in step.file_io {
                    self.dispatch_file_effect(effect);
                }
            }
        }
    }

    // === Own-avatar re-serve shim (stopgap pending FsStore, DEFERRED.md) ===

    /// The on-disk path our own normalized avatar bytes for `hash` are persisted at,
    /// or `None` if no `avatar_dir` is configured.
    fn own_avatar_path(&self, hash: &[u8; 32]) -> Option<std::path::PathBuf> {
        self.avatar_dir.as_ref().map(|dir| dir.join(hex32(hash)))
    }

    /// Persist our own normalized avatar bytes keyed by content hash. Best-effort:
    /// creates the directory if needed; a failure is logged, never fatal (the blob
    /// is still served this session — only a later restart would miss it).
    fn persist_own_avatar(&self, hash: &[u8; 32], bytes: &[u8]) {
        let Some(path) = self.own_avatar_path(hash) else {
            return;
        };
        if let Some(dir) = path.parent() {
            if let Err(e) = std::fs::create_dir_all(dir) {
                tracing::warn!(error = %e, "could not create avatar dir; own avatar will not survive a restart");
                return;
            }
        }
        if let Err(e) = std::fs::write(&path, bytes) {
            tracing::warn!(error = %e, "could not persist own avatar; it will not survive a restart");
        }
    }

    /// On startup, restore the in-memory transport state a restart wiped for our OWN
    /// persisted profile: re-publish the pull answer (record + account record) to
    /// the profile responder (so peers can pull it before we make any edit), then
    /// re-serve its avatar bytes from disk. Takes the OWNED record (read synchronously) so it does not hold a
    /// `&Engine` borrow across its `.await`s. A no-op if we have set no profile.
    async fn restore_own_profile(&mut self, own: Option<(ProfileRecord, Vec<u8>)>) {
        let Some((record, answer)) = own else {
            return;
        };
        self.transport
            .publish_profile_record(record.identity.0, answer);
        self.reserve_own_avatar(record.avatar).await;
    }

    /// On startup, re-serve our own avatar from disk if the (in-memory) blob store
    /// no longer holds it — so peers can still fetch it after a restart. A no-op if
    /// we have no avatar, the bytes are already served, or no `avatar_dir` is set.
    /// Typed log + skip if the file is missing or its bytes do not hash to the ref;
    /// never panics.
    ///
    /// Takes the OWNED [`AvatarRef`] (the caller reads `own_profile()` synchronously)
    /// so this does not hold a `&Engine` borrow across its `.await`s.
    async fn reserve_own_avatar(&mut self, reference: Option<AvatarRef>) {
        let Some(reference) = reference else {
            return;
        };
        if self.transport.has_blob(reference.hash).await {
            return; // already served this session
        }
        let Some(path) = self.own_avatar_path(&reference.hash) else {
            return;
        };
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) => {
                tracing::warn!(error = %e, path = %path.display(), "own avatar file missing; cannot re-serve (peers will not fetch it until next set_profile)");
                return;
            }
        };
        match self.transport.serve_blob(bytes).await {
            Ok(served) if served == reference.hash => {
                tracing::info!("re-served own avatar from disk after restart");
            }
            Ok(_) => {
                tracing::warn!(
                    "persisted own avatar bytes do not match the referenced hash; not re-served"
                );
            }
            Err(e) => tracing::warn!(error = %e, "could not re-serve own avatar"),
        }
    }

    /// Dispatch one [`ProfileEffect`]: publish our record to the responder (sync),
    /// or spawn a detached task that pulls a record / fetches an avatar over the
    /// transport and pokes the result back via the internal channel. Avatar BYTES
    /// move ONLY through [`IrohTransport::fetch_blob`] here — never the record path.
    fn dispatch_profile_effect(&mut self, effect: ProfileEffect) {
        match effect {
            ProfileEffect::PublishOwnProfileRecord { identity, answer } => {
                self.transport.publish_profile_record(identity.0, answer);
            }
            ProfileEffect::RequestProfileRecord { identity, peer } => {
                let Some(addr) = decode_peer(&peer) else {
                    tracing::warn!("undecodable peer hint for profile request; skipped");
                    return;
                };
                let transport = Arc::clone(&self.transport);
                let internal = self.internal_tx.clone();
                self.tasks.spawn(async move {
                    match transport.fetch_profile(&addr, identity.0).await {
                        Ok(Some(bytes)) => {
                            let _ = internal
                                .send(Internal::ProfilePulled {
                                    provider: peer,
                                    bytes,
                                })
                                .await;
                        }
                        Ok(None) => {
                            tracing::debug!("peer holds no record for the requested identity");
                            let _ = internal
                                .send(Internal::ProfileRefreshFailed {
                                    identity,
                                    reason: "peer holds no record".to_string(),
                                })
                                .await;
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "profile pull failed");
                            let _ = internal
                                .send(Internal::ProfileRefreshFailed {
                                    identity,
                                    reason: e.to_string(),
                                })
                                .await;
                        }
                    }
                });
            }
            ProfileEffect::FetchAvatar { provider, avatar } => {
                let Some(addr) = decode_peer(&provider) else {
                    tracing::warn!("undecodable peer hint for avatar fetch; skipped");
                    return;
                };
                let transport = Arc::clone(&self.transport);
                let internal = self.internal_tx.clone();
                self.tasks.spawn(async move {
                    let outcome = match transport.fetch_blob(&addr, avatar.hash, avatar.size).await
                    {
                        Ok(bytes) => Internal::AvatarFetched {
                            hash: avatar.hash,
                            bytes,
                        },
                        Err(e) => Internal::AvatarFetchFailed {
                            hash: avatar.hash,
                            reason: e.to_string(),
                        },
                    };
                    let _ = internal.send(outcome).await;
                });
            }
        }
    }

    /// Dispatch one [`FileEffect`] to the transport: fetch the file bytes from the
    /// provider as a detached task, feeding the verified result (or failure) back via
    /// the internal channel. Mirrors the avatar [`FileEffect::FetchFile`] path.
    fn dispatch_file_effect(&mut self, effect: FileEffect) {
        match effect {
            FileEffect::FetchFile { provider, file } => {
                let Some(addr) = decode_peer(&provider) else {
                    tracing::warn!("undecodable peer hint for file fetch; skipped");
                    return;
                };
                let transport = Arc::clone(&self.transport);
                let internal = self.internal_tx.clone();
                self.tasks.spawn(async move {
                    let outcome =
                        fetch_file_with_progress(&transport, &addr, &file, &internal).await;
                    let _ = internal.send(outcome).await;
                });
            }
        }
    }

    // === Media plane: call lifecycle, dispatch, inbound, nonce-safety ===

    /// Start a media call on `channel`: mark it media-active, register the default
    /// shared track layout (the negotiation stand-in — every peer registers the SAME
    /// layout so a sender's track kind matches receivers' expectations), force the
    /// post-restart nonce-safety epoch advance if this channel was resumed at restart,
    /// then dial + attest a media connection to every current other member. Member
    /// addresses come from the learned-peer book and are SELF-ASSERTED / liveness-only;
    /// [`IrohTransport::connect_media`] attests each, so a wrong/stale address is a
    /// benign "member unreachable for media", never a security event.
    /// [`EngineError::NotJoined`] if we are not an active member of `channel`.
    async fn do_start_call<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
    ) -> Result<(), RunnerError> {
        if engine.epoch(&channel).is_none() {
            return Err(RunnerError::Engine(harmony_engine::EngineError::NotJoined(
                channel,
            )));
        }
        self.media_channels.insert(channel.clone());
        // Register the shared call layout so frames can be both sent and received
        // (media-core's track-kind namespace is call-global).
        if let Err(e) = engine.add_local_track(&channel, CALL_VOICE_TRACK, TrackKind::Voice) {
            tracing::warn!(error = %e, ?channel, "could not register voice track");
        }
        if let Err(e) = engine.add_local_track(&channel, CALL_SCREEN_TRACK, TrackKind::Screen) {
            tracing::warn!(error = %e, ?channel, "could not register screen track");
        }
        // Force the post-restart epoch advance early (best-effort) so the send gate
        // opens before the first frame; `do_send_media` re-checks it regardless.
        let _ = self.ensure_media_ready(engine, &channel).await;
        // Dial every current other member (receiving is automatic via the transport's
        // accept loop once that member dials us).
        let members: Vec<(DeviceId, IdentityId)> = engine.peer_devices(&channel);
        self.media_connect_members(&channel, members.iter().map(|(device, _)| *device));
        // Wire the audio device loop for this call, if a backend is injected. The codec
        // is the real `OpusVoiceCodec` (deterministic, fine offline); only the DEVICE
        // (source/sink) is injected. A codec-construction failure WARNS and leaves the
        // call audio-less (never aborts the call). Cloning the `Arc` avoids holding a
        // `&self.media_backend` borrow across the `&mut self.media_io` insert.
        if let Some(backend) = self.media_backend.clone() {
            match OpusVoiceCodec::new() {
                Ok(encoder) => {
                    self.media_io.insert(
                        channel.clone(),
                        MediaCallIo {
                            encoder,
                            decoders: BTreeMap::new(),
                            staged: BTreeMap::new(),
                            owners: BTreeMap::new(),
                            source: backend.capture(),
                            sink: backend.playback(),
                        },
                    );
                }
                Err(e) => {
                    tracing::warn!(error = %e, ?channel, "voice codec init failed; call has no audio");
                }
            }
        }
        self.call_stats
            .insert(channel.clone(), CallStats::default());
        // Announce our presence in the call on the message plane (best-effort) so
        // every peer learns a call is active and who is in it (see
        // [`Self::emit_call_event`]). The local echo also updates our own indicator.
        self.emit_call_event(engine, &channel, CallEvent::Join)
            .await;
        self.media_peers
            .insert(channel, members.into_iter().collect());
        Ok(())
    }

    /// End the media call on `channel`: announce our departure on the message plane,
    /// drop its local tracks, and `disconnect_media` every peer we connected to
    /// (detached). Idempotent — a no-op if no call is active.
    async fn do_end_call<S: RunnerStore>(&mut self, engine: &mut Engine<S>, channel: ChannelId) {
        if self.media_channels.remove(&channel) {
            // Broadcast the Leave BEFORE tearing down (the channel is still joined here,
            // and on `do_leave` the MLS leave happens after this returns).
            self.emit_call_event(engine, &channel, CallEvent::Leave)
                .await;
            if let Err(e) = engine.remove_local_track(&channel, CALL_VOICE_TRACK) {
                tracing::debug!(error = %e, ?channel, "could not remove voice track");
            }
            if let Err(e) = engine.remove_local_track(&channel, CALL_SCREEN_TRACK) {
                tracing::debug!(error = %e, ?channel, "could not remove screen track");
            }
        }
        if let Some(peers) = self.media_peers.remove(&channel) {
            for device in peers.into_keys() {
                let transport = Arc::clone(&self.transport);
                self.tasks
                    .spawn(async move { transport.disconnect_media(device).await });
            }
        }
        // Drop the audio device loop (stops capture + playback for this call). No-op when
        // no backend was wired. `do_leave` reaches this via [`Self::do_end_call`].
        self.media_io.remove(&channel);
        // Stop any screen share on this channel too (its Drop stops the capture stream),
        // and tell the viewers. Still a member here (see the Leave note above).
        if self.screen_io.remove(&channel).is_some() {
            self.announce_screen_share(engine, &channel, false).await;
        }
        self.call_stats.remove(&channel);
        // Drop active-speaker tracking for the channel (no flip events needed — the UI
        // clears the channel's speaking set on end_call / leave).
        self.speaking.remove(&channel);
        self.self_vad.remove(&channel);
    }

    /// Broadcast a voice-call presence transition ([`CallEvent`]) on the message plane
    /// (best-effort). Rides the ordered, encrypted chat rail so peers — online and,
    /// via store-and-forward, offline — learn who is in the call; the app folds these
    /// into the active-call indicator + the grey "started a call" / "Call ended" lines.
    /// A send failure only costs the status line (a liveness loss), never the call.
    async fn emit_call_event<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: &ChannelId,
        kind: CallEvent,
    ) {
        match engine.send_call_event(channel, kind, now_ms()) {
            Ok(step) => self.drain(step).await,
            Err(e) => {
                tracing::warn!(error = %e, ?channel, ?kind, "could not broadcast call event")
            }
        }
    }

    /// Send one media frame: gate on the post-restart nonce-safety re-key, then ask the
    /// engine to SFrame-protect + fragment + fan it out, and dispatch the resulting
    /// `EngineStep.media` over the attested carrier. Returns
    /// [`RunnerError::MediaRekeying`] (a soft, transient refusal — nothing emitted)
    /// while the channel still needs its post-restart epoch advance.
    async fn do_send_media<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
        track: TrackId,
        payload: Vec<u8>,
        keyframe: bool,
    ) -> Result<(), RunnerError> {
        if !self.ensure_media_ready(engine, &channel).await {
            return Err(RunnerError::MediaRekeying(channel));
        }
        // Reserve-before-use: durably persist the send-counter reservation AHEAD of the
        // counter this frame will consume. A failed durable write drops the frame (a
        // soft, retryable refusal) rather than risk a nonce reuse.
        if !self.reserve_media_ahead(engine, &channel) {
            return Err(RunnerError::MediaRekeying(channel));
        }
        match engine.send_media(&channel, track, &payload, keyframe, now_ms()) {
            Ok(step) => {
                self.drain(step).await;
                Ok(())
            }
            Err(e) => Err(RunnerError::Engine(e)),
        }
    }

    /// ACTIVE nonce-safety gate (DEFERRED.md). A channel revived from a
    /// persisted store at restart resumes at an MLS epoch under which media may already
    /// have been sent; reusing that epoch's `base_key` with the fresh protector's CTR
    /// reset to 0 would repeat a `(key, nonce)` pair — catastrophic for GCM authenticity
    /// (Böck et al., WOOT 2016). So media MUST NOT be sent until the epoch advances (a
    /// fresh epoch => fresh exporter secret => fresh `base_key` => CTR 0 safe again).
    ///
    /// Returns `true` when `channel` is clear to send. For a channel still pending its
    /// post-restart advance it forces ONE `self_update` (if no commit is already in
    /// flight) and returns `false`; the caller refuses the frame and retries once the
    /// epoch moves. Only a genuine restart populates the pending set — reconnect does
    /// not (it keeps the running protector's in-memory CTR), so this never fires on
    /// `ConnectivityUp`.
    async fn ensure_media_ready<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: &ChannelId,
    ) -> bool {
        let pending_epoch = match self.media_rekey_pending.get(channel) {
            Some(epoch) => *epoch,
            // Fresh this session: the protector started at CTR=0 on a fresh epoch.
            None => return true,
        };
        match engine.epoch(channel) {
            // Epoch advanced since restart (our forced self_update, OR any foreign
            // commit) => base_key changed => CTR=0 is safe. Clear the gate.
            Some(now) if now > pending_epoch => {
                self.media_rekey_pending.remove(channel);
                true
            }
            // Still at the persisted epoch: force exactly one advance and refuse for now.
            _ => {
                if !engine.has_pending_commit(channel) {
                    match engine.self_update(channel, now_ms()) {
                        Ok(step) => self.drain(step).await,
                        Err(e) => {
                            tracing::warn!(error = %e, ?channel, "post-restart media re-key self_update failed");
                        }
                    }
                }
                false
            }
        }
    }

    /// STARTUP nonce-safety restore (milestone media-nonce-persist). For each revived
    /// channel, try to resume its SFrame send counter from the DURABLE reservation: if a
    /// reservation exists, seed the protector to it (>= every counter used pre-restart)
    /// and prime the in-memory high-water — the channel is then clear to send media
    /// INSTANTLY, with NO epoch advance. If NONE is restorable (a legacy DB, or no media
    /// ever sent at this epoch), fall back to today's behavior: mark
    /// [`Self::media_rekey_pending`] so [`Self::ensure_media_ready`] forces one epoch
    /// advance before any send. Populated ONLY here (a restart), never on reconnect.
    fn restore_media_counters<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        for channel in engine.active_channels() {
            let Some(group_epoch) = engine.epoch(&channel) else {
                continue;
            };
            // The (epoch, local_kid) the next send would protect under, and the loaded
            // durable reservation for it (if any). A missing call key OR a load error
            // both collapse to the conservative epoch-advance fallback.
            let restored = match engine.media_send_ctr(&channel) {
                Some((epoch, kid, _live)) => {
                    match engine.load_media_counter(&channel, epoch, kid.0) {
                        Ok(reserved) => reserved.map(|r| (epoch, kid, r)),
                        Err(e) => {
                            tracing::warn!(error = %e, ?channel, "media counter load failed; using epoch-advance fallback");
                            None
                        }
                    }
                }
                None => None,
            };
            match media_restore_action(restored.map(|(_, _, r)| r)) {
                MediaRestore::ResumeAt(reserved) => {
                    // Safe: `restored` is `Some` exactly when `media_restore_action`
                    // returns `ResumeAt`, so epoch+kid are present.
                    if let Some((epoch, kid, _)) = restored {
                        engine.seed_media_send_ctr(&channel, epoch, kid, reserved);
                        self.media_reserved
                            .insert((channel.clone(), epoch), reserved);
                        tracing::debug!(
                            ?channel,
                            epoch,
                            reserved,
                            "media send counter restored; instant call start"
                        );
                    }
                }
                MediaRestore::GateRekey => {
                    self.media_rekey_pending
                        .insert(channel.clone(), group_epoch);
                    tracing::debug!(
                        ?channel,
                        epoch = group_epoch,
                        "no media counter reservation; epoch-advance fallback armed"
                    );
                }
            }
        }
    }

    /// Ensure the DURABLE SFrame send-counter reservation for `channel`'s CURRENT
    /// `(epoch, local_kid)` stays strictly ahead of the live counter, refilling a full
    /// [`RESERVE_BLOCK`] and persisting it BEFORE the counter is consumed
    /// (reserve-before-use). Returns `true` when it is safe to emit the next frame.
    ///
    /// Returns `false` — the caller MUST drop the frame, never send — only when the
    /// durable write fails: emitting then could let the live counter reach the persisted
    /// reservation with no higher one on disk, the exact nonce-reuse hazard. A channel
    /// with no call keys returns `true` (nothing to reserve; the real send reports any
    /// error). Called once per frame on every media send path, BEFORE `engine.send_media`.
    fn reserve_media_ahead<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: &ChannelId,
    ) -> bool {
        let Some((epoch, kid, live)) = engine.media_send_ctr(channel) else {
            return true;
        };
        let key = (channel.clone(), epoch);
        let need_refill = match self.media_reserved.get(&key) {
            // Refill once the live counter is within the watermark of the reservation
            // (or has somehow reached/passed it — `saturating_sub` => 0 => refill).
            Some(reserved) => reserved.saturating_sub(live) <= REFILL_WATERMARK,
            // No reservation yet this (channel, epoch): must reserve before the first use.
            None => true,
        };
        if need_refill {
            let new_reserved = live.saturating_add(RESERVE_BLOCK);
            if let Err(e) = engine.save_media_counter(channel, epoch, kid.0, new_reserved) {
                tracing::warn!(error = %e, ?channel, "could not persist media counter reservation; dropping frame");
                return false;
            }
            self.media_reserved.insert(key, new_reserved);
        }
        true
    }

    /// CLEAN-SHUTDOWN nonce-safety: for each `(channel, epoch)` we RESERVED this session
    /// (an entry in [`Self::media_reserved`]), persist the EXACT current send counter so a
    /// graceful restart resumes with ZERO wasted counters (only a crash burns the reserved
    /// tail). The next-to-emit counter is still `>=` every used value, so it is a safe
    /// reservation to restore from.
    ///
    /// Channels we NEVER reserved (no media sent and no reservation restored) are
    /// deliberately left with NO reservation: we cannot prove their revived epoch's CTR 0
    /// is unused, so the next restart must conservatively fall back to the epoch advance.
    /// Writing a `0` reservation for them would wrongly promise an instant resume.
    fn persist_media_counters_on_shutdown<S: RunnerStore>(&self, engine: &mut Engine<S>) {
        // Snapshot the reserved (channel, epoch) set first (the loop borrows `engine` mut).
        let reserved: Vec<(ChannelId, u64)> = self.media_reserved.keys().cloned().collect();
        for (channel, epoch) in reserved {
            // Persist the live counter only while this reservation's epoch is still the
            // CURRENT one (so the kid matches); a superseded epoch's durable row already
            // holds a value >= everything it ever used, so leave it untouched.
            if let Some((cur_epoch, kid, live)) = engine.media_send_ctr(&channel) {
                if cur_epoch == epoch {
                    if let Err(e) = engine.save_media_counter(&channel, epoch, kid.0, live) {
                        tracing::warn!(error = %e, ?channel, "could not persist media counter on shutdown");
                    }
                }
            }
        }
    }

    /// Start sharing our screen on `channel` (milestone screen-hwencode). Requires an active
    /// call there (the screen track is registered at [`Self::do_start_call`]) and an injected
    /// [`ScreenBackend`]. Builds the capture + a hardware-or-software [`ScreenEncoder`] sized
    /// to the capture's dimensions, then MOVES both onto a dedicated worker thread
    /// ([`run_screen_worker`]) that captures+encodes OFF the runner loop and ships segments
    /// back over [`Self::screen_tx`]; the loop's only per-frame work is the engine-touching
    /// [`Self::on_screen_segment`]. Idempotent — a re-start drops and replaces any prior
    /// share (its [`ScreenShareIo::drop`] signals the old worker to stop; its later segments
    /// are filtered by the bumped `generation`).
    fn do_start_screen_share<S: RunnerStore>(
        &mut self,
        engine: &Engine<S>,
        channel: ChannelId,
    ) -> Result<(), RunnerError> {
        let Some(backend) = self.screen_backend.clone() else {
            tracing::warn!(
                ?channel,
                "screen share requested but no screen backend configured"
            );
            return Err(RunnerError::Screen("no screen backend configured".into()));
        };
        // Screen frames ride the call's attested media connections + registered screen
        // track, so a call must be active first.
        if !self.media_channels.contains(&channel) || engine.epoch(&channel).is_none() {
            return Err(RunnerError::Screen(
                "no active call on this channel; start the call first".into(),
            ));
        }
        let quality = self.screen_quality;
        let capture = backend.capture(quality.max_height, quality.fps);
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

        let generation = self.screen_generation.wrapping_add(1);
        self.screen_generation = generation;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let tx = self.screen_tx.clone();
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
        self.screen_io.insert(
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
    async fn do_stop_screen_share<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
    ) {
        if self.screen_io.remove(&channel).is_some() {
            tracing::info!(?channel, "screen share stopped");
            self.announce_screen_share(engine, &channel, false).await;
        }
    }

    /// Broadcast a screen-share transition on `channel` over the message plane
    /// ([`Engine::send_screen_share`]; DEFERRED.md #85a) and drain the step, which also
    /// carries our own `ScreenShareChanged` for the local UI. Best-effort: a failure only
    /// means viewers fall back to the idle timeout, so it is logged, never surfaced.
    async fn announce_screen_share<S: RunnerStore>(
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
    async fn on_screen_segment<S: RunnerStore>(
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
        if self.screen_io.get(&channel).map(|io| io.generation) != Some(generation) {
            return;
        }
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

    /// Establish (dial + attest) a media connection to each of `members` for `channel`.
    /// The learned-peer book holds addresses WITHOUT an identity binding (the endpoint
    /// key is distinct from the messaging identity, items 14/17), so we try every
    /// learned candidate and let [`IrohTransport::connect_media`]'s attestation accept
    /// the one that proves the expected identity and reject the rest (a benign liveness
    /// miss). Detached + fire-and-forget so a slow handshake never blocks the loop.
    fn media_connect_members(
        &mut self,
        channel: &ChannelId,
        members: impl Iterator<Item = DeviceId>,
    ) {
        let candidates = self
            .catch_up_peers
            .get(channel)
            .cloned()
            .unwrap_or_default();
        if candidates.is_empty() {
            // No learned address for this channel yet: unreachable for media until one
            // is learned (a later reconnect / direct envelope fills the book).
            return;
        }
        for member in members {
            let transport = Arc::clone(&self.transport);
            let candidates = candidates.clone();
            self.tasks.spawn(async move {
                for addr in candidates {
                    match transport.connect_media(&addr, member).await {
                        Ok(()) => return, // attested as the expected member
                        Err(e) => {
                            tracing::trace!(error = %e, "media dial candidate failed; trying next");
                        }
                    }
                }
                tracing::debug!("no reachable, attesting media address for a call device");
            });
        }
    }

    /// Reconcile each media-active channel's transport connections with its live MLS
    /// roster: dial a newly-added member, `disconnect_media` a departed one, and tear a
    /// call down entirely if the channel is no longer active (left). Called every tick —
    /// a membership change surfaces as an event that carries no identity, so the runner
    /// diffs the roster here instead. Steady state (no change) does no work.
    fn sync_all_media_connections<S: RunnerStore>(&mut self, engine: &Engine<S>) {
        let channels: Vec<ChannelId> = self.media_channels.iter().cloned().collect();
        let mut speaking_events: Vec<EngineEvent> = Vec::new();
        for channel in channels {
            // Channel no longer active (we left it): drop the call.
            if engine.epoch(&channel).is_none() {
                self.media_channels.remove(&channel);
                self.media_io.remove(&channel);
                self.screen_io.remove(&channel);
                self.call_stats.remove(&channel);
                // Drop the channel's active-speaker tracking wholesale (the UI clears
                // its own per-channel set on ChannelLeft / end_call).
                self.speaking.remove(&channel);
                self.self_vad.remove(&channel);
                if let Some(peers) = self.media_peers.remove(&channel) {
                    for device in peers.into_keys() {
                        let transport = Arc::clone(&self.transport);
                        self.tasks
                            .spawn(async move { transport.disconnect_media(device).await });
                    }
                }
                continue;
            }
            let current: BTreeMap<DeviceId, IdentityId> =
                engine.peer_devices(&channel).into_iter().collect();
            let previous = self.media_peers.get(&channel).cloned().unwrap_or_default();
            let added: Vec<DeviceId> = current
                .keys()
                .filter(|d| !previous.contains_key(*d))
                .copied()
                .collect();
            if !added.is_empty() {
                self.media_connect_members(&channel, added.into_iter());
            }
            let departed: Vec<(DeviceId, IdentityId)> = previous
                .into_iter()
                .filter(|(d, _)| !current.contains_key(d))
                .collect();
            for (device, owner) in departed {
                // A departed device stops contributing to the mix and stops leaking
                // memory: drop its decoder + staging FIFO (milestone media-mixer). Its
                // already-staged frames are discarded, not played out.
                let mut owners = BTreeMap::new();
                if let Some(io) = self.media_io.get_mut(&channel) {
                    io.decoders.remove(&device);
                    io.staged.remove(&device);
                    owners = io.owners.clone();
                    io.owners.remove(&device);
                }
                owners.entry(device).or_insert_with(|| owner.clone());
                // Drop its VAD state too; if that silences its account, flip the
                // indicator off so the UI does not leave a departed member glowing.
                if let Some(vad) = self.speaking.get_mut(&channel) {
                    let was = speaking_accounts(vad, &owners)
                        .get(&owner)
                        .copied()
                        .unwrap_or(false);
                    vad.remove(&device);
                    let now = speaking_accounts(vad, &owners)
                        .get(&owner)
                        .copied()
                        .unwrap_or(false);
                    if was && !now {
                        speaking_events.push(EngineEvent::SpeakingChanged {
                            channel: channel.clone(),
                            identity: owner.clone(),
                            speaking: false,
                        });
                    }
                }
                let transport = Arc::clone(&self.transport);
                self.tasks
                    .spawn(async move { transport.disconnect_media(device).await });
            }
            self.media_peers.insert(channel, current);
        }
        self.drain_events(speaking_events);
    }

    /// Dispatch one [`OutboundMedia`] over the attested media carrier: send the SAME
    /// opaque (already-SFrame-encrypted) frame to each recipient device as a detached,
    /// fire-and-forget task (real-time — a failed/slow send must never block the loop).
    /// A recipient with no attested connection yet
    /// ([`TransportError::NoMediaConnection`]) drops the frame (the connection is still
    /// being established; media is loss-tolerant) — logged at trace, never an error.
    fn dispatch_media(&mut self, out: OutboundMedia) {
        let OutboundMedia {
            recipients,
            datagram,
        } = out;
        for recipient in recipients {
            let transport = Arc::clone(&self.transport);
            let frame = datagram.clone();
            self.tasks.spawn(async move {
                if let Err(e) = transport.send_media_frame(recipient, frame).await {
                    tracing::trace!(error = %e, "media frame send dropped");
                }
            });
        }
    }

    /// The earliest tokio instant any media-active channel next needs `tick` servicing
    /// (a due voice frame, a due loss, or an incomplete-frame GC), or `None` if no call
    /// is active / nothing is pending. Drives the media-poll branch of the select loop
    /// so voice playout releases promptly between the coarse periodic ticks.
    fn next_media_deadline<S: RunnerStore>(
        &self,
        engine: &Engine<S>,
    ) -> Option<tokio::time::Instant> {
        let now = now_ms();
        let mut earliest: Option<u64> = None;
        for channel in &self.media_channels {
            if let Some(at) = engine.media_poll_timeout(channel) {
                earliest = Some(earliest.map_or(at, |e| e.min(at)));
            }
        }
        earliest
            .map(|at| tokio::time::Instant::now() + Duration::from_millis(at.saturating_sub(now)))
    }

    /// A media-poll deadline came due: tick the engine (releases due voice frames,
    /// declares due losses, GCs stale partials across channels) and drain the result.
    /// Identical to the periodic tick for media purposes — the deadline just fires it
    /// sooner than the coarse interval when voice playout is due.
    async fn on_media_tick<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        match engine.tick(now_ms()) {
            Ok(step) => self.drain(step).await,
            Err(e) => tracing::warn!(error = %e, "media tick failed"),
        }
    }

    /// The 20 ms voice CAPTURE tick: for each
    /// media-active channel with an audio backend, pull one mic frame, Opus-encode it,
    /// and ship it on [`CALL_VOICE_TRACK`] via the same `send_media` -> `drain` path the
    /// explicit send uses. A no-op (immediate return) when no call has an audio backend,
    /// so a no-backend runner pays nothing here.
    ///
    /// Borrow discipline: encoding only touches `media_io`, but `ensure_media_ready` /
    /// `engine.send_media` / `drain` need `&mut self`/`&mut engine` across `await`s, so
    /// we PULL + ENCODE first (releasing the `media_io` borrow), then gate + send. A
    /// frame encoded during the brief post-restart re-key window is simply dropped (the
    /// gate is closed) — voice is loss-tolerant. Voice frames are NEVER keyframes.
    async fn on_capture_tick<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        // The local self-monitor runs first and independently of any call (it bypasses
        // the network), so it works even with no media-active channel.
        self.service_self_test();
        if self.media_io.is_empty() {
            return;
        }
        // Phase 1: pull one frame per media-active channel and encode it, recording our OWN
        // mic energy per channel (for the self speaking indicator below). Only borrows
        // `media_io` (no `await`), so no engine/`self` borrow is held across a suspend. A
        // channel with no frame this tick records energy 0 so a held self-speaking state can
        // expire (muted mic yields silence => energy 0 => not speaking, no special-casing).
        let mut encoded: Vec<(ChannelId, Vec<u8>)> = Vec::new();
        let mut mic_energy: Vec<(ChannelId, f32)> = Vec::new();
        for (channel, io) in self.media_io.iter_mut() {
            let pcm = match io.source.next_frame() {
                Some(pcm) => pcm,
                None => {
                    mic_energy.push((channel.clone(), 0.0));
                    continue; // mic produced nothing this tick (silence/exhausted)
                }
            };
            mic_energy.push((channel.clone(), frame_rms(&pcm)));
            match io.encoder.encode(&pcm) {
                Ok(bytes) => encoded.push((channel.clone(), bytes)),
                Err(e) => {
                    tracing::warn!(error = %e, ?channel, "voice encode failed; frame dropped")
                }
            }
        }
        // Phase 1b: SELF active-speaker VAD over our own mic energy — gives the user feedback
        // their mic is live (a speaking ring on their OWN tile). Debounced exactly like the
        // remote VAD; a flip emits a self `SpeakingChanged`. Kept in `self_vad` (separate from
        // the remote `speaking` map) so on_mix_tick never fights it. No `media_io` borrow held.
        let me = engine.identity().clone();
        let now = now_ms();
        let mut self_speaking_events: Vec<EngineEvent> = Vec::new();
        for (channel, energy) in &mic_energy {
            let prev = self.self_vad.get(channel).copied().unwrap_or_default();
            let (next, changed) = speaking_next(prev, *energy, now);
            self.self_vad.insert(channel.clone(), next);
            if changed {
                self_speaking_events.push(EngineEvent::SpeakingChanged {
                    channel: channel.clone(),
                    identity: me.clone(),
                    speaking: next.speaking,
                });
            }
        }
        self.drain_events(self_speaking_events);
        // Phase 2: gate + send + drain. No `media_io` borrow held across these `await`s.
        for (channel, bytes) in encoded {
            // Same post-restart nonce-safety gate the explicit send uses: a closed gate
            // drops this frame (do not buffer) until the epoch advances.
            if !self.ensure_media_ready(engine, &channel).await {
                continue;
            }
            // Reserve-before-use: persist the counter reservation ahead of this frame; a
            // failed durable write drops the frame rather than risk a nonce reuse.
            if !self.reserve_media_ahead(engine, &channel) {
                continue;
            }
            let len = bytes.len() as u64;
            match engine.send_media(&channel, CALL_VOICE_TRACK, &bytes, false, now_ms()) {
                Ok(step) => {
                    if let Some(stats) = self.call_stats.get_mut(&channel) {
                        stats.frames_sent += 1;
                        stats.bytes_sent += len;
                    }
                    self.drain(step).await;
                }
                Err(e) => {
                    tracing::warn!(error = %e, ?channel, "captured voice send_media failed")
                }
            }
        }
    }

    /// Service the local audio self-monitor: pull one mic frame, encode then decode it,
    /// and play it straight back — entirely LOCAL, NO network. A no-op when self-test
    /// is off or the mic produced nothing this tick. Encode/decode errors warn + drop.
    fn service_self_test(&mut self) {
        let Some(st) = self.self_test.as_mut() else {
            return;
        };
        let Some(pcm) = st.source.next_frame() else {
            return;
        };
        let packet = match st.codec.encode(&pcm) {
            Ok(packet) => packet,
            Err(e) => {
                tracing::warn!(error = %e, "self-test encode failed");
                return;
            }
        };
        let mut out = [0i16; FRAME_SAMPLES];
        match st.codec.decode(&packet, &mut out) {
            Ok(n) => {
                if let Some(frame) = out.get(..n) {
                    st.sink.play_frame(frame);
                }
            }
            Err(e) => tracing::warn!(error = %e, "self-test decode failed"),
        }
    }

    /// Build the self-monitor from the injected backend (a fresh mic source + speaker
    /// sink + codec). A no-op (warn) if no backend is configured or the codec fails to
    /// initialize. Replaces any existing self-test (its old devices are dropped).
    fn do_start_self_test(&mut self) {
        let Some(backend) = self.media_backend.clone() else {
            tracing::warn!("audio self-test requested but no media backend is configured");
            return;
        };
        match OpusVoiceCodec::new() {
            Ok(codec) => {
                self.self_test = Some(SelfTestIo {
                    source: backend.capture(),
                    sink: backend.playback(),
                    codec,
                });
                tracing::info!("audio self-test started (hear yourself; no network)");
            }
            Err(e) => tracing::warn!(error = %e, "self-test codec init failed"),
        }
    }

    /// Decode inbound VOICE frames/losses and STAGE the resulting PCM per sender for the
    /// mix pump (milestone media-mixer). Called from [`Self::drain`] BEFORE events are
    /// forwarded; the events are still forwarded afterward (unchanged). A no-op when no
    /// call has an audio backend (`media_io` empty). Decode/conceal errors warn and drop
    /// the frame (a liveness loss, never an abort).
    ///
    /// This does NOT play to the sink directly — doing so would interleave 2+ simultaneous
    /// speakers and garble the output. Instead it pushes each decoded frame onto the
    /// sender's staging FIFO; [`Self::on_mix_tick`] pops one per sender each ~20 ms and
    /// plays a single mixed frame. (Synchronous, no `await` — no `media_io` borrow is held
    /// across a suspend point, matching the loop's borrow discipline.)
    ///
    /// - [`EngineEvent::MediaFrame`] on [`CALL_VOICE_TRACK`]: get-or-create the
    ///   per-`sender` decoder (Opus is stateful per stream), decode into an exactly
    ///   [`FRAME_SAMPLES`]-long buffer, and stage the written samples.
    /// - [`EngineEvent::MediaLoss`] on [`CALL_VOICE_TRACK`]: run Opus PLC (`conceal`) for
    ///   the gap and stage the concealed frame — but ONLY if a decoder already exists (a
    ///   loss before any frame has no stream state to conceal against, so it is a no-op).
    fn play_media_events(&mut self, events: &[EngineEvent]) {
        if self.media_io.is_empty() {
            return;
        }
        for event in events {
            match event {
                EngineEvent::MediaFrame {
                    channel,
                    sender: owner,
                    device: sender,
                    track,
                    payload,
                    ..
                } if *track == CALL_VOICE_TRACK => {
                    let io = match self.media_io.get_mut(channel) {
                        Some(io) => io,
                        None => continue,
                    };
                    io.owners.insert(*sender, owner.clone());
                    // Decode into an exactly-`FRAME_SAMPLES` buffer (libopus treats
                    // `out.len()` as the max frame size), then stage the PCM. The decoder
                    // borrow ends at `.decode(..)`, so `push_staged` can take the disjoint
                    // `io.staged` field afterward. `decoded` gates the stats update below.
                    let decoded = match MediaCallIo::ensure_decoder(&mut io.decoders, sender) {
                        Some(decoder) => {
                            let mut out = [0i16; FRAME_SAMPLES];
                            match decoder.decode(payload, &mut out) {
                                Ok(n) => {
                                    if let Some(frame) = out.get(..n) {
                                        MediaCallIo::push_staged(&mut io.staged, sender, frame);
                                    }
                                    true
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "voice decode failed; frame dropped");
                                    false
                                }
                            }
                        }
                        None => false, // decoder init failed (logged in `ensure_decoder`)
                    };
                    if let Some(stats) = self.call_stats.get_mut(channel) {
                        if decoded {
                            stats.frames_recv += 1;
                            stats.bytes_recv += payload.len() as u64;
                        } else {
                            stats.decode_errors += 1;
                        }
                    }
                }
                EngineEvent::MediaLoss {
                    channel,
                    device: sender,
                    track,
                    ..
                } if *track == CALL_VOICE_TRACK => {
                    let io = match self.media_io.get_mut(channel) {
                        Some(io) => io,
                        None => continue,
                    };
                    // A loss before any frame from this sender is a no-op (no PLC state).
                    if !io.decoders.contains_key(sender) {
                        continue;
                    }
                    let mut out = [0i16; FRAME_SAMPLES];
                    let written = match io.decoders.get_mut(sender) {
                        Some(decoder) => match decoder.conceal(&mut out) {
                            Ok(n) => Some(n),
                            Err(e) => {
                                tracing::warn!(error = %e, "voice conceal failed; loss slot dropped");
                                None
                            }
                        },
                        None => continue,
                    };
                    if let Some(n) = written {
                        if let Some(frame) = out.get(..n) {
                            MediaCallIo::push_staged(&mut io.staged, sender, frame);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// The ~20 ms voice MIX PUMP (milestone media-mixer): for each media-active call,
    /// pop ONE staged frame from every remote sender, saturating-sum them into a single
    /// frame, and play it ONCE. A sender with nothing staged this slot contributes
    /// silence (it is simply absent from the sum) — correct. When EVERY sender is silent
    /// the pump plays nothing, matching the pre-mixer behaviour (the sink is never fed a
    /// steady stream of silence frames).
    ///
    /// Driven by a dedicated, regular ticker rather than per media-tick: media-core
    /// releases frames on its own per-sender, jitter-driven cadence (`on_media_tick`),
    /// which is irregular and unaligned across senders. A fixed mix clock with the
    /// staging FIFOs absorbing the misalignment is what lets 3+ speakers combine into one
    /// coherent output. Synchronous (no `await`); reuses one stack mix buffer.
    ///
    /// Two playback-side, LOCAL features ride this pump (milestone call-ui), neither of
    /// which touches capture, the wire, or any peer:
    /// - PER-USER VOLUME: each popped frame is scaled by its sender's
    ///   [`Self::volumes`] gain via [`mix_gained`] before the saturating sum, so a
    ///   sender sounds louder/quieter (or muted at `0.0`) to THIS listener only.
    /// - ACTIVE-SPEAKER VAD: each sender's PRE-gain frame energy drives a debounced
    ///   [`speaking_next`] decision; a FLIP emits [`EngineEvent::SpeakingChanged`]. The
    ///   energy is pre-gain on purpose — "is talking" reflects reality even if you have
    ///   turned that person down to 0. A sender with nothing staged this slot ticks at
    ///   energy 0, so its hold window can expire and flip it back to silent.
    fn on_mix_tick(&mut self) {
        if self.media_io.is_empty() {
            return;
        }
        let now = now_ms();
        let mut speaking_events: Vec<EngineEvent> = Vec::new();
        for (channel, io) in self.media_io.iter_mut() {
            // Pop one frame per sender that has audio staged this slot, keyed by sender
            // (so gain + VAD can be attributed; an empty FIFO yields nothing).
            let mut popped: Vec<(DeviceId, Vec<i16>)> = Vec::new();
            for (sender, fifo) in io.staged.iter_mut() {
                if let Some(frame) = fifo.pop_front() {
                    popped.push((*sender, frame));
                }
            }

            // Active-speaker VAD over the PRE-gain energy, per DEVICE stream. Tick every
            // device we currently track (a frame this slot OR a live VadState): a
            // frame-less device ticks at energy 0, which lets a held "speaking" state
            // expire to silent. The UI shows ACCOUNTS, so an account is speaking while
            // any of its devices is, and only a flip of that aggregate is emitted.
            let vad = self.speaking.entry(channel.clone()).or_default();
            let before = speaking_accounts(vad, &io.owners);
            let mut senders: BTreeSet<DeviceId> = popped.iter().map(|(s, _)| *s).collect();
            senders.extend(vad.keys().copied());
            for sender in senders {
                let energy = popped
                    .iter()
                    .find(|(s, _)| s == &sender)
                    .map_or(0.0, |(_, f)| frame_rms(f));
                let prev = vad.get(&sender).copied().unwrap_or_default();
                let (next, _) = speaking_next(prev, energy, now);
                vad.insert(sender, next);
            }
            let after = speaking_accounts(vad, &io.owners);
            for (identity, speaking) in &after {
                if before.get(identity).copied().unwrap_or(false) != *speaking {
                    speaking_events.push(EngineEvent::SpeakingChanged {
                        channel: channel.clone(),
                        identity: identity.clone(),
                        speaking: *speaking,
                    });
                }
            }

            if popped.is_empty() {
                continue; // every sender silent this slot — play nothing (as before the mixer)
            }
            // Scale each sender's frame by its local playback gain, then saturating-sum.
            let gained: Vec<(&[i16], f32)> = popped
                .iter()
                .map(|(sender, frame)| {
                    let gain = io
                        .owners
                        .get(sender)
                        .and_then(|owner| self.volumes.get(owner))
                        .copied()
                        .unwrap_or(DEFAULT_VOLUME);
                    (frame.as_slice(), gain)
                })
                .collect();
            let mut out = [0i16; FRAME_SAMPLES];
            mix_gained(&mut out, &gained);
            io.sink.play_frame(&out);
        }
        // Emit only the flips (never per tick), after the media_io/speaking borrows end.
        self.drain_events(speaking_events);
    }

    /// Recompute and publish the blob GC keep-set (every file hash referenced by a
    /// live message + every avatar hash) to the transport, so the durable store's GC
    /// protects exactly those and reclaims the rest. Cheap call; the SCAN is in
    /// `Engine::referenced_blob_hashes`, so callers throttle the periodic case.
    fn refresh_protected_blobs<S: RunnerStore>(&self, engine: &Engine<S>) {
        self.transport
            .set_protected_blobs(engine.referenced_blob_hashes());
    }

    // === Learned-peer address book (durable reconnect bootstrap) ===

    /// Insert `peer` into `channel`'s learned set, deduped by endpoint key (the
    /// stable transport identity). If the endpoint is already known but its address
    /// changed (e.g. a peer reconnected on a new port), refresh to the latest.
    /// Returns whether the set changed.
    fn remember_peer(&mut self, channel: &ChannelId, peer: PeerAddr) -> bool {
        let peers = self.catch_up_peers.entry(channel.clone()).or_default();
        match peers
            .iter_mut()
            .find(|p| p.endpoint_pubkey == peer.endpoint_pubkey)
        {
            Some(existing) if *existing == peer => false,
            Some(existing) => {
                *existing = peer;
                true
            }
            None => {
                peers.push(peer);
                true
            }
        }
    }

    /// Persist `channel`'s learned-peer set durably (opaque postcard bytes via the
    /// engine's store) so a restart can re-dial them. Best-effort: logged, never fatal.
    fn persist_peers<S: RunnerStore>(&mut self, engine: &mut Engine<S>, channel: &ChannelId) {
        let peers = match self.catch_up_peers.get(channel) {
            Some(peers) if !peers.is_empty() => peers,
            _ => return,
        };
        match postcard::to_allocvec(peers) {
            Ok(bytes) => {
                if let Err(e) = engine.save_channel_peers(channel, &bytes) {
                    tracing::warn!(error = %e, channel = ?channel, "could not persist learned peers");
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not encode learned peers"),
        }
    }

    /// Load `channel`'s persisted learned-peer set (empty on absence/corruption).
    fn load_persisted_peers<S: RunnerStore>(
        &self,
        engine: &Engine<S>,
        channel: &ChannelId,
    ) -> Vec<PeerAddr> {
        match engine.channel_peers(channel) {
            Ok(Some(bytes)) => postcard::from_bytes(&bytes).unwrap_or_else(|e| {
                tracing::warn!(error = %e, channel = ?channel, "corrupt persisted peers; ignoring");
                Vec::new()
            }),
            Ok(None) => Vec::new(),
            Err(e) => {
                tracing::warn!(error = %e, channel = ?channel, "could not load persisted peers");
                Vec::new()
            }
        }
    }

    /// Record a peer address learned at runtime (from an inbound direct envelope's
    /// reply-to) and persist if it was new — so an inviter remembers each joiner and
    /// members remember rejoining peers, for the next reconnect.
    fn learn_peer<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: &ChannelId,
        peer: PeerAddr,
    ) {
        if self.remember_peer(channel, peer) {
            self.persist_peers(engine, channel);
        }
    }

    /// Spawn a detached task forwarding `channel`'s live connectivity transitions to
    /// the event stream as [`EngineEvent::ConnectionChanged`] (the per-channel
    /// online/offline indicator). Emits the initial state, then each change; ends
    /// when the watch closes (transport gone) or the consumer drops.
    fn watch_connection(&mut self, channel: ChannelId) {
        let Some(mut status) = self.transport.connection_status(&channel) else {
            return;
        };
        let events = self.events.clone();
        let internal = self.internal_tx.clone();
        self.tasks.spawn(async move {
            let mut last = *status.borrow_and_update();
            if events
                .send(EngineEvent::ConnectionChanged {
                    channel: channel.clone(),
                    connected: last,
                })
                .await
                .is_err()
            {
                return;
            }
            // If we are already connected, announce presence at once.
            if last {
                let _ = internal
                    .send(Internal::ConnectivityUp(channel.clone()))
                    .await;
            }
            while status.changed().await.is_ok() {
                let connected = *status.borrow_and_update();
                if connected != last {
                    last = connected;
                    if events
                        .send(EngineEvent::ConnectionChanged {
                            channel: channel.clone(),
                            connected,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                    // Each fresh connect (re)announces our presence promptly.
                    if connected
                        && internal
                            .send(Internal::ConnectivityUp(channel.clone()))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
            }
        });
    }

    // === Invite admission (BUG 1 dedup + BUG 2 serialization) ===

    /// Handle a KeyPackage that arrived on the direct channel: a newcomer wants
    /// into `channel`. Two membership hazards are handled here:
    ///
    /// 1. RECONNECT, not a new join: if the named identity is ALREADY a member, a
    ///    re-add fails MLS's duplicate-signature-key check. Skip it — the peer
    ///    reattaches via gossip + catch-up, no key-exchange dance needed.
    /// 2. Concurrent invites: only ONE membership commit may be in flight per
    ///    channel, so ENQUEUE the request and let [`Self::pump_invites`] issue adds
    ///    STRICTLY one at a time, recording each invitee's Welcome destination
    ///    atomically with its add so the single released Welcome always routes back
    ///    to the right newcomer.
    async fn on_key_package<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
        key_package: Vec<u8>,
        reply: PeerAddr,
    ) {
        // Read the would-be member's DEVICE (its credential verifies; the package's
        // own signature is re-checked by the real add in `Engine::add_member`).
        // Undecodable or invalid -> drop.
        let invitee = match engine.key_package_device(&key_package) {
            Ok(device) => device.device_key,
            Err(e) => {
                tracing::warn!(error = %e, channel = ?channel, "undecodable key package; ignoring join request");
                return;
            }
        };
        // BUG 1 (inviter side): a device already seated is RECONNECTING, not joining
        // new. Re-adding it errors, so skip the add entirely. (A NEW device of an
        // existing member is added: each device is its own leaf.)
        if engine.has_device(&channel, &invitee) {
            tracing::info!(
                channel = ?channel,
                "key package from a seated device; skipping add (reconnect, not a new join)"
            );
            return;
        }
        // BUG 2: serialize. Enqueue, then pump (issues the add now only if no
        // commit is already in flight for this channel).
        self.pending_invites
            .entry(channel.clone())
            .or_default()
            .push_back(PendingInvite {
                invitee,
                key_package,
                reply,
            });
        self.pump_invites(engine, &channel).await;
    }

    /// Issue the next queued add for `channel`, if any, AS LONG AS no membership
    /// commit is already in flight for it. The in-flight commit (whose Welcome is
    /// not yet released) is the gate that keeps exactly one outstanding Welcome per
    /// channel, so its channel->reply mapping is never ambiguous. Recording the
    /// destination and issuing the add happen together. Called after enqueuing a
    /// request and after every tick (a finalize clears the in-flight commit).
    async fn pump_invites<S: RunnerStore>(&mut self, engine: &mut Engine<S>, channel: &ChannelId) {
        // A pending commit means an add is in flight with its Welcome not yet
        // released: hold the rest so we never overwrite a still-pending route.
        if engine.has_pending_commit(channel) {
            return;
        }
        loop {
            let invite = match self
                .pending_invites
                .get_mut(channel)
                .and_then(VecDeque::pop_front)
            {
                Some(invite) => invite,
                None => {
                    // Queue drained: don't leave an empty deque lying around.
                    self.pending_invites.remove(channel);
                    return;
                }
            };
            // Re-check at issue time: a duplicate request, or an add via another
            // path, may have admitted this identity while it waited. Re-adding a
            // member fails the duplicate-key check, so skip it (BUG 1 backstop).
            if engine.has_device(channel, &invite.invitee) {
                tracing::info!(channel = ?channel, "queued invitee already seated; skipping add");
                continue;
            }
            // Record where THIS add's Welcome goes, ATOMICALLY with issuing it. The
            // in-flight gate above guarantees we never clobber an entry whose
            // Welcome is still pending.
            self.welcome_dest
                .insert(channel.clone(), invite.reply.clone());
            // The route rides the engine's durable pending-commit record too, so the
            // Welcome still finds the invitee if we restart before it finalizes.
            match engine.add_member_routed(
                channel,
                &invite.key_package,
                Some(crate::encode_peer(&invite.reply)),
                now_ms(),
            ) {
                Ok(step) => {
                    self.drain(step).await;
                    return; // One add in flight; the rest wait for it to finalize.
                }
                Err(harmony_engine::EngineError::CommitInFlight(_)) => {
                    // Raced with another commit between the gate and here: put the
                    // request back at the front and wait for the next finalize.
                    self.welcome_dest.remove(channel);
                    if let Some(queue) = self.pending_invites.get_mut(channel) {
                        queue.push_front(invite);
                    }
                    return;
                }
                Err(e) => {
                    // Unroutable add (bad key package, or we are no longer a member
                    // here): drop it with a typed warning, leaving NO dangling
                    // Welcome entry, then try the next queued request.
                    self.welcome_dest.remove(channel);
                    tracing::warn!(error = %e, channel = ?channel, "could not add member from key package; dropping join request");
                    continue;
                }
            }
        }
    }

    /// Pump every channel that has queued join requests. Called after a tick,
    /// whose finalize may have freed an in-flight add for one or more channels.
    async fn pump_all_invites<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let channels: Vec<ChannelId> = self.pending_invites.keys().cloned().collect();
        for channel in channels {
            self.pump_invites(engine, &channel).await;
        }
    }

    /// Schedule catch-up for `channel`, re-firing a few times so a transient drop
    /// does not strand a rejoining peer. Runs as a detached helper that pokes the
    /// loop over the internal channel; replays are idempotent.
    ///
    /// # Connectivity ordering
    /// When we have bootstrap peers, catch-up is delivered POINT-TO-POINT (see
    /// [`KxArtifact`]): it dials the bootstrap addresses directly and so does NOT
    /// depend on the gossip mesh — which is exactly why we do not wait on
    /// [`IrohTransport::wait_joined`] here (the rejoining peer's mesh may take a
    /// while to integrate, and blocking on it would defeat the purpose). When
    /// there are no bootstrap peers, catch-up falls back to a gossip BROADCAST, so
    /// we first wait for a neighbor (bounded by `connectivity_timeout`) — the
    /// ordering the milestone sketch calls for.
    fn schedule_catch_up(&mut self, channel: ChannelId) {
        let direct = self.catch_up_peers.contains_key(&channel);
        let transport = Arc::clone(&self.transport);
        let internal = self.internal_tx.clone();
        let timeout = self.connectivity_timeout;
        let attempts = self.catch_up_attempts;
        let interval = self.catch_up_interval;
        self.tasks.spawn(async move {
            if !direct {
                // Broadcast fallback: a gossip request needs a neighbor first.
                match tokio::time::timeout(timeout, transport.wait_joined(&channel)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, channel = ?channel, "wait_joined failed; skipping catch-up");
                        return;
                    }
                    Err(_) => {
                        tracing::warn!(channel = ?channel, "connectivity timed out before catch-up");
                        return;
                    }
                }
            }
            for attempt in 0..attempts {
                if attempt > 0 {
                    tokio::time::sleep(interval).await;
                }
                if internal.send(Internal::CatchUp(channel.clone())).await.is_err() {
                    break; // loop is gone
                }
            }
        });
    }

    // === The one shared drain: all three EngineStep arms ===

    /// Dispatch every arm of an [`EngineStep`]: events to the stream, outbound
    /// frames to the overlay verbatim, key-exchange artifacts to their addressed
    /// peer. This is the SINGLE place effects leave the engine.
    async fn drain(&mut self, step: EngineStep) {
        // A behind-detection signal means we missed a commit and are stranded on a
        // stale epoch. Pull the gap over the reliable DIRECT channel (the same
        // carrier as reconnect catch-up) rather than gossip — a stranded peer's
        // broadcasts may not reach established members. The engine already
        // rate-limits BehindDetected, so this does not spam; `schedule_catch_up` is
        // idempotent (replays apply in seq order, the missed commit before the app
        // frames encrypted to it).
        for event in &step.events {
            if let EngineEvent::BehindDetected { channel, .. } = event {
                self.schedule_catch_up(channel.clone());
            }
        }
        // Media-plane playback: decode inbound voice
        // frames into the call's audio sink BEFORE the events are forwarded. The events
        // are still forwarded afterward (a future "who's talking" indicator uses them).
        // A no-op when no call has an audio backend.
        self.play_media_events(&step.events);
        // Translate inbound SCREEN-track frames into the GUI-facing `ScreenFrame` event
        // (the heavy fMP4 bytes move ONCE — into ScreenFrame — instead of being cloned
        // into both a raw `MediaFrame` and this). Voice frames + everything else pass
        // through unchanged. The engine never interprets these bytes (milestone screen-share).
        let forward = map_screen_frames(step.events);
        self.drain_events(forward);

        for out in step.outbound {
            let channel = out.channel;
            let origin = out.origin;
            // Already relay-framed; broadcast VERBATIM, in order.
            let result = self.transport.broadcast(&channel, out.frame).await;
            if let Err(e) = &result {
                tracing::warn!(error = %e, channel = ?channel, "broadcast failed");
            }
            // Confirm the send asynchronously (did it reach a live overlay?) so the
            // UI can show sent vs. failed without blocking the loop.
            if let Some(message) = origin {
                self.confirm_send(channel, message, result.is_ok());
            }
        }

        for artifact in step.key_exchange {
            self.deliver_key_exchange(artifact);
        }

        for effect in step.profile_io {
            self.dispatch_profile_effect(effect);
        }

        for effect in step.file_io {
            self.dispatch_file_effect(effect);
        }

        // Media-plane: fan each outbound media datagram out over the attested carrier.
        for out in step.media {
            self.dispatch_media(out);
        }
    }

    /// Spawn a detached waiter that decides a send's outcome and reports it back
    /// over the internal channel. Success = the broadcast went out AND the channel
    /// has a gossip neighbor within `send_ack_timeout` (someone could receive it);
    /// failure = the broadcast errored, or no neighbor surfaced in time (the
    /// severed-after-reconnect case). This is NOT a per-message delivery ack —
    /// gossip is best-effort — only "did it reach a live overlay".
    fn confirm_send(&mut self, channel: ChannelId, message: MessageId, broadcast_ok: bool) {
        let transport = Arc::clone(&self.transport);
        let internal = self.internal_tx.clone();
        let timeout = self.send_ack_timeout;
        self.tasks.spawn(async move {
            let (ok, reason) = if !broadcast_ok {
                (false, Some("broadcast failed".to_string()))
            } else {
                match tokio::time::timeout(timeout, transport.wait_joined(&channel)).await {
                    Ok(Ok(())) => (true, None),
                    Ok(Err(_)) => (false, Some("channel not joined".to_string())),
                    Err(_) => (
                        false,
                        Some("no connected peer within the send window".to_string()),
                    ),
                }
            };
            let _ = internal
                .send(Internal::SendOutcome {
                    channel,
                    message,
                    ok,
                    reason,
                })
                .await;
        });
    }

    /// Re-send a failed message by asking the engine to RE-ENCRYPT it at the
    /// channel's current epoch (not replay stale bytes — an epoch change since the
    /// original send would have made those undecryptable). The resulting outbound
    /// is broadcast + re-confirmed via [`Self::drain`]. A no-op if the message is no
    /// longer in the log.
    async fn do_certify_device<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        device_key: [u8; 32],
        label: &str,
    ) -> Result<crate::DeviceGrant, RunnerError> {
        let step = engine.certify_device(device_key, label, now_ms())?;
        self.drain(step).await;
        let keystore = engine.keystore();
        let record = keystore
            .account()
            .to_record()
            .to_bytes()
            .map_err(|e| RunnerError::Engine(e.into()))?;
        Ok(crate::DeviceGrant {
            record,
            root: keystore.grant_root(),
            username: keystore.username().to_string(),
        })
    }

    async fn do_resend<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
        message: MessageId,
    ) -> Result<(), RunnerError> {
        match engine.resend(&channel, &message, now_ms()) {
            Ok(step) => {
                self.drain(step).await;
                Ok(())
            }
            Err(e) => Err(RunnerError::Engine(e)),
        }
    }

    /// Discard a (failed) message: remove it from the durable log via the engine
    /// (which emits [`EngineEvent::MessageDeleted`] and drops it from any pending
    /// send queue).
    async fn do_delete<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
        message: MessageId,
    ) -> Result<(), RunnerError> {
        match engine.delete_message(&channel, &message) {
            Ok(step) => {
                self.drain(step).await;
                Ok(())
            }
            Err(e) => Err(RunnerError::Engine(e)),
        }
    }

    /// Forward engine events to the consumer stream. Never blocks the protocol
    /// loop on a slow/absent UI: `try_send` and drop on a full buffer (the durable
    /// log is the source of truth); a closed stream (no consumer) is ignored.
    fn drain_events(&mut self, events: Vec<EngineEvent>) {
        for event in events {
            match self.events.try_send(event) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    tracing::warn!("event buffer full; dropped an engine event");
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
    }

    /// Route one [`KeyExchange`] artifact to its addressed peer. The destination
    /// comes from the runner's small routing context (the engine never names a
    /// recipient).
    fn deliver_key_exchange(&mut self, artifact: KeyExchange) {
        match artifact {
            KeyExchange::KeyPackage { channel, bytes } => {
                match self.keypackage_dest.remove(&channel) {
                    Some(dest) => self.direct_send(dest, KxArtifact::KeyPackage { channel, bytes }),
                    None => {
                        tracing::warn!(channel = ?channel, "no inviter recorded for key package; cannot route");
                    }
                }
            }
            KeyExchange::Welcome {
                channel,
                bytes,
                route,
            } => match self
                .welcome_dest
                .remove(&channel)
                .or_else(|| route.as_ref().and_then(crate::decode_peer))
            {
                // The newcomer needs the channel's topic key to reach the overlay
                // (#105); hand out exactly the key we are subscribed under.
                Some(dest) => match self.topic_keys.get(&channel).cloned() {
                    Some(topic_key) => self.direct_send(
                        dest,
                        KxArtifact::Welcome {
                            channel,
                            bytes,
                            topic_key,
                        },
                    ),
                    None => {
                        tracing::error!(channel = ?channel, "no topic key for a channel we admitted into; welcome not sent");
                    }
                },
                None => {
                    tracing::warn!(channel = ?channel, "no invitee recorded for welcome; cannot route");
                }
            },
        }
    }

    /// Wrap `artifact` in an envelope (with our reply-to address) and send it to
    /// `dest` over the transport's direct channel. Spawned detached so a dial
    /// never stalls the loop, and RETRIED with a bounded backoff so a transiently
    /// unreachable peer is not stranded (see [`retry_send_direct`] / [`DIRECT_SEND_BACKOFF`]).
    ///
    /// The envelope's reply-to `from` is a FRESH [`IrohTransport::local_peer_addr`] read at
    /// send time, NOT the startup snapshot ([`Self::local_addr`]): by the time a KeyPackage /
    /// Welcome actually ships, discovery/relay have usually converged, so the carried reply-to
    /// is address-richer (direct addrs + relay_url) and the peer can dial us back. We also
    /// refresh the cached snapshot so any later use sees the better address.
    /// Send a relay-framed catch-up `request` for `channel` to `peer` over the
    /// direct channel, recording it so that peer's batch is accepted (see
    /// [`crate::catch_up::CatchUpAsks`]).
    fn send_catch_up_request(&mut self, channel: &ChannelId, peer: PeerAddr, request: Vec<u8>) {
        self.catch_up_asks
            .record(channel, peer.endpoint_pubkey, Instant::now());
        self.direct_send(
            peer,
            KxArtifact::CatchUpRequest {
                channel: channel.clone(),
                frame: request,
            },
        );
    }

    fn direct_send(&mut self, dest: PeerAddr, artifact: KxArtifact) {
        // Fix A: read a live address now rather than reuse the address-poor spawn-time snapshot.
        let from = self.transport.local_peer_addr();
        self.local_addr = from.clone();
        let payload = match encode_kx_envelope(from, artifact) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "failed to encode direct envelope");
                return;
            }
        };
        let transport = Arc::clone(&self.transport);
        self.tasks.spawn(async move {
            retry_send_direct(DIRECT_SEND_BACKOFF, payload, move |payload| {
                let transport = Arc::clone(&transport);
                let dest = dest.clone();
                async move { transport.send_direct(&dest, payload).await }
            })
            .await;
        });
    }
}

/// Mint a fresh 32-byte channel gossip [`TopicKey`] (DEFERRED.md #105) from the
/// OS CSPRNG. The runner is the impure shell, so randomness lives here, never in
/// the engine or transport derivation.
fn generate_topic_key() -> Result<TopicKey, RunnerError> {
    use rand_core::RngCore as _;
    let mut key = [0u8; 32];
    rand_core::OsRng
        .try_fill_bytes(&mut key)
        .map_err(|e| RunnerError::Rng(e.to_string()))?;
    Ok(TopicKey(key))
}

/// Wrap a key-exchange `artifact` plus our reply-to `from` address into a postcard-encoded
/// [`KxEnvelope`] payload. Split out from [`LoopState::direct_send`] so the Fix-A reply-to
/// choice is unit-testable: the encoded envelope carries EXACTLY the `from` it is handed (the
/// fresh `local_peer_addr`), never the stale spawn-time snapshot.
fn encode_kx_envelope(from: PeerAddr, artifact: KxArtifact) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(&KxEnvelope { from, artifact })
}

/// Detached, bounded-retry driver for a key-exchange direct dial (Fix B). Calls `send` once
/// immediately, then once more after each delay in `backoff` until it succeeds or the schedule
/// is exhausted; on final failure it logs ONE warning. The loop itself never blocks — this runs
/// in a spawned task.
///
/// `send` is invoked with a FRESH clone of `payload` each attempt (a dial CONSUMES the
/// `Vec<u8>`) and returns the dial result. Generic over the send future so the runner's unit
/// tests can drive the exact retry behaviour against a fake (no network, no real transport); the
/// production caller passes [`IrohTransport::send_direct`].
async fn retry_send_direct<F, Fut>(backoff: &[Duration], payload: Vec<u8>, mut send: F)
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Result<(), harmony_transport::TransportError>>,
{
    let mut attempt: usize = 0;
    loop {
        match send(payload.clone()).await {
            Ok(()) => return,
            Err(e) => {
                if attempt >= backoff.len() {
                    tracing::warn!(
                        error = %e,
                        attempts = attempt + 1,
                        "failed to deliver direct artifact after retries; giving up"
                    );
                    return;
                }
                tracing::debug!(
                    error = %e,
                    attempt = attempt + 1,
                    "direct dial failed; backing off before retry"
                );
                tokio::time::sleep(backoff[attempt]).await;
                attempt += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #24: the first report always goes out, later ones at most once per interval,
    /// and the final (complete) report is never throttled.
    #[test]
    fn progress_throttle_rate_limits_but_always_reports_first_and_last() {
        let t0 = Instant::now();
        let mut throttle = ProgressThrottle::new(Duration::from_millis(250));
        assert!(throttle.should_report(t0, 10, 1_000), "first report");
        assert!(!throttle.should_report(t0 + Duration::from_millis(100), 20, 1_000));
        assert!(!throttle.should_report(t0 + Duration::from_millis(249), 30, 1_000));
        assert!(throttle.should_report(t0 + Duration::from_millis(250), 40, 1_000));
        // The interval restarts from the last report that went out.
        assert!(!throttle.should_report(t0 + Duration::from_millis(400), 50, 1_000));
        assert!(
            throttle.should_report(t0 + Duration::from_millis(401), 1_000, 1_000),
            "the final report is never throttled"
        );
    }

    /// `frame_rms` is 0 for silence/empty and tracks amplitude for a constant signal.
    #[test]
    fn frame_rms_matches_amplitude() {
        assert_eq!(frame_rms(&[]), 0.0);
        assert_eq!(frame_rms(&[0i16; 960]), 0.0);
        // A constant |x| = 1000 frame has RMS exactly 1000.
        let flat = [1000i16; 960];
        assert!((frame_rms(&flat) - 1000.0).abs() < 1.0);
        // Below vs. above the speaking threshold.
        assert!(frame_rms(&[100i16; 960]) < SPEAKING_RMS_THRESHOLD);
        assert!(frame_rms(&[2000i16; 960]) > SPEAKING_RMS_THRESHOLD);
    }

    /// The debounced VAD: it flips to SPEAKING the moment energy crosses the threshold,
    /// holds through brief sub-threshold gaps, and flips back to SILENT only after the
    /// hold window of continuous quiet — emitting `changed` ONLY on the two flips.
    #[test]
    fn speaking_next_debounces_with_a_hold_window() {
        let loud = SPEAKING_RMS_THRESHOLD + 100.0;
        let quiet = SPEAKING_RMS_THRESHOLD - 100.0;
        let mut st = VadState::default();
        let mut now = 1_000u64;

        // Silent input keeps it silent — no flip.
        let (next, changed) = speaking_next(st, quiet, now);
        assert!(!next.speaking && !changed, "stays silent on quiet");
        st = next;

        // First loud frame flips it to speaking (the only flip on the way up).
        now += 20;
        let (next, changed) = speaking_next(st, loud, now);
        assert!(next.speaking && changed, "flips to speaking on loud");
        st = next;

        // Continued loud audio holds speaking, no further flips.
        for _ in 0..5 {
            now += 20;
            let (next, changed) = speaking_next(st, loud, now);
            assert!(next.speaking && !changed, "holds speaking, no repeat event");
            st = next;
        }

        // A brief quiet gap WITHIN the hold window does NOT drop it (no flicker).
        let loud_anchor = st.last_loud_ms;
        now = loud_anchor + SPEAKING_HOLD_MS - 20;
        let (next, changed) = speaking_next(st, quiet, now);
        assert!(
            next.speaking && !changed,
            "brief sub-threshold gap is held, not flipped"
        );
        st = next;

        // Once the silence persists past the hold window, it flips back to silent (once).
        now = loud_anchor + SPEAKING_HOLD_MS + 1;
        let (next, changed) = speaking_next(st, quiet, now);
        assert!(!next.speaking && changed, "flips to silent after the hold");
        st = next;

        // And then stays silent without re-emitting.
        now += 20;
        let (next, changed) = speaking_next(st, quiet, now);
        assert!(!next.speaking && !changed, "stays silent, no repeat event");
    }

    /// The startup nonce-safety decision (milestone media-nonce-persist): a restored
    /// reservation resumes the counter INSTANTLY; its ABSENCE falls back to the forced
    /// epoch-advance gate (the [`RunnerError::MediaRekeying`] path). A missing
    /// reservation must NEVER risk a reuse — it only costs the slow path.
    #[test]
    fn media_restore_action_resumes_or_falls_back_to_the_rekey_gate() {
        // A durable reservation -> resume exactly at it, no epoch advance.
        assert_eq!(
            media_restore_action(Some(4096)),
            MediaRestore::ResumeAt(4096)
        );
        assert_eq!(media_restore_action(Some(0)), MediaRestore::ResumeAt(0));
        // No reservation (legacy DB / never sent this epoch) -> the epoch-advance fallback.
        assert_eq!(media_restore_action(None), MediaRestore::GateRekey);
    }

    /// The typing-beat throttle: first keystroke beats, repeats wait for the
    /// interval, and a sent message re-arms it.
    #[test]
    fn should_send_typing_throttles_but_rearms_after_a_message() {
        // First keystroke on a channel always beats.
        assert!(should_send_typing(None, None, 1_000, 4_000));
        // Within the interval: no beat.
        assert!(!should_send_typing(Some(1_000), None, 4_999, 4_000));
        assert!(!should_send_typing(Some(1_000), Some(500), 4_999, 4_000));
        // At the interval: beat again.
        assert!(should_send_typing(Some(1_000), None, 5_000, 4_000));
        // We sent a message after the last beat: the next keystroke beats at once.
        assert!(should_send_typing(Some(1_000), Some(2_000), 2_100, 4_000));
        // A backwards clock never panics and simply waits.
        assert!(!should_send_typing(Some(9_000), None, 1_000, 4_000));
    }

    /// The Compat-M3 version-beat throttle: `force` always sends (a (re)connect);
    /// otherwise the FIRST time always sends, and a repeat only after the interval.
    #[test]
    fn should_send_version_forces_first_and_throttles_repeats() {
        let interval = 30 * 60 * 1000; // 30 min in ms

        // force == true ALWAYS sends, regardless of how recently we last beat.
        assert!(should_send_version(Some(1_000), 1_001, interval, true));
        assert!(should_send_version(None, 0, interval, true));

        // No prior version beat -> send (covers a freshly-active channel).
        assert!(should_send_version(None, 5_000, interval, false));

        // Within the interval since the last beat -> SKIP (the quiet-sweep throttle).
        assert!(!should_send_version(
            Some(1_000),
            1_000 + interval - 1,
            interval,
            false
        ));
        // Exactly at / past the interval -> send again.
        assert!(should_send_version(
            Some(1_000),
            1_000 + interval,
            interval,
            false
        ));
        assert!(should_send_version(
            Some(1_000),
            1_000 + interval + 1,
            interval,
            false
        ));

        // A clock that went backwards (saturating_sub -> 0) never spuriously fires.
        assert!(!should_send_version(Some(10_000), 5_000, interval, false));
    }

    /// The OFF-THREAD screen encode pipeline (milestone screen-hwencode): driving
    /// [`run_screen_worker`] with a synthetic capture + a real [`ScreenEncoder`] (no display
    /// or device), the worker emits [`ScreenSegmentMsg`]s tagged with the sharing channel +
    /// its generation, the stream opens on a keyframe with the periodic-IDR / P-frame cadence,
    /// and the stop signal makes the thread exit so it joins cleanly. Proves the worker plumbing
    /// without a display; the keyframe cadence holds regardless of which encoder backend the
    /// platform selects (software openh264, or VideoToolbox on the macOS runner).
    #[test]
    #[allow(clippy::expect_used)]
    fn screen_worker_emits_segments_and_stops_cleanly() {
        let (w, h) = (160u32, 120u32);
        let fps = 12u32;
        let cfg = EncodeConfig {
            fps,
            bitrate_bps: 2_500_000,
        };
        let period = cfg.idr_interval() as usize; // 24
        let generation = 7u64;
        let channel = ChannelId("screen-worker-test".to_string());

        let capture: Box<dyn ScreenCapture + Send> =
            Box::new(harmony_screen::SyntheticScreenCapture::new(w, h).expect("capture"));
        let encoder = ScreenEncoder::new(w, h, cfg).expect("encoder");

        // A large buffer so the worker never blocks here; the worker `fps` arg is PACING only
        // (set high to run the test fast) — the IDR cadence comes from the encoder's config.
        let (tx, mut rx) = mpsc::channel::<ScreenSegmentMsg>(512);
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker_channel = channel.clone();
        let handle = std::thread::spawn(move || {
            run_screen_worker(
                worker_channel,
                generation,
                capture,
                encoder,
                1000,
                tx,
                worker_stop,
            )
        });

        // Collect two GOPs' worth of segments. `blocking_recv` works outside a tokio runtime.
        let want = period * 2 + 1;
        let mut flags = Vec::with_capacity(want);
        for _ in 0..want {
            let msg = rx.blocking_recv().expect("a segment");
            assert_eq!(
                msg.channel, channel,
                "segment is tagged with the sharing channel"
            );
            assert_eq!(
                msg.generation, generation,
                "segment carries the worker generation"
            );
            assert!(!msg.segment.bytes.is_empty(), "a segment has bytes");
            flags.push(msg.segment.keyframe);
        }

        // Stop + join: drain so a worker parked on a full send could proceed (not needed with
        // the large buffer here), then the stop flag makes it exit promptly.
        stop.store(true, Ordering::Relaxed);
        while rx.try_recv().is_ok() {}
        handle.join().expect("worker thread joined cleanly");

        // The stream opens on a keyframe, with P-frames between IDRs and a periodic IDR at
        // ≈ 2*fps — the same contract the encoder tests assert, now end-to-end through the worker.
        assert!(
            flags[0],
            "the worker's first segment is a keyframe: {flags:?}"
        );
        assert!(
            flags[1..period].iter().any(|k| !k),
            "P-frames appear between IDRs: {flags:?}"
        );
        let kf_idx: Vec<usize> = flags
            .iter()
            .enumerate()
            .filter(|(_, k)| **k)
            .map(|(i, _)| i)
            .collect();
        assert!(kf_idx.len() >= 2, "an IDR recurs periodically: {kf_idx:?}");
        assert!(
            (period - 2..=period + 2).contains(&kf_idx[1]),
            "IDR period ≈ 2*fps: {kf_idx:?}"
        );
    }

    use std::cell::Cell;
    use std::net::{Ipv4Addr, SocketAddr};

    /// A zero-delay backoff with the SAME number of retries as production, so the retry COUNT is
    /// exercised but the test never actually sleeps (deterministic + fast under --test-threads=1).
    const TEST_BACKOFF: &[Duration] = &[Duration::ZERO; 4];

    /// Fix B — the bounded retry SUCCEEDS once the dial does: a fake send that fails the first
    /// `fail_first` attempts then succeeds drives `retry_send_direct` to exactly `fail_first + 1`
    /// calls and returns (no panic, no hang). Proves a transiently-unreachable peer is reached on
    /// a later attempt instead of being stranded on the first timed-out dial.
    #[tokio::test]
    async fn retry_send_direct_succeeds_after_transient_failures() {
        for fail_first in 0..=TEST_BACKOFF.len() {
            let calls = Cell::new(0usize);
            retry_send_direct(TEST_BACKOFF, b"payload".to_vec(), |payload| {
                // The driver must hand each attempt the SAME bytes (a dial consumes the Vec).
                assert_eq!(payload, b"payload");
                let n = calls.get() + 1;
                calls.set(n);
                async move {
                    if n <= fail_first {
                        Err(harmony_transport::TransportError::NotStarted)
                    } else {
                        Ok(())
                    }
                }
            })
            .await;
            assert_eq!(
                calls.get(),
                fail_first + 1,
                "stops dialing the instant a retry succeeds (failed {fail_first} first)"
            );
        }
    }

    /// Fix B — the retry is BOUNDED: a fake send that ALWAYS fails is attempted exactly
    /// `1 + backoff.len()` times (the immediate try plus one per backoff entry) and then gives
    /// up (returns) rather than looping forever.
    #[tokio::test]
    async fn retry_send_direct_gives_up_after_the_bounded_schedule() {
        let calls = Cell::new(0usize);
        retry_send_direct(TEST_BACKOFF, Vec::new(), |_payload| {
            calls.set(calls.get() + 1);
            async { Err(harmony_transport::TransportError::NotStarted) }
        })
        .await;
        assert_eq!(
            calls.get(),
            1 + TEST_BACKOFF.len(),
            "an always-failing dial is attempted 1 + backoff.len() times, then gives up"
        );
    }

    /// #105: minted topic keys are fresh per channel (two founders of "general"
    /// never share a topic), and the Welcome envelope carries the key to the joiner
    /// byte-for-byte.
    #[test]
    #[allow(clippy::expect_used)]
    fn topic_keys_are_fresh_and_ride_the_welcome() {
        let a = generate_topic_key().expect("rng");
        let b = generate_topic_key().expect("rng");
        assert_ne!(a, b, "each created channel gets its own random topic key");
        assert_ne!(a.0, [0u8; 32], "the key is filled, not left zeroed");

        let from = PeerAddr {
            endpoint_pubkey: [7u8; 32],
            direct_addrs: vec![],
            relay_url: None,
        };
        let payload = encode_kx_envelope(
            from,
            KxArtifact::Welcome {
                channel: ChannelId("general".to_string()),
                bytes: vec![9, 9],
                topic_key: a.clone(),
            },
        )
        .expect("encode");
        let env: KxEnvelope = postcard::from_bytes(&payload).expect("decode");
        match env.artifact {
            KxArtifact::Welcome { topic_key, .. } => assert_eq!(topic_key, a),
            other => panic!("expected a Welcome, got {other:?}"),
        }
        // The key never reaches a log through `Debug`.
        assert_eq!(format!("{a:?}"), "TopicKey(<redacted>)");
    }

    /// The PRODUCTION schedule is the documented five-attempt / ≈15 s shape, so a real stranded
    /// Welcome is retried (not dropped) without holding a dial open unboundedly.
    #[test]
    fn direct_send_backoff_is_five_attempts_over_about_fifteen_seconds() {
        assert_eq!(
            DIRECT_SEND_BACKOFF.len(),
            4,
            "1 immediate + 4 retries = 5 attempts"
        );
        let total: Duration = DIRECT_SEND_BACKOFF.iter().copied().sum();
        assert_eq!(
            total,
            Duration::from_secs(15),
            "≈15 s of cumulative backoff"
        );
    }

    /// Fix A — the reply-to envelope carries EXACTLY the address it is handed (the fresh
    /// `local_peer_addr` read at send time), not whatever stale snapshot `direct_send` holds.
    /// Encoding the SAME artifact under a poor vs. a rich address yields envelopes that decode
    /// back to the respective `from`, so the round-trip proves the carried reply-to tracks the
    /// CURRENT address (the whole point of Fix A).
    #[test]
    #[allow(clippy::expect_used)]
    fn encode_kx_envelope_carries_the_given_reply_to_address() {
        let channel = ChannelId("kx-from-test".to_string());
        let artifact = || KxArtifact::Welcome {
            channel: channel.clone(),
            bytes: vec![1, 2, 3, 4],
            topic_key: TopicKey([5u8; 32]),
        };

        // The address-poor spawn-time snapshot: no direct addrs, no relay.
        let poor = PeerAddr {
            endpoint_pubkey: [7u8; 32],
            direct_addrs: vec![],
            relay_url: None,
        };
        // The address-rich live address discovery/relay convergence later yields.
        let rich = PeerAddr {
            endpoint_pubkey: [7u8; 32],
            direct_addrs: vec![SocketAddr::from((Ipv4Addr::new(192, 168, 1, 9), 4321))],
            relay_url: Some("https://relay.example/".to_string()),
        };

        let poor_payload = encode_kx_envelope(poor.clone(), artifact()).expect("encode poor");
        let rich_payload = encode_kx_envelope(rich.clone(), artifact()).expect("encode rich");

        let poor_env: KxEnvelope = postcard::from_bytes(&poor_payload).expect("decode poor");
        let rich_env: KxEnvelope = postcard::from_bytes(&rich_payload).expect("decode rich");

        // Each envelope reflects the address it was built with — NOT some shared snapshot.
        assert_eq!(
            poor_env.from, poor,
            "envelope carries the address it was handed"
        );
        assert_eq!(
            rich_env.from, rich,
            "a fresher address yields a richer reply-to"
        );
        // And the rich reply-to is the one a peer can actually dial back (direct addr + relay).
        assert!(!rich_env.from.direct_addrs.is_empty() && rich_env.from.relay_url.is_some());
        assert!(poor_env.from.direct_addrs.is_empty() && poor_env.from.relay_url.is_none());
    }
}
