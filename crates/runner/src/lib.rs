//! The async **runner**: the impure shell that drives the sans-io
//! [`harmony_engine::Engine`] over a real [`harmony_transport::IrohTransport`].
//!
//! # The runner owns ZERO protocol logic
//! All crypto / relay / ordering decisions stay in the engine. The runner only:
//! - owns the real clock ([`now_ms`]) and the single tick cadence,
//! - moves opaque bytes between the transport and the engine,
//! - delivers out-of-band [`KeyExchange`] artifacts to their addressed peer, and
//! - pumps [`EngineEvent`]s to a consumer.
//!
//! If the runner ever made a crypto/relay/ordering decision, that would be a bug.
//!
//! # One engine owner, no locks
//! A single [`tokio`] task owns the engine by value and runs a `select!` loop
//! over: inbound space frames, inbound direct (key-exchange / catch-up) blobs,
//! commands from [`RunnerHandle`]s, the tick timer, and self-scheduled work.
//! Commands arrive over an mpsc and reply over a oneshot, so the engine never
//! needs a lock. A single bad inbound frame is logged and skipped — it never
//! crashes the task.
//!
//! # Draining an [`EngineStep`]: all three arms, centrally
//! EVERY [`EngineStep`] the engine produces — from an inbound frame, a command,
//! or a tick — flows through ONE [`LoopState::drain`] helper that dispatches the
//! three arms:
//! - `events`   -> the handle's event stream (the GUI consumes these later).
//! - `outbound` -> [`harmony_transport::Transport::broadcast`] VERBATIM. Each is
//!   already relay-framed (the `TAG_LIVE` / `TAG_RELAY` byte is INSIDE the bytes);
//!   the runner never adds/strips the tag and never inspects frame contents.
//! - `key_exchange` -> addressed out-of-band delivery (see below).
//!
//! # KeyExchange delivery (this milestone's one new wire mechanism)
//! KeyPackages and Welcomes cannot ride a space broadcast: a KeyPackage's
//! recipient is choosing whether to admit a newcomer, and a Welcome's recipient
//! is not a space member yet, so neither is reachable on the overlay. The
//! transport gained a direct, addressed delivery primitive
//! ([`IrohTransport::send_direct`] / [`IrohTransport::subscribe_direct`]) — a
//! one-shot QUIC stream over its own ALPN. The runner wraps each artifact in a
//! [`KxEnvelope`] (carrying the sender's reply-to [`PeerAddr`]) and routes it:
//! - A joiner sends its KeyPackage to its FIRST bootstrap peer (the inviter).
//!   Picking exactly one inviter avoids several members racing to add the joiner.
//! - The inviter, on receiving a KeyPackage, records the joiner's reply address,
//!   calls [`Engine::add_member`], and — once that commit finalizes and the
//!   engine releases the held Welcome — sends the Welcome back to that address.
//!
//! The engine never names a recipient on a [`KeyExchange`] ("the deliverer knows
//! its target out of band"), so the runner keeps that small per-space routing
//! context. The engine allows only ONE in-flight commit per space, so a Welcome
//! release is unambiguous ONLY if the runner never has two adds outstanding for a
//! space at once. The runner therefore SERIALIZES invites: concurrent join
//! requests for a space are queued ([`LoopState::pending_invites`]) and issued
//! one at a time, each recording its invitee's reply address atomically with its
//! add, so the single outstanding Welcome always routes to the right newcomer. A
//! KeyPackage from an identity that is ALREADY a member is a reconnect, not a new
//! join, and is skipped (re-adding fails MLS's duplicate-key check). See
//! `tests/runner.rs`.
//!
//! # Catch-up delivery and connectivity
//! Catch-up (PULL of missed frames on rejoin) also rides the direct space. A
//! freshly (re)joined endpoint is not promptly integrated into an existing gossip
//! mesh — empirically its broadcasts may not reach established members for a long
//! time, and theirs may not reach it (only anti-entropy re-floods get through).
//! Broadcasting the catch-up request and hoping for a broadcast reply is
//! therefore unreliable exactly when it matters most. So the runner sends the
//! relay-framed catch-up REQUEST point-to-point to the space's bootstrap peers,
//! and each answers with the relay-framed BATCH straight back over its own direct
//! connection (see [`KxArtifact`]). The frames are the same opaque bytes the
//! engine already produces/consumes — only the carrier is chosen for reliability.
//!
//! On every join / rejoin the runner schedules catch-up with a few spaced
//! attempts (idempotent), so a transient drop — or a message that lands during
//! the window — is still pulled. Because direct delivery dials explicit addresses,
//! it does NOT wait on [`IrohTransport::wait_joined`]; only the broadcast fallback
//! (used when there are no bootstrap peers) waits for a gossip neighbor first.
//!
//! # Behind-detection catch-up (an ONLINE peer that missed a commit)
//! Catch-up is not only for rejoins. An online member that misses a single commit
//! (e.g. another peer's add dropped by best-effort gossip) is stranded on a stale
//! epoch and would otherwise just drop every later frame as undecryptable. The
//! engine now reads each inbound frame's cleartext epoch and, when it is ahead of
//! ours, emits [`EngineEvent::BehindDetected`]. The runner reacts in
//! [`LoopState::drain`] by scheduling the SAME reliable direct catch-up — so a live
//! strand heals over the direct space exactly like a rejoin, and the recovered
//! epoch is persisted (the engine snapshots group state as it applies the missed
//! commit), so a later restart does not re-strand the peer.
//!
//! A restarted member (revived by [`Engine::new`] over its persisted store) is
//! already in the group, so [`RunnerHandle::join_space`] just reconnects the
//! transport and schedules the same catch-up — no key-package / welcome dance.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use harmony_core_types::{
    AvatarMime, ChannelId, Content, IdentityId, Message, MessageId, Post, PresenceState,
    ProfileRecord, SignatureKey, SpaceId, AVATAR_TARGET_DIM, MAX_AVATAR_BYTES,
};
use harmony_engine::{Engine, EngineEvent, PeerHint, TrackId};
use harmony_transport::{IrohTransport, PeerAddr, TopicKey, Transport, TransportError};

/// Re-exported media-plane track types so a host can drive [`RunnerHandle::send_media`]
/// without depending on `harmony-media-core` directly.
pub use harmony_engine::{TrackId as MediaTrackId, TrackKind as MediaTrackKind};

/// One page of a channel's feed, as [`RunnerHandle::history_page`] returns it.
pub use harmony_engine::HistoryPage;
/// Direct conversations (`docs/direct-messages.md`): what the app lists and sets.
pub use harmony_engine::{DirectPolicy, DirectStatus, DirectSummary};

/// Re-exported audio device seam so a host can
/// implement [`MediaBackend`] — its real cpal capture/playback backends (M3) — without
/// depending on `harmony-media-io` directly.
pub use harmony_media_io::{AudioSink, AudioSource};
/// Voice-processing settings (echo cancellation, noise suppression, auto gain), set with
/// [`RunnerHandle::set_voice_processing`] (DEFERRED.md #69).
pub use harmony_media_io::{NoiseSuppression, VoiceProcessing};

/// The default shared call track layout — the negotiation stand-in (DEFERRED.md).
/// `media-core`'s track-kind namespace is call-GLOBAL (a peer can only RECEIVE a kind
/// it has itself registered), so every peer registers this SAME layout on
/// [`RunnerHandle::start_call`], letting a sender's track kind match what receivers
/// expect. Real per-sender negotiated track descriptions are deferred. Public so a
/// host (and tests) can name the track to [`RunnerHandle::send_media`].
pub const CALL_VOICE_TRACK: TrackId = TrackId(0);
/// See [`CALL_VOICE_TRACK`]. Screen frames are emitted on receipt (no jitter buffer).
pub const CALL_SCREEN_TRACK: TrackId = TrackId(1);

/// The audio device backend the runner's voice capture/playback loops sit behind
///. It mirrors the transport's `DynSigner` injection
/// pattern — supplied at [`Runner::spawn_with_media`], NOT carried on the
/// `Clone + Debug` [`RunnerConfig`].
///
/// `capture` is the microphone seam (its frames are encoded and sent on
/// [`CALL_VOICE_TRACK`]); `playback` is the speaker seam (decoded inbound voice is
/// played into it). Each is called ONCE per [`RunnerHandle::start_call`], so an impl
/// hands out a fresh source/sink per call. The real cpal-backed impl + device
/// selection are the NEXT milestone (M3); only the seam + synthetic backends exist now.
pub trait MediaBackend: Send + Sync {
    /// A fresh capture source for a starting call (the microphone).
    fn capture(&self) -> Box<dyn AudioSource + Send>;
    /// A fresh playback sink for a starting call (the speaker).
    fn playback(&self) -> Box<dyn AudioSink + Send>;
}

/// A shareable [`MediaBackend`] — injected (optionally) at [`Runner::spawn_with_media`].
/// `None` (the [`Runner::spawn`] default) means no capture/playback loop runs and the
/// runner behaves exactly as before (the app today, all existing tests).
pub type DynMediaBackend = Arc<dyn MediaBackend>;

/// Re-exported screen-capture seam so a host can implement [`ScreenBackend`] (its real
/// macOS ScreenCaptureKit backend) without depending on `harmony-screen` directly.
pub use harmony_screen::{ScreenCapture, ShareSourceId};

/// The screen-capture backend the runner's screen-SHARE loop sits behind (milestone
/// screen-share). Mirrors [`MediaBackend`]: supplied at [`Runner::spawn_with_screen`],
/// NOT on the `Clone + Debug` [`RunnerConfig`]. `capture()` returns a fresh
/// [`ScreenCapture`] (already configured for its display + resolution) each time a share
/// starts; the runner reads its `dimensions()` to size the H.264 encoder/muxer and pulls
/// one frame per [`SCREEN_SHARE_FPS`] tick to encode + ship on [`CALL_SCREEN_TRACK`].
pub trait ScreenBackend: Send + Sync {
    /// A fresh screen-capture source for a starting share of `source` (a display or one
    /// window, picked in the app's share picker), downscaled to `max_height` and captured
    /// at `fps` (the runner's current [`ScreenQuality`], chosen in settings). An `Err` (the
    /// window has closed since it was picked, permission denied, an unsupported OS) fails
    /// the start with that message instead of sharing nothing.
    fn capture(
        &self,
        source: ShareSourceId,
        max_height: u32,
        fps: u32,
    ) -> Result<Box<dyn ScreenCapture + Send>, String>;
}

/// A shareable [`ScreenBackend`] — injected (optionally) at [`Runner::spawn_with_screen`].
/// `None` means no screen-share loop runs and [`RunnerHandle::start_screen_share`] is a
/// no-op warn (existing behavior unchanged; all current tests stay green).
pub type DynScreenBackend = Arc<dyn ScreenBackend>;

/// Frame rate of the screen-share capture/encode loop (frames/sec). 30 fps is the
/// 1080p30 default (milestone screen-hwencode): smooth for a shared screen, and now safe
/// to raise because (a) the encode runs OFF the runner loop on a per-share worker thread
/// (it no longer competes with the 20 ms voice cadence) and (b) inter-frame coding keeps a
/// mostly-static screen's per-frame fragment far under the carrier's ~1 MB cap. The app
/// configures its capture backend at this same rate. 1080p60 + adaptive bitrate are next
/// (DEFERRED.md #84/#85).
pub const SCREEN_SHARE_FPS: u32 = 30;

/// The least time (ms) between two typing beats we send on one space while the
/// composer holds a draft. Receivers show a member as typing for a little longer
/// than this after their newest beat, so a steady typist never flickers off.
pub const TYPING_BEAT_INTERVAL_MS: u64 = 4_000;

/// User-selectable screen-share quality: the capture's max height (e.g. 720 or 1080) and the
/// capture/encode frame rate (e.g. 30 or 60). Held by the runner (set at runtime via
/// [`RunnerHandle::set_screen_quality`], mirroring [`RunnerHandle::set_ttl_ms`]) and read by
/// `do_start_screen_share` to size the capture + the H.264 encoder. Applies to the NEXT share;
/// the bitrate is DERIVED from the resulting pixel rate. Defaults to Original (the source's
/// own size) at 30 fps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScreenQuality {
    /// Capture downscale target: the frame HEIGHT in pixels (width follows the source's
    /// aspect ratio), or `0` for the source's own resolution (up to the encoder's
    /// 3840x2160). The app's picker offers 720, 1080 and Original.
    pub max_height: u32,
    /// Capture + encode frame rate (frames/sec). The app's picker offers 30 and 60.
    pub fps: u32,
}

impl Default for ScreenQuality {
    fn default() -> Self {
        Self {
            max_height: 0,
            fps: SCREEN_SHARE_FPS,
        }
    }
}

impl ScreenQuality {
    /// Recommended H.264 average bitrate (bits/s) for an actual `width`x`height` frame at
    /// `self.fps`, scaled by the pixel rate so 720p uses less and 1080p60 more — tuned so
    /// 1080p30 lands ≈ 4.5 Mbps. Clamped to a sane floor/ceiling. Inter-frame coding keeps
    /// the per-frame fragment well under the carrier's ~1 MB cap at these rates.
    pub fn bitrate_bps(&self, width: u32, height: u32) -> u32 {
        let pixels_per_sec = width as u64 * height as u64 * self.fps.max(1) as u64;
        // ≈ 0.072 bits per pixel-second: 1920*1080*30 / 14 ≈ 4.44 Mbps.
        (pixels_per_sec / 14).clamp(1_500_000, 12_000_000) as u32
    }
}

use image::{imageops::FilterType, ImageFormat};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tracing::Instrument;

/// Default cadence for the engine's `tick` — the ONLY background timer in the
/// system. ~1s comfortably finalizes uncontested commits and prunes the relay
/// without busy-spinning.
pub(crate) const DEFAULT_TICK_INTERVAL: Duration = Duration::from_secs(1);

/// Default bound on awaiting transport connectivity before a catch-up request.
pub(crate) const DEFAULT_CONNECTIVITY_TIMEOUT: Duration = Duration::from_secs(10);

/// Default number of catch-up requests fired (spaced) after a (re)join. Catch-up
/// is idempotent; a few attempts ride over a request/response dropped by
/// best-effort gossip while the freshly-joined mesh is still warming up.
pub(crate) const DEFAULT_CATCH_UP_ATTEMPTS: u32 = 4;

/// Default spacing between those catch-up attempts.
pub(crate) const DEFAULT_CATCH_UP_INTERVAL: Duration = Duration::from_millis(400);

/// Default grace window for a `send_text` to land on a live overlay before it is
/// reported failed. Long enough for a just-reconnected mesh to surface a neighbor,
/// short enough that a truly severed peer learns it quickly.
pub(crate) const DEFAULT_SEND_ACK_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a space's overlay stays up after we broadcast our `Leave`
/// (DEFERRED.md #35), so gossip can hand the frame to our neighbours before the
/// topic is torn down. Nothing for the space is processed in the meantime: the
/// engine already dropped it.
pub(crate) const LEAVE_FLUSH_GRACE: Duration = Duration::from_secs(2);

/// Default mpsc depth for commands and the event stream.
pub(crate) const DEFAULT_BUFFER: usize = 1024;

/// Default minimum gap since our last activity (a sent message OR a sent beat) on
/// a space before the periodic sweep sends another heartbeat there: a message
/// already proves we are online, so we only ping a space we have been quiet on.
/// Must stay comfortably under the engine's presence freshness window.
pub(crate) const DEFAULT_PRESENCE_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// How often the periodic presence sweep RUNS (it only actually beats a space
/// whose last activity is older than [`RunnerConfig::presence_interval`]). A fine
/// cadence so a quiet space is pinged promptly once it crosses that gap.
pub(crate) const PRESENCE_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Minimum gap between presence beats we send on a space in RESPONSE to learning
/// a peer came online (the reply handshake). Coalesces the burst when several peers
/// appear at once, while still replying within a few seconds.
pub(crate) const PRESENCE_REPLY_DEBOUNCE_MS: u64 = 4_000;

/// Extra reply-handshake debounce per member of the space (see
/// [`presence_reply_debounce_ms`]).
pub(crate) const PRESENCE_REPLY_DEBOUNCE_PER_MEMBER_MS: u64 = 20;

/// Ceiling on the reply-handshake debounce, so even a huge space answers a
/// newcomer within half a minute (its periodic heartbeat covers the rest).
pub(crate) const PRESENCE_REPLY_DEBOUNCE_MAX_MS: u64 = 30_000;

/// The reply-handshake debounce for a space of `members` members. Every online
/// member answers an arrival with one beat that every member receives, so while
/// people keep arriving each peer receives about `members / debounce` beats per
/// second. Growing the debounce with the roster holds that near 50 beats per
/// second (one signature check each) instead of letting it grow with the space,
/// at the price of a slower first presence view for a newcomer in a big space.
/// PURE.
pub(crate) fn presence_reply_debounce_ms(members: usize) -> u64 {
    let members = u64::try_from(members).unwrap_or(u64::MAX);
    members
        .saturating_mul(PRESENCE_REPLY_DEBOUNCE_PER_MEMBER_MS)
        .clamp(PRESENCE_REPLY_DEBOUNCE_MS, PRESENCE_REPLY_DEBOUNCE_MAX_MS)
}

/// How long a file blob fetch may go WITHOUT PROGRESS before we give up and report it
/// failed: no first byte within this long of starting (a dial to an OFFLINE sender —
/// iroh's own dial timeout is much longer), or a stall this long mid-transfer. It is a
/// stall bound, not a total bound, so a large file on a slow link still completes
/// (DEFERRED.md #24); the UI shows "couldn't download · try again" promptly instead of
/// hanging on "downloading…", and a stuck dial does not linger against the endpoint.
pub(crate) const FILE_FETCH_TIMEOUT: Duration = Duration::from_secs(20);

/// Minimum gap between two [`EngineEvent::FileProgress`] reports for one fetch, so a
/// fast transfer does not flood the UI event space. The final 100% report is not
/// throttled.
pub(crate) const FILE_PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

/// Minimum gap between periodic recomputes of the blob GC keep-set (the hashes the
/// transport must protect: files referenced by a live message + avatars). It scans
/// the log, so it is throttled; event-driven refreshes (after a send / a fetch
/// completing) cover newly-added blobs promptly between ticks.
pub(crate) const PROTECT_REFRESH_INTERVAL_MS: u64 = 10_000;

/// Minimum gap between per-call observability heartbeat logs.
/// ~2 s gives a readable rate of sent/recv counters during a live call without
/// flooding the log.
pub(crate) const CALL_STATS_LOG_INTERVAL_MS: u64 = 2_000;

/// Minimum gap between per-participant media-RTT polls while a call is active
/// (milestone call-ping). The runner reads each call peer's iroh connection RTT
/// (`transport.media_rtt`) on this cadence and emits [`EngineEvent::PeerRtt`]; ~2 s
/// keeps the per-tile ping fresh without churning the call view. FREE — it reads an
/// estimate iroh already maintains, so no extra traffic and no new protocol. Polled
/// only when at least one call is active. See
/// [`crate::loop_state::LoopState::poll_media_rtt`].
pub(crate) const RTT_POLL_INTERVAL_MS: u64 = 2_000;

/// Depth of each per-sender voice STAGING FIFO feeding the N-party mix pump
/// (milestone media-mixer). The pump pops one frame per sender per ~20 ms while
/// media-core releases ~one decoded frame per sender per ~20 ms, so in steady state
/// a FIFO holds 0–1 frames; this shallow bound (8 frames ≈ 160 ms) only caps a
/// transient burst, dropping the OLDEST on overflow (a late frame, never a block) to
/// keep added latency low. See [`crate::loop_state::LoopState::on_mix_tick`].
pub(crate) const VOICE_STAGING_CAP: usize = 8;

/// Default per-user playback gain when none is set: unity (the sender is heard
/// unchanged). A [`RunnerHandle::set_volume`] of `0.0` locally mutes that speaker;
/// `~2.0` boosts. See [`crate::loop_state::LoopState::volumes`].
pub(crate) const DEFAULT_VOLUME: f32 = 1.0;

/// How many SFrame send counters the runner reserves (and durably persists) in one
/// block for a `(space, epoch)` (milestone media-nonce-persist). The persisted
/// reservation is always written BEFORE the counters it covers are used, so on restart
/// the send counter resumes past every used value and the AES-CTR counter never
/// restarts at 0 under a reused `base_key` (CLAUDE.md NONCE-SAFETY, ACTIVE half). 1024
/// is ~20 s of 50 fps voice; on a CRASH at most one block (`u64` counters — negligible)
/// is wasted, and one durable write covers ~`RESERVE_BLOCK - REFILL_WATERMARK` frames
/// (~896 ≈ 18 s of voice), so the write cadence stays well below once per second.
pub(crate) const RESERVE_BLOCK: u64 = 1024;

/// When the live send counter comes within this many of the persisted reservation,
/// the runner refills another [`RESERVE_BLOCK`] and persists it BEFORE emitting —
/// keeping the durable reservation strictly ahead of every counter ever used. The gap
/// is the safety margin: a frame is never emitted whose counter could reach the
/// persisted reservation without a higher one being durable first.
pub(crate) const REFILL_WATERMARK: u64 = 128;

/// Hard cap on the RAW (encoded) bytes of an uploaded image we will even attempt
/// to decode — a guard against decode bombs applied BEFORE the bytes reach the
/// decoder. The decoded + re-encoded result is separately bounded by
/// [`MAX_AVATAR_BYTES`].
pub(crate) const MAX_AVATAR_SOURCE_BYTES: usize = 8 * 1024 * 1024;

/// Decode an untrusted image, downscale it to the [`AVATAR_TARGET_DIM`] square, and
/// re-encode it to PNG, returning the normalized bytes + their [`AvatarMime`].
///
/// This is the ONE place raw image bytes are handled; it lives in the runner (the
/// impure shell), never the engine. Pure CPU and total: a malformed or oversize
/// image yields a typed [`RunnerError::Image`], never a panic. The encoded output
/// is rejected if it exceeds [`MAX_AVATAR_BYTES`].
pub(crate) fn normalize_avatar_image(input: &[u8]) -> Result<(Vec<u8>, AvatarMime), RunnerError> {
    if input.len() > MAX_AVATAR_SOURCE_BYTES {
        return Err(RunnerError::Image(format!(
            "source image is {} bytes, over the {MAX_AVATAR_SOURCE_BYTES}-byte decode guard",
            input.len()
        )));
    }
    let image =
        image::load_from_memory(input).map_err(|e| RunnerError::Image(format!("decode: {e}")))?;
    // `resize_to_fill` crops to a centered square at the target dimension.
    let resized = image.resize_to_fill(AVATAR_TARGET_DIM, AVATAR_TARGET_DIM, FilterType::Lanczos3);
    let mut out = Vec::new();
    resized
        .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .map_err(|e| RunnerError::Image(format!("encode: {e}")))?;
    if out.len() as u64 > u64::from(MAX_AVATAR_BYTES) {
        return Err(RunnerError::Image(format!(
            "normalized avatar is {} bytes, over the {MAX_AVATAR_BYTES}-byte cap",
            out.len()
        )));
    }
    Ok((out, AvatarMime::Png))
}

/// Encode a [`PeerAddr`] into the opaque [`PeerHint`] the engine threads through a
/// profile pull / avatar fetch effect without interpreting it.
pub(crate) fn encode_peer(addr: &PeerAddr) -> PeerHint {
    PeerHint(postcard::to_allocvec(addr).unwrap_or_default())
}

/// Decode a [`PeerHint`] the engine handed back on an effect into a dialable
/// [`PeerAddr`]. `None` if the bytes are corrupt (we encoded them, so this is a bug
/// rather than untrusted input).
pub(crate) fn decode_peer(hint: &PeerHint) -> Option<PeerAddr> {
    postcard::from_bytes(&hint.0).ok()
}

/// Resolve ONE provider peer for an out-of-band profile pull: the first learned
/// peer of the first `member_spaces` entry that has any. Pure (no I/O), so the
/// "exactly one provider when resolvable, none otherwise" rule (acceptance #2) is
/// unit-testable offline. `member_spaces` is the caller-filtered set of spaces
/// the target identity is a member of.
pub(crate) fn first_learned_peer(
    member_spaces: &[SpaceId],
    peers: &HashMap<SpaceId, Vec<PeerAddr>>,
) -> Option<PeerAddr> {
    member_spaces
        .iter()
        .find_map(|space| peers.get(space).and_then(|list| list.first()).cloned())
}

/// Lowercase hex of a 32-byte hash — the filename our own avatar is persisted under.
pub(crate) fn hex32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Trait alias for the durable stores the engine is generic over, plus the
/// `Send + 'static` the runner's task needs.
pub trait RunnerStore: harmony_engine::EngineStore + Send + 'static {}
impl<S> RunnerStore for S where S: harmony_engine::EngineStore + Send + 'static {}

/// Tunables for the runner shell (distinct from [`harmony_engine::EngineConfig`],
/// which the caller bakes into the [`Engine`] it hands to [`Runner::spawn`]).
#[derive(Clone, Debug)]
pub struct RunnerConfig {
    /// How often to call [`Engine::tick`] (real wall-clock cadence).
    pub tick_interval: Duration,
    /// How long to wait for a space's first neighbor before giving up on a
    /// connectivity-gated catch-up.
    pub connectivity_timeout: Duration,
    /// How many catch-up requests to fire (spaced by [`Self::catch_up_interval`])
    /// after a (re)join. `>= 1`; extra attempts ride over gossip drops.
    pub catch_up_attempts: u32,
    /// Spacing between catch-up attempts.
    pub catch_up_interval: Duration,
    /// How long a `send_text` may take to reach a live overlay (gain a gossip
    /// neighbor) before it is surfaced as [`EngineEvent::MessageSendFailed`].
    pub send_ack_timeout: Duration,
    /// Minimum gap since our last activity on a space (a sent message or a sent
    /// beat) before the periodic sweep heartbeats it again — so a space we are
    /// actively chatting on is not pinged redundantly. Keep well under the engine's
    /// presence freshness window. Event-driven beats (reconnect, reply handshake)
    /// are NOT bound by this.
    pub presence_interval: Duration,
    /// Depth of the command mpsc.
    pub command_buffer: usize,
    /// Where to persist our OWN normalized avatar bytes, keyed by hex hash, so they
    /// can be re-served after a restart wipes the in-memory blob store. `None`
    /// disables the shim (no persistence, no re-serve). STOPGAP pending the durable
    /// `FsStore` (DEFERRED.md); see [`LoopState::reserve_own_avatar`].
    pub avatar_dir: Option<std::path::PathBuf>,
    /// Builds a relay's storage backend from its config (`docs/relay.md`). The
    /// default speaks WebDAV; tests inject an in-memory backend.
    pub depot_backends: DepotBackends,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            tick_interval: DEFAULT_TICK_INTERVAL,
            connectivity_timeout: DEFAULT_CONNECTIVITY_TIMEOUT,
            catch_up_attempts: DEFAULT_CATCH_UP_ATTEMPTS,
            catch_up_interval: DEFAULT_CATCH_UP_INTERVAL,
            send_ack_timeout: DEFAULT_SEND_ACK_TIMEOUT,
            presence_interval: DEFAULT_PRESENCE_INTERVAL,
            command_buffer: DEFAULT_BUFFER,
            avatar_dir: None,
            depot_backends: DepotBackends::default(),
        }
    }
}

/// Typed runner errors. Wraps the source error of every layer it drives; the
/// loop never panics, and closed spaces surface as [`RunnerError::Send`] /
/// [`RunnerError::Recv`] rather than an unwrap.
#[derive(Debug, Error)]
pub enum RunnerError {
    /// A relay (depot) could not be used; the text is for the person.
    #[error("{0}")]
    Depot(String),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("engine error: {0}")]
    Engine(#[from] harmony_engine::EngineError),
    #[error("runner task has stopped (command channel closed)")]
    Send,
    #[error("runner dropped the reply before answering")]
    Recv,
    #[error("runner task join error: {0}")]
    Join(String),
    #[error("cannot join channel {0:?}: no bootstrap peer to invite us")]
    NoInviter(SpaceId),
    /// No contact of an invite answered a preview request in time.
    #[error("no member answered for space {0:?}")]
    NoAnswer(SpaceId),
    /// A space we are a member of has no persisted gossip topic key, so its
    /// overlay cannot be derived (DEFERRED.md #105). Never papered over with a
    /// guessable name-only topic.
    #[error("channel {0:?} has no stored topic key; leave and re-join it")]
    MissingTopicKey(SpaceId),
    /// The OS random-number generator failed while minting a space topic key.
    #[error("could not generate a channel topic key: {0}")]
    Rng(String),
    #[error("avatar image normalization error: {0}")]
    Image(String),
    #[error("file attachment error: {0}")]
    File(String),
    /// A SOFT, transient refusal: a space resumed from a persisted store at restart
    /// must advance its MLS epoch once before media may be sent (the ACTIVE
    /// nonce-safety invariant — a fresh epoch => fresh `base_key` => SFrame CTR=0 is
    /// safe again; DEFERRED.md). The runner forces that one epoch advance; the
    /// caller simply retries the send once it completes (no frame was emitted).
    #[error("media call keys are re-keying after restart on channel {0:?}; retry shortly")]
    MediaRekeying(SpaceId),
    /// Screen share could not start: no [`ScreenBackend`] was injected, the space has no
    /// active call, or the H.264/fMP4 encoder failed to initialize.
    #[error("screen share unavailable: {0}")]
    Screen(String),
    /// Device linking failed (protocol error, cancelled, or a bad grant).
    #[error("device link failed: {0}")]
    Link(String),
    /// The keystore refused (e.g. a grant that does not certify this device).
    #[error("identity error: {0}")]
    Identity(#[from] harmony_identity::IdentityError),
}

// === Display-only view-model (the GUI boundary) ===
//
// These types are what the GUI sees instead of a `ProfileRecord`. They carry ONLY
// render-relevant data — there is, by construction, NO signature, version,
// `updated_ms`, `PeerHint`/`PeerAddr`, or any iroh/openmls/postcard type on them.
// Acceptance #4 pins this with a destructuring assertion in the tests below; if a
// protocol field is ever added here, that test stops compiling.

/// A LOCALLY-HELD avatar image, as the GUI needs it to render: the content address
/// (`hash`), byte length and encoding — NOT the bytes. Present only when the blob is
/// held completely in the local store, so the GUI can point an `<img>` at the
/// `harmony-file` asset protocol by hash and the webview loads (and caches) the image
/// once, instead of every rendered avatar carrying its own base64 copy. The bytes are
/// the endpoint of a fetch/serve — nothing here puts them back on any propagation
/// path (the 1A CORE INVARIANT).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvatarImage {
    pub mime: AvatarMime,
    /// BLAKE3 hash of the avatar bytes (the blob-store key).
    pub hash: [u8; 32],
    /// Exact byte length of the avatar bytes.
    pub size: u32,
}

/// A peer's (or our own) display profile as the GUI needs it: the render-relevant
/// slice of a cached `ProfileRecord` plus any locally-held avatar bytes. Pure
/// display data — see the module note above.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileView {
    pub identity: IdentityId,
    pub display_name: String,
    pub status: String,
    pub color: String,
    /// The avatar image, present only if we already hold its bytes locally. `None`
    /// while bytes are absent (never fetched, or a fetch is still in flight); the
    /// GUI renders the fallback initial circle in that case.
    pub avatar: Option<AvatarImage>,
}

/// A raw, untrusted image the GUI staged for the own-profile editor. The runner
/// normalizes it (decode behind a size guard, downscale, re-encode to PNG) before
/// serving it as a blob — exactly the 1A path. `mime_hint` is advisory only; the
/// decoder sniffs the real format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawImage {
    pub bytes: Vec<u8>,
    pub mime_hint: Option<String>,
}

/// A raw file the GUI staged to send as an attachment: the bytes plus the original
/// file name. The runner serves the bytes as a blob and derives the MIME from the
/// name's extension (see [`mime_for_name`]); only the resulting [`FileRef`] metadata
/// is broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawFile {
    pub bytes: Vec<u8>,
    pub name: String,
}

/// Best-effort MIME type from a file name's extension, for inline rendering. Covers
/// the common image/video types plus a few documents; unknown extensions get the
/// generic binary type. The exact string only drives the receiver's render choice
/// (`image/*`/`video/*` render inline) and the data-URI content type.
pub(crate) fn mime_for_name(name: &str) -> String {
    let ext = name
        .rsplit('.')
        .next()
        .filter(|e| !e.eq_ignore_ascii_case(name))
        .unwrap_or("")
        .to_ascii_lowercase();
    let mime = match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "bmp" => "image/bmp",
        "avif" => "image/avif",
        "heic" => "image/heic",
        "heif" => "image/heif",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "ogg" | "ogv" => "video/ogg",
        "pdf" => "application/pdf",
        "txt" | "log" | "md" => "text/plain",
        "json" => "application/json",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    };
    mime.to_string()
}

/// What an existing device hands the device it just certified (the linking
/// flow, docs/identity.md §6.2): the updated account record, the root
/// (decision D1; `None` when this device holds no root) and the username.
#[derive(Debug)]
pub struct DeviceGrant {
    /// The account record, `AccountRecord::to_bytes`.
    pub record: Vec<u8>,
    /// The account's current root.
    pub root: Option<harmony_identity::RootGrant>,
    /// The account's username, as this device stores it.
    pub username: String,
}

/// This account's devices, for the Settings device list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnDevices {
    /// This device's public key.
    pub this_device: SignatureKey,
    /// Whether this device holds the root (can link and revoke).
    pub holds_root: bool,
    /// Every live (certified, unrevoked) device of the account.
    pub devices: Vec<harmony_account::VerifiedDevice>,
}

/// The result of [`RunnerHandle::open_peer_profile`]: the cached [`ProfileView`]
/// for instant render, plus whether an out-of-band refresh was actually fired
/// (`true` only when a provider peer was resolvable). The GUI shows a spinner on
/// the avatar region only while `refreshing` is true.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedProfile {
    pub view: Option<ProfileView>,
    pub refreshing: bool,
}

/// Out-of-band envelope carried inside a [`DirectFrame`]'s payload: an opaque
/// [`KeyExchange`] artifact plus the sender's reply-to address.
///
/// The `from` address lets an inviter dial the joiner back with a Welcome (and
/// is harmlessly present on a Welcome too). Serialized with postcard.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct KxEnvelope {
    /// Where to reach the sender for a reply (e.g. the inviter's Welcome).
    pub(crate) from: PeerAddr,
    pub(crate) artifact: KxArtifact,
}

/// The artifact inside a [`KxEnvelope`]. The first two mirror [`KeyExchange`]
/// (owning their bytes for the wire); the last two carry relay-control frames
/// point-to-point.
///
/// # Why catch-up rides the direct space
/// A relay catch-up is normally a gossip broadcast. But a freshly (re)joined
/// endpoint is not promptly integrated into an existing gossip mesh — its
/// broadcasts may not reach established members for a while, and theirs may not
/// reach it (only anti-entropy re-floods get through). That is fatal for a peer
/// whose whole reason to rejoin is to PULL what it missed. So the runner also
/// delivers catch-up point-to-point over [`IrohTransport::send_direct`], which
/// dials explicit addresses and does not depend on mesh health: the rejoining
/// peer sends a [`Self::CatchUpRequest`] to its bootstrap peers, and each answers
/// with a [`Self::CatchUpBatch`] straight back. The frames are the SAME opaque
/// relay-framed bytes the engine already produces/consumes; the runner just
/// chooses a reliable carrier for them.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum KxArtifact {
    /// A join request: our KeyPackage, the proof that we hold an invite (signed
    /// over this exact KeyPackage, DEFERRED.md #117), and the name and note a
    /// member sees if the invite needs approval.
    KeyPackage {
        space: SpaceId,
        bytes: Vec<u8>,
        invite: Option<harmony_account::invite::InviteProof>,
        name: String,
        note: String,
    },
    /// A member refused our join request (DEFERRED.md #117).
    JoinRefused {
        space: SpaceId,
        reason: harmony_core_types::InviteRefusal,
    },
    /// Our join request waits for a member's approval (DEFERRED.md #117).
    JoinPending { space: SpaceId },
    /// Ask a member for the space's preview card, proving we hold a live invite
    /// (signed over the space and OUR endpoint id, so it cannot be replayed by
    /// another endpoint).
    CardRequest {
        space: SpaceId,
        proof: harmony_account::invite::InviteProof,
    },
    /// The answer to a [`Self::CardRequest`].
    CardResponse {
        space: SpaceId,
        card: harmony_core_types::SpaceCard,
    },
    /// The MLS Welcome for an admitted joiner, plus the space's gossip
    /// [`TopicKey`] (DEFERRED.md #105). The key rides HERE — addressed to the one
    /// newcomer the inviter just added, over the QUIC-encrypted direct space —
    /// so overlay access is granted exactly on MLS admission: an invite link or
    /// connection string alone never reveals the topic.
    Welcome {
        space: SpaceId,
        bytes: Vec<u8>,
        topic_key: TopicKey,
        /// The admitter's sealed state bundle (space state + recent history the
        /// newcomer cannot decrypt), opened by `Engine::apply_state_bundle`.
        state: Option<Vec<u8>>,
    },
    /// A relay-framed catch-up REQUEST, addressed to a member. The receiver feeds
    /// `frame` to the engine and sends the resulting batch back to the envelope's
    /// `from` address.
    CatchUpRequest { space: SpaceId, frame: Vec<u8> },
    /// A relay-framed catch-up BATCH, addressed back to the requester, replayed
    /// in order by the engine.
    CatchUpBatch { space: SpaceId, frame: Vec<u8> },
    /// Was `space` deleted while we were away? `proof` shows we hold its topic
    /// key, bound to our endpoint (logic review L10). Only a member that keeps
    /// the space's tombstone answers.
    DeletionQuery { space: SpaceId, proof: [u8; 32] },
    /// The answer to a [`Self::DeletionQuery`]: the owner's signed deletion
    /// notice, which the asker checks itself.
    DeletionNotice { space: SpaceId, notice: Vec<u8> },
}

/// Where an admitted joiner's Welcome goes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum WelcomeRoute {
    /// Over the direct channel to the joiner's address (with the topic key
    /// beside it, protected by the QUIC channel).
    Direct(PeerAddr),
    /// Into the space's relay folder, as the answer to `request` in the join
    /// folder of `invite` (docs/relay.md §8; the topic key goes SEALED).
    Relay {
        invite: harmony_core_types::InviteKey,
        request: harmony_depot::Tag,
    },
}

impl WelcomeRoute {
    /// The opaque hint the engine keeps with the pending add commit.
    pub(crate) fn hint(&self) -> PeerHint {
        PeerHint(postcard::to_allocvec(self).unwrap_or_default())
    }

    /// Read back a hint made by [`Self::hint`] (`None` if corrupt: we wrote it).
    pub(crate) fn from_hint(hint: &PeerHint) -> Option<Self> {
        postcard::from_bytes(&hint.0).ok()
    }
}

/// One queued join request awaiting its turn to be added to a space.
///
/// Adds are serialized per space — only one membership commit (hence one
/// outstanding Welcome) may be in flight at a time, because the engine does not
/// name a Welcome's recipient and the runner must keep the space->reply mapping
/// unambiguous. Concurrent requests for the same space wait here until the
/// in-flight add finalizes (see [`LoopState::pump_invites`]).
pub(crate) struct PendingInvite {
    /// The would-be member's identity, read from their key package. Lets us skip a
    /// redundant add if the identity is admitted before its turn comes up.
    pub(crate) invitee: SignatureKey,
    /// Their published KeyPackage bytes, fed to [`Engine::add_member`].
    pub(crate) key_package: Vec<u8>,
    /// Where to send the Welcome once this add's commit finalizes.
    pub(crate) route: WelcomeRoute,
    /// The QUIC-authenticated endpoint a DIRECT request came from (unused for a
    /// relay request). Only a request from the endpoint a mailbox Welcome is
    /// addressed to may redirect it (DEFERRED.md #8).
    pub(crate) sender: [u8; 32],
    /// The joiner's proof that it holds an invite (DEFERRED.md #117), re-checked
    /// when the add is issued (the invite may have been revoked meanwhile).
    pub(crate) proof: Option<harmony_account::invite::InviteProof>,
}

/// What a pending join presents with its KeyPackage (DEFERRED.md #117): the
/// invite's secret seed (from the link) and the name and note a member sees when
/// the invite needs approval. Kept durably until the join completes.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinTicket {
    /// The invite's 32-byte secret seed, if the link carried one.
    pub invite: Option<[u8; 32]>,
    /// How we introduce ourselves to an approving member.
    pub name: String,
    /// A short note for an approving member ("Sam from the meetup").
    pub note: String,
    /// The space's relay folder, if the invite link carried it (docs/relay.md
    /// §8): the join request also waits there, so a member who comes online
    /// later can admit us while we are offline.
    pub relay: Option<harmony_core_types::DepotAccess>,
    /// The invite's check on the space's topic key
    /// ([`harmony_depot::topic_check`]): a Welcome, direct or from the relay,
    /// whose topic key does not match is refused, since anyone who sees our
    /// KeyPackage could welcome it into a group of its own (docs/relay.md §8).
    /// `None` only for joins with no invite (no check is made).
    pub topic_check: Option<[u8; 32]>,
    /// The join follows another of our devices (sync rule R12, the person's
    /// spaces in their note to self), not a choice made on this device: its
    /// completion records nothing there, so a leave on another device made
    /// meanwhile still wins.
    pub followed: bool,
}

impl std::fmt::Debug for JoinTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinTicket")
            .field("invite", &self.invite.map(|_| "<secret>"))
            .field("name", &self.name)
            .field("note", &self.note)
            .field("relay", &self.relay)
            .field("topic_check", &self.topic_check.is_some())
            .field("followed", &self.followed)
            .finish()
    }
}

/// The options of a new invite (DEFERRED.md #117).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteOptions {
    /// How long the invite admits, from now. `None` = no expiry.
    pub valid_for_ms: Option<u64>,
    /// The most accounts it admits. `None` = no limit.
    pub max_uses: Option<u32>,
    /// Each account it brings in must be approved by a member.
    pub approval: bool,
    /// A short note for the space's members.
    pub label: String,
}

impl Default for InviteOptions {
    /// Seven days, no use limit, no approval (the design's default admission).
    fn default() -> Self {
        Self {
            valid_for_ms: Some(DEFAULT_INVITE_VALIDITY_MS),
            max_uses: None,
            approval: false,
            label: String::new(),
        }
    }
}

/// How long a new invite admits by default (7 days).
pub const DEFAULT_INVITE_VALIDITY_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// How a [`Command::SetProfile`] treats the avatar — a tri-state so editing a text
/// field never silently drops an existing picture. `Keep` re-attaches the current
/// [`AvatarRef`] (the bytes are already served/persisted); `Clear` removes it;
/// `Set` normalizes + serves new image bytes. (The engine's record always carries
/// `Option<AvatarRef>`; this just decides which to sign into the bumped record.)
pub(crate) enum AvatarChange {
    Keep,
    Clear,
    Set(Vec<u8>),
}

/// Commands sent from a [`RunnerHandle`] to the engine-owning task.
pub(crate) enum Command {
    CreateSpace {
        space: SpaceId,
        name: String,
        /// The parent space when this is a private channel of it.
        parent: Option<SpaceId>,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    JoinSpace {
        space: SpaceId,
        bootstrap: Vec<PeerAddr>,
        ticket: JoinTicket,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Change `space`'s context (DEFERRED.md #117): checked now, committed as
    /// soon as no other commit of ours is in flight.
    EditSpaceContext {
        space: SpaceId,
        edit: harmony_core_types::ContextEdit,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Set (`Some` image bytes) or clear (`None`) `space`'s icon: normalize the
    /// image, serve it, then queue the context edit (needs Manage space).
    SetSpaceIcon {
        space: SpaceId,
        image: Option<Vec<u8>>,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Delete `space` for everyone (owner only, DEFERRED.md #119): a queued
    /// context edit naming us and now.
    DeleteSpace {
        space: SpaceId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Mint a new invite for `space` and add it to the context; replies with
    /// its secret seed (for the link).
    CreateInvite {
        space: SpaceId,
        options: InviteOptions,
        reply: oneshot::Sender<Result<[u8; 32], RunnerError>>,
    },
    /// Read `space`'s current context.
    SpaceContext {
        space: SpaceId,
        reply: oneshot::Sender<Option<harmony_core_types::SpaceContext>>,
    },
    /// The check every invite to `space` carries on its topic key, if we hold
    /// the key (docs/relay.md §8).
    InviteCheck {
        space: SpaceId,
        reply: oneshot::Sender<Option<[u8; 32]>>,
    },
    /// Try a relay config for `space` without saving it (docs/relay.md): the
    /// folder must be dedicated to Harmony and writable.
    TestDepot {
        space: SpaceId,
        config: harmony_core_types::DepotConfig,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// The current health of `space`'s relay.
    DepotStatus {
        space: SpaceId,
        reply: oneshot::Sender<harmony_engine::DepotStatus>,
    },
    /// Ask an invite's contacts for the space's preview card.
    FetchSpaceCard {
        space: SpaceId,
        invite: [u8; 32],
        contacts: Vec<PeerAddr>,
        reply: oneshot::Sender<Result<harmony_core_types::SpaceCard, RunnerError>>,
    },
    LeaveSpace {
        space: SpaceId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Send one logged op (a post, reaction, edit, delete, custom-emoji change, …)
    /// via [`Engine::send_op`]. Any op announces our liveness, so it defers the next
    /// periodic heartbeat on the space. `lifetime_ms` is the author-chosen
    /// auto-deletion window (`None` = keep forever; edits and deletes inherit their
    /// target's instead).
    SendOp {
        space: SpaceId,
        content: Content,
        lifetime_ms: Option<u64>,
        reply: oneshot::Sender<Result<Option<MessageId>, RunnerError>>,
    },
    /// Upload `file` as a custom emoji called `name` and add it to `space`'s shared
    /// emoji set (DEFERRED.md #90): validate, serve the image from our blob store,
    /// then send the [`Content::Emoji`] add.
    AddCustomEmoji {
        space: SpaceId,
        name: String,
        file: RawFile,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Our composer on `space` holds a draft: broadcast a typing beat unless one
    /// went out within [`TYPING_BEAT_INTERVAL_MS`] (and we have not sent a message
    /// since). Fire-and-forget.
    Typing {
        space: SpaceId,
        channel: ChannelId,
    },
    /// Send a file attachment: serve the bytes as a blob, then broadcast a post
    /// attaching only its [`FileRef`](harmony_core_types::FileRef) metadata.
    SendFile {
        space: SpaceId,
        channel: ChannelId,
        file: RawFile,
        lifetime_ms: Option<u64>,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Send one post with `files` attached (text, mentions, reply and thread ride in
    /// `post`; any attachments already in it are kept, the files are added after).
    SendPostWithFiles {
        space: SpaceId,
        post: Box<Post>,
        files: Vec<RawFile>,
        lifetime_ms: Option<u64>,
        reply: oneshot::Sender<Result<Option<MessageId>, RunnerError>>,
    },
    /// Fetch (on click) the bytes of the file attached to `message` — used when the
    /// auto-fetch on receipt could not resolve a provider (sender was offline).
    FetchFile {
        space: SpaceId,
        message: MessageId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Read a file blob's bytes from the LOCAL store (for rendering/download), or
    /// `None` if we do not hold them yet.
    FileBytes {
        hash: [u8; 32],
        reply: oneshot::Sender<Option<Vec<u8>>>,
    },
    /// Whether the LOCAL store holds the blob `hash` completely. A metadata lookup:
    /// no blob bytes are read (DEFERRED.md #24).
    HasFile {
        hash: [u8; 32],
        reply: oneshot::Sender<bool>,
    },
    AddMember {
        space: SpaceId,
        key_package: Vec<u8>,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    RemoveMember {
        space: SpaceId,
        identity: IdentityId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    SelfUpdate {
        space: SpaceId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Start a media call on `space`: mark it media-active, register the default
    /// shared track layout, force the post-restart epoch advance if needed, and dial
    /// + attest a media connection to every current other member.
    StartCall {
        space: SpaceId,
        /// The channel whose call (voice room) to join.
        channel: ChannelId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// End the media call on `space`: drop its tracks and tear down every media
    /// connection. Idempotent.
    EndCall {
        space: SpaceId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Send one encoded media frame on `track` of `space` (SFrame-protected by the
    /// engine, fanned out over the attested media connections). Gated by the active
    /// nonce-safety re-key after a restart ([`RunnerError::MediaRekeying`]).
    SendMedia {
        space: SpaceId,
        track: TrackId,
        payload: Vec<u8>,
        keyframe: bool,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Begin sharing this peer's screen on `space`'s call: pull frames from the injected
    /// [`ScreenBackend`], all-intra H.264 + fMP4 each, and ship them on
    /// [`CALL_SCREEN_TRACK`]. Requires an active call on `space` and a screen backend;
    /// otherwise a no-op warn. Idempotent (re-starting replaces the prior capture).
    StartScreenShare {
        space: SpaceId,
        source: ShareSourceId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Stop sharing this peer's screen on `space`: drop the capture + encoder (the macOS
    /// stream stops on drop). Idempotent.
    StopScreenShare {
        space: SpaceId,
        reply: oneshot::Sender<()>,
    },
    /// Start the local audio self-monitor ("hear myself"): mic -> encode -> decode ->
    /// speaker, NO network. A no-op (warn) if no media backend is configured.
    StartSelfTest {
        reply: oneshot::Sender<()>,
    },
    /// Stop the local audio self-monitor.
    StopSelfTest {
        reply: oneshot::Sender<()>,
    },
    /// Read a snapshot of `space`'s per-call observability counters, or `None` if
    /// no call is active there.
    CallStats {
        space: SpaceId,
        reply: oneshot::Sender<Option<CallStats>>,
    },
    History {
        space: SpaceId,
        reply: oneshot::Sender<Result<Vec<Message>, RunnerError>>,
    },
    HistoryPage {
        space: SpaceId,
        channel: ChannelId,
        before: Option<(u64, MessageId)>,
        limit: usize,
        reply: oneshot::Sender<Result<HistoryPage, RunnerError>>,
    },
    SpaceMeta {
        space: SpaceId,
        reply: oneshot::Sender<Result<Vec<Message>, RunnerError>>,
    },
    ChannelLinesAfter {
        space: SpaceId,
        channel: ChannelId,
        after: u64,
        limit: usize,
        reply: oneshot::Sender<Result<Vec<Message>, RunnerError>>,
    },
    /// The person has seen a channel now (rule R17).
    MarkRead {
        space: SpaceId,
        channel: ChannelId,
    },
    /// Start a channel's read mark at a Lamport time when it has none.
    SeedReadMark {
        space: SpaceId,
        channel: ChannelId,
        logical: u64,
    },
    UnreadLines {
        space: SpaceId,
        channel: ChannelId,
        limit: usize,
        reply: oneshot::Sender<Result<Vec<Message>, RunnerError>>,
    },
    /// One of the person's settings changed here (rule R17).
    SetPersonal {
        entry: harmony_core_types::PersonalEntry,
    },
    /// The hash of an account log's latest event, as we know it.
    AccountHead {
        identity: IdentityId,
        reply: oneshot::Sender<Option<[u8; 32]>>,
    },
    Epoch {
        space: SpaceId,
        reply: oneshot::Sender<Option<u64>>,
    },
    /// Read the spaces we are an active member of (to repopulate the UI rail on
    /// restart). A pure engine read; produces no effects.
    Spaces {
        reply: oneshot::Sender<Vec<SpaceId>>,
    },
    /// Direct conversations: start, accept, remove, list, policy.
    Direct(crate::loop_state::direct::DirectCommand),
    /// Read the spaces whose join is still waiting for a Welcome (DEFERRED.md
    /// #8). A pure engine read.
    JoiningSpaces {
        reply: oneshot::Sender<Vec<SpaceId>>,
    },
    /// Read the contacts an invite to `space` should carry: our address, then
    /// a few recently learned members (DEFERRED.md #8).
    InviteContacts {
        space: SpaceId,
        reply: oneshot::Sender<Vec<PeerAddr>>,
    },
    /// Read the current MLS roster of `space` (every active member's identity,
    /// or empty if we are not a member). Drives the members sidebar. A pure engine
    /// read; produces no effects.
    Members {
        space: SpaceId,
        reply: oneshot::Sender<Vec<IdentityId>>,
    },
    /// Read `space`'s role table (owner, roles, who holds which) as of its current
    /// epoch. A pure engine read; produces no effects.
    RoleTable {
        space: SpaceId,
        reply: oneshot::Sender<harmony_core_types::RoleTable>,
    },
    /// Read a snapshot of `space`'s per-member presence (`(identity, online)` for
    /// every member we have heard a beat from). Seeds the members-sidebar dots on
    /// space select; live changes arrive via [`EngineEvent::PresenceChanged`].
    Presence {
        space: SpaceId,
        reply: oneshot::Sender<Vec<(IdentityId, bool)>>,
    },
    /// Update the store-and-forward TTL backstop (ms) at runtime, plumbing to the
    /// engine's relay. A pure control knob; produces no effects.
    SetTtl {
        ttl_ms: u64,
        reply: oneshot::Sender<()>,
    },
    /// Set the local PLAYBACK gain for one sender's voice (`0.0` = locally mute,
    /// `1.0` = unchanged, `~2.0` = boost). A purely local listening preference applied
    /// at the mix; it never touches capture, the wire, or any peer. Global across
    /// spaces (keyed by identity). Produces no effects.
    SetVolume {
        identity: IdentityId,
        gain: f32,
        reply: oneshot::Sender<()>,
    },
    /// Deafen (or undeafen) this device: while deafened the mix pump plays NOTHING
    /// from any call. A purely local listening choice: capture, the wire and every
    /// peer are untouched (the app mutes the mic itself). Produces no effects.
    SetDeafened {
        deafened: bool,
        reply: oneshot::Sender<()>,
    },
    /// Set the voice-processing stages (echo cancellation, noise suppression, auto gain)
    /// applied to our CAPTURED audio. Takes effect at once on every live call and the
    /// self-test, and on every later call. Local only; produces no effects.
    SetVoiceProcessing {
        settings: VoiceProcessing,
        reply: oneshot::Sender<()>,
    },
    /// Set the screen-share quality (capture resolution + frame rate) applied to the NEXT
    /// share. A purely local control knob (mirrors [`Command::SetTtl`]); produces no effects.
    /// Say whose screen shares we watch on `space` (see [`RunnerHandle::set_watching`]).
    SetWatching {
        space: SpaceId,
        sharers: Vec<IdentityId>,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    SetScreenQuality {
        quality: ScreenQuality,
        reply: oneshot::Sender<()>,
    },
    /// The app went to the background (`foreground = false`) or came back. A phone
    /// app is suspended seconds after it leaves the screen (docs/ios.md), so going to
    /// the background says goodbye on every active space at once and stops the
    /// heartbeats from calling us online again; coming back beats online everywhere.
    SetForeground {
        foreground: bool,
        reply: oneshot::Sender<()>,
    },
    /// Set (and broadcast) our own MANUAL presence status: the chosen
    /// [`PresenceState`] (Active/Away/Dnd) + an optional custom message. The runner
    /// stores it (so the periodic sweep re-advertises it) and broadcasts a
    /// [`harmony_core_types::MemberState`] to every active space. A custom over the
    /// cap is rejected ([`RunnerError::Engine`]) and nothing is stored/sent.
    SetStatus {
        state: PresenceState,
        custom: String,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Set our own display profile (bumps version, persists, announces to all
    /// joined spaces, re-publishes the record to the profile responder). When
    /// `avatar_image` is `Some`, the runner normalizes + serves it as a blob and
    /// attaches the resulting [`AvatarRef`]. Produces effects.
    SetProfile {
        display_name: String,
        color: String,
        status: String,
        avatar: AvatarChange,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Pull `identity`'s latest profile record directly from `peer` (out of band
    /// from any space), then fetch its avatar bytes if needed.
    RefreshProfile {
        identity: IdentityId,
        peer: PeerAddr,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Read a blob's bytes from the LOCAL store (e.g. a fetched avatar), or `None`.
    ReadBlob {
        hash: [u8; 32],
        reply: oneshot::Sender<Option<Vec<u8>>>,
    },
    /// Read JUST the byte range `[offset, offset + len)` of a LOCAL blob without
    /// buffering the whole file — the streamed `harmony-file` Range path (#24). The
    /// range is clamped to the blob; `None` if the blob is not held completely.
    ReadBlobRange {
        hash: [u8; 32],
        offset: u64,
        len: u64,
        reply: oneshot::Sender<Option<Vec<u8>>>,
    },
    /// Read the cached profile for an identity (read-through for the GUI's paint).
    Profile {
        identity: IdentityId,
        reply: oneshot::Sender<Option<ProfileRecord>>,
    },
    /// Read every cached profile (to seed the GUI's name/colour map on start).
    Profiles {
        reply: oneshot::Sender<Vec<ProfileRecord>>,
    },
    /// Build the display-only [`ProfileView`] for `identity` (cached record + any
    /// locally-held avatar bytes), or `None` if we have no record for it.
    ProfileView {
        identity: IdentityId,
        reply: oneshot::Sender<Option<ProfileView>>,
    },
    /// Build a [`ProfileView`] for every cached profile (the GUI's initial paint).
    ProfileViews {
        reply: oneshot::Sender<Vec<ProfileView>>,
    },
    /// Open a peer's profile: return its CACHED [`ProfileView`] immediately AND, if
    /// a provider peer is resolvable from shared-space membership, fire exactly
    /// one out-of-band refresh (record pull + avatar fetch). No resolvable peer ⇒
    /// return the cached view and perform NO network fetch.
    OpenPeerProfile {
        identity: IdentityId,
        reply: oneshot::Sender<OpenedProfile>,
    },
    /// Re-broadcast a previously-failed message's RETAINED frame (same bytes, so no
    /// new MLS generation and no duplicate id), and re-run send confirmation.
    Resend {
        space: SpaceId,
        message: MessageId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Discard a locally-held (failed) message: drop its retained frame and remove
    /// it from the durable log (emits [`EngineEvent::MessageDeleted`]).
    Delete {
        space: SpaceId,
        message: MessageId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Certify another device of our account (linking) and announce the record.
    CertifyDevice {
        device_key: SignatureKey,
        label: String,
        reply: oneshot::Sender<Result<DeviceGrant, RunnerError>>,
    },
    /// Revoke another device of our account and announce the record.
    RevokeDevice {
        device_key: SignatureKey,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// List this account's devices.
    Devices {
        reply: oneshot::Sender<OwnDevices>,
    },
    Shutdown,
}

/// Work the loop schedules for itself once an external precondition (e.g.
/// connectivity) is met. Kept on a SEPARATE space from [`Command`] so that the
/// loop's own internal sender does not keep the external command space alive:
/// when every [`RunnerHandle`] drops, the command space closes and the loop
/// exits.
pub(crate) enum Internal {
    /// `space` was deleted by its owner (DEFERRED.md #119): end any call there
    /// and drop queued edits and adds; the space itself lingers to relay.
    SpaceDeleted(SpaceId),
    /// Connectivity for `space` is up; issue a catch-up request now.
    CatchUp(SpaceId),
    /// The overlay a Welcome just subscribed has connected (or the wait timed
    /// out): release the held join step (#105).
    OverlayReady(SpaceId),
    /// The outcome of confirming a `send_text`: whether its frame reached a live
    /// overlay within the grace window. Reported from a detached waiter so the
    /// `select!` loop can emit the matching UI event and manage the retained frame.
    SendOutcome {
        space: SpaceId,
        message: MessageId,
        ok: bool,
        reason: Option<String>,
    },
    /// A profile record was pulled from `provider` over the profile ALPN; feed its
    /// opaque bytes back into the engine.
    ProfilePulled { provider: PeerHint, bytes: Vec<u8> },
    /// Avatar bytes for `hash` were fetched and transport-verified; feed them to
    /// the engine for its own re-verification.
    AvatarFetched { hash: [u8; 32], bytes: Vec<u8> },
    /// An avatar fetch for `hash` failed; let the engine surface a diagnostic.
    AvatarFetchFailed { hash: [u8; 32], reason: String },
    /// The file blob `hash` was fetched into the local store, bao-verified and
    /// size-checked by the transport; tell the engine it is available. The bytes stay
    /// in the store (DEFERRED.md #24).
    FileFetched { hash: [u8; 32] },
    /// A file fetch for `hash` has received `received` of `total` bytes. Forwarded as a
    /// runner-emitted [`EngineEvent::FileProgress`]; throttled at the source.
    FileProgress {
        hash: [u8; 32],
        received: u64,
        total: u64,
    },
    /// A file fetch for `hash` failed; let the engine surface a diagnostic.
    FileFetchFailed { hash: [u8; 32], reason: String },
    /// A profile-record pull for `identity` failed (provider unreachable, or it held
    /// no record). Surfaced as a SOFT [`EngineEvent::ProfileRefreshFailed`] so the
    /// profile card can show a "couldn't refresh" affordance — never a hard error.
    ProfileRefreshFailed {
        identity: IdentityId,
        reason: String,
    },
    /// `space`'s overlay just gained connectivity (we have a gossip neighbour).
    /// Reported by the connection watcher so the loop can announce our presence
    /// immediately on (re)connect, instead of waiting for the periodic sweep.
    ConnectivityUp(SpaceId),
    /// Tear down `space`'s overlay once the `Leave` we broadcast has had
    /// [`LEAVE_FLUSH_GRACE`] to go out (DEFERRED.md #35). Skipped if we rejoined.
    OverlayLeave(SpaceId),
    /// Another device of our account left `space`: leave it here too, without
    /// sending a second `Leave`.
    LeaveQuietly(SpaceId),
    /// A relay (depot) exchange finished (`loop_state::depot`).
    DepotDone(Box<crate::loop_state::depot::DepotJobResult>),
    /// A running relay job's upload landed (before the job itself finishes).
    DepotUploaded {
        space: SpaceId,
        generation: u64,
        seq: u64,
    },
    /// A relay file-buffer job finished (`loop_state/depot_media.rs`).
    DepotMediaDone(Box<crate::loop_state::depot_media::MediaJobResult>),
    /// A pending join's look into the relay folder finished
    /// (`loop_state::depot_join`).
    DepotJoinPolled(Box<crate::loop_state::depot_join::JoinerPoll>),
    /// A scan of a space's join folders finished.
    DepotJoinScanned(Box<crate::loop_state::depot_join::MemberScanResult>),
    /// A claim on a request in a join folder settled.
    DepotJoinClaimed(Box<crate::loop_state::depot_join::ClaimResult>),
    /// Whether a pending join's KeyPackage reached the contact it was sent to
    /// (DEFERRED.md #8).
    JoinRequestSent { space: SpaceId, delivered: bool },
    /// Whether a mailbox Welcome reached the device it seats (DEFERRED.md #8).
    MailboxDelivered {
        space: SpaceId,
        device: SignatureKey,
        delivered: bool,
    },
    /// A space-card request for `space` got no answer in time (DEFERRED.md #117).
    CardTimeout(SpaceId),
}

/// A cheap, cloneable async handle to a running [`Runner`]. The GUI drives the
/// engine entirely through this; every method maps a command onto the loop and,
/// where a result is expected, awaits a oneshot reply.
#[derive(Clone)]
pub struct RunnerHandle {
    pub(crate) commands: mpsc::Sender<Command>,
    /// This peer's transport address, captured once at spawn (static after bind).
    pub(crate) local_addr: PeerAddr,
    /// The state-stream receiver, handed out once by [`Self::events`].
    pub(crate) events: Arc<Mutex<Option<StateEvents>>>,
    /// The media-stream receiver, handed out once by [`Self::media_events`].
    pub(crate) media_events: Arc<Mutex<Option<MediaEvents>>>,
}

impl RunnerHandle {
    /// This peer's transport [`PeerAddr`], to hand to others out of band so they
    /// can bootstrap to us.
    pub fn local_peer_addr(&self) -> PeerAddr {
        self.local_addr.clone()
    }

    /// Take the lossless STATE stream: every [`EngineEvent`] except the media
    /// events (see [`Self::media_events`]). Nothing on it is ever dropped.
    /// Single-consumer: returns `Some` the first time and `None` after.
    pub fn events(&self) -> Option<StateEvents> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Take the lossy MEDIA stream: [`EngineEvent::SpeakingChanged`],
    /// [`EngineEvent::PeerRtt`], [`EngineEvent::ScreenFrame`] and the raw
    /// [`EngineEvent::MediaFrame`] / [`EngineEvent::MediaLoss`]. A consumer that
    /// falls behind loses stale media (never a decodable screen frame's reference)
    /// instead of delaying the state stream. Single-consumer, like [`Self::events`].
    pub fn media_events(&self) -> Option<MediaEvents> {
        self.media_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Found a brand-new space called `name` under a fresh random 32-byte id (we
    /// are its sole member) and subscribe its overlay so others can reach us.
    /// Returns the new space's id.
    pub async fn create_space(&self, name: &str) -> Result<SpaceId, RunnerError> {
        let space = SpaceId(crate::loop_state::membership::random_bytes()?);
        self.create_space_as(space.clone(), name).await?;
        Ok(space)
    }

    /// [`Self::create_space`] under a caller-chosen id (tests and fixtures; a
    /// real space takes a random one).
    pub async fn create_space_as(&self, space: SpaceId, name: &str) -> Result<(), RunnerError> {
        let name = name.to_string();
        self.request(|reply| Command::CreateSpace {
            space,
            name,
            parent: None,
            reply,
        })
        .await?
    }

    /// Create a PRIVATE CHANNEL of `parent` (a space of its own whose context
    /// records `parent` for good): its members follow the parent's membership, so
    /// whoever is banned or removed from `parent`, or leaves it, leaves this one
    /// too (`loop_state::private_follow`). Returns the new space's id.
    pub async fn create_private_channel(
        &self,
        parent: SpaceId,
        name: &str,
    ) -> Result<SpaceId, RunnerError> {
        let space = SpaceId(crate::loop_state::membership::random_bytes()?);
        let name = name.to_string();
        self.request(|reply| Command::CreateSpace {
            space: space.clone(),
            name,
            parent: Some(parent),
            reply,
        })
        .await??;
        Ok(space)
    }

    /// Join `space`, bootstrapping the overlay to `bootstrap`. If we are
    /// already a member (e.g. a restart revived us from the persisted store) this
    /// just reconnects and schedules catch-up; otherwise `bootstrap` is the
    /// invite's contacts (inviter first): our KeyPackage goes to one of them at a
    /// time, retried until a Welcome completes the join, also across restarts
    /// (DEFERRED.md #8). Returns once the first request is under way.
    pub async fn join_space(
        &self,
        space: SpaceId,
        bootstrap: Vec<PeerAddr>,
    ) -> Result<(), RunnerError> {
        self.join_space_with(space, bootstrap, JoinTicket::default())
            .await
    }

    /// [`Self::join_space`] presenting `ticket` (the invite secret from the link,
    /// and the name and note an approving member sees; DEFERRED.md #117). The
    /// ticket is kept until the join completes, also across restarts.
    pub async fn join_space_with(
        &self,
        space: SpaceId,
        bootstrap: Vec<PeerAddr>,
        ticket: JoinTicket,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::JoinSpace {
            space,
            bootstrap,
            ticket,
            reply,
        })
        .await?
    }

    /// Change `space`'s context (name, description, tags, invites, approvals;
    /// DEFERRED.md #117). Checked at once; the commit goes out as soon as no
    /// other commit of ours is in flight, and the change shows as
    /// [`EngineEvent::SpaceContextChanged`] once it lands.
    pub async fn edit_space_context(
        &self,
        space: SpaceId,
        edit: harmony_core_types::ContextEdit,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::EditSpaceContext { space, edit, reply })
            .await?
    }

    /// Set `space`'s icon (its picture in the space list) from `image` (PNG, JPEG,
    /// WebP or GIF bytes, at most 8 MiB), or clear it with `None`. Needs Manage
    /// space. The image is decoded, cropped to a centred square, scaled to
    /// 256 px and re-encoded as PNG (so no metadata of the original travels),
    /// then served from our blob store; only its
    /// [`FileRef`](harmony_core_types::FileRef) goes into the space's context, by
    /// a commit queued like [`Self::edit_space_context`]. Members fetch the bytes
    /// from whoever holds them (and from the space's relay, if it has one), and
    /// see [`EngineEvent::SpaceContextChanged`] then
    /// [`EngineEvent::FileAvailable`].
    pub async fn set_space_icon(
        &self,
        space: SpaceId,
        image: Option<Vec<u8>>,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::SetSpaceIcon {
            space,
            image,
            reply,
        })
        .await?
    }

    /// DELETE `space` for every member (owner only; final; DEFERRED.md #119). A
    /// context edit like any other, queued behind a commit in flight: once it
    /// lands, every member (now, or whenever they catch up) gets
    /// [`EngineEvent::SpaceDeleted`], erases the history and hides the space; the
    /// runner keeps relaying the deletion for the relay's retention window, then
    /// forgets the space ([`EngineEvent::SpaceLeft`]).
    pub async fn delete_space(&self, space: SpaceId) -> Result<(), RunnerError> {
        self.request(|reply| Command::DeleteSpace { space, reply })
            .await?
    }

    /// Mint a new invite for `space` with `options` and return its secret seed,
    /// which goes into the link. Only the seed's public key enters the space.
    pub async fn create_invite(
        &self,
        space: SpaceId,
        options: InviteOptions,
    ) -> Result<[u8; 32], RunnerError> {
        self.request(|reply| Command::CreateInvite {
            space,
            options,
            reply,
        })
        .await?
    }

    /// `space`'s current context, or `None` if we are not a member.
    pub async fn space_context(
        &self,
        space: SpaceId,
    ) -> Result<Option<harmony_core_types::SpaceContext>, RunnerError> {
        self.request(|reply| Command::SpaceContext { space, reply })
            .await
    }

    /// The check an invite link to `space` carries on the space's topic key
    /// ([`harmony_depot::topic_check`]), so the joiner refuses a Welcome into
    /// any other group (docs/relay.md §8). `None` if we hold no topic key for it.
    pub async fn invite_check(&self, space: SpaceId) -> Result<Option<[u8; 32]>, RunnerError> {
        self.request(|reply| Command::InviteCheck { space, reply })
            .await
    }

    /// Try a relay (depot) config for `space` without saving it: checks that the
    /// folder holds nothing but Harmony's files, then creates the space's folder
    /// and writes, reads back and deletes a test file. `Err` carries a sentence
    /// for the person. Save it afterwards with
    /// `edit_space_context(space, ContextEdit::SetDepot(Some(config)))`.
    pub async fn test_depot(
        &self,
        space: SpaceId,
        config: harmony_core_types::DepotConfig,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::TestDepot {
            space,
            config,
            reply,
        })
        .await?
        .map_err(RunnerError::Depot)
    }

    /// The current health of `space`'s relay (changes also arrive as
    /// [`EngineEvent::DepotStatusChanged`]).
    pub async fn depot_status(
        &self,
        space: SpaceId,
    ) -> Result<harmony_engine::DepotStatus, RunnerError> {
        self.request(|reply| Command::DepotStatus { space, reply })
            .await
    }

    /// Ask an invite's `contacts` for `space`'s preview card (name, description,
    /// member count), proving we hold the invite `invite` (its secret seed).
    /// Resolves with the first answer, or [`RunnerError::NoAnswer`].
    pub async fn fetch_space_card(
        &self,
        space: SpaceId,
        invite: [u8; 32],
        contacts: Vec<PeerAddr>,
    ) -> Result<harmony_core_types::SpaceCard, RunnerError> {
        self.request(|reply| Command::FetchSpaceCard {
            space,
            invite,
            contacts,
            reply,
        })
        .await?
    }

    /// Look up what `domain`'s `_harmony` TXT records say: the spaces it vouches
    /// for and the invite links it publishes (domain-verified spaces, DEFERRED.md
    /// #117). A plain DNS query off the loop; no peer is contacted.
    pub async fn lookup_domain(
        &self,
        domain: &str,
    ) -> Result<harmony_core_types::DomainRecords, RunnerError> {
        Ok(harmony_transport::lookup_domain(domain).await?)
    }

    /// Leave `space`: tell the other members (a logged `Leave`, after which one
    /// member removes this account's leaves, DEFERRED.md #35), unsubscribe its
    /// overlay, drop the runner's per-space routing state, and have the engine
    /// purge all local state (membership, history, relay buffers/marks, learned
    /// peers), emitting [`EngineEvent::SpaceLeft`]. This account's other devices
    /// leave too when the `Leave` reaches them. Idempotent.
    pub async fn leave_space(&self, space: SpaceId) -> Result<(), RunnerError> {
        self.request(|reply| Command::LeaveSpace { space, reply })
            .await?
    }

    /// Send one logged op to `space` (see [`Engine::send_op`]): a post, reaction,
    /// edit, delete, custom-emoji change, … `lifetime_ms` is the author-chosen
    /// auto-deletion window (`None` = keep forever; an edit or delete inherits its
    /// target's). The engine's typed error comes back unchanged (an invalid op, an
    /// edit of someone else's message, an oversize post, …), and nothing was sent.
    /// On success it returns the op's id (a new channel's id derives from it).
    pub async fn send_op(
        &self,
        space: SpaceId,
        content: Content,
        lifetime_ms: Option<u64>,
    ) -> Result<Option<MessageId>, RunnerError> {
        self.request(|reply| Command::SendOp {
            space,
            content,
            lifetime_ms,
            reply,
        })
        .await?
    }

    /// Upload `file` (PNG/GIF/WebP/JPEG, at most
    /// [`MAX_CUSTOM_EMOJI_BYTES`](harmony_core_types::MAX_CUSTOM_EMOJI_BYTES)) as the
    /// custom emoji `:name:` in `space`'s shared set (DEFERRED.md #90). The image is
    /// served from our blob store and fetched on demand by the other members; only its
    /// [`FileRef`](harmony_core_types::FileRef) travels. An invalid name or image is a typed error and sends nothing.
    /// (Removing one is a plain [`Self::send_op`] of a [`Content::Emoji`] remove.)
    pub async fn add_custom_emoji(
        &self,
        space: SpaceId,
        name: String,
        file: RawFile,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::AddCustomEmoji {
            space,
            name,
            file,
            reply,
        })
        .await?
    }

    /// Tell the runner our composer in `channel` of `space` holds a draft. Call it on every
    /// keystroke: the runner throttles the actual beats (at most one per
    /// [`TYPING_BEAT_INTERVAL_MS`] per space). Fire-and-forget: a stopped runner is
    /// ignored.
    pub fn typing(&self, space: SpaceId, channel: ChannelId) {
        let _ = self.commands.try_send(Command::Typing { space, channel });
    }

    /// Send a file attachment with an auto-deletion window: the runner serves the
    /// bytes as a blob and broadcasts a post attaching only the metadata. Receivers fetch the bytes on demand. Returns the engine's typed
    /// error if the file is invalid (e.g. over the size cap).
    pub async fn send_file(
        &self,
        space: SpaceId,
        channel: ChannelId,
        file: RawFile,
        lifetime_ms: Option<u64>,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::SendFile {
            space,
            channel,
            file,
            lifetime_ms,
            reply,
        })
        .await?
    }

    /// Send ONE post carrying `files` as its attachments, beside whatever text,
    /// mentions, reply target or thread `post` holds (Discord-style: a message with
    /// several files and a caption). The runner checks every file's size first, then
    /// serves each as a blob and sends a post naming only their
    /// [`FileRef`](harmony_core_types::FileRef)s; nothing is sent when any file is
    /// empty or too large, or when the engine refuses the post (more than
    /// [`MAX_POST_ATTACHMENTS`](harmony_core_types::MAX_POST_ATTACHMENTS) files, a
    /// post over the size cap, …). Returns the post's id.
    pub async fn send_post_with_files(
        &self,
        space: SpaceId,
        post: Post,
        files: Vec<RawFile>,
        lifetime_ms: Option<u64>,
    ) -> Result<Option<MessageId>, RunnerError> {
        self.request(|reply| Command::SendPostWithFiles {
            space,
            post: Box::new(post),
            files,
            lifetime_ms,
            reply,
        })
        .await?
    }

    /// Fetch (on click) the bytes of the file attached to `message` — for when the
    /// sender was offline at receipt time. Resolves a provider from shared-space
    /// membership; a no-op if none is reachable. Bytes arriving emit
    /// `EngineEvent::FileAvailable`.
    pub async fn fetch_file(&self, space: SpaceId, message: MessageId) -> Result<(), RunnerError> {
        self.request(|reply| Command::FetchFile {
            space,
            message,
            reply,
        })
        .await?
    }

    /// Read a file blob's bytes from the LOCAL store (for rendering/download), or
    /// `None` if we do not hold them yet.
    pub async fn file_bytes(&self, hash: [u8; 32]) -> Result<Option<Vec<u8>>, RunnerError> {
        self.request(|reply| Command::FileBytes { hash, reply })
            .await
    }

    /// Whether the LOCAL store holds the blob `hash` completely, WITHOUT reading its
    /// bytes (DEFERRED.md #24). Use it to decide whether an attachment can render or
    /// be saved; read the bytes themselves with [`Self::read_blob_range`].
    pub async fn has_file(&self, hash: [u8; 32]) -> Result<bool, RunnerError> {
        self.request(|reply| Command::HasFile { hash, reply }).await
    }

    /// Read JUST the byte range `[offset, offset + len)` of a locally-held blob,
    /// clamped to the blob's size, WITHOUT loading the whole file — the streamed
    /// `harmony-file` Range path so a large `<video>` seeks without buffering the
    /// lot in RAM (#24). `None` if we do not hold the blob (or a read failed).
    pub async fn read_blob_range(
        &self,
        hash: [u8; 32],
        offset: u64,
        len: u64,
    ) -> Result<Option<Vec<u8>>, RunnerError> {
        self.request(|reply| Command::ReadBlobRange {
            hash,
            offset,
            len,
            reply,
        })
        .await
    }

    /// Add a member from their published KeyPackage bytes (host-driven; the
    /// inviter normally does this automatically on receiving a KeyPackage).
    pub async fn add_member(
        &self,
        space: SpaceId,
        key_package: Vec<u8>,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::AddMember {
            space,
            key_package,
            reply,
        })
        .await?
    }

    /// Remove a member by identity.
    pub async fn remove_member(
        &self,
        space: SpaceId,
        identity: IdentityId,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::RemoveMember {
            space,
            identity,
            reply,
        })
        .await?
    }

    /// Rotate our own leaf key in `space` (a commit, like membership changes).
    pub async fn self_update(&self, space: SpaceId) -> Result<(), RunnerError> {
        self.request(|reply| Command::SelfUpdate { space, reply })
            .await?
    }

    /// Start a media call in the VOICE channel `channel` of `space` (each voice
    /// channel holds its own call, a ROOM): the runner marks the space
    /// media-active, registers the default shared track layout (voice + screen),
    /// forces the post-restart epoch advance if needed, and dials + attests a media
    /// connection to every current other member. Frames sent via
    /// [`Self::send_media`] then fan out over those connections. We are in at most
    /// one room per space: a call already active in another channel of `space` is
    /// ended first. Only members of the same room hear and see each other; a room
    /// is NOT a confidentiality boundary (every member of the space holds the
    /// media keys). [`RunnerError::Engine`] with `NotJoined` if we are not an
    /// active member, `NotAVoiceChannel` if `channel` is not a listed voice channel.
    pub async fn start_call(&self, space: SpaceId, channel: ChannelId) -> Result<(), RunnerError> {
        self.request(|reply| Command::StartCall {
            space,
            channel,
            reply,
        })
        .await?
    }

    /// End the media call on `space`: drop its local tracks and tear down every media
    /// connection. Idempotent (a no-op if no call is active).
    pub async fn end_call(&self, space: SpaceId) -> Result<(), RunnerError> {
        self.request(|reply| Command::EndCall { space, reply })
            .await?
    }

    /// Send one encoded media frame on `track` of `space`. `keyframe` marks an
    /// independently-decodable frame. Fire-and-forget at the transport (real-time): a
    /// recipient without an attested connection yet simply misses the frame.
    /// [`RunnerError::MediaRekeying`] is a SOFT refusal during the post-restart epoch
    /// advance — retry shortly. The standard tracks are [`MediaTrackId`] `0` (voice)
    /// and `1` (screen).
    pub async fn send_media(
        &self,
        space: SpaceId,
        track: TrackId,
        payload: Vec<u8>,
        keyframe: bool,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::SendMedia {
            space,
            track,
            payload,
            keyframe,
            reply,
        })
        .await?
    }

    /// Start sharing this peer's screen on `space` (milestone screen-share). The call
    /// must already be active on `space` and a [`ScreenBackend`] must have been injected
    /// at [`Runner::spawn_with_screen`]; otherwise this returns an error / is a no-op warn.
    /// Frames are captured at [`SCREEN_SHARE_FPS`], all-intra H.264 + fMP4 encoded, and
    /// shipped on [`CALL_SCREEN_TRACK`]. Idempotent — re-starting replaces the capture.
    ///
    /// `source` is what to capture: a display or one window, as listed by
    /// `harmony_screen::list_sources` (the app's share picker). If that window is closed
    /// mid-share the runner ends the share itself and emits
    /// [`EngineEvent::ScreenShareEnded`].
    pub async fn start_screen_share(
        &self,
        space: SpaceId,
        source: ShareSourceId,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::StartScreenShare {
            space,
            source,
            reply,
        })
        .await?
    }

    /// Stop sharing this peer's screen on `space`. Idempotent (a no-op if not sharing).
    pub async fn stop_screen_share(&self, space: SpaceId) -> Result<(), RunnerError> {
        self.request(|reply| Command::StopScreenShare { space, reply })
            .await
    }

    /// Start the local audio self-monitor ("hear myself"): the runner pulls mic PCM,
    /// encodes then decodes it, and plays it straight back — entirely LOCAL, NO
    /// network. Lets a user confirm their real microphone, codec, and speaker work
    /// before joining a call. A no-op (logged) if no audio backend is configured.
    ///
    /// Intended for use while NOT in a call: the self-test and a live call both open
    /// the one default mic/speaker and would contend. Stop it before calling.
    pub async fn start_self_test(&self) -> Result<(), RunnerError> {
        self.request(|reply| Command::StartSelfTest { reply }).await
    }

    /// Stop the local audio self-monitor. Idempotent.
    pub async fn stop_self_test(&self) -> Result<(), RunnerError> {
        self.request(|reply| Command::StopSelfTest { reply }).await
    }

    /// A snapshot of `space`'s per-call observability counters (frames/bytes sent &
    /// received, decode errors), or `None` if no call is active there.
    pub async fn call_stats(&self, space: SpaceId) -> Result<Option<CallStats>, RunnerError> {
        self.request(|reply| Command::CallStats { space, reply })
            .await
    }

    /// The decrypted, totally-ordered message history for `space`.
    pub async fn history(&self, space: SpaceId) -> Result<Vec<Message>, RunnerError> {
        self.request(|reply| Command::History { space, reply })
            .await?
    }

    /// One page of `channel`'s feed in `space` (see [`Engine::history_page`]):
    /// up to `limit` lines older than `before` (`None`: the newest) with the
    /// edits, deletes and reactions that target them. Expired messages are left
    /// out, as in [`Self::history`].
    pub async fn history_page(
        &self,
        space: SpaceId,
        channel: ChannelId,
        before: Option<(u64, MessageId)>,
        limit: usize,
    ) -> Result<HistoryPage, RunnerError> {
        self.request(|reply| Command::HistoryPage {
            space,
            channel,
            before,
            limit,
            reply,
        })
        .await?
    }

    /// Every space-wide op of `space` (channel list, custom emoji, calls), which
    /// a view folds whatever page of a channel it shows.
    pub async fn space_meta(&self, space: SpaceId) -> Result<Vec<Message>, RunnerError> {
        self.request(|reply| Command::SpaceMeta { space, reply })
            .await?
    }

    /// Up to `limit` of `channel`'s feed lines newer than the logical clock
    /// `after`, oldest first: what its unread and mention badges count.
    pub async fn channel_lines_after(
        &self,
        space: SpaceId,
        channel: ChannelId,
        after: u64,
        limit: usize,
    ) -> Result<Vec<Message>, RunnerError> {
        self.request(|reply| Command::ChannelLinesAfter {
            space,
            channel,
            after,
            limit,
            reply,
        })
        .await?
    }

    /// The person has seen `channel` of `space` now: every op this device holds
    /// there is read (rule R17), and the person's other devices learn it
    /// through the note to self.
    pub async fn mark_read(&self, space: SpaceId, channel: ChannelId) -> Result<(), RunnerError> {
        self.commands
            .send(Command::MarkRead { space, channel })
            .await
            .map_err(|_| RunnerError::Send)
    }

    /// Start `channel`'s read mark at Lamport time `logical` when it has none (a
    /// read position this app kept before marks named ops by number).
    pub async fn seed_read_mark(
        &self,
        space: SpaceId,
        channel: ChannelId,
        logical: u64,
    ) -> Result<(), RunnerError> {
        self.commands
            .send(Command::SeedReadMark {
                space,
                channel,
                logical,
            })
            .await
            .map_err(|_| RunnerError::Send)
    }

    /// Up to `limit` of `channel`'s unread feed lines (not ours, not read on
    /// any of the person's devices), oldest first: what its badges count.
    pub async fn unread_lines(
        &self,
        space: SpaceId,
        channel: ChannelId,
        limit: usize,
    ) -> Result<Vec<Message>, RunnerError> {
        self.request(|reply| Command::UnreadLines {
            space,
            channel,
            limit,
            reply,
        })
        .await?
    }

    /// One of the person's settings changed on this device: write it into the
    /// note to self so their other devices follow (rule R17). Nothing happens
    /// for a device alone in its account.
    pub async fn set_personal(
        &self,
        entry: harmony_core_types::PersonalEntry,
    ) -> Result<(), RunnerError> {
        self.commands
            .send(Command::SetPersonal { entry })
            .await
            .map_err(|_| RunnerError::Send)
    }

    /// The hash of the latest event of `identity`'s account log as this device
    /// knows it (it changes on every root rotation), or `None` for an account
    /// we never met.
    pub async fn account_head(
        &self,
        identity: IdentityId,
    ) -> Result<Option<[u8; 32]>, RunnerError> {
        self.request(|reply| Command::AccountHead { identity, reply })
            .await
    }

    /// The current MLS epoch for `space`, or `None` if not an active member.
    pub async fn epoch(&self, space: SpaceId) -> Result<Option<u64>, RunnerError> {
        self.request(|reply| Command::Epoch { space, reply }).await
    }

    /// The spaces we are an active member of — for repopulating the UI rail on
    /// restart (a restarted peer is revived from its persisted store, so it is
    /// already a member without re-joining).
    pub async fn spaces(&self) -> Result<Vec<SpaceId>, RunnerError> {
        self.request(|reply| Command::Spaces { reply }).await
    }

    // === Direct conversations (docs/direct-messages.md) ===
    //
    // A conversation is a space of its own (its id is a `SpaceId`), so reading
    // its history and sending in it use the ordinary calls (`history_page`,
    // `send_op` with a `Post` in `ChannelId::GENERAL`). Its frames ride the
    // spaces the two people share; the calls here manage the conversations.
    // `RunnerHandle::spaces` leaves conversations out.

    /// Open the conversation with `peer` and return its id; an existing one is
    /// returned as is. With our own account this is the note to self. With
    /// someone else it sends a REQUEST: up to 5 messages sent before they accept
    /// ride it, and they show once accepted. Fails with
    /// `EngineError::NoSharedSpace` when no space we share lets us send one.
    pub async fn start_direct(&self, peer: IdentityId) -> Result<SpaceId, RunnerError> {
        self.request(|reply| {
            Command::Direct(crate::loop_state::direct::DirectCommand::Start { peer, reply })
        })
        .await?
    }

    /// Accept a request someone sent us ([`DirectStatus::RequestReceived`]).
    pub async fn accept_direct(&self, conversation: SpaceId) -> Result<(), RunnerError> {
        self.request(|reply| {
            Command::Direct(crate::loop_state::direct::DirectCommand::Accept {
                conversation,
                reply,
            })
        })
        .await?
    }

    /// Delete a conversation, or a request sent or received, from this device
    /// (nobody is told). Also what blocking does to an existing conversation.
    pub async fn remove_direct(&self, conversation: SpaceId) -> Result<(), RunnerError> {
        self.request(|reply| {
            Command::Direct(crate::loop_state::direct::DirectCommand::Remove {
                conversation,
                reply,
            })
        })
        .await?
    }

    /// Every conversation and request, newest first.
    pub async fn direct_conversations(&self) -> Result<Vec<DirectSummary>, RunnerError> {
        self.request(|reply| {
            Command::Direct(crate::loop_state::direct::DirectCommand::List { reply })
        })
        .await
    }

    /// Replace who may reach us: blocked accounts (their requests and frames are
    /// dropped unseen) and spaces closed to requests. Not persisted by the
    /// runner: the app keeps it and sets it at every start.
    pub async fn set_direct_policy(&self, policy: DirectPolicy) -> Result<(), RunnerError> {
        self.request(|reply| {
            Command::Direct(crate::loop_state::direct::DirectCommand::SetPolicy { policy, reply })
        })
        .await
    }

    /// The spaces we asked to join whose Welcome has not arrived yet
    /// (DEFERRED.md #8). The runner keeps asking the invite's contacts, also
    /// after a restart; [`Self::leave_space`] cancels a join.
    pub async fn joining_spaces(&self) -> Result<Vec<SpaceId>, RunnerError> {
        self.request(|reply| Command::JoiningSpaces { reply }).await
    }

    /// The contacts for an invite link to `space`: our own address first, then
    /// up to three recently learned members, so the joiner can be admitted by
    /// whichever of them is online (DEFERRED.md #8).
    pub async fn invite_contacts(&self, space: SpaceId) -> Result<Vec<PeerAddr>, RunnerError> {
        self.request(|reply| Command::InviteContacts { space, reply })
            .await
    }

    /// The current MLS roster of `space`: every active member's [`IdentityId`]
    /// (including our own), or an empty vec if we are not a member. Drives the
    /// members sidebar; pair each id with the cached profile for its display look.
    pub async fn members(&self, space: SpaceId) -> Result<Vec<IdentityId>, RunnerError> {
        self.request(|reply| Command::Members { space, reply })
            .await
    }

    /// `space`'s role table as of its current epoch: who owns it, its roles, and
    /// who holds which. A space with no roles has the empty table, in which every
    /// member may do everything.
    pub async fn role_table(
        &self,
        space: SpaceId,
    ) -> Result<harmony_core_types::RoleTable, RunnerError> {
        self.request(|reply| Command::RoleTable { space, reply })
            .await
    }

    /// A snapshot of `space`'s per-member presence (`(identity, online)`). Seeds
    /// the members-sidebar dots on select; live changes arrive as
    /// [`EngineEvent::PresenceChanged`] on the event stream.
    pub async fn presence(&self, space: SpaceId) -> Result<Vec<(IdentityId, bool)>, RunnerError> {
        self.request(|reply| Command::Presence { space, reply })
            .await
    }

    /// Update the store-and-forward TTL backstop (ms) at runtime; plumbs to the
    /// engine's relay. Resolves once applied.
    pub async fn set_ttl_ms(&self, ttl_ms: u64) -> Result<(), RunnerError> {
        self.request(|reply| Command::SetTtl { ttl_ms, reply })
            .await
    }

    /// Set the screen-share quality (capture resolution + frame rate) used for the NEXT
    /// screen share started on this peer. A local preference (does not affect an in-progress
    /// share); resolves once stored.
    pub async fn set_screen_quality(&self, quality: ScreenQuality) -> Result<(), RunnerError> {
        self.request(|reply| Command::SetScreenQuality { quality, reply })
            .await
    }

    /// Say whose screen shares we WATCH on `space` (accounts; empty = none). A sharer
    /// sends its screen frames only to members who watch it, so a member in the call
    /// who is not watching costs it no upload. The runner announces a change at once
    /// and repeats it while the list is non-empty; ending the call or leaving the
    /// space stops watching there. More than
    /// [`MAX_WATCHED_SHARES`](harmony_core_types::MAX_WATCHED_SHARES) sharers is refused.
    pub async fn set_watching(
        &self,
        space: SpaceId,
        sharers: Vec<IdentityId>,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::SetWatching {
            space,
            sharers,
            reply,
        })
        .await?
    }

    /// Set the voice-processing stages for our microphone (DEFERRED.md #69): echo
    /// cancellation, noise suppression and automatic gain, all on by default. Applies at
    /// once to every live call and the self-test (the echo canceller then re-converges in
    /// about a second) and to every later call. A LOCAL capture-side preference: it changes
    /// only the audio we send, never the wire format.
    pub async fn set_voice_processing(&self, settings: VoiceProcessing) -> Result<(), RunnerError> {
        self.request(|reply| Command::SetVoiceProcessing { settings, reply })
            .await
    }

    /// Set the local PLAYBACK volume (mixer gain) for `identity`'s voice: `0.0` locally
    /// mutes that person, `1.0` leaves them unchanged, `~2.0` boosts. A LOCAL listening
    /// preference applied when this peer mixes the call audio — it scales only how loud
    /// `identity` sounds to US, never their capture, the wire, or anyone else's mix.
    /// Global across spaces (keyed by identity); absent/default is unity. Negative
    /// values are clamped to `0.0`.
    /// Tell the runner the app left the screen (`false`) or came back (`true`). Leaving
    /// sends the offline goodbye on every active space and holds the heartbeats back
    /// until we come back, which beats online everywhere at once. The iPhone app calls
    /// this; a desktop app never needs to (it stays online while it runs).
    pub async fn set_foreground(&self, foreground: bool) -> Result<(), RunnerError> {
        self.request(|reply| Command::SetForeground { foreground, reply })
            .await
    }

    pub async fn set_volume(&self, identity: IdentityId, gain: f32) -> Result<(), RunnerError> {
        self.request(|reply| Command::SetVolume {
            identity,
            gain,
            reply,
        })
        .await
    }

    /// Deafen (`true`) or undeafen this device: while deafened no call audio is
    /// played, though calls stay connected and speaking rings still show. Local only;
    /// it does not mute the microphone (the app does that beside it, as Discord does).
    pub async fn set_deafened(&self, deafened: bool) -> Result<(), RunnerError> {
        self.request(|reply| Command::SetDeafened { deafened, reply })
            .await
    }

    /// Set (and broadcast) our own MANUAL presence status: the chosen `state`
    /// (Active/Away/Dnd) + an optional `custom` message. A PRESENTATION overlay on the
    /// automatic online/offline dot — peers colour our dot by `state` and show
    /// `custom` while we are online. The runner stores it (so a (re)connect and the
    /// periodic sweep re-advertise it for late joiners) and broadcasts it to every
    /// active space now. A `custom` over the cap returns
    /// [`RunnerError::Engine`] and changes nothing. DISTINCT from
    /// [`Self::set_profile`]'s bio.
    pub async fn set_status(
        &self,
        state: PresenceState,
        custom: String,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::SetStatus {
            state,
            custom,
            reply,
        })
        .await?
    }

    /// Set (and broadcast) our own display profile: persists it locally, bumping
    /// our profile version, and announces it to every joined space so peers
    /// learn our name/colour/status.
    pub async fn set_profile(
        &self,
        display_name: String,
        color: String,
        status: String,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::SetProfile {
            display_name,
            color,
            status,
            avatar: AvatarChange::Clear,
            reply,
        })
        .await?
    }

    /// Set our display profile WITH an avatar from a raw (untrusted) image. The
    /// runner normalizes it (decode behind a size guard, downscale, re-encode to
    /// PNG), serves it as a content-addressed blob, and attaches the [`AvatarRef`].
    /// A malformed/oversize image returns [`RunnerError::Image`] and changes nothing.
    pub async fn set_profile_with_avatar(
        &self,
        display_name: String,
        color: String,
        status: String,
        avatar_image: Vec<u8>,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::SetProfile {
            display_name,
            color,
            status,
            avatar: AvatarChange::Set(avatar_image),
            reply,
        })
        .await?
    }

    /// Pull `peer`'s latest profile record (for `identity`) directly, out of band
    /// from any space, and fetch its avatar bytes if we do not already hold them.
    /// Resolves once the pull is issued; the resulting profile/avatar updates arrive
    /// as [`EngineEvent`]s on the event stream.
    pub async fn refresh_profile(
        &self,
        identity: IdentityId,
        peer: PeerAddr,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::RefreshProfile {
            identity,
            peer,
            reply,
        })
        .await?
    }

    /// Read a locally-held blob's bytes (e.g. a fetched avatar) by hash, or `None`
    /// if we do not hold it. For the UI to paint an avatar from the blob store.
    pub async fn avatar_bytes(&self, hash: [u8; 32]) -> Result<Option<Vec<u8>>, RunnerError> {
        self.request(|reply| Command::ReadBlob { hash, reply })
            .await
    }

    /// The cached profile for `identity`, or `None` if unknown. Read-through to the
    /// engine's durable profile cache.
    pub async fn profile(
        &self,
        identity: IdentityId,
    ) -> Result<Option<ProfileRecord>, RunnerError> {
        self.request(|reply| Command::Profile { identity, reply })
            .await
    }

    /// Every cached profile — for seeding the GUI's name/colour map on start.
    pub async fn profiles(&self) -> Result<Vec<ProfileRecord>, RunnerError> {
        self.request(|reply| Command::Profiles { reply }).await
    }

    /// Set (and broadcast) our own display profile from the GUI's display-only
    /// inputs, optionally with a raw image to normalize + serve as the avatar. This
    /// is the milestone-1B own-profile-editor entry point: a validation failure
    /// returns the core-types typed error (wrapped in [`RunnerError::Engine`]) for
    /// the GUI to render; the field caps live in `core-types`, never re-implemented
    /// here. A bad/oversize image returns [`RunnerError::Image`] and changes nothing.
    ///
    /// `avatar_source` of `None` KEEPS the current avatar (a text-only edit never
    /// drops the picture); `Some` replaces it. There is no GUI "remove picture"
    /// affordance this milestone, so clearing is not exposed here.
    pub async fn set_own_profile(
        &self,
        display_name: String,
        status: String,
        color: String,
        avatar_source: Option<RawImage>,
    ) -> Result<(), RunnerError> {
        let avatar = match avatar_source {
            Some(raw) => AvatarChange::Set(raw.bytes),
            None => AvatarChange::Keep,
        };
        self.request(|reply| Command::SetProfile {
            display_name,
            color,
            status,
            avatar,
            reply,
        })
        .await?
    }

    /// The display-only [`ProfileView`] for `identity` (cached record + any avatar
    /// bytes we hold), or `None` if we have no record. The GUI rebuilds its view on
    /// each [`EngineEvent::ProfileUpdated`] / [`EngineEvent::AvatarUpdated`].
    pub async fn profile_view(
        &self,
        identity: IdentityId,
    ) -> Result<Option<ProfileView>, RunnerError> {
        self.request(|reply| Command::ProfileView { identity, reply })
            .await
    }

    /// A [`ProfileView`] for every cached profile — the GUI's initial paint.
    pub async fn profile_views(&self) -> Result<Vec<ProfileView>, RunnerError> {
        self.request(|reply| Command::ProfileViews { reply }).await
    }

    /// Open a peer's profile card: returns the CACHED [`ProfileView`] for instant
    /// render AND, when a provider peer is resolvable from shared-space
    /// membership, fires exactly one out-of-band refresh (the fresh record/avatar
    /// then arrive as [`EngineEvent`]s). When no peer is resolvable (offline /
    /// unknown), returns the cached view and performs NO network fetch.
    pub async fn open_peer_profile(
        &self,
        identity: IdentityId,
    ) -> Result<OpenedProfile, RunnerError> {
        self.request(|reply| Command::OpenPeerProfile { identity, reply })
            .await
    }

    /// Re-attempt a failed send: re-broadcast its retained frame and re-confirm. A
    /// no-op if nothing is retained for `message` (already sent, or unknown).
    pub async fn resend(&self, space: SpaceId, message: MessageId) -> Result<(), RunnerError> {
        self.request(|reply| Command::Resend {
            space,
            message,
            reply,
        })
        .await?
    }

    /// Certify `device_key` as another device of our account (the existing
    /// device's half of linking) and announce the updated record on every
    /// space. Returns what the new device needs to finish its keystore.
    /// Requires this device to hold the root.
    pub async fn certify_device(
        &self,
        device_key: SignatureKey,
        label: String,
    ) -> Result<DeviceGrant, RunnerError> {
        self.request(|reply| Command::CertifyDevice {
            device_key,
            label,
            reply,
        })
        .await?
    }

    /// Revoke another device of our account and announce it. Peers drop that
    /// device's frames once they see the record; its MLS leaves are then removed.
    pub async fn revoke_device(&self, device_key: SignatureKey) -> Result<(), RunnerError> {
        self.request(|reply| Command::RevokeDevice { device_key, reply })
            .await?
    }

    /// This account's live devices.
    pub async fn devices(&self) -> Result<OwnDevices, RunnerError> {
        self.request(|reply| Command::Devices { reply }).await
    }

    /// Discard a locally-held (failed) message: drop its retained frame and remove
    /// it from the durable log. Emits [`EngineEvent::MessageDeleted`].
    pub async fn delete_message(
        &self,
        space: SpaceId,
        message: MessageId,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::Delete {
            space,
            message,
            reply,
        })
        .await?
    }

    /// Stop the runner task. Idempotent: a second call (after the task is gone)
    /// is a no-op, never a panic or an error.
    pub async fn shutdown(&self) {
        let _ = self.commands.send(Command::Shutdown).await;
    }

    /// Send a result-bearing command and await its oneshot reply, mapping closed
    /// spaces onto typed errors.
    async fn request<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<T, RunnerError> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(make(tx))
            .await
            .map_err(|_| RunnerError::Send)?;
        rx.await.map_err(|_| RunnerError::Recv)
    }
}

/// Spawns the engine-owning task and returns a [`RunnerHandle`] to drive it.
pub struct Runner;

impl Runner {
    /// Spawn the runner: take ownership of `engine` and `transport`, start the
    /// `select!` loop on a tokio task, and return a cheap handle plus the task's
    /// [`JoinHandle`] (await it after [`RunnerHandle::shutdown`] for a clean
    /// teardown).
    ///
    /// No audio device backend: the voice capture/playback loop does not run, and a
    /// call moves only frames the host explicitly supplies via
    /// [`RunnerHandle::send_media`]. Use [`Self::spawn_with_media`] to attach a
    /// [`MediaBackend`].
    pub fn spawn<S: RunnerStore>(
        engine: Engine<S>,
        transport: IrohTransport,
        config: RunnerConfig,
    ) -> (RunnerHandle, JoinHandle<()>) {
        Self::spawn_with_media(engine, transport, config, None)
    }

    /// Like [`Self::spawn`], but with an optional injected audio device
    /// [`MediaBackend`]. When `media_backend` is `Some`,
    /// [`RunnerHandle::start_call`] wires its `capture`/`playback` into a per-call
    /// encode->[`RunnerHandle::send_media`] / [`EngineEvent::MediaFrame`]->decode->play
    /// loop; `None` is exactly [`Self::spawn`]. Mirrors the transport's `DynSigner`
    /// injection — the backend is NOT on the `Clone + Debug` [`RunnerConfig`].
    pub fn spawn_with_media<S: RunnerStore>(
        engine: Engine<S>,
        transport: IrohTransport,
        config: RunnerConfig,
        media_backend: Option<DynMediaBackend>,
    ) -> (RunnerHandle, JoinHandle<()>) {
        Self::spawn_with_screen(engine, transport, config, media_backend, None)
    }

    /// Like [`Self::spawn_with_media`], but ALSO takes an optional injected
    /// [`ScreenBackend`] (milestone screen-share). When `screen_backend` is `Some`,
    /// [`RunnerHandle::start_screen_share`] wires its `capture` into a per-share
    /// capture->encode->[`RunnerHandle::send_media`] loop on [`CALL_SCREEN_TRACK`]; `None`
    /// is exactly [`Self::spawn_with_media`]. Both backends are injected here (not on the
    /// `Clone + Debug` [`RunnerConfig`]); the app uses this to attach mic+speaker AND screen.
    pub fn spawn_with_screen<S: RunnerStore>(
        engine: Engine<S>,
        transport: IrohTransport,
        config: RunnerConfig,
        media_backend: Option<DynMediaBackend>,
        screen_backend: Option<DynScreenBackend>,
    ) -> (RunnerHandle, JoinHandle<()>) {
        let transport = Arc::new(transport);
        let local_addr = transport.local_peer_addr();

        // Single-consumer receivers, taken once here.
        let inbound = transport.subscribe();
        let direct = transport.subscribe_direct();
        let media = transport.subscribe_media();

        let (command_tx, command_rx) = mpsc::channel(config.command_buffer);
        let (internal_tx, internal_rx) = mpsc::channel(config.command_buffer);
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (media_tx, media_rx) = crate::media_stream::media_stream();
        // Per-share encode-worker → loop segment space (milestone screen-hwencode). Workers
        // clone `screen_tx`; the single `screen_rx` is drained in `run_loop`.
        let (screen_tx, screen_rx) = mpsc::channel(crate::loop_state::SCREEN_SEGMENT_BUFFER);

        let state = LoopState {
            transport: Arc::clone(&transport),
            events: event_tx,
            media_events: media_tx,
            internal_tx,
            tasks: JoinSet::new(),
            send_ack_timeout: config.send_ack_timeout,
            local_addr: local_addr.clone(),
            avatar_dir: config.avatar_dir,
            last_protect_refresh_ms: 0,
            follow: crate::loop_state::private_follow::FollowState::default(),
            linked: crate::loop_state::linked_spaces::LinkedState::default(),
            read_marks: crate::loop_state::read_marks::ReadMarkState::default(),
            settings: crate::loop_state::settings::SettingsState::default(),
            deletion: crate::loop_state::deletion_query::DeletionQueries::default(),
            membership: crate::loop_state::membership::MembershipState {
                welcome_dest: HashMap::new(),
                deleted_seen: HashMap::new(),
                topic_keys: HashMap::new(),
                held_joins: HashMap::new(),
                pending_invites: HashMap::new(),
                keypackage_dest: HashMap::new(),
                joins: HashMap::new(),
                mailbox: HashMap::new(),
                mailbox_schedule: HashMap::new(),
                mailbox_dirty: HashSet::new(),
            },
            admission: crate::loop_state::admission::AdmissionState::default(),
            direct: crate::loop_state::direct::DirectState::default(),
            sync: crate::loop_state::sync::SyncState {
                catch_up_peers: HashMap::new(),
                catch_up_asks: crate::catch_up::CatchUpAsks::default(),
                connectivity_timeout: config.connectivity_timeout,
                catch_up_attempts: config.catch_up_attempts.max(1),
                catch_up_interval: config.catch_up_interval,
                overlay_redial: Default::default(),
            },
            signals: crate::loop_state::signals::SignalState {
                presence_interval: config.presence_interval,
                last_beat_ms: HashMap::new(),
                last_self_msg_ms: HashMap::new(),
                last_typing_ms: HashMap::new(),
                owed_beat_ms: HashMap::new(),
                in_background: false,
                off_screen: false,
            },
            call: crate::loop_state::call::CallState {
                media_spaces: HashSet::new(),
                rooms: HashMap::new(),
                my_join: HashMap::new(),
                peer_rooms: HashMap::new(),
                media_peers: HashMap::new(),
                media_rekey_pending: HashMap::new(),
                media_reserved: BTreeMap::new(),
                media_backend,
                media_io: BTreeMap::new(),
                volumes: BTreeMap::new(),
                deafened: false,
                voice_processing: VoiceProcessing::default(),
                speaking: BTreeMap::new(),
                self_vad: BTreeMap::new(),
                self_test: None,
                call_stats: BTreeMap::new(),
                last_stats_log_ms: 0,
                last_rtt_poll_ms: 0,
                send_backlog: HashMap::new(),
                reach: crate::loop_state::reach::ReachState::default(),
            },
            screen: crate::loop_state::screen::ScreenState {
                screen_backend,
                screen_io: BTreeMap::new(),
                screen_tx,
                screen_generation: 0,
                screen_quality: ScreenQuality::default(),
            },
            watch: crate::loop_state::watch::WatchState::default(),
            depot: crate::loop_state::depot::DepotState {
                backends: config.depot_backends,
                ..Default::default()
            },
            space_icons: crate::loop_state::space_icons::SpaceIconState::default(),
            avatars: crate::loop_state::avatars::AvatarWantState::default(),
            file_wants: crate::loop_state::file_wants::FileWantState::default(),
        };

        let peer: String = local_addr
            .endpoint_pubkey
            .iter()
            .take(3)
            .map(|b| format!("{b:02x}"))
            .collect();
        let span = tracing::info_span!("runner", peer = %peer);
        let join = tokio::spawn(
            run_loop(
                engine,
                state,
                command_rx,
                inbound,
                direct,
                media,
                internal_rx,
                screen_rx,
                config.tick_interval,
            )
            .instrument(span),
        );

        let handle = RunnerHandle {
            commands: command_tx,
            local_addr,
            events: Arc::new(Mutex::new(Some(event_rx))),
            media_events: Arc::new(Mutex::new(Some(media_rx))),
        };
        (handle, join)
    }
}

mod catch_up;
pub mod link;
mod loop_state;
mod media_stream;
pub use crate::media_stream::{
    is_media_event, MediaEvents, MAX_QUEUED_SCREEN_BYTES, MAX_QUEUED_SCREEN_FRAMES,
    MAX_RAW_MEDIA_EVENTS,
};

/// The receiving end of the runner's lossless state stream ([`RunnerHandle::events`]).
pub type StateEvents = mpsc::UnboundedReceiver<EngineEvent>;
pub use crate::catch_up::fresh_relay_instance;
pub use crate::loop_state::depot::DepotBackends;
use crate::loop_state::{run_loop, LoopState};

/// Per-call observability counters, exposed by [`RunnerHandle::call_stats`]. A plain
/// `Copy` struct — no media-internal type crosses the boundary. `sent` is counted as
/// the capture loop encodes+ships a mic frame; `recv`/`decode_errors` as inbound
/// voice frames are decoded for playback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallStats {
    /// Voice frames captured, encoded, and dispatched by the capture loop.
    pub frames_sent: u64,
    /// Voice frames received and decoded for playback.
    pub frames_recv: u64,
    /// Total encoded bytes sent (sum of Opus packet sizes).
    pub bytes_sent: u64,
    /// Total encoded bytes received.
    pub bytes_recv: u64,
    /// Inbound voice frames that failed to decode (dropped).
    pub decode_errors: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_presence_reply_debounce_grows_with_the_space_within_bounds() {
        // Small spaces keep the snappy 4 s reply.
        assert_eq!(presence_reply_debounce_ms(0), PRESENCE_REPLY_DEBOUNCE_MS);
        assert_eq!(presence_reply_debounce_ms(2), PRESENCE_REPLY_DEBOUNCE_MS);
        assert_eq!(presence_reply_debounce_ms(200), PRESENCE_REPLY_DEBOUNCE_MS);
        // Past that it holds each peer near 50 received beats per second...
        assert_eq!(presence_reply_debounce_ms(500), 10_000);
        for members in [250usize, 500, 1_000, 1_500] {
            let beats_per_s = members as f64 * 1_000.0 / presence_reply_debounce_ms(members) as f64;
            assert!(
                beats_per_s <= 50.0 + f64::EPSILON,
                "{members}: {beats_per_s}"
            );
        }
        // ...and never waits longer than the ceiling.
        assert_eq!(
            presence_reply_debounce_ms(100_000),
            PRESENCE_REPLY_DEBOUNCE_MAX_MS
        );
        assert_eq!(
            presence_reply_debounce_ms(usize::MAX),
            PRESENCE_REPLY_DEBOUNCE_MAX_MS
        );
    }

    /// Encode a fresh PNG of `w`x`h` so a test has a valid image to normalize.
    fn png(w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbImage::from_fn(w, h, |x, y| {
            image::Rgb([(x % 256) as u8, (y % 256) as u8, 128])
        });
        let mut bytes = Vec::new();
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut Cursor::new(&mut bytes), ImageFormat::Png)
            .expect("encode test png");
        bytes
    }

    /// Acceptance #7: a valid image normalizes to <= cap and the target square.
    #[test]
    fn normalizes_a_valid_image_to_target_dims_and_cap() {
        let (bytes, mime) = normalize_avatar_image(&png(640, 400)).expect("normalize");
        assert_eq!(mime, AvatarMime::Png);
        assert!(
            bytes.len() as u32 <= MAX_AVATAR_BYTES,
            "normalized avatar is within the cap"
        );
        let decoded = image::load_from_memory(&bytes).expect("re-decode normalized");
        assert_eq!(
            (decoded.width(), decoded.height()),
            (AVATAR_TARGET_DIM, AVATAR_TARGET_DIM),
            "downscaled to the target square"
        );
    }

    /// Acceptance #7: a malformed image returns a typed error, never a panic.
    #[test]
    fn malformed_image_is_a_typed_error() {
        let err = normalize_avatar_image(b"definitely not an image").unwrap_err();
        assert!(matches!(err, RunnerError::Image(_)));
    }

    /// Acceptance #7: input over the pre-decode size guard is a typed error (we
    /// never hand oversize bytes to the decoder).
    #[test]
    fn oversize_source_is_rejected_before_decode() {
        let huge = vec![0u8; MAX_AVATAR_SOURCE_BYTES + 1];
        let err = normalize_avatar_image(&huge).unwrap_err();
        assert!(matches!(err, RunnerError::Image(_)));
    }

    /// A dialable-but-fake address for resolution tests (no network).
    fn addr(seed: u8) -> PeerAddr {
        PeerAddr {
            endpoint_pubkey: [seed; 32],
            direct_addrs: Vec::new(),
            relay_url: None,
        }
    }

    /// Acceptance #2 (pure core): a provider resolves to exactly one peer when the
    /// target shares a space that has a learned peer, and to `None` otherwise — so
    /// `OpenPeerProfile` fires at most one refresh and never spams a fetch when no
    /// provider is known.
    #[test]
    fn first_learned_peer_resolves_one_or_none() {
        let ch = |s: &str| SpaceId::from_label(s);
        let mut peers: HashMap<SpaceId, Vec<PeerAddr>> = HashMap::new();
        peers.insert(ch("general"), vec![addr(1), addr(2)]);
        peers.insert(ch("random"), vec![addr(3)]);

        // A member space with peers -> the FIRST of its peers, exactly one.
        assert_eq!(first_learned_peer(&[ch("general")], &peers), Some(addr(1)));
        // No member spaces -> no provider (no network fetch).
        assert_eq!(first_learned_peer(&[], &peers), None);
        // A member space we have no learned peers for -> no provider.
        assert_eq!(first_learned_peer(&[ch("empty")], &peers), None);
        // Falls through to the first member space that HAS a peer.
        assert_eq!(
            first_learned_peer(&[ch("empty"), ch("random")], &peers),
            Some(addr(3))
        );
    }

    #[test]
    fn hex32_is_lowercase_64_chars() {
        assert_eq!(
            hex32(&[0xab; 32]),
            "abababababababababababababababababababababababababababababababab"
        );
        assert_eq!(hex32(&[0u8; 32]).len(), 64);
    }

    /// Acceptance #4: the GUI-facing view-model carries DISPLAY data only. These
    /// destructurings name every field exhaustively, so adding a protocol field
    /// (signature / version / `updated_ms` / a `PeerHint`/transport type) to any of
    /// them stops this test compiling — a compile-time purity guard.
    #[test]
    fn view_model_is_display_only() {
        let view = ProfileView {
            identity: IdentityId([0u8; 32]),
            display_name: String::new(),
            status: String::new(),
            color: String::new(),
            avatar: None,
        };
        let ProfileView {
            identity: _,
            display_name: _,
            status: _,
            color: _,
            avatar,
        } = view;
        if let Some(image) = avatar {
            let AvatarImage {
                mime: _,
                hash: _,
                size: _,
            } = image;
        }
        let RawImage {
            bytes: _,
            mime_hint: _,
        } = RawImage {
            bytes: Vec::new(),
            mime_hint: None,
        };
    }
}
