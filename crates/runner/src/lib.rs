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
//! over: inbound channel frames, inbound direct (key-exchange / catch-up) blobs,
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
//! KeyPackages and Welcomes cannot ride a channel broadcast: a KeyPackage's
//! recipient is choosing whether to admit a newcomer, and a Welcome's recipient
//! is not a channel member yet, so neither is reachable on the overlay. The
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
//! its target out of band"), so the runner keeps that small per-channel routing
//! context. The engine allows only ONE in-flight commit per channel, so a Welcome
//! release is unambiguous ONLY if the runner never has two adds outstanding for a
//! channel at once. The runner therefore SERIALIZES invites: concurrent join
//! requests for a channel are queued ([`LoopState::pending_invites`]) and issued
//! one at a time, each recording its invitee's reply address atomically with its
//! add, so the single outstanding Welcome always routes to the right newcomer. A
//! KeyPackage from an identity that is ALREADY a member is a reconnect, not a new
//! join, and is skipped (re-adding fails MLS's duplicate-key check). See
//! `tests/runner.rs`.
//!
//! # Catch-up delivery and connectivity
//! Catch-up (PULL of missed frames on rejoin) also rides the direct channel. A
//! freshly (re)joined endpoint is not promptly integrated into an existing gossip
//! mesh — empirically its broadcasts may not reach established members for a long
//! time, and theirs may not reach it (only anti-entropy re-floods get through).
//! Broadcasting the catch-up request and hoping for a broadcast reply is
//! therefore unreliable exactly when it matters most. So the runner sends the
//! relay-framed catch-up REQUEST point-to-point to the channel's bootstrap peers,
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
//! strand heals over the direct channel exactly like a rejoin, and the recovered
//! epoch is persisted (the engine snapshots group state as it applies the missed
//! commit), so a later restart does not re-strand the peer.
//!
//! A restarted member (revived by [`Engine::new`] over its persisted store) is
//! already in the group, so [`RunnerHandle::join_channel`] just reconnects the
//! transport and schedules the same catch-up — no key-package / welcome dance.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use harmony_core_types::{
    AvatarMime, AvatarRef, CallEvent, ChannelId, Content, FileRef, IdentityId, Message, MessageId,
    ProfileRecord, AVATAR_TARGET_DIM, MAX_AVATAR_BYTES,
};
use harmony_engine::{
    Engine, EngineEvent, EngineStep, FileEffect, KeyExchange, OutboundMedia, PeerHint,
    ProfileEffect, TrackId, TrackKind,
};
use harmony_media_io::{OpusVoiceCodec, VoiceCodec, FRAME_MS, FRAME_SAMPLES};
use harmony_store::{ChannelPeerStore, GroupStateStore, MessageLog, ProfileStore, RelayMarkStore};
use harmony_transport::{
    DirectFrame, IncomingFrame, IrohTransport, MediaInbound, PeerAddr, Transport, TransportError,
};

/// Re-exported media-plane track types so a host can drive [`RunnerHandle::send_media`]
/// without depending on `harmony-media-core` directly.
pub use harmony_engine::{TrackId as MediaTrackId, TrackKind as MediaTrackKind};

/// Re-exported audio device seam (milestone runner-media-loop) so a host can
/// implement [`MediaBackend`] — its real cpal capture/playback backends (M3) — without
/// depending on `harmony-media-io` directly.
pub use harmony_media_io::{AudioSink, AudioSource};

/// The default shared call track layout — the negotiation stand-in (DEFERRED.md #42).
/// `media-core`'s track-kind namespace is call-GLOBAL (a peer can only RECEIVE a kind
/// it has itself registered), so every peer registers this SAME layout on
/// [`RunnerHandle::start_call`], letting a sender's track kind match what receivers
/// expect. Real per-sender negotiated track descriptions are deferred. Public so a
/// host (and tests) can name the track to [`RunnerHandle::send_media`].
pub const CALL_VOICE_TRACK: TrackId = TrackId(0);
/// See [`CALL_VOICE_TRACK`]. Screen frames are emitted on receipt (no jitter buffer).
pub const CALL_SCREEN_TRACK: TrackId = TrackId(1);

/// The audio device backend the runner's voice capture/playback loops sit behind
/// (milestone runner-media-loop). It mirrors the transport's `DynSigner` injection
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

use image::{imageops::FilterType, ImageFormat};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tracing::Instrument;

/// Default cadence for the engine's `tick` — the ONLY background timer in the
/// system. ~1s comfortably finalizes uncontested commits and prunes the relay
/// without busy-spinning.
const DEFAULT_TICK_INTERVAL: Duration = Duration::from_secs(1);

/// Default bound on awaiting transport connectivity before a catch-up request.
const DEFAULT_CONNECTIVITY_TIMEOUT: Duration = Duration::from_secs(10);

/// Default number of catch-up requests fired (spaced) after a (re)join. Catch-up
/// is idempotent; a few attempts ride over a request/response dropped by
/// best-effort gossip while the freshly-joined mesh is still warming up.
const DEFAULT_CATCH_UP_ATTEMPTS: u32 = 4;

/// Default spacing between those catch-up attempts.
const DEFAULT_CATCH_UP_INTERVAL: Duration = Duration::from_millis(400);

/// Default grace window for a `send_text` to land on a live overlay before it is
/// reported failed. Long enough for a just-reconnected mesh to surface a neighbor,
/// short enough that a truly severed peer learns it quickly.
const DEFAULT_SEND_ACK_TIMEOUT: Duration = Duration::from_secs(5);

/// Default mpsc depth for commands and the event stream.
const DEFAULT_BUFFER: usize = 1024;

/// Default minimum gap since our last activity (a sent message OR a sent beat) on
/// a channel before the periodic sweep sends another heartbeat there: a message
/// already proves we are online, so we only ping a channel we have been quiet on.
/// Must stay comfortably under the engine's presence freshness window.
const DEFAULT_PRESENCE_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// How often the periodic presence sweep RUNS (it only actually beats a channel
/// whose last activity is older than [`RunnerConfig::presence_interval`]). A fine
/// cadence so a quiet channel is pinged promptly once it crosses that gap.
const PRESENCE_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Minimum gap between presence beats we send on a channel in RESPONSE to learning
/// a peer came online (the reply handshake). Coalesces the burst when several peers
/// appear at once, while still replying within a few seconds.
const PRESENCE_REPLY_DEBOUNCE_MS: u64 = 4_000;

/// How long a file blob fetch may run before we give up and report it failed.
/// Bounds a dial to an OFFLINE sender (iroh's own dial timeout is much longer), so
/// the UI shows "couldn't download · try again" promptly instead of hanging on
/// "downloading…", and a stuck dial does not linger against the shared endpoint.
const FILE_FETCH_TIMEOUT: Duration = Duration::from_secs(20);

/// Minimum gap between periodic recomputes of the blob GC keep-set (the hashes the
/// transport must protect: files referenced by a live message + avatars). It scans
/// the log, so it is throttled; event-driven refreshes (after a send / a fetch
/// completing) cover newly-added blobs promptly between ticks.
const PROTECT_REFRESH_INTERVAL_MS: u64 = 10_000;

/// Minimum gap between per-call observability heartbeat logs (milestone media-live).
/// ~2 s gives a readable rate of sent/recv counters during a live call without
/// flooding the log.
const CALL_STATS_LOG_INTERVAL_MS: u64 = 2_000;

/// Hard cap on the RAW (encoded) bytes of an uploaded image we will even attempt
/// to decode — a guard against decode bombs applied BEFORE the bytes reach the
/// decoder. The decoded + re-encoded result is separately bounded by
/// [`MAX_AVATAR_BYTES`].
const MAX_AVATAR_SOURCE_BYTES: usize = 8 * 1024 * 1024;

/// Decode an untrusted image, downscale it to the [`AVATAR_TARGET_DIM`] square, and
/// re-encode it to PNG, returning the normalized bytes + their [`AvatarMime`].
///
/// This is the ONE place raw image bytes are handled; it lives in the runner (the
/// impure shell), never the engine. Pure CPU and total: a malformed or oversize
/// image yields a typed [`RunnerError::Image`], never a panic. The encoded output
/// is rejected if it exceeds [`MAX_AVATAR_BYTES`].
fn normalize_avatar_image(input: &[u8]) -> Result<(Vec<u8>, AvatarMime), RunnerError> {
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
fn encode_peer(addr: &PeerAddr) -> PeerHint {
    PeerHint(postcard::to_allocvec(addr).unwrap_or_default())
}

/// Decode a [`PeerHint`] the engine handed back on an effect into a dialable
/// [`PeerAddr`]. `None` if the bytes are corrupt (we encoded them, so this is a bug
/// rather than untrusted input).
fn decode_peer(hint: &PeerHint) -> Option<PeerAddr> {
    postcard::from_bytes(&hint.0).ok()
}

/// Resolve ONE provider peer for an out-of-band profile pull: the first learned
/// peer of the first `member_channels` entry that has any. Pure (no I/O), so the
/// "exactly one provider when resolvable, none otherwise" rule (acceptance #2) is
/// unit-testable offline. `member_channels` is the caller-filtered set of channels
/// the target identity is a member of.
fn first_learned_peer(
    member_channels: &[ChannelId],
    peers: &HashMap<ChannelId, Vec<PeerAddr>>,
) -> Option<PeerAddr> {
    member_channels
        .iter()
        .find_map(|channel| peers.get(channel).and_then(|list| list.first()).cloned())
}

/// Lowercase hex of a 32-byte hash — the filename our own avatar is persisted under.
fn hex32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Trait alias for the durable stores the engine is generic over, plus the
/// `Send + 'static` the runner's task needs.
pub trait RunnerStore:
    MessageLog + GroupStateStore + RelayMarkStore + ProfileStore + ChannelPeerStore + Send + 'static
{
}
impl<S> RunnerStore for S where
    S: MessageLog
        + GroupStateStore
        + RelayMarkStore
        + ProfileStore
        + ChannelPeerStore
        + Send
        + 'static
{
}

/// Tunables for the runner shell (distinct from [`harmony_engine::EngineConfig`],
/// which the caller bakes into the [`Engine`] it hands to [`Runner::spawn`]).
#[derive(Clone, Debug)]
pub struct RunnerConfig {
    /// How often to call [`Engine::tick`] (real wall-clock cadence).
    pub tick_interval: Duration,
    /// How long to wait for a channel's first neighbor before giving up on a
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
    /// Minimum gap since our last activity on a channel (a sent message or a sent
    /// beat) before the periodic sweep heartbeats it again — so a channel we are
    /// actively chatting on is not pinged redundantly. Keep well under the engine's
    /// presence freshness window. Event-driven beats (reconnect, reply handshake)
    /// are NOT bound by this.
    pub presence_interval: Duration,
    /// Depth of the command mpsc.
    pub command_buffer: usize,
    /// Depth of the event stream mpsc.
    pub event_buffer: usize,
    /// Where to persist our OWN normalized avatar bytes, keyed by hex hash, so they
    /// can be re-served after a restart wipes the in-memory blob store. `None`
    /// disables the shim (no persistence, no re-serve). STOPGAP pending the durable
    /// `FsStore` (DEFERRED.md #24); see [`LoopState::reserve_own_avatar`].
    pub avatar_dir: Option<std::path::PathBuf>,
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
            event_buffer: DEFAULT_BUFFER,
            avatar_dir: None,
        }
    }
}

/// Typed runner errors. Wraps the source error of every layer it drives; the
/// loop never panics, and closed channels surface as [`RunnerError::Send`] /
/// [`RunnerError::Recv`] rather than an unwrap.
#[derive(Debug, Error)]
pub enum RunnerError {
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
    NoInviter(ChannelId),
    #[error("avatar image normalization error: {0}")]
    Image(String),
    #[error("file attachment error: {0}")]
    File(String),
    /// A SOFT, transient refusal: a channel resumed from a persisted store at restart
    /// must advance its MLS epoch once before media may be sent (the ACTIVE
    /// nonce-safety invariant — a fresh epoch => fresh `base_key` => SFrame CTR=0 is
    /// safe again; DEFERRED.md #51/#58). The runner forces that one epoch advance; the
    /// caller simply retries the send once it completes (no frame was emitted).
    #[error("media call keys are re-keying after restart on channel {0:?}; retry shortly")]
    MediaRekeying(ChannelId),
}

// === Display-only view-model (the GUI boundary, milestone 1B) ===
//
// These types are what the GUI sees instead of a `ProfileRecord`. They carry ONLY
// render-relevant data — there is, by construction, NO signature, version,
// `updated_ms`, `PeerHint`/`PeerAddr`, or any iroh/openmls/postcard type on them.
// Acceptance #4 pins this with a destructuring assertion in the tests below; if a
// protocol field is ever added here, that test stops compiling.

/// Decoded avatar image bytes, ready for the GUI to render (e.g. as a base64 data
/// URI). The bytes are the endpoint of a fetch/serve — surfacing them here never
/// puts them back on any propagation path (the 1A CORE INVARIANT).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvatarImage {
    pub mime: AvatarMime,
    pub bytes: Vec<u8>,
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
fn mime_for_name(name: &str) -> String {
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
struct KxEnvelope {
    /// Where to reach the sender for a reply (e.g. the inviter's Welcome).
    from: PeerAddr,
    artifact: KxArtifact,
}

/// The artifact inside a [`KxEnvelope`]. The first two mirror [`KeyExchange`]
/// (owning their bytes for the wire); the last two carry relay-control frames
/// point-to-point.
///
/// # Why catch-up rides the direct channel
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
enum KxArtifact {
    KeyPackage {
        channel: ChannelId,
        bytes: Vec<u8>,
    },
    Welcome {
        channel: ChannelId,
        bytes: Vec<u8>,
    },
    /// A relay-framed catch-up REQUEST, addressed to a member. The receiver feeds
    /// `frame` to the engine and sends the resulting batch back to the envelope's
    /// `from` address.
    CatchUpRequest {
        channel: ChannelId,
        frame: Vec<u8>,
    },
    /// A relay-framed catch-up BATCH, addressed back to the requester, replayed
    /// in order by the engine.
    CatchUpBatch {
        channel: ChannelId,
        frame: Vec<u8>,
    },
}

/// One queued join request awaiting its turn to be added to a channel.
///
/// Adds are serialized per channel — only one membership commit (hence one
/// outstanding Welcome) may be in flight at a time, because the engine does not
/// name a Welcome's recipient and the runner must keep the channel->reply mapping
/// unambiguous. Concurrent requests for the same channel wait here until the
/// in-flight add finalizes (see [`LoopState::pump_invites`]).
struct PendingInvite {
    /// The would-be member's identity, read from their key package. Lets us skip a
    /// redundant add if the identity is admitted before its turn comes up.
    invitee: IdentityId,
    /// Their published KeyPackage bytes, fed to [`Engine::add_member`].
    key_package: Vec<u8>,
    /// Where to send the Welcome once this add's commit finalizes.
    reply: PeerAddr,
}

/// How a [`Command::SetProfile`] treats the avatar — a tri-state so editing a text
/// field never silently drops an existing picture. `Keep` re-attaches the current
/// [`AvatarRef`] (the bytes are already served/persisted); `Clear` removes it;
/// `Set` normalizes + serves new image bytes. (The engine's record always carries
/// `Option<AvatarRef>`; this just decides which to sign into the bumped record.)
enum AvatarChange {
    Keep,
    Clear,
    Set(Vec<u8>),
}

/// Commands sent from a [`RunnerHandle`] to the engine-owning task.
enum Command {
    CreateChannel {
        channel: ChannelId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    JoinChannel {
        channel: ChannelId,
        bootstrap: Vec<PeerAddr>,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    LeaveChannel {
        channel: ChannelId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    SendText {
        channel: ChannelId,
        text: String,
        /// Author-chosen auto-deletion window (`None` = keep forever).
        lifetime_ms: Option<u64>,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Send a file attachment: serve the bytes as a blob, then broadcast a
    /// [`Content::File`] message carrying only the [`FileRef`] metadata.
    SendFile {
        channel: ChannelId,
        file: RawFile,
        lifetime_ms: Option<u64>,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Fetch (on click) the bytes of the file attached to `message` — used when the
    /// auto-fetch on receipt could not resolve a provider (sender was offline).
    FetchFile {
        channel: ChannelId,
        message: MessageId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Read a file blob's bytes from the LOCAL store (for rendering/download), or
    /// `None` if we do not hold them yet.
    FileBytes {
        hash: [u8; 32],
        reply: oneshot::Sender<Option<Vec<u8>>>,
    },
    AddMember {
        channel: ChannelId,
        key_package: Vec<u8>,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    RemoveMember {
        channel: ChannelId,
        identity: IdentityId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    SelfUpdate {
        channel: ChannelId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Start a media call on `channel`: mark it media-active, register the default
    /// shared track layout, force the post-restart epoch advance if needed, and dial
    /// + attest a media connection to every current other member.
    StartCall {
        channel: ChannelId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// End the media call on `channel`: drop its tracks and tear down every media
    /// connection. Idempotent.
    EndCall {
        channel: ChannelId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Send one encoded media frame on `track` of `channel` (SFrame-protected by the
    /// engine, fanned out over the attested media connections). Gated by the active
    /// nonce-safety re-key after a restart ([`RunnerError::MediaRekeying`]).
    SendMedia {
        channel: ChannelId,
        track: TrackId,
        payload: Vec<u8>,
        keyframe: bool,
        reply: oneshot::Sender<Result<(), RunnerError>>,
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
    /// Read a snapshot of `channel`'s per-call observability counters, or `None` if
    /// no call is active there.
    CallStats {
        channel: ChannelId,
        reply: oneshot::Sender<Option<CallStats>>,
    },
    History {
        channel: ChannelId,
        reply: oneshot::Sender<Result<Vec<Message>, RunnerError>>,
    },
    Epoch {
        channel: ChannelId,
        reply: oneshot::Sender<Option<u64>>,
    },
    /// Read the channels we are an active member of (to repopulate the UI rail on
    /// restart). A pure engine read; produces no effects.
    Channels {
        reply: oneshot::Sender<Vec<ChannelId>>,
    },
    /// Read the current MLS roster of `channel` (every active member's identity,
    /// or empty if we are not a member). Drives the members sidebar. A pure engine
    /// read; produces no effects.
    Members {
        channel: ChannelId,
        reply: oneshot::Sender<Vec<IdentityId>>,
    },
    /// Read a snapshot of `channel`'s per-member presence (`(identity, online)` for
    /// every member we have heard a beat from). Seeds the members-sidebar dots on
    /// channel select; live changes arrive via [`EngineEvent::PresenceChanged`].
    Presence {
        channel: ChannelId,
        reply: oneshot::Sender<Vec<(IdentityId, bool)>>,
    },
    /// Update the store-and-forward TTL backstop (ms) at runtime, plumbing to the
    /// engine's relay. A pure control knob; produces no effects.
    SetTtl {
        ttl_ms: u64,
        reply: oneshot::Sender<()>,
    },
    /// Set our own display profile (bumps version, persists, announces to all
    /// joined channels, re-publishes the record to the profile responder). When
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
    /// from any channel), then fetch its avatar bytes if needed.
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
    /// a provider peer is resolvable from shared-channel membership, fire exactly
    /// one out-of-band refresh (record pull + avatar fetch). No resolvable peer ⇒
    /// return the cached view and perform NO network fetch.
    OpenPeerProfile {
        identity: IdentityId,
        reply: oneshot::Sender<OpenedProfile>,
    },
    /// Re-broadcast a previously-failed message's RETAINED frame (same bytes, so no
    /// new MLS generation and no duplicate id), and re-run send confirmation.
    Resend {
        channel: ChannelId,
        message: MessageId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Discard a locally-held (failed) message: drop its retained frame and remove
    /// it from the durable log (emits [`EngineEvent::MessageDeleted`]).
    Delete {
        channel: ChannelId,
        message: MessageId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    Shutdown,
}

/// Work the loop schedules for itself once an external precondition (e.g.
/// connectivity) is met. Kept on a SEPARATE channel from [`Command`] so that the
/// loop's own internal sender does not keep the external command channel alive:
/// when every [`RunnerHandle`] drops, the command channel closes and the loop
/// exits.
enum Internal {
    /// Connectivity for `channel` is up; issue a catch-up request now.
    CatchUp(ChannelId),
    /// The outcome of confirming a `send_text`: whether its frame reached a live
    /// overlay within the grace window. Reported from a detached waiter so the
    /// `select!` loop can emit the matching UI event and manage the retained frame.
    SendOutcome {
        channel: ChannelId,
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
    /// File bytes for `hash` were fetched + transport-verified; feed them to the
    /// engine for its own hash re-verification.
    FileFetched { hash: [u8; 32], bytes: Vec<u8> },
    /// A file fetch for `hash` failed; let the engine surface a diagnostic.
    FileFetchFailed { hash: [u8; 32], reason: String },
    /// A profile-record pull for `identity` failed (provider unreachable, or it held
    /// no record). Surfaced as a SOFT [`EngineEvent::ProfileRefreshFailed`] so the
    /// profile card can show a "couldn't refresh" affordance — never a hard error.
    ProfileRefreshFailed {
        identity: IdentityId,
        reason: String,
    },
    /// `channel`'s overlay just gained connectivity (we have a gossip neighbour).
    /// Reported by the connection watcher so the loop can announce our presence
    /// immediately on (re)connect, instead of waiting for the periodic sweep.
    ConnectivityUp(ChannelId),
}

/// A cheap, cloneable async handle to a running [`Runner`]. The GUI drives the
/// engine entirely through this; every method maps a command onto the loop and,
/// where a result is expected, awaits a oneshot reply.
#[derive(Clone)]
pub struct RunnerHandle {
    commands: mpsc::Sender<Command>,
    /// This peer's transport address, captured once at spawn (static after bind).
    local_addr: PeerAddr,
    /// The single event-stream receiver, handed out once by [`Self::events`].
    events: Arc<Mutex<Option<mpsc::Receiver<EngineEvent>>>>,
}

impl RunnerHandle {
    /// This peer's transport [`PeerAddr`], to hand to others out of band so they
    /// can bootstrap to us.
    pub fn local_peer_addr(&self) -> PeerAddr {
        self.local_addr.clone()
    }

    /// Take the stream of [`EngineEvent`]s. Single-consumer: returns `Some` the
    /// first time and `None` after (hold on to the first receiver).
    pub fn events(&self) -> Option<mpsc::Receiver<EngineEvent>> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Found a brand-new channel (we are its sole member) and subscribe its
    /// overlay so others can reach us.
    pub async fn create_channel(&self, channel: ChannelId) -> Result<(), RunnerError> {
        self.request(|reply| Command::CreateChannel { channel, reply })
            .await?
    }

    /// Join `channel`, bootstrapping the overlay to `bootstrap`. If we are
    /// already a member (e.g. a restart revived us from the persisted store) this
    /// just reconnects and schedules catch-up; otherwise it publishes a
    /// KeyPackage to the first bootstrap peer and the Welcome it sends back
    /// completes the join.
    pub async fn join_channel(
        &self,
        channel: ChannelId,
        bootstrap: Vec<PeerAddr>,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::JoinChannel {
            channel,
            bootstrap,
            reply,
        })
        .await?
    }

    /// Leave `channel`: unsubscribe its overlay, drop the runner's per-channel
    /// routing state, and have the engine purge all local state (membership,
    /// history, relay buffers/marks, learned peers) — emitting
    /// [`EngineEvent::ChannelLeft`]. A LOCAL leave: other members are not notified
    /// (no MLS removal), so they still see this peer as a member until they too
    /// leave. Idempotent.
    pub async fn leave_channel(&self, channel: ChannelId) -> Result<(), RunnerError> {
        self.request(|reply| Command::LeaveChannel { channel, reply })
            .await?
    }

    /// Send text to a channel, kept forever (no auto-deletion).
    pub async fn send_text(&self, channel: ChannelId, text: String) -> Result<(), RunnerError> {
        self.send_text_with_lifetime(channel, text, None).await
    }

    /// Send text with an author-chosen auto-deletion window (`lifetime_ms`): every
    /// peer (and we ourselves) deletes the message once the window elapses. `None`
    /// keeps it forever. The cap/validation is none beyond what the engine applies.
    pub async fn send_text_with_lifetime(
        &self,
        channel: ChannelId,
        text: String,
        lifetime_ms: Option<u64>,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::SendText {
            channel,
            text,
            lifetime_ms,
            reply,
        })
        .await?
    }

    /// Send a file attachment with an auto-deletion window: the runner serves the
    /// bytes as a blob and broadcasts a `Content::File` message carrying only the
    /// metadata. Receivers fetch the bytes on demand. Returns the engine's typed
    /// error if the file is invalid (e.g. over the size cap).
    pub async fn send_file(
        &self,
        channel: ChannelId,
        file: RawFile,
        lifetime_ms: Option<u64>,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::SendFile {
            channel,
            file,
            lifetime_ms,
            reply,
        })
        .await?
    }

    /// Fetch (on click) the bytes of the file attached to `message` — for when the
    /// sender was offline at receipt time. Resolves a provider from shared-channel
    /// membership; a no-op if none is reachable. Bytes arriving emit
    /// `EngineEvent::FileAvailable`.
    pub async fn fetch_file(
        &self,
        channel: ChannelId,
        message: MessageId,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::FetchFile {
            channel,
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

    /// Add a member from their published KeyPackage bytes (host-driven; the
    /// inviter normally does this automatically on receiving a KeyPackage).
    pub async fn add_member(
        &self,
        channel: ChannelId,
        key_package: Vec<u8>,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::AddMember {
            channel,
            key_package,
            reply,
        })
        .await?
    }

    /// Remove a member by identity.
    pub async fn remove_member(
        &self,
        channel: ChannelId,
        identity: IdentityId,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::RemoveMember {
            channel,
            identity,
            reply,
        })
        .await?
    }

    /// Rotate our own leaf key in `channel` (a commit, like membership changes).
    pub async fn self_update(&self, channel: ChannelId) -> Result<(), RunnerError> {
        self.request(|reply| Command::SelfUpdate { channel, reply })
            .await?
    }

    /// Start a media call on `channel`: the runner marks it media-active, registers the
    /// default shared track layout (voice + screen), forces the post-restart epoch
    /// advance if needed, and dials + attests a media connection to every current other
    /// member. Frames sent via [`Self::send_media`] then fan out over those
    /// connections. [`RunnerError::Engine`] (`NotJoined`) if we are not an active member.
    pub async fn start_call(&self, channel: ChannelId) -> Result<(), RunnerError> {
        self.request(|reply| Command::StartCall { channel, reply })
            .await?
    }

    /// End the media call on `channel`: drop its local tracks and tear down every media
    /// connection. Idempotent (a no-op if no call is active).
    pub async fn end_call(&self, channel: ChannelId) -> Result<(), RunnerError> {
        self.request(|reply| Command::EndCall { channel, reply })
            .await?
    }

    /// Send one encoded media frame on `track` of `channel`. `keyframe` marks an
    /// independently-decodable frame. Fire-and-forget at the transport (real-time): a
    /// recipient without an attested connection yet simply misses the frame.
    /// [`RunnerError::MediaRekeying`] is a SOFT refusal during the post-restart epoch
    /// advance — retry shortly. The standard tracks are [`MediaTrackId`] `0` (voice)
    /// and `1` (screen).
    pub async fn send_media(
        &self,
        channel: ChannelId,
        track: TrackId,
        payload: Vec<u8>,
        keyframe: bool,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::SendMedia {
            channel,
            track,
            payload,
            keyframe,
            reply,
        })
        .await?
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

    /// A snapshot of `channel`'s per-call observability counters (frames/bytes sent &
    /// received, decode errors), or `None` if no call is active there.
    pub async fn call_stats(&self, channel: ChannelId) -> Result<Option<CallStats>, RunnerError> {
        self.request(|reply| Command::CallStats { channel, reply })
            .await
    }

    /// The decrypted, totally-ordered message history for `channel`.
    pub async fn history(&self, channel: ChannelId) -> Result<Vec<Message>, RunnerError> {
        self.request(|reply| Command::History { channel, reply })
            .await?
    }

    /// The current MLS epoch for `channel`, or `None` if not an active member.
    pub async fn epoch(&self, channel: ChannelId) -> Result<Option<u64>, RunnerError> {
        self.request(|reply| Command::Epoch { channel, reply })
            .await
    }

    /// The channels we are an active member of — for repopulating the UI rail on
    /// restart (a restarted peer is revived from its persisted store, so it is
    /// already a member without re-joining).
    pub async fn channels(&self) -> Result<Vec<ChannelId>, RunnerError> {
        self.request(|reply| Command::Channels { reply }).await
    }

    /// The current MLS roster of `channel`: every active member's [`IdentityId`]
    /// (including our own), or an empty vec if we are not a member. Drives the
    /// members sidebar; pair each id with the cached profile for its display look.
    pub async fn members(&self, channel: ChannelId) -> Result<Vec<IdentityId>, RunnerError> {
        self.request(|reply| Command::Members { channel, reply })
            .await
    }

    /// A snapshot of `channel`'s per-member presence (`(identity, online)`). Seeds
    /// the members-sidebar dots on select; live changes arrive as
    /// [`EngineEvent::PresenceChanged`] on the event stream.
    pub async fn presence(
        &self,
        channel: ChannelId,
    ) -> Result<Vec<(IdentityId, bool)>, RunnerError> {
        self.request(|reply| Command::Presence { channel, reply })
            .await
    }

    /// Update the store-and-forward TTL backstop (ms) at runtime; plumbs to the
    /// engine's relay. Resolves once applied.
    pub async fn set_ttl_ms(&self, ttl_ms: u64) -> Result<(), RunnerError> {
        self.request(|reply| Command::SetTtl { ttl_ms, reply })
            .await
    }

    /// Set (and broadcast) our own display profile: persists it locally, bumping
    /// our profile version, and announces it to every joined channel so peers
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
    /// from any channel, and fetch its avatar bytes if we do not already hold them.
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
    /// render AND, when a provider peer is resolvable from shared-channel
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
    pub async fn resend(&self, channel: ChannelId, message: MessageId) -> Result<(), RunnerError> {
        self.request(|reply| Command::Resend {
            channel,
            message,
            reply,
        })
        .await?
    }

    /// Discard a locally-held (failed) message: drop its retained frame and remove
    /// it from the durable log. Emits [`EngineEvent::MessageDeleted`].
    pub async fn delete_message(
        &self,
        channel: ChannelId,
        message: MessageId,
    ) -> Result<(), RunnerError> {
        self.request(|reply| Command::Delete {
            channel,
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
    /// channels onto typed errors.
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
    /// [`MediaBackend`] (milestone runner-media-loop). When `media_backend` is `Some`,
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
        let transport = Arc::new(transport);
        let local_addr = transport.local_peer_addr();

        // Single-consumer receivers, taken once here.
        let inbound = transport.subscribe();
        let direct = transport.subscribe_direct();
        let media = transport.subscribe_media();

        let (command_tx, command_rx) = mpsc::channel(config.command_buffer);
        let (internal_tx, internal_rx) = mpsc::channel(config.command_buffer);
        let (event_tx, event_rx) = mpsc::channel(config.event_buffer);

        let state = LoopState {
            transport: Arc::clone(&transport),
            events: event_tx,
            internal_tx,
            welcome_dest: HashMap::new(),
            pending_invites: HashMap::new(),
            keypackage_dest: HashMap::new(),
            catch_up_peers: HashMap::new(),
            tasks: JoinSet::new(),
            connectivity_timeout: config.connectivity_timeout,
            catch_up_attempts: config.catch_up_attempts.max(1),
            catch_up_interval: config.catch_up_interval,
            send_ack_timeout: config.send_ack_timeout,
            local_addr: local_addr.clone(),
            avatar_dir: config.avatar_dir,
            presence_interval: config.presence_interval,
            last_beat_ms: HashMap::new(),
            last_self_msg_ms: HashMap::new(),
            last_protect_refresh_ms: 0,
            media_channels: HashSet::new(),
            media_peers: HashMap::new(),
            media_rekey_pending: HashMap::new(),
            media_backend,
            media_io: BTreeMap::new(),
            self_test: None,
            call_stats: BTreeMap::new(),
            last_stats_log_ms: 0,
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
                config.tick_interval,
            )
            .instrument(span),
        );

        let handle = RunnerHandle {
            commands: command_tx,
            local_addr,
            events: Arc::new(Mutex::new(Some(event_rx))),
        };
        (handle, join)
    }
}

/// Per-call audio I/O for ONE media-active channel (milestone runner-media-loop).
/// Present ONLY when a [`MediaBackend`] was injected; with no backend the runner's
/// `media_io` map stays empty and no capture/playback loop runs.
///
/// One `encoder` per call (the local mic stream) and one `decoder` per remote
/// `sender` — Opus carries inter-frame state, so each direction/stream needs its own
/// codec (and `OpusVoiceCodec` is `Send` but NOT `Sync`). Decoders are created LAZILY
/// on the first [`EngineEvent::MediaFrame`] from a sender. The `source`/`sink` are the
/// injected device seam; dropping this whole struct (on `end_call` / leave) stops both.
struct MediaCallIo {
    /// The single local-mic encoder for this call.
    encoder: OpusVoiceCodec,
    /// Per-remote-sender decoders, created on first frame (Opus is stateful per stream).
    decoders: BTreeMap<IdentityId, OpusVoiceCodec>,
    /// The injected capture source (the mic). Polled once per 20 ms capture tick.
    source: Box<dyn AudioSource + Send>,
    /// The injected playback sink (the speaker). Fed each decoded inbound voice frame.
    sink: Box<dyn AudioSink + Send>,
}

/// Local audio self-monitor ("hear myself") state (milestone media-live). Pulls mic
/// PCM, encodes, decodes, and plays it back LOCALLY — NO network — so a user can
/// confirm their real mic + codec + speaker work before joining a call. One
/// [`OpusVoiceCodec`] suffices (its encoder/decoder states are independent). Built
/// from the injected [`MediaBackend`]; absent when self-test is off or no backend.
/// It contends with a real call for the single device, so it is meant to be used
/// while NOT in a call (documented on [`RunnerHandle::start_self_test`]).
struct SelfTestIo {
    source: Box<dyn AudioSource + Send>,
    sink: Box<dyn AudioSink + Send>,
    codec: OpusVoiceCodec,
}

/// Per-call observability counters (milestone media-live), exposed by
/// [`RunnerHandle::call_stats`]. A plain `Copy` struct — no media-internal type
/// crosses the boundary. `sent` is counted as the capture loop encodes+ships a mic
/// frame; `recv`/`decode_errors` as inbound voice frames are decoded for playback.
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

/// Everything the loop touches besides the engine and its input streams. Kept in
/// one struct so the per-event handlers can be `&mut self` methods that borrow
/// the engine separately (avoiding partial-borrow churn in the `select!`).
struct LoopState {
    transport: Arc<IrohTransport>,
    events: mpsc::Sender<EngineEvent>,
    internal_tx: mpsc::Sender<Internal>,
    /// Per-channel: where to send the Welcome once our add-commit finalizes (the
    /// invitee's reply address, learned from their KeyPackage envelope). At most
    /// one entry per channel — set when an add is issued, cleared when its Welcome
    /// routes — because invites are serialized one at a time (see
    /// [`Self::pending_invites`]).
    welcome_dest: HashMap<ChannelId, PeerAddr>,
    /// Per-channel FIFO of join requests not yet issued. Drained one add at a time
    /// (a finalized commit frees the next), so two concurrent joiners never collide
    /// over the single per-channel Welcome route. See [`Self::pump_invites`].
    pending_invites: HashMap<ChannelId, VecDeque<PendingInvite>>,
    /// Per-channel: where to send the KeyPackage we are about to publish (the
    /// inviter, i.e. the first bootstrap peer of a join).
    keypackage_dest: HashMap<ChannelId, PeerAddr>,
    /// Per-channel: the bootstrap peers to request catch-up from point-to-point
    /// (see [`KxArtifact`]). Recorded on (re)join.
    catch_up_peers: HashMap<ChannelId, Vec<PeerAddr>>,
    /// Detached helper tasks (connectivity-gated catch-up waiters, direct sends).
    /// Owned here so shutdown can abort them — no leaks.
    tasks: JoinSet<()>,
    connectivity_timeout: Duration,
    catch_up_attempts: u32,
    catch_up_interval: Duration,
    send_ack_timeout: Duration,
    local_addr: PeerAddr,
    /// Where our OWN normalized avatar bytes are persisted for cross-restart
    /// re-serve (see [`Self::reserve_own_avatar`]). `None` disables the shim.
    avatar_dir: Option<std::path::PathBuf>,
    /// Minimum gap since last activity before the periodic sweep re-beats a channel
    /// (see [`Self::on_presence_tick`]).
    presence_interval: Duration,
    /// Per-channel wall-clock ms of the last presence beat WE sent there. Drives the
    /// periodic throttle (with [`Self::last_self_msg_ms`]) and the reply-handshake
    /// debounce.
    last_beat_ms: HashMap<ChannelId, u64>,
    /// Per-channel wall-clock ms of the last chat message WE sent there. A message
    /// announces our liveness, so it defers the next periodic heartbeat.
    last_self_msg_ms: HashMap<ChannelId, u64>,
    /// `now_ms` of the last blob GC keep-set push to the transport (throttle anchor).
    last_protect_refresh_ms: u64,
    /// Channels with an ACTIVE local media call (set by [`Self::do_start_call`], cleared
    /// by [`Self::do_end_call`] / leave). Drives outbound dispatch, inbound channel
    /// attribution, and which channels get media connections established.
    media_channels: HashSet<ChannelId>,
    /// Per-media-active-channel: the OTHER members we have dialed a media connection to.
    /// Diffed against the live roster each tick (and on reconnect) so a new member is
    /// connected and a departed one is `disconnect_media`'d. Excludes self.
    media_peers: HashMap<ChannelId, HashSet<IdentityId>>,
    /// ACTIVE nonce-safety gate (DEFERRED.md #51/#58): channels revived from the
    /// persisted store at STARTUP, mapped to their persisted MLS epoch. Media MUST NOT
    /// be sent on such a channel until its epoch advances past this (a fresh epoch =>
    /// fresh `base_key` => SFrame CTR=0 safe). Cleared once the epoch has advanced;
    /// populated ONLY at startup (a restart), never on reconnect.
    media_rekey_pending: HashMap<ChannelId, u64>,
    /// The injected audio device backend, or `None` (no capture/playback loop). When
    /// `Some`, [`Self::do_start_call`] builds a [`MediaCallIo`] per call and the 20 ms
    /// capture tick + inbound-playback interception run; when `None` (the
    /// [`Runner::spawn`] default) `media_io` stays empty and behavior is unchanged.
    media_backend: Option<DynMediaBackend>,
    /// Per-media-active-channel audio I/O (BTree for deterministic iteration). Populated
    /// by [`Self::do_start_call`] ONLY when [`Self::media_backend`] is `Some`; an entry is
    /// dropped (stopping its capture/playback) on `end_call` / leave.
    media_io: BTreeMap<ChannelId, MediaCallIo>,
    /// The local audio self-monitor ("hear myself"), or `None` when off. Built from
    /// [`Self::media_backend`]; serviced in [`Self::on_capture_tick`], bypassing the
    /// network entirely. See [`SelfTestIo`].
    self_test: Option<SelfTestIo>,
    /// Per-media-active-channel observability counters (milestone media-live). Inserted
    /// by [`Self::do_start_call`], dropped on `end_call` / leave, surfaced via
    /// [`RunnerHandle::call_stats`], and logged as an INFO heartbeat on [`Self::on_tick`].
    call_stats: BTreeMap<ChannelId, CallStats>,
    /// `now_ms` of the last call-stats heartbeat log (throttle anchor, ~2 s cadence).
    last_stats_log_ms: u64,
}

/// Real wall clock as milliseconds since the Unix epoch — the impure time source
/// fed INTO every engine call so the engine itself stays deterministic.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Sleep until `deadline`, or park forever if `None`. The media-poll branch of the
/// `select!` uses this so it fires exactly when a media-active channel next needs
/// `tick` servicing (a due voice frame / loss / GC; see
/// [`LoopState::next_media_deadline`]) and otherwise never wakes the loop.
async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending::<()>().await,
    }
}

/// The one tokio task. Owns the engine by value; `select!`s over every input and
/// routes each to a handler that ends in [`LoopState::drain`].
#[allow(clippy::too_many_arguments)]
async fn run_loop<S: RunnerStore>(
    mut engine: Engine<S>,
    mut state: LoopState,
    mut commands: mpsc::Receiver<Command>,
    mut inbound: mpsc::Receiver<IncomingFrame>,
    mut direct: mpsc::Receiver<DirectFrame>,
    mut media: mpsc::Receiver<MediaInbound>,
    mut internal: mpsc::Receiver<Internal>,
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

    // Restore our own profile to the in-memory transport state a restart wiped:
    // re-publish the persisted record to the profile responder (so peers can pull it
    // before any edit) and re-serve its avatar bytes from disk. BEFORE serving any
    // request. Read the engine synchronously so the await holds no `&Engine` borrow.
    let own_profile = engine.own_profile();
    state.restore_own_profile(own_profile).await;
    // Publish the initial blob GC keep-set BEFORE the store's first GC run (one
    // interval out), so revived files/avatars are protected from the first sweep.
    state.refresh_protected_blobs(&engine);

    // ACTIVE nonce-safety (DEFERRED.md #51/#58): every channel revived from the
    // persisted store resumed at a possibly-already-used MLS epoch. Mark each so media
    // send is gated until its epoch advances (a fresh epoch => fresh base_key => SFrame
    // CTR=0 is safe). The advance itself is forced lazily, on the first call after
    // restart — NOT here and NOT on reconnect (which leaves the running protector's
    // in-memory CTR intact). See [`LoopState::ensure_media_ready`].
    for channel in engine.active_channels() {
        if let Some(epoch) = engine.epoch(&channel) {
            state.media_rekey_pending.insert(channel, epoch);
        }
    }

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
            _ = sleep_until_opt(media_deadline) => state.on_media_tick(&mut engine).await,
        }
    }

    // Best-effort goodbye: tell every channel we are going offline BEFORE we tear
    // the transport down, so peers flip our dot immediately instead of waiting for
    // the staleness sweep.
    state.broadcast_goodbye(&mut engine).await;
    // Clean teardown: abort detached helpers, then close the transport.
    state.tasks.shutdown().await;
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
        // Untrusted transport hint, ignored by the engine (see `on_inbound`).
        let hint = IdentityId(blob.sender);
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
            KxArtifact::Welcome { channel, bytes } => {
                self.learn_peer(engine, &channel, from);
                match engine.join_from_welcome(&channel, &bytes, now_ms()) {
                    Ok(step) => {
                        self.drain(step).await;
                        // The inline catch-up request from `join_from_welcome`
                        // rides gossip and may not reach an existing member; the
                        // scheduled one delivers point-to-point. Both idempotent.
                        self.schedule_catch_up(channel);
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, channel = ?channel, "could not join from welcome");
                    }
                }
            }
            KxArtifact::CatchUpRequest { channel, frame } => {
                // A (re)joining peer is pulling history from us — remember its
                // (possibly new) address so we can re-dial it later.
                self.learn_peer(engine, &channel, from.clone());
                // Feed its request to the engine and send the resulting batch
                // STRAIGHT BACK to it (not via broadcast), so the answer does not
                // depend on the mesh.
                match engine.handle_inbound(&channel, &hint, &frame, now_ms()) {
                    Ok(step) => {
                        self.drain_events(step.events);
                        for out in step.outbound {
                            self.direct_send(
                                from.clone(),
                                KxArtifact::CatchUpBatch {
                                    channel: out.channel,
                                    frame: out.frame,
                                },
                            );
                        }
                        for kx in step.key_exchange {
                            self.deliver_key_exchange(kx);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, channel = ?channel, "could not answer catch-up request");
                    }
                }
            }
            KxArtifact::CatchUpBatch { channel, frame } => {
                // The answer to our catch-up came from a member — remember it.
                self.learn_peer(engine, &channel, from);
                // Replay the batch in order through the engine.
                tracing::debug!(
                    channel = ?channel,
                    bytes = frame.len(),
                    "catch-up: received batch"
                );
                match engine.handle_inbound(&channel, &hint, &frame, now_ms()) {
                    Ok(step) => {
                        // A replayed batch may carry profile announces; fetch their
                        // avatars too (the ref-only announce never pulls bytes).
                        self.auto_fetch_avatars(engine, &step);
                        self.drain(step).await;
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
        let MediaInbound { sender, frame } = inbound;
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
        sender: &IdentityId,
    ) -> Option<ChannelId> {
        let matches: Vec<ChannelId> = self
            .media_channels
            .iter()
            .filter(|channel| engine.is_member(channel, sender))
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
                                self.direct_send(
                                    peer.clone(),
                                    KxArtifact::CatchUpRequest {
                                        channel: out.channel.clone(),
                                        frame: out.frame.clone(),
                                    },
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, channel = ?channel, "catch-up request failed");
                }
            },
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
                self.refresh_protected_blobs(engine);
            }
            Internal::AvatarFetchFailed { hash, reason } => {
                let step = engine.on_avatar_fetch_failed(hash, reason);
                self.drain(step).await;
            }
            Internal::FileFetched { hash, bytes } => {
                let step = engine.on_file_fetched(hash, &bytes);
                self.drain(step).await;
                // Protect the freshly-fetched file before the next GC could sweep it.
                self.refresh_protected_blobs(engine);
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
                // online right away rather than waiting for the periodic sweep.
                self.beat_channel(engine, &channel, true).await;
                // If a call is active here, the media connection(s) may have dropped
                // with the overlay — re-dial + re-attest every current other member.
                // `connect_media` replaces a live connection, so this is safe to repeat.
                // It is TRANSPORT-only (no MLS commit), so it NEVER advances the epoch:
                // reconnect must not trigger the post-restart nonce-safety re-key (that
                // is a process-RESTART concern, DEFERRED.md #58).
                if self.media_channels.contains(&channel) {
                    let me = engine.identity().clone();
                    let members: Vec<IdentityId> = engine
                        .members(&channel)
                        .into_iter()
                        .filter(|m| *m != me)
                        .collect();
                    self.media_connect_members(&channel, members.iter().cloned());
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
    }

    /// Broadcast one presence beat on `channel` and record that we announced there
    /// (so the periodic sweep and reply debounce see it). The engine emits an
    /// `origin`-less live [`Outbound`] (no send-outcome tracking); a beat that
    /// cannot reach the overlay is simply lost — fine for an ephemeral signal.
    async fn beat_channel<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: &ChannelId,
        online: bool,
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
                self.beat_channel(engine, &channel, true).await;
            }
        }
    }

    /// Broadcast a clean-quit goodbye (offline beat) on every active channel.
    async fn broadcast_goodbye<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        for channel in engine.active_channels() {
            self.beat_channel(engine, &channel, false).await;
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
                self.beat_channel(engine, &channel, true).await;
            }
        }
    }

    // === Command helpers ===

    async fn do_create<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
    ) -> Result<(), RunnerError> {
        // Subscribe the overlay (we are the founder: no bootstrap peers) so we
        // can receive joiners' traffic and serve catch-up.
        self.transport.join_channel(&channel, &[]).await?;
        self.watch_connection(channel.clone());
        let step = engine.create_channel(&channel)?;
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

        self.transport.join_channel(&channel, &dial).await?;
        self.persist_peers(engine, &channel);
        self.watch_connection(channel.clone());

        // Already a member (e.g. a restart revived us): just reconnect and pull
        // anything we missed once connectivity exists. No key-package dance.
        if engine.epoch(&channel).is_some() {
            tracing::debug!(
                channel = ?channel,
                peers = dial.len(),
                "reconnect (already a member): re-subscribed overlay, scheduling catch-up"
            );
            self.schedule_catch_up(channel);
            return Ok(());
        }

        // Fresh join: the FIRST caller-provided bootstrap peer is our inviter.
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
        // Forget every per-channel routing entry (catch-up peers, invite routing).
        self.catch_up_peers.remove(&channel);
        self.welcome_dest.remove(&channel);
        self.keypackage_dest.remove(&channel);
        self.pending_invites.remove(&channel);
        // Purge the engine's local state for the channel; emits ChannelLeft (the
        // engine also drops any messages still queued behind a pending commit).
        let step = engine.leave_channel(&channel)?;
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
                // Protect the just-served blob before the next GC could sweep it.
                self.refresh_protected_blobs(engine);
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
        let author = engine
            .history(&channel)?
            .into_iter()
            .find(|m| m.id == message)
            .map(|m| m.author);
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
                // (stopgap pending FsStore, DEFERRED.md #24). Best-effort: a write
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
    /// its render fields plus the avatar BYTES if we hold them locally (read from
    /// the blob store by hash). `None` if `record` is `None`. The bytes surfaced
    /// here are the endpoint of a fetch/serve — this never re-propagates them.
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
                    .read_blob(reference.hash)
                    .await
                    .map(|bytes| AvatarImage {
                        mime: reference.mime,
                        bytes,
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
        let files: Vec<(ChannelId, MessageId, IdentityId)> = step
            .events
            .iter()
            .filter_map(|event| match event {
                EngineEvent::MessageReceived(message) => match &message.content {
                    Content::File(_) if message.author != me => Some((
                        message.channel.clone(),
                        message.id.clone(),
                        message.author.clone(),
                    )),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        for (channel, message, author) in files {
            if let Some(peer) = self.resolve_provider(engine, &author) {
                match engine.fetch_file_if_missing(&channel, &message, encode_peer(&peer)) {
                    Ok(step) => {
                        for effect in step.file_io {
                            self.dispatch_file_effect(effect);
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "auto file fetch failed"),
                }
            }
        }
    }

    // === Own-avatar re-serve shim (stopgap pending FsStore, DEFERRED.md #24) ===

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
    /// persisted profile: re-publish the record to the profile responder (so peers
    /// can pull it before we make any edit), then re-serve its avatar bytes from
    /// disk. Takes the OWNED record (read synchronously) so it does not hold a
    /// `&Engine` borrow across its `.await`s. A no-op if we have set no profile.
    async fn restore_own_profile(&mut self, record: Option<ProfileRecord>) {
        let Some(record) = record else {
            return;
        };
        match postcard::to_allocvec(&record) {
            Ok(bytes) => self
                .transport
                .publish_profile_record(record.identity.0, bytes),
            Err(e) => {
                tracing::warn!(error = %e, "could not re-publish own profile record on startup")
            }
        }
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
        if self.transport.read_blob(reference.hash).await.is_some() {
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
            ProfileEffect::PublishOwnProfileRecord { record } => {
                match postcard::to_allocvec(&record) {
                    Ok(bytes) => self
                        .transport
                        .publish_profile_record(record.identity.0, bytes),
                    Err(e) => tracing::warn!(error = %e, "could not encode own profile record"),
                }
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
                    // Bound the fetch: dialing an offline sender otherwise hangs far
                    // longer than a user will wait, and pins endpoint resources.
                    let outcome = match tokio::time::timeout(
                        FILE_FETCH_TIMEOUT,
                        transport.fetch_file(&addr, file.hash, file.size),
                    )
                    .await
                    {
                        Ok(Ok(bytes)) => Internal::FileFetched {
                            hash: file.hash,
                            bytes,
                        },
                        Ok(Err(e)) => Internal::FileFetchFailed {
                            hash: file.hash,
                            reason: e.to_string(),
                        },
                        Err(_) => Internal::FileFetchFailed {
                            hash: file.hash,
                            reason: "timed out (sender may be offline)".to_string(),
                        },
                    };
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
        let me = engine.identity().clone();
        let members: Vec<IdentityId> = engine
            .members(&channel)
            .into_iter()
            .filter(|m| *m != me)
            .collect();
        self.media_connect_members(&channel, members.iter().cloned());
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
            for member in peers {
                let transport = Arc::clone(&self.transport);
                self.tasks
                    .spawn(async move { transport.disconnect_media(member).await });
            }
        }
        // Drop the audio device loop (stops capture + playback for this call). No-op when
        // no backend was wired. `do_leave` reaches this via [`Self::do_end_call`].
        self.media_io.remove(&channel);
        self.call_stats.remove(&channel);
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
        match engine.send_media(&channel, track, &payload, keyframe, now_ms()) {
            Ok(step) => {
                self.drain(step).await;
                Ok(())
            }
            Err(e) => Err(RunnerError::Engine(e)),
        }
    }

    /// ACTIVE nonce-safety gate (DEFERRED.md #51/#58). A channel revived from a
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

    /// Establish (dial + attest) a media connection to each of `members` for `channel`.
    /// The learned-peer book holds addresses WITHOUT an identity binding (the endpoint
    /// key is distinct from the messaging identity, items 14/17), so we try every
    /// learned candidate and let [`IrohTransport::connect_media`]'s attestation accept
    /// the one that proves the expected identity and reject the rest (a benign liveness
    /// miss). Detached + fire-and-forget so a slow handshake never blocks the loop.
    fn media_connect_members(
        &mut self,
        channel: &ChannelId,
        members: impl Iterator<Item = IdentityId>,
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
                    match transport.connect_media(&addr, member.clone()).await {
                        Ok(()) => return, // attested as the expected member
                        Err(e) => {
                            tracing::trace!(error = %e, "media dial candidate failed; trying next");
                        }
                    }
                }
                tracing::debug!("no reachable, attesting media address for a call member");
            });
        }
    }

    /// Reconcile each media-active channel's transport connections with its live MLS
    /// roster: dial a newly-added member, `disconnect_media` a departed one, and tear a
    /// call down entirely if the channel is no longer active (left). Called every tick —
    /// a membership change surfaces as an event that carries no identity, so the runner
    /// diffs the roster here instead. Steady state (no change) does no work.
    fn sync_all_media_connections<S: RunnerStore>(&mut self, engine: &Engine<S>) {
        let me = engine.identity().clone();
        let channels: Vec<ChannelId> = self.media_channels.iter().cloned().collect();
        for channel in channels {
            // Channel no longer active (we left it): drop the call.
            if engine.epoch(&channel).is_none() {
                self.media_channels.remove(&channel);
                self.media_io.remove(&channel);
                self.call_stats.remove(&channel);
                if let Some(peers) = self.media_peers.remove(&channel) {
                    for member in peers {
                        let transport = Arc::clone(&self.transport);
                        self.tasks
                            .spawn(async move { transport.disconnect_media(member).await });
                    }
                }
                continue;
            }
            let current: HashSet<IdentityId> = engine
                .members(&channel)
                .into_iter()
                .filter(|m| *m != me)
                .collect();
            let previous = self.media_peers.get(&channel).cloned().unwrap_or_default();
            let added: Vec<IdentityId> = current.difference(&previous).cloned().collect();
            if !added.is_empty() {
                self.media_connect_members(&channel, added.into_iter());
            }
            for member in previous.difference(&current).cloned() {
                let transport = Arc::clone(&self.transport);
                self.tasks
                    .spawn(async move { transport.disconnect_media(member).await });
            }
            self.media_peers.insert(channel, current);
        }
    }

    /// Dispatch one [`OutboundMedia`] over the attested media carrier: send the SAME
    /// opaque (already-SFrame-encrypted) frame to each recipient identity as a detached,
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

    /// The 20 ms voice CAPTURE tick (milestone runner-media-loop): for each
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
        // Phase 1: pull one frame per media-active channel and encode it. Only borrows
        // `media_io` (no `await`), so no engine/`self` borrow is held across a suspend.
        let mut encoded: Vec<(ChannelId, Vec<u8>)> = Vec::new();
        for (channel, io) in self.media_io.iter_mut() {
            let pcm = match io.source.next_frame() {
                Some(pcm) => pcm,
                None => continue, // mic produced nothing this tick (silence/exhausted)
            };
            match io.encoder.encode(&pcm) {
                Ok(bytes) => encoded.push((channel.clone(), bytes)),
                Err(e) => {
                    tracing::warn!(error = %e, ?channel, "voice encode failed; frame dropped")
                }
            }
        }
        // Phase 2: gate + send + drain. No `media_io` borrow held across these `await`s.
        for (channel, bytes) in encoded {
            // Same post-restart nonce-safety gate the explicit send uses: a closed gate
            // drops this frame (do not buffer) until the epoch advances.
            if !self.ensure_media_ready(engine, &channel).await {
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

    /// Decode inbound VOICE frames/losses into the matching call's audio sink (milestone
    /// runner-media-loop). Called from [`Self::drain`] BEFORE events are forwarded; the
    /// events are still forwarded afterward (unchanged). A no-op when no call has an
    /// audio backend (`media_io` empty). Decode/conceal errors warn and drop the frame (a
    /// liveness loss, never an abort).
    ///
    /// - [`EngineEvent::MediaFrame`] on [`CALL_VOICE_TRACK`]: get-or-create the
    ///   per-`sender` decoder (Opus is stateful per stream), decode into an exactly
    ///   [`FRAME_SAMPLES`]-long buffer, and play the written samples.
    /// - [`EngineEvent::MediaLoss`] on [`CALL_VOICE_TRACK`]: run Opus PLC (`conceal`) for
    ///   the gap — but ONLY if a decoder already exists (a loss before any frame has no
    ///   stream state to conceal against, so it is a no-op).
    fn play_media_events(&mut self, events: &[EngineEvent]) {
        if self.media_io.is_empty() {
            return;
        }
        for event in events {
            match event {
                EngineEvent::MediaFrame {
                    channel,
                    sender,
                    track,
                    payload,
                    ..
                } if *track == CALL_VOICE_TRACK => {
                    // All `media_io` use is in this block, returning whether the frame
                    // decoded — so the `call_stats` update below borrows a disjoint field.
                    let decoded = {
                        let io = match self.media_io.get_mut(channel) {
                            Some(io) => io,
                            None => continue,
                        };
                        // Lazily create the per-sender decoder (construction is fallible).
                        if !io.decoders.contains_key(sender) {
                            match OpusVoiceCodec::new() {
                                Ok(dec) => {
                                    io.decoders.insert(sender.clone(), dec);
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "voice decoder init failed; frame dropped");
                                    continue;
                                }
                            }
                        }
                        let decoder = match io.decoders.get_mut(sender) {
                            Some(dec) => dec,
                            None => continue, // just inserted; unreachable
                        };
                        // libopus treats `out.len()` as the max frame size, so decode into
                        // an EXACTLY-`FRAME_SAMPLES` buffer (not a larger reused one).
                        let mut out = [0i16; FRAME_SAMPLES];
                        match decoder.decode(payload, &mut out) {
                            Ok(n) => {
                                if let Some(frame) = out.get(..n) {
                                    io.sink.play_frame(frame);
                                }
                                true
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "voice decode failed; frame dropped");
                                false
                            }
                        }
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
                    sender,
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
                    let written = {
                        let decoder = match io.decoders.get_mut(sender) {
                            Some(dec) => dec,
                            None => continue,
                        };
                        match decoder.conceal(&mut out) {
                            Ok(n) => Some(n),
                            Err(e) => {
                                tracing::warn!(error = %e, "voice conceal failed; loss slot dropped");
                                None
                            }
                        }
                    };
                    if let Some(n) = written {
                        if let Some(frame) = out.get(..n) {
                            io.sink.play_frame(frame);
                        }
                    }
                }
                _ => {}
            }
        }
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
        // Unverified read of the would-be member's identity (the real add in
        // `Engine::add_member` re-validates the package). Undecodable -> drop.
        let invitee = match engine.key_package_identity(&key_package) {
            Ok(id) => id,
            Err(e) => {
                tracing::warn!(error = %e, channel = ?channel, "undecodable key package; ignoring join request");
                return;
            }
        };
        // BUG 1 (inviter side): an identity already in the group is RECONNECTING,
        // not joining new. Re-adding it errors, so skip the add entirely.
        if engine.is_member(&channel, &invitee) {
            tracing::info!(
                channel = ?channel,
                "key package from an existing member; skipping add (reconnect, not a new join)"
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
            if engine.is_member(channel, &invite.invitee) {
                tracing::info!(channel = ?channel, "queued invitee already a member; skipping add");
                continue;
            }
            // Record where THIS add's Welcome goes, ATOMICALLY with issuing it. The
            // in-flight gate above guarantees we never clobber an entry whose
            // Welcome is still pending.
            self.welcome_dest
                .insert(channel.clone(), invite.reply.clone());
            match engine.add_member(channel, &invite.key_package, now_ms()) {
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
        // Media-plane playback (milestone runner-media-loop): decode inbound voice
        // frames into the call's audio sink BEFORE the events are forwarded. The events
        // are still forwarded afterward (a future "who's talking" indicator uses them).
        // A no-op when no call has an audio backend.
        self.play_media_events(&step.events);
        self.drain_events(step.events);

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
            KeyExchange::Welcome { channel, bytes } => match self.welcome_dest.remove(&channel) {
                Some(dest) => self.direct_send(dest, KxArtifact::Welcome { channel, bytes }),
                None => {
                    tracing::warn!(channel = ?channel, "no invitee recorded for welcome; cannot route");
                }
            },
        }
    }

    /// Wrap `artifact` in an envelope (with our reply-to address) and send it to
    /// `dest` over the transport's direct channel. Spawned detached so a dial
    /// never stalls the loop.
    fn direct_send(&mut self, dest: PeerAddr, artifact: KxArtifact) {
        let envelope = KxEnvelope {
            from: self.local_addr.clone(),
            artifact,
        };
        let payload = match postcard::to_allocvec(&envelope) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "failed to encode direct envelope");
                return;
            }
        };
        let transport = Arc::clone(&self.transport);
        self.tasks.spawn(async move {
            if let Err(e) = transport.send_direct(&dest, payload).await {
                tracing::warn!(error = %e, "failed to deliver direct artifact");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    /// target shares a channel that has a learned peer, and to `None` otherwise — so
    /// `OpenPeerProfile` fires at most one refresh and never spams a fetch when no
    /// provider is known.
    #[test]
    fn first_learned_peer_resolves_one_or_none() {
        let ch = |s: &str| ChannelId(s.to_string());
        let mut peers: HashMap<ChannelId, Vec<PeerAddr>> = HashMap::new();
        peers.insert(ch("general"), vec![addr(1), addr(2)]);
        peers.insert(ch("random"), vec![addr(3)]);

        // A member channel with peers -> the FIRST of its peers, exactly one.
        assert_eq!(first_learned_peer(&[ch("general")], &peers), Some(addr(1)));
        // No member channels -> no provider (no network fetch).
        assert_eq!(first_learned_peer(&[], &peers), None);
        // A member channel we have no learned peers for -> no provider.
        assert_eq!(first_learned_peer(&[ch("empty")], &peers), None);
        // Falls through to the first member channel that HAS a peer.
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
            let AvatarImage { mime: _, bytes: _ } = image;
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
