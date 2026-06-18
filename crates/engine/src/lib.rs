//! The headless client core: a synchronous, **sans-io** decision/state machine
//! that wires identity + crypto + relay + store + ordering into one client.
//!
//! # Sans-io / effect-returning (milestone one)
//! The core never performs I/O of its own. Every method MUTATES engine state and
//! RETURNS an [`EngineStep`] of effects:
//! - [`EngineStep::events`] — things to surface to the UI ([`EngineEvent`]).
//! - [`EngineStep::outbound`] — opaque, already-relay-framed [`Outbound`] frames
//!   to broadcast on a channel overlay.
//! - [`EngineStep::key_exchange`] — addressed key material ([`KeyExchange`]):
//!   published KeyPackages and Welcomes that do NOT ride a channel broadcast.
//!
//! A (future) async driver will send `outbound` via `harmony-transport`, deliver
//! `key_exchange` out of band, and hand `events` to the UI. Because the core is
//! pure of async/network/clock — **time enters only as a caller-supplied
//! `now_ms`**, exactly like `harmony-relay` — two engines can be tested by a
//! harness that shuttles each [`Outbound`] into the other's [`Engine::handle_inbound`].
//! See the integration tests.
//!
//! NON-TEST code here depends on NEITHER iroh NOR `harmony-transport`, and names
//! no OpenMLS type directly (`harmony-crypto` re-exports the one signer type the
//! engine must hold and owns the signer constructor). See CLAUDE.md.
//!
//! # Identity binding
//! The MLS signature key IS the keystore's long-term Ed25519 key, and the MLS
//! credential identity bytes ARE the [`IdentityId`]. The engine derives an MLS
//! signer once at construction via [`harmony_crypto::signer_from_identity`] over
//! the keystore's exported seed (the ONLY place that secret leaves the keystore),
//! binding channel membership to the harmony identity.
//!
//! # Finalization (the settle window)
//! A locally-issued membership/self-update commit is staged PENDING, not merged.
//! [`Engine::tick`] finalizes a pending commit that has gone uncontested for
//! `settle_window_ms`. If a competitor arrives first, [`Engine::handle_inbound`]
//! resolves the epoch immediately (coordinator-free tie-break). This settle-window
//! rule is a deliberate simplification that is correct under the project's
//! single-concurrent-commit + no-suppression scope (see CLAUDE.md); deciding the
//! window from real network timing is async-runner policy, the next milestone.

use std::collections::{BTreeMap, HashMap, HashSet};

use harmony_core_types::{
    AppPayload, AvatarRef, CallEvent, ChannelId, Content, FileRef, IdentityId, Message, MessageId,
    PresenceBeat, ProfileRecord, SendTime,
};
use harmony_crypto::{
    frame_meta, identity_in_key_package, signer_from_identity, ChannelGroup, CryptoError, Incoming,
    PendingMember, SignatureKeyPair,
};
use harmony_identity::{verify_profile, Keystore};
// The MLS-exporter -> SFrame `base_key` bridge (`harmony-media-keys`) + the real
// SFrame AEAD (`harmony-media-sframe`) + the sans-io media plane
// (`harmony-media-core`). The engine derives each epoch's `base_key` into an
// engine-owned `SframeProtector`, injects it into a per-channel `MediaEngine`, and
// frames/routes opaque media datagrams through the `EngineStep.media` lane.
// `CipherSuite` is re-exported below for `EngineConfig`.
use harmony_media_core::{MediaConfig, MediaCoreError, MediaEngine, MediaEvent};
use harmony_media_keys::{
    derive_base_key, mls_kid, MediaKeysError, MlsBaseKeyProvider, MlsEpochExporter,
};
use harmony_media_sframe::{CipherSuite, Kid, SframeProtector};

/// The SFrame cipher suite selector for media calls, re-exported so a host can name
/// it when overriding [`EngineConfig::call_cipher_suite`].
pub use harmony_media_sframe::CipherSuite as CallCipherSuite;

/// Media-plane public types re-exported for the runner (the carrier shell): a media
/// track id, its wire kind, and an outbound media datagram + its recipients. These
/// carry ONLY opaque bytes + [`IdentityId`]s — no `media-core` internal type leaks.
pub use harmony_media_core::{OutboundMedia, TrackId, TrackKind};

// In-crate unit tests for the engine-side SFrame call-key wiring. They live HERE
// (not in `tests/engine.rs`) because the dormant `call_keys` read surface is
// `pub(crate)` — an external integration-test crate cannot name it.
#[cfg(test)]
mod call_keys_tests;
// In-crate unit tests for the engine media lane (`media-core` integration). In-crate
// because they exercise the `pub(crate)` `call_keys` read surface and a `#[cfg(test)]`
// staleness hook the external `tests/engine.rs` crate cannot name.
#[cfg(test)]
mod media_lane_tests;
use harmony_ordering::LamportClock;
use harmony_relay::{
    decode_frame, frame_live, frame_relay, resolve_epoch, FrameKind, InboundFrame, Outcome, Relay,
    RelayError, RelayMsg, StoreForwardError, WireError, DEFAULT_TTL_MS,
};
use harmony_store::{
    ChannelPeerStore, GroupStateStore, MessageLog, ProfileStore, RelayMarkStore, StoreError,
};
use thiserror::Error;

/// Tunables the host supplies once at construction.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    /// How long (ms) a locally-issued commit must sit uncontested before
    /// [`Engine::tick`] finalizes it. See the crate-level note on the settle
    /// window.
    pub settle_window_ms: u64,
    /// Store-and-forward TTL backstop (ms), handed to [`Relay`].
    pub ttl_ms: u64,
    /// Whether this peer buffers & serves replays for others (it still tracks its
    /// own catch-up cursor either way). See [`Relay::relay_enabled`].
    pub relay_enabled: bool,
    /// The SFrame cipher suite used to key media calls (RFC 9605 §4.5). It is NOT
    /// carried on the wire (SFrame decrypt takes the suite as a parameter), so it
    /// MUST be identical across every peer in a call. Drives the exported `base_key`
    /// length ([`CipherSuite::nk`]). Default: `AES_128_GCM_SHA256_128` (0x0004).
    pub call_cipher_suite: CipherSuite,
    /// The epoch reorder-window width `E` (bits) of the RFC 9605 §5.2 KID structure
    /// (`epoch mod 2^E` is folded into every KID). Because it shapes the on-wire KID
    /// it MUST be identical across every peer in a call. Also bounds how many recent
    /// epochs' base keys the provider caches (`2^E`). Default: 8 (a 256-epoch window).
    pub call_epoch_bits: u32,
    /// Max bytes of one outbound media datagram payload (the `media-core`
    /// [`MediaConfig::max_datagram_payload`]). Default: [`MEDIA_MAX_DATAGRAM_PAYLOAD`]
    /// (1 MB), deliberately LARGE so `media-core` never fragments — the transport
    /// carrier rides one whole frame per QUIC uni stream (the MoQ pattern), so one
    /// frame => one [`OutboundMedia`] => one stream. MUST stay `<=` the transport's
    /// `MAX_MEDIA_FRAME_BYTES` wire cap. Tests that exercise `media-core`'s
    /// fragmentation/reassembly set this small.
    pub media_max_datagram_payload: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            // 30s: comfortably past a gossip round-trip without stranding intent.
            settle_window_ms: 30_000,
            ttl_ms: DEFAULT_TTL_MS,
            relay_enabled: true,
            // RFC 9605 §4.5 default suite; a per-deployment constant (see field doc).
            call_cipher_suite: CipherSuite::Aes128GcmSha256Tag128,
            call_epoch_bits: 8,
            // LARGE: no fragmentation; whole frame per transport stream (see field doc).
            media_max_datagram_payload: MEDIA_MAX_DATAGRAM_PAYLOAD,
        }
    }
}

/// Effects produced by one engine call: UI events, channel broadcasts, and
/// addressed key material. The async driver dispatches each lane; tests route
/// them by hand.
///
/// `key_exchange` is the one extension beyond the `{events, outbound}` sketch:
/// KeyPackages and Welcomes are addressed, out-of-band artifacts (the recipient
/// is not yet a channel member, so they cannot ride a channel broadcast), and a
/// Welcome is released only once the add-commit behind it is finalized — so it
/// must surface as a distinct lane rather than as a UI event or a channel frame.
#[derive(Debug, Default)]
pub struct EngineStep {
    pub events: Vec<EngineEvent>,
    pub outbound: Vec<Outbound>,
    pub key_exchange: Vec<KeyExchange>,
    /// Profile / avatar side effects that ride NEITHER a channel broadcast NOR the
    /// key-exchange lane: an out-of-channel profile-record pull, a blob fetch, and
    /// "make our record servable". The runner dispatches each to `harmony-transport`
    /// (see [`ProfileEffect`]). Empty for every non-profile call.
    pub profile_io: Vec<ProfileEffect>,
    /// File-attachment side effects: on-demand blob fetches for a received
    /// [`Content::File`]. The runner dispatches each to `harmony-transport` (see
    /// [`FileEffect`]). Empty for every non-file call.
    pub file_io: Vec<FileEffect>,
    /// Media-plane datagrams to fan out: one [`OutboundMedia`] per fragment, each
    /// carrying its recipient [`IdentityId`]s + opaque, already-SFrame-encrypted
    /// datagram bytes. Produced by [`Engine::send_media`] (and drained by
    /// [`Engine::tick`] / [`Engine::handle_media_inbound`], though those normally
    /// emit none). INTENTIONALLY UNCONSUMED by the runner this milestone — the
    /// datagram-transport carrier that dispatches it is DEFERRED.md #40/#55. Empty
    /// for every non-media call.
    pub media: Vec<OutboundMedia>,
}

/// An opaque, already-relay-framed frame to broadcast on a channel overlay.
#[derive(Clone, Debug)]
pub struct Outbound {
    pub channel: ChannelId,
    /// Relay-framed bytes (a `TAG_LIVE` MLS frame or a `TAG_RELAY` control
    /// message); feed verbatim into a peer's [`Engine::handle_inbound`].
    pub frame: Vec<u8>,
    /// The id of the user-visible chat message this frame carries, if any.
    /// `Some` ONLY for a local [`Engine::send_text`], so the runner can report
    /// that message's send outcome ([`EngineEvent::MessageSent`] /
    /// [`EngineEvent::MessageSendFailed`]) back to the UI. `None` for relay,
    /// commit, profile-announce, and catch-up frames — they carry no single
    /// message whose "sending…" state the user is watching.
    pub origin: Option<MessageId>,
}

impl Outbound {
    /// A broadcast frame with no user-visible origin message (relay / commit /
    /// profile-announce / catch-up).
    fn broadcast(channel: ChannelId, frame: Vec<u8>) -> Self {
        Self {
            channel,
            frame,
            origin: None,
        }
    }
}

/// Addressed key material that does not ride a channel broadcast.
#[derive(Clone, Debug)]
pub enum KeyExchange {
    /// A KeyPackage we published so a peer can add us to `channel`. The async
    /// runner advertises it (directory / direct send); a peer feeds `bytes` into
    /// [`Engine::add_member`].
    KeyPackage { channel: ChannelId, bytes: Vec<u8> },
    /// A Welcome inviting a new member to `channel`, released once our add-commit
    /// finalized. Deliver `bytes` to the invitee's [`Engine::join_from_welcome`].
    /// We do not surface the invitee id — the crypto layer does not expose it; the
    /// deliverer knows its target out of band.
    Welcome { channel: ChannelId, bytes: Vec<u8> },
}

/// Opaque transport addressing for ONE peer, threaded through the engine without
/// interpretation. The engine depends on neither iroh nor `harmony-transport`, so
/// it cannot hold a `PeerAddr`; the runner encodes a `PeerAddr` into these bytes
/// when it issues a [`Engine::refresh_profile`] and decodes them back when it
/// handles the matching [`ProfileEffect`]. To the engine they are just bytes it
/// receives and echoes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerHint(pub Vec<u8>);

/// Profile / avatar effects: out-of-channel pulls and content-addressed blob I/O
/// the runner performs against `harmony-transport`. Distinct from [`Outbound`]
/// (channel broadcast) and [`KeyExchange`] (addressed key material).
///
/// CORE INVARIANT: none of these ever carries avatar BYTES. A record carries an
/// [`AvatarRef`] (hash/size/mime); the bytes move only via [`Self::FetchAvatar`]
/// -> `fetch_blob`.
#[derive(Clone, Debug)]
pub enum ProfileEffect {
    /// Make our latest signed record answerable to profile pulls. The runner
    /// registers `record` (postcard) under our [`IdentityId`] on the transport's
    /// profile responder. Re-emitted whenever our profile changes.
    PublishOwnProfileRecord { record: ProfileRecord },
    /// Pull `identity`'s latest record directly from `peer`. The runner fetches the
    /// opaque record bytes and feeds them into [`Engine::on_profile_record_received`].
    RequestProfileRecord {
        identity: IdentityId,
        peer: PeerHint,
    },
    /// Fetch the avatar bytes referenced by `avatar` from `provider`. The runner
    /// calls `fetch_blob` and feeds the result into [`Engine::on_avatar_fetched`]
    /// or [`Engine::on_avatar_fetch_failed`].
    FetchAvatar {
        provider: PeerHint,
        avatar: AvatarRef,
    },
}

/// File-attachment effects: on-demand blob fetches the runner performs against
/// `harmony-transport`. Distinct from [`ProfileEffect`] only so the file path is
/// self-contained. CORE INVARIANT (as for avatars): the file BYTES never propagate;
/// they move only via this fetch, keyed by [`FileRef::hash`].
#[derive(Clone, Debug)]
pub enum FileEffect {
    /// Fetch the file bytes referenced by `file` from `provider`. The runner calls
    /// `fetch_file` and feeds the result into [`Engine::on_file_fetched`] or
    /// [`Engine::on_file_fetch_failed`].
    FetchFile { provider: PeerHint, file: FileRef },
}

/// Events the engine surfaces up to the UI.
#[derive(Debug)]
pub enum EngineEvent {
    /// A decrypted, author-verified message was appended to the log (a peer's
    /// message OR our own local echo).
    MessageReceived(Message),
    /// One of OUR messages was handed to a LIVE channel overlay (broadcast with at
    /// least one connected neighbour). Emitted by the RUNNER, not the engine core —
    /// only the transport shell knows whether a frame reached the overlay. Lets the
    /// UI clear a message's "sending…" state. NOT a delivery/read receipt: gossip is
    /// best-effort and there is no per-message ack (see DEFERRED.md #4).
    MessageSent {
        channel: ChannelId,
        message: MessageId,
    },
    /// One of OUR messages could NOT be put on a live overlay (no connected peer
    /// within the send window, or the broadcast errored). RUNNER-emitted. The UI
    /// marks it failed and offers resend/delete; the runner retains the frame so a
    /// resend re-broadcasts the SAME bytes (no new MLS generation, no duplicate id).
    MessageSendFailed {
        channel: ChannelId,
        message: MessageId,
        reason: String,
    },
    /// A locally-held message was removed from the durable log (a user discarding a
    /// failed send). Engine-emitted from [`Engine::delete_message`]; the UI drops it.
    MessageDeleted {
        channel: ChannelId,
        message: MessageId,
    },
    /// This client's live connectivity to `channel`'s overlay changed: `connected`
    /// is true when at least one gossip neighbour is present, false when none are.
    /// RUNNER-emitted (only the transport shell knows the mesh state); drives the
    /// per-channel online/offline indicator. NOT per-member presence.
    ConnectionChanged { channel: ChannelId, connected: bool },
    /// A specific member's PER-MEMBER presence on `channel` changed: `online` is
    /// true when we have a fresh heartbeat from them, false when they sent a
    /// goodbye OR their last beat aged past the freshness window. Engine-emitted
    /// from an inbound [`PresenceBeat`] (authenticated to `identity` by MLS) or the
    /// [`Engine::tick`] staleness sweep. Drives the members-sidebar dots. Distinct
    /// from [`Self::ConnectionChanged`], which is OUR OWN overlay connectivity.
    PresenceChanged {
        channel: ChannelId,
        identity: IdentityId,
        online: bool,
    },
    /// We founded or joined `channel` (it is now active).
    ChannelJoined(ChannelId),
    /// We LEFT `channel`: all local state for it (membership, history, relay
    /// buffers/marks, learned peers) has been purged. A LOCAL action — other
    /// members are not notified (see `Engine::leave_channel`). The UI drops it.
    ChannelLeft(ChannelId),
    /// A foreign membership/self-update commit was applied; membership changed.
    MembershipChanged { channel: ChannelId },
    /// A locally-issued commit was finalized (won its epoch / settled uncontested)
    /// and merged.
    CommitFinalized { channel: ChannelId },
    /// A locally-issued commit LOST its epoch and was rolled back. The `intent`
    /// is returned so the host MAY re-originate it on the new epoch; the engine
    /// never auto-retries (see CLAUDE.md "rollback != intent").
    CommitRejected {
        channel: ChannelId,
        intent: CommitIntent,
    },
    /// An inbound frame's CLEARTEXT epoch is AHEAD of our local epoch: we missed a
    /// commit and are stranded on a stale epoch. NOT a stale/wrong-epoch drop — the
    /// engine has flagged this so the host pulls the gap (the runner routes a
    /// catch-up request over the reliable direct channel). Rate-limited so a burst
    /// of future-epoch frames does not spam catch-up.
    BehindDetected {
        channel: ChannelId,
        /// The epoch the incoming frame was produced at; we must reach at least it.
        target_epoch: u64,
    },
    /// A frame was authenticated by MLS but its self-declared author did not match
    /// the authenticated sender; it was dropped (not stored, not buffered).
    Dropped { channel: ChannelId, reason: String },
    /// A verified, newer [`ProfileRecord`] for `identity` was accepted into the
    /// profile cache (last-writer-wins). Carries the display fields so the UI can
    /// update its name/colour map without re-reading the store. Emitted for our
    /// OWN profile on [`Engine::set_profile`] too, so the local view stays in sync.
    ProfileUpdated {
        identity: IdentityId,
        display_name: String,
        color: String,
        status: String,
    },
    /// The avatar bytes referenced by an accepted profile are now available locally
    /// (fetched and verified: BLAKE3 == ref hash, length == ref size). The UI can
    /// now render `identity`'s avatar from the blob store by `hash`. Distinct from
    /// [`Self::ProfileUpdated`], which fires when the RECORD (and its [`AvatarRef`])
    /// is accepted — the bytes may still be pending a fetch at that point.
    AvatarUpdated {
        identity: IdentityId,
        hash: [u8; 32],
    },
    /// The file bytes for `hash` are now available locally (fetched + verified:
    /// BLAKE3 == the [`FileRef`] hash). The UI can now render/download the
    /// attachment of any [`Content::File`] message referencing `hash`. The engine
    /// never holds the bytes — the UI reads them from the blob store by hash.
    FileAvailable { hash: [u8; 32] },
    /// A file fetch for `hash` could not be completed (provider unreachable — the
    /// sender is likely offline — timed out, or the bytes failed verification). A
    /// SOFT signal: the UI clears the in-flight "downloading" state and offers a
    /// retry. NOT a hard error; the cached metadata/placeholder is unchanged.
    FileUnavailable { hash: [u8; 32], reason: String },
    /// An out-of-band profile-record pull for `identity` could not be fulfilled
    /// (the provider was unreachable, or held no record). RUNNER-emitted (the
    /// engine core never originates it): a SOFT signal so a profile card can show a
    /// "couldn't refresh" affordance while keeping its cached view. NOT a hard
    /// error — the cached profile is unchanged.
    ProfileRefreshFailed {
        identity: IdentityId,
        reason: String,
    },
    /// A decrypted, fully reassembled MEDIA frame from `sender` on `channel` — the
    /// media-plane analogue of [`Self::MessageReceived`]. `payload` is the opaque
    /// encoded media (Opus / screen codec) the shell decodes and renders; the engine
    /// never interprets it. Surfaced by [`Engine::handle_media_inbound`] (a screen
    /// frame, released immediately) or [`Engine::tick`] (a voice frame whose jitter
    /// playout instant arrived).
    MediaFrame {
        channel: ChannelId,
        sender: IdentityId,
        track: TrackId,
        frame_seq: u32,
        keyframe: bool,
        payload: Vec<u8>,
    },
    /// A voice gap on `channel` from `sender`: `missing_seq` never arrived before its
    /// playout instant. The shell MAY run packet-loss concealment for that slot;
    /// playout continues with later frames. Surfaced from the jitter buffer via
    /// [`Engine::tick`] / [`Engine::handle_media_inbound`].
    MediaLoss {
        channel: ChannelId,
        sender: IdentityId,
        track: TrackId,
        missing_seq: u32,
    },
    /// A non-fatal anomaly (a frame for an un-joined channel, a stale commit, an
    /// undecryptable replayed frame). Surfaced rather than silently swallowed.
    Warning(String),
}

/// What a locally-issued, still-pending commit was FOR. Returned in
/// [`EngineEvent::CommitRejected`] so the host can choose to re-originate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitIntent {
    /// Add the member described by these published KeyPackage bytes.
    AddMember { key_package: Vec<u8> },
    /// Remove the member with this identity.
    RemoveMember { identity: IdentityId },
    /// Rotate our own leaf key.
    SelfUpdate,
}

/// Typed engine errors, wrapping the source errors of every layer it drives.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("persistence error: {0}")]
    Store(#[from] StoreError),
    #[error("commit-conflict resolution failed: {0}")]
    Resolver(#[from] RelayError),
    #[error("media key bridge error: {0}")]
    MediaKeys(#[from] MediaKeysError),
    #[error("media plane error: {0}")]
    MediaCore(#[from] MediaCoreError),
    #[error(
        "media call keys are stale for channel {0:?}: the media epoch lags the MLS \
         epoch and could not be refreshed; refused to encrypt on a superseded epoch"
    )]
    MediaKeysStale(ChannelId),
    #[error("store-and-forward error: {0}")]
    StoreForward(#[from] StoreForwardError),
    #[error("transport frame error: {0}")]
    Wire(#[from] WireError),
    #[error("message serialization error: {0}")]
    Serialization(String),
    #[error("invalid profile: {0}")]
    InvalidProfile(String),
    #[error("invalid file: {0}")]
    InvalidFile(String),
    #[error("not joined to channel {0:?}")]
    NotJoined(ChannelId),
    #[error("already have channel {0:?}")]
    AlreadyJoined(ChannelId),
    #[error("no pending key package for channel {0:?}")]
    NotJoining(ChannelId),
    #[error("a commit is already in flight for channel {0:?}; finalize or resolve it first")]
    CommitInFlight(ChannelId),
    #[error("engine state inconsistency: {0}")]
    Inconsistent(&'static str),
}

/// Minimum gap (ms) between re-issuing a catch-up for the SAME behind-epoch on a
/// channel. Behind-detection escalates immediately to a HIGHER target epoch, but a
/// repeat at the same gap is suppressed until this cools down — so a burst of
/// future-epoch frames (or a catch-up still in flight) does not spam requests. The
/// runner additionally fires its own spaced attempts per request; this only bounds
/// how often the ENGINE re-flags the same gap.
const BEHIND_REQUEST_COOLDOWN_MS: u64 = 5_000;

/// How long (ms) after a member's last liveness signal (a presence beat OR a
/// recent chat message) we keep treating them as online. Must exceed the runner's
/// ~5-minute heartbeat cadence with slack for a dropped beat, so a member who is
/// merely quiet (not gone) does not flap offline. A member who sends an explicit
/// goodbye goes offline immediately, independent of this.
const PRESENCE_STALE_MS: u64 = 11 * 60_000;

/// How recent (ms) an inbound chat message's wall-clock stamp must be for it to
/// count as a liveness signal that marks its sender online. A redelivered or
/// catch-up message older than this updates presence for nobody (the sender may be
/// long gone); only fresh traffic implies the sender is here now.
const RECENT_MESSAGE_MS: u64 = 5 * 60_000;

/// Minimum gap (ms) between auto-deletion sweeps of the message log in
/// [`Engine::tick`]. The host ticks far more often than this; the sweep is an
/// O(log size) scan, so we throttle it. Bounds how long an expired message can
/// linger past its deadline before it is purged (the display path filters expired
/// messages immediately regardless).
const EXPIRY_SWEEP_INTERVAL_MS: u64 = 30_000;

/// Max bytes of one outbound media datagram payload, handed to every per-channel
/// [`MediaEngine`]. Deliberately LARGE: the transport carrier rides one whole media
/// frame per QUIC uni stream (the MoQ pattern, DEFERRED.md #55), so `media-core` must
/// NOT fragment — each frame becomes exactly one [`OutboundMedia`] unit => one stream.
/// This value MUST stay `<=` the transport's `MAX_MEDIA_FRAME_BYTES` (1 MiB) wire cap,
/// with headroom for the 12-byte fragmentation header `media-core` prepends. 1 MB
/// (just under the 1 MiB cap) covers a full screen keyframe without fragmenting.
const MEDIA_MAX_DATAGRAM_PAYLOAD: usize = 1_000_000;

/// Voice jitter-buffer target playout delay (ms): a received voice frame is held
/// this long after arrival before release, smoothing jitter. A documented starting
/// default; the runner will later tune it (adaptive jitter is DEFERRED.md #44).
const MEDIA_VOICE_TARGET_DELAY_MS: u64 = 80;

/// Drop an in-progress (partially reassembled) media frame this long (ms) after its
/// first fragment arrived. A documented default.
const MEDIA_INCOMPLETE_FRAME_DEADLINE_MS: u64 = 1_000;

/// The [`MediaConfig`] every per-channel [`MediaEngine`] is built with: the
/// `max_datagram_payload` comes from [`EngineConfig::media_max_datagram_payload`]
/// (LARGE in production for whole-frame-per-stream, small in fragmentation tests);
/// the jitter/GC defaults are the `MEDIA_*` constants.
fn media_config(max_datagram_payload: usize) -> MediaConfig {
    MediaConfig {
        max_datagram_payload,
        voice_target_delay_ms: MEDIA_VOICE_TARGET_DELAY_MS,
        incomplete_frame_deadline_ms: MEDIA_INCOMPLETE_FRAME_DEADLINE_MS,
    }
}

/// The concrete per-channel media-plane engine: `media-core`'s [`MediaEngine`]
/// injected with the engine-owned [`SframeProtector`] (whose base keys come from the
/// MLS-derived [`MlsBaseKeyProvider`]). The engine OWNS this for the channel's life,
/// so its send-side CTR and base-key cache persist across sends.
type CallMediaEngine = MediaEngine<SframeProtector<MlsBaseKeyProvider>>;

/// Per-channel behind-detection bookkeeping: the highest target epoch we have
/// already issued a catch-up for, and when. Drives the idempotent / rate-limited
/// re-issue rule (see [`Engine::should_flag_behind`]).
struct BehindMark {
    target_epoch: u64,
    last_request_ms: u64,
}

/// Per-channel record of the last profile announcement we broadcast there, used
/// to dedup so a join/membership burst does not re-announce the same profile to
/// the same membership. We re-announce when our profile [`version`](Self::version)
/// changes (a local edit) OR when a member appears who was not in
/// [`roster`](Self::roster) at the last announce (a new joiner who must learn us).
struct AnnounceMark {
    version: u64,
    roster: HashSet<IdentityId>,
}

/// One member's last-known presence on a channel: the latest beat's `online`
/// flag, the sender's `sent_ms` (reorder guard — an older-stamped beat never
/// overrides a newer state), and `last_seen_ms` (our local arrival time of the
/// most recent beat, the staleness-sweep anchor).
#[derive(Clone, Copy)]
struct PresenceState {
    online: bool,
    sent_ms: u64,
    last_seen_ms: u64,
}

/// A locally-issued, staged-but-unmerged commit awaiting finalization.
struct PendingCommit {
    /// The exact wire bytes of our staged commit (used as our entry in the
    /// resolver's contested set, and buffered into the relay once finalized).
    commit_bytes: Vec<u8>,
    /// What the commit was for, so a loser can re-originate.
    intent: CommitIntent,
    /// `now_ms` at which we issued it (settle-window anchor).
    issued_at_ms: u64,
    /// The Welcome to release once an `AddMember` commit is finalized; `None` for
    /// remove / self-update.
    welcome: Option<Vec<u8>>,
}

/// An active membership in a channel, plus any commit we have in flight for it and
/// its SFrame call-key state (derived from the MLS key schedule; dormant until the
/// media-frame milestone — see [`CallKeys`]).
struct ActiveChannel {
    group: ChannelGroup,
    pending: Option<PendingCommit>,
    /// Per-channel SFrame call keys, kept current with the MLS epoch. Built when the
    /// channel becomes active and re-derived at every epoch-establishing transition.
    call_keys: CallKeys,
}

/// Per-channel SFrame call-key state + the media-plane engine, bridged from the MLS
/// key schedule (RFC 9605 §5.2 via `harmony-media-keys`).
///
/// PROTECTOR OWNERSHIP (the central design choice — DEFERRED.md #56). `MediaEngine`
/// takes its [`FrameProtector`] BY VALUE, so the per-channel [`MediaEngine`] is the
/// HOME of the engine-owned [`SframeProtector`]: its per-`(epoch, kid)` send counter
/// and its [`MlsBaseKeyProvider`] base-key cache live there for the channel's whole
/// life (so the CTR never rewinds across sends). On an epoch advance we push the new
/// `base_key` into that owned provider via
/// `media.protector_mut().provider_mut().insert_epoch(..)` — a media-core passthrough
/// (`protector_mut`) chosen over a concrete `MediaEngine::insert_epoch`, which could
/// not stay generic without `media-core` naming `MlsBaseKeyProvider` and cycling back
/// to `media-keys`. `media-core`'s [`MediaEngine::local_kid`]/`set_local_kid` carry the
/// local KID, so it is NOT duplicated here; we keep only `peer_kids`.
struct CallKeys {
    /// The call cipher suite ([`EngineConfig::call_cipher_suite`]); sizes the
    /// exported `base_key` and the protector's AEAD.
    suite: CipherSuite,
    /// The §5.2 epoch reorder-window width ([`EngineConfig::call_epoch_bits`]); folded
    /// into every KID and bounds the provider's epoch cache.
    e_bits: u32,
    /// The per-channel media-plane engine. Owns the [`SframeProtector`] and the local
    /// KID; we drive its `set_epoch` / `set_local_kid` / `add_peer` / `remove_peer`
    /// from the MLS epoch + membership on every advance (see [`derive_call_keys`]).
    media: CallMediaEngine,
    /// Each current member's expected KID at the current epoch — passed as
    /// `sender_kid` to `unprotect` (the RFC §7.2 binding check) on the receive path.
    /// Includes ourselves (harmless; `peer_kids[me] == media.local_kid()`). Also the
    /// authoritative roster snapshot we diff against to sync the media roster on an
    /// epoch advance (members come and go ⇒ their KIDs also change each epoch).
    peer_kids: BTreeMap<IdentityId, Kid>,
    /// TEST-ONLY: force [`derive_call_keys`] to fail, so the deterministic
    /// `media_lane_tests` can drive the staleness guard (a real OpenMLS group never
    /// fails to export). Never set in non-test code.
    #[cfg(test)]
    fail_derivation: bool,
}

impl CallKeys {
    /// A fresh call-key state for `suite`/`e_bits` with no base keys yet — the caller
    /// runs [`derive_call_keys`] for the initial epoch immediately after. `me` is this
    /// peer's identity, handed to the owned [`MediaEngine`] as its local [`PeerId`];
    /// `max_datagram_payload` sizes its fragmentation (see [`media_config`]).
    fn new(suite: CipherSuite, e_bits: u32, me: IdentityId, max_datagram_payload: usize) -> Self {
        let protector = SframeProtector::new(suite, MlsBaseKeyProvider::new(suite, e_bits));
        // local_kid Kid(0) is a placeholder; derive_call_keys re-stamps it for the
        // initial epoch before any send.
        let media = MediaEngine::new(me, Kid(0), media_config(max_datagram_payload), protector);
        Self {
            suite,
            e_bits,
            media,
            peer_kids: BTreeMap::new(),
            #[cfg(test)]
            fail_derivation: false,
        }
    }
}

/// (Re)derive a channel's SFrame call keys for the group's CURRENT MLS epoch, refresh
/// the local + per-member KIDs from live leaf indices (RFC 9605 §5.2), and drive the
/// per-channel [`MediaEngine`] into lockstep (its epoch, local KID, and roster). Run
/// at every epoch-establishing transition (create / join / own-commit finalize /
/// foreign-commit apply / restart revival).
///
/// Idempotent at a stable epoch: re-inserting the same epoch's (byte-identical)
/// `base_key` is a no-op `Ok` in the provider; the KIDs recompute to the same values.
/// Leaf indices are stable across epochs — only each KID's epoch field changes (so
/// every member is re-`add_peer`ed with its new-epoch KID, and the local KID is
/// re-stamped).
///
/// PURE w.r.t. the message plane: it reads the group and mutates only `call_keys`,
/// never the store / relay / clock. A derivation failure (an inactive group, the
/// nonce-safety redefine-guard, a KID-field overflow) bubbles as a typed
/// [`EngineError`]; the caller decides whether to surface it (it never corrupts
/// message-plane state, which is already committed by the time this runs). On such a
/// failure the [`MediaEngine`]'s epoch is left UNTOUCHED (behind the MLS epoch),
/// which is exactly what [`Engine::send_media`]'s staleness guard detects.
fn derive_call_keys(
    group: &ChannelGroup,
    call_keys: &mut CallKeys,
    me: &IdentityId,
) -> Result<(), EngineError> {
    // TEST-ONLY staleness injection (a real OpenMLS group never fails to export).
    #[cfg(test)]
    if call_keys.fail_derivation {
        return Err(MediaKeysError::BadGroupSize.into());
    }
    let epoch = group.current_epoch();
    // §5.2 base_key = MLS-Exporter("SFrame 1.0 Base Key", "", AEAD.Nk). The SFrame
    // label lives entirely in `harmony-media-keys`; the engine never names it.
    let base_key = derive_base_key(&MlsEpochExporter::new(group), call_keys.suite)?;
    // Push it into the owned provider; the provider's passive nonce-safety guard
    // refuses to redefine an epoch's base_key with different bytes. Done BEFORE any
    // media-engine epoch move so a failure leaves the media epoch lagging (staleness).
    call_keys
        .media
        .protector_mut()
        .provider_mut()
        .insert_epoch(epoch, base_key)?;

    // Recompute KIDs from live membership. `group_size` sizes the §5.2 sender-index
    // field; `context` is 0 (one logical stream per sender this milestone).
    let gsize = group.group_size();
    let local_kid = mls_kid(group.own_leaf_index(), epoch, 0, gsize, call_keys.e_bits)?;
    let mut new_peer_kids: BTreeMap<IdentityId, Kid> = BTreeMap::new();
    for member in group.members() {
        if let Some(leaf) = group.leaf_index_of(&member) {
            let kid = mls_kid(leaf, epoch, 0, gsize, call_keys.e_bits)?;
            new_peer_kids.insert(member, kid);
        }
    }

    // Drive the owned media engine into lockstep with the MLS epoch + membership.
    // All KIDs (local + per-member) fold the new epoch's low bits, so EVERY member is
    // re-keyed. The base_key is already inserted above; set the epoch the media engine
    // protects/unprotects at, re-stamp our local KID, then sync the roster (which
    // EXCLUDES self — `send_frame` fans out to the roster, and we never send to
    // ourselves). A member that left the group is removed; everyone else is re-added
    // with their new-epoch KID (a re-add just re-keys; in-flight reassembly survives,
    // though a mid-rekey straggler from the prior epoch will fail `unprotect` and drop
    // — DEFERRED.md #41/#53).
    call_keys.media.set_epoch(epoch);
    call_keys.media.set_local_kid(local_kid);
    let removed: Vec<IdentityId> = call_keys
        .peer_kids
        .keys()
        .filter(|old| *old != me && !new_peer_kids.contains_key(*old))
        .cloned()
        .collect();
    for old in removed {
        call_keys.media.remove_peer(old);
    }
    for (member, kid) in &new_peer_kids {
        if member != me {
            call_keys.media.add_peer(member.clone(), *kid);
        }
    }
    call_keys.peer_kids = new_peer_kids;
    Ok(())
}

/// Per-channel state: either we have published a KeyPackage and await a Welcome,
/// or we hold an active membership. Both arms are boxed — each wraps a heavy
/// provider-backed OpenMLS value — to keep the enum (and the channel map) compact.
enum ChannelEntry {
    Joining(Box<PendingMember>),
    Active(Box<ActiveChannel>),
}

/// The headless client core. Generic over the durable stores so tests inject
/// `harmony_store::MemoryStore` and production injects `harmony_store::RedbStore`.
pub struct Engine<S> {
    keystore: Keystore,
    me: IdentityId,
    signer: SignatureKeyPair,
    clock: LamportClock,
    relay: Relay,
    store: S,
    channels: HashMap<ChannelId, ChannelEntry>,
    /// Per-channel behind-detection state, for rate-limiting catch-up requests.
    behind: HashMap<ChannelId, BehindMark>,
    /// Per-channel profile-announcement dedup state (see [`AnnounceMark`]).
    /// In-memory only: a restart simply re-announces on the next trigger.
    announced: HashMap<ChannelId, AnnounceMark>,
    /// Avatar content hashes whose BYTES we hold locally (our own served avatar +
    /// any we have fetched and verified this session). Used to avoid re-fetching an
    /// avatar we already have. In-memory only: a restart starts empty and re-fetches
    /// on demand (the blob store, not this set, is the durable byte cache).
    available_avatars: HashSet<[u8; 32]>,
    /// Maps an avatar hash to the identity whose accepted record references it, so a
    /// completed fetch can resolve the owner (to re-check size and emit the event).
    avatar_owners: HashMap<[u8; 32], IdentityId>,
    /// Per-channel, per-member presence (last heartbeat). In-memory only and
    /// ephemeral: a restart starts empty and re-learns presence from live beats.
    /// Never persisted, never buffered for catch-up (see [`PresenceBeat`]).
    presence: HashMap<ChannelId, HashMap<IdentityId, PresenceState>>,
    /// `now_ms` of the last auto-deletion sweep, so [`Engine::tick`] throttles it
    /// to [`EXPIRY_SWEEP_INTERVAL_MS`] rather than scanning the log every tick.
    last_expiry_sweep_ms: u64,
    /// Per-channel queue of our own messages that were sent while a local commit was
    /// in flight: held back (already local-echoed + logged) and flushed — re-encrypted
    /// at the new epoch — once the commit finalizes, so they are never encrypted to an
    /// epoch a peer is about to supersede. See [`Engine::dispatch_send`].
    pending_sends: HashMap<ChannelId, Vec<Message>>,
    /// File content hashes whose BYTES we hold locally (a file we sent + any we have
    /// fetched + verified this session). Avoids re-fetching a file we already have.
    /// In-memory only: a restart starts empty and re-fetches on demand (the durable
    /// blob store, not this set, is the byte cache).
    available_files: HashSet<[u8; 32]>,
    config: EngineConfig,
}

impl<S> Engine<S>
where
    S: MessageLog + GroupStateStore + RelayMarkStore + ProfileStore + ChannelPeerStore,
{
    /// Build an engine from an unlocked keystore and durable stores.
    ///
    /// Restart-aware: revives every channel whose group state is persisted (so a
    /// restarted peer keeps decrypting WITHOUT re-pulling history), warms the
    /// relay catch-up cursors from the [`RelayMarkStore`], and seeds the Lamport
    /// clock past the highest logical time already in the durable log so a restart
    /// never re-issues a timestamp it already used.
    pub fn new(keystore: Keystore, store: S, config: EngineConfig) -> Result<Self, EngineError> {
        let me = keystore.identity();
        // The ONLY place the long-term secret leaves the keystore: a zeroizing
        // export, consumed immediately to build the MLS signer, then dropped.
        let signer = {
            let seed = keystore.export_signing_seed();
            signer_from_identity(&seed, &me)
        };

        let mut relay = Relay::with_config(config.relay_enabled, config.ttl_ms);
        relay.load_marks(&store)?;

        let mut clock = LamportClock::new();
        let mut channels = HashMap::new();
        for channel in store.list_channels()? {
            let blob = store.load_state(&channel)?;
            let group = ChannelGroup::load_state(&channel, &blob)?;
            for message in store.history(&channel)? {
                clock.observe(message.time.logical);
            }
            // Derive call keys for the revived epoch. Best-effort: there is no
            // `EngineStep` to surface a Warning into during construction, and the
            // state is dormant, so a failure simply leaves this channel's keys to be
            // (re)derived at the next epoch advance. NOTE: resuming a persisted group
            // and sending media at the SAME epoch would replay CTR=0 under the same
            // base_key — the runner MUST force an epoch advance before any media send
            // on restart (the ACTIVE nonce-safety half, DEFERRED.md #51).
            let mut call_keys = CallKeys::new(
                config.call_cipher_suite,
                config.call_epoch_bits,
                me.clone(),
                config.media_max_datagram_payload,
            );
            let _ = derive_call_keys(&group, &mut call_keys, &me);
            channels.insert(
                channel,
                ChannelEntry::Active(Box::new(ActiveChannel {
                    group,
                    pending: None,
                    call_keys,
                })),
            );
        }

        Ok(Self {
            keystore,
            me,
            signer,
            clock,
            relay,
            store,
            channels,
            behind: HashMap::new(),
            announced: HashMap::new(),
            available_avatars: HashSet::new(),
            avatar_owners: HashMap::new(),
            presence: HashMap::new(),
            last_expiry_sweep_ms: 0,
            pending_sends: HashMap::new(),
            available_files: HashSet::new(),
            config,
        })
    }

    /// Our public messaging identity.
    pub fn identity(&self) -> &IdentityId {
        &self.me
    }

    /// The owned, unlocked keystore (for factor management by the host).
    pub fn keystore(&self) -> &Keystore {
        &self.keystore
    }

    /// The decrypted, totally-ordered message history for `channel`.
    pub fn history(&self, channel: &ChannelId) -> Result<Vec<Message>, EngineError> {
        Ok(self.store.history(channel)?)
    }

    /// The current MLS epoch for an active channel (for tests / diagnostics).
    pub fn epoch(&self, channel: &ChannelId) -> Option<u64> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => Some(a.group.epoch()),
            _ => None,
        }
    }

    /// In-crate read surface onto a channel's call-key state: the engine-owned SFrame
    /// protector (persistent send-CTR + the per-epoch `base_key` cache, reached
    /// through the per-channel [`MediaEngine`]), our local KID, and the per-member
    /// expected-KID map at the channel's current MLS epoch — or `None` if `channel`
    /// is not active.
    ///
    /// The PUBLIC media surface ([`Engine::send_media`] / [`Engine::handle_media_inbound`])
    /// is what production uses; this accessor stays `pub(crate)` for the deterministic
    /// in-crate tests that assert the binding / window / round-trip at the protector
    /// level (hence `#[allow(dead_code)]`). Returning a borrow of the engine-owned
    /// provider (not an `Arc`/owned copy) keeps `BaseKeyProvider::base_key`'s
    /// `-> Option<&[u8]>` signature clean (DEFERRED.md #52, resolved engine-side).
    #[allow(dead_code)]
    pub(crate) fn call_keys(
        &self,
        channel: &ChannelId,
    ) -> Option<(
        &SframeProtector<MlsBaseKeyProvider>,
        Kid,
        &BTreeMap<IdentityId, Kid>,
    )> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => Some((
                a.call_keys.media.protector(),
                a.call_keys.media.local_kid(),
                &a.call_keys.peer_kids,
            )),
            _ => None,
        }
    }

    /// TEST-ONLY: arm/disarm forced call-key derivation failure on `channel`, so the
    /// deterministic media-lane tests can manufacture a lagged media epoch (a real
    /// OpenMLS group never fails to export, so the staleness guard is otherwise
    /// untestable). A no-op for an inactive channel.
    #[cfg(test)]
    pub(crate) fn test_fail_call_key_derivation(&mut self, channel: &ChannelId, fail: bool) {
        if let Some(ChannelEntry::Active(a)) = self.channels.get_mut(channel) {
            a.call_keys.fail_derivation = fail;
        }
    }

    // === Media plane (the second, parallel plane — see CLAUDE.md "Two-plane model") ===
    //
    // These wire `media-core`'s per-channel `MediaEngine` (fed by the call-key
    // protector) into the engine. Everything is OPAQUE bytes + injected `now_ms`: NO
    // transport, NO codec, NO capture here. The runner's `EngineStep.media` lane is
    // intentionally UNCONSUMED until the datagram carrier lands (DEFERRED.md #40/#55).

    /// Register a local media `track` (and, per `media-core`'s call-global namespace,
    /// its wire [`TrackKind`]) on `channel`. A peer can only RECEIVE a track kind it
    /// has itself registered, so every participant registers the agreed layout. A
    /// passthrough to the per-channel [`MediaEngine`]; [`EngineError::NotJoined`] for a
    /// channel we are not an active member of.
    pub fn add_local_track(
        &mut self,
        channel: &ChannelId,
        track: TrackId,
        kind: TrackKind,
    ) -> Result<(), EngineError> {
        match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => {
                a.call_keys.media.add_local_track(track, kind);
                Ok(())
            }
            _ => Err(EngineError::NotJoined(channel.clone())),
        }
    }

    /// Stop sending a local `track` on `channel` (the monotonic `frame_seq` is
    /// retained so a later re-add never reuses sequence numbers). [`EngineError::NotJoined`]
    /// if inactive.
    pub fn remove_local_track(
        &mut self,
        channel: &ChannelId,
        track: TrackId,
    ) -> Result<(), EngineError> {
        match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => {
                a.call_keys.media.remove_local_track(track);
                Ok(())
            }
            _ => Err(EngineError::NotJoined(channel.clone())),
        }
    }

    /// Send one encoded media `payload` on `track` of `channel`: SFrame-`protect` the
    /// whole frame at the current call epoch, fragment it under the MTU, and return an
    /// [`EngineStep`] whose `media` lane carries one [`OutboundMedia`] per fragment
    /// (the SAME ciphertext fanned out to every other member — SFrame is symmetric
    /// within the epoch). `keyframe` marks an independently-decodable frame.
    ///
    /// STALENESS GUARD (DEFERRED.md #51/#58): media MUST NOT be encrypted under a
    /// superseded epoch. If the per-channel [`MediaEngine`]'s epoch lags the MLS
    /// `current_epoch` (a prior best-effort [`Self::refresh_call_keys`] warned and
    /// lagged), we attempt ONE fresh derivation; if it still lags we return
    /// [`EngineError::MediaKeysStale`] and emit NOTHING (never panic, never send on
    /// stale keys). [`EngineError::NotJoined`] for an inactive channel; a
    /// [`MediaCoreError`] (e.g. an empty roster, or an over-MTU config) bubbles as
    /// [`EngineError::MediaCore`].
    pub fn send_media(
        &mut self,
        channel: &ChannelId,
        track: TrackId,
        payload: &[u8],
        keyframe: bool,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // Is the media epoch behind the MLS epoch? (Read first; the borrow of
        // `self.channels` is released before the best-effort refresh below.)
        let lagging = match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a.call_keys.media.epoch() != a.group.current_epoch(),
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        let mut step = EngineStep::default();
        if lagging {
            // Cheap: re-derive at the current epoch (best-effort; may heal the lag).
            self.refresh_call_keys(channel, &mut step);
        }
        let active = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        if active.call_keys.media.epoch() != active.group.current_epoch() {
            // Still stale after the refresh attempt: refuse to encrypt on the
            // superseded epoch and emit nothing (the step, incl. any refresh warning,
            // is discarded with the error).
            return Err(EngineError::MediaKeysStale(channel.clone()));
        }
        active
            .call_keys
            .media
            .send_frame(track, payload, keyframe, now_ms)?;
        drain_media(channel, &mut active.call_keys.media, &mut step);
        Ok(step)
    }

    /// Feed one authenticated inbound media `datagram` from `sender` on `channel` into
    /// the per-channel [`MediaEngine`]: reassemble, and (when a frame completes)
    /// `unprotect` and deliver it. `sender` is the transport-AUTHENTICATED identity —
    /// the protector enforces that the datagram's SFrame KID matches the KID expected
    /// for `sender` (the RFC 9605 §7.2 binding), so a forged / wrong-KID / non-roster
    /// / malformed datagram yields NO [`EngineEvent::MediaFrame`] and a soft
    /// [`EngineEvent::Warning`] — never an abort. Completed frames surface as
    /// [`EngineEvent::MediaFrame`] (screen: immediately; voice: once its jitter
    /// playout instant arrives, possibly only on a later [`Self::tick`]); voice gaps
    /// surface as [`EngineEvent::MediaLoss`]. [`EngineError::NotJoined`] for an
    /// inactive channel.
    pub fn handle_media_inbound(
        &mut self,
        channel: &ChannelId,
        sender: IdentityId,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        let active = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        if let Err(e) = active
            .call_keys
            .media
            .handle_inbound(sender, datagram, now_ms)
        {
            // Drop the frame, keep the engine usable (the binding/AEAD doing its job,
            // a malformed datagram, or an unknown peer). A LIVENESS event, not fatal.
            step.events.push(EngineEvent::Warning(format!(
                "dropped an inbound media datagram on channel {channel:?}: {e}"
            )));
            return Ok(step);
        }
        drain_media(channel, &mut active.call_keys.media, &mut step);
        Ok(step)
    }

    /// The next `now_ms` at which [`Self::tick`] would do media work on `channel`
    /// (release a due voice frame, declare a due voice loss, or GC a stale partial),
    /// or `None` if nothing is pending / the channel is inactive. The runner consults
    /// this to schedule its next `tick` precisely (the carrier milestone).
    pub fn media_poll_timeout(&self, channel: &ChannelId) -> Option<u64> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a.call_keys.media.poll_timeout(),
            _ => None,
        }
    }

    /// Whether a locally-issued commit is currently in flight for `channel`.
    pub fn has_pending_commit(&self, channel: &ChannelId) -> bool {
        matches!(self.channels.get(channel), Some(ChannelEntry::Active(a)) if a.pending.is_some())
    }

    /// Whether `identity` is an ACTIVE member of `channel`.
    ///
    /// Lets the host tell a RECONNECTING peer (already in the group, e.g. revived
    /// from its persisted store) apart from a NEW joiner: re-adding an existing
    /// member fails MLS's duplicate-signature-key check, so the host must skip the
    /// add for one that is already a member. A `Joining` (not-yet-welcomed) entry
    /// is not yet a member, so this is `false` for it.
    pub fn is_member(&self, channel: &ChannelId, identity: &IdentityId) -> bool {
        matches!(self.channels.get(channel), Some(ChannelEntry::Active(a)) if a.group.is_member(identity))
    }

    /// The harmony [`IdentityId`] a published KeyPackage names, read WITHOUT
    /// verifying the package (the verifying add happens in [`Self::add_member`]).
    /// The host pairs this with [`Self::is_member`] to decide whether an inbound
    /// key package is a new join or a redundant re-add of an existing member.
    pub fn key_package_identity(&self, key_package: &[u8]) -> Result<IdentityId, EngineError> {
        Ok(identity_in_key_package(key_package)?)
    }

    /// The current roster of `channel`: the [`IdentityId`] of every active member,
    /// or an empty vec if we are not an active member. Read-only (no MLS types
    /// leak). The runner reads this to hand the relay the per-channel roster that
    /// keys COMMIT retention (a member who joined but never originated must still be
    /// able to pull the commit they missed); the engine also uses it internally
    /// when pruning. See `harmony_relay::Relay::prune` and CLAUDE.md.
    pub fn members(&self, channel: &ChannelId) -> Vec<IdentityId> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a.group.members(),
            _ => Vec::new(),
        }
    }

    /// The channels we are an ACTIVE member of (a Welcome-completed membership,
    /// not a still-pending join). Lets a host repopulate its UI after a restart:
    /// [`Engine::new`] revives exactly these from the persisted store.
    pub fn active_channels(&self) -> Vec<ChannelId> {
        self.channels
            .iter()
            .filter_map(|(id, entry)| match entry {
                ChannelEntry::Active(_) => Some(id.clone()),
                ChannelEntry::Joining(_) => None,
            })
            .collect()
    }

    /// The cached display profile for `identity`, or `None` if we have never
    /// received (or set, for ourselves) one. Read-through to the durable
    /// [`ProfileStore`]; a store read error surfaces as `None` (the UI falls back
    /// to the deterministic identity-derived label/colour).
    pub fn profile(&self, identity: &IdentityId) -> Option<ProfileRecord> {
        self.store.get_profile(identity).ok().flatten()
    }

    /// Our own cached profile, if we have set one.
    pub fn own_profile(&self) -> Option<ProfileRecord> {
        self.profile(&self.me)
    }

    /// Every cached profile, for warming a UI's initial paint. A store read error
    /// surfaces as an empty list.
    pub fn profiles(&self) -> Vec<ProfileRecord> {
        self.store.list_profiles().unwrap_or_default()
    }

    /// Every blob hash we must KEEP locally: the file referenced by any live message
    /// (across all active channels) plus every cached avatar. The host hands this to
    /// the transport's blob GC as the protect-set — so a file whose message has
    /// EXPIRED (and is therefore no longer in the log) drops out and its bytes are
    /// reclaimed, while a file still referenced by a live message stays. Read-only;
    /// a store read error skips that source rather than failing.
    pub fn referenced_blob_hashes(&self) -> HashSet<[u8; 32]> {
        let mut keep = HashSet::new();
        for channel in self.active_channels() {
            if let Ok(history) = self.store.history(&channel) {
                for message in history {
                    if let Content::File(file) = message.content {
                        keep.insert(file.hash);
                    }
                }
            }
        }
        for profile in self.store.list_profiles().unwrap_or_default() {
            if let Some(avatar) = profile.avatar {
                keep.insert(avatar.hash);
            }
        }
        keep
    }

    /// Update the store-and-forward TTL backstop (ms) at runtime, plumbing to the
    /// [`Relay`]. Affects only how long *future*-buffered frames are retained; the
    /// engine makes no relay/ordering decision here — it forwards the host's
    /// preference to the relay it owns.
    pub fn set_ttl_ms(&mut self, ttl_ms: u64) {
        self.config.ttl_ms = ttl_ms;
        self.relay.set_ttl_ms(ttl_ms);
    }

    /// Recover the owned keystore and store (e.g. to simulate a restart in tests,
    /// or hand the durable store to a new engine instance).
    pub fn into_parts(self) -> (Keystore, S) {
        (self.keystore, self.store)
    }

    // === Channel operations (each returns an EngineStep of effects) ===

    /// Found a brand-new channel (MLS group) with us as the sole member.
    pub fn create_channel(&mut self, channel: &ChannelId) -> Result<EngineStep, EngineError> {
        if self.channels.contains_key(channel) {
            return Err(EngineError::AlreadyJoined(channel.clone()));
        }
        let group = ChannelGroup::create(channel, &self.signer, &self.me)?;
        let blob = group.save_state()?;
        self.store.save_state(channel, &blob)?;
        self.channels.insert(
            channel.clone(),
            ChannelEntry::Active(Box::new(ActiveChannel {
                group,
                pending: None,
                call_keys: CallKeys::new(
                    self.config.call_cipher_suite,
                    self.config.call_epoch_bits,
                    self.me.clone(),
                    self.config.media_max_datagram_payload,
                ),
            })),
        );
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::ChannelJoined(channel.clone()));
        // Derive call keys for the initial (sole-member) epoch.
        self.refresh_call_keys(channel, &mut step);
        // No announce here: the founder is the sole member, so there is no one to
        // tell, and a frame encrypted at this epoch is undecryptable by any future
        // joiner anyway. Our profile propagates via `set_profile` and the
        // re-announce when a member is added (both buffered for catch-up).
        Ok(step)
    }

    /// Publish a KeyPackage so others can add us to `channel`, retaining the
    /// private keys locally for a later [`Engine::join_from_welcome`].
    pub fn publish_key_package(&mut self, channel: &ChannelId) -> Result<EngineStep, EngineError> {
        if self.channels.contains_key(channel) {
            return Err(EngineError::AlreadyJoined(channel.clone()));
        }
        let pending = PendingMember::new(channel);
        let kp = pending.publish_key_package(&self.signer, &self.me)?;
        self.channels
            .insert(channel.clone(), ChannelEntry::Joining(Box::new(pending)));
        let mut step = EngineStep::default();
        step.key_exchange.push(KeyExchange::KeyPackage {
            channel: channel.clone(),
            bytes: kp,
        });
        Ok(step)
    }

    /// Join `channel` from a Welcome produced by another member's add-commit.
    ///
    /// Consumes the staged [`PendingMember`]; a failed join therefore discards it
    /// (the host must re-publish a key package to retry). On success also emits a
    /// catch-up request so a freshly-joined peer pulls history it predates.
    pub fn join_from_welcome(
        &mut self,
        channel: &ChannelId,
        welcome: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let pending = match self.channels.remove(channel) {
            Some(ChannelEntry::Joining(p)) => p,
            Some(other) => {
                // Not a join in progress: leave state untouched.
                self.channels.insert(channel.clone(), other);
                return Err(EngineError::NotJoining(channel.clone()));
            }
            None => return Err(EngineError::NotJoining(channel.clone())),
        };
        let group = pending.join_from_welcome(welcome)?;
        let blob = group.save_state()?;
        self.store.save_state(channel, &blob)?;
        self.channels.insert(
            channel.clone(),
            ChannelEntry::Active(Box::new(ActiveChannel {
                group,
                pending: None,
                call_keys: CallKeys::new(
                    self.config.call_cipher_suite,
                    self.config.call_epoch_bits,
                    self.me.clone(),
                    self.config.media_max_datagram_payload,
                ),
            })),
        );
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::ChannelJoined(channel.clone()));
        // Derive call keys for the just-joined epoch (membership now includes us).
        self.refresh_call_keys(channel, &mut step);
        self.push_catch_up_request(channel, &mut step)?;
        // Announce-on-join: tell the channel who we are (no-op until a profile is
        // set). Buffered for store-and-forward so a LATER joiner can pull it from
        // us; existing members also re-announce when they observe us added.
        self.maybe_announce(channel, now_ms, &mut step)?;
        Ok(step)
    }

    /// Ask the channel for everything after our high-water mark (e.g. on
    /// reconnect). Emits a single relay-control [`Outbound`].
    pub fn request_catch_up(&self, channel: &ChannelId) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        self.push_catch_up_request(channel, &mut step)?;
        Ok(step)
    }

    /// Add a member from their published KeyPackage bytes. Stages a PENDING
    /// commit (broadcast now; finalized on [`Engine::tick`] or resolved on a
    /// conflict) and holds the Welcome until the commit is finalized.
    pub fn add_member(
        &mut self,
        channel: &ChannelId,
        key_package: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let commit = {
            // Direct field access (not a `&mut self` helper) so `self.signer` can
            // be borrowed disjointly from `self.channels`.
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(channel.clone())),
            };
            if active.pending.is_some() {
                return Err(EngineError::CommitInFlight(channel.clone()));
            }
            let (commit, welcome) = active.group.add_member(&self.signer, key_package)?;
            active.pending = Some(PendingCommit {
                commit_bytes: commit.clone(),
                intent: CommitIntent::AddMember {
                    key_package: key_package.to_vec(),
                },
                issued_at_ms: now_ms,
                welcome: Some(welcome),
            });
            commit
        };
        Ok(broadcast_live(channel, &commit))
    }

    /// Remove a member by their identity. Stages a PENDING commit, like
    /// [`Engine::add_member`].
    pub fn remove_member(
        &mut self,
        channel: &ChannelId,
        identity: &IdentityId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let commit = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(channel.clone())),
            };
            if active.pending.is_some() {
                return Err(EngineError::CommitInFlight(channel.clone()));
            }
            let commit = active.group.remove_member(&self.signer, identity)?;
            active.pending = Some(PendingCommit {
                commit_bytes: commit.clone(),
                intent: CommitIntent::RemoveMember {
                    identity: identity.clone(),
                },
                issued_at_ms: now_ms,
                welcome: None,
            });
            commit
        };
        Ok(broadcast_live(channel, &commit))
    }

    /// Rotate our own leaf key. Stages a PENDING commit, like
    /// [`Engine::add_member`].
    pub fn self_update(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let commit = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(channel.clone())),
            };
            if active.pending.is_some() {
                return Err(EngineError::CommitInFlight(channel.clone()));
            }
            let commit = active.group.self_update(&self.signer)?;
            active.pending = Some(PendingCommit {
                commit_bytes: commit.clone(),
                intent: CommitIntent::SelfUpdate,
                issued_at_ms: now_ms,
                welcome: None,
            });
            commit
        };
        Ok(broadcast_live(channel, &commit))
    }

    /// Send text to a channel, kept forever (no auto-deletion). Shorthand for
    /// [`Self::send_text_with_lifetime`] with `lifetime_ms = None`.
    pub fn send_text(
        &mut self,
        channel: &ChannelId,
        text: &str,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_text_with_lifetime(channel, text, None, now_ms)
    }

    /// Send text to a channel with an author-chosen auto-deletion window: tick
    /// Lamport, build a content-addressed [`Message`] stamped with `lifetime_ms`
    /// (`None` = keep forever), encrypt it, LOCAL-ECHO it into our own log, buffer
    /// it for store-and-forward, and emit the live [`Outbound`]. Every peer (and we
    /// ourselves) deletes the message once the window elapses — see the
    /// [`Engine::tick`] expiry sweep and the receive-path expiry drop.
    pub fn send_text_with_lifetime(
        &mut self,
        channel: &ChannelId,
        text: &str,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_content(
            channel,
            Content::Text(text.to_string()),
            lifetime_ms,
            now_ms,
        )
    }

    /// Send a voice-call presence signal ([`Content::Call`]) on `channel`. Rides the
    /// SAME ordered, encrypted rail as chat (local-echo + store-and-forward), so call
    /// presence converges for offline peers too. Kept forever (`lifetime_ms = None`):
    /// it is a small status record, and the app folds the Join/Leave stream to derive
    /// who is in the call and to render the "started a call" / "Call ended" lines.
    pub fn send_call_event(
        &mut self,
        channel: &ChannelId,
        kind: CallEvent,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_content(channel, Content::Call(kind), None, now_ms)
    }

    /// Shared send body for any [`Content`]: tick Lamport, build a content-addressed
    /// [`Message`] stamped with `lifetime_ms`, local-echo it into our own log, and
    /// dispatch it (broadcast now, or defer past a pending commit — see
    /// [`Engine::dispatch_send`]). See [`Engine::send_text_with_lifetime`] for the
    /// disappearing-message semantics.
    fn send_content(
        &mut self,
        channel: &ChannelId,
        content: Content,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // Don't tick the clock for a channel we cannot send to.
        if !matches!(self.channels.get(channel), Some(ChannelEntry::Active(_))) {
            return Err(EngineError::NotJoined(channel.clone()));
        }
        let logical = self.clock.tick();
        let id = message_id(&self.me, channel, logical, &content)?;
        let message = Message {
            id,
            channel: channel.clone(),
            author: self.me.clone(),
            time: SendTime {
                logical,
                wall_clock_ms: now_ms,
            },
            content,
            lifetime_ms,
        };

        // Local echo into our own log immediately (the UI shows it at once).
        self.store.append(message.clone())?;
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::MessageReceived(message.clone()));
        // Encrypt + broadcast now, OR defer if a commit is in flight (see
        // `dispatch_send` — never encrypt at an epoch we are about to supersede).
        self.dispatch_send(channel, message, now_ms, &mut step)?;
        Ok(step)
    }

    /// Encrypt `message` at the channel's CURRENT epoch and emit the live
    /// [`Outbound`] (tagged with its id so the runner reports the send outcome) —
    /// UNLESS a local commit is in flight, in which case the message is QUEUED to be
    /// flushed (re-encrypted) once that commit finalizes/resolves and the epoch
    /// advances.
    ///
    /// Why defer: an app frame is encrypted to a specific epoch. If we encrypt at
    /// epoch E while our own add/remove/update commit is pending, a peer that
    /// applies the commit first jumps to E+1 and DROPS our E-frame as stale — the
    /// message is silently eaten, yet our overlay neighbour count made it look sent.
    /// Deferring until the epoch settles (then sending at E+1, the epoch every peer —
    /// including a just-added member — converges to) closes that window. This does
    /// NOT touch the store or emit a local echo; the caller already did.
    fn dispatch_send(
        &mut self,
        channel: &ChannelId,
        message: Message,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let pending = matches!(
            self.channels.get(channel),
            Some(ChannelEntry::Active(a)) if a.pending.is_some()
        );
        if pending {
            self.pending_sends
                .entry(channel.clone())
                .or_default()
                .push(message);
            return Ok(());
        }

        let origin = message.id.clone();
        let plaintext = encode_payload(&AppPayload::Chat(message))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(channel.clone())),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Buffer so we can serve this frame to catch-up peers.
        self.relay
            .observe(channel, &self.me, now_ms, FrameKind::App, mls.clone());
        // `encrypt_app` advanced our MLS sender ratchet. Persist it NOW: only
        // commits persisted before, so a restart would rewind the ratchet and the
        // next send would reuse an already-consumed generation (SecretReuseError on
        // every receiver). See `persist_group`.
        self.persist_group(channel)?;
        step.outbound.push(Outbound {
            channel: channel.clone(),
            frame: frame_live(&mls),
            origin: Some(origin),
        });
        Ok(())
    }

    /// Flush every message queued for `channel` while a commit was pending,
    /// re-encrypting each at the channel's NOW-CURRENT (post-merge) epoch. Called
    /// from every epoch-advancing path (commit finalize / conflict win/loss / a
    /// foreign commit applied). A no-op if nothing was queued. The messages are
    /// already in the log (local-echoed at send time); this only puts them on the
    /// wire, now at an epoch peers can decrypt.
    fn flush_pending_sends(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if let Some(queued) = self.pending_sends.remove(channel) {
            for message in queued {
                // `pending` is now None (the commit just merged), so this takes the
                // live-send path and encrypts at the new epoch.
                self.dispatch_send(channel, message, now_ms, step)?;
            }
        }
        Ok(())
    }

    /// Re-send a previously-sent message (typically one the UI flagged as failed):
    /// look it up in the log by id and dispatch it at the channel's CURRENT epoch
    /// (re-encrypting — NOT replaying stale bytes, which a later epoch change would
    /// have made undecryptable). If a commit is in flight it is re-queued like a
    /// fresh send. A no-op (empty step) if the message is not in the log. Does not
    /// re-echo (the UI already shows it).
    pub fn resend(
        &mut self,
        channel: &ChannelId,
        message: &MessageId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        let found = self
            .store
            .history(channel)?
            .into_iter()
            .find(|m| &m.id == message);
        if let Some(message) = found {
            self.dispatch_send(channel, message, now_ms, &mut step)?;
        }
        Ok(step)
    }

    /// Send a file attachment: only the [`FileRef`] metadata travels on the wire
    /// (and is logged) — the bytes were already served as a blob by the runner and
    /// move out of band on demand. Validates the ref (caps), builds a
    /// [`Content::File`] [`Message`] stamped with `lifetime_ms`, local-echoes it, and
    /// dispatches it (queued behind a pending commit, same as text — see
    /// [`Self::dispatch_send`]). Records the file hash as locally available so we
    /// never try to fetch our own file. Returns [`EngineError::InvalidFile`] (and
    /// changes nothing) if the ref is invalid.
    pub fn send_file(
        &mut self,
        channel: &ChannelId,
        file: FileRef,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        if !matches!(self.channels.get(channel), Some(ChannelEntry::Active(_))) {
            return Err(EngineError::NotJoined(channel.clone()));
        }
        file.validate()
            .map_err(|e| EngineError::InvalidFile(e.to_string()))?;
        let logical = self.clock.tick();
        let content = Content::File(file.clone());
        let id = message_id(&self.me, channel, logical, &content)?;
        let message = Message {
            id,
            channel: channel.clone(),
            author: self.me.clone(),
            time: SendTime {
                logical,
                wall_clock_ms: now_ms,
            },
            content,
            lifetime_ms,
        };
        // We hold our own file's bytes already; never fetch them.
        self.available_files.insert(file.hash);
        self.store.append(message.clone())?;
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::MessageReceived(message.clone()));
        self.dispatch_send(channel, message, now_ms, &mut step)?;
        Ok(step)
    }

    /// Intent: if `message` on `channel` is a [`Content::File`] whose BYTES we do not
    /// hold locally, emit a [`FileEffect::FetchFile`] to pull them from `peer`. Pure:
    /// no state change. The host calls this on receiving a file message (auto-fetch
    /// when the author is reachable) and on a click-to-fetch. A no-op if the message
    /// is unknown, is not a file, or we already hold the bytes.
    pub fn fetch_file_if_missing(
        &mut self,
        channel: &ChannelId,
        message: &MessageId,
        peer: PeerHint,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        let file = self
            .store
            .history(channel)?
            .into_iter()
            .find(|m| &m.id == message)
            .and_then(|m| match m.content {
                Content::File(file) => Some(file),
                _ => None,
            });
        if let Some(file) = file {
            if !self.available_files.contains(&file.hash) {
                step.file_io.push(FileEffect::FetchFile {
                    provider: peer,
                    file,
                });
            }
        }
        Ok(step)
    }

    /// Ingest file bytes a fetch produced for `hash`. Re-validates BLAKE3(bytes) ==
    /// `hash` (the length was already enforced by the transport's `fetch_file`
    /// against the [`FileRef`] size). On success marks the file locally available and
    /// emits [`EngineEvent::FileAvailable`]; on a hash mismatch drops the bytes with a
    /// diagnostic [`EngineEvent::Warning`] and changes nothing. Never panics.
    pub fn on_file_fetched(&mut self, hash: [u8; 32], bytes: &[u8]) -> EngineStep {
        let mut step = EngineStep::default();
        if blake3::hash(bytes).as_bytes() != &hash {
            step.events.push(EngineEvent::Warning(
                "fetched file bytes failed hash verification; discarded".to_string(),
            ));
            return step;
        }
        self.available_files.insert(hash);
        step.events.push(EngineEvent::FileAvailable { hash });
        step
    }

    /// A blob fetch for a file failed (provider unreachable / sender offline, a
    /// timeout, an unknown hash, or a length/hash mismatch). Surfaces a soft
    /// [`EngineEvent::FileUnavailable`] so the UI can clear its "downloading" state
    /// and offer a retry; no state change here. The host MAY retry (a click-to-fetch);
    /// the engine never auto-retries.
    pub fn on_file_fetch_failed(&mut self, hash: [u8; 32], reason: String) -> EngineStep {
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::FileUnavailable { hash, reason });
        step
    }

    /// Delete a locally-held message from the durable log by id.
    ///
    /// Intended for a FAILED send the user chooses to discard: that frame never
    /// reached anyone else, so dropping our local copy keeps no one out of sync.
    /// (Deleting a message others already hold removes it only HERE — there is no
    /// retraction protocol; that is a deliberate non-goal of this feature.) Emits
    /// [`EngineEvent::MessageDeleted`] so the UI can drop it from the feed.
    pub fn delete_message(
        &mut self,
        channel: &ChannelId,
        message: &MessageId,
    ) -> Result<EngineStep, EngineError> {
        self.store.remove(channel, message)?;
        // If it was still queued behind a pending commit (deleted before it ever
        // went out), drop it from the queue so the flush does not resurrect it.
        if let Some(queued) = self.pending_sends.get_mut(channel) {
            queued.retain(|m| &m.id != message);
        }
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::MessageDeleted {
            channel: channel.clone(),
            message: message.clone(),
        });
        Ok(step)
    }

    /// Broadcast an ephemeral presence beat on `channel`: `online` true for a
    /// periodic heartbeat, false for a clean-quit goodbye. Encrypts an
    /// [`AppPayload::Presence`] app frame and emits a single live [`Outbound`] with
    /// NO `origin` (so it carries no send-outcome tracking). It is NOT logged and
    /// NOT observed by the relay — presence is ephemeral and meaningless once stale.
    ///
    /// A no-op (empty step) for a channel we are not an active member of, so the
    /// runner can beat every active channel without pre-checking membership.
    ///
    /// COST: `encrypt_app` advances our MLS application ratchet, so we persist the
    /// group state (same rule as [`Self::send_text`]) to avoid a restart rewinding
    /// it. Each beat therefore costs one ratchet generation + one state snapshot;
    /// see [`PresenceBeat`] for the catch-up interaction this implies.
    pub fn send_presence(
        &mut self,
        channel: &ChannelId,
        online: bool,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let beat = PresenceBeat {
            online,
            sent_ms: now_ms,
        };
        let plaintext = encode_payload(&AppPayload::Presence(beat))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Ok(EngineStep::default()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Ratchet advanced; persist it. NOT appended to the log, NOT relay-observed.
        self.persist_group(channel)?;
        Ok(broadcast_live(channel, &mls))
    }

    /// A snapshot of `channel`'s per-member presence: `(identity, online)` for every
    /// member we have heard a beat from this session. A member we have not heard
    /// from is absent (the UI renders it as unknown). Read-only; ephemeral.
    pub fn presence(&self, channel: &ChannelId) -> Vec<(IdentityId, bool)> {
        self.presence
            .get(channel)
            .map(|members| {
                members
                    .iter()
                    .map(|(id, state)| (id.clone(), state.online))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Apply a liveness signal from `sender` on `channel`: a presence beat
    /// (`online` is the beat's flag) OR a recent chat message (`online = true`).
    /// Updates the live presence map — reorder-guarded by `stamp_ms` (the sender's
    /// wall-clock stamp), so a late older-stamped signal never overrides a newer
    /// state — and emits [`EngineEvent::PresenceChanged`] when the resulting online
    /// state flips or the member is newly seen. Pure in-memory; never logs.
    fn apply_presence(
        &mut self,
        channel: &ChannelId,
        sender: &IdentityId,
        online: bool,
        stamp_ms: u64,
        now_ms: u64,
        step: &mut EngineStep,
    ) {
        let members = self.presence.entry(channel.clone()).or_default();
        let changed = match members.get_mut(sender) {
            Some(state) => {
                // Any signal proves liveness now; only a newer-stamped one may flip
                // the online flag.
                state.last_seen_ms = state.last_seen_ms.max(now_ms);
                if stamp_ms >= state.sent_ms {
                    let flipped = state.online != online;
                    state.online = online;
                    state.sent_ms = stamp_ms;
                    flipped
                } else {
                    false
                }
            }
            None => {
                members.insert(
                    sender.clone(),
                    PresenceState {
                        online,
                        sent_ms: stamp_ms,
                        last_seen_ms: now_ms,
                    },
                );
                true
            }
        };
        if changed {
            step.events.push(EngineEvent::PresenceChanged {
                channel: channel.clone(),
                identity: sender.clone(),
                online,
            });
        }
    }

    /// Leave `channel`, purging ALL local state for it: in-memory membership (any
    /// active group or pending join), the relay's buffers/cursor, and every durable
    /// per-channel record — group-state snapshot, message history, relay mark, and
    /// learned peers. Emits [`EngineEvent::ChannelLeft`].
    ///
    /// This is a LOCAL leave (CLAUDE.md scope): it does NOT issue an MLS removal, so
    /// the OTHER members' group state still lists this peer as a member (a "ghost"
    /// leaf) — they may keep encrypting to a member who is gone. A propagated
    /// self-removal would need an MLS self-Remove proposal committed by another
    /// member (online coordination through the conflict resolver) and is out of
    /// scope; see DEFERRED.md. Because we delete the group-state snapshot,
    /// [`Self::active_channels`] no longer lists the channel, so a restart neither
    /// revives nor re-subscribes it — the durable record that we left.
    ///
    /// Idempotent: leaving a channel we are not in still purges any persisted
    /// remnants and emits the event, never an error.
    pub fn leave_channel(&mut self, channel: &ChannelId) -> Result<EngineStep, EngineError> {
        // Drop in-memory membership and per-channel bookkeeping.
        self.channels.remove(channel);
        self.behind.remove(channel);
        self.announced.remove(channel);
        self.presence.remove(channel);
        self.pending_sends.remove(channel);
        // Drop the relay's in-memory state (buffer, ack marks, catch-up cursor).
        self.relay.forget_channel(channel);
        // Purge the durable per-channel records. Each delete is idempotent.
        self.store.clear_channel(channel)?;
        self.store.delete_state(channel)?;
        self.store.delete_mark(channel)?;
        self.store.delete_peers(channel)?;
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::ChannelLeft(channel.clone()));
        Ok(step)
    }

    /// Persist the runner's learned bootstrap-peers blob for `channel` (opaque
    /// bytes; the runner postcard-encodes the `PeerAddr`s). A durable pass-through
    /// only — the engine never interprets transport addressing — so a restarted
    /// peer (including a founder) can re-dial known members on reconnect.
    pub fn save_channel_peers(
        &mut self,
        channel: &ChannelId,
        blob: &[u8],
    ) -> Result<(), EngineError> {
        self.store.save_peers(channel, blob)?;
        Ok(())
    }

    /// Load the persisted learned-peers blob for `channel`, or `None` if none.
    pub fn channel_peers(&self, channel: &ChannelId) -> Result<Option<Vec<u8>>, EngineError> {
        Ok(self.store.load_peers(channel)?)
    }

    // === Profile propagation (the signed-record rail) ===

    /// Set (and propagate) our own display profile, optionally with an avatar.
    ///
    /// Bumps our profile version (last-writer-wins), validates the fields (caps,
    /// `#rrggbb` colour, avatar size cap) and signs the canonical record with our
    /// long-term identity key via [`Keystore::sign_profile`]; on any violation it
    /// returns [`EngineError::InvalidProfile`] and changes nothing. On success it
    /// persists the record, emits [`EngineEvent::ProfileUpdated`] for ourselves,
    /// emits [`ProfileEffect::PublishOwnProfileRecord`] so the runner makes the
    /// record answerable to direct profile pulls, and announces it to every channel
    /// we are an active member of.
    ///
    /// `avatar` is an [`AvatarRef`] the runner has ALREADY served as a blob (its
    /// bytes are local and offered); the engine records the hash as locally
    /// available so it never tries to fetch its own avatar.
    pub fn set_profile(
        &mut self,
        display_name: &str,
        color: &str,
        status: &str,
        avatar: Option<AvatarRef>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let version = self.own_profile().map(|p| p.version).unwrap_or(0) + 1;
        // Validate + sign in one place; an invalid record is never constructed.
        let record = self
            .keystore
            .sign_profile(display_name, color, status, avatar, version, now_ms)
            .map_err(|e| EngineError::InvalidProfile(e.to_string()))?;
        self.store.upsert_profile(record.clone())?;
        if let Some(a) = &record.avatar {
            self.available_avatars.insert(a.hash);
            self.avatar_owners.insert(a.hash, self.me.clone());
        }

        let mut step = EngineStep::default();
        step.events.push(profile_updated_event(&record));
        // Make the record answerable to direct profile pulls (record ONLY — never
        // avatar bytes; see the CORE INVARIANT).
        step.profile_io
            .push(ProfileEffect::PublishOwnProfileRecord {
                record: record.clone(),
            });
        // Announce to every active channel. The dedup mark re-broadcasts on later
        // membership growth, so new joiners still learn us (see `maybe_announce`).
        let channels: Vec<ChannelId> = self
            .channels
            .iter()
            .filter_map(|(id, entry)| match entry {
                ChannelEntry::Active(_) => Some(id.clone()),
                ChannelEntry::Joining(_) => None,
            })
            .collect();
        for channel in channels {
            self.maybe_announce(&channel, now_ms, &mut step)?;
        }
        Ok(step)
    }

    /// Test-only: encrypt an arbitrary [`AppPayload`] into a live [`Outbound`] on
    /// `channel`, bypassing [`Self::send_text`] / [`Self::set_profile`]. This is
    /// the ONLY way a test can mint a frame that is MLS-authenticated as us yet
    /// carries a crafted (e.g. forged) payload — exactly what the receive-side
    /// verification is meant to reject. It is `#[doc(hidden)]` and exists purely
    /// for the deterministic test harness; production code never calls it.
    #[doc(hidden)]
    pub fn encrypt_payload_for_test(
        &mut self,
        channel: &ChannelId,
        payload: &AppPayload,
    ) -> Result<Outbound, EngineError> {
        let plaintext = encode_payload(payload)?;
        let active = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        let mls = active.group.encrypt_app(&self.signer, &plaintext)?;
        Ok(Outbound::broadcast(channel.clone(), frame_live(&mls)))
    }

    // === Receive path ===

    /// Handle one inbound transport frame. `sender_hint` is the transport
    /// neighbour that relayed it — NOT authenticated; never used for authorship
    /// or acks (those come from MLS). Decodes the relay tag and routes a live MLS
    /// frame or a relay-control message.
    pub fn handle_inbound(
        &mut self,
        channel: &ChannelId,
        sender_hint: &IdentityId,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // Deliberately untrusted: the authenticated originator always comes from
        // crypto, never from the transport neighbour.
        let _ = sender_hint;

        let mut step = EngineStep::default();
        match decode_frame(bytes)? {
            InboundFrame::Live(mls) => {
                self.process_live(channel, mls, now_ms, &mut step)?;
            }
            InboundFrame::Relay(msg) => match msg {
                RelayMsg::CatchUpRequest { .. } => {
                    // Answer with the frames the requester is missing (empty if we
                    // have opted out of relaying), broadcast back on the channel.
                    let batch = self.relay.handle_request(&msg)?;
                    step.outbound
                        .push(Outbound::broadcast(channel.clone(), frame_relay(&batch)?));
                }
                RelayMsg::CatchUpBatch { .. } => {
                    // Replay the missing frames IN SEQ ORDER through the SAME live
                    // handling, so a replayed commit advances the epoch BEFORE the
                    // app frame encrypted to it.
                    let frames = self.relay.apply_batch(msg)?;
                    for mls in frames {
                        self.process_live(channel, mls, now_ms, &mut step)?;
                    }
                    self.relay.persist_marks(&mut self.store)?;
                }
            },
        }
        Ok(step)
    }

    /// Explicit, host-driven tick (NO timer): finalize uncontested pending commits
    /// past the settle window, then prune the relay buffer.
    pub fn tick(&mut self, now_ms: u64) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        let settle = self.config.settle_window_ms;
        let ready: Vec<ChannelId> = self
            .channels
            .iter()
            .filter_map(|(channel, entry)| match entry {
                ChannelEntry::Active(a) => a.pending.as_ref().and_then(|p| {
                    (now_ms.saturating_sub(p.issued_at_ms) >= settle).then(|| channel.clone())
                }),
                ChannelEntry::Joining(_) => None,
            })
            .collect();
        for channel in ready {
            self.finalize_pending(&channel, now_ms, &mut step)?;
        }
        // Hand the relay the CURRENT roster of every active channel so commit
        // retention can hold a commit until EVERY member (even one that joined but
        // never originated) has acked past it — only the TTL reaps a vanished
        // member. The roster crosses as plain IdentityIds; the relay never parses
        // MLS. App-frame retention stays best-effort and ignores the roster.
        let rosters: HashMap<ChannelId, Vec<IdentityId>> = self
            .channels
            .iter()
            .filter_map(|(channel, entry)| match entry {
                ChannelEntry::Active(a) => Some((channel.clone(), a.group.members())),
                ChannelEntry::Joining(_) => None,
            })
            .collect();
        self.relay.prune(now_ms, &rosters);

        // Sweep stale presence: a member whose last beat aged past the freshness
        // window flips offline (a silent death with no goodbye). Collect first so we
        // do not hold a borrow of `self.presence` while pushing events.
        let mut stale: Vec<(ChannelId, IdentityId)> = Vec::new();
        for (channel, members) in &self.presence {
            for (identity, state) in members {
                if state.online && now_ms.saturating_sub(state.last_seen_ms) > PRESENCE_STALE_MS {
                    stale.push((channel.clone(), identity.clone()));
                }
            }
        }
        for (channel, identity) in stale {
            if let Some(state) = self
                .presence
                .get_mut(&channel)
                .and_then(|m| m.get_mut(&identity))
            {
                state.online = false;
            }
            step.events.push(EngineEvent::PresenceChanged {
                channel,
                identity,
                online: false,
            });
        }

        // Sweep auto-deleted (expired) messages from the durable log, throttled so
        // we do not scan every tick. Each removed message surfaces as a
        // `MessageDeleted` so the UI drops it from the feed. This deletes OUR copy
        // (and every peer runs the same sweep over its own copy); there is no
        // retraction protocol — expiry converges because every peer holds the same
        // author-stamped lifetime.
        if now_ms.saturating_sub(self.last_expiry_sweep_ms) >= EXPIRY_SWEEP_INTERVAL_MS {
            self.last_expiry_sweep_ms = now_ms;
            for (channel, message) in self.store.delete_expired(now_ms)? {
                step.events
                    .push(EngineEvent::MessageDeleted { channel, message });
            }
        }

        // Drive each active channel's media-plane timers: release voice frames whose
        // jitter playout instant has arrived (and declare due losses), and GC stale
        // partial frames. The resulting MediaFrame/MediaLoss events drain onto the
        // step; timeouts never produce outbound datagrams. `handle_timeout` is
        // infallible in practice — a surprise error degrades to a Warning, never a
        // failed tick.
        for (channel, entry) in self.channels.iter_mut() {
            if let ChannelEntry::Active(a) = entry {
                let media = &mut a.call_keys.media;
                if let Err(e) = media.handle_timeout(now_ms) {
                    step.events.push(EngineEvent::Warning(format!(
                        "media timeout failed for channel {channel:?}: {e}"
                    )));
                    continue;
                }
                drain_media(channel, media, &mut step);
            }
        }
        Ok(step)
    }

    // === Internals ===

    /// Whether to (re)flag a behind-detected gap for `channel`, rate-limiting so a
    /// burst of future-epoch frames does not spam catch-up. Returns `true` (and
    /// records the decision) when the gap is NEW/larger than one we already flagged,
    /// or when [`BEHIND_REQUEST_COOLDOWN_MS`] has elapsed since the last flag for
    /// this channel; `false` otherwise. The mark is cleared on forward progress
    /// (see [`Self::process_live`]), so a fresh strand re-flags immediately.
    fn should_flag_behind(&mut self, channel: &ChannelId, target_epoch: u64, now_ms: u64) -> bool {
        match self.behind.get_mut(channel) {
            Some(mark) => {
                let escalated = target_epoch > mark.target_epoch;
                let cooled =
                    now_ms.saturating_sub(mark.last_request_ms) >= BEHIND_REQUEST_COOLDOWN_MS;
                if escalated || cooled {
                    mark.target_epoch = mark.target_epoch.max(target_epoch);
                    mark.last_request_ms = now_ms;
                    true
                } else {
                    false
                }
            }
            None => {
                self.behind.insert(
                    channel.clone(),
                    BehindMark {
                        target_epoch,
                        last_request_ms: now_ms,
                    },
                );
                true
            }
        }
    }

    fn push_catch_up_request(
        &self,
        channel: &ChannelId,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let req = self.relay.make_catch_up_request(channel);
        step.outbound
            .push(Outbound::broadcast(channel.clone(), frame_relay(&req)?));
        Ok(())
    }

    /// Process one decoded LIVE (MLS) frame: an application message or a handshake
    /// commit (possibly a conflicting one). Split into two phases so the crypto
    /// borrow of `self.channels` is released before touching `self.store` /
    /// `self.relay`.
    fn process_live(
        &mut self,
        channel: &ChannelId,
        mls: Vec<u8>,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Phase 1 — drive crypto (and, on a conflict, the resolver) under the
        // channel borrow; reduce the outcome to an owned `LiveAction`.
        let action = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                // Mid-join: we are subscribed to the gossip topic but not yet an MLS
                // member, so live frames we cannot process are EXPECTED here. Drop
                // them silently — surfacing a Warning per frame is just noise during
                // the join window (the Welcome + catch-up bring us current).
                Some(ChannelEntry::Joining(_)) => return Ok(()),
                // Not joining at all: more surprising, but still non-fatal. Surface
                // it (the app logs Warning at debug).
                None => {
                    step.events.push(EngineEvent::Warning(format!(
                        "dropped a live frame for channel {channel:?} we have not joined"
                    )));
                    return Ok(());
                }
            };
            // Read the frame's CLEARTEXT framing epoch (no decryption, no state
            // change). If it is AHEAD of ours we missed a commit and are BEHIND:
            // surface it and trigger catch-up rather than dropping it as a generic
            // undecryptable / wrong-epoch frame. epoch == ours -> process normally;
            // epoch < ours -> fall through (genuinely stale; process_incoming
            // classifies and ignores it). An unreadable header (not a channel
            // protocol message) also falls through to be classified there.
            let local_epoch = active.group.epoch();
            match frame_meta(&mls) {
                Ok(meta) if meta.epoch > local_epoch => LiveAction::Behind {
                    target_epoch: meta.epoch,
                },
                _ => match active.group.process_incoming(&mls) {
                    Ok(Incoming::Application { plaintext, sender }) => {
                        LiveAction::App { plaintext, sender }
                    }
                    Ok(Incoming::MembershipChanged { committer }) => {
                        LiveAction::Applied { committer }
                    }
                    Ok(Incoming::Conflict {
                        foreign_commit,
                        committer,
                    }) => {
                        // A competitor for our pending epoch arrived. Resolve now
                        // (single-concurrent-commit scope): the coordinator-free
                        // BLAKE3 tie-break converges every peer onto the same winner.
                        let pending = active.pending.take();
                        let local = pending.as_ref().map(|p| p.commit_bytes.clone());
                        let outcome = resolve_epoch(
                            &mut active.group,
                            local,
                            core::slice::from_ref(&foreign_commit),
                        )?;
                        match (outcome, pending) {
                            (Outcome::LocalWon, Some(p)) => LiveAction::Won {
                                commit_bytes: p.commit_bytes,
                                welcome: p.welcome,
                            },
                            (Outcome::LocalLost, Some(p)) => LiveAction::Lost {
                                committer,
                                intent: p.intent,
                            },
                            // A Conflict implies we had a pending commit; if not, the
                            // resolver applied the foreign winner without contest.
                            (_, _) => LiveAction::Applied { committer },
                        }
                    }
                    // Stale / wrong-epoch commit with nothing pending: the deferred
                    // late-arrival boundary. Log and ignore; state is unchanged.
                    Err(CryptoError::CommitConflict) => {
                        step.events.push(EngineEvent::Warning(format!(
                            "ignored a stale / wrong-epoch commit on channel {channel:?}"
                        )));
                        LiveAction::Nothing
                    }
                    // We have been evicted; drop the frame, don't crash.
                    Err(CryptoError::NotAMember(ch)) => {
                        step.events.push(EngineEvent::Warning(format!(
                            "dropped a frame for channel {ch:?}: we are not a member"
                        )));
                        LiveAction::Nothing
                    }
                    // Undecryptable app ciphertext (e.g. a replayed frame from an epoch
                    // we predate during catch-up): skip it, never fatal.
                    Err(CryptoError::DecryptFailed) => {
                        step.events.push(EngineEvent::Warning(format!(
                            "skipped an undecryptable frame on channel {channel:?}"
                        )));
                        LiveAction::Nothing
                    }
                    Err(e) => return Err(EngineError::Crypto(e)),
                },
            }
        };

        // Phase 2 — apply effects (store / relay / clock / events) with no channel
        // borrow held. Any successful processing means we are no longer behind for
        // this frame, so clear the behind mark; a later, higher gap re-arms it.
        if !matches!(action, LiveAction::Behind { .. } | LiveAction::Nothing) {
            self.behind.remove(channel);
        }
        match action {
            LiveAction::Nothing => {}
            LiveAction::Behind { target_epoch } => {
                // Surface the gap (the host/runner reacts by pulling catch-up over
                // the reliable direct channel). Idempotent / rate-limited: re-flag
                // only on a NEW (higher) gap or once the per-channel cooldown elapses,
                // so a burst of future-epoch frames does not spam catch-up.
                if self.should_flag_behind(channel, target_epoch, now_ms) {
                    step.events.push(EngineEvent::BehindDetected {
                        channel: channel.clone(),
                        target_epoch,
                    });
                }
            }
            LiveAction::App { plaintext, sender } => {
                // Decrypting this frame advanced our receive ratchet for `sender`.
                // Persist it so a restart does not rewind it and then have to
                // re-ratchet across the whole gap (which can exceed MLS's
                // out-of-order window after a long absence). Done before decode so a
                // malformed/forged payload still records the advance we already made.
                self.persist_group(channel)?;
                // One app frame now carries an `AppPayload`; route by variant.
                match decode_payload(&plaintext)? {
                    AppPayload::Chat(message) => {
                        // Author binding: the self-declared author MUST equal the
                        // MLS-authenticated sender, else drop (don't store/buffer).
                        if message.author != sender {
                            step.events.push(EngineEvent::Dropped {
                                channel: channel.clone(),
                                reason: format!(
                                    "author {:?} != MLS-authenticated sender {:?}",
                                    message.author, sender
                                ),
                            });
                            return Ok(());
                        }
                        // Already past its auto-deletion window on arrival (a live
                        // frame whose lifetime elapsed before it reached us, or a
                        // catch-up replay of an expired message): never log, surface,
                        // or relay it onward. The sender ratchet already advanced above.
                        if message.is_expired(now_ms) {
                            return Ok(());
                        }
                        self.store.append(message.clone())?;
                        self.relay
                            .observe(channel, &sender, now_ms, FrameKind::App, mls);
                        self.clock.observe(message.time.logical);
                        // A FRESH message is itself a liveness signal: mark its
                        // sender online (so a chatty member never needs an explicit
                        // beat). A redelivered/catch-up message older than the recency
                        // window does NOT — its sender may be long gone. Captured
                        // before the message is moved into the event.
                        let recent =
                            now_ms.saturating_sub(message.time.wall_clock_ms) <= RECENT_MESSAGE_MS;
                        let stamp = message.time.wall_clock_ms;
                        step.events.push(EngineEvent::MessageReceived(message));
                        if recent {
                            self.apply_presence(channel, &sender, true, stamp, now_ms, step);
                        }
                    }
                    AppPayload::Profile(record) => {
                        self.handle_profile_record(channel, record, &sender, step)?;
                    }
                    AppPayload::Presence(beat) => {
                        // Ephemeral: update the live presence map and surface any
                        // change. NEVER logged, NEVER relay-observed (so catch-up
                        // never replays a stale beat). `sender` is MLS-authenticated,
                        // so presence binds to identity without a transport mapping.
                        // The receive ratchet already advanced + persisted above.
                        self.apply_presence(
                            channel,
                            &sender,
                            beat.online,
                            beat.sent_ms,
                            now_ms,
                            step,
                        );
                    }
                }
            }
            LiveAction::Applied { committer } => {
                self.relay
                    .observe(channel, &committer, now_ms, FrameKind::Commit, mls);
                self.persist_group(channel)?;
                // Epoch advanced (foreign commit applied): re-key the call plane and
                // recompute KIDs from the new membership.
                self.refresh_call_keys(channel, step);
                step.events.push(EngineEvent::MembershipChanged {
                    channel: channel.clone(),
                });
                // A new member may have just joined: re-announce so they learn us
                // (deduped — only fires when the roster actually grew).
                self.maybe_announce(channel, now_ms, step)?;
                // The epoch advanced: flush any sends we held back while a commit
                // was in flight, now at the new epoch.
                self.flush_pending_sends(channel, now_ms, step)?;
            }
            LiveAction::Won {
                commit_bytes,
                welcome,
            } => {
                // Our own commit won; buffer OUR commit bytes (not the loser's
                // incoming frame) as the epoch-advancing frame.
                self.relay
                    .observe(channel, &self.me, now_ms, FrameKind::Commit, commit_bytes);
                self.persist_group(channel)?;
                // Epoch advanced (our commit won): re-key the call plane.
                self.refresh_call_keys(channel, step);
                step.events.push(EngineEvent::CommitFinalized {
                    channel: channel.clone(),
                });
                if let Some(bytes) = welcome {
                    step.key_exchange.push(KeyExchange::Welcome {
                        channel: channel.clone(),
                        bytes,
                    });
                }
                // Our add finalized: re-announce so the new member learns us
                // (deduped — only fires when the roster actually grew).
                self.maybe_announce(channel, now_ms, step)?;
                // The epoch advanced: flush any sends held back while pending.
                self.flush_pending_sends(channel, now_ms, step)?;
            }
            LiveAction::Lost { committer, intent } => {
                // `mls` IS the winning foreign commit (crypto returns the inbound
                // frame verbatim as foreign_commit); buffer it to serve onward.
                self.relay
                    .observe(channel, &committer, now_ms, FrameKind::Commit, mls);
                self.persist_group(channel)?;
                // Epoch advanced (to the winner, though our commit lost): re-key the
                // call plane so we hold the new epoch's base_key + KIDs too.
                self.refresh_call_keys(channel, step);
                step.events.push(EngineEvent::CommitRejected {
                    channel: channel.clone(),
                    intent,
                });
                // Our commit lost, but the epoch still advanced (to the winner): flush
                // any sends held back while it was pending, at the new epoch. The
                // engine does not auto-re-originate the rolled-back INTENT, but our
                // queued chat sends are not the intent and must not be stranded.
                self.flush_pending_sends(channel, now_ms, step)?;
            }
        }
        Ok(())
    }

    /// Finalize a single uncontested pending commit: merge it, buffer it, persist
    /// the new group state, and release any held Welcome.
    fn finalize_pending(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let (commit_bytes, welcome) = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(channel.clone())),
            };
            let pending = match active.pending.take() {
                Some(p) => p,
                None => return Ok(()),
            };
            active.group.merge_pending()?;
            (pending.commit_bytes, pending.welcome)
        };
        self.relay
            .observe(channel, &self.me, now_ms, FrameKind::Commit, commit_bytes);
        self.persist_group(channel)?;
        // Epoch advanced (uncontested commit finalized): re-key the call plane.
        self.refresh_call_keys(channel, step);
        step.events.push(EngineEvent::CommitFinalized {
            channel: channel.clone(),
        });
        if let Some(bytes) = welcome {
            step.key_exchange.push(KeyExchange::Welcome {
                channel: channel.clone(),
                bytes,
            });
        }
        // An uncontested add just finalized: re-announce so the new member learns
        // us (deduped — only fires when the roster actually grew).
        self.maybe_announce(channel, now_ms, step)?;
        // The epoch advanced: flush any sends held back while this commit was in
        // flight, now re-encrypted at the new epoch so every peer (and the new
        // member) can decrypt them.
        self.flush_pending_sends(channel, now_ms, step)?;
        Ok(())
    }

    /// (Re)derive `channel`'s SFrame call keys for the current MLS epoch (see
    /// [`derive_call_keys`]). BEST-EFFORT: a derivation failure is surfaced as an
    /// [`EngineEvent::Warning`] and otherwise ignored — the message plane is the
    /// source of truth and its state is already committed by the time this runs, so a
    /// dormant-call-key hiccup must never abort `handle_inbound` / `tick` / a channel
    /// op. A no-op for a non-active channel. Disjoint field borrows let us read
    /// `a.group` while mutating `a.call_keys`.
    fn refresh_call_keys(&mut self, channel: &ChannelId, step: &mut EngineStep) {
        let me = self.me.clone();
        if let Some(ChannelEntry::Active(a)) = self.channels.get_mut(channel) {
            if let Err(e) = derive_call_keys(&a.group, &mut a.call_keys, &me) {
                step.events.push(EngineEvent::Warning(format!(
                    "SFrame call-key derivation failed for channel {channel:?}: {e}"
                )));
            }
        }
    }

    /// Snapshot a channel's MLS group state and persist it durably.
    fn persist_group(&mut self, channel: &ChannelId) -> Result<(), EngineError> {
        let blob = match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a.group.save_state()?,
            _ => {
                return Err(EngineError::Inconsistent(
                    "persist_group called for a non-active channel",
                ))
            }
        };
        self.store.save_state(channel, &blob)?;
        Ok(())
    }

    /// Verify and (last-writer-wins) accept an inbound [`ProfileRecord`] decoded
    /// from an [`AppPayload::Profile`] app frame on `channel`. `sender` is the
    /// MLS-authenticated originator. Every rejection is a typed event, never a
    /// panic and never a partial cache update:
    /// - identity != sender (a member announcing someone else's profile) -> drop;
    /// - bad detached signature -> drop;
    /// - malformed colour -> drop;
    /// - not strictly newer than the cached version (stale / reordered) -> warn.
    ///
    /// On acceptance the cache is updated and [`EngineEvent::ProfileUpdated`] fires.
    fn handle_profile_record(
        &mut self,
        channel: &ChannelId,
        record: ProfileRecord,
        sender: &IdentityId,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // (a) A member may announce only their OWN profile.
        if &record.identity != sender {
            step.events.push(EngineEvent::Dropped {
                channel: channel.clone(),
                reason: format!(
                    "profile identity {:?} != MLS-authenticated sender {:?}",
                    record.identity, sender
                ),
            });
            return Ok(());
        }
        // (b) Verify signature + fields, then last-writer-wins. On the MLS rail we
        // cache the record (including its AvatarRef) but do NOT fetch avatar bytes:
        // bytes are pulled only via the explicit refresh path, which carries a
        // provider to fetch from (see `on_profile_record_received`).
        match self.evaluate_record(&record) {
            ProfileVerdict::Reject(reason) => {
                step.events.push(EngineEvent::Dropped {
                    channel: channel.clone(),
                    reason: format!("profile for {:?} rejected: {reason}", record.identity),
                });
            }
            ProfileVerdict::Stale => {
                step.events.push(EngineEvent::Warning(format!(
                    "ignored a stale profile for {:?} (version {})",
                    record.identity, record.version
                )));
            }
            ProfileVerdict::Accept => self.commit_record(record, step)?,
        }
        Ok(())
    }

    // === Out-of-channel profile pull + avatar fetch (milestone 1A) ===

    /// Verify + validate + last-writer-wins check for an inbound record WITHOUT
    /// mutating state. Pure CPU: domain-separated signature (binds to the record's
    /// own identity, [`verify_profile`]), then field/colour/avatar-size caps
    /// ([`ProfileRecord::validate`]), then the strictly-newer-version rule.
    fn evaluate_record(&self, record: &ProfileRecord) -> ProfileVerdict {
        if verify_profile(record).is_err() {
            return ProfileVerdict::Reject("signature did not verify".to_string());
        }
        if let Err(e) = record.validate() {
            return ProfileVerdict::Reject(e.to_string());
        }
        let cached = self
            .profile(&record.identity)
            .map(|p| p.version)
            .unwrap_or(0);
        if record.version <= cached {
            return ProfileVerdict::Stale;
        }
        ProfileVerdict::Accept
    }

    /// Commit an accepted record: durable last-writer-wins upsert, remember any
    /// avatar owner (so a later fetch can resolve it), and surface
    /// [`EngineEvent::ProfileUpdated`].
    fn commit_record(
        &mut self,
        record: ProfileRecord,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if let Some(a) = &record.avatar {
            self.avatar_owners.insert(a.hash, record.identity.clone());
        }
        self.store.upsert_profile(record.clone())?;
        step.events.push(profile_updated_event(&record));
        Ok(())
    }

    /// Intent: pull `identity`'s latest profile record directly from `peer`, out of
    /// band from any channel. Emits [`ProfileEffect::RequestProfileRecord`]; the
    /// runner performs the pull and feeds the answer to
    /// [`Self::on_profile_record_received`]. Pure: no state change here.
    pub fn refresh_profile(&mut self, identity: &IdentityId, peer: PeerHint) -> EngineStep {
        let mut step = EngineStep::default();
        step.profile_io.push(ProfileEffect::RequestProfileRecord {
            identity: identity.clone(),
            peer,
        });
        step
    }

    /// Intent: if we hold a profile for `identity` whose avatar BYTES we do not yet
    /// have locally, emit a [`ProfileEffect::FetchAvatar`] to pull them from `peer`.
    /// Pure: no state change.
    ///
    /// Unlike [`Self::on_profile_record_received`] (which fetches only on a strictly
    /// newer record), this is independent of record freshness — it covers the common
    /// case where we ALREADY cached the [`AvatarRef`] (e.g. via the in-channel
    /// announce rail, which deliberately does not fetch bytes) but never pulled the
    /// image. The host calls it on a profile open (pull-on-click) and when a record
    /// referencing an unheld avatar is accepted, so the bytes actually arrive.
    pub fn fetch_avatar_if_missing(&mut self, identity: &IdentityId, peer: PeerHint) -> EngineStep {
        let mut step = EngineStep::default();
        if let Some(avatar) = self.profile(identity).and_then(|p| p.avatar) {
            if !self.available_avatars.contains(&avatar.hash) {
                step.profile_io.push(ProfileEffect::FetchAvatar {
                    provider: peer,
                    avatar,
                });
            }
        }
        step
    }

    /// Ingest opaque postcard bytes of a [`ProfileRecord`] pulled from `provider`.
    /// Decodes, verifies (the signature binds to the record's OWN identity — no
    /// channel/sender context needed), validates fields/colour and the avatar size
    /// cap, and last-writer-wins upserts. A silently-invalid or stale record is
    /// dropped with a diagnostic [`EngineEvent::Warning`] and NO state change. On a
    /// fresh accept, if the record references an avatar whose bytes we do not already
    /// hold, emits [`ProfileEffect::FetchAvatar`] to pull them from the SAME provider.
    pub fn on_profile_record_received(
        &mut self,
        bytes: &[u8],
        provider: PeerHint,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        let record: ProfileRecord = match postcard::from_bytes(bytes) {
            Ok(record) => record,
            Err(e) => {
                step.events.push(EngineEvent::Warning(format!(
                    "undecodable profile record pulled from a peer: {e}"
                )));
                return Ok(step);
            }
        };
        match self.evaluate_record(&record) {
            ProfileVerdict::Reject(reason) => {
                step.events.push(EngineEvent::Warning(format!(
                    "rejected a pulled profile for {:?}: {reason}",
                    record.identity
                )));
            }
            ProfileVerdict::Stale => {
                step.events.push(EngineEvent::Warning(format!(
                    "ignored a stale pulled profile for {:?} (version {})",
                    record.identity, record.version
                )));
            }
            ProfileVerdict::Accept => {
                // `avatar` is Copy; capture it before `record` is moved into commit.
                let avatar = record.avatar;
                self.commit_record(record, &mut step)?;
                if let Some(avatar) = avatar {
                    if !self.available_avatars.contains(&avatar.hash) {
                        step.profile_io
                            .push(ProfileEffect::FetchAvatar { provider, avatar });
                    }
                }
            }
        }
        Ok(step)
    }

    /// Ingest avatar bytes a fetch produced for `hash`. Re-validates BLAKE3(bytes)
    /// == `hash` and, when we know the referencing record, that the length matches
    /// its [`AvatarRef::size`]. On success marks the avatar locally available and
    /// emits [`EngineEvent::AvatarUpdated`]; on any mismatch drops the bytes with a
    /// diagnostic [`EngineEvent::Warning`] and changes nothing. Never panics.
    pub fn on_avatar_fetched(&mut self, hash: [u8; 32], bytes: &[u8]) -> EngineStep {
        let mut step = EngineStep::default();
        if blake3::hash(bytes).as_bytes() != &hash {
            step.events.push(EngineEvent::Warning(
                "fetched avatar bytes failed hash verification; discarded".to_string(),
            ));
            return step;
        }
        let owner = self.avatar_owners.get(&hash).cloned();
        // If we know the referencing record, the declared size must match too.
        if let Some(identity) = &owner {
            if let Some(size) = self
                .profile(identity)
                .and_then(|p| p.avatar)
                .filter(|a| a.hash == hash)
                .map(|a| a.size)
            {
                if bytes.len() as u64 != u64::from(size) {
                    step.events.push(EngineEvent::Warning(
                        "fetched avatar length does not match the referenced size; discarded"
                            .to_string(),
                    ));
                    return step;
                }
            }
        }
        self.available_avatars.insert(hash);
        if let Some(identity) = owner {
            step.events
                .push(EngineEvent::AvatarUpdated { identity, hash });
        }
        step
    }

    /// A blob fetch for an avatar failed (provider unreachable, unknown hash, length
    /// mismatch at the transport). Surfaces a diagnostic; no state change. The host
    /// MAY retry via [`Self::refresh_profile`]; the engine never auto-retries.
    pub fn on_avatar_fetch_failed(&mut self, hash: [u8; 32], reason: String) -> EngineStep {
        let _ = hash;
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::Warning(format!(
            "avatar fetch failed: {reason}"
        )));
        step
    }

    /// Broadcast our own profile to `channel`, deduped via the per-channel
    /// [`AnnounceMark`]: skip if we already announced this exact version to a
    /// membership that already contained everyone currently present (no new member
    /// to inform). A no-op until we have set a profile, or for a channel we are not
    /// an active member of.
    ///
    /// The announce is BOTH broadcast live AND buffered for store-and-forward
    /// (`relay.observe`), exactly like a chat frame: a peer who is already meshed
    /// gets it live, and a peer catching up may pull it from the buffer. Buffering
    /// is BEST-EFFORT and shares chat's retention rules — the implicit-ack GC can
    /// prune a sole originator's frame before a brand-new joiner pulls it (the
    /// documented "lurker gap"), so the durable cross-restart guarantee is the
    /// persisted [`ProfileStore`], not this buffer. The dedup mark guarantees each
    /// (version, new-membership) is announced at most once.
    fn maybe_announce(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let record = match self.own_profile() {
            Some(record) => record,
            None => return Ok(()), // nothing to announce yet
        };
        let roster: HashSet<IdentityId> = match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a.group.members().into_iter().collect(),
            _ => return Ok(()), // not an active member: nothing to announce on
        };
        if let Some(mark) = self.announced.get(channel) {
            // Same version AND no member here we have not already announced to.
            if mark.version == record.version && roster.is_subset(&mark.roster) {
                return Ok(());
            }
        }
        let plaintext = encode_payload(&AppPayload::Profile(record.clone()))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Ok(()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Buffer for catch-up (reliable joiner delivery) and broadcast live.
        self.relay
            .observe(channel, &self.me, now_ms, FrameKind::App, mls.clone());
        // A profile announce is an app frame too: `encrypt_app` advanced the sender
        // ratchet, so persist it or a restart rewinds it (same rule as `send_text`).
        self.persist_group(channel)?;
        step.outbound
            .push(Outbound::broadcast(channel.clone(), frame_live(&mls)));
        self.announced.insert(
            channel.clone(),
            AnnounceMark {
                version: record.version,
                roster,
            },
        );
        Ok(())
    }
}

/// Phase-1 outcome of [`Engine::process_live`]: an owned summary computed under
/// the channel borrow, applied (store/relay/events) in phase 2 with no borrow.
enum LiveAction {
    Nothing,
    /// The frame's cleartext epoch is ahead of ours: we missed a commit.
    Behind {
        target_epoch: u64,
    },
    App {
        plaintext: Vec<u8>,
        sender: IdentityId,
    },
    Applied {
        committer: IdentityId,
    },
    Won {
        commit_bytes: Vec<u8>,
        welcome: Option<Vec<u8>>,
    },
    Lost {
        committer: IdentityId,
        intent: CommitIntent,
    },
}

/// Drain a per-channel [`MediaEngine`]'s outputs into `step`: outbound datagrams onto
/// the `media` lane, and surfaced frames/losses onto `events` (stamped with
/// `channel`). Called after every `send_frame` / `handle_inbound` / `handle_timeout`.
fn drain_media(channel: &ChannelId, media: &mut CallMediaEngine, step: &mut EngineStep) {
    while let Some(out) = media.poll_outbound() {
        step.media.push(out);
    }
    while let Some(ev) = media.poll_event() {
        step.events.push(media_event_to_engine(channel, ev));
    }
}

/// Stamp a `media-core` [`MediaEvent`] (per-`(sender, track)`) with its `channel` to
/// build the engine-level [`EngineEvent`]. Pure mapping — opaque bytes + Id types only.
fn media_event_to_engine(channel: &ChannelId, ev: MediaEvent) -> EngineEvent {
    match ev {
        MediaEvent::Frame {
            sender,
            track,
            frame_seq,
            keyframe,
            payload,
        } => EngineEvent::MediaFrame {
            channel: channel.clone(),
            sender,
            track,
            frame_seq,
            keyframe,
            payload,
        },
        MediaEvent::Loss {
            sender,
            track,
            missing_seq,
        } => EngineEvent::MediaLoss {
            channel: channel.clone(),
            sender,
            track,
            missing_seq,
        },
    }
}

/// One-line helper: an [`EngineStep`] that broadcasts a live MLS frame.
fn broadcast_live(channel: &ChannelId, mls: &[u8]) -> EngineStep {
    let mut step = EngineStep::default();
    step.outbound
        .push(Outbound::broadcast(channel.clone(), frame_live(mls)));
    step
}

/// Content-addressed [`MessageId`]: BLAKE3 over the canonical, unambiguous
/// encoding of `(author, channel, logical, content)`. Identical inputs hash
/// identically on every peer, so a redelivered message maps to the same id and
/// `MessageLog::append` is idempotent.
fn message_id(
    author: &IdentityId,
    channel: &ChannelId,
    logical: u64,
    content: &Content,
) -> Result<MessageId, EngineError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"harmony-message-id:v1");
    hasher.update(&author.0);
    let chan = channel.0.as_bytes();
    hasher.update(&(chan.len() as u64).to_le_bytes());
    hasher.update(chan);
    hasher.update(&logical.to_le_bytes());
    let content_bytes =
        postcard::to_allocvec(content).map_err(|e| EngineError::Serialization(e.to_string()))?;
    hasher.update(&content_bytes);
    Ok(MessageId(*hasher.finalize().as_bytes()))
}

/// On-wire format tag for the app-frame payload encoding. A single leading byte
/// versions the framing so a future breaking change to the encoding is detectable
/// rather than silently misparsed; new [`AppPayload`] *variants* do not need a new
/// tag (postcard carries the variant discriminant inside the body).
const APP_PAYLOAD_V1: u8 = 1;

/// Canonical wire encoding of an [`AppPayload`] (the plaintext that is encrypted
/// into an app frame): a `[version byte] ‖ postcard(payload)`.
fn encode_payload(payload: &AppPayload) -> Result<Vec<u8>, EngineError> {
    let body =
        postcard::to_allocvec(payload).map_err(|e| EngineError::Serialization(e.to_string()))?;
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(APP_PAYLOAD_V1);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Inverse of [`encode_payload`]. An unknown leading version byte is a typed error
/// (a peer speaking a newer framing), never a panic or a misparse.
fn decode_payload(bytes: &[u8]) -> Result<AppPayload, EngineError> {
    match bytes.split_first() {
        Some((&APP_PAYLOAD_V1, body)) => {
            postcard::from_bytes(body).map_err(|e| EngineError::Serialization(e.to_string()))
        }
        Some((&version, _)) => Err(EngineError::Serialization(format!(
            "unknown app-payload format version {version}"
        ))),
        None => Err(EngineError::Serialization("empty app payload".into())),
    }
}

/// Build a [`EngineEvent::ProfileUpdated`] from an accepted record.
fn profile_updated_event(record: &ProfileRecord) -> EngineEvent {
    EngineEvent::ProfileUpdated {
        identity: record.identity.clone(),
        display_name: record.display_name.clone(),
        color: record.color.clone(),
        status: record.status.clone(),
    }
}

/// Outcome of [`Engine::evaluate_record`], decided before any state mutation: a
/// fresh valid record to commit, a valid-but-not-newer record to ignore, or an
/// invalid record to drop with the given reason.
enum ProfileVerdict {
    Accept,
    Stale,
    Reject(String),
}
