//! `media-core` — the PURE, sans-io engine for the real-time MEDIA plane of a
//! harmony-chat call.
//!
//! # Two-plane model
//! harmony-chat has two parallel planes. The MESSAGE plane (`harmony-engine`)
//! carries chat, membership, and profiles over MLS + gossip + store-and-forward.
//! This MEDIA plane is SEPARATE and PARALLEL: it carries real-time voice/screen
//! frames over (eventually) iroh QUIC datagrams. `media-core` is the message
//! plane's `harmony-engine` analogue — and it shares that crate's discipline:
//!
//! - **No I/O.** No sockets, no codec, no capture, no file access.
//! - **No real clock.** Time enters ONLY as a caller-supplied `now_ms`.
//! - **No real crypto.** The SFrame AEAD is injected behind [`FrameProtector`];
//!   this crate frames and routes already-encrypted bytes. (SFrame, RFC 9605,
//!   keyed from the MLS exporter secret, is a later milestone — see DEFERRED.md.)
//! - **No network / MLS / gossip / iroh types.** It never touches the message
//!   plane. It consumes opaque inbound datagram bytes + `now_ms` and emits opaque
//!   outbound datagrams, ready plaintext frames, and timer requests.
//!
//! # Driver model (poll-based, quinn/rustls style)
//! Feed the engine inputs ([`MediaEngine::send_frame`], [`MediaEngine::handle_inbound`],
//! [`MediaEngine::handle_timeout`]); after each, DRAIN its outputs with
//! [`MediaEngine::poll_outbound`] and [`MediaEngine::poll_event`], and consult
//! [`MediaEngine::poll_timeout`] for when to call `handle_timeout` next. All output
//! ordering is deterministic (BTree-ordered; no `HashMap` iteration, no randomness,
//! no clock).
//!
//! # Roster / epoch / tracks are fed externally
//! There is NO call setup or negotiation here (that rides the message plane, later).
//! The host drives roster ([`MediaEngine::add_peer`]/[`MediaEngine::remove_peer`]),
//! epoch ([`MediaEngine::set_epoch`]), and local tracks
//! ([`MediaEngine::add_local_track`]/[`MediaEngine::remove_local_track`]).
//!
//! ## Track-kind namespace (a documented simplification)
//! A [`TrackId`]'s [`TrackKind`] is call-global: registering a local track also
//! teaches the engine that that track id is voice/screen on the WIRE, and inbound
//! frames look up their kind by track id. So a peer can only receive a track kind it
//! has itself registered. Negotiated, per-sender track descriptions are deferred
//! (see DEFERRED.md); for this milestone the call agrees a shared track layout.
//!
//! # Security boundary
//! Only the whole-frame SFrame AEAD authenticates media; the 12-byte fragmentation
//! header ([`mod@wire`]) is NOT end-to-end authenticated. Tampering a fragment makes
//! the AEAD fail and the frame drop, so header tampering by a relay is a LIVENESS
//! attack only — already out of the project threat model. See CLAUDE.md / DEFERRED.md.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod engine;
mod error;
mod protect;
mod receive;
pub mod wire;

#[cfg(any(test, feature = "test-util"))]
pub mod test_util;

#[cfg(test)]
mod tests;

pub use engine::{MediaEngine, MediaStats};
pub use error::{MediaCoreError, ProtectError};
pub use protect::FrameProtector;

/// A call participant: one DEVICE ([`harmony_core_types::DeviceId`]), because each
/// device is its own MLS leaf with its own SFrame KID, so the media roster lines up
/// with the MLS leaves (one account may join a call from two devices). The `sender`
/// passed to [`MediaEngine::handle_inbound`] is whatever device the authenticated
/// transport resolved a datagram to. Mapping a device to its account is the
/// caller's job.
pub type PeerId = harmony_core_types::DeviceId;

/// An SFrame key id. The real KID ↔ `(sender, epoch)` mapping is deferred; this
/// milestone treats it as an opaque label assigned per participant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kid(pub u64);

/// Identifies one media track within a call (e.g. a participant's microphone or
/// their screen share). Fits in the 1-byte `track_id` wire field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrackId(pub u8);

/// What a track carries — selects the receive-side delivery policy (voice jitter
/// buffer vs "latest complete frame" screen reassembly).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackKind {
    Voice,
    Screen,
}

/// Host-supplied tunables, fixed for the engine's lifetime.
#[derive(Clone, Copy, Debug)]
pub struct MediaConfig {
    /// Max bytes of a single outbound datagram payload (the shell sets this from the
    /// path MTU). The engine fragments to this MINUS the 12-byte header
    /// ([`wire::HEADER_LEN`]); a value `<= 12` makes [`MediaEngine::send_frame`]
    /// return [`MediaCoreError::Fragmentation`].
    pub max_datagram_payload: usize,
    /// Voice playout target delay (ms): the FLOOR a received voice frame is held
    /// after arrival before release, smoothing jitter. The EFFECTIVE per-(sender,
    /// track) target ADAPTS upward from this floor toward observed interarrival
    /// jitter (see [`voice_max_adaptive_delay_ms`](Self::voice_max_adaptive_delay_ms)).
    pub voice_target_delay_ms: u64,
    /// How far (ms) ABOVE [`voice_target_delay_ms`](Self::voice_target_delay_ms) the
    /// adaptive jitter target may widen. The effective per-(sender, track) playout
    /// target is `clamp(base + K·J, base, base + this)`, where `base` is
    /// `voice_target_delay_ms` and `J` is the RFC 3550 smoothed interarrival jitter
    /// (see [`crate::receive`]). `0` disables adaptation (the buffer is fixed at
    /// `base`), preserving the pre-adaptation behavior exactly.
    pub voice_max_adaptive_delay_ms: u64,
    /// Drop an in-progress (partially reassembled) frame this long after its first
    /// fragment arrived, on [`MediaEngine::handle_timeout`].
    pub incomplete_frame_deadline_ms: u64,
}

/// One outbound datagram and the peers it fans out to. The same SFrame ciphertext
/// fragment goes to every current peer — SFrame is symmetric within the epoch, so
/// the engine never re-encrypts per recipient. `recipients` is in deterministic
/// (sorted [`PeerId`]) order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundMedia {
    pub recipients: Vec<PeerId>,
    pub datagram: Vec<u8>,
}

/// Something the receive side surfaced to the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MediaEvent {
    /// A decrypted, fully reassembled media frame, ready to decode/render.
    Frame {
        sender: PeerId,
        track: TrackId,
        frame_seq: u32,
        keyframe: bool,
        payload: Vec<u8>,
    },
    /// A voice gap: `missing_seq` never arrived in time. The shell can run
    /// packet-loss concealment for this slot. Playout continues with later frames.
    Loss {
        sender: PeerId,
        track: TrackId,
        missing_seq: u32,
    },
}
