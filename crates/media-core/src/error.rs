//! Typed, panic-free errors for the media core. Every fallible path returns one
//! of these and bubbles with `?`; nothing here ever unwraps or indexes-panics.

use thiserror::Error;

/// An error from the injected SFrame AEAD seam ([`crate::FrameProtector`]).
///
/// The variants are deliberately coarse: a real RFC 9605 implementation (deferred)
/// maps its own failures onto these, and the receive path treats ANY `unprotect`
/// failure the same way — drop the frame, surface the error, keep going.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ProtectError {
    /// The AEAD tag did not verify (tamper, wrong key, wrong epoch/kid, …).
    #[error("media frame failed authenticated decryption")]
    AeadFailed,
    /// No key is available for the requested `(epoch, kid)`.
    #[error("no media key for the requested epoch/kid")]
    NoKey,
    /// The frame's `(kid, ctr)` was already accepted, or fell below the per-KID
    /// sliding anti-replay window — a re-injected ciphertext. Checked only AFTER
    /// the AEAD authenticates the frame, so a forged frame can never poison the
    /// window. Treated like any other `unprotect` failure: drop the frame, keep
    /// going. Defense-in-depth (replay is a liveness concern, out of the current
    /// threat model).
    #[error("media frame rejected as a replay")]
    Replay,
    /// A protector-specific failure that does not fit the cases above.
    #[error("media frame protection failed: {0}")]
    Other(String),
}

/// The single error type returned by every fallible [`crate::MediaEngine`] method.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum MediaCoreError {
    /// An inbound datagram was too short, used an unknown version, or carried an
    /// internally inconsistent header. The datagram is dropped; the engine is
    /// unaffected and remains usable.
    #[error("malformed media datagram: {0}")]
    MalformedDatagram(&'static str),
    /// Fragments for one `(sender, track, frame_seq)` disagreed on `frag_count`,
    /// or some other reassembly invariant was violated. The frame is dropped.
    #[error("media reassembly failed: {0}")]
    Reassembly(&'static str),
    /// The outbound frame could not be split into datagrams under the configured
    /// MTU (e.g. `max_datagram_payload` leaves no room for the 12-byte header, or
    /// the frame needs more than `u16::MAX` fragments).
    #[error("media fragmentation failed: {0}")]
    Fragmentation(&'static str),
    /// A send/receive referenced a [`crate::TrackId`] that is not registered
    /// (send: not a local track; receive: no kind known for the sender's track).
    #[error("unknown media track")]
    UnknownTrack,
    /// An inbound datagram named a sender that is not in the current call roster,
    /// so no key id is known for it. The datagram is dropped.
    #[error("media datagram from a peer not in the call roster")]
    UnknownPeer,
    /// The injected AEAD seam failed. On the receive path the frame is dropped and
    /// the engine continues; on send the frame is not emitted.
    #[error("media frame protection error: {0}")]
    Protect(#[from] ProtectError),
    /// `send_frame` was called with no peers in the roster — there is nobody to
    /// fan the ciphertext out to.
    #[error("cannot send media: the call roster is empty")]
    RosterEmpty,
}
