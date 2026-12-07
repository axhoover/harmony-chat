//! The transport-boundary error type (+ the boxed-source alias).

use harmony_core_types::SpaceId;
use thiserror::Error;

/// A library error wrapped behind one of [`TransportError`]'s typed categories.
///
/// We box the underlying iroh/gossip error as a `dyn Error` source rather than
/// re-exporting concrete iroh types: no raw iroh type crosses this crate's
/// public boundary, but the original message is still preserved in the error
/// chain for logs.
pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Errors surfaced at the transport boundary.
#[derive(Debug, Error)]
pub enum TransportError {
    /// The transport has not been started (or is no longer usable).
    #[error("transport not started")]
    NotStarted,
    /// Broadcast was attempted on a space whose topic was never joined.
    #[error("gossip topic for channel {0:?} not joined")]
    NotJoined(SpaceId),
    /// Building or binding the iroh endpoint failed.
    #[error("failed to bind iroh endpoint")]
    Bind(#[source] BoxError),
    /// A peer address could not be turned into something dialable (bad endpoint
    /// public-key bytes or relay url).
    #[error("failed to set up peer connection")]
    Connect(#[source] BoxError),
    /// The gossip layer (subscribe / broadcast / receive) failed.
    #[error("gossip error")]
    Gossip(#[source] BoxError),
    /// A content-addressed blob operation (serve / fetch / read-back) failed. The
    /// underlying iroh-blobs error message is preserved as a string (its error
    /// types are not re-exported across this boundary).
    #[error("blob error: {0}")]
    Blob(String),
    /// A fetched blob's verified length did not match the expected length — a
    /// mismatched [`AvatarRef`] or an oversize/decompression abuse attempt. The
    /// bytes are rejected.
    ///
    /// [`AvatarRef`]: harmony_core_types::AvatarRef
    #[error("blob length mismatch: expected {expected} bytes, got {got}")]
    BlobLength { expected: u32, got: u32 },
    /// A fetched blob's BLAKE3 hash did not match the requested hash. Rejected.
    #[error("blob hash mismatch: content does not match the requested hash")]
    BlobHash,
    /// A direct profile-record pull failed (dial / stream / oversize response).
    #[error("profile request error: {0}")]
    Profile(String),
    /// Mutual attestation failed while setting up a media connection (a handshake
    /// stream error, a malformed/invalid attestation, or a binding conflict). The
    /// connection is closed and no binding is recorded — no media is carried.
    #[error("media attestation failed: {0}")]
    MediaAttestation(String),
    /// A media connection attested successfully, but the peer's AUTHENTICATED
    /// identity was not the one we meant to call (a wrong / stale / spoofed
    /// address). The connection is closed — a liveness failure, never a media leak.
    #[error("media connection identity mismatch")]
    MediaIdentityMismatch,
    /// A `_harmony.<domain>` lookup failed (an invalid name, a timeout, or a
    /// resolver error).
    #[error("domain lookup failed: {0}")]
    Dns(String),
    /// A media frame was addressed to an identity we hold no attested connection
    /// to. Call [`IrohTransport::connect_media`] first.
    #[error("no attested media connection to the target identity")]
    NoMediaConnection,
    /// A media frame exceeded [`MAX_MEDIA_FRAME_BYTES`] and was not sent.
    #[error("media frame too large")]
    MediaFrameTooLarge,
    /// The device-link space failed (wrong code, expired code, unreachable
    /// peer, or a stream error).
    #[error("device link failed: {0}")]
    Link(String),
    /// An underlying I/O error.
    #[error("transport io error")]
    Io(#[from] std::io::Error),
}
