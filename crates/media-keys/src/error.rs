//! Typed, panic-free errors. Every fallible path returns a [`MediaKeysError`] (or
//! the narrower [`ExportError`] at the exporter seam) and bubbles with `?`; nothing
//! here unwraps, expects, or indexes-panics.

use thiserror::Error;

/// An error from the [`crate::EpochExporter`] seam.
///
/// Kept narrow and crate-boundary-friendly: the MLS exporter's concrete error
/// (`harmony_crypto::CryptoError`) is flattened to a string so no OpenMLS / crypto
/// type crosses into a caller that only knows the media plane.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ExportError {
    /// The underlying MLS exporter rejected the request (non-UTF-8 label, a key
    /// length OpenMLS deems too long, an inactive group, …).
    #[error("mls exporter failed: {0}")]
    Mls(String),
}

/// An error from base-key derivation, the KID codec, or the cached provider.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum MediaKeysError {
    /// The epoch exporter failed (see [`ExportError`]).
    #[error(transparent)]
    Export(#[from] ExportError),
    /// [`crate::MlsBaseKeyProvider::insert_epoch`] was asked to redefine an
    /// already-cached epoch's `base_key` with DIFFERENT bytes. Refused — this is
    /// the passive half of the nonce-safety invariant (a fresh epoch must yield a
    /// fresh key so the encryptor's CTR reset to 0 never recurs under a reused
    /// key; GCM nonce reuse is catastrophic, Böck et al. WOOT 2016). Re-inserting
    /// the IDENTICAL bytes is a no-op `Ok`, not this error.
    #[error("refused to redefine an epoch's base key with different bytes (nonce-safety guard)")]
    EpochKeyConflict,
    /// [`crate::MlsBaseKeyProvider::insert_epoch`] was asked to provision an epoch
    /// at or below one it already EVICTED. Refused: the protector drops an evicted
    /// epoch's send counter (DEFERRED.md #102), so re-keying that epoch would
    /// restart its CTR at 0 under a key it may already have used (nonce-safety).
    /// Epochs only move forward, so a correct caller never hits this.
    #[error("refused to re-provision an evicted epoch's base key (nonce-safety guard)")]
    EpochEvicted,
    /// A group size of `0` was supplied to the §5.2 KID structure. A group we
    /// belong to always has `>= 1` member.
    #[error("group size must be >= 1")]
    BadGroupSize,
    /// A KID field value does not fit in its bit width (a `sender_index` wider
    /// than `S` bits, a `context` wider than the remaining `64 - S - E` bits, or a
    /// field layout whose widths exceed 64 bits). Surfaced rather than silently
    /// truncated or panicked.
    #[error("a KID field value exceeds its bit width")]
    KidFieldOverflow,
}
