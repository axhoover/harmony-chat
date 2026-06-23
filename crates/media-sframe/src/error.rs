//! Typed, panic-free errors. Every fallible path returns a [`SframeError`] and
//! bubbles with `?`; nothing here unwraps or indexes-panics. The
//! [`From<SframeError>`] impl maps onto `harmony-media-core`'s coarse
//! [`ProtectError`] for the [`crate::FrameProtector`] seam.

use harmony_media_core::ProtectError;
use thiserror::Error;

/// An error from SFrame encoding, key derivation, or AEAD.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SframeError {
    /// A header/ciphertext was shorter than the bytes it claimed to contain.
    #[error("sframe input shorter than required")]
    ShortInput,
    /// A header was structurally invalid (e.g. an extended length that cannot be
    /// satisfied). Reserved for malformations the codec cannot otherwise classify.
    #[error("malformed sframe header")]
    MalformedHeader,
    /// A cipher-suite id that is not one of the five defined in RFC 9605 §4.5.
    #[error("unknown sframe cipher suite id {0:#06x}")]
    UnknownSuite(u16),
    /// No `base_key` is provisioned for the requested `(epoch, kid)`.
    #[error("no sframe base key for the requested epoch/kid")]
    MissingBaseKey,
    /// The AEAD tag did not verify (tamper, wrong key, wrong epoch/kid, …).
    #[error("sframe authenticated decryption failed")]
    AuthFailure,
    /// The header's KID did not match the transport-authenticated sender's expected
    /// KID. Rejected BEFORE any key use (RFC 9605 §7.2 — no per-sender auth).
    #[error("sframe header kid {header_kid:#x} does not match expected sender kid {expected:#x}")]
    KidMismatch { header_kid: u64, expected: u64 },
    /// The encryptor's CTR-state mutex was poisoned by a panicking thread.
    #[error("sframe encryption counter lock poisoned")]
    CounterLockPoisoned,
    /// The send-side AES-CTR counter for an `(epoch, kid)` reached `u64::MAX` and
    /// the next frame would wrap it to 0 — reusing CTR 0 under the same `base_key`,
    /// a catastrophic GCM `(key, nonce)` reuse. Fails CLOSED instead of wrapping:
    /// the caller must re-key (advance the MLS epoch) to keep sending. The last
    /// value is sacrificed so the slot stays a clean monotonic high-water that is
    /// never reused. Astronomically unreachable (~2^64 frames), but never allowed.
    #[error("sframe send counter exhausted for the epoch/kid (re-key required)")]
    CounterExhausted,
    /// The frame's `(kid, ctr)` was already accepted, or fell below the per-KID
    /// sliding anti-replay window. Checked only AFTER the AEAD authenticates, so a
    /// forged/corrupt frame can never advance or poison the window.
    #[error("sframe frame rejected as a replay")]
    Replay,
    /// HKDF key/salt derivation failed (an output length out of HKDF's range — not
    /// reachable for the defined suites, but never unwrapped).
    #[error("sframe key derivation failed")]
    KeyDerivation,
    /// A primitive (AES key/IV length, HMAC keying) rejected its inputs. Not
    /// reachable for the defined suites; surfaced rather than panicked.
    #[error("sframe cipher invocation failed")]
    Cipher,
}

impl From<SframeError> for ProtectError {
    fn from(e: SframeError) -> Self {
        match e {
            SframeError::AuthFailure => ProtectError::AeadFailed,
            SframeError::MissingBaseKey => ProtectError::NoKey,
            SframeError::Replay => ProtectError::Replay,
            other => ProtectError::Other(other.to_string()),
        }
    }
}
