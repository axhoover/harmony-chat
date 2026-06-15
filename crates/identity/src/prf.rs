//! The passkey unlock seam.
//!
//! A WebAuthn credential cannot do key agreement and is NOT the messaging key
//! (see CLAUDE.md hard-problem #2). What a passkey *can* give us is a stable,
//! high-entropy secret via the WebAuthn **PRF** extension (CTAP2
//! `hmac-secret`): assert over a fixed per-credential salt and the authenticator
//! returns the same pseudo-random bytes every time. We feed those bytes through
//! HKDF to get a KEK that wraps the DEK.
//!
//! [`PrfEvaluator`] is the abstraction boundary between "obtain PRF output from
//! an authenticator" (platform-specific, needs hardware) and the pure
//! envelope/wrapping logic (fully unit-tested). Implementations:
//!   * the real OS platform authenticator (Touch ID / Windows Hello) or a CTAP2
//!     security key — [`PlatformPrfEvaluator`], a clearly-marked TODO;
//!   * a deterministic test double used by this crate's unit tests.

use crate::error::IdentityError;
use crate::PRF_OUTPUT_LEN;

use zeroize::ZeroizeOnDrop;

/// High-entropy output of a WebAuthn PRF / CTAP2 `hmac-secret` evaluation
/// (32 bytes). This is unlock material, not a signing key; it zeroizes on drop.
#[derive(Clone, ZeroizeOnDrop)]
pub struct PrfOutput([u8; PRF_OUTPUT_LEN]);

impl PrfOutput {
    /// Wrap raw PRF output bytes returned by an authenticator.
    pub fn new(bytes: [u8; PRF_OUTPUT_LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn bytes(&self) -> &[u8; PRF_OUTPUT_LEN] {
        &self.0
    }
}

// Deliberately opaque: never print PRF material.
impl core::fmt::Debug for PrfOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PrfOutput(<redacted>)")
    }
}

/// Evaluates the WebAuthn PRF extension for a single credential.
///
/// The keystore stores a per-credential `salt` and asks the evaluator to
/// produce the PRF output over it. Implementations MUST be deterministic for a
/// given (credential, salt): the same salt must always yield the same output,
/// or the wrapped DEK becomes permanently unrecoverable.
///
/// Returning `Err` (user declined verification, credential unavailable,
/// authenticator error) is treated as an auth failure: the keystore stays
/// locked and releases nothing.
pub trait PrfEvaluator {
    /// Evaluate the PRF over `salt`, returning the credential's PRF output.
    fn evaluate(&self, salt: &[u8; crate::PRF_SALT_LEN]) -> Result<PrfOutput, IdentityError>;
}

/// Real passkey-backed PRF evaluator — **not yet implemented**.
///
/// TODO(integration): drive the WebAuthn assertion ceremony with the `prf`
/// extension and return `results.first` as the [`PrfOutput`]. The app is its own
/// Relying Party, so this owns the RP id / origin and the credential handle.
///
/// Two concrete backends are intended to sit here, both behind this same trait:
///   1. the OS platform authenticator (Touch ID, Windows Hello) or a CTAP2
///      security key — the production unlock path, which needs platform-specific
///      WebAuthn plumbing and real hardware (hence untestable in this crate);
///   2. `passkey-rs`'s software authenticator for dev/integration — its
///      authenticator exposes `hmac-secret` (`HmacSecretConfig`), so it can
///      produce real PRF output without hardware once the client ceremony is
///      wired.
///
/// Until then it reports [`IdentityError::UnsupportedFactor`] so callers fail
/// loudly rather than silently. The envelope/wrapping logic this would feed is
/// already exercised end-to-end by the deterministic test double.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformPrfEvaluator(());

impl PlatformPrfEvaluator {
    pub fn new() -> Self {
        Self::default()
    }
}

impl PrfEvaluator for PlatformPrfEvaluator {
    fn evaluate(&self, _salt: &[u8; crate::PRF_SALT_LEN]) -> Result<PrfOutput, IdentityError> {
        // TODO(integration): WebAuthn `prf` assertion -> PRF output bytes.
        Err(IdentityError::UnsupportedFactor)
    }
}
