//! Typed errors for account verification and merging.

/// Why an account statement was rejected. Every variant means "do not trust
/// this"; none is recoverable by retrying the same bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AccountError {
    /// A signature did not verify (or was not a well-formed signature).
    #[error("signature does not verify")]
    BadSignature,
    /// A public key was malformed (wrong length, or not a valid key).
    #[error("malformed public key")]
    BadKey,
    /// A rotation revealed a root key whose hash is not the previous event's
    /// `next` commitment.
    #[error("rotation key does not match the pre-committed next key")]
    NextKeyMismatch,
    /// A rotation's `seq` / `prev` does not extend the log it was appended to.
    #[error("account log chain is broken")]
    BrokenChain,
    /// A statement names a different account than the one it was checked against.
    #[error("statement belongs to a different account")]
    WrongIdentity,
    /// A certificate or revocation was signed under a root that a later rotation
    /// retired (recovery ends every older device).
    #[error("statement was signed under a retired root key")]
    RetiredRoot,
    /// A statement names a root sequence the log does not have (yet).
    #[error("statement names an unknown root sequence")]
    UnknownRoot,
    /// The device has been revoked by its account.
    #[error("device is revoked")]
    Revoked,
    /// A device certificate's key does not equal the MLS leaf / attestation key
    /// it is presented with.
    #[error("device key does not match the presented signature key")]
    DeviceKeyMismatch,
    /// The signing key handed to an issuing call is not the account's current root.
    #[error("signing key is not the account's current root")]
    NotCurrentRoot,
    /// A device label is too long or contains control characters.
    #[error("invalid device label")]
    BadLabel,
    /// The account already has the maximum number of live devices.
    #[error("too many live devices")]
    TooManyDevices,
    /// The account record holds more revocations than the cap.
    #[error("too many revocations")]
    TooManyRevocations,
    /// The account log has more rotations than the cap.
    #[error("too many rotations")]
    TooManyRotations,
    /// Signing failed (ML-DSA rejection sampling gave up; negligible).
    #[error("signing failed")]
    Signing,
    /// Bytes did not decode, or exceeded the size cap.
    #[error("malformed account encoding")]
    Encoding,
}
