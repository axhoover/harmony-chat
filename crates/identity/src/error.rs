//! Typed errors for the identity / keystore layer.
//!
//! Every auth failure returns a typed error and releases NOTHING: no DEK, no
//! signing key, no partially-decrypted state. AEAD tag mismatches are
//! attributed to the factor being tried (`BadPassword` / `PasskeyRejected`)
//! rather than leaking whether the on-disk blob or the supplied credential was
//! at fault.

use thiserror::Error;

/// Errors surfaced by the keystore.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum IdentityError {
    /// The supplied password did not unwrap any password factor.
    #[error("incorrect password")]
    BadPassword,

    /// A passkey assertion was rejected, or the PRF output did not match the
    /// one captured when the factor was added.
    #[error("passkey assertion rejected or PRF output mismatch")]
    PasskeyRejected,

    /// The keystore file could not be parsed, has an unsupported version, or
    /// decrypted to inconsistent material (e.g. the recovered key does not
    /// match the stored public key).
    #[error("keystore file is corrupt or has an unsupported layout")]
    Corrupt,

    /// `create` was asked to initialize a keystore where one already exists.
    #[error("a keystore already exists at the target path")]
    AlreadyExists,

    /// `remove_factor` was given an id that is not present.
    #[error("no unlock factor with that id")]
    NoSuchFactor,

    /// Refused to remove the only remaining unlock factor (would make the
    /// keystore permanently unrecoverable).
    #[error("cannot remove the last remaining unlock factor")]
    LastFactor,

    /// The factor type is not supported in this build (e.g. the real platform
    /// PRF evaluator is not wired up yet).
    #[error("unsupported unlock factor")]
    UnsupportedFactor,

    /// An internal cryptographic primitive failed unexpectedly (bad KDF
    /// parameters, serialization failure, AEAD encryption error). Not an auth
    /// failure.
    #[error("the OS keychain secret did not unlock this keystore")]
    KeychainRejected,

    #[error("the OS keychain is unavailable: {0}")]
    Keychain(String),

    #[error("this device does not hold the account's root key")]
    NoRootKey,

    #[error("a device cannot revoke itself")]
    CannotRevokeSelf,

    #[error("recovery phrase is invalid")]
    BadPhrase,

    #[error("recovery phrase does not belong to this account")]
    PhraseMismatch,

    #[error("this device has been signed out (revoked or retired by recovery)")]
    DeviceSignedOut,

    #[error("account error: {0}")]
    Account(#[from] harmony_account::AccountError),

    #[error("cryptographic operation failed")]
    Crypto,

    /// Filesystem error reading or writing the keystore.
    #[error("keystore i/o error: {0}")]
    Io(#[from] std::io::Error),
}
