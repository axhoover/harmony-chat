//! The release keys this build trusts.
//!
//! An update manifest is accepted only when its Ed25519 signature verifies under one of
//! these public keys. The matching PRIVATE key never enters the repository: it is the
//! `HARMONY_RELEASE_KEY` secret of the release workflow (and a file on the maintainer's
//! machine, made by `cargo xtask release-keygen`).
//!
//! While the list is EMPTY the app cannot verify anything, so it installs nothing and
//! only links to the release page, and the release workflow refuses to publish.
//!
//! ROTATING the key: add the new public key BELOW the old one and ship one release still
//! signed with the old key, so installed apps learn the new key; then switch the secret;
//! drop the old key a few releases later. Removing a key orphans every installed copy
//! that trusts only that key: it will refuse every later update.

use ed25519_dalek::VerifyingKey;

use crate::UpdateError;

/// Hex-encoded 32-byte Ed25519 public keys. `cargo xtask release-keygen` adds a line
/// between the two markers; keep them.
pub const TRUSTED_RELEASE_KEYS: &[&str] = &[
    // release-keys:begin
    // release-keys:end
];

/// Decode one hex public key.
pub fn parse_public_key(hex_key: &str) -> Result<VerifyingKey, UpdateError> {
    let bad = || UpdateError::BadReleaseKey(hex_key.to_string());
    let bytes: [u8; 32] = hex::decode(hex_key)
        .map_err(|_| bad())?
        .try_into()
        .map_err(|_| bad())?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| bad())
}

/// The keys compiled into this build. An entry that does not decode is an error, never
/// skipped: a typo must not silently leave the app trusting fewer keys than intended.
pub fn trusted_keys() -> Result<Vec<VerifyingKey>, UpdateError> {
    TRUSTED_RELEASE_KEYS
        .iter()
        .map(|key| parse_public_key(key))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_committed_release_key_decodes() {
        let keys = trusted_keys();
        assert!(keys.is_ok(), "{keys:?}");
        assert_eq!(keys.map(|k| k.len()).ok(), Some(TRUSTED_RELEASE_KEYS.len()));
    }

    #[test]
    fn refuses_keys_of_the_wrong_shape() {
        assert!(parse_public_key("").is_err());
        assert!(parse_public_key("abcd").is_err());
        assert!(parse_public_key(&"zz".repeat(32)).is_err());
        assert!(parse_public_key(&"00".repeat(33)).is_err());
    }
}
