//! The recovery phrase: the account's recovery seed `E` as a 24-word BIP-39
//! English mnemonic (256 bits of entropy + an 8-bit checksum).

use harmony_account::RecoverySeed;
use zeroize::Zeroizing;

use crate::IdentityError;

/// A recovery phrase, held only to show the user. Zeroized on drop; never
/// persisted.
pub struct RecoveryPhrase(Zeroizing<String>);

impl core::fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecoveryPhrase(<redacted>)")
    }
}

impl RecoveryPhrase {
    /// The 24 words, space-separated.
    pub fn words(&self) -> &str {
        &self.0
    }

    pub(crate) fn from_seed(seed: &RecoverySeed) -> Result<RecoveryPhrase, IdentityError> {
        let m = bip39::Mnemonic::from_entropy(seed.entropy()).map_err(|_| IdentityError::Crypto)?;
        Ok(RecoveryPhrase(Zeroizing::new(m.to_string())))
    }

    /// Parse a typed phrase (case- and whitespace-tolerant) into the seed.
    /// Wrong word, wrong count, or bad checksum -> [`IdentityError::BadPhrase`].
    pub(crate) fn parse(input: &str) -> Result<RecoverySeed, IdentityError> {
        let normalized = Zeroizing::new(
            input
                .split_whitespace()
                .map(str::to_lowercase)
                .collect::<Vec<_>>()
                .join(" "),
        );
        let m = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &normalized)
            .map_err(|_| IdentityError::BadPhrase)?;
        let (entropy, len) = m.to_entropy_array();
        let entropy = Zeroizing::new(entropy);
        if len != 32 {
            return Err(IdentityError::BadPhrase);
        }
        let mut e = Zeroizing::new([0u8; 32]);
        e.copy_from_slice(&entropy[..32]);
        Ok(RecoverySeed::from_entropy(*e))
    }
}
