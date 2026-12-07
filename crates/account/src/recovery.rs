//! The recovery seed: one 256-bit secret per account, shown once as the
//! recovery phrase, from which EVERY root key is derived:
//! `R_k = harmony_sig::SigningKey::from_seed(BLAKE3-derive_key(CTX_ROOT, E ‖ u32le(k)))`
//! (a hybrid Ed25519 + ML-DSA-44 key).
//!
//! Because account events carry no timestamps and hybrid signing is
//! deterministic (Ed25519, and ML-DSA's deterministic variant), the whole log up to any `k` is a pure function of `E`, so a
//! user who lost every device can rebuild their account offline from the phrase
//! alone. Devices hold only the CURRENT root `R_k`, never `E`, so a stolen device
//! cannot derive `R_{k+1}` and cannot rotate the account.

use harmony_core_types::IdentityId;
use harmony_sig::SigningKey;
use zeroize::Zeroizing;

use crate::keys::RootKey;
use crate::{AccountError, AccountLog, MAX_ROTATIONS};

const CTX_ROOT: &str = "harmony-chat 2026-12-06 recovery root key seed v2";

/// The account's recovery secret `E`. Zeroized on drop; never persisted by the
/// app (only shown to the user as a phrase).
pub struct RecoverySeed(Zeroizing<[u8; 32]>);

impl core::fmt::Debug for RecoverySeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecoverySeed(<redacted>)")
    }
}

impl RecoverySeed {
    /// Wrap 32 bytes of entropy (from the OS RNG at creation, or decoded from
    /// the phrase at recovery).
    pub fn from_entropy(entropy: [u8; 32]) -> Self {
        RecoverySeed(Zeroizing::new(entropy))
    }

    /// The raw entropy, for encoding as a phrase.
    pub fn entropy(&self) -> &[u8; 32] {
        &self.0
    }

    /// Root key `R_k`.
    pub fn root(&self, k: u32) -> SigningKey {
        let mut input = Zeroizing::new([0u8; 36]);
        input[..32].copy_from_slice(self.0.as_ref());
        input[32..].copy_from_slice(&k.to_le_bytes());
        let seed = Zeroizing::new(blake3::derive_key(CTX_ROOT, input.as_ref()));
        SigningKey::from_seed(&seed)
    }

    /// The account log at root sequence `k` (`k` rotations).
    pub fn log_at(&self, k: u32) -> Result<AccountLog, AccountError> {
        if usize::try_from(k).map_or(true, |k| k > MAX_ROTATIONS) {
            return Err(AccountError::TooManyRotations);
        }
        let mut log = AccountLog::create(&self.root(0), self.commitment(1))?;
        for i in 1..=k {
            log = log.rotate(&self.root(i), self.commitment(i.saturating_add(1)))?;
        }
        Ok(log)
    }

    /// The account this seed controls.
    pub fn identity(&self) -> Result<IdentityId, AccountError> {
        Ok(self.log_at(0)?.identity())
    }

    fn commitment(&self, k: u32) -> [u8; 32] {
        RootKey::of(&self.root(k)).commitment()
    }
}
