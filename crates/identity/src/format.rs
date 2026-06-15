//! Versioned, serde-serialized on-disk keystore layout.
//!
//! Everything here is non-secret *ciphertext + parameters*: the cleartext
//! identity public key, the Ed25519 private key sealed under the DEK, and one
//! wrapped-DEK blob per unlock factor. No key material is ever stored in the
//! clear. The file is JSON for debuggability; byte fields serialize as arrays.

use crate::{PRF_SALT_LEN, PW_SALT_LEN, XNONCE_LEN};

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

/// Stable identifier for an unlock factor, so a specific factor can be removed
/// or displayed without relying on order. Random 128-bit value.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactorId([u8; 16]);

impl FactorId {
    pub(crate) fn random() -> Self {
        let mut bytes = [0u8; 16];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl core::fmt::Debug for FactorId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "FactorId(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

impl core::fmt::Display for FactorId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Which kind of credential unlocks a factor.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum FactorKind {
    Password,
    Passkey,
}

/// A ciphertext sealed with XChaCha20-Poly1305: random 24-byte nonce plus the
/// ciphertext with its appended Poly1305 tag. The AAD is recomputed (not
/// stored) at open time, binding the blob to its context.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SealedBox {
    pub(crate) nonce: [u8; XNONCE_LEN],
    pub(crate) ciphertext: Vec<u8>,
}

/// Argon2id parameters for a password factor. Stored so the same KEK can be
/// re-derived on unlock; tunable per-factor and forward-compatible.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PwParams {
    pub(crate) salt: [u8; PW_SALT_LEN],
    pub(crate) m_cost: u32,
    pub(crate) t_cost: u32,
    pub(crate) p_cost: u32,
}

/// Per-credential PRF salt for a passkey factor. The authenticator evaluates
/// its PRF over this fixed salt to reproduce the same high-entropy output.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PkParams {
    pub(crate) salt_pk: [u8; PRF_SALT_LEN],
}

/// Factor-kind-specific parameters.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum FactorParams {
    Password(PwParams),
    Passkey(PkParams),
}

impl FactorParams {
    pub(crate) fn kind(&self) -> FactorKind {
        match self {
            FactorParams::Password(_) => FactorKind::Password,
            FactorParams::Passkey(_) => FactorKind::Passkey,
        }
    }
}

/// One unlock factor: its id, its KDF parameters, and the DEK wrapped under the
/// KEK that this factor derives.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Factor {
    pub(crate) id: FactorId,
    pub(crate) params: FactorParams,
    pub(crate) wrapped_dek: SealedBox,
}

/// The full keystore document.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct KeystoreFile {
    pub(crate) format_version: u32,
    /// Cosmetic display name. NOT a security boundary: there is no server, no
    /// uniqueness, and it is not authenticated. The real identity is the key.
    pub(crate) username: String,
    /// Cleartext Ed25519 public key — this *is* the public identity.
    pub(crate) identity_pubkey: [u8; 32],
    /// Ed25519 private key (32-byte seed) sealed under the DEK.
    pub(crate) wrapped_privkey: SealedBox,
    /// One wrapped-DEK blob per enabled unlock factor; any one unlocks.
    pub(crate) factors: Vec<Factor>,
}

/// Public, non-secret summary of a configured factor (for UI / management).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FactorInfo {
    pub id: FactorId,
    pub kind: FactorKind,
}
