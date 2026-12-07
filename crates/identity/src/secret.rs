//! In-memory secret material. Every type here zeroizes its bytes on drop so a
//! DEK or KEK never lingers in freed memory.

use crate::error::IdentityError;
use crate::{DEK_LEN, KEY_LEN};

use rand_core::{OsRng, RngCore};
use zeroize::ZeroizeOnDrop;

/// Data-encryption key. A single random 256-bit key encrypts the long-term
/// hybrid signing-key seed (Ed25519 + ML-DSA-44, `harmony-sig`). The same DEK is independently wrapped under one KEK per
/// unlock factor, so every factor recovers the *same* DEK — which is what keeps
/// the `IdentityId` stable across factors and across password changes.
#[derive(ZeroizeOnDrop)]
pub(crate) struct Dek([u8; DEK_LEN]);

impl Dek {
    /// Generate a fresh random DEK from the OS CSPRNG.
    pub(crate) fn random() -> Self {
        let mut bytes = [0u8; DEK_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Reconstruct a DEK from decrypted bytes; the length must match exactly.
    pub(crate) fn from_slice(bytes: &[u8]) -> Result<Self, IdentityError> {
        let arr: [u8; DEK_LEN] = bytes.try_into().map_err(|_| IdentityError::Corrupt)?;
        Ok(Self(arr))
    }

    pub(crate) fn bytes(&self) -> &[u8; DEK_LEN] {
        &self.0
    }
}

/// Key-encryption key derived from a single unlock factor (Argon2id over a
/// password, or HKDF over a passkey PRF output). Used only to wrap/unwrap the
/// DEK; never persisted.
#[derive(ZeroizeOnDrop)]
pub(crate) struct Kek([u8; KEY_LEN]);

impl Kek {
    /// A zeroed KEK to be filled in-place by a KDF, avoiding an intermediate
    /// copy of derived key material on the stack.
    /// A fresh random KEK (the OS-keychain factor).
    pub(crate) fn random() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn zeroed() -> Self {
        Self([0u8; KEY_LEN])
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8; KEY_LEN] {
        &mut self.0
    }

    pub(crate) fn bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}
