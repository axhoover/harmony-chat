//! Stable messaging identity + the user-controlled display profile.

use serde::{Deserialize, Serialize};

use crate::hex_short;

/// A stable public messaging identity: the ACCOUNT, not a key.
///
/// The 32 bytes are a domain-separated BLAKE3 hash of the account's inception
/// event (`harmony-account`), so the id is stable across device changes and
/// root-key rotation and does not depend on the signature algorithm. It is NOT
/// a public key: never verify a signature "under" an `IdentityId`. Resolve a
/// device's key through its verified `DeviceCredential` instead.
///
/// Distinct from the passkey/password that unlocks the local keystore; those
/// only gate access to the keys. See `docs/identity.md`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IdentityId(pub [u8; 32]);

impl core::fmt::Debug for IdentityId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "IdentityId({})", hex_short(&self.0))
    }
}

/// User-controlled display profile.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserProfile {
    pub identity: IdentityId,
    pub username: String,
    /// RGB hex, e.g. "#7C3AED". Validated at the engine/UI boundary.
    pub color: String,
}

/// One device of an account: a domain-separated BLAKE3 hash of the device's
/// public signing key, truncated to 16 bytes. For display, storage keys, and
/// telling two of one person's devices apart; never used to verify anything.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub [u8; 16]);

impl core::fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DeviceId({})", hex_short(&self.0))
    }
}
