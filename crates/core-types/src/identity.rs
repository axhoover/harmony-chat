//! Stable messaging identity + the user-controlled display profile.

use serde::{Deserialize, Serialize};

use crate::hex_short;

/// A stable public messaging identity: the bytes of a user's long-term Ed25519
/// signing key.
///
/// NOTE: distinct from the passkey used to unlock the local keystore. The
/// passkey only gates access to this key; it is not the key itself. See
/// `harmony-identity`.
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
