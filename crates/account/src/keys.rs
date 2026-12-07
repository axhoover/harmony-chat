//! Algorithm-tagged keys, domain-separated hashes, and signing helpers.

use harmony_core_types::{DeviceId, SignatureKey};
use harmony_sig::SigningKey;
use serde::{Deserialize, Serialize};

use crate::AccountError;

// BLAKE3 `derive_key` contexts ("[application] [date] [purpose]", per the BLAKE3
// spec's guidance). Each is used for exactly one derivation.
// Bumped with the move to hybrid signatures (2026-12-06) so no id, commitment or
// event hash of the Ed25519-only generation can collide with a current one.
pub(crate) const CTX_IDENTITY: &str = "harmony-chat 2026-12-06 identity id v3";
pub(crate) const CTX_NEXT_KEY: &str = "harmony-chat 2026-12-06 account next-key commitment v2";
pub(crate) const CTX_EVENT: &str = "harmony-chat 2026-12-06 account event hash v2";
pub(crate) const CTX_DEVICE_ID: &str = "harmony-chat 2026-12-06 device id v2";

// Signature domains. Each signed message is `domain ‖ 0x00 ‖ postcard(body)`, so
// a signature in one context can never verify in another, nor as an MLS
// `SignContent` (those start with "MLS 1.0 ") or an attestation.
pub(crate) const DOMAIN_INCEPTION: &[u8] = b"harmony-account-inception-v2";
pub(crate) const DOMAIN_ROTATION: &[u8] = b"harmony-account-rotation-v2";
pub(crate) const DOMAIN_CERT: &[u8] = b"harmony-device-cert-v2";
pub(crate) const DOMAIN_REVOKE: &[u8] = b"harmony-device-revocation-v2";

/// A root public key, tagged with its algorithm so a later root can use another
/// scheme without changing `IdentityId`'s derivation or the log format. The tag
/// is hashed into the identity (via the inception) and into every pre-rotation
/// commitment. Append-only: never reorder variants.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RootKey {
    /// Hybrid Ed25519 + ML-DSA-44 (`harmony-sig`): forging a root statement needs
    /// BOTH components broken (DEFERRED.md #107).
    Hybrid(SignatureKey),
}

impl core::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RootKey::Hybrid(pk) => write!(f, "RootKey::Hybrid({})", hex4(pk.as_bytes())),
        }
    }
}

impl RootKey {
    /// The root key of a signing key.
    pub fn of(sk: &SigningKey) -> Self {
        RootKey::Hybrid(sk.public().clone())
    }

    /// The pre-rotation commitment to this key: what an earlier event's `next`
    /// field must equal for a rotation to reveal it.
    pub fn commitment(&self) -> [u8; 32] {
        blake3::derive_key(CTX_NEXT_KEY, &self.canonical_bytes())
    }

    /// `alg_tag ‖ public key`: a fixed, infallible encoding for hashing.
    fn canonical_bytes(&self) -> Vec<u8> {
        match self {
            RootKey::Hybrid(pk) => {
                let mut v = Vec::with_capacity(1 + pk.as_bytes().len());
                v.push(0u8);
                v.extend_from_slice(pk.as_bytes());
                v
            }
        }
    }

    pub(crate) fn verify(
        &self,
        domain: &[u8],
        body: &impl Serialize,
        sig: &[u8],
    ) -> Result<(), AccountError> {
        match self {
            RootKey::Hybrid(pk) => harmony_sig::verify(pk, &signed_message(domain, body)?, sig)
                .map_err(|_| AccountError::BadSignature),
        }
    }

    pub(crate) fn is_key_of(&self, sk: &SigningKey) -> bool {
        match self {
            RootKey::Hybrid(pk) => pk == sk.public(),
        }
    }
}

/// The stable short id of a device key.
pub fn device_id(device_key: &SignatureKey) -> DeviceId {
    let full = blake3::derive_key(CTX_DEVICE_ID, device_key.as_bytes());
    let mut id = [0u8; 16];
    id.copy_from_slice(&full[..16]);
    DeviceId(id)
}

/// `domain ‖ 0x00 ‖ postcard(body)`.
pub(crate) fn signed_message(
    domain: &[u8],
    body: &impl Serialize,
) -> Result<Vec<u8>, AccountError> {
    let encoded = postcard::to_allocvec(body).map_err(|_| AccountError::Encoding)?;
    let mut msg = Vec::with_capacity(domain.len() + 1 + encoded.len());
    msg.extend_from_slice(domain);
    msg.push(0);
    msg.extend_from_slice(&encoded);
    Ok(msg)
}

pub(crate) fn sign(
    sk: &SigningKey,
    domain: &[u8],
    body: &impl Serialize,
) -> Result<Vec<u8>, AccountError> {
    sk.sign(&signed_message(domain, body)?)
        .map_err(|_| AccountError::Signing)
}

/// BLAKE3 `derive_key(ctx, postcard(value))`.
pub(crate) fn hash_of(ctx: &str, value: &impl Serialize) -> Result<[u8; 32], AccountError> {
    let encoded = postcard::to_allocvec(value).map_err(|_| AccountError::Encoding)?;
    Ok(blake3::derive_key(ctx, &encoded))
}

pub(crate) fn hex4(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(9);
    for b in bytes.iter().take(4) {
        s.push_str(&format!("{b:02x}"));
    }
    s.push('\u{2026}');
    s
}
