//! Algorithm-tagged keys, domain-separated hashes, and signing helpers.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use harmony_core_types::DeviceId;
use serde::{Deserialize, Serialize};

use crate::AccountError;

// BLAKE3 `derive_key` contexts ("[application] [date] [purpose]", per the BLAKE3
// spec's guidance). Each is used for exactly one derivation.
pub(crate) const CTX_IDENTITY: &str = "harmony-chat 2026-12-03 identity id v2";
pub(crate) const CTX_NEXT_KEY: &str = "harmony-chat 2026-12-03 account next-key commitment v1";
pub(crate) const CTX_EVENT: &str = "harmony-chat 2026-12-03 account event hash v1";
pub(crate) const CTX_DEVICE_ID: &str = "harmony-chat 2026-12-03 device id v1";

// Signature domains. Each signed message is `domain ‖ 0x00 ‖ postcard(body)`, so
// a signature in one context can never verify in another, nor as an MLS
// `SignContent` (those start with "MLS 1.0 ") or an attestation.
pub(crate) const DOMAIN_INCEPTION: &[u8] = b"harmony-account-inception-v1";
pub(crate) const DOMAIN_ROTATION: &[u8] = b"harmony-account-rotation-v1";
pub(crate) const DOMAIN_CERT: &[u8] = b"harmony-device-cert-v1";
pub(crate) const DOMAIN_REVOKE: &[u8] = b"harmony-device-revocation-v1";

/// A root public key, tagged with its algorithm so a future root can be ML-DSA
/// or hybrid (DEFERRED #107) without changing `IdentityId` or the log format.
/// Append-only: never reorder variants (the tag is hashed into the identity).
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RootKey {
    /// Ed25519 public key (RFC 8032), verified with `verify_strict`.
    Ed25519([u8; 32]),
}

impl core::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RootKey::Ed25519(pk) => write!(f, "RootKey::Ed25519({})", hex4(pk)),
        }
    }
}

impl RootKey {
    /// The root key of an Ed25519 signing key.
    pub fn from_ed25519(sk: &SigningKey) -> Self {
        RootKey::Ed25519(sk.verifying_key().to_bytes())
    }

    /// The pre-rotation commitment to this key: what an earlier event's `next`
    /// field must equal for a rotation to reveal it.
    pub fn commitment(&self) -> [u8; 32] {
        blake3::derive_key(CTX_NEXT_KEY, &self.canonical_bytes())
    }

    /// `alg_tag ‖ public key`: a fixed, infallible encoding for hashing.
    fn canonical_bytes(&self) -> Vec<u8> {
        match self {
            RootKey::Ed25519(pk) => {
                let mut v = Vec::with_capacity(33);
                v.push(0u8);
                v.extend_from_slice(pk);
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
            RootKey::Ed25519(pk) => verify_ed25519(pk, &signed_message(domain, body)?, sig),
        }
    }

    pub(crate) fn is_key_of(&self, sk: &SigningKey) -> bool {
        match self {
            RootKey::Ed25519(pk) => *pk == sk.verifying_key().to_bytes(),
        }
    }
}

/// The stable short id of a device key.
pub fn device_id(device_key: &[u8; 32]) -> DeviceId {
    let full = blake3::derive_key(CTX_DEVICE_ID, device_key);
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
    Ok(sk.sign(&signed_message(domain, body)?).to_bytes().to_vec())
}

pub(crate) fn verify_ed25519(pk: &[u8; 32], msg: &[u8], sig: &[u8]) -> Result<(), AccountError> {
    let vk = VerifyingKey::from_bytes(pk).map_err(|_| AccountError::BadKey)?;
    let sig = Signature::from_slice(sig).map_err(|_| AccountError::BadSignature)?;
    vk.verify_strict(msg, &sig)
        .map_err(|_| AccountError::BadSignature)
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
