//! Pure verification of an attestation into an authenticated binding.

use ed25519_dalek::{Signature, VerifyingKey};
use harmony_core_types::IdentityId;

use crate::artifact::Attestation;
use crate::error::AttestError;
use crate::message::{encode_message, CHALLENGE_LEN, ENDPOINT_ID_LEN};

/// Verify an attestation against the connection's authenticated `endpoint_id`
/// (`remote_id()`) and the verifier's own fresh `challenge`, yielding the
/// authenticated [`IdentityId`] bound to that endpoint.
///
/// Pure and panic-free. Steps (RFC 8032):
/// 1. Decompress the claimed identity into a verifying key — a non-canonical /
///    invalid point is rejected as [`AttestError::MalformedKey`] before any
///    further work.
/// 2. Reconstruct the signed message `M = ATTEST_DOMAIN || endpoint_id ||
///    challenge` locally (the prover signed over its REAL endpoint id and the
///    verifier's challenge).
/// 3. `verify_strict` the signature — strict (not `verify`) so non-canonical `R`
///    and small-order `A` are rejected.
///
/// Security properties this enforces:
/// - **Channel binding:** the verifier passes its connection's authenticated
///   `endpoint_id`, so an attestation signed over a different endpoint fails — a
///   peer cannot claim an identity for a connection whose transport key it does
///   not control.
/// - **Freshness / replay:** the verifier-chosen `challenge` means a replayed
///   attestation made under a stale challenge fails.
/// - **Possession:** the signature must verify under the CLAIMED identity's key.
///
/// All three failure modes collapse to [`AttestError::BadSignature`] (see the
/// error docs).
pub fn verify(
    att: &Attestation,
    endpoint_id: [u8; ENDPOINT_ID_LEN],
    challenge: [u8; CHALLENGE_LEN],
) -> Result<IdentityId, AttestError> {
    let vk = VerifyingKey::from_bytes(&att.identity_id).map_err(|_| AttestError::MalformedKey)?;
    let m = encode_message(endpoint_id, challenge);
    let signature = Signature::from_bytes(&att.signature);
    vk.verify_strict(&m, &signature)
        .map_err(|_| AttestError::BadSignature)?;
    Ok(IdentityId(att.identity_id))
}
