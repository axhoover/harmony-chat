//! Verify an [`Attestation`] against the verifier's own channel facts.

use ed25519_dalek::{Signature, VerifyingKey};
use harmony_account::{DeviceCredential, VerifiedDevice};

use crate::artifact::Attestation;
use crate::error::AttestError;
use crate::message::{encode_message, CHALLENGE_LEN, ENDPOINT_ID_LEN};

/// Verify `att` for the connection's authenticated `endpoint_id` and the
/// verifier's own `challenge`. On success returns the attested DEVICE and its
/// account.
///
/// Checks, in order: the credential decodes and is internally valid (account
/// log, root-signed device cert); the signature verifies (`verify_strict`)
/// under the credential's device key over the domain-tagged message.
///
/// Does NOT check revocation: a credential is self-contained, freshness is not.
/// The caller must still run the device through its cached account state
/// (`AccountState::admit`) before trusting it.
pub fn verify(
    att: &Attestation,
    endpoint_id: [u8; ENDPOINT_ID_LEN],
    challenge: [u8; CHALLENGE_LEN],
) -> Result<VerifiedDevice, AttestError> {
    let credential = DeviceCredential::from_bytes(&att.credential)
        .map_err(|_| AttestError::MalformedArtifact)?;
    let device_key = credential.cert.body.device_key;
    let device = credential
        .verify(&device_key)
        .map_err(AttestError::Credential)?;
    let vk = VerifyingKey::from_bytes(&device_key).map_err(|_| AttestError::MalformedKey)?;
    let m = encode_message(endpoint_id, challenge);
    let signature = Signature::from_bytes(&att.signature);
    vk.verify_strict(&m, &signature)
        .map_err(|_| AttestError::BadSignature)?;
    Ok(device)
}
