//! The opaque attestation artifact that crosses connection boundaries.

use serde::{Deserialize, Serialize};

use crate::error::AttestError;

/// Largest artifact accepted: a maximal credential plus framing and signature.
pub const MAX_ARTIFACT_BYTES: usize =
    harmony_account::MAX_CREDENTIAL_BYTES + harmony_core_types::SIGNATURE_LEN + 128;

/// A prover's attestation: its claimed identity plus a signature over the
/// domain-separated message (see [`crate::message::encode_message`]).
///
/// Note what is ABSENT: the `endpoint_id` and the `challenge` are NOT carried.
/// The verifier supplies its connection's authenticated `remote_id()` as the
/// endpoint id and its own fresh challenge when checking, then reconstructs the
/// signed message itself. This is what makes the binding sound: the prover cannot
/// substitute a convenient endpoint/challenge after the fact, and a captured
/// artifact replayed against a different connection or a fresh challenge fails.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    /// The prover's postcard-encoded `DeviceCredential` (account log + device
    /// cert). Self-contained: the verifier needs no lookup to check it.
    pub credential: Vec<u8>,
    /// Hybrid Ed25519 + ML-DSA-44 signature by the credential's DEVICE key over
    /// the domain-tagged message (see [`crate::encode_message`]).
    pub signature: Vec<u8>,
}

impl Attestation {
    /// Serialize to opaque postcard bytes for transport across a connection.
    ///
    /// Serialization of this fixed-shape struct does not fail in practice; an
    /// (unexpected) failure maps to [`AttestError::MalformedArtifact`] rather than
    /// panicking, honoring the no-`unwrap`/`panic` rule.
    pub fn to_bytes(&self) -> Result<Vec<u8>, AttestError> {
        postcard::to_allocvec(self).map_err(|_| AttestError::MalformedArtifact)
    }

    /// Decode an attestation from opaque postcard bytes received over a
    /// connection. Malformed/truncated input -> [`AttestError::MalformedArtifact`]
    /// (never a panic).
    pub fn from_bytes(bytes: &[u8]) -> Result<Attestation, AttestError> {
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(AttestError::MalformedArtifact);
        }
        let (att, rest) = postcard::take_from_bytes::<Attestation>(bytes)
            .map_err(|_| AttestError::MalformedArtifact)?;
        if !rest.is_empty() {
            return Err(AttestError::MalformedArtifact);
        }
        Ok(att)
    }
}
