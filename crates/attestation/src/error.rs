//! Typed errors for the attestation protocol.

use thiserror::Error;

/// Why an attestation, an artifact decode, or a binding record failed.
///
/// # Why there is no `EndpointMismatch` / `StaleChallenge` variant
/// The handoff sketched those as distinct failure modes, but they are NOT
/// cryptographically distinguishable in this construction and so are deliberately
/// folded into [`AttestError::BadSignature`]. The artifact carries NEITHER the
/// endpoint id NOR the challenge (the verifier supplies its connection's
/// authenticated `remote_id()` and its own fresh challenge); the binding is
/// enforced ENTIRELY by the signature, not by comparing echoed fields. So a wrong
/// signing key, a forged/wrong endpoint id, and a stale/replayed challenge all
/// surface identically as a signature that does not verify over the reconstructed
/// message. Returning a more specific reason would require the prover to echo
/// those fields, which would weaken the binding — see the module docs and the
/// `verify` pseudocode in the handoff (which itself yields only `MalformedKey`
/// and the `verify_strict` error).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AttestError {
    /// The credential's device key is not a valid hybrid signature key (an
    /// Ed25519 half that does not decompress, or a malformed ML-DSA-44 half).
    /// Caught BEFORE any signature work.
    #[error("attestation device key is not a valid signature key")]
    MalformedKey,

    /// `verify_strict` rejected the signature over the reconstructed message.
    /// Subsumes: wrong signing key (identity possession), wrong/forged endpoint id
    /// (channel binding), stale/foreign challenge (freshness/replay), and a
    /// tampered or non-canonical signature (RFC 8032 strict checks).
    #[error("attestation signature did not verify")]
    BadSignature,

    /// An opaque attestation artifact could not be decoded from its wire bytes.
    #[error("attestation artifact is malformed")]
    MalformedArtifact,

    /// Recording an `endpoint_id -> identity` binding that contradicts one already
    /// held: the endpoint is already bound to a DIFFERENT identity. The store is
    /// left unchanged (mirrors the `media-keys` insert guard — never silently
    /// overwrite an established binding).
    /// The carried device credential is invalid (bad account log or cert).
    #[error("attestation credential is invalid: {0}")]
    Credential(harmony_account::AccountError),

    #[error("attestation could not be signed")]
    Signing,

    #[error("endpoint is already bound to a different device")]
    IdentityConflict,
}
