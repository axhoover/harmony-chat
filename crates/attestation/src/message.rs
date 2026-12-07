//! The signed attestation message and its domain separation.

/// Domain separator for the signed attestation message.
///
/// It carries a version token (`v1`) for future agility and — critically — is
/// provably DISJOINT from MLS's signed-content label space. The SAME long-term
/// hybrid device key is also the MLS signature key, so an attestation signature must
/// never be confusable with an MLS `SignContent` signature and vice versa.
///
/// # Cross-protocol separation (verified against openmls 0.8.1)
/// MLS signs `tls_serialize(SignContent { label, content })` where
/// `label = "MLS 1.0 " + Label` (`openmls-0.8.1`
/// `src/ciphersuite/signature.rs::SignContent::new`, with
/// `const LABEL_PREFIX = "MLS 1.0 "` in `src/ciphersuite/mod.rs`). Every MLS-signed
/// byte string therefore contains the literal ASCII `"MLS 1.0 "` immediately after
/// a TLS variable-length length prefix. This domain string contains NO occurrence
/// of `"MLS 1.0 "`, and an attestation message is a RAW concatenation with no TLS
/// length framing. Since [`encode_message`] places this fixed 31-byte prefix at
/// offset 0 and appends only fixed-length raw fields, no MLS `SignContent`
/// serialization can equal a valid attestation message. See the `cross_protocol_*`
/// acceptance tests.
pub const ATTEST_DOMAIN: &[u8] = b"harmony-endpoint-attestation-v2";

/// Length of a transport endpoint id (an opaque Ed25519 public key; this crate
/// does NOT depend on the transport, so it is treated as raw bytes).
pub const ENDPOINT_ID_LEN: usize = 32;

/// Length of the verifier-chosen freshness challenge.
pub const CHALLENGE_LEN: usize = 32;

/// The exact byte length of an encoded attestation message
/// (`ATTEST_DOMAIN || endpoint_id || challenge`).
pub const MESSAGE_LEN: usize = ATTEST_DOMAIN.len() + ENDPOINT_ID_LEN + CHALLENGE_LEN;

/// Build the message that the prover signs and the verifier reconstructs:
///
/// ```text
/// M = ATTEST_DOMAIN || endpoint_id (32) || challenge (32)
/// ```
///
/// All three fields are fixed/known length, so the concatenation is unambiguous.
/// The domain is a fixed protocol constant ([`ATTEST_DOMAIN`]) — it is NOT a caller
/// parameter, because it must be identical for every prover and verifier and must
/// never be chosen per call. Pure and total.
pub fn encode_message(
    endpoint_id: [u8; ENDPOINT_ID_LEN],
    challenge: [u8; CHALLENGE_LEN],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(MESSAGE_LEN);
    m.extend_from_slice(ATTEST_DOMAIN);
    m.extend_from_slice(&endpoint_id);
    m.extend_from_slice(&challenge);
    m
}
