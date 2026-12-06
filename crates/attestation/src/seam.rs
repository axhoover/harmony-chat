//! The injectable seams: who can sign an attestation, and where challenges come
//! from. Both mirror the prior milestones' fake-for-tests pattern — the real
//! impls live outside this pure crate (the signer in `harmony-identity`; the
//! challenge source in the transport/runner shell), and `#[cfg(test)]` fakes here
//! keep the protocol tests deterministic and offline.

use harmony_core_types::{IdentityId, SignatureKey};

use crate::artifact::Attestation;
use crate::error::AttestError;
use crate::message::{CHALLENGE_LEN, ENDPOINT_ID_LEN};

/// Something that can produce an attestation binding `endpoint_id` to its
/// identity. The ONLY signing surface in the protocol.
///
/// The implementor constructs the domain-separated message
/// (`ATTEST_DOMAIN || endpoint_id || challenge`) INTERNALLY and signs it with the
/// long-term key. There is deliberately NO "sign these arbitrary bytes" method:
/// `harmony-identity`'s real impl can sign ONLY a domain-tagged attestation, so a
/// caller can never coax the long-term key into signing something that collides
/// with MLS's signed-content space or any other protocol.
pub trait AttestationSigner {
    /// Sign over `ATTEST_DOMAIN || endpoint_id || challenge` and return the
    /// artifact. `endpoint_id` must be the signer's OWN transport endpoint id (the
    /// verifier will reconstruct the message from the connection's authenticated
    /// `remote_id()`).
    fn attest(
        &self,
        endpoint_id: [u8; ENDPOINT_ID_LEN],
        challenge: [u8; CHALLENGE_LEN],
    ) -> Result<Attestation, AttestError>;

    /// The account this signer attests for.
    fn identity(&self) -> IdentityId;

    /// The device public key this signer signs with.
    fn device_key(&self) -> SignatureKey;
}

/// A source of fresh, unpredictable per-attestation challenges. The verifier picks
/// a new challenge for every attestation attempt; freshness is what defeats
/// replay. The real impl draws from a CSPRNG in the shell — this pure crate names
/// no RNG.
pub trait ChallengeSource {
    /// Return a fresh 32-byte challenge. MUST be unpredictable and non-repeating in
    /// production; tests use a deterministic fake.
    fn fresh_challenge(&mut self) -> [u8; CHALLENGE_LEN];
}
