//! The keystore as the real [`AttestationSigner`].
//!
//! This is the ONLY new signing surface this milestone adds. It constructs the
//! domain-separated attestation message INTERNALLY (via
//! [`harmony_attestation::encode_message`], which prepends
//! [`harmony_attestation::ATTEST_DOMAIN`]) and signs it with the long-term key. It
//! deliberately exposes NO "sign these arbitrary bytes" capability: the only thing
//! a caller can make the long-term key sign through this trait is a well-formed,
//! domain-tagged attestation — so an attestation signature can never collide with
//! MLS's signed-content space (RFC 9420 §5.1.2, `"MLS 1.0 "` labels) or any other
//! protocol. See `harmony-attestation`'s cross-protocol separation tests.

use ed25519_dalek::{Signer, SigningKey};
use harmony_attestation::{encode_message, Attestation, AttestationSigner};
use harmony_core_types::IdentityId;

use crate::Keystore;

impl AttestationSigner for Keystore {
    fn attest(&self, endpoint_id: [u8; 32], challenge: [u8; 32]) -> Attestation {
        // Build the domain-tagged message here; the caller never supplies the
        // domain, so it cannot be omitted or substituted.
        let message = encode_message(endpoint_id, challenge);
        Attestation {
            identity_id: self.identity().0,
            signature: self.sign(&message).to_bytes(),
        }
    }

    fn identity(&self) -> IdentityId {
        // Disambiguate from the trait method of the same name.
        Keystore::identity(self)
    }
}

/// An owned, shareable [`AttestationSigner`] carved out of a keystore's long-term
/// key.
///
/// The transport's media carrier holds its signer as a `'static` trait object
/// (`Arc<dyn AttestationSigner + Send + Sync>`) for the lifetime of the endpoint,
/// but the [`Keystore`] itself is moved into the engine and is neither `Clone` nor
/// `'static`-shareable. This type closes that gap: it copies out ONLY the two
/// values attestation needs — the long-term signing key and the public identity —
/// so the transport can sign domain-tagged attestations without owning (or seeing
/// the rest of) the keystore. Like [`Keystore`]'s own trait impl, it can sign
/// NOTHING but a domain-tagged attestation (no general "sign arbitrary bytes"
/// surface). The signing key is held in the same zeroize-on-drop wrapper
/// `ed25519-dalek` uses for [`Keystore`]'s key.
#[derive(Clone)]
pub struct KeystoreAttestationSigner {
    signing_key: SigningKey,
    identity: IdentityId,
}

impl Keystore {
    /// Carve an owned, `'static`-shareable attestation signer out of this
    /// keystore (see [`KeystoreAttestationSigner`]). Wrap it in an `Arc` and inject
    /// it into the transport's media carrier.
    pub fn attestation_signer(&self) -> KeystoreAttestationSigner {
        KeystoreAttestationSigner {
            signing_key: self.signing_key.clone(),
            identity: self.identity(),
        }
    }
}

impl AttestationSigner for KeystoreAttestationSigner {
    fn attest(&self, endpoint_id: [u8; 32], challenge: [u8; 32]) -> Attestation {
        let message = encode_message(endpoint_id, challenge);
        Attestation {
            identity_id: self.identity.0,
            signature: self.signing_key.sign(&message).to_bytes(),
        }
    }

    fn identity(&self) -> IdentityId {
        self.identity.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use harmony_attestation::{verify, ATTEST_DOMAIN};
    use tempfile::tempdir;

    fn keystore(name: &str) -> Keystore {
        let dir = tempdir().unwrap();
        let path = dir.path().join("keystore.json");
        std::mem::forget(dir); // keep the tempdir alive for the test's lifetime
        Keystore::create(&path, name, "pw").unwrap()
    }

    // 13. The real signer produces a valid, domain-bound attestation, and the
    //     attestation surface can sign NOTHING but a domain-tagged attestation
    //     (no general `sign(bytes)` was added to the trait).
    #[test]
    fn keystore_attests_and_is_domain_bound() {
        let ks = keystore("ada");
        let endpoint = [0x42u8; 32];
        let challenge = [0x43u8; 32];

        let att = AttestationSigner::attest(&ks, endpoint, challenge);

        // It verifies as a real attestation under THIS identity.
        assert_eq!(att.identity_id, ks.identity().0);
        assert_eq!(verify(&att, endpoint, challenge).unwrap(), ks.identity());

        // The signature is bound to ATTEST_DOMAIN: the SAME signature does NOT
        // verify over the bare endpoint||challenge (no domain prefix), proving the
        // signer only ever signs domain-tagged content. There is no path through
        // `AttestationSigner` to sign un-prefixed / arbitrary bytes.
        let vk = VerifyingKey::from_bytes(&ks.identity().0).unwrap();
        let sig = Signature::from_bytes(&att.signature);
        let mut undomained = Vec::new();
        undomained.extend_from_slice(&endpoint);
        undomained.extend_from_slice(&challenge);
        assert!(vk.verify(&undomained, &sig).is_err());

        // And the signed message really is ATTEST_DOMAIN-prefixed: re-signing the
        // domained message reproduces the same signature (Ed25519 is deterministic).
        let mut domained = Vec::new();
        domained.extend_from_slice(ATTEST_DOMAIN);
        domained.extend_from_slice(&endpoint);
        domained.extend_from_slice(&challenge);
        assert!(vk.verify(&domained, &sig).is_ok());
    }

    #[test]
    fn attestation_binds_to_endpoint_and_challenge() {
        let ks = keystore("ada");
        let att = AttestationSigner::attest(&ks, [0x01u8; 32], [0x02u8; 32]);
        // Wrong endpoint or wrong challenge -> the verifier rejects (channel
        // binding + freshness), since the signature covers both.
        assert!(verify(&att, [0x09u8; 32], [0x02u8; 32]).is_err());
        assert!(verify(&att, [0x01u8; 32], [0x09u8; 32]).is_err());
    }
}
