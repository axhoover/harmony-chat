//! The keystore's device key as the real [`AttestationSigner`].
//!
//! The signer constructs the domain-separated attestation message INTERNALLY
//! (via [`harmony_attestation::encode_message`], which prepends
//! [`harmony_attestation::ATTEST_DOMAIN`]) and signs it with the DEVICE key,
//! attaching this device's credential. It exposes NO "sign arbitrary bytes"
//! capability, so an attestation signature can never collide with MLS's
//! signed-content space (RFC 9420 §5.1.2, `"MLS 1.0 "` labels).

use harmony_attestation::{encode_message, AttestError, Attestation, AttestationSigner};
use harmony_core_types::{IdentityId, SignatureKey};
use harmony_sig::SigningKey;

use crate::{IdentityError, Keystore};

/// An owned, shareable [`AttestationSigner`] carved out of a keystore.
///
/// The transport holds its signer as `Arc<dyn AttestationSigner + Send + Sync>`
/// for the endpoint's lifetime, but the [`Keystore`] is moved into the engine.
/// This copies out ONLY what attestation needs: the device signing key, the
/// account id and the encoded credential. The credential is a snapshot; a
/// later rotation or revocation is caught by the verifier's account state.
#[derive(Clone)]
pub struct KeystoreAttestationSigner {
    signing_key: SigningKey,
    identity: IdentityId,
    credential: Vec<u8>,
}

impl Keystore {
    /// Carve an owned attestation signer out of this keystore. Fails only if
    /// this device is signed out (no live certificate to present).
    pub fn attestation_signer(&self) -> Result<KeystoreAttestationSigner, IdentityError> {
        Ok(KeystoreAttestationSigner {
            signing_key: self.device_key.clone(),
            identity: self.identity(),
            credential: self.credential()?.to_bytes()?,
        })
    }
}

impl AttestationSigner for KeystoreAttestationSigner {
    fn attest(
        &self,
        endpoint_id: [u8; 32],
        challenge: [u8; 32],
    ) -> Result<Attestation, AttestError> {
        let message = encode_message(endpoint_id, challenge);
        Ok(Attestation {
            credential: self.credential.clone(),
            signature: self
                .signing_key
                .sign(&message)
                .map_err(|_| AttestError::Signing)?,
        })
    }

    fn identity(&self) -> IdentityId {
        self.identity.clone()
    }

    fn device_key(&self) -> SignatureKey {
        self.signing_key.public().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_attestation::{verify, ATTEST_DOMAIN};
    use tempfile::tempdir;

    fn signer(name: &str) -> (Keystore, KeystoreAttestationSigner) {
        let dir = tempdir().unwrap();
        let path = dir.path().join("keystore.json");
        std::mem::forget(dir);
        let ks = Keystore::create(&path, name, "pw").unwrap();
        let s = ks.attestation_signer().unwrap();
        (ks, s)
    }

    #[test]
    fn keystore_attests_and_is_domain_bound() {
        let (ks, s) = signer("ada");
        let endpoint = [0x42u8; 32];
        let challenge = [0x43u8; 32];
        let att = s.attest(endpoint, challenge).unwrap();

        let device = verify(&att, endpoint, challenge).unwrap();
        assert_eq!(device.identity, ks.identity());
        assert_eq!(device.device_key, ks.device_key());

        let mut undomained = Vec::new();
        undomained.extend_from_slice(&endpoint);
        undomained.extend_from_slice(&challenge);
        assert!(harmony_sig::verify(&ks.device_key(), &undomained, &att.signature).is_err());
        let mut domained = Vec::new();
        domained.extend_from_slice(ATTEST_DOMAIN);
        domained.extend_from_slice(&endpoint);
        domained.extend_from_slice(&challenge);
        assert!(harmony_sig::verify(&ks.device_key(), &domained, &att.signature).is_ok());
    }

    #[test]
    fn attestation_binds_to_endpoint_and_challenge() {
        let (_ks, s) = signer("ada");
        let att = s.attest([0x01u8; 32], [0x02u8; 32]).unwrap();
        assert!(verify(&att, [0x09u8; 32], [0x02u8; 32]).is_err());
        assert!(verify(&att, [0x01u8; 32], [0x09u8; 32]).is_err());
    }
}
