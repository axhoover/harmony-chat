//! Invite keys: the signatures behind an invite link.
//!
//! An invite is an Ed25519 key pair. Its 32-byte SEED is the secret an invite link
//! carries; its public key is listed in the space's context
//! ([`harmony_core_types::SpaceContext::invites`]). A link holder proves it holds
//! the seed with a domain-separated signature:
//!
//! - **join**: over the space id and the BLAKE3 hash of the exact KeyPackage it
//!   asks to be added with, so the proof admits that one device only and a member
//!   that saw it cannot replay it for a different KeyPackage;
//! - **card**: over the space id and the requester's transport endpoint id (which
//!   the QUIC connection authenticates), so only link holders can read a space's
//!   card before joining, and a proof cannot be replayed from another endpoint.
//!
//! Members hold only public keys, so a copied database cannot mint a join.
//! Pure: no I/O, no clock, no randomness (the caller mints the seed).

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use harmony_core_types::{InviteKey, SpaceId};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const JOIN_DOMAIN: &[u8] = b"harmony-invite-join:v1\0";
const CARD_DOMAIN: &[u8] = b"harmony-invite-card:v1\0";

/// An invite's secret seed, as carried in a link. Zeroized on drop.
#[derive(Clone)]
pub struct InviteSecret(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for InviteSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InviteSecret(..)")
    }
}

impl InviteSecret {
    /// Wrap a seed (from a link, or fresh from the OS RNG).
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(Zeroizing::new(seed))
    }

    /// The seed bytes, for encoding into a link.
    pub fn seed(&self) -> &[u8; 32] {
        &self.0
    }

    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.0)
    }

    /// The public key the space lists for this invite.
    pub fn public(&self) -> InviteKey {
        InviteKey(self.signing_key().verifying_key().to_bytes())
    }

    /// Prove we hold this invite, for adding the device behind `key_package`.
    pub fn prove_join(&self, space: &SpaceId, key_package: &[u8]) -> InviteProof {
        let sig = self.signing_key().sign(&join_message(space, key_package));
        InviteProof {
            key: self.public(),
            signature: sig.to_bytes().to_vec(),
        }
    }

    /// Prove we hold this invite, to read `space`'s card from endpoint `requester`.
    pub fn prove_card(&self, space: &SpaceId, requester: &[u8; 32]) -> InviteProof {
        let sig = self.signing_key().sign(&card_message(space, requester));
        InviteProof {
            key: self.public(),
            signature: sig.to_bytes().to_vec(),
        }
    }
}

/// A signature by an invite key: which invite, and the proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteProof {
    pub key: InviteKey,
    /// An Ed25519 signature (64 bytes).
    pub signature: Vec<u8>,
}

impl InviteProof {
    /// Whether this proves holding `self.key` for adding `key_package` to `space`.
    pub fn verify_join(&self, space: &SpaceId, key_package: &[u8]) -> bool {
        self.verify(&join_message(space, key_package))
    }

    /// Whether this proves holding `self.key` for reading `space`'s card from
    /// endpoint `requester`.
    pub fn verify_card(&self, space: &SpaceId, requester: &[u8; 32]) -> bool {
        self.verify(&card_message(space, requester))
    }

    fn verify(&self, message: &[u8]) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.key.0) else {
            return false;
        };
        let Ok(bytes) = <[u8; 64]>::try_from(self.signature.as_slice()) else {
            return false;
        };
        key.verify_strict(message, &Signature::from_bytes(&bytes))
            .is_ok()
    }
}

fn join_message(space: &SpaceId, key_package: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(JOIN_DOMAIN.len() + 64);
    m.extend_from_slice(JOIN_DOMAIN);
    m.extend_from_slice(&space.0);
    m.extend_from_slice(blake3::hash(key_package).as_bytes());
    m
}

fn card_message(space: &SpaceId, requester: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(CARD_DOMAIN.len() + 64);
    m.extend_from_slice(CARD_DOMAIN);
    m.extend_from_slice(&space.0);
    m.extend_from_slice(requester);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn space() -> SpaceId {
        SpaceId([7; 32])
    }

    #[test]
    fn a_join_proof_binds_the_space_and_the_key_package() {
        let secret = InviteSecret::from_seed([1; 32]);
        let proof = secret.prove_join(&space(), b"kp-1");
        assert_eq!(proof.key, secret.public());
        assert!(proof.verify_join(&space(), b"kp-1"));
        assert!(!proof.verify_join(&space(), b"kp-2"), "another device");
        assert!(
            !proof.verify_join(&SpaceId([8; 32]), b"kp-1"),
            "another space"
        );
        assert!(!proof.verify_card(&space(), &[0; 32]), "another purpose");
    }

    #[test]
    fn a_card_proof_binds_the_requesting_endpoint() {
        let secret = InviteSecret::from_seed([2; 32]);
        let proof = secret.prove_card(&space(), &[9; 32]);
        assert!(proof.verify_card(&space(), &[9; 32]));
        assert!(!proof.verify_card(&space(), &[10; 32]));
    }

    #[test]
    fn a_proof_under_another_key_or_a_mangled_signature_fails() {
        let secret = InviteSecret::from_seed([3; 32]);
        let mut proof = secret.prove_join(&space(), b"kp");
        proof.key = InviteSecret::from_seed([4; 32]).public();
        assert!(!proof.verify_join(&space(), b"kp"));
        let mut proof = secret.prove_join(&space(), b"kp");
        proof.signature.truncate(10);
        assert!(!proof.verify_join(&space(), b"kp"));
    }

    #[test]
    fn the_public_key_is_stable_for_a_seed() {
        // Known answer: the RFC 8032 test vector 1 secret key gives its public key.
        let seed: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let public: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ];
        assert_eq!(InviteSecret::from_seed(seed).public(), InviteKey(public));
    }
}
