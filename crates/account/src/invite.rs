//! Invite keys: the signatures behind an invite link.
//!
//! An invite is a `harmony-sig` hybrid Ed25519 + ML-DSA-44 key pair derived from a
//! 32-byte SEED, which is the secret an invite link carries. The space's context
//! lists only the invite's [`InviteKey`], a 32-byte BLAKE3 hash of its public key
//! (a hybrid public key is 1.3 KB, and the context holds up to 64 invites). A link
//! holder proves it holds the seed with a domain-separated hybrid signature that
//! carries the full public key:
//!
//! - **join**: over the space id and the BLAKE3 hash of the exact KeyPackage it
//!   asks to be added with, so the proof admits that one device only and a member
//!   that saw it cannot replay it for a different KeyPackage;
//! - **card**: over the space id and the requester's transport endpoint id (which
//!   the QUIC connection authenticates), so only link holders can read a space's
//!   card before joining, and a proof cannot be replayed from another endpoint.
//!
//! Members hold only key hashes, so a copied database cannot mint a join.
//! Pure: no I/O, no clock, no randomness (the caller mints the seed).

use harmony_core_types::{InviteKey, SignatureKey, SpaceId};
use harmony_sig::SigningKey;
use serde::{Deserialize, Serialize};

const JOIN_DOMAIN: &[u8] = b"harmony-invite-join:v1\0";
const CARD_DOMAIN: &[u8] = b"harmony-invite-card:v1\0";
const KEY_ID_CONTEXT: &str = "harmony-chat 2026-12-07 invite key id v1";

/// The [`InviteKey`] (key id) of a hybrid public key.
pub fn invite_key_of(public: &SignatureKey) -> InviteKey {
    InviteKey(blake3::derive_key(KEY_ID_CONTEXT, public.as_bytes()))
}

/// An invite's secret, as carried in a link. The seed is zeroized on drop.
#[derive(Clone)]
pub struct InviteSecret(SigningKey);

impl std::fmt::Debug for InviteSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InviteSecret(..)")
    }
}

impl InviteSecret {
    /// Derive the invite key pair from a seed (from a link, or fresh from the OS RNG).
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut seed = seed;
        let key = SigningKey::from_seed(&seed);
        zeroize::Zeroize::zeroize(&mut seed);
        Self(key)
    }

    /// The seed bytes, for encoding into a link.
    pub fn seed(&self) -> &[u8; 32] {
        self.0.seed()
    }

    /// The key id the space lists for this invite.
    pub fn public(&self) -> InviteKey {
        invite_key_of(self.0.public())
    }

    /// Prove we hold this invite, for adding the device behind `key_package`.
    pub fn prove_join(&self, space: &SpaceId, key_package: &[u8]) -> InviteProof {
        self.prove(&join_message(space, key_package))
    }

    /// Prove we hold this invite, to read `space`'s card from endpoint `requester`.
    pub fn prove_card(&self, space: &SpaceId, requester: &[u8; 32]) -> InviteProof {
        self.prove(&card_message(space, requester))
    }

    fn prove(&self, message: &[u8]) -> InviteProof {
        InviteProof {
            key: self.public(),
            public: self.0.public().clone(),
            // Signing from a valid seed does not fail; an empty signature simply
            // never verifies.
            signature: self.0.sign(message).unwrap_or_default(),
        }
    }
}

/// A signature by an invite key: which invite, its public key, and the proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteProof {
    pub key: InviteKey,
    /// The hybrid public key whose id is `key`.
    pub public: SignatureKey,
    /// A hybrid Ed25519 + ML-DSA-44 signature.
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
        invite_key_of(&self.public) == self.key
            && harmony_sig::verify(&self.public, message, &self.signature).is_ok()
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
    fn the_key_id_is_stable_for_a_seed_and_binds_the_public_key() {
        let a = InviteSecret::from_seed([5; 32]);
        assert_eq!(a.public(), InviteSecret::from_seed([5; 32]).public());
        assert_ne!(a.public(), InviteSecret::from_seed([6; 32]).public());
        assert_eq!(a.seed(), &[5; 32]);
        // A proof whose carried public key is not the listed key's fails, even
        // with a valid signature under that other key.
        let mut proof = a.prove_join(&space(), b"kp");
        let other = InviteSecret::from_seed([6; 32]).prove_join(&space(), b"kp");
        proof.public = other.public;
        proof.signature = other.signature;
        assert!(!proof.verify_join(&space(), b"kp"));
    }
}
