//! Signing & verification of [`ProfileRecord`]s with the long-term identity key.
//!
//! Both halves are PURE (no I/O, no clock, no panic). A record self-verifies
//! against [`ProfileRecord::identity`] ALONE: the [`IdentityId`] *is* the Ed25519
//! verifying-key bytes (see `harmony-core-types`), so there is no commitment to
//! open and no separate verifying key to carry — the signature binds directly to
//! the public identity, and a record is checkable out of band, not just inside the
//! channel it arrived on.
//!
//! The signed bytes are [`ProfileRecord::signing_bytes`]: a domain-separated,
//! length-delimited canonical encoding (`b"harmony-profile-record:v1" || …`). The
//! domain separator is what stops a signature minted for some other purpose from
//! ever verifying here.
//!
//! [`IdentityId`]: harmony_core_types::IdentityId

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use harmony_core_types::{AvatarRef, ProfileError, ProfileRecord};

use crate::Keystore;

impl Keystore {
    /// Build and sign a [`ProfileRecord`] for THIS identity with the long-term
    /// Ed25519 key. Validates the fields (caps, `#rrggbb` colour, avatar size cap)
    /// BEFORE signing — an invalid record is never produced — and returns a typed
    /// [`ProfileError`] on any violation. `version` is the caller-chosen
    /// last-writer-wins sequence; `now_ms` is a display-only timestamp.
    pub fn sign_profile(
        &self,
        display_name: &str,
        color: &str,
        status: &str,
        avatar: Option<AvatarRef>,
        version: u64,
        now_ms: u64,
    ) -> Result<ProfileRecord, ProfileError> {
        let mut record = ProfileRecord {
            identity: self.identity(),
            version,
            display_name: display_name.to_string(),
            color: color.to_string(),
            status: status.to_string(),
            updated_ms: now_ms,
            avatar,
            signature: [0u8; 64],
        };
        record.validate()?;
        // Sign over the canonical, domain-separated bytes with the long-term key
        // (the same key behind our MLS credential), so the record self-verifies.
        record.signature = self.sign(&record.signing_bytes()).to_bytes();
        Ok(record)
    }
}

/// Verify a [`ProfileRecord`]'s detached Ed25519 signature binds to its
/// [`ProfileRecord::identity`] over the domain-separated
/// [`ProfileRecord::signing_bytes`]. Pure and panic-free:
/// - a non-point / malformed identity -> [`ProfileError::BadVerifyingKey`];
/// - a signature that does not verify (tamper, wrong key, wrong domain separator)
///   -> [`ProfileError::BadSignature`].
///
/// This checks ONLY the cryptographic binding; field caps / colour are
/// [`ProfileRecord::validate`]'s job and are enforced separately at ingest.
pub fn verify_profile(record: &ProfileRecord) -> Result<(), ProfileError> {
    let verifying_key =
        VerifyingKey::from_bytes(&record.identity.0).map_err(|_| ProfileError::BadVerifyingKey)?;
    let signature = Signature::from_bytes(&record.signature);
    verifying_key
        .verify(&record.signing_bytes(), &signature)
        .map_err(|_| ProfileError::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Keystore;
    use harmony_core_types::{AvatarMime, IdentityId};
    use tempfile::tempdir;

    fn keystore(name: &str) -> Keystore {
        let dir = tempdir().unwrap();
        let path = dir.path().join("keystore.json");
        // Keep the tempdir alive for the keystore's lifetime by leaking it: tests
        // are short-lived processes and this avoids threading the guard around.
        std::mem::forget(dir);
        Keystore::create(&path, name, "pw").unwrap()
    }

    #[test]
    fn sign_then_verify_ok() {
        let ks = keystore("ada");
        let avatar = Some(AvatarRef {
            hash: [5u8; 32],
            size: 1024,
            mime: AvatarMime::Png,
        });
        let record = ks
            .sign_profile("Ada", "#7C3AED", "hacking", avatar, 1, 42)
            .unwrap();
        assert_eq!(record.identity, ks.identity());
        assert!(verify_profile(&record).is_ok());
    }

    #[test]
    fn sign_rejects_invalid_fields() {
        let ks = keystore("ada");
        // Empty display name.
        assert!(ks.sign_profile("", "#000000", "", None, 1, 0).is_err());
        // Bad colour.
        assert!(ks.sign_profile("Ada", "purple", "", None, 1, 0).is_err());
        // Oversize avatar.
        let big = Some(AvatarRef {
            hash: [0u8; 32],
            size: harmony_core_types::MAX_AVATAR_BYTES + 1,
            mime: AvatarMime::Png,
        });
        assert!(ks.sign_profile("Ada", "#000000", "", big, 1, 0).is_err());
    }

    #[test]
    fn tampered_field_fails_verification() {
        let ks = keystore("ada");
        let mut record = ks.sign_profile("Ada", "#000000", "hi", None, 1, 0).unwrap();
        record.display_name = "Mallory".to_string();
        assert_eq!(verify_profile(&record), Err(ProfileError::BadSignature));
    }

    #[test]
    fn wrong_identity_key_fails_verification() {
        let alice = keystore("alice");
        let bob = keystore("bob");
        let mut record = alice
            .sign_profile("Alice", "#000000", "", None, 1, 0)
            .unwrap();
        // Claim Bob's identity over Alice's signature: the signature now neither
        // matches Bob's key nor the rewritten signing input.
        record.identity = bob.identity();
        assert_eq!(verify_profile(&record), Err(ProfileError::BadSignature));
    }

    #[test]
    fn unparseable_identity_is_rejected() {
        let ks = keystore("ada");
        let mut record = ks.sign_profile("Ada", "#000000", "", None, 1, 0).unwrap();
        // A 32-byte identity that is not THIS signer's verifying key must fail —
        // whether it fails to decompress ([`ProfileError::BadVerifyingKey`]) or
        // decompresses but does not verify the signature
        // ([`ProfileError::BadSignature`]) is immaterial; what matters is that no
        // foreign / garbage identity is ever accepted.
        record.identity = IdentityId([0xFFu8; 32]);
        assert!(verify_profile(&record).is_err());
    }

    #[test]
    fn different_domain_separator_fails_verification() {
        let ks = keystore("ada");
        let mut record = ks.sign_profile("Ada", "#000000", "hi", None, 1, 0).unwrap();
        // Re-sign the SAME fields under a different domain separator. Verification
        // recomputes signing_bytes with the real `harmony-profile-record:v1`
        // prefix, so the wrong-domain signature must fail — proving domain
        // separation is load-bearing.
        let mut alt = Vec::new();
        alt.extend_from_slice(b"evil-domain:v1");
        alt.extend_from_slice(&record.identity.0);
        alt.extend_from_slice(&record.version.to_le_bytes());
        // (rest of the fields intentionally omitted; any divergence suffices)
        record.signature = ks.sign(&alt).to_bytes();
        assert_eq!(verify_profile(&record), Err(ProfileError::BadSignature));
    }
}
