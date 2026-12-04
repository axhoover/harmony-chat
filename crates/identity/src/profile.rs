//! Signing & verification of [`ProfileRecord`]s with the DEVICE key.
//!
//! Both halves are PURE (no I/O, no clock, no panic). A profile belongs to an
//! account but is signed by one of its devices: the record names the account
//! (`identity`) and the signing `device_key`. Verification needs the verifier's
//! cached [`AccountState`] for that account, which says whether the device is
//! live. (The `IdentityId` is a hash, not a key, so a record cannot be checked
//! against it alone.)
//!
//! The signed bytes are [`ProfileRecord::signing_bytes`]: a domain-separated,
//! length-delimited canonical encoding (`b"harmony-profile-record:v2" || …`).

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use harmony_account::{AccountState, DeviceStatus};
use harmony_core_types::{AvatarRef, ProfileError, ProfileRecord};

use crate::Keystore;

impl Keystore {
    /// Build and sign a [`ProfileRecord`] for THIS account with THIS device's key.
    /// Validates the fields (caps, `#rrggbb` colour, avatar size cap) BEFORE
    /// signing — an invalid record is never produced. `version` is the
    /// caller-chosen last-writer-wins sequence; `now_ms` is display-only.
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
            device_key: self.device_key(),
            version,
            display_name: display_name.to_string(),
            color: color.to_string(),
            status: status.to_string(),
            updated_ms: now_ms,
            avatar,
            signature: [0u8; 64],
        };
        record.validate()?;
        record.signature = self.sign_device(&record.signing_bytes()).to_bytes();
        Ok(record)
    }
}

/// Verify a [`ProfileRecord`] against the verifier's cached state for its
/// account. Pure and panic-free:
/// - `account` is for a different account, or the signing device is not live
///   in it -> [`ProfileError::DeviceNotLive`];
/// - a malformed device key -> [`ProfileError::BadVerifyingKey`];
/// - a signature that does not verify -> [`ProfileError::BadSignature`].
///
/// A record signed by a since-revoked device stops verifying; the account's
/// other devices re-announce. Field caps are [`ProfileRecord::validate`]'s job.
pub fn verify_profile(record: &ProfileRecord, account: &AccountState) -> Result<(), ProfileError> {
    if account.identity() != record.identity
        || account.status(&record.device_key) != DeviceStatus::Valid
    {
        return Err(ProfileError::DeviceNotLive);
    }
    let verifying_key =
        VerifyingKey::from_bytes(&record.device_key).map_err(|_| ProfileError::BadVerifyingKey)?;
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
        // Keep the tempdir alive for the keystore's lifetime by leaking it.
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
        assert_eq!(record.device_key, ks.device_key());
        assert!(verify_profile(&record, ks.account()).is_ok());
    }

    #[test]
    fn sign_rejects_invalid_fields() {
        let ks = keystore("ada");
        assert!(ks.sign_profile("", "#000000", "", None, 1, 0).is_err());
        assert!(ks.sign_profile("Ada", "purple", "", None, 1, 0).is_err());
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
        assert_eq!(
            verify_profile(&record, ks.account()),
            Err(ProfileError::BadSignature)
        );
    }

    #[test]
    fn record_for_another_account_or_device_is_rejected() {
        let alice = keystore("alice");
        let bob = keystore("bob");
        let record = alice
            .sign_profile("Alice", "#000000", "", None, 1, 0)
            .unwrap();
        // Checked against Bob's account: not Bob's device.
        assert_eq!(
            verify_profile(&record, bob.account()),
            Err(ProfileError::DeviceNotLive)
        );
        // Claiming Bob's identity with Bob's state: Alice's device is not Bob's.
        let mut claimed = record.clone();
        claimed.identity = bob.identity();
        assert_eq!(
            verify_profile(&claimed, bob.account()),
            Err(ProfileError::DeviceNotLive)
        );
        // Re-pointing at Bob's device breaks the signature.
        let mut swapped = alice
            .sign_profile("Alice", "#000000", "", None, 1, 0)
            .unwrap();
        swapped.identity = bob.identity();
        swapped.device_key = bob.device_key();
        assert_eq!(
            verify_profile(&swapped, bob.account()),
            Err(ProfileError::BadSignature)
        );
        let _ = IdentityId([0u8; 32]);
    }

    #[test]
    fn revoked_device_profile_stops_verifying() {
        let mut ks = keystore("ada");
        let other = crate::PendingDevice::generate();
        ks.certify_device(other.public_key(), "phone").unwrap();
        let dir = tempdir().unwrap();
        let phone = other
            .finish(
                dir.path().join("ks.json"),
                "ada",
                "pw",
                &ks.account().to_record(),
                ks.grant_root(),
            )
            .unwrap();
        let record = phone
            .sign_profile("Ada", "#000000", "", None, 1, 0)
            .unwrap();
        assert!(verify_profile(&record, ks.account()).is_ok());
        ks.revoke_device(phone.device_key()).unwrap();
        assert_eq!(
            verify_profile(&record, ks.account()),
            Err(ProfileError::DeviceNotLive)
        );
    }

    #[test]
    fn different_domain_separator_fails_verification() {
        let ks = keystore("ada");
        let mut record = ks.sign_profile("Ada", "#000000", "hi", None, 1, 0).unwrap();
        let mut alt = Vec::new();
        alt.extend_from_slice(b"evil-domain:v1");
        alt.extend_from_slice(&record.identity.0);
        alt.extend_from_slice(&record.version.to_le_bytes());
        record.signature = ks.sign_device(&alt).to_bytes();
        assert_eq!(
            verify_profile(&record, ks.account()),
            Err(ProfileError::BadSignature)
        );
    }
}
