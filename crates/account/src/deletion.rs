//! Signed deletion notices (logic review L10).
//!
//! When the owner deletes a space, every member applies the deleting commit
//! and, after the relay retention, forgets the space. A member who was offline
//! for longer than that finds nobody left who holds the space, so the commit
//! never reaches it and it would keep the space forever. The owner therefore
//! signs a small NOTICE ("account X deleted space S at time T") with one of its
//! devices. The notice rides inside the deleting commit's space context, where
//! every member checks it, and every member keeps a copy after forgetting the
//! space, to hand to a member who comes back and asks.
//!
//! The notice is self-contained: it carries the signing device's
//! [`DeviceCredential`] (account log + certificate), so a member who has not
//! seen that device can still check it. A verifier must ALSO check that the
//! account is the owner of the space as it knows it, and that the device is
//! not revoked in its own view of the account; this module checks only that the
//! account signed it.
//!
//! Pure: no I/O, no clock, no randomness.

use harmony_core_types::{IdentityId, SpaceId};
use harmony_sig::SigningKey;
use serde::{Deserialize, Serialize};

use crate::keys::signed_message;
use crate::{AccountError, DeviceCredential, VerifiedDevice, MAX_CREDENTIAL_BYTES};

/// Signature domain of a deletion notice.
const DOMAIN_DELETION: &[u8] = b"harmony-space-deletion-notice-v1";

pub use harmony_core_types::MAX_DELETION_NOTICE_BYTES;

// A notice holds a whole credential plus a hybrid signature (~2.5 KB) and a few
// fields, so the context's cap must leave that room.
const _: () = assert!(MAX_DELETION_NOTICE_BYTES >= MAX_CREDENTIAL_BYTES + 8 * 1024);

/// What the owner signs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct NoticeBody {
    space: SpaceId,
    by: IdentityId,
    at_ms: u64,
}

/// An owner's signed statement that it deleted a space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletionNotice {
    /// The deleted space.
    pub space: SpaceId,
    /// The account that deleted it.
    pub by: IdentityId,
    /// Wall-clock ms on the deleter's device (shown only).
    pub at_ms: u64,
    /// The signing device's credential.
    pub credential: DeviceCredential,
    /// The device's hybrid signature over the three fields above.
    pub signature: Vec<u8>,
}

impl DeletionNotice {
    /// Sign a notice with `device_key`, the key `credential` certifies. Fails if
    /// the credential is not for `by` or not for this key.
    pub fn sign(
        space: SpaceId,
        by: IdentityId,
        at_ms: u64,
        credential: DeviceCredential,
        device_key: &SigningKey,
    ) -> Result<DeletionNotice, AccountError> {
        let device = credential.verify(device_key.public().as_bytes())?;
        if device.identity != by {
            return Err(AccountError::WrongIdentity);
        }
        let body = NoticeBody { space, by, at_ms };
        let signature = device_key
            .sign(&signed_message(DOMAIN_DELETION, &body)?)
            .map_err(|_| AccountError::Signing)?;
        let NoticeBody { space, by, at_ms } = body;
        Ok(DeletionNotice {
            space,
            by,
            at_ms,
            credential,
            signature,
        })
    }

    /// Check that the account `by` signed this notice: the credential verifies,
    /// names `by`, and its device key verifies the signature. Returns the
    /// signing device. Does NOT check revocation or that `by` owns the space.
    pub fn verify(&self) -> Result<VerifiedDevice, AccountError> {
        self.credential.log.verify()?;
        let device = self.credential.cert.verify(&self.credential.log)?;
        if device.identity != self.by {
            return Err(AccountError::WrongIdentity);
        }
        let body = NoticeBody {
            space: self.space.clone(),
            by: self.by.clone(),
            at_ms: self.at_ms,
        };
        harmony_sig::verify(
            &device.device_key,
            &signed_message(DOMAIN_DELETION, &body)?,
            &self.signature,
        )
        .map_err(|_| AccountError::BadSignature)?;
        Ok(device)
    }

    /// Wire encoding (postcard), refusing anything over
    /// [`MAX_DELETION_NOTICE_BYTES`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, AccountError> {
        let bytes = postcard::to_allocvec(self).map_err(|_| AccountError::Encoding)?;
        if bytes.len() > MAX_DELETION_NOTICE_BYTES {
            return Err(AccountError::Encoding);
        }
        Ok(bytes)
    }

    /// Decode, refusing anything over [`MAX_DELETION_NOTICE_BYTES`] or with
    /// trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<DeletionNotice, AccountError> {
        if bytes.len() > MAX_DELETION_NOTICE_BYTES {
            return Err(AccountError::Encoding);
        }
        let (notice, rest) = postcard::take_from_bytes::<DeletionNotice>(bytes)
            .map_err(|_| AccountError::Encoding)?;
        if !rest.is_empty() {
            return Err(AccountError::Encoding);
        }
        Ok(notice)
    }
}
