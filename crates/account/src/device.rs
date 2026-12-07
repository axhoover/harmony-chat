//! Device certificates, revocations, and the self-contained MLS credential.

use harmony_core_types::{DeviceId, IdentityId, SignatureKey};
use harmony_sig::SigningKey;
use serde::{Deserialize, Serialize};

use crate::keys::{device_id, sign, DOMAIN_CERT, DOMAIN_REVOKE};
use crate::{AccountError, AccountLog, MAX_CREDENTIAL_BYTES, MAX_LABEL_BYTES};

/// The signed part of a device certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertBody {
    pub identity: IdentityId,
    /// The root sequence `k` whose key signed this certificate.
    pub root_seq: u32,
    /// The device's hybrid Ed25519 + ML-DSA-44 public key: its MLS leaf signature
    /// key, and the key that signs its profile records, attestations and signals.
    pub device_key: SignatureKey,
    /// Issue time, display only.
    pub created_ms: u64,
    /// Cosmetic name ("MacBook"), capped at [`MAX_LABEL_BYTES`], no control chars.
    pub label: String,
}

/// A root-signed statement: "this key is one of my devices".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCert {
    pub body: CertBody,
    pub sig: Vec<u8>,
}

/// The signed part of a device revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationBody {
    pub identity: IdentityId,
    pub root_seq: u32,
    /// The revoked device, by id (`device_id(key)`): naming it by id rather than
    /// by its 1.3 KB key keeps the record small; a revocation is root-signed,
    /// so only the account's owner can name a device here.
    pub device: DeviceId,
    pub revoked_ms: u64,
}

/// A root-signed statement: "this key is no longer one of my devices".
/// Dominates any certificate for the same key, in any arrival order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRevocation {
    pub body: RevocationBody,
    pub sig: Vec<u8>,
}

/// A verified device: what a credential check yields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDevice {
    pub identity: IdentityId,
    pub device_id: DeviceId,
    pub device_key: SignatureKey,
    pub root_seq: u32,
    pub label: String,
}

fn check_label(label: &str) -> Result<(), AccountError> {
    if label.len() > MAX_LABEL_BYTES || label.chars().any(char::is_control) {
        return Err(AccountError::BadLabel);
    }
    Ok(())
}

impl DeviceCert {
    /// Issue a certificate for `device_key` under the log's CURRENT root.
    /// `root` must be that root's signing key.
    pub fn issue(
        log: &AccountLog,
        root: &SigningKey,
        device_key: SignatureKey,
        created_ms: u64,
        label: impl Into<String>,
    ) -> Result<DeviceCert, AccountError> {
        if !log.current_root().is_key_of(root) {
            return Err(AccountError::NotCurrentRoot);
        }
        let label = label.into();
        check_label(&label)?;
        let body = CertBody {
            identity: log.identity(),
            root_seq: log.seq(),
            device_key,
            created_ms,
            label,
        };
        let sig = sign(root, DOMAIN_CERT, &body)?;
        Ok(DeviceCert { body, sig })
    }

    /// Verify against an ALREADY VERIFIED log. Fails with
    /// [`AccountError::RetiredRoot`] if a later rotation retired the signing root.
    pub fn verify(&self, log: &AccountLog) -> Result<VerifiedDevice, AccountError> {
        let b = &self.body;
        if b.identity != log.identity() {
            return Err(AccountError::WrongIdentity);
        }
        check_label(&b.label)?;
        let root = log.root_at(b.root_seq).ok_or(AccountError::UnknownRoot)?;
        root.verify(DOMAIN_CERT, b, &self.sig)?;
        if b.root_seq != log.seq() {
            return Err(AccountError::RetiredRoot);
        }
        Ok(VerifiedDevice {
            identity: b.identity.clone(),
            device_id: device_id(&b.device_key),
            device_key: b.device_key.clone(),
            root_seq: b.root_seq,
            label: b.label.clone(),
        })
    }
}

impl DeviceRevocation {
    /// Revoke `device` under the log's CURRENT root.
    pub fn issue(
        log: &AccountLog,
        root: &SigningKey,
        device: DeviceId,
        revoked_ms: u64,
    ) -> Result<DeviceRevocation, AccountError> {
        if !log.current_root().is_key_of(root) {
            return Err(AccountError::NotCurrentRoot);
        }
        let body = RevocationBody {
            identity: log.identity(),
            root_seq: log.seq(),
            device,
            revoked_ms,
        };
        let sig = sign(root, DOMAIN_REVOKE, &body)?;
        Ok(DeviceRevocation { body, sig })
    }

    /// Verify against an ALREADY VERIFIED log. Only a CURRENT-root revocation
    /// counts: an older root (e.g. one a thief kept after recovery) must not be
    /// able to revoke the owner's new devices.
    pub fn verify(&self, log: &AccountLog) -> Result<(), AccountError> {
        let b = &self.body;
        if b.identity != log.identity() {
            return Err(AccountError::WrongIdentity);
        }
        let root = log.root_at(b.root_seq).ok_or(AccountError::UnknownRoot)?;
        root.verify(DOMAIN_REVOKE, b, &self.sig)?;
        if b.root_seq != log.seq() {
            return Err(AccountError::RetiredRoot);
        }
        Ok(())
    }
}

/// The self-contained credential a device presents: its account log plus its
/// certificate. Carried in the MLS leaf's `BasicCredential` and in media
/// attestations, so a peer that has never seen the account can verify it with
/// no lookup. Revocation freshness comes from the cached `AccountState`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCredential {
    pub log: AccountLog,
    pub cert: DeviceCert,
}

impl DeviceCredential {
    /// Verify the log and the certificate, and that the certificate's key is
    /// `presented_key` (the MLS leaf signature key / the attestation signer).
    /// Does NOT check revocation: use `AccountState::admit` for that.
    pub fn verify(&self, presented_key: &[u8]) -> Result<VerifiedDevice, AccountError> {
        self.log.verify()?;
        let device = self.cert.verify(&self.log)?;
        if device.device_key.as_bytes() != presented_key {
            return Err(AccountError::DeviceKeyMismatch);
        }
        Ok(device)
    }

    /// Wire encoding (postcard).
    pub fn to_bytes(&self) -> Result<Vec<u8>, AccountError> {
        let bytes = postcard::to_allocvec(self).map_err(|_| AccountError::Encoding)?;
        if bytes.len() > MAX_CREDENTIAL_BYTES {
            return Err(AccountError::Encoding);
        }
        Ok(bytes)
    }

    /// Decode, refusing anything over [`MAX_CREDENTIAL_BYTES`] or with trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<DeviceCredential, AccountError> {
        if bytes.len() > MAX_CREDENTIAL_BYTES {
            return Err(AccountError::Encoding);
        }
        let (cred, rest) = postcard::take_from_bytes::<DeviceCredential>(bytes)
            .map_err(|_| AccountError::Encoding)?;
        if !rest.is_empty() {
            return Err(AccountError::Encoding);
        }
        Ok(cred)
    }
}
