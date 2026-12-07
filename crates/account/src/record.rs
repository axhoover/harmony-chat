//! The mergeable account record and the verified per-account state peers cache.
//!
//! The device set is a two-phase set under the CURRENT root: a certificate adds
//! a device, a revocation removes it for good, and a rotation (recovery) retires
//! every statement made under an earlier root. Every operation here is a pure
//! function of the set of statements seen, so peers converge in any order.

use std::collections::{BTreeMap, BTreeSet};

use harmony_core_types::{DeviceId, IdentityId, SignatureKey};
use serde::{Deserialize, Serialize};

use crate::keys::device_id;
use crate::{
    AccountError, AccountLog, DeviceCert, DeviceCredential, DeviceRevocation, ForkChoice,
    VerifiedDevice, MAX_LIVE_DEVICES, MAX_RECORD_BYTES, MAX_REVOCATIONS,
};

/// An account's public state as it travels (beside `ProfileRecord`).
/// Deserializing does not verify; build an [`AccountState`] from it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    pub log: AccountLog,
    pub devices: Vec<DeviceCert>,
    pub revocations: Vec<DeviceRevocation>,
}

impl AccountRecord {
    /// Wire encoding (postcard), capped at [`MAX_RECORD_BYTES`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, AccountError> {
        let bytes = postcard::to_allocvec(self).map_err(|_| AccountError::Encoding)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(AccountError::Encoding);
        }
        Ok(bytes)
    }

    /// Decode, refusing oversize input or trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<AccountRecord, AccountError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(AccountError::Encoding);
        }
        let (rec, rest) = postcard::take_from_bytes::<AccountRecord>(bytes)
            .map_err(|_| AccountError::Encoding)?;
        if !rest.is_empty() {
            return Err(AccountError::Encoding);
        }
        Ok(rec)
    }
}

/// What a device's status is in the locally known account state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceStatus {
    /// Certified under the current root and not revoked.
    Valid,
    /// Revoked under the current root.
    Revoked,
    /// Not certified under the current root (never seen, or retired by recovery).
    Unknown,
}

/// What a merge changed, so callers can react (re-announce, remove leaves, warn).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MergeOutcome {
    /// The log advanced (a rotation): every earlier device is retired.
    pub rotated: bool,
    /// The incoming log forked from ours (a leaked recovery phrase). Surface it.
    pub forked: bool,
    /// Devices that became valid.
    pub added: Vec<SignatureKey>,
    /// Devices that stopped being valid (revoked, or retired by a rotation).
    pub removed: Vec<SignatureKey>,
}

impl MergeOutcome {
    /// Whether anything observable changed.
    pub fn changed(&self) -> bool {
        self.rotated || self.forked || !self.added.is_empty() || !self.removed.is_empty()
    }
}

/// The verified state of one account. Only constructible from verified input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountState {
    log: AccountLog,
    /// Live devices (certified under the current root, not revoked), by id.
    devices: BTreeMap<DeviceId, DeviceCert>,
    /// Revocations under the current root, by the device id they name.
    revoked: BTreeMap<DeviceId, DeviceRevocation>,
}

impl AccountState {
    /// A fresh state from a log (verified here).
    pub fn new(log: AccountLog) -> Result<AccountState, AccountError> {
        log.verify()?;
        Ok(AccountState {
            log,
            devices: BTreeMap::new(),
            revoked: BTreeMap::new(),
        })
    }

    /// Build from a received record. Statements under a retired root are
    /// dropped silently (they are stale, not malicious); a statement under the
    /// current root with a bad signature rejects the whole record.
    pub fn from_record(record: &AccountRecord) -> Result<AccountState, AccountError> {
        let mut state = AccountState::new(record.log.clone())?;
        state.merge(record)?;
        Ok(state)
    }

    /// The account id.
    pub fn identity(&self) -> IdentityId {
        self.log.identity()
    }

    /// The verified log.
    pub fn log(&self) -> &AccountLog {
        &self.log
    }

    /// Snapshot as a record, for announcing and persisting.
    pub fn to_record(&self) -> AccountRecord {
        AccountRecord {
            log: self.log.clone(),
            devices: self.devices.values().cloned().collect(),
            revocations: self.revoked.values().cloned().collect(),
        }
    }

    /// Status of a device key.
    pub fn status(&self, device_key: &SignatureKey) -> DeviceStatus {
        let id = device_id(device_key);
        if self.revoked.contains_key(&id) {
            DeviceStatus::Revoked
        } else if self
            .devices
            .get(&id)
            .is_some_and(|c| &c.body.device_key == device_key)
        {
            DeviceStatus::Valid
        } else {
            DeviceStatus::Unknown
        }
    }

    /// The live devices, ordered by device id.
    pub fn live_devices(&self) -> Vec<VerifiedDevice> {
        self.devices
            .iter()
            .map(|(id, c)| VerifiedDevice {
                identity: c.body.identity.clone(),
                device_id: *id,
                device_key: c.body.device_key.clone(),
                root_seq: c.body.root_seq,
                label: c.body.label.clone(),
            })
            .collect()
    }

    /// Merge a log (verified here). On a rotation, every device and revocation
    /// under the old root is retired.
    pub fn merge_log(&mut self, other: &AccountLog) -> Result<MergeOutcome, AccountError> {
        if other != &self.log {
            other.verify()?;
        }
        self.merge_verified_log(other)
    }

    /// [`Self::merge_log`] for a log the caller has ALREADY verified (its chain
    /// signatures checked), so it is not checked a second time.
    fn merge_verified_log(&mut self, other: &AccountLog) -> Result<MergeOutcome, AccountError> {
        let mut out = MergeOutcome::default();
        if other == &self.log {
            return Ok(out);
        }
        let (chosen, forked) = match AccountLog::choose(&self.log, other)? {
            ForkChoice::Linear(l) => (l.clone(), false),
            ForkChoice::Diverged(l) => (l.clone(), true),
        };
        out.forked = forked;
        if chosen == self.log {
            return Ok(out);
        }
        // The head changed: either a later rotation or the winning branch of a
        // fork. Both retire every statement under a root the new head does not
        // end at.
        out.rotated = true;
        out.removed = self
            .devices
            .values()
            .map(|c| c.body.device_key.clone())
            .collect();
        self.devices.clear();
        self.revoked.clear();
        self.log = chosen;
        Ok(out)
    }

    /// Merge a record: its log first, then its statements.
    pub fn merge(&mut self, record: &AccountRecord) -> Result<MergeOutcome, AccountError> {
        if record.devices.len() > MAX_LIVE_DEVICES {
            return Err(AccountError::TooManyDevices);
        }
        if record.revocations.len() > MAX_REVOCATIONS {
            return Err(AccountError::TooManyRevocations);
        }
        let mut out = self.merge_log(&record.log)?;
        for rev in &record.revocations {
            if let Some(key) = self.apply_revocation(rev)? {
                out.removed.push(key);
            }
        }
        for cert in &record.devices {
            if let Some(key) = self.apply_cert(cert)? {
                out.added.push(key);
            }
        }
        out.removed.sort_unstable();
        out.removed.dedup();
        Ok(out)
    }

    /// Admit a presented credential: verify it against `presented_key`, merge
    /// its log, learn its certificate, then require the device to be valid
    /// under the CURRENT root and not revoked. This is the one check every
    /// trust gate (MLS leaf, attestation, receive path) goes through.
    pub fn admit(
        &mut self,
        credential: &DeviceCredential,
        presented_key: &[u8],
    ) -> Result<(VerifiedDevice, MergeOutcome), AccountError> {
        // Self-contained check first, against the credential's own log. This
        // verifies that log's chain AND the cert under it; the steps below reuse
        // both results instead of checking the same signatures again.
        let presented = credential.verify(presented_key)?;
        self.admit_presented(credential, presented)
    }

    /// The rest of [`Self::admit`], for a credential [`DeviceCredential::verify`]
    /// already accepted as `presented`.
    fn admit_presented(
        &mut self,
        credential: &DeviceCredential,
        presented: VerifiedDevice,
    ) -> Result<(VerifiedDevice, MergeOutcome), AccountError> {
        if credential.log.identity() != self.identity() {
            return Err(AccountError::WrongIdentity);
        }
        let mut out = self.merge_verified_log(&credential.log)?;
        // The common case: our log IS the credential's, so its cert was just
        // verified under our current root and needs no second check.
        let same_log = credential.log == self.log;
        let learned = if same_log {
            self.insert_verified_cert(&credential.cert)
        } else {
            self.apply_cert(&credential.cert)
        };
        if let Some(key) = learned.or_else(|e| match e {
            // The credential's root was retired by a rotation we know of.
            AccountError::RetiredRoot | AccountError::UnknownRoot => Ok(None),
            other => Err(other),
        })? {
            out.added.push(key);
        }
        match self.status(&credential.cert.body.device_key) {
            DeviceStatus::Valid if same_log => Ok((presented, out)),
            DeviceStatus::Valid => {
                let device = credential.cert.verify(&self.log)?;
                Ok((device, out))
            }
            DeviceStatus::Revoked => Err(AccountError::Revoked),
            DeviceStatus::Unknown => Err(AccountError::RetiredRoot),
        }
    }

    /// Admit a credential for an account not yet cached: the starting state.
    pub fn admit_new(
        credential: &DeviceCredential,
        presented_key: &[u8],
    ) -> Result<(AccountState, VerifiedDevice), AccountError> {
        // Verifies the credential's log too, so the state is built from it as is.
        let presented = credential.verify(presented_key)?;
        let mut state = AccountState {
            log: credential.log.clone(),
            devices: BTreeMap::new(),
            revoked: BTreeMap::new(),
        };
        let (device, _) = state.admit_presented(credential, presented)?;
        Ok((state, device))
    }

    /// Add a certificate. `Ok(Some(key))` if it made a device newly valid;
    /// `Ok(None)` if already known or revoked. Errors on a bad signature, a
    /// retired root, or the live-device cap.
    pub fn apply_cert(&mut self, cert: &DeviceCert) -> Result<Option<SignatureKey>, AccountError> {
        match cert.verify(&self.log) {
            Ok(_) => {}
            // Stale (retired) statements are dropped, not fatal.
            Err(AccountError::RetiredRoot) => return Ok(None),
            Err(e) => return Err(e),
        }
        let id = device_id(&cert.body.device_key);
        // A second cert for an id we already hold is a no-op: ids are a hash of
        // the key, so an equal id is the same device (a 128-bit collision between
        // two of one account's own keys is not a concern).
        if self.revoked.contains_key(&id) || self.devices.contains_key(&id) {
            return Ok(None);
        }
        if self.devices.len() >= MAX_LIVE_DEVICES {
            return Err(AccountError::TooManyDevices);
        }
        self.devices.insert(id, cert.clone());
        Ok(Some(cert.body.device_key.clone()))
    }

    /// [`Self::apply_cert`] for a cert already verified under our CURRENT log
    /// (same root sequence), so only the bookkeeping is left.
    fn insert_verified_cert(
        &mut self,
        cert: &DeviceCert,
    ) -> Result<Option<SignatureKey>, AccountError> {
        let id = device_id(&cert.body.device_key);
        if self.revoked.contains_key(&id) || self.devices.contains_key(&id) {
            return Ok(None);
        }
        if self.devices.len() >= MAX_LIVE_DEVICES {
            return Err(AccountError::TooManyDevices);
        }
        self.devices.insert(id, cert.clone());
        Ok(Some(cert.body.device_key.clone()))
    }

    /// Add a revocation. `Ok(Some(key))` if it removed a live device.
    pub fn apply_revocation(
        &mut self,
        rev: &DeviceRevocation,
    ) -> Result<Option<SignatureKey>, AccountError> {
        match rev.verify(&self.log) {
            Ok(()) => {}
            Err(AccountError::RetiredRoot) => return Ok(None),
            Err(e) => return Err(e),
        }
        let id = rev.body.device;
        if self.revoked.contains_key(&id) {
            return Ok(None);
        }
        if self.revoked.len() >= MAX_REVOCATIONS {
            return Err(AccountError::TooManyRevocations);
        }
        self.revoked.insert(id, rev.clone());
        Ok(self.devices.remove(&id).map(|c| c.body.device_key))
    }

    /// Ids of every revoked device (for leaf cleanup).
    pub fn revoked_ids(&self) -> BTreeSet<DeviceId> {
        self.revoked.keys().copied().collect()
    }
}
