//! The authenticated `EndpointId <-> device` binding store.
//!
//! One install = one device = one endpoint, so the map is a bijection between
//! endpoints and DEVICE keys; several devices (endpoints) may belong to the
//! same account. A live store is populated only from SUCCESSFUL
//! [`crate::AttestationHandshake`]s. The consumers that look a binding up by
//! endpoint ([`identity_for`](VerifiedBindings::identity_for)) are, today,
//! test-only (DEFERRED #104): the live media path tags each frame from its own
//! per-connection handshake result.

use std::collections::BTreeMap;

use harmony_core_types::{IdentityId, SignatureKey};

use crate::error::AttestError;
use crate::message::ENDPOINT_ID_LEN;

/// An attested peer: the account and the device key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedPeer {
    pub identity: IdentityId,
    pub device_key: SignatureKey,
}

/// A deterministic (BTree-backed) bijection between endpoints and devices.
#[derive(Clone, Debug, Default)]
pub struct VerifiedBindings {
    by_endpoint: BTreeMap<[u8; ENDPOINT_ID_LEN], AttestedPeer>,
    by_device: BTreeMap<SignatureKey, [u8; ENDPOINT_ID_LEN]>,
}

impl VerifiedBindings {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a verified binding. An endpoint already bound to a DIFFERENT
    /// device is a conflict (nothing changes). A device re-attesting on a new
    /// endpoint (endpoint-key rotation) replaces its old endpoint.
    pub fn record(
        &mut self,
        endpoint_id: [u8; ENDPOINT_ID_LEN],
        peer: AttestedPeer,
    ) -> Result<(), AttestError> {
        match self.by_endpoint.get(&endpoint_id) {
            Some(existing) if *existing != peer => return Err(AttestError::IdentityConflict),
            Some(_) => return Ok(()),
            None => {}
        }
        if let Some(old_endpoint) = self.by_device.get(&peer.device_key).copied() {
            if old_endpoint != endpoint_id {
                self.by_endpoint.remove(&old_endpoint);
            }
        }
        self.by_device.insert(peer.device_key.clone(), endpoint_id);
        self.by_endpoint.insert(endpoint_id, peer);
        Ok(())
    }

    /// The attested peer behind `endpoint_id`.
    pub fn peer_for(&self, endpoint_id: [u8; ENDPOINT_ID_LEN]) -> Option<&AttestedPeer> {
        self.by_endpoint.get(&endpoint_id)
    }

    /// The account behind `endpoint_id`.
    pub fn identity_for(&self, endpoint_id: [u8; ENDPOINT_ID_LEN]) -> Option<IdentityId> {
        self.by_endpoint
            .get(&endpoint_id)
            .map(|p| p.identity.clone())
    }

    /// The endpoint a device is currently bound to.
    pub fn endpoint_for_device(&self, device_key: &SignatureKey) -> Option<[u8; ENDPOINT_ID_LEN]> {
        self.by_device.get(device_key).copied()
    }

    /// Every bound endpoint of an account (one per attested device).
    pub fn endpoints_for(&self, identity: &IdentityId) -> Vec<[u8; ENDPOINT_ID_LEN]> {
        self.by_endpoint
            .iter()
            .filter(|(_, p)| &p.identity == identity)
            .map(|(e, _)| *e)
            .collect()
    }

    /// Drop the binding for `endpoint_id`, both directions.
    pub fn forget_endpoint(&mut self, endpoint_id: [u8; ENDPOINT_ID_LEN]) {
        if let Some(peer) = self.by_endpoint.remove(&endpoint_id) {
            if self.by_device.get(&peer.device_key).copied() == Some(endpoint_id) {
                self.by_device.remove(&peer.device_key);
            }
        }
    }
}
