//! The authenticated `EndpointId <-> IdentityId` binding store.
//!
//! This is the surface the (deferred) datagram rail will consume: the inbound
//! media path turns a datagram's authenticated `remote_id()` into the
//! `sender: IdentityId` that `handle_media_inbound` needs (via
//! [`identity_for`](VerifiedBindings::identity_for)), and the outbound path routes
//! an `OutboundMedia` recipient (an `IdentityId`) to an endpoint (via
//! [`endpoint_for`](VerifiedBindings::endpoint_for)). A live store is populated
//! only from SUCCESSFUL [`crate::AttestationHandshake`]s.

use std::collections::BTreeMap;

use harmony_core_types::IdentityId;

use crate::error::AttestError;
use crate::message::ENDPOINT_ID_LEN;

/// A bidirectional, deterministic (BTree-backed) map of authenticated bindings.
/// Each endpoint maps to exactly one identity and vice versa.
#[derive(Clone, Debug, Default)]
pub struct VerifiedBindings {
    by_endpoint: BTreeMap<[u8; ENDPOINT_ID_LEN], IdentityId>,
    by_identity: BTreeMap<IdentityId, [u8; ENDPOINT_ID_LEN]>,
}

impl VerifiedBindings {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an authenticated binding produced by a verified handshake.
    ///
    /// CONFLICT GUARD: if `endpoint_id` is already bound to a DIFFERENT identity,
    /// returns [`AttestError::IdentityConflict`] and leaves the store UNCHANGED —
    /// an established binding is never silently overwritten (mirrors the
    /// `media-keys` insert guard). Re-recording the SAME pair is a no-op `Ok`.
    ///
    /// An identity re-binding to a NEW endpoint (a transport-key rotation /
    /// reconnect, which requires fresh re-attestation) is permitted and drops the
    /// identity's previous endpoint, keeping the map a clean bijection.
    pub fn record(
        &mut self,
        endpoint_id: [u8; ENDPOINT_ID_LEN],
        identity: IdentityId,
    ) -> Result<(), AttestError> {
        match self.by_endpoint.get(&endpoint_id) {
            // Endpoint already taken by someone else -> conflict, change nothing.
            Some(existing) if *existing != identity => return Err(AttestError::IdentityConflict),
            // Identical re-record -> no-op.
            Some(_) => return Ok(()),
            None => {}
        }
        // New endpoint for this identity: forget its old endpoint, if any, so each
        // identity points at exactly one (current) endpoint.
        if let Some(old_endpoint) = self.by_identity.get(&identity).copied() {
            if old_endpoint != endpoint_id {
                self.by_endpoint.remove(&old_endpoint);
            }
        }
        self.by_endpoint.insert(endpoint_id, identity.clone());
        self.by_identity.insert(identity, endpoint_id);
        Ok(())
    }

    /// The authenticated identity for an inbound connection's endpoint id, if any.
    /// The inbound datagram path uses this to resolve the `sender`.
    pub fn identity_for(&self, endpoint_id: [u8; ENDPOINT_ID_LEN]) -> Option<IdentityId> {
        self.by_endpoint.get(&endpoint_id).cloned()
    }

    /// The endpoint id to route to for a given identity, if any. The outbound
    /// datagram path uses this to turn `OutboundMedia` recipients into addresses.
    pub fn endpoint_for(&self, identity: &IdentityId) -> Option<[u8; ENDPOINT_ID_LEN]> {
        self.by_identity.get(identity).copied()
    }

    /// Drop both directions of an endpoint's binding (call on disconnect). The
    /// reverse mapping is only removed if it still points at this endpoint, so a
    /// rotated identity's current binding is preserved.
    pub fn forget_endpoint(&mut self, endpoint_id: [u8; ENDPOINT_ID_LEN]) {
        if let Some(identity) = self.by_endpoint.remove(&endpoint_id) {
            if self.by_identity.get(&identity).copied() == Some(endpoint_id) {
                self.by_identity.remove(&identity);
            }
        }
    }
}
