//! The sans-io mutual attestation handshake.
//!
//! Pure state machine — no I/O, no clock. The transport/runner (a later,
//! deferred milestone) drives it: it shuttles [`HandshakeOut`] values as opaque
//! bytes over the existing direct ALPN and feeds the connection's authenticated
//! `remote_id()` in as the peer endpoint id.
//!
//! Each connection runs a MUTUAL exchange so BOTH sides end up with an
//! authenticated `EndpointId <-> device` binding for the other:
//!
//! 1. Each side [`start`](AttestationHandshake::start)s, emitting its own fresh
//!    [`HandshakeOut::Challenge`].
//! 2. On the peer's challenge, each side
//!    [`on_peer_challenge`](AttestationHandshake::on_peer_challenge)s, signing over
//!    its OWN endpoint id + the peer's challenge and emitting
//!    [`HandshakeOut::Attestation`].
//! 3. On the peer's attestation, each side
//!    [`on_peer_attestation`](AttestationHandshake::on_peer_attestation)s,
//!    verifying it against the peer's authenticated endpoint id and the challenge
//!    IT chose in step 1.
//!
//! A side [`is_complete`](AttestationHandshake::is_complete) once it has both
//! verified the peer AND emitted its own attestation.

use harmony_account::VerifiedDevice;

use crate::artifact::Attestation;
use crate::error::AttestError;
use crate::message::{CHALLENGE_LEN, ENDPOINT_ID_LEN};
use crate::seam::{AttestationSigner, ChallengeSource};
use crate::verify::verify;

/// A message the handshake wants the transport to deliver to the peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandshakeOut {
    /// Our fresh challenge for the peer to sign.
    Challenge([u8; CHALLENGE_LEN]),
    /// Our attestation, signed over our endpoint id + the peer's challenge.
    Attestation(Attestation),
}

/// One side of a mutual attestation handshake on a single connection.
#[derive(Clone, Debug)]
pub struct AttestationHandshake {
    /// The challenge WE chose; the peer's attestation must be over this value, so
    /// it is what makes a replayed/foreign-challenge attestation fail.
    my_challenge: [u8; CHALLENGE_LEN],
    /// The peer's identity, once its attestation has verified.
    verified_peer: Option<VerifiedDevice>,
    /// Whether we have emitted our own attestation yet.
    sent_attestation: bool,
}

impl AttestationHandshake {
    /// Begin the handshake: draw a fresh challenge and emit it to the peer.
    pub fn start<C: ChallengeSource>(challenges: &mut C) -> (Self, HandshakeOut) {
        let my_challenge = challenges.fresh_challenge();
        (
            Self {
                my_challenge,
                verified_peer: None,
                sent_attestation: false,
            },
            HandshakeOut::Challenge(my_challenge),
        )
    }

    /// Respond to the peer's challenge by attesting our own endpoint id under it.
    /// Idempotent in effect — re-emitting our attestation is harmless — but a
    /// well-behaved transport calls it once per connection.
    // `S: ?Sized` so the transport can drive the handshake with an injected
    // `&dyn AttestationSigner` trait object (its signer is held as
    // `Arc<dyn AttestationSigner + Send + Sync>`), not only a concrete signer. A
    // strict generalization — every existing concrete-`S` caller still resolves.
    pub fn on_peer_challenge<S: AttestationSigner + ?Sized>(
        &mut self,
        peer_challenge: [u8; CHALLENGE_LEN],
        local_endpoint_id: [u8; ENDPOINT_ID_LEN],
        signer: &S,
    ) -> Result<HandshakeOut, AttestError> {
        let att = signer.attest(local_endpoint_id, peer_challenge)?;
        self.sent_attestation = true;
        Ok(HandshakeOut::Attestation(att))
    }

    /// Verify the peer's attestation against its authenticated `peer_endpoint_id`
    /// (`remote_id()`) and the challenge WE chose. On success records and returns
    /// the verified peer device; on failure returns a typed
    /// [`AttestError`] and records nothing.
    pub fn on_peer_attestation(
        &mut self,
        att: &Attestation,
        peer_endpoint_id: [u8; ENDPOINT_ID_LEN],
    ) -> Result<VerifiedDevice, AttestError> {
        let device = verify(att, peer_endpoint_id, self.my_challenge)?;
        self.verified_peer = Some(device.clone());
        Ok(device)
    }

    /// The peer's verified identity, if its attestation has been accepted.
    pub fn verified_peer(&self) -> Option<VerifiedDevice> {
        self.verified_peer.clone()
    }

    /// Complete once we have BOTH verified the peer and emitted our attestation —
    /// i.e. each side holds an authenticated binding for the other.
    pub fn is_complete(&self) -> bool {
        self.verified_peer.is_some() && self.sent_attestation
    }
}
