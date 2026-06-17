//! Deterministic, fully-offline acceptance tests for the attestation protocol.
//!
//! Fixed Ed25519 keys (so signatures are byte-stable across runs) and a
//! deterministic fake [`ChallengeSource`] — no sockets, no clock, no real RNG. The
//! panic-family lints are relaxed here (test code asserts and unwraps freely).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use ed25519_dalek::{Signer, SigningKey};
use harmony_core_types::IdentityId;

use crate::*;

/// A signer over a FIXED Ed25519 key (deterministic signatures). `sign_raw` models
/// that the SAME long-term key also signs other (e.g. MLS) content elsewhere —
/// used only by the cross-protocol separation test.
struct FakeSigner {
    sk: SigningKey,
}

impl FakeSigner {
    fn from_seed(seed: u8) -> Self {
        Self {
            sk: SigningKey::from_bytes(&[seed; 32]),
        }
    }

    fn sign_raw(&self, msg: &[u8]) -> [u8; 64] {
        self.sk.sign(msg).to_bytes()
    }
}

impl AttestationSigner for FakeSigner {
    fn attest(&self, endpoint_id: [u8; 32], challenge: [u8; 32]) -> Attestation {
        Attestation {
            identity_id: self.sk.verifying_key().to_bytes(),
            signature: self.sign_raw(&encode_message(endpoint_id, challenge)),
        }
    }

    fn identity(&self) -> IdentityId {
        IdentityId(self.sk.verifying_key().to_bytes())
    }
}

/// A deterministic challenge source: starts at `[byte; 32]`, bumps the first byte
/// per draw so successive challenges differ.
struct FakeChallenges {
    next: [u8; 32],
}

impl FakeChallenges {
    fn seeded(byte: u8) -> Self {
        Self { next: [byte; 32] }
    }
}

impl ChallengeSource for FakeChallenges {
    fn fresh_challenge(&mut self) -> [u8; 32] {
        let c = self.next;
        self.next[0] = self.next[0].wrapping_add(1);
        c
    }
}

fn expect_challenge(out: HandshakeOut) -> [u8; 32] {
    match out {
        HandshakeOut::Challenge(c) => c,
        HandshakeOut::Attestation(_) => panic!("expected a Challenge"),
    }
}

fn expect_attestation(out: HandshakeOut) -> Attestation {
    match out {
        HandshakeOut::Attestation(att) => att,
        HandshakeOut::Challenge(_) => panic!("expected an Attestation"),
    }
}

// 1. Golden message encoding: exact bytes; begins with ATTEST_DOMAIN; never "MLS 1.0 ".
#[test]
fn golden_message_encoding() {
    let endpoint = [0x11u8; 32];
    let challenge = [0x22u8; 32];
    let m = encode_message(endpoint, challenge);

    let mut expected = Vec::new();
    expected.extend_from_slice(b"harmony-endpoint-attestation-v1");
    expected.extend_from_slice(&[0x11u8; 32]);
    expected.extend_from_slice(&[0x22u8; 32]);

    assert_eq!(m, expected);
    assert_eq!(ATTEST_DOMAIN, b"harmony-endpoint-attestation-v1");
    assert_eq!(ATTEST_DOMAIN.len(), 31);
    assert_eq!(MESSAGE_LEN, 95);
    assert_eq!(m.len(), MESSAGE_LEN);
    assert!(m.starts_with(ATTEST_DOMAIN));
    assert!(!m.starts_with(b"MLS 1.0 "));
}

// 2. Round-trip: attest then verify with the same endpoint+challenge -> the signer's id.
#[test]
fn round_trip_yields_signer_identity() {
    let signer = FakeSigner::from_seed(7);
    let endpoint = [0xABu8; 32];
    let challenge = [0xCDu8; 32];
    let att = signer.attest(endpoint, challenge);
    assert_eq!(
        verify(&att, endpoint, challenge).unwrap(),
        signer.identity()
    );
}

// 3. Endpoint mismatch (core property): a different endpoint than was signed fails.
#[test]
fn endpoint_mismatch_rejected() {
    let signer = FakeSigner::from_seed(7);
    let signed_endpoint = [0x01u8; 32];
    let challenge = [0x02u8; 32];
    let att = signer.attest(signed_endpoint, challenge);
    // The verifier supplies a DIFFERENT (authenticated) endpoint -> the binding is rejected.
    let other_endpoint = [0x09u8; 32];
    assert_eq!(
        verify(&att, other_endpoint, challenge),
        Err(AttestError::BadSignature)
    );
}

// 4. Stale challenge: a different challenge than was signed fails.
#[test]
fn stale_challenge_rejected() {
    let signer = FakeSigner::from_seed(7);
    let endpoint = [0x01u8; 32];
    let att = signer.attest(endpoint, [0x02u8; 32]);
    assert_eq!(
        verify(&att, endpoint, [0x03u8; 32]),
        Err(AttestError::BadSignature)
    );
}

// 5. Identity possession: an artifact CLAIMING identity Y but SIGNED by Z is rejected.
#[test]
fn identity_possession_required() {
    let z = FakeSigner::from_seed(1);
    let y = FakeSigner::from_seed(2);
    let endpoint = [0x03u8; 32];
    let challenge = [0x04u8; 32];
    let mut att = z.attest(endpoint, challenge);
    // Swap in Y's identity over Z's signature: it neither matches Y's key nor Z's.
    att.identity_id = y.identity().0;
    assert_eq!(
        verify(&att, endpoint, challenge),
        Err(AttestError::BadSignature)
    );
}

// 6. Malformed identity (non-canonical point) -> MalformedKey, no panic.
#[test]
fn malformed_identity_is_rejected_without_panic() {
    // ~half of all y-coordinates have no valid x, so a short deterministic search
    // over constant byte patterns finds one that is not a canonical Ed25519 point.
    let bad = (0u8..=255)
        .map(|seed| [seed; 32])
        .find(|candidate| ed25519_dalek::VerifyingKey::from_bytes(candidate).is_err())
        .expect("some constant byte pattern is not a valid Ed25519 point");
    let att = Attestation {
        identity_id: bad,
        signature: [0u8; 64],
    };
    assert_eq!(
        verify(&att, [0u8; 32], [0u8; 32]),
        Err(AttestError::MalformedKey)
    );
}

// 7. Tampered / non-canonical signature -> verify_strict rejects.
#[test]
fn tampered_or_noncanonical_signature_rejected() {
    let signer = FakeSigner::from_seed(7);
    let endpoint = [0x33u8; 32];
    let challenge = [0x44u8; 32];

    // A flipped bit in R breaks verification.
    let mut tampered = signer.attest(endpoint, challenge);
    tampered.signature[0] ^= 0x01;
    assert_eq!(
        verify(&tampered, endpoint, challenge),
        Err(AttestError::BadSignature)
    );

    // A non-canonical S (pushed above the group order) is rejected by verify_strict
    // even though Ed25519's infallible `Signature::from_bytes` accepts the bytes.
    let mut noncanonical = signer.attest(endpoint, challenge);
    noncanonical.signature[63] |= 0xE0;
    assert_eq!(
        verify(&noncanonical, endpoint, challenge),
        Err(AttestError::BadSignature)
    );
}

// 8. Cross-protocol separation: attestation messages are disjoint from MLS's
//    "MLS 1.0 ..." signed-content space, and an MLS-style signature cannot pass as
//    an attestation.
#[test]
fn cross_protocol_domain_separation() {
    // (a) Our domain never contains MLS's label prefix.
    assert!(!ATTEST_DOMAIN.windows(8).any(|w| w == b"MLS 1.0 "));

    // (b) No attestation message can begin with MLS's prefix; all begin with ours.
    let m = encode_message([0x55u8; 32], [0x66u8; 32]);
    assert!(m.starts_with(ATTEST_DOMAIN));
    assert!(!m.starts_with(b"MLS 1.0 "));

    // (c) An MLS `SignContent` serialization is `tls_len_prefix || "MLS 1.0 " ||
    //     label || ... ` (openmls 0.8.1 `SignContent::new`, `LABEL_PREFIX = "MLS 1.0 "`).
    //     For any label it does NOT begin with ATTEST_DOMAIN, so it can never equal
    //     an attestation message (which always begins with ATTEST_DOMAIN).
    for label_len in [8usize, 16, 23, 40] {
        let mut mls = vec![label_len as u8]; // single-byte TLS varint for a short label
        mls.extend_from_slice(b"MLS 1.0 ");
        mls.resize(1 + label_len, b'x');
        mls.extend_from_slice(&[0xAAu8; 40]);
        assert!(!mls.starts_with(ATTEST_DOMAIN));
    }

    // (d) Cryptographic crossover: a real signature the SAME key made over an
    //     MLS-style message does not verify as an attestation for ANY reconstructed
    //     (endpoint, challenge) — because the signed bytes can never equal an M.
    let signer = FakeSigner::from_seed(9);
    let mut mls_msg = vec![23u8];
    mls_msg.extend_from_slice(b"MLS 1.0 FramedContentTBS");
    mls_msg.extend_from_slice(&[0xCDu8; 16]);
    let att = Attestation {
        identity_id: signer.identity().0,
        signature: signer.sign_raw(&mls_msg),
    };
    assert_eq!(
        verify(&att, [0u8; 32], [0u8; 32]),
        Err(AttestError::BadSignature)
    );
}

// 9. Mutual handshake: A and B each prove and verify; both complete.
#[test]
fn mutual_handshake_completes_both_sides() {
    let a_signer = FakeSigner::from_seed(10);
    let b_signer = FakeSigner::from_seed(20);
    let a_endpoint = [0xA0u8; 32];
    let b_endpoint = [0xB0u8; 32];
    let mut a_ch = FakeChallenges::seeded(0x01);
    let mut b_ch = FakeChallenges::seeded(0x80);

    let (mut a, a_out) = AttestationHandshake::start(&mut a_ch);
    let (mut b, b_out) = AttestationHandshake::start(&mut b_ch);
    let a_challenge = expect_challenge(a_out);
    let b_challenge = expect_challenge(b_out);

    // Each answers the OTHER's challenge by attesting its own endpoint.
    let b_att = expect_attestation(b.on_peer_challenge(a_challenge, b_endpoint, &b_signer));
    let a_att = expect_attestation(a.on_peer_challenge(b_challenge, a_endpoint, &a_signer));

    // Each verifies the peer's attestation against the peer's authenticated endpoint.
    assert_eq!(
        a.on_peer_attestation(&b_att, b_endpoint).unwrap(),
        b_signer.identity()
    );
    assert_eq!(
        b.on_peer_attestation(&a_att, a_endpoint).unwrap(),
        a_signer.identity()
    );

    assert!(a.is_complete());
    assert!(b.is_complete());
    assert_eq!(a.verified_peer(), Some(b_signer.identity()));
    assert_eq!(b.verified_peer(), Some(a_signer.identity()));
}

// 10. Handshake replay: an attestation over a stale/foreign challenge is rejected.
#[test]
fn handshake_rejects_replayed_foreign_challenge() {
    let b_signer = FakeSigner::from_seed(20);
    let b_endpoint = [0xB0u8; 32];
    let mut a_ch = FakeChallenges::seeded(0x01);
    let (mut a, _a_out) = AttestationHandshake::start(&mut a_ch);

    // B (or a relay replaying B) attests over a challenge A never issued.
    let foreign = b_signer.attest(b_endpoint, [0xEEu8; 32]);
    assert_eq!(
        a.on_peer_attestation(&foreign, b_endpoint),
        Err(AttestError::BadSignature)
    );
    assert!(!a.is_complete());
    assert_eq!(a.verified_peer(), None);
}

// 11. VerifiedBindings: both-direction lookup, conflict guard, rotation, forget.
#[test]
fn verified_bindings_record_lookup_conflict_forget() {
    let id1 = FakeSigner::from_seed(1).identity();
    let id2 = FakeSigner::from_seed(2).identity();
    let ep1 = [0x11u8; 32];
    let ep2 = [0x22u8; 32];
    let mut b = VerifiedBindings::new();

    b.record(ep1, id1.clone()).unwrap();
    assert_eq!(b.identity_for(ep1), Some(id1.clone())); // inbound
    assert_eq!(b.endpoint_for(&id1), Some(ep1)); // outbound

    // Idempotent re-record of the same pair.
    b.record(ep1, id1.clone()).unwrap();

    // Conflict: a different identity for an already-bound endpoint -> unchanged.
    assert_eq!(
        b.record(ep1, id2.clone()),
        Err(AttestError::IdentityConflict)
    );
    assert_eq!(b.identity_for(ep1), Some(id1.clone()));
    assert_eq!(b.endpoint_for(&id2), None);

    // Rotation: the same identity re-attests on a new endpoint; the old is dropped.
    b.record(ep2, id1.clone()).unwrap();
    assert_eq!(b.endpoint_for(&id1), Some(ep2));
    assert_eq!(b.identity_for(ep1), None);
    assert_eq!(b.identity_for(ep2), Some(id1.clone()));

    // Forget removes both directions.
    b.forget_endpoint(ep2);
    assert_eq!(b.identity_for(ep2), None);
    assert_eq!(b.endpoint_for(&id1), None);
}

// 12. Determinism: identical artifacts/outcomes across repeats; postcard round-trips.
#[test]
fn deterministic_and_panic_free() {
    let signer = FakeSigner::from_seed(7);
    let endpoint = [0x33u8; 32];
    let challenge = [0x44u8; 32];

    // Ed25519 is deterministic: two attests over the same inputs are byte-identical.
    let att1 = signer.attest(endpoint, challenge);
    let att2 = signer.attest(endpoint, challenge);
    assert_eq!(att1, att2);
    assert_eq!(
        verify(&att1, endpoint, challenge).unwrap(),
        signer.identity()
    );

    // Postcard artifact round-trips exactly, with the expected golden layout:
    // 32 raw identity bytes, then a length-prefixed 64-byte signature blob.
    let bytes = att1.to_bytes().unwrap();
    assert_eq!(bytes.len(), 32 + 1 + 64);
    assert_eq!(&bytes[..32], &att1.identity_id);
    assert_eq!(bytes[32], 64u8);
    assert_eq!(&bytes[33..97], &att1.signature);
    assert_eq!(Attestation::from_bytes(&bytes).unwrap(), att1);
}

// Artifact decoding is panic-free on malformed/truncated input.
#[test]
fn malformed_artifact_is_rejected() {
    assert_eq!(
        Attestation::from_bytes(&[]),
        Err(AttestError::MalformedArtifact)
    );
    assert_eq!(
        Attestation::from_bytes(&[0u8; 3]),
        Err(AttestError::MalformedArtifact)
    );
}
