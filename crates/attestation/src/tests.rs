//! Deterministic, fully-offline acceptance tests for the attestation protocol.
//!
//! Fixed hybrid keys (so signatures are byte-stable across runs) and a
//! deterministic fake [`ChallengeSource`] — no sockets, no clock, no real RNG. The
//! panic-family lints are relaxed here (test code asserts and unwraps freely).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use harmony_account::{AccountLog, DeviceCert, DeviceCredential};
use harmony_core_types::{IdentityId, SignatureKey};
use harmony_sig::SigningKey;

use crate::*;

/// A device of a fixed account (deterministic keys and signatures). `sign_raw`
/// models that the SAME device key also signs other (e.g. MLS) content
/// elsewhere — used only by the cross-protocol separation test.
struct FakeSigner {
    sk: SigningKey,
    identity: IdentityId,
    credential: Vec<u8>,
}

impl FakeSigner {
    fn from_seed(seed: u8) -> Self {
        let root = SigningKey::from_seed(&[seed; 32]);
        let sk = SigningKey::from_seed(&[seed.wrapping_add(100); 32]);
        let log = AccountLog::create(&root, [0u8; 32]).unwrap();
        let cert = DeviceCert::issue(&log, &root, sk.public().clone(), 0, "test").unwrap();
        let identity = log.identity();
        let credential = DeviceCredential { log, cert }.to_bytes().unwrap();
        Self {
            sk,
            identity,
            credential,
        }
    }

    fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        self.sk.sign(msg).unwrap()
    }

    /// [`AttestationSigner::attest`], unwrapped.
    fn att(&self, endpoint_id: [u8; 32], challenge: [u8; 32]) -> Attestation {
        self.attest(endpoint_id, challenge).unwrap()
    }
}

impl AttestationSigner for FakeSigner {
    fn attest(
        &self,
        endpoint_id: [u8; 32],
        challenge: [u8; 32],
    ) -> Result<Attestation, AttestError> {
        Ok(Attestation {
            credential: self.credential.clone(),
            signature: self.sign_raw(&encode_message(endpoint_id, challenge)),
        })
    }

    fn identity(&self) -> IdentityId {
        self.identity.clone()
    }

    fn device_key(&self) -> SignatureKey {
        self.sk.public().clone()
    }
}

fn peer(s: &FakeSigner) -> AttestedPeer {
    AttestedPeer {
        identity: s.identity(),
        device_key: s.device_key(),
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
    expected.extend_from_slice(b"harmony-endpoint-attestation-v2");
    expected.extend_from_slice(&[0x11u8; 32]);
    expected.extend_from_slice(&[0x22u8; 32]);

    assert_eq!(m, expected);
    assert_eq!(ATTEST_DOMAIN, b"harmony-endpoint-attestation-v2");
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
    let att = signer.att(endpoint, challenge);
    let device = verify(&att, endpoint, challenge).unwrap();
    assert_eq!(device.identity, signer.identity());
    assert_eq!(device.device_key, signer.device_key());
}

// 3. Endpoint mismatch (core property): a different endpoint than was signed fails.
#[test]
fn endpoint_mismatch_rejected() {
    let signer = FakeSigner::from_seed(7);
    let signed_endpoint = [0x01u8; 32];
    let challenge = [0x02u8; 32];
    let att = signer.att(signed_endpoint, challenge);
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
    let att = signer.att(endpoint, [0x02u8; 32]);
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
    let mut att = z.att(endpoint, challenge);
    // Swap in Y's credential over Z's signature: it does not verify under Y's
    // device key.
    att.credential = y.att(endpoint, challenge).credential;
    assert_eq!(
        verify(&att, endpoint, challenge),
        Err(AttestError::BadSignature)
    );
}

// 6. A garbage or tampered credential is rejected, no panic.
#[test]
fn malformed_or_tampered_credential_is_rejected_without_panic() {
    let att = Attestation {
        credential: vec![1, 2, 3],
        signature: vec![0u8; harmony_core_types::SIGNATURE_LEN],
    };
    assert_eq!(
        verify(&att, [0u8; 32], [0u8; 32]),
        Err(AttestError::MalformedArtifact)
    );
    // A credential whose cert names a different device key than the one that
    // signs: re-point the cert at another key, breaking the root signature.
    let signer = FakeSigner::from_seed(7);
    let mut cred = DeviceCredential::from_bytes(&signer.credential).unwrap();
    cred.cert.body.device_key = FakeSigner::from_seed(8).device_key();
    let att = Attestation {
        credential: cred.to_bytes().unwrap(),
        signature: signer.sign_raw(&encode_message([0u8; 32], [0u8; 32])),
    };
    assert!(matches!(
        verify(&att, [0u8; 32], [0u8; 32]),
        Err(AttestError::Credential(_))
    ));
}

// 7. Tampered / non-canonical signature -> verify_strict rejects.
#[test]
fn tampered_or_noncanonical_signature_rejected() {
    let signer = FakeSigner::from_seed(7);
    let endpoint = [0x33u8; 32];
    let challenge = [0x44u8; 32];

    // A flipped bit in R breaks verification.
    let mut tampered = signer.att(endpoint, challenge);
    tampered.signature[0] ^= 0x01;
    assert_eq!(
        verify(&tampered, endpoint, challenge),
        Err(AttestError::BadSignature)
    );

    // A non-canonical Ed25519 S (pushed above the group order) is rejected by
    // verify_strict even though the ML-DSA half is untouched and valid.
    let mut noncanonical = signer.att(endpoint, challenge);
    noncanonical.signature[63] |= 0xE0;
    assert_eq!(
        verify(&noncanonical, endpoint, challenge),
        Err(AttestError::BadSignature)
    );

    // A corrupted ML-DSA half alone also fails (the Ed25519 half still verifies).
    let mut ml_tampered = signer.att(endpoint, challenge);
    ml_tampered.signature[100] ^= 0x01;
    assert_eq!(
        verify(&ml_tampered, endpoint, challenge),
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
        credential: signer.credential.clone(),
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
    let b_att = expect_attestation(
        b.on_peer_challenge(a_challenge, b_endpoint, &b_signer)
            .unwrap(),
    );
    let a_att = expect_attestation(
        a.on_peer_challenge(b_challenge, a_endpoint, &a_signer)
            .unwrap(),
    );

    // Each verifies the peer's attestation against the peer's authenticated endpoint.
    assert_eq!(
        a.on_peer_attestation(&b_att, b_endpoint).unwrap().identity,
        b_signer.identity()
    );
    assert_eq!(
        b.on_peer_attestation(&a_att, a_endpoint).unwrap().identity,
        a_signer.identity()
    );

    assert!(a.is_complete());
    assert!(b.is_complete());
    assert_eq!(
        a.verified_peer().map(|d| d.device_key),
        Some(b_signer.device_key())
    );
    assert_eq!(
        b.verified_peer().map(|d| d.device_key),
        Some(a_signer.device_key())
    );
}

// 10. Handshake replay: an attestation over a stale/foreign challenge is rejected.
#[test]
fn handshake_rejects_replayed_foreign_challenge() {
    let b_signer = FakeSigner::from_seed(20);
    let b_endpoint = [0xB0u8; 32];
    let mut a_ch = FakeChallenges::seeded(0x01);
    let (mut a, _a_out) = AttestationHandshake::start(&mut a_ch);

    // B (or a relay replaying B) attests over a challenge A never issued.
    let foreign = b_signer.att(b_endpoint, [0xEEu8; 32]);
    assert_eq!(
        a.on_peer_attestation(&foreign, b_endpoint),
        Err(AttestError::BadSignature)
    );
    assert!(!a.is_complete());
    assert_eq!(a.verified_peer(), None);
}

// 11. VerifiedBindings: lookup, conflict guard, rotation, multi-device, forget.
#[test]
fn verified_bindings_record_lookup_conflict_forget() {
    let s1 = FakeSigner::from_seed(1);
    let s2 = FakeSigner::from_seed(2);
    let p1 = peer(&s1);
    let p2 = peer(&s2);
    let ep1 = [0x11u8; 32];
    let ep2 = [0x22u8; 32];
    let ep3 = [0x33u8; 32];
    let mut b = VerifiedBindings::new();

    b.record(ep1, p1.clone()).unwrap();
    assert_eq!(b.identity_for(ep1), Some(s1.identity()));
    assert_eq!(b.endpoint_for_device(&p1.device_key), Some(ep1));

    // Idempotent re-record of the same pair.
    b.record(ep1, p1.clone()).unwrap();

    // Conflict: a different device for an already-bound endpoint -> unchanged.
    assert_eq!(
        b.record(ep1, p2.clone()),
        Err(AttestError::IdentityConflict)
    );
    assert_eq!(b.peer_for(ep1), Some(&p1));
    assert_eq!(b.endpoint_for_device(&p2.device_key), None);

    // Rotation: the same device re-attests on a new endpoint; the old is dropped.
    b.record(ep2, p1.clone()).unwrap();
    assert_eq!(b.endpoint_for_device(&p1.device_key), Some(ep2));
    assert_eq!(b.identity_for(ep1), None);

    // A second device of the SAME account binds its own endpoint alongside.
    let other_device = AttestedPeer {
        identity: s1.identity(),
        device_key: FakeSigner::from_seed(0x77).device_key(),
    };
    b.record(ep3, other_device).unwrap();
    assert_eq!(b.endpoints_for(&s1.identity()), vec![ep2, ep3]);

    // Forget removes both directions for that endpoint only.
    b.forget_endpoint(ep2);
    assert_eq!(b.identity_for(ep2), None);
    assert_eq!(b.endpoint_for_device(&p1.device_key), None);
    assert_eq!(b.endpoints_for(&s1.identity()), vec![ep3]);
}

// 12. Determinism: identical artifacts/outcomes across repeats; postcard round-trips.
#[test]
fn deterministic_and_panic_free() {
    let signer = FakeSigner::from_seed(7);
    let endpoint = [0x33u8; 32];
    let challenge = [0x44u8; 32];

    // Hybrid signing is deterministic: two attests over the same inputs are
    // byte-identical.
    let att1 = signer.att(endpoint, challenge);
    let att2 = signer.att(endpoint, challenge);
    assert_eq!(att1, att2);
    assert_eq!(
        verify(&att1, endpoint, challenge).unwrap().identity,
        signer.identity()
    );

    // Postcard artifact round-trips exactly and ends with the varint-length-
    // prefixed 2 484-byte hybrid signature; trailing bytes are refused.
    let mut bytes = att1.to_bytes().unwrap();
    let sig_len = harmony_core_types::SIGNATURE_LEN;
    assert_eq!(att1.signature.len(), sig_len);
    // 2 484 = 0x9B4 -> LEB128 varint [0xB4, 0x13].
    assert_eq!(
        &bytes[bytes.len() - sig_len - 2..bytes.len() - sig_len],
        &[0xB4, 0x13]
    );
    assert_eq!(&bytes[bytes.len() - sig_len..], &att1.signature[..]);
    assert_eq!(Attestation::from_bytes(&bytes).unwrap(), att1);
    bytes.push(0);
    assert_eq!(
        Attestation::from_bytes(&bytes),
        Err(AttestError::MalformedArtifact)
    );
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
