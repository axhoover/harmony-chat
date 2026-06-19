//! Deterministic, fully-offline acceptance tests. They validate the implementation
//! byte-for-byte against RFC 9605's own Appendix C test vectors (transcribed in
//! [`crate::test_vectors`]) and exercise the [`SframeProtector`] integration
//! contract. No sockets, no randomness — AES-CTR starts at 0 and is deterministic.
//!
//! The panic-family lints are relaxed here (test code asserts and unwraps freely).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use crate::aead::{aead_decrypt, aead_encrypt};
use crate::header::{decode_header, encode_header};
use crate::schedule::derive_key_salt;
use crate::sframe::{sframe_decrypt, sframe_encrypt};
use crate::test_vectors::{SframeVec, AEAD_VECTORS, HEADER_VECTORS, SFRAME_VECTORS};
use crate::SframeProtector;
use crate::{CipherSuite, FrameProtector, InMemoryBaseKeys, Kid, ProtectError, SframeError};

// --- tiny offline hex helpers (no dev-dep) ---

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

fn suite(id: u16) -> CipherSuite {
    CipherSuite::from_id(id).expect("known suite id")
}

fn sframe_vec(id: u16) -> &'static SframeVec {
    SFRAME_VECTORS
        .iter()
        .find(|v| v.cipher_suite == id)
        .expect("vector for suite present")
}

// 1. C.1 header vectors: encode produces the exact bytes; decode recovers KID/CTR.
#[test]
fn c1_header_round_trip_and_exact_bytes() {
    assert!(HEADER_VECTORS.len() >= 96, "expected the full C.1 set");
    for v in HEADER_VECTORS {
        let encoded = encode_header(v.kid, v.ctr);
        assert_eq!(
            hex(&encoded),
            v.header_hex,
            "encode kid={:#x} ctr={:#x}",
            v.kid,
            v.ctr
        );

        let bytes = unhex(v.header_hex);
        let (kid, ctr, len) = decode_header(&bytes).unwrap();
        assert_eq!(kid, v.kid, "decoded kid for {}", v.header_hex);
        assert_eq!(ctr, v.ctr, "decoded ctr for {}", v.header_hex);
        assert_eq!(
            len,
            bytes.len(),
            "consumed all header bytes for {}",
            v.header_hex
        );
    }
}

// 2. C.2 AEAD vectors: the synthetic AES-CTR+HMAC AEAD produces the RFC's exact
//    ct||tag for the 80/64/32-bit tag lengths, and decrypt round-trips.
#[test]
fn c2_aead_ctr_hmac_vectors() {
    assert_eq!(AEAD_VECTORS.len(), 3);
    for v in AEAD_VECTORS {
        let s = suite(v.cipher_suite);
        let key = unhex(v.key_hex);
        let nonce = unhex(v.nonce_hex);
        let aad = unhex(v.aad_hex);
        let pt = unhex(v.pt_hex);

        // The published subkey split must match `enc_key`/`auth_key`.
        let nka = s.nka();
        assert_eq!(
            hex(&key[..nka]),
            v.enc_key_hex,
            "enc_key suite {:#06x}",
            v.cipher_suite
        );
        assert_eq!(
            hex(&key[nka..]),
            v.auth_key_hex,
            "auth_key suite {:#06x}",
            v.cipher_suite
        );

        let ct = aead_encrypt(s, &key, &nonce, &aad, &pt).unwrap();
        assert_eq!(hex(&ct), v.ct_hex, "ct suite {:#06x}", v.cipher_suite);

        let back = aead_decrypt(s, &key, &nonce, &aad, &ct).unwrap();
        assert_eq!(back, pt, "decrypt round-trip suite {:#06x}", v.cipher_suite);
    }
}

// 3. C.3 SFrame vectors: sframe_encrypt yields the RFC's exact header||ciphertext
//    for every covered suite, and sframe_decrypt round-trips.
#[test]
fn c3_sframe_vectors() {
    assert_eq!(SFRAME_VECTORS.len(), 5);
    for v in SFRAME_VECTORS {
        let s = suite(v.cipher_suite);
        let base = unhex(v.base_key_hex);
        let metadata = unhex(v.metadata_hex);
        let pt = unhex(v.pt_hex);

        let ct = sframe_encrypt(s, &base, v.kid, v.ctr, &metadata, &pt).unwrap();
        assert_eq!(hex(&ct), v.ct_hex, "ct suite {:#06x}", v.cipher_suite);

        let open = sframe_decrypt(s, &base, &metadata, &ct).unwrap();
        assert_eq!(open.kid, v.kid);
        assert_eq!(open.ctr, v.ctr);
        assert_eq!(open.plaintext, pt);
    }
}

// 4. Key schedule: derived sframe_key/salt match C.3, and HKDF-Extract reproduces
//    the published sframe_secret for both hash backends.
#[test]
fn c3_key_schedule_vectors() {
    use hkdf::Hkdf;
    use sha2::{Sha256, Sha512};

    for v in SFRAME_VECTORS {
        let s = suite(v.cipher_suite);
        let base = unhex(v.base_key_hex);

        let (key, salt) = derive_key_salt(s, &base, v.kid).unwrap();
        assert_eq!(
            hex(key.as_slice()),
            v.sframe_key_hex,
            "sframe_key suite {:#06x}",
            v.cipher_suite
        );
        assert_eq!(
            hex(salt.as_slice()),
            v.sframe_salt_hex,
            "sframe_salt suite {:#06x}",
            v.cipher_suite
        );

        // sframe_secret = HKDF-Extract(salt = "", IKM = base_key).
        let secret = if v.cipher_suite == 0x0005 {
            let (prk, _) = Hkdf::<Sha512>::extract(None, &base);
            prk.to_vec()
        } else {
            let (prk, _) = Hkdf::<Sha256>::extract(None, &base);
            prk.to_vec()
        };
        assert_eq!(
            hex(&secret),
            v.sframe_secret_hex,
            "sframe_secret suite {:#06x}",
            v.cipher_suite
        );
    }
}

// 5. GCM suite (0x0004): encrypt->decrypt round-trip; ct byte flip -> AuthFailure;
//    header byte flip -> AuthFailure (the header is AEAD AAD).
#[test]
fn gcm_round_trip_and_tamper() {
    let s = CipherSuite::Aes128GcmSha256Tag128;
    let base = unhex("000102030405060708090a0b0c0d0e0f");
    let pt = b"latest screen keyframe bytes".to_vec();

    // kid=9 and ctr=0x10 force the extended (multi-byte) header forms.
    let ct = sframe_encrypt(s, &base, 9, 0x10, &[], &pt).unwrap();
    assert_eq!(sframe_decrypt(s, &base, &[], &ct).unwrap().plaintext, pt);

    let mut body_flip = ct.clone();
    let last = body_flip.len() - 1;
    body_flip[last] ^= 0x01;
    assert_eq!(
        sframe_decrypt(s, &base, &[], &body_flip),
        Err(SframeError::AuthFailure)
    );

    let mut header_flip = ct.clone();
    header_flip[1] ^= 0x01; // a KID byte inside the authenticated header
    assert_eq!(
        sframe_decrypt(s, &base, &[], &header_flip),
        Err(SframeError::AuthFailure)
    );

    // Prove the header is the AAD with key/nonce unchanged: tamper only the AAD.
    let v = sframe_vec(0x0004);
    let key = unhex(v.sframe_key_hex);
    let nonce = unhex(v.nonce_hex);
    let mut aad = encode_header(v.kid, v.ctr);
    aad.extend_from_slice(&unhex(v.metadata_hex));
    let vpt = unhex(v.pt_hex);
    let aead_ct = aead_encrypt(s, &key, &nonce, &aad, &vpt).unwrap();
    assert_eq!(aead_decrypt(s, &key, &nonce, &aad, &aead_ct).unwrap(), vpt);
    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 0x01;
    assert_eq!(
        aead_decrypt(s, &key, &nonce, &bad_aad, &aead_ct),
        Err(SframeError::AuthFailure)
    );
}

// 6. CTR-HMAC suite (0x0001): tag byte flip and ciphertext byte flip both ->
//    AuthFailure. The tag check uses subtle::ConstantTimeEq (see aead.rs).
#[test]
fn ctr_hmac_tamper() {
    let s = CipherSuite::Aes128CtrHmacSha256Tag80;
    let base = unhex("000102030405060708090a0b0c0d0e0f");
    let pt = b"a voice frame payload".to_vec();
    let ct = sframe_encrypt(s, &base, 0x123, 0x4567, &[], &pt).unwrap();
    assert_eq!(sframe_decrypt(s, &base, &[], &ct).unwrap().plaintext, pt);

    // Header for kid=0x123, ctr=0x4567 is 5 bytes; index 7 is inside the ciphertext.
    let mut ct_flip = ct.clone();
    ct_flip[7] ^= 0x01;
    assert_eq!(
        sframe_decrypt(s, &base, &[], &ct_flip),
        Err(SframeError::AuthFailure)
    );

    let mut tag_flip = ct.clone();
    let last = tag_flip.len() - 1;
    tag_flip[last] ^= 0x01;
    assert_eq!(
        sframe_decrypt(s, &base, &[], &tag_flip),
        Err(SframeError::AuthFailure)
    );
}

// 7. SframeProtector CTR management: two protect() calls on the same (epoch,kid)
//    carry DIFFERENT CTRs; identical plaintext -> different ciphertext; both decrypt.
#[test]
fn protector_ctr_advances_per_call() {
    let base = unhex("000102030405060708090a0b0c0d0e0f");
    let mut send_keys = InMemoryBaseKeys::new();
    send_keys.insert(0, Kid(7), base.clone());
    let sender = SframeProtector::new(CipherSuite::Aes128GcmSha256Tag128, send_keys);

    let pt = b"identical payload";
    let c0 = sender.protect(0, Kid(7), pt).unwrap();
    let c1 = sender.protect(0, Kid(7), pt).unwrap();
    assert_ne!(c0, c1, "same plaintext at consecutive CTRs must differ");

    let (k0, ctr0, _) = decode_header(&c0).unwrap();
    let (k1, ctr1, _) = decode_header(&c1).unwrap();
    assert_eq!((k0, ctr0), (7, 0));
    assert_eq!((k1, ctr1), (7, 1));

    let mut recv_keys = InMemoryBaseKeys::new();
    recv_keys.insert(0, Kid(7), base);
    let receiver = SframeProtector::new(CipherSuite::Aes128GcmSha256Tag128, recv_keys);
    assert_eq!(receiver.unprotect(0, Kid(7), &c0).unwrap(), pt.to_vec());
    assert_eq!(receiver.unprotect(0, Kid(7), &c1).unwrap(), pt.to_vec());
}

// 7a. Counter accessors (milestone media-nonce-persist): `current_ctr` reflects the
//     post-`protect` increments, and `seed_ctr` is MONOTONIC — a forward seed advances
//     the counter, a backward (stale) seed is a no-op. This is the nonce-safety knob the
//     shell uses to resume a persisted counter on restart without ever rewinding it.
#[test]
fn seed_ctr_is_monotonic_and_current_ctr_tracks_protect() {
    let base = unhex("000102030405060708090a0b0c0d0e0f");
    let mut keys = InMemoryBaseKeys::new();
    keys.insert(0, Kid(7), base);
    let p = SframeProtector::new(CipherSuite::Aes128GcmSha256Tag128, keys);

    // Absent pair reads 0 (the next counter a fresh pair would emit).
    assert_eq!(p.current_ctr(0, Kid(7)), 0);
    assert_eq!(
        p.current_ctr(1, Kid(7)),
        0,
        "a different epoch is independent"
    );

    // Each protect post-increments the stored next-counter.
    let _ = p.protect(0, Kid(7), b"a").unwrap();
    assert_eq!(p.current_ctr(0, Kid(7)), 1);
    let _ = p.protect(0, Kid(7), b"b").unwrap();
    assert_eq!(p.current_ctr(0, Kid(7)), 2);

    // Seeding FORWARD advances to the seeded value.
    p.seed_ctr(0, Kid(7), 1000);
    assert_eq!(p.current_ctr(0, Kid(7)), 1000);

    // Seeding BACKWARD (a stale restore) is ignored — never lowers a live counter.
    p.seed_ctr(0, Kid(7), 5);
    assert_eq!(p.current_ctr(0, Kid(7)), 1000);

    // Seeding the same value is a no-op; the next protect emits exactly the seeded ctr.
    p.seed_ctr(0, Kid(7), 1000);
    assert_eq!(p.current_ctr(0, Kid(7)), 1000);
    let c = p.protect(0, Kid(7), b"c").unwrap();
    assert_eq!(decode_header(&c).unwrap().1, 1000, "emitted the seeded ctr");
    assert_eq!(p.current_ctr(0, Kid(7)), 1001);

    // Seeding only touches the addressed (epoch, kid); a sibling pair is untouched.
    p.seed_ctr(0, Kid(8), 42);
    assert_eq!(p.current_ctr(0, Kid(8)), 42);
    assert_eq!(p.current_ctr(0, Kid(7)), 1001);
}

// 8. Binding: sender_kid != header_kid -> KidMismatch BEFORE key lookup; matching
//    kid but absent base_key -> MissingBaseKey. (Trait surface maps to ProtectError.)
#[test]
fn protector_binds_sender_kid_and_reports_missing_key() {
    let base = unhex("000102030405060708090a0b0c0d0e0f");
    let mut keys = InMemoryBaseKeys::new();
    keys.insert(0, Kid(7), base);
    let p = SframeProtector::new(CipherSuite::Aes128GcmSha256Tag128, keys);
    let ct = p.seal(0, 7, b"hi").unwrap(); // header KID = 7

    // sender_kid 8 has NO provisioned key, yet KidMismatch fires first (before lookup).
    assert_eq!(
        p.open(0, 8, &ct),
        Err(SframeError::KidMismatch {
            header_kid: 7,
            expected: 8
        })
    );
    // Matching KID but unprovisioned epoch -> MissingBaseKey.
    assert_eq!(p.open(9, 7, &ct), Err(SframeError::MissingBaseKey));

    // The trait surface maps MissingBaseKey -> NoKey.
    assert!(matches!(
        p.unprotect(9, Kid(7), &ct),
        Err(ProtectError::NoKey)
    ));
}

// 9. A valid ciphertext decrypted under the wrong base_key -> AuthFailure (typed).
#[test]
fn wrong_base_key_is_auth_failure() {
    let s = CipherSuite::Aes128GcmSha256Tag128;
    let right = unhex("000102030405060708090a0b0c0d0e0f");
    let wrong = unhex("0f0e0d0c0b0a09080706050403020100");
    let ct = sframe_encrypt(s, &right, 7, 0, &[], b"hi").unwrap();

    assert_eq!(
        sframe_decrypt(s, &wrong, &[], &ct),
        Err(SframeError::AuthFailure)
    );

    let mut keys = InMemoryBaseKeys::new();
    keys.insert(0, Kid(7), wrong);
    let p = SframeProtector::new(s, keys);
    assert!(matches!(
        p.unprotect(0, Kid(7), &ct),
        Err(ProtectError::AeadFailed)
    ));
}

// 10. protect with no base_key for (epoch,kid) -> MissingBaseKey / NoKey, no panic.
#[test]
fn protect_without_key_is_missing() {
    let p = SframeProtector::new(CipherSuite::Aes128GcmSha256Tag128, InMemoryBaseKeys::new());
    assert_eq!(p.seal(0, 7, b"hi"), Err(SframeError::MissingBaseKey));
    assert!(matches!(
        p.protect(0, Kid(7), b"hi"),
        Err(ProtectError::NoKey)
    ));
}

// 11. Determinism: a fixed base_key + plaintext sequence + CTR from 0 yields
//     identical output bytes across repeated runs.
#[test]
fn deterministic_across_runs() {
    fn run() -> Vec<Vec<u8>> {
        let mut keys = InMemoryBaseKeys::new();
        keys.insert(0, Kid(7), unhex("000102030405060708090a0b0c0d0e0f"));
        let p = SframeProtector::new(CipherSuite::Aes128GcmSha256Tag128, keys);
        let payloads: [&[u8]; 3] = [b"one", b"two", b"three"];
        payloads
            .iter()
            .map(|pt| p.protect(0, Kid(7), pt).unwrap())
            .collect()
    }
    assert_eq!(run(), run());
}

// 12. media-core interop: a real SframeProtector drops into MediaEngine unchanged.
//     A single-fragment voice frame send -> handle_inbound -> MediaEvent::Frame with
//     a byte-identical payload, proving the trait swap is drop-in.
#[test]
fn media_core_interop_single_voice_frame() {
    use harmony_core_types::IdentityId;
    use harmony_media_core::{MediaConfig, MediaEngine, MediaEvent, TrackId, TrackKind};

    let s = CipherSuite::Aes128GcmSha256Tag128;
    let base = unhex("000102030405060708090a0b0c0d0e0f");
    let kid_a = Kid(0x0A);
    let kid_b = Kid(0x0B);
    let voice = TrackId(0);
    let pa = IdentityId([1u8; 32]);
    let pb = IdentityId([2u8; 32]);
    let cfg = MediaConfig {
        max_datagram_payload: 1200,
        voice_target_delay_ms: 0,
        incomplete_frame_deadline_ms: 1000,
    };

    // Sender A holds its own base_key for (epoch 0, kid_a).
    let mut a_keys = InMemoryBaseKeys::new();
    a_keys.insert(0, kid_a, base.clone());
    let mut a = MediaEngine::new(pa.clone(), kid_a, cfg, SframeProtector::new(s, a_keys));
    a.add_peer(pb.clone(), kid_b);
    a.add_local_track(voice, TrackKind::Voice);

    // Receiver B holds A's base_key and knows A's kid in its roster.
    let mut b_keys = InMemoryBaseKeys::new();
    b_keys.insert(0, kid_a, base);
    let mut b = MediaEngine::new(pb.clone(), kid_b, cfg, SframeProtector::new(s, b_keys));
    b.add_peer(pa.clone(), kid_a);
    b.add_local_track(voice, TrackKind::Voice);

    a.send_frame(voice, b"hello-real-sframe", false, 0).unwrap();
    let out = a.poll_outbound().expect("one datagram");
    assert_eq!(out.recipients, vec![pb]);
    assert!(a.poll_outbound().is_none(), "single fragment expected");

    b.handle_inbound(pa.clone(), &out.datagram, 0).unwrap();
    assert_eq!(
        b.poll_event(),
        Some(MediaEvent::Frame {
            sender: pa,
            track: voice,
            frame_seq: 0,
            keyframe: false,
            payload: b"hello-real-sframe".to_vec(),
        })
    );
    assert!(b.poll_event().is_none());
}
