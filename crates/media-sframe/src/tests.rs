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
use crate::replay::ReplayWindow;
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

// 7b. Fail CLOSED on send-counter exhaustion (SFrame Low-1): a `(epoch, kid)` send
//     counter seeded to u64::MAX returns CounterExhausted (mapped to
//     ProtectError::Other on the trait surface) and emits NO frame at CTR 0 — the
//     counter does not wrap, so a `(key, nonce)` reuse is impossible. A FRESH
//     `(epoch, kid)` is unaffected and still seals from 0.
#[test]
fn protector_fails_closed_on_send_counter_exhaustion() {
    let base = unhex("000102030405060708090a0b0c0d0e0f");
    let mut keys = InMemoryBaseKeys::new();
    keys.insert(0, Kid(7), base.clone());
    let p = SframeProtector::new(CipherSuite::Aes128GcmSha256Tag128, keys);

    // Drive (epoch 0, kid 7) to the last possible counter value.
    p.seed_ctr(0, Kid(7), u64::MAX);
    assert_eq!(p.current_ctr(0, Kid(7)), u64::MAX);

    // The next seal/protect would wrap to 0 — it fails CLOSED instead.
    assert_eq!(p.seal(0, 7, b"boom"), Err(SframeError::CounterExhausted));
    assert!(
        matches!(p.protect(0, Kid(7), b"boom"), Err(ProtectError::Other(_))),
        "the trait surface maps exhaustion to a clean send-failure, never a reuse"
    );

    // Crucially, the counter did NOT wrap: it is still u64::MAX, so CTR 0 is never
    // re-emitted under this base_key.
    assert_eq!(
        p.current_ctr(0, Kid(7)),
        u64::MAX,
        "no wrap to 0 — the exhausted slot stays a monotonic high-water"
    );

    // A different (epoch, kid) is independent and seals from 0 normally.
    let mut fresh = InMemoryBaseKeys::new();
    fresh.insert(1, Kid(7), base);
    let p2 = SframeProtector::new(CipherSuite::Aes128GcmSha256Tag128, fresh);
    let c = p2.seal(1, 7, b"ok").unwrap();
    assert_eq!(
        decode_header(&c).unwrap().1,
        0,
        "a fresh (epoch, kid) still seals from CTR 0"
    );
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
        voice_max_adaptive_delay_ms: 0,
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

// --- Anti-replay window (DEFERRED.md #47) ---

// 13. The pure ReplayWindow (RFC §9.3): first frame accepted; exact replay
//     rejected; in-window reorder accepted exactly once; below-floor rejected; the
//     window slides and an unseen CTR that fell below the new floor is rejected.
#[test]
fn replay_window_accept_reject_and_slide() {
    let mut w = ReplayWindow::default();

    // First frame is accepted at whatever CTR it carries (CTR 0 is legitimate).
    assert!(w.check_and_set(10), "first frame accepted");
    // An exact repeat of the high-water is a replay.
    assert!(!w.check_and_set(10), "exact replay rejected");

    // An in-window reorder (below max, unseen) is accepted exactly ONCE.
    assert!(w.check_and_set(8), "in-window reorder accepted once");
    assert!(!w.check_and_set(8), "the same reorder again is a replay");
    // A different unseen in-window CTR is still accepted.
    assert!(w.check_and_set(9), "another unseen in-window CTR accepted");

    // Advancing the high-water is accepted and updates the floor.
    assert!(w.check_and_set(11), "new high-water accepted");

    // Slide far forward; everything previously seen falls below the floor.
    assert!(w.check_and_set(200), "big jump accepted, window slides");
    // 10 was seen earlier but is now far below the floor (200 - 63 = 137).
    assert!(!w.check_and_set(10), "old CTR below the new floor rejected");
    // 100 was NEVER seen, but is also below the floor now -> still a replay-reject.
    assert!(
        !w.check_and_set(100),
        "unseen CTR below the floor rejected (slide dropped it)"
    );
    // Just inside the floor is accepted; the exact floor edge too.
    assert!(w.check_and_set(150), "unseen in-window CTR accepted");
    assert!(
        w.check_and_set(137),
        "the exact floor (max - 63) is in-window"
    );
    assert!(!w.check_and_set(136), "one below the floor is rejected");
}

// 13a. The window floor edge after a slide: a CTR that was never seen but is pushed
//      below the floor by a later advance is rejected (the slide, not a prior sight,
//      is what disqualifies it).
#[test]
fn replay_window_floor_after_slide_rejects_unseen() {
    let mut w = ReplayWindow::default();
    assert!(w.check_and_set(64), "first accepted, max = 64, floor = 1");
    assert!(w.check_and_set(70), "advance, max = 70, floor = 7");
    // 3 was never offered before; it is now below the floor (7) -> reject.
    assert!(
        !w.check_and_set(3),
        "unseen CTR now below the floor rejected"
    );
    // 7 (the exact floor) was never seen and is still in-window -> accept.
    assert!(w.check_and_set(7), "the exact floor is still acceptable");
}

// 13b. CTR 0 as a legitimate first value, and a large-CTR first frame, are both
//      accepted (the empty window is distinct from a window whose max_ctr is 0).
#[test]
fn replay_window_first_frame_any_ctr() {
    let mut zero = ReplayWindow::default();
    assert!(zero.check_and_set(0), "CTR 0 accepted as the first frame");
    assert!(!zero.check_and_set(0), "CTR 0 replay rejected");

    let mut high = ReplayWindow::default();
    assert!(high.check_and_set(1_000_000), "a high first CTR accepted");
    assert!(high.check_and_set(1_000_001), "the next CTR accepted");
    assert!(
        !high.check_and_set(1_000_000),
        "the earlier CTR is a replay"
    );
}

// 13c. Per-KID windows are independent: separate ReplayWindow state for each KID, so
//      the SAME CTR can be accepted in each, and a replay in one does not block the
//      other.
#[test]
fn replay_windows_are_independent_per_kid() {
    let mut kid_a = ReplayWindow::default();
    let mut kid_b = ReplayWindow::default();

    assert!(kid_a.check_and_set(5), "kid A accepts ctr 5");
    assert!(kid_b.check_and_set(5), "kid B independently accepts ctr 5");

    // Replaying on A does not consume B's still-fresh acceptance.
    assert!(!kid_a.check_and_set(5), "kid A rejects its own replay");
    assert!(
        kid_b.check_and_set(6),
        "kid B keeps advancing independently"
    );
    assert!(kid_a.check_and_set(6), "kid A advances on its own timeline");
}

// 14. End-to-end through SframeProtector::unprotect: the FIRST delivery of a frame
//     decrypts; re-injecting the SAME ciphertext is rejected as a Replay; a
//     genuinely new frame still decrypts. The per-(epoch,kid) window is what rejects
//     the replay — distinct from the AEAD/KID checks.
#[test]
fn protector_unprotect_rejects_replayed_ciphertext() {
    let s = CipherSuite::Aes128GcmSha256Tag128;
    let base = unhex("000102030405060708090a0b0c0d0e0f");

    let mut send_keys = InMemoryBaseKeys::new();
    send_keys.insert(0, Kid(7), base.clone());
    let sender = SframeProtector::new(s, send_keys);

    let mut recv_keys = InMemoryBaseKeys::new();
    recv_keys.insert(0, Kid(7), base);
    let receiver = SframeProtector::new(s, recv_keys);

    let c0 = sender.protect(0, Kid(7), b"frame zero").unwrap();
    let c1 = sender.protect(0, Kid(7), b"frame one").unwrap();

    // First delivery decrypts.
    assert_eq!(
        receiver.unprotect(0, Kid(7), &c0).unwrap(),
        b"frame zero".to_vec()
    );
    // Re-injecting the SAME ciphertext is a replay (already-seen CTR).
    assert_eq!(
        receiver.unprotect(0, Kid(7), &c0),
        Err(ProtectError::Replay),
        "the exact same ciphertext is rejected as a replay"
    );
    // A genuinely new frame (higher CTR) still decrypts.
    assert_eq!(
        receiver.unprotect(0, Kid(7), &c1).unwrap(),
        b"frame one".to_vec()
    );
    // And that one is itself now a replay if re-injected.
    assert_eq!(
        receiver.unprotect(0, Kid(7), &c1),
        Err(ProtectError::Replay)
    );

    // A different epoch's KID is a fresh window: the same CTR-0 frame under epoch 1
    // (re-keyed) would NOT be blocked by epoch 0's window. Provision epoch 1 and send
    // a fresh CTR-0 frame there.
    let mut e1_send = InMemoryBaseKeys::new();
    e1_send.insert(1, Kid(7), unhex("0f0e0d0c0b0a09080706050403020100"));
    let e1_sender = SframeProtector::new(s, e1_send);
    let mut e1_recv = InMemoryBaseKeys::new();
    e1_recv.insert(1, Kid(7), unhex("0f0e0d0c0b0a09080706050403020100"));
    let e1_receiver = SframeProtector::new(s, e1_recv);
    let e1c0 = e1_sender.protect(1, Kid(7), b"epoch one zero").unwrap();
    assert_eq!(
        e1_receiver.unprotect(1, Kid(7), &e1c0).unwrap(),
        b"epoch one zero".to_vec(),
        "a new epoch's KID starts a fresh window"
    );
}

// 15. CHECK ORDER: a frame that FAILS the AEAD must NOT advance the replay window.
//     A forged high-CTR frame (encrypted under the wrong base key) is rejected as an
//     AuthFailure BEFORE the window is touched, so a later legitimate LOW-CTR frame
//     still decrypts (it would be rejected as below-floor if the forgery had advanced
//     max_ctr to the high value).
#[test]
fn aead_failure_does_not_advance_replay_window() {
    let s = CipherSuite::Aes128GcmSha256Tag128;
    let right = unhex("000102030405060708090a0b0c0d0e0f");
    let wrong = unhex("0f0e0d0c0b0a09080706050403020100");

    let mut recv_keys = InMemoryBaseKeys::new();
    recv_keys.insert(0, Kid(7), right.clone());
    let receiver = SframeProtector::new(s, recv_keys);

    // A forged frame at a HIGH ctr, encrypted under the WRONG key (so AEAD fails).
    // The header legitimately carries kid 7 / ctr 5000, matching the binding.
    let forged = sframe_encrypt(s, &wrong, 7, 5000, &[], b"forged").unwrap();
    assert_eq!(
        receiver.unprotect(0, Kid(7), &forged),
        Err(ProtectError::AeadFailed),
        "a forged frame fails AEAD"
    );

    // A genuine LOW-ctr frame under the right key must still be accepted: the forged
    // ctr=5000 never advanced the window (if it had, ctr=3 would be below the floor).
    let legit = sframe_encrypt(s, &right, 7, 3, &[], b"legit").unwrap();
    assert_eq!(
        receiver.unprotect(0, Kid(7), &legit).unwrap(),
        b"legit".to_vec(),
        "a later legit low-CTR frame still decrypts — the forgery did not poison the window"
    );
    // The legit frame IS now recorded, so its own replay is rejected.
    assert_eq!(
        receiver.unprotect(0, Kid(7), &legit),
        Err(ProtectError::Replay)
    );
}

/// DEFERRED.md #102: `prune_unkeyed` drops exactly the send counters and replay
/// windows of `(epoch, kid)` pairs the provider no longer keys, and keeps the rest
/// (with their counters intact, so a kept pair never restarts at CTR 0).
#[test]
fn prune_unkeyed_drops_only_pairs_without_a_base_key() {
    let mut keys = InMemoryBaseKeys::new();
    keys.insert(1, Kid(7), vec![1u8; 16]);
    keys.insert(2, Kid(7), vec![2u8; 16]);
    let mut protector = SframeProtector::new(CipherSuite::Aes128GcmSha256Tag128, keys);
    for epoch in [1u64, 2] {
        let ct = protector.seal(epoch, 7, b"x").expect("seal");
        protector.open(epoch, 7, &ct).expect("open");
    }
    assert_eq!(protector.tracked_pairs(), (2, 2));
    assert_eq!(protector.prune_unkeyed(), 0, "every pair is still keyed");

    // Re-provision only epoch 2 (epoch 1's key is gone).
    let mut only_two = InMemoryBaseKeys::new();
    only_two.insert(2, Kid(7), vec![2u8; 16]);
    *protector.provider_mut() = only_two;
    assert_eq!(protector.prune_unkeyed(), 2, "epoch 1's counter and window");
    assert_eq!(protector.tracked_pairs(), (1, 1));
    assert_eq!(
        protector.current_ctr(2, Kid(7)),
        1,
        "epoch 2's counter kept"
    );
    assert!(protector.seal(1, 7, b"y").is_err(), "epoch 1 cannot seal");
}
