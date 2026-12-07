#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

fn key(fill: u8) -> SigningKey {
    SigningKey::from_seed(&[fill; SEED_LEN])
}

#[test]
fn sign_then_verify_round_trips_with_exact_lengths() {
    let k = key(1);
    let sig = k.sign(b"hello").unwrap();
    assert_eq!(sig.len(), SIGNATURE_LEN);
    assert_eq!(k.public().as_bytes().len(), SIGNATURE_KEY_LEN);
    verify(k.public(), b"hello", &sig).unwrap();
    verify_raw(k.public().as_bytes(), b"hello", &sig).unwrap();
    // Empty and large messages too.
    verify(k.public(), b"", &k.sign(b"").unwrap()).unwrap();
    let big = vec![0xabu8; 100_000];
    verify(k.public(), &big, &k.sign(&big).unwrap()).unwrap();
}

#[test]
fn signing_is_deterministic_and_keys_are_seed_functions() {
    // The account log depends on this: the recovery seed must rebuild it exactly.
    let a = key(2);
    let b = SigningKey::from_seed(&[2; SEED_LEN]);
    assert_eq!(a.public(), b.public());
    assert_eq!(a.sign(b"m").unwrap(), b.sign(b"m").unwrap());
    assert_eq!(a.seed(), &[2; SEED_LEN]);
    assert_ne!(key(3).public(), a.public());
    // Both halves change with the seed (independent derivations).
    let (ea, ma) = a.public().as_bytes().split_at(ED25519_PUBLIC_KEY_LEN);
    let c = key(3);
    let (ec, mc) = c.public().as_bytes().split_at(ED25519_PUBLIC_KEY_LEN);
    assert_ne!(ea, ec);
    assert_ne!(ma, mc);
}

#[test]
fn wrong_message_or_key_fails() {
    let k = key(4);
    let sig = k.sign(b"message").unwrap();
    assert_eq!(
        verify(k.public(), b"messagf", &sig),
        Err(SigError::BadSignature)
    );
    assert_eq!(
        verify(key(5).public(), b"message", &sig),
        Err(SigError::BadSignature)
    );
}

#[test]
fn each_component_is_load_bearing() {
    // Corrupting EITHER half alone must fail: AND-composition, not OR.
    let k = key(6);
    let sig = k.sign(b"m").unwrap();
    for idx in [
        0,
        ED25519_SIGNATURE_LEN - 1,
        ED25519_SIGNATURE_LEN,
        SIGNATURE_LEN - 1,
    ] {
        let mut bad = sig.clone();
        bad[idx] ^= 0x01;
        assert_eq!(
            verify(k.public(), b"m", &bad),
            Err(SigError::BadSignature),
            "flipping byte {idx} must break the signature"
        );
    }
}

#[test]
fn mixing_components_across_keys_fails() {
    // Pair k1's Ed25519 half with k2's ML-DSA half (in both the key and the
    // signature): each half is valid for its own key, but the pair is not one
    // key's signature, and a key spliced from two keys verifies nothing either
    // of them signed in full.
    let (k1, k2) = (key(7), key(8));
    let (s1, s2) = (k1.sign(b"m").unwrap(), k2.sign(b"m").unwrap());
    let mut spliced_key = k1.public().as_bytes()[..ED25519_PUBLIC_KEY_LEN].to_vec();
    spliced_key.extend_from_slice(&k2.public().as_bytes()[ED25519_PUBLIC_KEY_LEN..]);
    let mut spliced_sig = s1[..ED25519_SIGNATURE_LEN].to_vec();
    spliced_sig.extend_from_slice(&s2[ED25519_SIGNATURE_LEN..]);
    // The spliced pair is consistent with the spliced key (both halves are
    // genuine), which is fine: it names neither k1 nor k2.
    assert!(verify_raw(&spliced_key, b"m", &spliced_sig).is_ok());
    // But it is not k1's or k2's signature.
    assert!(verify(k1.public(), b"m", &spliced_sig).is_err());
    assert!(verify(k2.public(), b"m", &spliced_sig).is_err());
}

#[test]
fn a_stripped_component_is_not_a_plain_signature_on_the_message() {
    // Non-separability: each half signs `HYBRID_LABEL ‖ 0 ‖ M`, so neither is a
    // valid stand-alone signature over `M` itself.
    let k = key(9);
    let sig = k.sign(b"m").unwrap();
    let ed_vk = ed25519_dalek::VerifyingKey::from_bytes(
        k.public().as_bytes()[..ED25519_PUBLIC_KEY_LEN]
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let ed_sig = ed25519_dalek::Signature::from_slice(&sig[..ED25519_SIGNATURE_LEN]).unwrap();
    assert!(ed_vk.verify_strict(b"m", &ed_sig).is_err());
    assert!(ed_vk.verify_strict(&labeled(b"m"), &ed_sig).is_ok());

    let ml_pk: &EncodedVerifyingKey<MlDsa44> = k.public().as_bytes()[ED25519_PUBLIC_KEY_LEN..]
        .try_into()
        .unwrap();
    let ml_vk = ml_dsa::VerifyingKey::<MlDsa44>::decode(ml_pk);
    let ml_enc: &EncodedSignature<MlDsa44> = sig[ED25519_SIGNATURE_LEN..].try_into().unwrap();
    let ml_sig = ml_dsa::Signature::<MlDsa44>::decode(ml_enc).unwrap();
    assert!(!ml_vk.verify_with_context(b"m", &[], &ml_sig));
    assert!(!ml_vk.verify_with_context(&labeled(b"m"), &[], &ml_sig));
    assert!(ml_vk.verify_with_context(&labeled(b"m"), HYBRID_LABEL, &ml_sig));
}

#[test]
fn malformed_inputs_are_typed_errors_not_panics() {
    let k = key(10);
    let sig = k.sign(b"m").unwrap();
    assert_eq!(
        verify(k.public(), b"m", &sig[1..]),
        Err(SigError::BadSignature)
    );
    assert_eq!(verify(k.public(), b"m", &[]), Err(SigError::BadSignature));
    let mut long = sig.clone();
    long.push(0);
    assert_eq!(verify(k.public(), b"m", &long), Err(SigError::BadSignature));
    assert_eq!(
        verify_raw(&k.public().as_bytes()[1..], b"m", &sig),
        Err(SigError::BadKey)
    );
    // A key whose Ed25519 half is not a curve point.
    let mut not_a_point = k.public().as_bytes().to_vec();
    not_a_point[..ED25519_PUBLIC_KEY_LEN].copy_from_slice(&[0xff; ED25519_PUBLIC_KEY_LEN]);
    assert!(verify_raw(&not_a_point, b"m", &sig).is_err());
    // All-zero signature of the right length.
    assert!(verify(k.public(), b"m", &[0u8; SIGNATURE_LEN]).is_err());
}

#[test]
fn debug_does_not_print_secrets() {
    let k = key(11);
    let shown = format!("{k:?}");
    assert!(shown.starts_with("SigningKey"));
    assert!(!shown.contains("seed"));
}

/// Golden vector: pins the key derivation, the labels and the encoding. If this
/// changes, every account id, certificate and stored key changes with it: that
/// is a wire break and needs a PROTOCOL_VERSION bump.
#[test]
fn golden_vector() {
    let k = key(0x42);
    let pk_hash = blake3::hash(k.public().as_bytes());
    let sig_hash = blake3::hash(&k.sign(b"harmony golden vector").unwrap());
    assert_eq!(pk_hash.to_hex().as_str(), GOLDEN_PK);
    assert_eq!(sig_hash.to_hex().as_str(), GOLDEN_SIG);
}

const GOLDEN_PK: &str = "7dbf3269f87ac2daae72ae8067db5655f4caa2bbe1cbfac8e55347197494175d";
const GOLDEN_SIG: &str = "5667414040015d83e58e0d023047554bb24c7a01ede83c2ad450aba55ef36910";
