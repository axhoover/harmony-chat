//! Deterministic, fully-offline acceptance tests for the MLS→SFrame key bridge.
//!
//! Tests 1–8 + 10 are pure/deterministic (no MLS, no randomness). Test 9 is the
//! real-OpenMLS integration: it mints random Ed25519 signers, so its KEY BYTES vary
//! per run, but every assertion is on a deterministic OUTCOME (round-trip success,
//! leaf-index-derived KIDs, and that both members derive the SAME base_key). No
//! sockets, no clock anywhere.
//!
//! The panic-family lints are relaxed here (test code asserts and unwraps freely).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use zeroize::Zeroizing;

use crate::error::MediaKeysError;
use crate::exporter::test_fake::FakeExporter;
use crate::{
    decode_kid, derive_base_key, encode_kid, mls_kid, s_bits_for, BaseKeyProvider, CipherSuite,
    FrameProtector, Kid, MlsBaseKeyProvider, SframeProtector, SFRAME_BASE_KEY_LABEL,
};

const GCM_128: CipherSuite = CipherSuite::Aes128GcmSha256Tag128; // nk = 16
const CTR_HMAC_80: CipherSuite = CipherSuite::Aes128CtrHmacSha256Tag80; // nk = 48

// --- Test 1: RFC 9605 §5.2 KID golden vectors (Figure 9), E=4, S=6 ---

#[test]
fn kid_golden_vectors_encode_and_round_trip() {
    let (s_bits, e_bits) = (6u32, 4u32);
    // (context, sender_index, epoch, expected_kid)
    let cases: [(u64, u32, u64, u64); 9] = [
        (0, 3, 14, 0x3e),
        (0, 7, 14, 0x7e),
        (0, 20, 14, 0x14e),
        (0, 3, 15, 0x3f),
        (0, 5, 15, 0x5f),
        (2, 2, 16, 0x820),
        (3, 2, 16, 0xc20),
        (0, 33, 17, 0x211),
        (0, 51, 17, 0x331),
    ];

    for (context, sender_index, epoch, expected) in cases {
        let kid = encode_kid(context, sender_index, epoch, s_bits, e_bits).unwrap();
        assert_eq!(
            kid, expected,
            "encode_kid(ctx={context}, idx={sender_index}, ep={epoch}) = {kid:#x}, want {expected:#x}"
        );

        // decode recovers (context, sender_index, epoch_low = epoch mod 2^E).
        let (d_ctx, d_idx, d_low) = decode_kid(kid, s_bits, e_bits);
        assert_eq!(d_ctx, context);
        assert_eq!(d_idx, sender_index);
        assert_eq!(d_low, epoch % (1 << e_bits));
    }
}

// --- Test 2: s_bits_for ---

#[test]
fn s_bits_for_smallest_width_and_bad_group_size() {
    assert_eq!(s_bits_for(1).unwrap(), 0);
    assert_eq!(s_bits_for(2).unwrap(), 1);
    assert_eq!(s_bits_for(3).unwrap(), 2);
    assert_eq!(s_bits_for(4).unwrap(), 2);
    assert_eq!(s_bits_for(64).unwrap(), 6);
    assert_eq!(s_bits_for(65).unwrap(), 7);
    assert!(matches!(s_bits_for(0), Err(MediaKeysError::BadGroupSize)));
}

// --- Test 3: KidFieldOverflow (no silent truncation, no panic) ---

#[test]
fn encode_kid_rejects_overflowing_fields() {
    // sender_index 4 does not fit in S=2 bits (max index 3).
    assert!(matches!(
        encode_kid(0, 4, 0, 2, 4),
        Err(MediaKeysError::KidFieldOverflow)
    ));
    // The boundary value (3) DOES fit.
    assert!(encode_kid(0, 3, 0, 2, 4).is_ok());

    // context that does not fit in the remaining 64 - S - E = 54 bits.
    let too_big_context = 1u64 << 54;
    assert!(matches!(
        encode_kid(too_big_context, 0, 0, 6, 4),
        Err(MediaKeysError::KidFieldOverflow)
    ));
    // One below the boundary fits.
    assert!(encode_kid(too_big_context - 1, 0, 0, 6, 4).is_ok());

    // Field widths that exceed 64 bits are also rejected (no shift panic).
    assert!(matches!(
        encode_kid(0, 0, 0, 60, 8),
        Err(MediaKeysError::KidFieldOverflow)
    ));
}

// --- Test 4: derive_base_key calls the exporter with the §5.2 inputs ---

#[test]
fn derive_base_key_uses_sframe_label_empty_context_and_nk() {
    for suite in [GCM_128, CTR_HMAC_80] {
        let bytes = vec![0xAB; suite.nk()];
        let fake = FakeExporter::new(bytes.clone());

        let key = derive_base_key(&fake, suite).unwrap();
        assert_eq!(
            key.as_slice(),
            bytes.as_slice(),
            "returns exactly the fake bytes"
        );
        assert_eq!(key.len(), suite.nk(), "length is the suite's Nk");

        let calls = fake.calls();
        assert_eq!(calls.len(), 1, "derive_base_key exports exactly once");
        assert_eq!(calls[0].label.as_slice(), SFRAME_BASE_KEY_LABEL);
        assert_eq!(calls[0].label.as_slice(), b"SFrame 1.0 Base Key");
        assert!(calls[0].context.is_empty(), "context is empty");
        assert_eq!(calls[0].length, suite.nk());
    }
    // Spell out the two concrete Nk values the handoff calls out.
    assert_eq!(GCM_128.nk(), 16);
    assert_eq!(CTR_HMAC_80.nk(), 48);
}

// --- Test 5: insert_epoch nonce-safety guard ---

#[test]
fn insert_epoch_refuses_to_redefine_an_epoch() {
    let mut provider = MlsBaseKeyProvider::new(GCM_128, 4);
    let key1 = Zeroizing::new(vec![1u8; 16]);

    provider.insert_epoch(5, key1.clone()).unwrap();
    // Identical re-insert is a no-op Ok.
    provider.insert_epoch(5, key1.clone()).unwrap();
    assert_eq!(provider.cached_epochs(), 1);

    // Different bytes for the same epoch -> EpochKeyConflict, map unchanged.
    let key2 = Zeroizing::new(vec![2u8; 16]);
    assert!(matches!(
        provider.insert_epoch(5, key2),
        Err(MediaKeysError::EpochKeyConflict)
    ));
    assert_eq!(provider.cached_epochs(), 1);
    assert_eq!(provider.base_key(5, Kid(0)), Some(key1.as_slice()));
}

// --- Test 6: §5.2 reorder-window eviction ---

#[test]
fn window_eviction_keeps_newest_and_drops_rollover() {
    let mut provider = MlsBaseKeyProvider::new(GCM_128, 2); // window = 4
    for epoch in 0u64..6 {
        let key = Zeroizing::new(vec![epoch as u8; 16]);
        provider.insert_epoch(epoch, key).unwrap();
    }

    // Only the newest 4 epochs (2,3,4,5) remain.
    assert_eq!(provider.cached_epochs(), 4);
    assert!(provider.base_key(0, Kid(0)).is_none(), "epoch 0 evicted");
    assert!(provider.base_key(1, Kid(0)).is_none(), "epoch 1 evicted");
    for epoch in 2u64..6 {
        assert_eq!(
            provider.base_key(epoch, Kid(0)),
            Some([epoch as u8; 16].as_slice()),
            "epoch {epoch} retained"
        );
    }

    // Re-confirm the rollover rule in isolation: inserting an epoch that shares the
    // low-E bits of a cached one (6 -> low 2, like epoch 2) evicts that older one.
    provider
        .insert_epoch(6, Zeroizing::new(vec![6u8; 16]))
        .unwrap();
    assert!(
        provider.base_key(2, Kid(0)).is_none(),
        "epoch 2 rolled over by epoch 6"
    );
    assert_eq!(provider.base_key(6, Kid(0)), Some([6u8; 16].as_slice()));
}

// --- Test 7: base_key hit/miss ---

#[test]
fn base_key_returns_cached_bytes_or_none() {
    let mut provider = MlsBaseKeyProvider::new(GCM_128, 4);
    let key = Zeroizing::new(vec![9u8; 16]);
    provider.insert_epoch(42, key.clone()).unwrap();

    assert_eq!(provider.base_key(42, Kid(123)), Some(key.as_slice()));
    assert!(provider.base_key(43, Kid(123)).is_none());
}

// --- Test 8: end-to-end with REAL media-sframe, two synthetic senders, no MLS ---

#[test]
fn drives_real_sframe_protector_for_two_senders_with_binding() {
    let suite = GCM_128;
    let e_bits = 4u32;
    let group_size = 8u32; // S = 3
    let epoch = 7u64;

    // Derive one base_key (via the fake exporter) and cache it for the epoch.
    let fake = FakeExporter::new(vec![0x5a; suite.nk()]);
    let base = derive_base_key(&fake, suite).unwrap();
    let mut provider = MlsBaseKeyProvider::new(suite, e_bits);
    provider.insert_epoch(epoch, base).unwrap();

    // Two senders share the epoch's base_key but get distinct KIDs -> distinct
    // sframe_keys inside the protector.
    let kid_a = mls_kid(2, epoch, 0, group_size, e_bits).unwrap();
    let kid_b = mls_kid(5, epoch, 0, group_size, e_bits).unwrap();
    assert_ne!(kid_a, kid_b);

    let protector = SframeProtector::new(suite, provider);

    // Each sender round-trips its own frame.
    let ct_a = protector.protect(epoch, kid_a, b"voice from a").unwrap();
    assert_eq!(
        protector.unprotect(epoch, kid_a, &ct_a).unwrap(),
        b"voice from a"
    );

    let ct_b = protector.protect(epoch, kid_b, b"voice from b").unwrap();
    assert_eq!(
        protector.unprotect(epoch, kid_b, &ct_b).unwrap(),
        b"voice from b"
    );

    // Binding: opening A's ciphertext while EXPECTING sender B's KID is rejected
    // (the header KID != the authenticated sender's expected KID).
    assert!(
        protector.unprotect(epoch, kid_b, &ct_a).is_err(),
        "sender↔KID binding must reject a mismatched KID"
    );

    // A frame at an epoch with no cached base_key has no key -> error, not panic.
    assert!(protector.protect(epoch + 1, kid_a, b"no key").is_err());
}

// --- Test 9: integration with REAL OpenMLS (random signers; deterministic outcome) ---

#[test]
fn real_openmls_exporter_drives_the_protector() {
    use harmony_account::harmony_sig::SigningKey;
    use harmony_core_types::ChannelId;
    use harmony_crypto::{signer_from_device, ChannelGroup, DeviceSigner, PendingMember};
    use rand_core::RngCore;

    use crate::MlsEpochExporter;

    fn random_seed() -> [u8; 32] {
        let mut seed = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut seed);
        seed
    }

    fn signer() -> DeviceSigner {
        signer_from_device(&random_seed())
    }

    // Each member is the one device of its own account: the leaf carries a
    // device credential certifying the signer's key.
    fn device_of(signer: &DeviceSigner) -> harmony_account::DeviceCredential {
        let root = SigningKey::from_seed(&random_seed());
        let log = harmony_account::AccountLog::create(&root, [0u8; 32]).expect("account");
        let key = signer.public().clone();
        let cert = harmony_account::DeviceCert::issue(&log, &root, key, 0, "test").expect("cert");
        harmony_account::DeviceCredential { log, cert }
    }

    // Build a 2-member group: A creates the channel and adds B.
    let channel = ChannelId("call".to_string());
    let signer_a = signer();
    let signer_b = signer();
    let id_a = device_of(&signer_a);
    let id_b = device_of(&signer_b);

    let mut group_a = ChannelGroup::create(&channel, &signer_a, &id_a).expect("create");
    let pending_b = PendingMember::new(&channel);
    let kp_b = pending_b
        .publish_key_package(&signer_b, &id_b)
        .expect("publish key package");
    let (_commit, welcome) = group_a.add_member(&signer_a, &kp_b).expect("add b");
    group_a.merge_pending().expect("a merges the add");
    let group_b = pending_b.join_from_welcome(&welcome).expect("b joins");

    // Lock-step, and the membership accessors agree across the two views.
    let epoch = group_a.current_epoch();
    assert_eq!(epoch, group_b.current_epoch());
    assert_eq!(group_a.group_size(), 2);
    assert_eq!(group_a.own_leaf_index(), 0);
    let idx_b = group_a
        .leaf_index_of_device(&id_b.cert.body.device_key)
        .expect("b is a member");
    assert_eq!(idx_b, 1);
    assert_eq!(group_b.own_leaf_index(), idx_b);

    let suite = GCM_128;
    let e_bits = 4u32;

    // The exporter is consistent across members at the same epoch: both derive the
    // SAME base_key. This is the crux of the bridge.
    let base_a = derive_base_key(&MlsEpochExporter::new(&group_a), suite).expect("derive a");
    let base_b = derive_base_key(&MlsEpochExporter::new(&group_b), suite).expect("derive b");
    assert_eq!(
        base_a.as_slice(),
        base_b.as_slice(),
        "shared epoch -> shared base_key"
    );
    assert_eq!(base_a.len(), suite.nk());

    // Real leaf indices -> distinct KIDs.
    let group_size = group_a.group_size();
    let kid_a = mls_kid(group_a.own_leaf_index(), epoch, 0, group_size, e_bits).unwrap();
    let kid_b = mls_kid(idx_b, epoch, 0, group_size, e_bits).unwrap();
    assert_ne!(kid_a, kid_b);

    // Wire the derived base_key into a real protector and round-trip a frame.
    let mut provider = MlsBaseKeyProvider::new(suite, e_bits);
    provider.insert_epoch(epoch, base_a).expect("insert epoch");
    let protector = SframeProtector::new(suite, provider);

    let ct = protector
        .protect(epoch, kid_a, b"call frame from a")
        .unwrap();
    assert_eq!(
        protector.unprotect(epoch, kid_a, &ct).unwrap(),
        b"call frame from a"
    );
    // Binding holds with real KIDs too.
    assert!(protector.unprotect(epoch, kid_b, &ct).is_err());
}

// --- Test 10: determinism across repeated runs (tests 1–8) ---

#[test]
fn determinism_repeated_runs_are_identical() {
    let (s_bits, e_bits) = (6u32, 4u32);

    // KID encode is a pure function: identical inputs -> identical outputs, every run.
    let kid_once = encode_kid(2, 2, 16, s_bits, e_bits).unwrap();
    for _ in 0..16 {
        assert_eq!(encode_kid(2, 2, 16, s_bits, e_bits).unwrap(), kid_once);
    }

    // derive_base_key is a pure function of (exporter bytes, suite).
    let fake = FakeExporter::new(vec![0x42; GCM_128.nk()]);
    let first = derive_base_key(&fake, GCM_128).unwrap();
    for _ in 0..16 {
        assert_eq!(
            derive_base_key(&fake, GCM_128).unwrap().as_slice(),
            first.as_slice()
        );
    }

    // Window eviction is BTree-ordered, so the surviving epoch set is identical
    // across runs (no HashMap iteration order leaking in).
    let survivors = || {
        let mut p = MlsBaseKeyProvider::new(GCM_128, 2);
        for epoch in 0u64..6 {
            p.insert_epoch(epoch, Zeroizing::new(vec![epoch as u8; 16]))
                .unwrap();
        }
        (0u64..8)
            .filter(|&e| p.base_key(e, Kid(0)).is_some())
            .collect::<Vec<_>>()
    };
    assert_eq!(survivors(), vec![2, 3, 4, 5]);
    assert_eq!(survivors(), survivors());
}

// --- DEFERRED.md #102: bounded per-epoch protector state ---

/// An epoch the provider EVICTED can never be re-provisioned (its send counter may
/// already have been pruned, so re-keying it would restart CTR at 0): both the
/// window cap and the rollover rule raise the floor.
#[test]
fn evicted_epochs_cannot_be_reprovisioned() {
    let mut provider = MlsBaseKeyProvider::new(GCM_128, 2); // window = 4
    for epoch in 0u64..6 {
        provider
            .insert_epoch(epoch, Zeroizing::new(vec![epoch as u8; 16]))
            .unwrap();
    }
    // 0 and 1 were evicted by the cap.
    for epoch in [0u64, 1] {
        assert!(matches!(
            provider.insert_epoch(epoch, Zeroizing::new(vec![epoch as u8; 16])),
            Err(MediaKeysError::EpochEvicted)
        ));
    }
    // A cached epoch still accepts an identical re-insert, and a new one inserts.
    provider
        .insert_epoch(5, Zeroizing::new(vec![5u8; 16]))
        .unwrap();
    provider
        .insert_epoch(9, Zeroizing::new(vec![9u8; 16]))
        .unwrap();
    // 9 rolled over 5 (same low bits) and the cap evicted the rest below 6: every
    // epoch below the newest evicted one + 1 is now refused, cached or not.
    assert!(matches!(
        provider.insert_epoch(5, Zeroizing::new(vec![5u8; 16])),
        Err(MediaKeysError::EpochEvicted)
    ));
}

/// Over many epoch advances the protector's per-(epoch, kid) send counters and
/// replay windows stay bounded by the provider's window once pruned, an evicted
/// epoch can no longer seal (so its pruned counter never restarts at 0), and the
/// current epoch keeps working.
#[test]
fn protector_state_stays_bounded_across_many_epochs() {
    let e_bits = 2u32; // window = 4
    let mut protector = SframeProtector::new(GCM_128, MlsBaseKeyProvider::new(GCM_128, e_bits));
    let mut last_kid = Kid(0);
    for epoch in 0u64..40 {
        protector
            .provider_mut()
            .insert_epoch(epoch, Zeroizing::new(vec![epoch as u8; 16]))
            .unwrap();
        protector.prune_unkeyed();
        let kid = mls_kid(1, epoch, 0, 4, e_bits).unwrap();
        let ct = protector.protect(epoch, kid, b"frame").unwrap();
        assert_eq!(protector.unprotect(epoch, kid, &ct).unwrap(), b"frame");
        let (ctrs, windows) = protector.tracked_pairs();
        assert!(
            ctrs <= 4 && windows <= 4,
            "epoch {epoch}: {ctrs} / {windows}"
        );
        last_kid = kid;
    }
    let old_kid = mls_kid(1, 10, 0, 4, e_bits).unwrap();
    assert!(
        protector.protect(10, old_kid, b"stale").is_err(),
        "an evicted epoch cannot seal"
    );
    assert!(protector.protect(39, last_kid, b"current").is_ok());
}
