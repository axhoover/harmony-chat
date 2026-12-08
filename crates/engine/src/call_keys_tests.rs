//! In-crate unit tests for the engine-side SFrame call-key wiring (milestone
//! "engine-side call-key wiring; no frames yet").
//!
//! These live here rather than in `tests/engine.rs` because the dormant
//! [`Engine::call_keys`] read surface is `pub(crate)` — an external integration
//! crate cannot name it. They are DETERMINISTIC + OFFLINE: real OpenMLS material is
//! random per run, but every assertion is on a deterministic OUTCOME (leaf indices,
//! group size, KID values, base_key LENGTH, round-trip success/failure), exactly as
//! the handoff requires.

use harmony_core_types::{DeviceId, IdentityId, SpaceId};
use harmony_identity::Keystore;
use harmony_media_keys::mls_kid;
use harmony_media_sframe::{BaseKeyProvider, CipherSuite, FrameProtector, Kid};
use harmony_store::MemoryStore;

use crate::{Engine, EngineConfig, EngineStep, KeyExchange};

// === Harness ===

/// One in-memory engine plus its identity. The keystore tempdir is dropped at once:
/// after `create` the unlocked keystore is fully in-memory (see `tests/engine.rs`).
struct Node {
    engine: Engine<MemoryStore>,
    id: IdentityId,
    /// This node's device: the media plane's (and the call keys') peer id.
    dev: DeviceId,
}

fn node_with(name: &str, config: EngineConfig) -> Node {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keystore.json");
    let keystore = Keystore::create(&path, name, "correct horse").expect("create keystore");
    let id = keystore.identity();
    let dev = keystore.device_id();
    let engine = Engine::new(
        keystore,
        MemoryStore::new(),
        config,
        crate::test_relay_instance(),
    )
    .expect("engine::new");
    Node { engine, id, dev }
}

fn node(name: &str) -> Node {
    node_with(name, config())
}

fn space() -> SpaceId {
    SpaceId::from_label("call")
}

/// Small settle window so a single `tick` past the issue time finalizes; the passive
/// foreign-commit settle window (HIGH-1) is likewise tiny so a `tick` just past a live
/// commit delivery applies it. Call-key fields keep their documented defaults.
fn config() -> EngineConfig {
    EngineConfig {
        settle_window_ms: 1_000,
        passive_settle_window_ms: 1,
        ttl_ms: 60_000,
        relay_enabled: true,
        ..EngineConfig::default()
    }
}

fn first_key_package(step: &EngineStep) -> Vec<u8> {
    step.key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            KeyExchange::Welcome { .. } => None,
        })
        .expect("a published key package")
}

fn first_welcome(step: &EngineStep) -> Vec<u8> {
    step.key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            KeyExchange::KeyPackage { .. } => None,
        })
        .expect("a released welcome")
}

/// Route every [`crate::Outbound`] in `step` into `to`'s `handle_inbound`.
fn deliver_all(step: &EngineStep, to: &mut Node, from: &IdentityId, now_ms: u64) {
    for out in step.outbound() {
        to.engine
            .handle_inbound(&out.space, from, &out.frame, now_ms)
            .expect("handle_inbound");
    }
}

/// A founds `ch`, B publishes a key package, A adds B and ticks to finalize, B joins
/// from the released welcome. Leaves A and B active at epoch 1, lock-step.
fn found_and_add(a: &mut Node, b: &mut Node, ch: &SpaceId, now: u64) {
    a.engine.create_space(ch, "test").expect("create");
    let published = b.engine.publish_key_package(ch).expect("publish kp");
    let kp = first_key_package(&published);
    a.engine.add_member(ch, &kp, now).expect("add b");
    let finalized = a.engine.tick(now + 5_000).expect("tick");
    let welcome = first_welcome(&finalized);
    b.engine
        .join_from_welcome(ch, &welcome, now + 5_000)
        .expect("b joins");
}

/// Self-update `node` on `ch` and tick past the settle window so it finalizes,
/// advancing the epoch by one (a sole member converges uncontested).
fn advance_epoch(node: &mut Node, ch: &SpaceId, now: u64) {
    node.engine.self_update(ch, now).expect("self_update");
    node.engine.tick(now + 5_000).expect("tick finalize");
}

// === 1. Initial epoch (sole member) ===

#[test]
fn initial_epoch_holds_base_key_and_local_kid() {
    let ch = space();
    let mut a = node("alice");
    a.engine.create_space(&ch, "test").expect("create");

    let epoch = a.engine.epoch(&ch).expect("active");
    assert_eq!(
        epoch, 0,
        "a freshly-founded sole-member channel is at epoch 0"
    );

    let (prot, local_kid, peers) = a.engine.call_keys(&ch).expect("call keys");
    // The provider holds a base_key of the suite's Nk length for the current epoch.
    let base = prot
        .provider()
        .base_key(epoch, local_kid)
        .expect("base_key for current epoch");
    assert_eq!(base.len(), EngineConfig::default().call_cipher_suite.nk());
    // local_kid == mls_kid(leaf 0, epoch, ctx 0, group_size 1, E=8).
    assert_eq!(local_kid, mls_kid(0, epoch, 0, 1, 8).unwrap());
    // The roster (just us) is mapped, and our self-entry equals our local kid.
    assert_eq!(peers.get(&a.dev).copied(), Some(local_kid));
    assert_eq!(peers.len(), 1);
}

// === 2. Own commit (self_update) advances the epoch and re-keys ===

#[test]
fn own_commit_advances_epoch_and_rekeys() {
    let ch = space();
    let mut a = node("alice");
    a.engine.create_space(&ch, "test").expect("create");

    let epoch0 = a.engine.epoch(&ch).unwrap();
    let local_kid_0 = a.engine.call_keys(&ch).unwrap().1;

    advance_epoch(&mut a, &ch, 1_000);

    let epoch1 = a.engine.epoch(&ch).unwrap();
    assert_eq!(epoch1, epoch0 + 1, "self_update advanced the epoch");

    let (prot, local_kid_1, _) = a.engine.call_keys(&ch).unwrap();
    assert!(
        prot.provider().base_key(epoch1, local_kid_1).is_some(),
        "the new epoch gained a base_key"
    );
    assert!(
        prot.provider().base_key(epoch0, local_kid_0).is_some(),
        "the prior epoch is retained within the window"
    );
    assert_ne!(
        local_kid_0, local_kid_1,
        "local_kid's epoch field updated with the new epoch"
    );
    assert_eq!(local_kid_1, mls_kid(0, epoch1, 0, 1, 8).unwrap());
}

// === 3. Membership add -> 2 members; the binding invariant ===

#[test]
fn membership_add_maps_peer_kids_with_binding_invariant() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    assert_eq!(a.engine.members(&ch).len(), 2, "group size is 2");

    let (_, a_local, a_peers) = a.engine.call_keys(&ch).unwrap();
    let (_, b_local, b_peers) = b.engine.call_keys(&ch).unwrap();

    // Both rosters carry both members (including self).
    assert_eq!(a_peers.len(), 2);
    assert_eq!(b_peers.len(), 2);

    // BINDING INVARIANT: A's expected KID for B == B's own local KID, and vice versa.
    assert_eq!(a_peers.get(&b.dev).copied(), Some(b_local));
    assert_eq!(b_peers.get(&a.dev).copied(), Some(a_local));
}

// === 4. Foreign commit convergence: same epoch, byte-identical base_key ===

#[test]
fn foreign_commit_converges_to_identical_base_key() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A commits; B (passive) buffers it, then applies it on the settle tick; A
    // finalizes its own.
    let a_commit = a.engine.self_update(&ch, 2_000).expect("a self-update");
    deliver_all(&a_commit, &mut b, &a.id, 2_100);
    b.engine.tick(2_200).expect("b settle"); // passive: apply the buffered commit
    a.engine.tick(8_000).expect("a finalize");

    assert_eq!(a.engine.epoch(&ch), Some(2));
    assert_eq!(b.engine.epoch(&ch), Some(2));

    let (a_prot, a_local, _) = a.engine.call_keys(&ch).unwrap();
    let (b_prot, _, _) = b.engine.call_keys(&ch).unwrap();
    // The exporter is deterministic per group+epoch: both hold the SAME base_key.
    let a_base = a_prot
        .provider()
        .base_key(2, a_local)
        .expect("a base_key @2");
    let b_base = b_prot
        .provider()
        .base_key(2, a_local)
        .expect("b base_key @2");
    assert_eq!(a_base, b_base, "shared epoch -> byte-identical base_key");
}

// === 5. Cross-member round-trip (the binding's real test) ===

#[test]
fn cross_member_round_trip_both_directions() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    let epoch = a.engine.epoch(&ch).unwrap();

    // B protects with its own local kid; A unprotects with A.peer_kids[B].
    let ct_b = {
        let (b_prot, b_local, _) = b.engine.call_keys(&ch).unwrap();
        b_prot.protect(epoch, b_local, b"voice from bob").unwrap()
    };
    let pt_b = {
        let (a_prot, _, a_peers) = a.engine.call_keys(&ch).unwrap();
        let expected_b = a_peers.get(&b.dev).copied().expect("a knows b's kid");
        a_prot.unprotect(epoch, expected_b, &ct_b).unwrap()
    };
    assert_eq!(pt_b, b"voice from bob");

    // And the reverse: A protects, B unprotects with B.peer_kids[A].
    let ct_a = {
        let (a_prot, a_local, _) = a.engine.call_keys(&ch).unwrap();
        a_prot.protect(epoch, a_local, b"voice from alice").unwrap()
    };
    let pt_a = {
        let (b_prot, _, b_peers) = b.engine.call_keys(&ch).unwrap();
        let expected_a = b_peers.get(&a.dev).copied().expect("b knows a's kid");
        b_prot.unprotect(epoch, expected_a, &ct_a).unwrap()
    };
    assert_eq!(pt_a, b"voice from alice");
}

// === 6. Binding rejection ===

#[test]
fn binding_rejects_wrong_sender_kid() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    let epoch = a.engine.epoch(&ch).unwrap();

    let ct_b = {
        let (b_prot, b_local, _) = b.engine.call_keys(&ch).unwrap();
        b_prot.protect(epoch, b_local, b"voice from bob").unwrap()
    };

    let (a_prot, a_local, _) = a.engine.call_keys(&ch).unwrap();
    // Opening B's frame while expecting A's OWN kid is a binding violation (the
    // header KID is B's): typed rejection, never a panic.
    assert!(
        a_prot.unprotect(epoch, a_local, &ct_b).is_err(),
        "the sender<->KID binding must reject a mismatched KID"
    );
    // A stale-epoch sender_kid (correct sender, wrong epoch field) is also rejected.
    let stale = mls_kid(1, epoch.wrapping_add(1), 0, 2, 8).unwrap();
    assert!(a_prot.unprotect(epoch, stale, &ct_b).is_err());
}

// === 7. Window eviction -> evicted epoch decrypts to MissingBaseKey ===

#[test]
fn window_eviction_drops_old_epoch_base_keys() {
    let ch = space();
    // A small reorder window (E=2 => window of 4 epochs) so a few self-updates evict.
    let mut a = node_with(
        "alice",
        EngineConfig {
            call_epoch_bits: 2,
            ..config()
        },
    );
    a.engine.create_space(&ch, "test").expect("create");

    let epoch0 = a.engine.epoch(&ch).unwrap(); // 0
                                               // Protect a frame at epoch 0 while its base_key is still cached.
    let (kid0, ct0) = {
        let (prot, kid0, _) = a.engine.call_keys(&ch).unwrap();
        (
            kid0,
            prot.protect(epoch0, kid0, b"frame at epoch 0").unwrap(),
        )
    };

    // Advance past the window: epochs 1..=4. Inserting epoch 4 (low bits == epoch 0's)
    // evicts epoch 0 by the §5.2 rollover rule, and the count cap (4) holds.
    for i in 0..4 {
        advance_epoch(&mut a, &ch, 1_000 + i * 10_000);
    }
    assert_eq!(a.engine.epoch(&ch), Some(4));

    let (prot, _, _) = a.engine.call_keys(&ch).unwrap();
    assert!(
        prot.provider().base_key(epoch0, kid0).is_none(),
        "epoch 0's base_key was evicted from the window"
    );
    // A call_keys-driven decrypt of the evicted-epoch frame fails (MissingBaseKey),
    // never panics.
    assert!(
        prot.unprotect(epoch0, kid0, &ct0).is_err(),
        "decrypting an evicted-epoch frame yields a typed error"
    );
}

// === 8. ChannelLeft drops call-key state ===

#[test]
fn leaving_a_space_drops_call_keys() {
    let ch = space();
    let mut a = node("alice");
    a.engine.create_space(&ch, "test").expect("create");
    assert!(a.engine.call_keys(&ch).is_some());

    a.engine.leave_space(&ch).expect("leave");
    assert!(
        a.engine.call_keys(&ch).is_none(),
        "no call-key state survives leaving the channel"
    );
}

// === 9. Suite length: GCM-128 exports 16, CTR-HMAC exports 48 ===

#[test]
fn export_length_matches_the_configured_suite() {
    let ch = space();

    // The recording `FakeExporter` is private to `harmony-media-keys`, so we assert
    // on the OUTCOME: the cached base_key length equals the suite's Nk — which is
    // exactly the length the engine requested from the exporter.
    let mut gcm = node_with(
        "gcm",
        EngineConfig {
            call_cipher_suite: CipherSuite::Aes128GcmSha256Tag128,
            ..config()
        },
    );
    gcm.engine.create_space(&ch, "test").expect("create");
    {
        let (prot, kid, _) = gcm.engine.call_keys(&ch).unwrap();
        let base = prot.provider().base_key(0, kid).unwrap();
        assert_eq!(base.len(), 16, "GCM-128 base_key is Nk = 16");
    }

    let mut gcm256 = node_with("gcm256", config());
    gcm256.engine.create_space(&ch, "test").expect("create");
    {
        let (prot, kid, _) = gcm256.engine.call_keys(&ch).unwrap();
        let base = prot.provider().base_key(0, kid).unwrap();
        assert_eq!(
            base.len(),
            32,
            "the default suite is AES-256-GCM: base_key is Nk = 32"
        );
    }

    let mut ctr = node_with(
        "ctr",
        EngineConfig {
            call_cipher_suite: CipherSuite::Aes128CtrHmacSha256Tag80,
            ..config()
        },
    );
    ctr.engine.create_space(&ch, "test").expect("create");
    {
        let (prot, kid, _) = ctr.engine.call_keys(&ch).unwrap();
        let base = prot.provider().base_key(0, kid).unwrap();
        assert_eq!(base.len(), 48, "CTR-HMAC base_key is Nk = Nka + Nh = 48");
    }
}

// === 10. Boundary: the new public surface names no OpenMLS type ===

#[test]
fn new_public_surface_uses_no_openmls_types() {
    // Compile-level guard. The only NEW public surface is `EngineConfig`'s two call
    // fields, set via the re-exported `CallCipherSuite` (a media-sframe public type,
    // NOT an OpenMLS type). That this in-crate test can call the dormant `call_keys`
    // accessor while `tests/engine.rs` cannot is itself the proof it stays off the
    // public surface (it is `pub(crate)`).
    let cfg = EngineConfig {
        call_cipher_suite: crate::CallCipherSuite::Aes256GcmSha512Tag128,
        call_epoch_bits: 4,
        ..EngineConfig::default()
    };
    assert_eq!(cfg.call_epoch_bits, 4);
    assert_eq!(cfg.call_cipher_suite, CipherSuite::Aes256GcmSha512Tag128);
}

// === 11. Determinism: KID layout is identical across independent runs ===

#[test]
fn kid_layout_is_deterministic_across_runs() {
    fn run() -> (Kid, Kid, usize) {
        let mut a = node("alice");
        let mut b = node("bob");
        let ch = space();
        found_and_add(&mut a, &mut b, &ch, 1_000);
        let (prot, a_local, a_peers) = a.engine.call_keys(&ch).unwrap();
        let b_kid = a_peers.get(&b.dev).copied().unwrap();
        let base_len = prot.provider().base_key(1, a_local).unwrap().len();
        (a_local, b_kid, base_len)
    }

    let first = run();
    for _ in 0..3 {
        // KIDs are pure functions of (leaf, epoch, size, E), and the GCM-128 base_key
        // length is fixed — all deterministic even though the key BYTES are random.
        assert_eq!(run(), first);
    }
    // Sanity: leaf 0 / leaf 1 at epoch 1, group size 2, E=8.
    assert_eq!(first.0, mls_kid(0, 1, 0, 2, 8).unwrap());
    assert_eq!(first.1, mls_kid(1, 1, 0, 2, 8).unwrap());
}
