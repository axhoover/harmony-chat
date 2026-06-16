//! Integration tests for MILESTONE TWO: store-and-forward for offline peers.
//!
//! Deterministic and fully offline. Most tests drive the [`Relay`] buffer with
//! opaque dummy bytes via direct calls (no network, no crypto). The replay-order
//! test additionally wires REAL in-memory `harmony-crypto` groups to prove the
//! ordering invariant end-to-end (a commit must replay before the application
//! frames encrypted to the epoch it opens). The restart test uses a real on-disk
//! `harmony-store` to prove persisted catch-up marks survive a reopen.
//!
//! Milestone one (the commit-conflict resolver) lives in `tests/resolver.rs` and
//! is untouched.

use harmony_core_types::{ChannelId, IdentityId};
use harmony_relay::{BufferedFrame, Relay, RelayMsg, DEFAULT_TTL_MS};
use harmony_store::RedbStore;

fn channel() -> ChannelId {
    ChannelId("general".to_string())
}

/// A buffered-frame batch's seq numbers, in the order the batch carries them.
fn batch_seqs(msg: &RelayMsg) -> Vec<u64> {
    match msg {
        RelayMsg::CatchUpBatch { frames, .. } => frames.iter().map(|f| f.seq).collect(),
        other => panic!("expected a CatchUpBatch, got {other:?}"),
    }
}

/// Drive `client`'s pull against `server` for `channel` and apply the answer:
/// returns the missing frames' bytes in replay order.
fn catch_up(server: &Relay, client: &mut Relay, channel: &ChannelId) -> Vec<Vec<u8>> {
    let req = client.make_catch_up_request(channel);
    let batch = server.handle_request(&req).expect("serve catch-up");
    client.apply_batch(batch).expect("apply batch")
}

// 1. PER-CHANNEL MARKS: a peer caught up on channel X is still behind on channel
//    Y; catch-up on Y returns Y's missing frames only, X unaffected. Guards the
//    global-cursor bug (a single cursor would make Y's request skip Y's backlog
//    after catching up on X).
#[test]
fn marks_are_per_channel_not_global() {
    let x = ChannelId("x".to_string());
    let y = ChannelId("y".to_string());
    let a = IdentityId([1; 32]);

    let mut server = Relay::new();
    server.observe(&x, &a, 0, b"x1".to_vec()); // X seq 1
    server.observe(&x, &a, 0, b"x2".to_vec()); // X seq 2
    server.observe(&y, &a, 0, b"y1".to_vec()); // Y seq 1
    server.observe(&y, &a, 0, b"y2".to_vec()); // Y seq 2
    server.observe(&y, &a, 0, b"y3".to_vec()); // Y seq 3

    let mut client = Relay::new();

    // Catch up fully on X -> client's X mark advances to 2.
    let got_x = catch_up(&server, &mut client, &x);
    assert_eq!(got_x, vec![b"x1".to_vec(), b"x2".to_vec()]);

    // Now catch up on Y: must return ALL of Y (seq 1..3). If the cursor were
    // global it would carry X's mark (2) into Y and wrongly skip y1, y2.
    let got_y = catch_up(&server, &mut client, &y);
    assert_eq!(
        got_y,
        vec![b"y1".to_vec(), b"y2".to_vec(), b"y3".to_vec()],
        "Y's backlog must be independent of progress on X"
    );

    // X is unaffected: re-requesting X now yields nothing new (still at 2).
    let x_again = server
        .handle_request(&client.make_catch_up_request(&x))
        .expect("serve");
    assert!(batch_seqs(&x_again).is_empty());
}

// 3. INCREMENTAL: a peer already at seq=k requests catch-up and gets only seq>k.
#[test]
fn catch_up_is_incremental_from_the_high_water_mark() {
    let ch = channel();
    let a = IdentityId([1; 32]);
    let mut server = Relay::new();
    for i in 1u8..=5 {
        server.observe(&ch, &a, 0, vec![i]); // seq 1..5
    }

    // Fast-forward the client to seq 2 by applying the first two frames.
    let mut client = Relay::new();
    client
        .apply_batch(RelayMsg::CatchUpBatch {
            channel: ch.clone(),
            frames: vec![
                BufferedFrame {
                    seq: 1,
                    bytes: vec![1],
                },
                BufferedFrame {
                    seq: 2,
                    bytes: vec![2],
                },
            ],
        })
        .expect("seed mark");

    // The request now carries since=2, and the answer is exactly seq 3,4,5.
    let req = client.make_catch_up_request(&ch);
    assert!(matches!(req, RelayMsg::CatchUpRequest { since: 2, .. }));
    let got = client
        .apply_batch(server.handle_request(&req).expect("serve"))
        .expect("apply");
    assert_eq!(got, vec![vec![3], vec![4], vec![5]]);
}

// 4. RELAY DISABLED: relay_enabled=false -> handle_request returns an empty batch
//    even though frames are buffered; re-enabling serves them again.
#[test]
fn disabled_relay_serves_an_empty_batch() {
    let ch = channel();
    let a = IdentityId([1; 32]);
    let mut server = Relay::new();
    server.observe(&ch, &a, 0, b"f1".to_vec());
    server.observe(&ch, &a, 0, b"f2".to_vec());

    let req = RelayMsg::CatchUpRequest {
        channel: ch.clone(),
        since: 0,
    };

    // Opt out: the peer is reachable but serves no history.
    server.set_relay_enabled(false);
    assert!(!server.relay_enabled());
    let batch = server.handle_request(&req).expect("serve");
    assert!(
        batch_seqs(&batch).is_empty(),
        "an opted-out relay must serve an empty batch"
    );

    // Opt back in: the buffered frames are served again.
    server.set_relay_enabled(true);
    let batch = server.handle_request(&req).expect("serve");
    assert_eq!(batch_seqs(&batch), vec![1, 2]);
}

// 5. IMPLICIT-ACK GC: once every known member has originated past seq N, prune
//    drops frames <= N; a frame not yet acked by all known members is NOT dropped
//    by the ack rule.
#[test]
fn prune_drops_frames_every_member_has_acked_past() {
    let ch = channel();
    let a = IdentityId([1; 32]);
    let b = IdentityId([2; 32]);

    let mut relay = Relay::new();
    relay.observe(&ch, &a, 0, vec![1]); // seq 1, origin A -> acked A=1
    relay.observe(&ch, &b, 0, vec![2]); // seq 2, origin B -> acked B=2
    relay.observe(&ch, &a, 0, vec![3]); // seq 3, origin A -> acked A=3
    relay.observe(&ch, &b, 0, vec![4]); // seq 4, origin B -> acked B=4

    // Known members A,B; the ack threshold is min(A=3, B=4) = 3. Prune well
    // within the TTL so only the implicit-ack rule can fire.
    let dropped = relay.prune(1_000);
    assert_eq!(dropped, 3, "frames seq 1..3 are acked by both A and B");

    // seq 4 is acked by B (it originated it) but NOT by A, so it survives: a
    // frame not acked by every known member is kept by the ack rule.
    let remaining = relay
        .handle_request(&RelayMsg::CatchUpRequest {
            channel: ch.clone(),
            since: 0,
        })
        .expect("serve");
    assert_eq!(batch_seqs(&remaining), vec![4]);

    // Idempotent: nothing new is droppable on a second prune within the TTL.
    assert_eq!(relay.prune(1_000), 0);
}

// 6. TTL GC: a frame older than the TTL is pruned even if un-acked (the silent
//    lurker case); the default TTL is 3 days and the TTL is configurable.
#[test]
fn prune_reaps_un_acked_frames_past_the_ttl() {
    // Default TTL is 3 days; it is per-client-settable.
    assert_eq!(DEFAULT_TTL_MS, 3 * 24 * 60 * 60 * 1000);
    assert_eq!(Relay::new().ttl_ms(), DEFAULT_TTL_MS);

    let ch = channel();
    let a = IdentityId([1; 32]);
    let lurker = IdentityId([2; 32]);

    let ttl = 1_000u64;
    let mut relay = Relay::with_config(true, ttl);
    assert_eq!(relay.ttl_ms(), ttl);

    // The lurker originates once early (seq 1) then goes silent; A keeps going.
    relay.observe(&ch, &lurker, 0, vec![1]); // seq 1, origin lurker -> acked=1
    relay.observe(&ch, &a, 0, vec![2]); // seq 2, origin A -> acked A=2
    relay.observe(&ch, &a, 0, vec![3]); // seq 3, origin A -> acked A=3

    // Ack threshold = min(lurker=1, A=3) = 1, so seq 2 and 3 are NOT
    // ack-droppable (the lurker never caught up). Within the TTL only seq 1 goes.
    let dropped_fresh = relay.prune(500);
    assert_eq!(
        dropped_fresh, 1,
        "only the all-acked seq 1 drops while fresh"
    );
    let still_buffered = relay
        .handle_request(&RelayMsg::CatchUpRequest {
            channel: ch.clone(),
            since: 0,
        })
        .expect("serve");
    assert_eq!(
        batch_seqs(&still_buffered),
        vec![2, 3],
        "un-acked frames survive while inside the TTL"
    );

    // Advance the clock past the TTL: now the un-acked frames the lurker still
    // needs are reaped by the TTL backstop.
    let dropped_expired = relay.prune(ttl + 1);
    assert_eq!(
        dropped_expired, 2,
        "the TTL reaps the lingering un-acked frames"
    );
    let empty = relay
        .handle_request(&RelayMsg::CatchUpRequest {
            channel: ch.clone(),
            since: 0,
        })
        .expect("serve");
    assert!(batch_seqs(&empty).is_empty());
}

// 7. RESTART: persisted high-water marks survive a store reopen, so a rejoining
//    peer requests only the tail (since=its mark), not the whole history.
#[test]
fn high_water_marks_survive_a_store_restart() {
    let ch = channel();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");

    // Session 1: catch up to seq 3 and flush the mark to disk.
    {
        let mut store = RedbStore::open(&path).expect("open");
        let mut relay = Relay::new();
        relay
            .apply_batch(RelayMsg::CatchUpBatch {
                channel: ch.clone(),
                frames: vec![
                    BufferedFrame {
                        seq: 1,
                        bytes: vec![1],
                    },
                    BufferedFrame {
                        seq: 2,
                        bytes: vec![2],
                    },
                    BufferedFrame {
                        seq: 3,
                        bytes: vec![3],
                    },
                ],
            })
            .expect("apply");
        relay.persist_marks(&mut store).expect("persist marks");
    }

    // SIMULATE RESTART: drop the relay and store; only the bytes on disk survive.
    let store = RedbStore::open(&path).expect("reopen");
    let mut relay = Relay::new();
    relay.load_marks(&store).expect("load marks");

    // The rejoining peer asks for the TAIL only (since=3), not from scratch.
    match relay.make_catch_up_request(&ch) {
        RelayMsg::CatchUpRequest { since, channel } => {
            assert_eq!(since, 3, "persisted mark must survive restart");
            assert_eq!(channel, ch);
        }
        other => panic!("expected a CatchUpRequest, got {other:?}"),
    }

    // A channel with no persisted mark still starts from the beginning.
    match relay.make_catch_up_request(&ChannelId("never-joined".to_string())) {
        RelayMsg::CatchUpRequest { since, .. } => assert_eq!(since, 0),
        other => panic!("expected a CatchUpRequest, got {other:?}"),
    }
}

// === 2. REPLAY ORDER, end-to-end through real crypto ===
//
// Buffer sequence [app@E0, commit E0->E1, app@E1]; a peer that has none pulls
// catch-up; apply_batch must yield them in EXACTLY that order (the commit before
// the E1 app frame). Then drive them through real in-memory crypto groups and
// assert the catching-up peer decrypts the E1 app message -- proving order
// correctness end-to-end, not just by sequence number.

use harmony_crypto::{ChannelGroup, Incoming, PendingMember};
use openmls::prelude::SignatureScheme;
use openmls_basic_credential::SignatureKeyPair;

fn ed25519() -> SignatureKeyPair {
    SignatureKeyPair::new(SignatureScheme::ED25519).expect("generate ed25519 signer")
}

/// A two-member group: A creates the channel and adds B, merging the add; B joins
/// from the Welcome. Both end in lock-step at the same base epoch. Returns
/// `(group_a, group_b, a_signer, a_identity)`.
fn two_member_group() -> (ChannelGroup, ChannelGroup, SignatureKeyPair, IdentityId) {
    let ch = channel();
    let a_id = IdentityId([1; 32]);
    let b_id = IdentityId([2; 32]);
    let a_signer = ed25519();
    let b_signer = ed25519();

    let mut group_a = ChannelGroup::create(&ch, &a_signer, &a_id).expect("create");
    let pending_b = PendingMember::new(&ch);
    let kp_b = pending_b
        .publish_key_package(&b_signer, &b_id)
        .expect("publish key package");
    let (_commit, welcome) = group_a.add_member(&a_signer, &kp_b).expect("add b");
    group_a.merge_pending().expect("a merges the add");
    let group_b = pending_b.join_from_welcome(&welcome).expect("b joins");
    (group_a, group_b, a_signer, a_id)
}

#[test]
fn replay_preserves_commit_before_app_frame_so_offline_peer_decrypts() {
    let (mut group_a, mut group_b, a_signer, a_id) = two_member_group();
    let ch = channel();
    let base = group_a.epoch();
    assert_eq!(base, group_b.epoch(), "members start in lock-step");

    // A produces, in receive order: app@base, the commit base->base+1, app@base+1.
    let app0 = group_a
        .encrypt_app(&a_signer, b"hello at base")
        .expect("encrypt app0");
    let commit = group_a.self_update(&a_signer).expect("self update");
    group_a.merge_pending().expect("a merges its commit");
    assert_eq!(group_a.epoch(), base + 1);
    let app1 = group_a
        .encrypt_app(&a_signer, b"hello at base+1")
        .expect("encrypt app1");

    // A buffering server observes the three frames in that exact order: one
    // per-channel sequence over BOTH app frames and the commit.
    let mut server = Relay::new();
    let s0 = server.observe(&ch, &a_id, 0, app0.clone());
    let s1 = server.observe(&ch, &a_id, 0, commit.clone());
    let s2 = server.observe(&ch, &a_id, 0, app1.clone());
    assert_eq!((s0, s1, s2), (1, 2, 3));

    // B was offline (still at base): it pulls everything and applies in seq order.
    let mut client = Relay::new();
    let frames = catch_up(&server, &mut client, &ch);

    // EXACT order: the commit sits BETWEEN the two app frames, never after app1.
    assert_eq!(
        frames,
        vec![app0.clone(), commit.clone(), app1.clone()],
        "replay must preserve observe order: app@base, commit, app@base+1"
    );

    // End-to-end: app@base decrypts at base; the commit advances B to base+1;
    // then app@base+1 decrypts -- which is ONLY possible because the commit was
    // replayed before the frame encrypted to base+1.
    match group_b
        .process_incoming(&frames[0])
        .expect("b applies app0")
    {
        Incoming::Application { plaintext, .. } => assert_eq!(plaintext, b"hello at base"),
        other => panic!("expected application message, got {other:?}"),
    }
    match group_b
        .process_incoming(&frames[1])
        .expect("b applies commit")
    {
        Incoming::MembershipChanged { .. } => {}
        other => panic!("expected membership change, got {other:?}"),
    }
    assert_eq!(group_b.epoch(), base + 1, "the commit advanced B's epoch");
    match group_b
        .process_incoming(&frames[2])
        .expect("b applies app1")
    {
        Incoming::Application { plaintext, .. } => assert_eq!(plaintext, b"hello at base+1"),
        other => panic!("expected application message, got {other:?}"),
    }
}
