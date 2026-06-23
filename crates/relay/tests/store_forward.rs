// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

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

use std::collections::HashMap;

use harmony_core_types::{ChannelId, IdentityId};
use harmony_relay::{
    BufferedFrame, FrameKind, Relay, RelayMsg, StoreForwardError,
    DEFAULT_MAX_BUFFERED_BYTES_PER_CHANNEL, DEFAULT_TTL_MS, MAX_CATCH_UP_BATCH_FRAMES,
};
use harmony_store::RedbStore;

fn channel() -> ChannelId {
    ChannelId("general".to_string())
}

/// An empty roster map: commit retention then falls back to the best-effort
/// application rule. Tests that only exercise application frames use this.
fn no_rosters() -> HashMap<ChannelId, Vec<IdentityId>> {
    HashMap::new()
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
    server.observe(&x, &a, 0, FrameKind::App, b"x1".to_vec()); // X seq 1
    server.observe(&x, &a, 0, FrameKind::App, b"x2".to_vec()); // X seq 2
    server.observe(&y, &a, 0, FrameKind::App, b"y1".to_vec()); // Y seq 1
    server.observe(&y, &a, 0, FrameKind::App, b"y2".to_vec()); // Y seq 2
    server.observe(&y, &a, 0, FrameKind::App, b"y3".to_vec()); // Y seq 3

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
        server.observe(&ch, &a, 0, FrameKind::App, vec![i]); // seq 1..5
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
    server.observe(&ch, &a, 0, FrameKind::App, b"f1".to_vec());
    server.observe(&ch, &a, 0, FrameKind::App, b"f2".to_vec());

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
    relay.observe(&ch, &a, 0, FrameKind::App, vec![1]); // seq 1, origin A -> acked A=1
    relay.observe(&ch, &b, 0, FrameKind::App, vec![2]); // seq 2, origin B -> acked B=2
    relay.observe(&ch, &a, 0, FrameKind::App, vec![3]); // seq 3, origin A -> acked A=3
    relay.observe(&ch, &b, 0, FrameKind::App, vec![4]); // seq 4, origin B -> acked B=4

    // Known members A,B; the ack threshold is min(A=3, B=4) = 3. Prune well
    // within the TTL so only the implicit-ack rule can fire.
    let dropped = relay.prune(1_000, &no_rosters());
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
    assert_eq!(relay.prune(1_000, &no_rosters()), 0);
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
    relay.observe(&ch, &lurker, 0, FrameKind::App, vec![1]); // seq 1, origin lurker -> acked=1
    relay.observe(&ch, &a, 0, FrameKind::App, vec![2]); // seq 2, origin A -> acked A=2
    relay.observe(&ch, &a, 0, FrameKind::App, vec![3]); // seq 3, origin A -> acked A=3

    // Ack threshold = min(lurker=1, A=3) = 1, so seq 2 and 3 are NOT
    // ack-droppable (the lurker never caught up). Within the TTL only seq 1 goes.
    let dropped_fresh = relay.prune(500, &no_rosters());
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
    let dropped_expired = relay.prune(ttl + 1, &no_rosters());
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

// 6b. QUIET-MEMBER COMMIT RETENTION (the epoch-divergence defense-in-depth): a
//     member that joined but never originated must still be able to pull a commit
//     it missed. Pre-fix GC counted only originators, so once the TALKERS acked
//     past the commit it was pruned out from under the quiet member. Post-fix,
//     COMMIT retention is keyed on the CURRENT ROSTER, so a quiet member (acked 0)
//     pins the commit until the TTL — while application frames stay best-effort.
#[test]
fn commit_is_retained_for_a_quiet_roster_member() {
    let ch = channel();
    let a = IdentityId([1; 32]); // talker (the committer)
    let b = IdentityId([2; 32]); // talker
    let c = IdentityId([3; 32]); // joined, but never originates (the quiet member)

    // Observe the SAME stream into two relays: a COMMIT, then app frames from the
    // two talkers — who thereby ack PAST the commit. C never originates.
    let observe_stream = |relay: &mut Relay| {
        relay.observe(&ch, &a, 0, FrameKind::Commit, b"commit".to_vec()); // seq 1
        relay.observe(&ch, &a, 0, FrameKind::App, b"a1".to_vec()); // seq 2 -> acked A=2
        relay.observe(&ch, &b, 0, FrameKind::App, b"b1".to_vec()); // seq 3 -> acked B=3
    };

    // PRE-FIX equivalent: NO roster supplied, so the commit falls back to the
    // best-effort application rule. Both talkers (A=2, B=3) have acked past the
    // commit at seq 1, so it is pruned — exactly the bug.
    let mut pre_fix = Relay::new();
    observe_stream(&mut pre_fix);
    let dropped = pre_fix.prune(1_000, &no_rosters());
    assert!(
        dropped >= 1,
        "pre-fix prune drops the commit the talkers already acked past"
    );
    let pre = pre_fix
        .handle_request(&RelayMsg::CatchUpRequest {
            channel: ch.clone(),
            since: 0,
        })
        .expect("serve");
    assert!(
        !batch_seqs(&pre).contains(&1),
        "pre-fix: the missed commit (seq 1) was pruned out from under the quiet member"
    );

    // POST-FIX: the current roster includes the quiet member C. C has never acked
    // (acked 0), so the commit-retention threshold is 0 and the commit at seq 1
    // SURVIVES — C can still pull it. (The TTL is the only backstop for a member
    // that never acks; we are well within it here.)
    let mut post_fix = Relay::new();
    observe_stream(&mut post_fix);
    let mut rosters = HashMap::new();
    rosters.insert(ch.clone(), vec![a.clone(), b.clone(), c.clone()]);
    post_fix.prune(1_000, &rosters);
    let post = post_fix
        .handle_request(&RelayMsg::CatchUpRequest {
            channel: ch.clone(),
            since: 0,
        })
        .expect("serve");
    assert!(
        batch_seqs(&post).contains(&1),
        "post-fix: the commit survives until the quiet roster member C acks past it"
    );

    // And it really is gated on C: once C finally acks past the commit (it
    // originates, advancing its mark), the commit becomes collectable again.
    post_fix.observe(&ch, &c, 0, FrameKind::App, b"c1".to_vec()); // seq 4 -> acked C=4
    post_fix.prune(1_000, &rosters);
    let after = post_fix
        .handle_request(&RelayMsg::CatchUpRequest {
            channel: ch.clone(),
            since: 0,
        })
        .expect("serve");
    assert!(
        !batch_seqs(&after).contains(&1),
        "once every roster member (incl. C) acks past it, the commit is collectable"
    );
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

/// SECURITY (#1): an honest member's identity is its signer's public key, so the
/// leaf-identity binding (credential == signature_key) holds and the add/join gates
/// accept the leaf. (An arbitrary identity would now be correctly rejected.)
fn identity_of(signer: &SignatureKeyPair) -> IdentityId {
    IdentityId(
        signer
            .public()
            .try_into()
            .expect("ed25519 public key is 32 bytes"),
    )
}

/// A two-member group: A creates the channel and adds B, merging the add; B joins
/// from the Welcome. Both end in lock-step at the same base epoch. Returns
/// `(group_a, group_b, a_signer, a_identity)`.
fn two_member_group() -> (ChannelGroup, ChannelGroup, SignatureKeyPair, IdentityId) {
    let ch = channel();
    let a_signer = ed25519();
    let b_signer = ed25519();
    let a_id = identity_of(&a_signer);
    let b_id = identity_of(&b_signer);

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
    let s0 = server.observe(&ch, &a_id, 0, FrameKind::App, app0.clone());
    let s1 = server.observe(&ch, &a_id, 0, FrameKind::Commit, commit.clone());
    let s2 = server.observe(&ch, &a_id, 0, FrameKind::App, app1.clone());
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

// LEAVE: forget_channel drops ALL in-memory state for one channel — its buffer,
// ack marks, and catch-up cursor — while leaving a sibling channel fully intact.
#[test]
fn forget_channel_drops_only_that_channel() {
    let x = ChannelId("x".to_string());
    let y = ChannelId("y".to_string());
    let a = IdentityId([1; 32]);

    let mut server = Relay::new();
    server.observe(&x, &a, 0, FrameKind::App, b"x1".to_vec());
    server.observe(&x, &a, 0, FrameKind::App, b"x2".to_vec());
    server.observe(&y, &a, 0, FrameKind::App, b"y1".to_vec());

    // Sanity: before leaving, a fresh client pulls X's two frames.
    let mut before = Relay::new();
    assert_eq!(catch_up(&server, &mut before, &x), vec![b"x1", b"x2"]);

    // Leave X.
    server.forget_channel(&x);

    // X now serves nothing (its buffer is gone), and the cursor reset to 0.
    let mut after = Relay::new();
    assert!(
        catch_up(&server, &mut after, &x).is_empty(),
        "a forgotten channel buffers/serves nothing"
    );
    assert!(matches!(
        server.make_catch_up_request(&x),
        RelayMsg::CatchUpRequest { since: 0, .. }
    ));

    // Y is untouched: still serves its frame.
    let mut y_client = Relay::new();
    assert_eq!(catch_up(&server, &mut y_client, &y), vec![b"y1"]);

    // Idempotent: forgetting an already-forgotten (or never-seen) channel is fine.
    server.forget_channel(&x);
    server.forget_channel(&ChannelId("never".to_string()));
}

// === LOW-1: per-channel buffer memory cap (mem-DoS backstop) ===

// 8. The cap defaults to 64 MiB and is per-client-settable; the running byte
//    counter tracks pushes accurately while under the cap.
#[test]
fn buffer_byte_cap_defaults_and_counter_tracks_pushes() {
    assert_eq!(DEFAULT_MAX_BUFFERED_BYTES_PER_CHANNEL, 64 * 1024 * 1024);
    assert_eq!(
        Relay::new().max_buffered_bytes(),
        DEFAULT_MAX_BUFFERED_BYTES_PER_CHANNEL
    );

    let ch = channel();
    let a = IdentityId([1; 32]);
    let mut relay = Relay::new();
    relay.set_max_buffered_bytes(1_000); // generous; not tripped here
    assert_eq!(relay.max_buffered_bytes(), 1_000);

    relay.observe(&ch, &a, 0, FrameKind::App, vec![0u8; 10]);
    relay.observe(&ch, &a, 0, FrameKind::App, vec![0u8; 20]);
    assert_eq!(
        relay.buffered_bytes(&ch),
        30,
        "the byte counter sums buffered frame lengths"
    );
}

// 9. Over the cap, observe evicts OLDEST-first and prefers application frames over
//    commits: a recent frame and an unacked commit survive while the oldest app
//    frames are dropped, and the byte counter stays accurate.
#[test]
fn observe_evicts_oldest_app_frames_before_commits_over_the_cap() {
    let ch = channel();
    let a = IdentityId([1; 32]);
    let mut relay = Relay::new();
    relay.set_max_buffered_bytes(30); // holds ~3 ten-byte frames

    relay.observe(&ch, &a, 0, FrameKind::Commit, vec![1u8; 10]); // seq 1, COMMIT
    relay.observe(&ch, &a, 0, FrameKind::App, vec![2u8; 10]); // seq 2, app
    relay.observe(&ch, &a, 0, FrameKind::App, vec![3u8; 10]); // seq 3, app
    assert_eq!(relay.buffered_bytes(&ch), 30, "at cap, nothing evicted yet");

    // One more app frame pushes to 40 > 30 -> evict the OLDEST app (seq 2), NOT the
    // older commit (seq 1). Buffer holds seq 1 (commit), 3, 4 = 30 bytes.
    relay.observe(&ch, &a, 0, FrameKind::App, vec![4u8; 10]); // seq 4, app
    assert_eq!(
        relay.buffered_bytes(&ch),
        30,
        "counter exact after eviction"
    );
    let batch = relay
        .handle_request(&RelayMsg::CatchUpRequest {
            channel: ch.clone(),
            since: 0,
        })
        .expect("serve");
    assert_eq!(
        batch_seqs(&batch),
        vec![1, 3, 4],
        "oldest app frame (seq 2) evicted; the commit (seq 1) and recent frames survive"
    );

    // Shrink the cap so only ONE 10-byte frame fits, then add an app frame: ALL
    // apps are evicted before the commit is even considered, so the commit (seq 1)
    // is the sole survivor — app-before-commit priority at the extreme.
    relay.set_max_buffered_bytes(10);
    relay.observe(&ch, &a, 0, FrameKind::App, vec![5u8; 10]); // seq 5, app
    let after = relay
        .handle_request(&RelayMsg::CatchUpRequest {
            channel: ch.clone(),
            since: 0,
        })
        .expect("serve");
    assert_eq!(
        batch_seqs(&after),
        vec![1],
        "every app frame is evicted before the commit; the commit survives"
    );
    assert_eq!(relay.buffered_bytes(&ch), 10);

    // Now exercise the LAST-RESORT commit eviction: a cap below a single frame's
    // size means even the lone commit must go once no app frame remains.
    relay.set_max_buffered_bytes(5);
    relay.observe(&ch, &a, 0, FrameKind::App, vec![6u8; 10]); // seq 6, app
    let empty = relay
        .handle_request(&RelayMsg::CatchUpRequest {
            channel: ch.clone(),
            since: 0,
        })
        .expect("serve");
    assert!(
        batch_seqs(&empty).is_empty(),
        "apps go first, then the commit is evicted as the last resort over a tiny cap"
    );
    assert_eq!(relay.buffered_bytes(&ch), 0, "byte counter exact at empty");

    // next_seq is untouched by all that eviction: the next observed frame is seq 7.
    let seq7 = relay.observe(&ch, &a, 0, FrameKind::App, vec![7u8; 10]);
    assert_eq!(seq7, 7, "eviction never disturbs the seq counter");
}

// 10. prune keeps the byte counter accurate: after frames are reaped, the counter
//     reflects only the survivors.
#[test]
fn prune_keeps_the_byte_counter_accurate() {
    let ch = channel();
    let a = IdentityId([1; 32]);
    let b = IdentityId([2; 32]);
    let mut relay = Relay::new();

    relay.observe(&ch, &a, 0, FrameKind::App, vec![0u8; 10]); // seq 1, acked A=1
    relay.observe(&ch, &b, 0, FrameKind::App, vec![0u8; 10]); // seq 2, acked B=2
    relay.observe(&ch, &a, 0, FrameKind::App, vec![0u8; 10]); // seq 3, acked A=3
    assert_eq!(relay.buffered_bytes(&ch), 30);

    // Ack threshold = min(A=3, B=2) = 2, so seq 1 and 2 drop, seq 3 survives.
    let dropped = relay.prune(1_000, &no_rosters());
    assert_eq!(dropped, 2);
    assert_eq!(
        relay.buffered_bytes(&ch),
        10,
        "counter reflects only the surviving frame after prune"
    );
}

// === LOW-2: catch-up batch length cap (attacker-controlled work) ===

// 11. An over-cap inbound batch is REJECTED (BatchTooLarge) and applies NOTHING —
//     the local mark is unchanged (no truncation, which would corrupt the mark).
#[test]
fn apply_batch_rejects_an_oversized_batch_and_leaves_the_mark_unchanged() {
    let ch = channel();
    let mut client = Relay::new();

    // Seed the mark to 5 so we can prove rejection does not move it.
    client
        .apply_batch(RelayMsg::CatchUpBatch {
            channel: ch.clone(),
            frames: vec![BufferedFrame {
                seq: 5,
                bytes: vec![5],
            }],
        })
        .expect("seed mark");
    assert!(matches!(
        client.make_catch_up_request(&ch),
        RelayMsg::CatchUpRequest { since: 5, .. }
    ));

    // One frame past the cap is rejected before any sort/allocation.
    let oversized: Vec<BufferedFrame> = (1..=(MAX_CATCH_UP_BATCH_FRAMES as u64 + 1))
        .map(|seq| BufferedFrame {
            seq,
            bytes: Vec::new(),
        })
        .collect();
    let err = client
        .apply_batch(RelayMsg::CatchUpBatch {
            channel: ch.clone(),
            frames: oversized,
        })
        .expect_err("over-cap batch must be rejected");
    assert!(matches!(
        err,
        StoreForwardError::BatchTooLarge {
            frames,
            max
        } if frames == MAX_CATCH_UP_BATCH_FRAMES + 1 && max == MAX_CATCH_UP_BATCH_FRAMES
    ));
    assert!(
        matches!(
            client.make_catch_up_request(&ch),
            RelayMsg::CatchUpRequest { since: 5, .. }
        ),
        "a rejected batch leaves the high-water mark unchanged"
    );
}

// 12. A batch exactly AT the cap still applies, in seq order.
#[test]
fn apply_batch_at_the_cap_still_applies_in_order() {
    let ch = channel();
    let mut client = Relay::new();
    let frames: Vec<BufferedFrame> = (1..=(MAX_CATCH_UP_BATCH_FRAMES as u64))
        .map(|seq| BufferedFrame {
            seq,
            bytes: vec![(seq & 0xff) as u8],
        })
        .collect();
    let got = client
        .apply_batch(RelayMsg::CatchUpBatch {
            channel: ch.clone(),
            frames,
        })
        .expect("at-cap batch applies");
    assert_eq!(got.len(), MAX_CATCH_UP_BATCH_FRAMES);
    assert_eq!(got.first(), Some(&vec![1u8]), "applied in seq order");
}

// 13. The SERVED batch is also capped: a far-behind requester catches up
//     incrementally over repeated requests rather than in one oversized message.
#[test]
fn handle_request_caps_the_served_batch_and_requester_catches_up_incrementally() {
    let ch = channel();
    let a = IdentityId([1; 32]);
    let mut server = Relay::new();
    let total = MAX_CATCH_UP_BATCH_FRAMES + 10;
    for i in 0..total {
        server.observe(&ch, &a, 0, FrameKind::App, vec![(i & 0xff) as u8]);
    }

    let mut client = Relay::new();

    // First pull: exactly the cap, the OLDEST window first.
    let batch1 = catch_up_batch(&server, &client, &ch);
    assert_eq!(
        batch_seqs(&batch1).len(),
        MAX_CATCH_UP_BATCH_FRAMES,
        "first served batch is capped"
    );
    assert_eq!(
        batch_seqs(&batch1).first().copied(),
        Some(1),
        "oldest window served first"
    );
    let applied1 = client.apply_batch(batch1).expect("apply first window");
    assert_eq!(applied1.len(), MAX_CATCH_UP_BATCH_FRAMES);

    // Second pull: the remaining tail, since the mark advanced past the cap.
    let batch2 = catch_up_batch(&server, &client, &ch);
    assert_eq!(batch_seqs(&batch2).len(), 10, "remaining tail served next");
    let applied2 = client.apply_batch(batch2).expect("apply tail");
    assert_eq!(applied2.len(), 10);

    // Third pull: caught up, nothing left.
    let batch3 = catch_up_batch(&server, &client, &ch);
    assert!(batch_seqs(&batch3).is_empty(), "fully caught up");
}

/// Issue `client`'s request against `server` and return the raw batch (without
/// applying), so a test can inspect the served window before applying it.
fn catch_up_batch(server: &Relay, client: &Relay, channel: &ChannelId) -> RelayMsg {
    let req = client.make_catch_up_request(channel);
    server.handle_request(&req).expect("serve catch-up")
}
