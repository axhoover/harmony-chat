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
//! `harmony-store` to prove persisted catch-up cursors survive a reopen.
//!
//! Milestone one (the commit-conflict resolver) lives in `tests/resolver.rs` and
//! is untouched.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};

use harmony_core_types::{IdentityId, SpaceId};
use harmony_relay::{
    frame_relay, AppliedBatch, BufferedFrame, CatchUpCursor, FrameKind, Relay, RelayInstance,
    RelayMsg, StoreForwardError, DEFAULT_MAX_BUFFERED_BYTES_PER_SPACE, DEFAULT_TTL_MS,
    DIRECT_TTL_MS, MAX_BUFFERED_DIRECT_BYTES_PER_SPACE, MAX_CATCH_UP_BATCH_FRAMES,
    MAX_CATCH_UP_CURSORS,
};
use harmony_store::RedbStore;

fn space() -> SpaceId {
    SpaceId::from_label("general")
}

/// A [`RelayInstance`] no other call in this test binary returns, standing in for
/// the host's fresh-from-the-CSPRNG instance per relay construction.
fn fresh_instance() -> RelayInstance {
    static NEXT: AtomicU8 = AtomicU8::new(1);
    RelayInstance([NEXT.fetch_add(1, Ordering::Relaxed); 16])
}

/// A relay for a fresh run (a new [`RelayInstance`]).
fn relay() -> Relay {
    Relay::new(fresh_instance())
}

/// An empty roster map: commit retention then falls back to the best-effort
/// application rule. Tests that only exercise application frames use this.
fn no_rosters() -> HashMap<SpaceId, Vec<IdentityId>> {
    HashMap::new()
}

/// Everything `server` would serve on `space` to a requester with no cursor,
/// under an unlimited byte budget. `None` when it has nothing to serve.
fn serve_all(server: &Relay, space: &SpaceId) -> Option<RelayMsg> {
    let req = RelayMsg::CatchUpRequest {
        space: space.clone(),
        cursors: Vec::new(),
    };
    server.handle_request(&req, usize::MAX).expect("serve")
}

/// A served batch's seq numbers in the order it carries them; empty for `None`
/// (nothing served).
fn batch_seqs(msg: &Option<RelayMsg>) -> Vec<u64> {
    match msg {
        None => Vec::new(),
        Some(RelayMsg::CatchUpBatch { frames, .. }) => frames.iter().map(|f| f.seq).collect(),
        Some(other) => panic!("expected a CatchUpBatch, got {other:?}"),
    }
}

/// Issue `client`'s request against `server` under `budget` and return the raw
/// answer (without applying), so a test can inspect the served window.
fn request(server: &Relay, client: &Relay, space: &SpaceId, budget: usize) -> Option<RelayMsg> {
    let req = client.make_catch_up_request(space);
    server.handle_request(&req, budget).expect("serve catch-up")
}

/// Drive `client`'s pull against `server` for `space` until the server has
/// nothing more, under `budget` bytes per batch, following `ask_more` exactly as
/// the engine does. Returns every applied frame in replay order and the number
/// of batches it took.
fn pull_all(
    server: &Relay,
    client: &mut Relay,
    space: &SpaceId,
    budget: usize,
) -> (Vec<Vec<u8>>, usize) {
    let mut frames = Vec::new();
    let mut batches = 0;
    loop {
        let Some(batch) = request(server, client, space, budget) else {
            return (frames, batches);
        };
        batches += 1;
        assert!(batches <= 100_000, "catch-up must terminate");
        let applied = client.apply_batch(batch).expect("apply batch");
        frames.extend(applied.frames);
        if !applied.ask_more {
            return (frames, batches);
        }
    }
}

/// One unlimited-budget pull: the missing frames' bytes in replay order.
fn catch_up(server: &Relay, client: &mut Relay, space: &SpaceId) -> Vec<Vec<u8>> {
    pull_all(server, client, space, usize::MAX).0
}

/// A hand-built batch from `instance` over `seqs` (each frame's bytes are its
/// seq's low byte).
fn batch(
    space: &SpaceId,
    instance: RelayInstance,
    head: u64,
    after: u64,
    seqs: &[u64],
    more: bool,
) -> RelayMsg {
    RelayMsg::CatchUpBatch {
        space: space.clone(),
        instance,
        head,
        after,
        frames: seqs
            .iter()
            .map(|&seq| BufferedFrame {
                direct: false,
                seq,
                bytes: vec![(seq & 0xff) as u8],
            })
            .collect(),
        more,
    }
}

/// The cursors a request from `relay` for `space` carries.
fn request_cursors(relay: &Relay, space: &SpaceId) -> Vec<CatchUpCursor> {
    match relay.make_catch_up_request(space) {
        RelayMsg::CatchUpRequest { cursors, .. } => cursors,
        other => panic!("expected a CatchUpRequest, got {other:?}"),
    }
}

// 1. PER-SPACE CURSORS: a peer caught up on space X is still behind on
//    space Y; catch-up on Y returns Y's missing frames only, X unaffected.
#[test]
fn cursors_are_per_space_not_global() {
    let x = SpaceId::from_label("x");
    let y = SpaceId::from_label("y");
    let a = IdentityId([1; 32]);

    let mut server = relay();
    server.observe(&x, &a, 0, FrameKind::App, b"x1".to_vec()); // X seq 1
    server.observe(&x, &a, 0, FrameKind::App, b"x2".to_vec()); // X seq 2
    server.observe(&y, &a, 0, FrameKind::App, b"y1".to_vec()); // Y seq 1
    server.observe(&y, &a, 0, FrameKind::App, b"y2".to_vec()); // Y seq 2
    server.observe(&y, &a, 0, FrameKind::App, b"y3".to_vec()); // Y seq 3

    let mut client = relay();
    let got_x = catch_up(&server, &mut client, &x);
    assert_eq!(got_x, vec![b"x1".to_vec(), b"x2".to_vec()]);

    // A global cursor would carry X's 2 into Y and skip y1, y2.
    let got_y = catch_up(&server, &mut client, &y);
    assert_eq!(
        got_y,
        vec![b"y1".to_vec(), b"y2".to_vec(), b"y3".to_vec()],
        "Y's backlog must be independent of progress on X"
    );

    // X is unaffected: nothing new to serve.
    assert!(request(&server, &client, &x, usize::MAX).is_none());
}

// 3. INCREMENTAL: a peer already at seq=k for a responder gets only seq>k.
#[test]
fn catch_up_is_incremental_from_the_cursor() {
    let ch = space();
    let a = IdentityId([1; 32]);
    let mut server = relay();
    for i in 1u8..=5 {
        server.observe(&ch, &a, 0, FrameKind::App, vec![i]); // seq 1..5
    }

    let mut client = relay();
    let seeded = client
        .apply_batch(batch(&ch, server.instance(), 5, 0, &[1, 2], true))
        .expect("seed cursor");
    assert_eq!(seeded.frames, vec![vec![1], vec![2]]);
    assert!(seeded.ask_more && seeded.cursors_changed);

    assert_eq!(
        request_cursors(&client, &ch),
        vec![CatchUpCursor {
            instance: server.instance(),
            seq: 2
        }]
    );
    let got = client
        .apply_batch(request(&server, &client, &ch, usize::MAX).expect("served"))
        .expect("apply");
    assert_eq!(got.frames, vec![vec![3], vec![4], vec![5]]);
    assert!(!got.ask_more, "the server sent everything");
}

// 4. RELAY DISABLED: relay_enabled=false -> handle_request serves nothing even
//    though frames are buffered; re-enabling serves them again.
#[test]
fn disabled_relay_serves_nothing() {
    let ch = space();
    let a = IdentityId([1; 32]);
    let mut server = relay();
    server.observe(&ch, &a, 0, FrameKind::App, b"f1".to_vec());
    server.observe(&ch, &a, 0, FrameKind::App, b"f2".to_vec());

    server.set_relay_enabled(false);
    assert!(!server.relay_enabled());
    assert!(
        serve_all(&server, &ch).is_none(),
        "an opted-out relay must serve nothing"
    );

    server.set_relay_enabled(true);
    assert_eq!(batch_seqs(&serve_all(&server, &ch)), vec![1, 2]);
}

// 5. IMPLICIT-ACK GC: once every known member has originated past seq N, prune
//    drops frames <= N; a frame not yet acked by all known members is NOT dropped
//    by the ack rule.
#[test]
fn prune_drops_frames_every_member_has_acked_past() {
    let ch = space();
    let a = IdentityId([1; 32]);
    let b = IdentityId([2; 32]);

    let mut relay = relay();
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
    let remaining = serve_all(&relay, &ch);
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
    assert_eq!(relay().ttl_ms(), DEFAULT_TTL_MS);

    let ch = space();
    let a = IdentityId([1; 32]);
    let lurker = IdentityId([2; 32]);

    let ttl = 1_000u64;
    let mut relay = Relay::with_config(fresh_instance(), true, ttl);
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
    let still_buffered = serve_all(&relay, &ch);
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
    let empty = serve_all(&relay, &ch);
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
    let ch = space();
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
    let mut pre_fix = relay();
    observe_stream(&mut pre_fix);
    let dropped = pre_fix.prune(1_000, &no_rosters());
    assert!(
        dropped >= 1,
        "pre-fix prune drops the commit the talkers already acked past"
    );
    let pre = serve_all(&pre_fix, &ch);
    assert!(
        !batch_seqs(&pre).contains(&1),
        "pre-fix: the missed commit (seq 1) was pruned out from under the quiet member"
    );

    // POST-FIX: the current roster includes the quiet member C. C has never acked
    // (acked 0), so the commit-retention threshold is 0 and the commit at seq 1
    // SURVIVES — C can still pull it. (The TTL is the only backstop for a member
    // that never acks; we are well within it here.)
    let mut post_fix = relay();
    observe_stream(&mut post_fix);
    let mut rosters = HashMap::new();
    rosters.insert(ch.clone(), vec![a.clone(), b.clone(), c.clone()]);
    post_fix.prune(1_000, &rosters);
    let post = serve_all(&post_fix, &ch);
    assert!(
        batch_seqs(&post).contains(&1),
        "post-fix: the commit survives until the quiet roster member C acks past it"
    );

    // And it really is gated on C: once C finally acks past the commit (it
    // originates, advancing its mark), the commit becomes collectable again.
    post_fix.observe(&ch, &c, 0, FrameKind::App, b"c1".to_vec()); // seq 4 -> acked C=4
    post_fix.prune(1_000, &rosters);
    let after = serve_all(&post_fix, &ch);
    assert!(
        !batch_seqs(&after).contains(&1),
        "once every roster member (incl. C) acks past it, the commit is collectable"
    );
}

// 6c. QUIET-MEMBER APPLICATION RETENTION: the same rule for application frames.
//     Found in the multi-instance GUI test: with only originators counted, a lone
//     founder's frames were collectable at once (it was the only originator), so a
//     newcomer's catch-up found none of the profile announces and messages sent
//     between its add and its own first frame, and a quiet member lost what was
//     sent while it was offline.
#[test]
fn app_frames_are_retained_for_a_quiet_roster_member() {
    let ch = space();
    let a = IdentityId([1; 32]); // the founder, the only talker so far
    let b = IdentityId([2; 32]); // just added, has not originated yet
    let mut rosters = HashMap::new();
    rosters.insert(ch.clone(), vec![a.clone(), b.clone()]);

    let mut r = relay();
    r.observe(&ch, &a, 0, FrameKind::Commit, b"add b".to_vec()); // seq 1
    r.observe(&ch, &a, 0, FrameKind::App, b"a's profile".to_vec()); // seq 2
    r.observe(&ch, &a, 0, FrameKind::App, b"a: hi".to_vec()); // seq 3
    r.prune(1_000, &rosters);
    assert_eq!(
        batch_seqs(&serve_all(&r, &ch)),
        vec![1, 2, 3],
        "B has acked nothing yet, so everything A sent stays for B's catch-up"
    );

    // Once B originates (acking past them), A's frames are collectable; B's own
    // frame stays until A acks past it in turn.
    r.observe(&ch, &b, 0, FrameKind::App, b"b's profile".to_vec()); // seq 4
    r.prune(1_000, &rosters);
    assert_eq!(
        batch_seqs(&serve_all(&r, &ch)),
        vec![4],
        "A's frames are acked by all; B's waits for A"
    );

    // Without a roster the best-effort originator rule still applies.
    let mut no_roster = relay();
    no_roster.observe(&ch, &a, 0, FrameKind::App, b"a1".to_vec());
    no_roster.prune(1_000, &no_rosters());
    assert!(batch_seqs(&serve_all(&no_roster, &ch)).is_empty());
}

// 7. RESTART: persisted cursors survive a store reopen, in most-recently-used
//    order, so a rejoining peer requests only the tail from each responder.
#[test]
fn cursors_survive_a_store_restart() {
    let ch = space();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    let older = fresh_instance();
    let newer = fresh_instance();

    // Session 1: catch up from two responders and flush the cursors to disk.
    {
        let mut store = RedbStore::open(&path).expect("open");
        let mut relay = relay();
        relay
            .apply_batch(batch(&ch, older, 9, 0, &[1, 2, 3], false))
            .expect("apply older");
        relay
            .apply_batch(batch(&ch, newer, 7, 0, &[1, 2, 3, 4, 5, 6, 7], false))
            .expect("apply newer");
        relay.persist_cursors(&ch, &mut store).expect("persist");
    }

    // SIMULATE RESTART: only the bytes on disk survive.
    let store = RedbStore::open(&path).expect("reopen");
    let mut relay = relay();
    relay.load_cursors(&store).expect("load");
    assert_eq!(
        request_cursors(&relay, &ch),
        vec![
            CatchUpCursor {
                instance: newer,
                seq: 7
            },
            CatchUpCursor {
                instance: older,
                seq: 3
            },
        ],
        "both cursors survive, most recently used first"
    );

    // A space with no persisted cursors asks from the beginning of everyone.
    assert!(request_cursors(&relay, &SpaceId::from_label("never-joined")).is_empty());
}

// === 2. REPLAY ORDER, end-to-end through real crypto ===
//
// Buffer sequence [app@E0, commit E0->E1, app@E1]; a peer that has none pulls
// catch-up; apply_batch must yield them in EXACTLY that order (the commit before
// the E1 app frame). Then drive them through real in-memory crypto groups and
// assert the catching-up peer decrypts the E1 app message -- proving order
// correctness end-to-end, not just by sequence number.

use harmony_account::harmony_sig::SigningKey;
use harmony_crypto::{signer_from_device, DeviceSigner, Incoming, PendingMember, SpaceGroup};

/// 32 fresh random bytes (a signing-key seed).
fn random_seed() -> [u8; 32] {
    use rand_core::RngCore;
    let mut seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    seed
}

/// A fresh device signer.
fn new_signer() -> DeviceSigner {
    signer_from_device(&random_seed())
}

/// Certify `signer` as the one device of a fresh account and return the
/// account id with the device credential its MLS leaf carries.
fn device_of(signer: &DeviceSigner) -> (IdentityId, harmony_account::DeviceCredential) {
    let root = SigningKey::from_seed(&random_seed());
    let log = harmony_account::AccountLog::create(&root, [0u8; 32]).expect("account");
    let key = signer.public().clone();
    let cert = harmony_account::DeviceCert::issue(&log, &root, key, 0, "test").expect("cert");
    (
        log.identity(),
        harmony_account::DeviceCredential { log, cert },
    )
}

/// A two-member group: A creates the space and adds B, merging the add; B joins
/// from the Welcome. Both end in lock-step at the same base epoch. Returns
/// `(group_a, group_b, a_signer, a_identity)`.
fn two_member_group() -> (SpaceGroup, SpaceGroup, DeviceSigner, IdentityId) {
    let ch = space();
    let a_signer = new_signer();
    let b_signer = new_signer();
    let (a_id, a_cred) = device_of(&a_signer);
    let (_b_id, b_cred) = device_of(&b_signer);

    let mut group_a = SpaceGroup::create(&ch, &a_signer, &a_cred, b"ctx").expect("create");
    let pending_b = PendingMember::new(&ch);
    let kp_b = pending_b
        .publish_key_package(&b_signer, &b_cred)
        .expect("publish key package");
    let (_commit, welcome) = group_a.add_member(&a_signer, &kp_b).expect("add b");
    group_a.merge_pending().expect("a merges the add");
    let group_b = pending_b.join_from_welcome(&welcome).expect("b joins");
    (group_a, group_b, a_signer, a_id)
}

#[test]
fn replay_preserves_commit_before_app_frame_so_offline_peer_decrypts() {
    let (mut group_a, mut group_b, a_signer, a_id) = two_member_group();
    let ch = space();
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
    // per-space sequence over BOTH app frames and the commit.
    let mut server = relay();
    let s0 = server.observe(&ch, &a_id, 0, FrameKind::App, app0.clone());
    let s1 = server.observe(&ch, &a_id, 0, FrameKind::Commit, commit.clone());
    let s2 = server.observe(&ch, &a_id, 0, FrameKind::App, app1.clone());
    assert_eq!((s0, s1, s2), (1, 2, 3));

    // B was offline (still at base): it pulls everything and applies in seq order.
    let mut client = relay();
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

// LEAVE: forget_channel drops ALL in-memory state for one space — its buffer,
// ack marks, and catch-up cursor — while leaving a sibling space fully intact.
#[test]
fn forget_space_drops_only_that_space() {
    let x = SpaceId::from_label("x");
    let y = SpaceId::from_label("y");
    let a = IdentityId([1; 32]);

    let mut server = relay();
    server.observe(&x, &a, 0, FrameKind::App, b"x1".to_vec());
    server.observe(&x, &a, 0, FrameKind::App, b"x2".to_vec());
    server.observe(&y, &a, 0, FrameKind::App, b"y1".to_vec());

    // Sanity: before leaving, a fresh client pulls X's two frames.
    let mut before = relay();
    assert_eq!(catch_up(&server, &mut before, &x), vec![b"x1", b"x2"]);

    // Leave X.
    server.forget_space(&x);

    // X now serves nothing (its buffer is gone)...
    let mut after = relay();
    assert!(
        catch_up(&server, &mut after, &x).is_empty(),
        "a forgotten channel buffers/serves nothing"
    );
    // ...and a client that forgets X drops its cursors for it.
    assert_eq!(request_cursors(&before, &x).len(), 1);
    before.forget_space(&x);
    assert!(request_cursors(&before, &x).is_empty());

    // Y is untouched: still serves its frame.
    let mut y_client = relay();
    assert_eq!(catch_up(&server, &mut y_client, &y), vec![b"y1"]);

    // Idempotent: forgetting an already-forgotten (or never-seen) space is fine.
    server.forget_space(&x);
    server.forget_space(&SpaceId::from_label("never"));
}

// === LOW-1: per-space buffer memory cap (mem-DoS backstop) ===

// 8. The cap defaults to 64 MiB and is per-client-settable; the running byte
//    counter tracks pushes accurately while under the cap.
#[test]
fn buffer_byte_cap_defaults_and_counter_tracks_pushes() {
    assert_eq!(DEFAULT_MAX_BUFFERED_BYTES_PER_SPACE, 64 * 1024 * 1024);
    assert_eq!(
        relay().max_buffered_bytes(),
        DEFAULT_MAX_BUFFERED_BYTES_PER_SPACE
    );

    let ch = space();
    let a = IdentityId([1; 32]);
    let mut relay = relay();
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
    let ch = space();
    let a = IdentityId([1; 32]);
    let mut relay = relay();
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
    let batch = serve_all(&relay, &ch);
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
    let after = serve_all(&relay, &ch);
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
    let empty = serve_all(&relay, &ch);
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
    let ch = space();
    let a = IdentityId([1; 32]);
    let b = IdentityId([2; 32]);
    let mut relay = relay();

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

// 11. An over-cap inbound batch is REJECTED (BatchTooLarge) and applies NOTHING:
//     the cursor is unchanged (no truncation, which would skip history).
#[test]
fn apply_batch_rejects_an_oversized_batch_and_leaves_the_cursor_unchanged() {
    let ch = space();
    let server = fresh_instance();
    let mut client = relay();
    client
        .apply_batch(batch(&ch, server, 5, 0, &[5], false))
        .expect("seed cursor");
    assert_eq!(client.cursor(&ch, &server), Some(5));

    let seqs: Vec<u64> = (6..=(MAX_CATCH_UP_BATCH_FRAMES as u64 + 6)).collect();
    let head = *seqs.last().expect("non-empty");
    let err = client
        .apply_batch(batch(&ch, server, head, 5, &seqs, false))
        .expect_err("over-cap batch must be rejected");
    assert!(matches!(
        err,
        StoreForwardError::BatchTooLarge {
            frames,
            max
        } if frames == MAX_CATCH_UP_BATCH_FRAMES + 1 && max == MAX_CATCH_UP_BATCH_FRAMES
    ));
    assert_eq!(
        client.cursor(&ch, &server),
        Some(5),
        "a rejected batch leaves the cursor unchanged"
    );
}

// 12. A batch exactly AT the cap still applies, in seq order.
#[test]
fn apply_batch_at_the_cap_still_applies_in_order() {
    let ch = space();
    let mut client = relay();
    let seqs: Vec<u64> = (1..=(MAX_CATCH_UP_BATCH_FRAMES as u64)).collect();
    let head = MAX_CATCH_UP_BATCH_FRAMES as u64;
    let got = client
        .apply_batch(batch(&ch, fresh_instance(), head, 0, &seqs, false))
        .expect("at-cap batch applies");
    assert_eq!(got.frames.len(), MAX_CATCH_UP_BATCH_FRAMES);
    assert_eq!(got.frames.first(), Some(&vec![1u8]), "applied in seq order");
}

// 13. The SERVED batch is also frame-capped, oldest window first, with `more`,
//     and the requester follows `ask_more` to the end.
#[test]
fn handle_request_caps_the_served_frame_count_and_requester_follows_more() {
    let ch = space();
    let a = IdentityId([1; 32]);
    let mut server = relay();
    let total = MAX_CATCH_UP_BATCH_FRAMES + 10;
    for i in 0..total {
        server.observe(&ch, &a, 0, FrameKind::App, vec![(i & 0xff) as u8]);
    }
    let mut client = relay();

    let first = request(&server, &client, &ch, usize::MAX);
    assert_eq!(batch_seqs(&first).len(), MAX_CATCH_UP_BATCH_FRAMES);
    assert_eq!(batch_seqs(&first).first().copied(), Some(1));
    assert!(matches!(
        first,
        Some(RelayMsg::CatchUpBatch { more: true, .. })
    ));
    let applied = client.apply_batch(first.expect("served")).expect("apply");
    assert!(applied.ask_more, "a capped window asks for the rest");

    let second = request(&server, &client, &ch, usize::MAX);
    assert_eq!(batch_seqs(&second).len(), 10, "remaining tail served next");
    let applied = client.apply_batch(second.expect("served")).expect("apply");
    assert!(!applied.ask_more, "the tail is the end");
    assert!(request(&server, &client, &ch, usize::MAX).is_none());
}

// === F1 (trust model): cursors keyed by responder instance ===

// The honest-peer case F1 describes: B catches up from A (far along), then from
// C, which restarted (a fresh instance with a LOW counter). A single per-space
// mark made B ask C for "after 5000" and miss everything. Per-instance cursors
// pull C's buffer in full.
#[test]
fn catch_up_from_a_restarted_peer_after_a_far_along_peer_misses_nothing() {
    let ch = space();
    let origin = IdentityId([1; 32]);
    let mut a = relay();
    for i in 0..5_000u32 {
        a.observe(&ch, &origin, 0, FrameKind::App, i.to_be_bytes().to_vec());
    }
    let mut b = relay();
    let from_a = catch_up(&a, &mut b, &ch);
    assert_eq!(from_a.len(), 5_000);
    assert_eq!(b.cursor(&ch, &a.instance()), Some(5_000));

    // C ran before, B caught up from that run, then C restarted: new instance.
    let mut c_old = relay();
    for i in 0..300u32 {
        c_old.observe(&ch, &origin, 0, FrameKind::App, i.to_be_bytes().to_vec());
    }
    assert_eq!(catch_up(&c_old, &mut b, &ch).len(), 300);
    let mut c = relay(); // restart
    for i in 0..3u8 {
        c.observe(&ch, &origin, 0, FrameKind::App, vec![0xC0, i]);
    }
    let from_c = catch_up(&c, &mut b, &ch);
    assert_eq!(
        from_c,
        vec![vec![0xC0, 0], vec![0xC0, 1], vec![0xC0, 2]],
        "every frame of the restarted peer's buffer is applied"
    );
    // A's cursor was not disturbed by catching up from C.
    assert_eq!(b.cursor(&ch, &a.instance()), Some(5_000));
}

// The attack F1 describes: a forged `seq: u64::MAX` batch. It can only set the
// cursor of the instance it names, so an honest responder's frames still apply.
#[test]
fn a_forged_max_seq_batch_cannot_disable_catch_up_from_honest_peers() {
    let ch = space();
    let origin = IdentityId([1; 32]);
    let mut honest = relay();
    for i in 1u8..=5 {
        honest.observe(&ch, &origin, 0, FrameKind::App, vec![i]);
    }
    let mut victim = relay();
    let forged = victim
        .apply_batch(batch(
            &ch,
            fresh_instance(),
            u64::MAX,
            0,
            &[u64::MAX],
            false,
        ))
        .expect("a well-formed forged batch applies (MLS rejects its bytes later)");
    assert_eq!(forged.frames.len(), 1);

    assert_eq!(
        catch_up(&honest, &mut victim, &ch),
        vec![vec![1], vec![2], vec![3], vec![4], vec![5]],
        "the forged cursor does not touch the honest responder's cursor"
    );
}

// A forged batch that names an honest responder's instance can set an
// impossible cursor (above that run's head). The responder serves from 0, its
// `head` exposes the cursor as impossible, and the requester resets and applies
// everything: the cursor heals instead of staying stuck above every frame.
#[test]
fn an_impossible_cursor_for_a_real_instance_self_heals() {
    let ch = space();
    let origin = IdentityId([1; 32]);
    let mut honest = relay();
    for i in 1u8..=4 {
        honest.observe(&ch, &origin, 0, FrameKind::App, vec![i]);
    }
    let mut victim = relay();
    victim
        .apply_batch(batch(
            &ch,
            honest.instance(),
            u64::MAX,
            0,
            &[u64::MAX],
            false,
        ))
        .expect("forged");
    assert_eq!(victim.cursor(&ch, &honest.instance()), Some(u64::MAX));

    let served = request(&honest, &victim, &ch, usize::MAX);
    assert!(matches!(
        served,
        Some(RelayMsg::CatchUpBatch {
            after: 0,
            head: 4,
            ..
        })
    ));
    let applied = victim.apply_batch(served.expect("served")).expect("apply");
    assert_eq!(applied.frames, vec![vec![1], vec![2], vec![3], vec![4]]);
    assert!(applied.cursors_changed);
    assert_eq!(victim.cursor(&ch, &honest.instance()), Some(4));
}

// Even a batch that is ignored (gap) resets an impossible cursor, so the next
// request asks from 0.
#[test]
fn an_ignored_batch_still_resets_an_impossible_cursor() {
    let ch = space();
    let instance = fresh_instance();
    let mut client = relay();
    client
        .apply_batch(batch(&ch, instance, 100, 0, &[100], false))
        .expect("seed");
    let applied = client
        .apply_batch(batch(&ch, instance, 50, 40, &[41], false))
        .expect("apply");
    assert!(
        applied.frames.is_empty(),
        "after=40 > reset cursor 0: a gap"
    );
    assert!(applied.cursors_changed && !applied.ask_more);
    assert_eq!(client.cursor(&ch, &instance), Some(0));
}

// On gossip every member sees every batch. A bystander whose cursor for the
// responder is BELOW the batch's `after` would skip `(cursor, after]` if it
// applied it, so it ignores it and keeps its cursor.
#[test]
fn a_batch_starting_past_our_cursor_is_ignored_not_applied_with_a_gap() {
    let ch = space();
    let instance = fresh_instance();
    let mut bystander = relay();
    bystander
        .apply_batch(batch(&ch, instance, 10, 0, &[1, 2], false))
        .expect("seed");

    let applied = bystander
        .apply_batch(batch(&ch, instance, 10, 5, &[6, 7, 8], true))
        .expect("apply");
    assert_eq!(applied, AppliedBatch::default(), "ignored entirely");
    assert_eq!(bystander.cursor(&ch, &instance), Some(2));

    // A requester with NO cursor for the instance is at 0, so the same batch is
    // a gap for it too.
    let mut fresh = relay();
    let applied = fresh
        .apply_batch(batch(&ch, instance, 10, 5, &[6], false))
        .expect("apply");
    assert!(applied.frames.is_empty());
    assert_eq!(fresh.cursor(&ch, &instance), None);
}

// A batch that overlaps what we already applied yields only the new frames, and
// a pure duplicate neither asks for more nor changes the cursor (no loop).
#[test]
fn overlapping_and_duplicate_batches_apply_only_new_frames_and_never_loop() {
    let ch = space();
    let instance = fresh_instance();
    let mut client = relay();
    client
        .apply_batch(batch(&ch, instance, 9, 0, &[1, 2, 3], true))
        .expect("first");
    let overlap = client
        .apply_batch(batch(&ch, instance, 9, 1, &[2, 3, 4], true))
        .expect("overlap");
    assert_eq!(overlap.frames, vec![vec![4]]);
    assert!(overlap.ask_more);

    let duplicate = client
        .apply_batch(batch(&ch, instance, 9, 1, &[2, 3, 4], true))
        .expect("duplicate");
    assert!(duplicate.frames.is_empty());
    assert!(!duplicate.ask_more, "no progress, no follow-up request");
    assert!(!duplicate.cursors_changed);
}

// Frames out of order, at or below `after`, or above `head` are rejected
// outright: replay order is never repaired.
#[test]
fn malformed_batches_are_rejected_without_moving_the_cursor() {
    let ch = space();
    let instance = fresh_instance();
    let mut client = relay();
    client
        .apply_batch(batch(&ch, instance, 9, 0, &[1], false))
        .expect("seed");
    for bad in [
        batch(&ch, instance, 9, 1, &[3, 2], false), // descending
        batch(&ch, instance, 9, 1, &[2, 2], false), // repeated
        batch(&ch, instance, 9, 2, &[2], false),    // not above `after`
        batch(&ch, instance, 3, 1, &[2, 4], false), // above `head`
    ] {
        assert!(matches!(
            client.apply_batch(bad),
            Err(StoreForwardError::MalformedBatch)
        ));
        assert_eq!(client.cursor(&ch, &instance), Some(1));
    }
}

// At most MAX_CATCH_UP_CURSORS cursors per space; the least recently used is
// evicted and the request lists the rest most recently used first.
#[test]
fn cursor_set_is_bounded_with_lru_eviction() {
    let ch = space();
    let mut client = relay();
    let instances: Vec<RelayInstance> = (0..=MAX_CATCH_UP_CURSORS)
        .map(|i| RelayInstance([0xA0, i as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
        .collect();
    for (i, instance) in instances.iter().take(MAX_CATCH_UP_CURSORS).enumerate() {
        let seq = i as u64 + 1;
        client
            .apply_batch(batch(&ch, *instance, seq, 0, &[seq], false))
            .expect("apply");
    }
    // Touch the oldest so the SECOND oldest becomes least recently used.
    client
        .apply_batch(batch(&ch, instances[0], 2, 1, &[2], false))
        .expect("touch");
    let newest = instances[MAX_CATCH_UP_CURSORS];
    client
        .apply_batch(batch(&ch, newest, 1, 0, &[1], false))
        .expect("one more");

    let cursors = request_cursors(&client, &ch);
    assert_eq!(cursors.len(), MAX_CATCH_UP_CURSORS);
    assert_eq!(cursors[0].instance, newest, "most recently used first");
    assert_eq!(cursors[1].instance, instances[0]);
    assert_eq!(client.cursor(&ch, &instances[1]), None, "LRU evicted");
}

// A request with too many cursors is refused; one naming another instance only
// serves from 0 for us.
#[test]
fn request_cursor_count_is_capped_and_only_our_own_entry_counts() {
    let ch = space();
    let origin = IdentityId([1; 32]);
    let mut server = relay();
    for i in 1u8..=3 {
        server.observe(&ch, &origin, 0, FrameKind::App, vec![i]);
    }
    let too_many = RelayMsg::CatchUpRequest {
        space: ch.clone(),
        cursors: (0..=MAX_CATCH_UP_CURSORS)
            .map(|i| CatchUpCursor {
                instance: RelayInstance([i as u8; 16]),
                seq: 0,
            })
            .collect(),
    };
    assert!(matches!(
        server.handle_request(&too_many, usize::MAX),
        Err(StoreForwardError::TooManyCursors { .. })
    ));

    let others_only = RelayMsg::CatchUpRequest {
        space: ch.clone(),
        cursors: vec![CatchUpCursor {
            instance: fresh_instance(),
            seq: 2,
        }],
    };
    assert_eq!(
        batch_seqs(
            &server
                .handle_request(&others_only, usize::MAX)
                .expect("serve")
        ),
        vec![1, 2, 3],
        "another instance's seq says nothing about ours"
    );
}

// === #103: byte-bounded catch-up ===

/// The framed wire length of `msg`, exactly what rides a carrier.
fn wire_len(msg: &RelayMsg) -> usize {
    frame_relay(msg).expect("frame").len()
}

// Every served batch fits the budget, and following `more` delivers every frame
// exactly once, in order, across many windows.
#[test]
fn byte_bounded_windows_fit_the_budget_and_deliver_everything_in_order() {
    let ch = space();
    let origin = IdentityId([1; 32]);
    let mut server = relay();
    let mut expected = Vec::new();
    for i in 0..200u32 {
        // Mixed sizes, including some that cross varint length boundaries.
        let len = [10usize, 127, 128, 300, 1_000][i as usize % 5];
        let mut bytes = vec![(i & 0xff) as u8; len];
        bytes[0] = (i >> 8) as u8;
        expected.push(bytes.clone());
        server.observe(&ch, &origin, 0, FrameKind::App, bytes);
    }
    let budget = 4_000;
    let mut client = relay();
    let mut got = Vec::new();
    let mut batches = 0;
    while let Some(served) = request(&server, &client, &ch, budget) {
        assert!(wire_len(&served) <= budget, "batch {batches} over budget");
        batches += 1;
        let applied = client.apply_batch(served).expect("apply");
        got.extend(applied.frames);
        if !applied.ask_more {
            break;
        }
    }
    assert_eq!(got, expected, "every frame exactly once, in order");
    assert!(
        batches > 10,
        "the budget forced many windows, got {batches}"
    );
    assert!(request(&server, &client, &ch, budget).is_none());
}

// The size accounting is exact: a budget equal to a k-frame batch's wire length
// serves exactly k frames, and one byte less serves k-1.
#[test]
fn byte_budget_accounting_is_exact() {
    let ch = space();
    let origin = IdentityId([1; 32]);
    let mut server = relay();
    for i in 0..300u32 {
        server.observe(
            &ch,
            &origin,
            0,
            FrameKind::App,
            vec![7; (i as usize % 7) * 40],
        );
    }
    let client = relay();
    let all = request(&server, &client, &ch, usize::MAX).expect("served");
    let RelayMsg::CatchUpBatch {
        space,
        instance,
        head,
        after,
        frames,
        ..
    } = all
    else {
        panic!("expected a batch");
    };
    // k up to 200 crosses the frames-count varint boundary at 128.
    for k in [1usize, 2, 5, 127, 128, 129, 200] {
        let exact = RelayMsg::CatchUpBatch {
            space: space.clone(),
            instance,
            head,
            after,
            frames: frames[..k].to_vec(),
            more: true,
        };
        let budget = wire_len(&exact);
        assert_eq!(
            batch_seqs(&request(&server, &client, &ch, budget)).len(),
            k,
            "budget {budget} fits exactly {k}"
        );
        if k > 1 {
            assert_eq!(
                batch_seqs(&request(&server, &client, &ch, budget - 1)).len(),
                k - 1,
                "one byte less fits {}",
                k - 1
            );
        }
    }
}

// A frame that alone exceeds the budget is still served (alone, with `more`):
// an MLS frame cannot be split and skipping it would lose it.
#[test]
fn an_oversized_frame_is_served_alone_never_skipped() {
    let ch = space();
    let origin = IdentityId([1; 32]);
    let mut server = relay();
    server.observe(&ch, &origin, 0, FrameKind::App, vec![1; 5_000]);
    server.observe(&ch, &origin, 0, FrameKind::App, vec![2; 10]);
    let mut client = relay();

    let first = request(&server, &client, &ch, 1_000);
    assert_eq!(batch_seqs(&first), vec![1]);
    assert!(matches!(
        first,
        Some(RelayMsg::CatchUpBatch { more: true, .. })
    ));
    let applied = client.apply_batch(first.expect("served")).expect("apply");
    assert!(applied.ask_more);
    assert_eq!(batch_seqs(&request(&server, &client, &ch, 1_000)), vec![2]);
}

// With a gossip-sized budget a far-behind peer on a busy space still makes
// progress to the end (the #103 stall: one window past the carrier cap could
// never be delivered).
#[test]
fn a_far_behind_peer_catches_up_through_a_gossip_sized_budget() {
    let ch = space();
    let origin = IdentityId([1; 32]);
    let mut server = relay();
    for i in 0..2_000u32 {
        server.observe(&ch, &origin, 0, FrameKind::App, vec![(i & 0xff) as u8; 900]);
    }
    let mut client = relay();
    let (frames, batches) = pull_all(&server, &mut client, &ch, 3_800);
    assert_eq!(frames.len(), 2_000);
    assert!(
        batches >= 2_000 / 4,
        "about four 900-byte frames per window"
    );
}

// Direct lane: envelopes carried through a space for a direct conversation.

#[test]
fn direct_envelopes_are_served_in_order_and_kept_apart_on_replay() {
    let ch = space();
    let a = IdentityId([1; 32]);
    let mut server = relay();
    server.observe(&ch, &a, 0, FrameKind::App, vec![1]);
    server.observe_direct(&ch, 0, vec![2]);
    server.observe(&ch, &a, 0, FrameKind::Commit, vec![3]);
    server.observe_direct(&ch, 0, vec![4]);

    let served = serve_all(&server, &ch).expect("served");
    let RelayMsg::CatchUpBatch { frames, .. } = &served else {
        panic!("a batch");
    };
    let flags: Vec<(u64, bool)> = frames.iter().map(|f| (f.seq, f.direct)).collect();
    assert_eq!(flags, vec![(1, false), (2, true), (3, false), (4, true)]);

    let mut client = relay();
    let applied = client.apply_batch(served).expect("apply");
    assert_eq!(applied.frames, vec![vec![1], vec![3]]);
    assert_eq!(applied.direct, vec![vec![2], vec![4]]);
}

#[test]
fn direct_envelopes_ignore_acks_and_live_for_their_own_ttl() {
    let ch = space();
    let a = IdentityId([1; 32]);
    let mut relay = relay();
    relay.observe_direct(&ch, 0, vec![9]);
    relay.observe(&ch, &a, 0, FrameKind::App, vec![1]);
    // The only roster member acked past everything: its own frame goes, the
    // envelope (which nobody acks) stays.
    let rosters = HashMap::from([(ch.clone(), vec![a.clone()])]);
    assert_eq!(relay.prune(1_000, &rosters), 1);
    assert_eq!(batch_seqs(&serve_all(&relay, &ch)), vec![1]);
    // Past the space TTL it is still there; past the direct TTL it is gone.
    assert_eq!(relay.prune(DEFAULT_TTL_MS + 1, &rosters), 0);
    assert_eq!(relay.prune(DIRECT_TTL_MS + 1, &rosters), 1);
    assert!(serve_all(&relay, &ch).is_none());
    assert_eq!(relay.buffered_direct_bytes(&ch), 0);
}

#[test]
fn the_direct_lane_has_its_own_budget() {
    let ch = space();
    let a = IdentityId([1; 32]);
    let mut relay = relay();
    relay.set_max_buffered_bytes(10);
    relay.observe(&ch, &a, 0, FrameKind::App, vec![0; 8]);
    let big = MAX_BUFFERED_DIRECT_BYTES_PER_SPACE / 2 + 1;
    relay.observe_direct(&ch, 0, vec![1; big]);
    relay.observe_direct(&ch, 0, vec![2; big]);
    // The second envelope pushed the first out; the space's own frame stayed.
    assert_eq!(relay.buffered_direct_bytes(&ch), big);
    assert_eq!(relay.buffered_bytes(&ch), 8);
    assert_eq!(batch_seqs(&serve_all(&relay, &ch)), vec![1, 3]);
    // And the space's cap never evicts an envelope.
    relay.observe(&ch, &a, 0, FrameKind::App, vec![0; 8]);
    assert_eq!(relay.buffered_direct_bytes(&ch), big);
}
