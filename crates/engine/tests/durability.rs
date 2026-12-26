// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Fsync budget of the message hot path, against the REAL `RedbStore`.
//!
//! A sent or received chat message touches the store twice (log append + the
//! changed MLS state entries); the engine coalesces each call's writes into ONE
//! durable commit via `WriteBatch`. These tests pin that budget — an fsync costs
//! milliseconds on macOS (`F_FULLFSYNC`), so a regression here is directly
//! visible as send/receive latency.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use harmony_core_types::{Content, IdentityId, Post, PresenceState, SpaceId};
use harmony_engine::{Engine, EngineConfig, EngineEvent, EngineStep, KeyExchange, RelayInstance};
use harmony_identity::Keystore;
use harmony_store::RedbStore;

/// A distinct [`RelayInstance`] per engine construction, standing in for the
/// runner's fresh-from-the-OS-RNG one.
fn relay_instance() -> RelayInstance {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    RelayInstance(bytes)
}

struct Node {
    engine: Engine<RedbStore>,
    commits: Arc<AtomicU64>,
    state_writes: Arc<AtomicU64>,
    state_bytes: Arc<AtomicU64>,
    record_bytes: Arc<AtomicU64>,
    fail_batch: Arc<AtomicBool>,
    dir: tempfile::TempDir,
}

fn config() -> EngineConfig {
    EngineConfig {
        settle_window_ms: 1_000,
        passive_settle_window_ms: 1,
        ..EngineConfig::default()
    }
}

fn node(name: &str) -> Node {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore =
        Keystore::create(dir.path().join("keystore.json"), name, "pw").expect("keystore");
    let store = RedbStore::open(dir.path().join("db.redb")).expect("store");
    let commits = store.durable_commit_counter();
    let state_writes = store.group_state_write_counter();
    let state_bytes = store.group_state_bytes_counter();
    let record_bytes = store.record_bytes_counter();
    let fail_batch = store.batch_failure_injector();
    let engine = Engine::new(keystore, store, config(), relay_instance()).expect("engine");
    Node {
        engine,
        commits,
        state_writes,
        state_bytes,
        record_bytes,
        fail_batch,
        dir,
    }
}

fn key_exchange(step: &EngineStep, welcome: bool) -> Vec<u8> {
    step.key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } if !welcome => Some(bytes.clone()),
            KeyExchange::Welcome { bytes, .. } if welcome => Some(bytes.clone()),
            _ => None,
        })
        .expect("key exchange artifact")
}

fn delta(counter: &AtomicU64, before: u64) -> u64 {
    counter.load(Ordering::Relaxed) - before
}

#[test]
fn chat_send_and_receive_each_cost_one_durable_commit() {
    let ch = SpaceId::from_label("general");
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&ch, "test").expect("create");
    let kp = key_exchange(&b.engine.publish_key_package(&ch).expect("kp"), false);
    a.engine.add_member(&ch, &kp, 1_000).expect("add");
    let welcome = key_exchange(&a.engine.tick(6_000).expect("tick"), true);
    b.engine
        .join_from_welcome(&ch, &welcome, 6_000)
        .expect("join");

    for i in 0..3u64 {
        let now = 10_000 + i;
        let before = a.commits.load(Ordering::Relaxed);
        let sent = a
            .engine
            .send_op(&ch, Content::Post(Post::text("hi")), None, now)
            .expect("send");
        // Log append + sender-ratchet snapshot: ONE sync, and it happened BEFORE
        // the outbound frame was handed back.
        assert_eq!(delta(&a.commits, before), 1, "send {i}");
        assert_eq!(sent.outbound().len(), 1);

        let before = b.commits.load(Ordering::Relaxed);
        for out in sent.outbound() {
            b.engine
                .handle_inbound(&out.space, &IdentityId([0; 32]), &out.frame, now)
                .expect("receive");
        }
        // Receive-ratchet snapshot + log append: ONE. (The sender hint is untrusted and
        // ignored by the engine.)
        assert_eq!(delta(&b.commits, before), 1, "receive {i}");
    }
    assert_eq!(b.engine.history(&ch).expect("history").len(), 3);
}

/// While a member is away, every op we send stays tracked for resending (D4).
/// One send must still write only its own record and our counter, never every
/// op tracked so far: the record bytes of the 400th unacknowledged send are as
/// small as the first's. (They grew with the backlog when the tracked ops were
/// one record, rewritten on every send: about 340 KB per send at 4,000.)
#[test]
fn a_send_writes_the_same_few_record_bytes_however_many_ops_wait_for_acknowledgement() {
    let ch = SpaceId::from_label("general");
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&ch, "test").expect("create");
    let kp = key_exchange(&b.engine.publish_key_package(&ch).expect("kp"), false);
    a.engine.add_member(&ch, &kp, 1_000).expect("add");
    let welcome = key_exchange(&a.engine.tick(6_000).expect("tick"), true);
    b.engine
        .join_from_welcome(&ch, &welcome, 6_000)
        .expect("join");

    // Bob is away: nothing reaches him, so nothing is acknowledged.
    let mut per_send = Vec::new();
    for i in 0..400u64 {
        let before = a.record_bytes.load(Ordering::Relaxed);
        a.engine
            .send_op(&ch, Content::Post(Post::text("hi")), None, 10_000 + i)
            .expect("send");
        per_send.push(delta(&a.record_bytes, before));
    }
    assert_eq!(a.engine.undelivered_ops(&ch), 400);
    let (first, last) = (per_send[0], per_send[399]);
    assert!(last <= 256, "a send wrote {last} record bytes");
    assert!(
        last <= first + 8,
        "record bytes per send grew with the backlog: {first} -> {last}"
    );
}

/// A DIRECT catch-up batch replays every frame it carries (each a log append +
/// receive-ratchet snapshot) and persists the cursor: all of it costs ONE
/// durable commit, the same budget as a single live receive.
#[test]
fn applying_a_direct_catch_up_batch_costs_one_durable_commit() {
    let ch = SpaceId::from_label("general");
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&ch, "test").expect("create");
    let kp = key_exchange(&b.engine.publish_key_package(&ch).expect("kp"), false);
    a.engine.add_member(&ch, &kp, 1_000).expect("add");
    let welcome = key_exchange(&a.engine.tick(6_000).expect("tick"), true);
    b.engine
        .join_from_welcome(&ch, &welcome, 6_000)
        .expect("join");

    // Bob misses three messages; Alice's relay buffers them.
    for i in 0..3u64 {
        a.engine
            .send_op(&ch, Content::Post(Post::text("missed")), None, 10_000 + i)
            .expect("send");
    }

    let request = b.engine.request_catch_up(&ch).expect("request");
    let req_frame = &request.outbound().first().expect("request frame").frame;
    let batch = a
        .engine
        .answer_catch_up(&ch, req_frame)
        .expect("answer")
        .expect("a non-empty batch");

    let before = b.commits.load(Ordering::Relaxed);
    let writes_before = b.state_writes.load(Ordering::Relaxed);
    let applied = b.engine.apply_catch_up(&ch, &batch, 20_000).expect("apply");
    assert_eq!(delta(&b.commits, before), 1, "one sync for the whole batch");
    // Every replayed frame advances Bob's receive ratchet, but the (member-count
    // sized) group-state blob is written ONCE, at the end of the batch.
    assert_eq!(
        delta(&b.state_writes, writes_before),
        1,
        "one group-state write for the whole batch"
    );
    assert!(applied.follow_up.is_none());
    assert_eq!(b.engine.history(&ch).expect("history").len(), 3);
}

#[test]
fn group_state_written_at_batch_end_is_the_final_state() {
    // The deferred write must capture the state AFTER the last frame of the batch:
    // a Bob revived from disk right after a catch-up must NOT re-deliver the
    // replayed frames (a stale ratchet would), and must decrypt Alice's next one.
    let ch = SpaceId::from_label("general");
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&ch, "test").expect("create");
    let kp = key_exchange(&b.engine.publish_key_package(&ch).expect("kp"), false);
    a.engine.add_member(&ch, &kp, 1_000).expect("add");
    let welcome = key_exchange(&a.engine.tick(6_000).expect("tick"), true);
    b.engine
        .join_from_welcome(&ch, &welcome, 6_000)
        .expect("join");
    let missed: Vec<Vec<u8>> = (0..3u64)
        .map(|i| {
            let step = a
                .engine
                .send_op(&ch, Content::Post(Post::text("missed")), None, 10_000 + i)
                .expect("send");
            step.outbound().first().expect("frame").frame.clone()
        })
        .collect();
    let request = b.engine.request_catch_up(&ch).expect("request");
    let req_frame = &request.outbound().first().expect("request frame").frame;
    let batch = a
        .engine
        .answer_catch_up(&ch, req_frame)
        .expect("answer")
        .expect("a non-empty batch");
    b.engine.apply_catch_up(&ch, &batch, 20_000).expect("apply");

    // "Restart" Bob from what is on disk.
    let (keystore, store) = b.engine.into_parts();
    drop(store);
    let store = RedbStore::open(b.dir.path().join("db.redb")).expect("reopen");
    let mut revived = Engine::new(keystore, store, config(), relay_instance()).expect("revive");
    assert_eq!(revived.history(&ch).expect("history").len(), 3);

    // A replayed frame is not delivered again: its generation's key is consumed
    // in the persisted ratchet. (A snapshot from before the batch would decrypt
    // and re-deliver it.)
    let alice = a.engine.identity().clone();
    for frame in &missed {
        if let Ok(step) = revived.handle_inbound(&ch, &alice, frame, 21_000) {
            assert!(
                !step
                    .events
                    .iter()
                    .any(|e| matches!(e, EngineEvent::MessageReceived(_))),
                "a frame applied before the restart was delivered again"
            );
        }
    }
    assert_eq!(revived.history(&ch).expect("history").len(), 3);

    // And the next live message decrypts.
    let next = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("after restart")),
            None,
            22_000,
        )
        .expect("send");
    revived
        .handle_inbound(&ch, &alice, &next.outbound()[0].frame, 22_000)
        .expect("receive after restart");
    assert_eq!(revived.history(&ch).expect("history").len(), 4);
}

/// Ephemeral beats ride the signal lane: sending or receiving one writes NOTHING
/// (no durable commit, no group-state snapshot) on either side, yet still delivers.
#[test]
fn signals_cost_no_disk_writes() {
    let ch = SpaceId::from_label("general");
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&ch, "test").expect("create");
    let kp = key_exchange(&b.engine.publish_key_package(&ch).expect("kp"), false);
    a.engine.add_member(&ch, &kp, 1_000).expect("add");
    let welcome = key_exchange(&a.engine.tick(6_000).expect("tick"), true);
    b.engine
        .join_from_welcome(&ch, &welcome, 6_000)
        .expect("join");

    let (a_commits, a_writes) = (
        a.commits.load(Ordering::Relaxed),
        a.state_writes.load(Ordering::Relaxed),
    );
    let (b_commits, b_writes) = (
        b.commits.load(Ordering::Relaxed),
        b.state_writes.load(Ordering::Relaxed),
    );
    let mut events = 0;
    for i in 0..5u64 {
        let now = 10_000 + i;
        a.engine
            .set_status(PresenceState::Away, "out")
            .expect("status");
        let mut steps = vec![
            a.engine.send_member_state(&ch, true, now).expect("state"),
            a.engine
                .send_typing(&ch, harmony_core_types::ChannelId::GENERAL, now)
                .expect("typing"),
            a.engine
                .send_screen_share(&ch, i % 2 == 0, now)
                .expect("screen share"),
        ];
        for step in steps.drain(..) {
            for out in step.outbound() {
                let got = b
                    .engine
                    .handle_inbound(&out.space, &IdentityId([0; 32]), &out.frame, now)
                    .expect("receive");
                events += got.events.len();
            }
        }
    }
    assert_eq!(delta(&a.commits, a_commits), 0, "sender commits");
    assert_eq!(delta(&a.state_writes, a_writes), 0, "sender state writes");
    assert_eq!(delta(&b.commits, b_commits), 0, "receiver commits");
    assert_eq!(delta(&b.state_writes, b_writes), 0, "receiver state writes");
    // First presence + first status flip, one typing event per beat, and one
    // screen-share flip per round.
    assert!(events >= 12, "signals were delivered ({events} events)");
}

/// `a` founds `ch` and adds `others` one at a time (each add a commit A merges
/// after its settle window). Only `a`'s state matters to the callers, so the
/// added members never join. Returns the clock after the last add.
fn found_and_add(a: &mut Node, ch: &SpaceId, others: &mut [Node]) -> u64 {
    a.engine.create_space(ch, "test").expect("create");
    let mut now = 1_000;
    for other in others.iter_mut() {
        let kp = key_exchange(&other.engine.publish_key_package(ch).expect("kp"), false);
        a.engine.add_member(ch, &kp, now).expect("add");
        now += 5_000;
        a.engine.tick(now).expect("tick");
    }
    now
}

/// The total size of `node`'s persisted MLS state for `ch` (reopening its store).
fn stored_state_bytes(node: Node, ch: &SpaceId) -> (Node, usize) {
    use harmony_store::GroupStateStore;
    let (keystore, store) = node.engine.into_parts();
    let bytes = store
        .load_state(ch)
        .expect("state")
        .iter()
        .map(|(k, v)| k.len() + v.len())
        .sum();
    let engine = Engine::new(keystore, store, config(), relay_instance()).expect("engine");
    (Node { engine, ..node }, bytes)
}

/// A sent message writes only the MLS entries it changed (the message secrets),
/// not the whole group state: a few KB, much less than the state, and nearly the
/// same at 2 and 6 members while the state grows.
#[test]
fn a_message_writes_only_the_changed_mls_entries() {
    let ch = SpaceId::from_label("general");
    let mut per_send = Vec::new();
    let mut states = Vec::new();
    for size in [2usize, 6] {
        let mut a = node("alice");
        let mut others: Vec<Node> = (1..size).map(|i| node(&format!("m{i}"))).collect();
        let mut now = found_and_add(&mut a, &ch, &mut others);
        let before = a.state_bytes.load(Ordering::Relaxed);
        let sends = 5u64;
        for _ in 0..sends {
            now += 10;
            a.engine
                .send_op(&ch, Content::Post(Post::text("hi")), None, now)
                .expect("send");
        }
        let written = delta(&a.state_bytes, before) / sends;
        let (_a, state) = stored_state_bytes(a, &ch);
        assert!(
            (written as usize) * 4 < state,
            "{size} members: a send wrote {written} B of a {state} B state"
        );
        per_send.push(written);
        states.push(state);
    }
    assert!(states[1] > states[0] * 2, "the state grows: {states:?}");
    assert!(
        per_send[1] < per_send[0] * 2,
        "the per-send write barely grows: {per_send:?}"
    );
}

/// A batch whose commit fails leaves nothing on disk, so the engine must not
/// believe its state writes happened: the next save rewrites the WHOLE group
/// state, and a restart from disk is then consistent (the revived member keeps
/// talking to its peer).
#[test]
fn a_batch_that_fails_to_commit_forces_a_full_state_rewrite() {
    let ch = SpaceId::from_label("general");
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&ch, "test").expect("create");
    let kp = key_exchange(&b.engine.publish_key_package(&ch).expect("kp"), false);
    a.engine.add_member(&ch, &kp, 1_000).expect("add");
    let welcome = key_exchange(&a.engine.tick(6_000).expect("tick"), true);
    b.engine
        .join_from_welcome(&ch, &welcome, 6_000)
        .expect("join");
    let alice = a.engine.identity().clone();
    let deliver = |b: &mut Node, step: &EngineStep, now: u64| {
        for out in step.outbound() {
            b.engine
                .handle_inbound(&out.space, &alice, &out.frame, now)
                .expect("receive");
        }
    };

    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("one")), None, 10_000)
        .expect("send");
    deliver(&mut b, &sent, 10_000);
    let (mut a, state) = stored_state_bytes(a, &ch);

    // The next batch fails to commit: the send is refused, nothing is stored.
    a.fail_batch.store(true, Ordering::Relaxed);
    assert!(a
        .engine
        .send_op(&ch, Content::Post(Post::text("lost")), None, 11_000)
        .is_err());

    // The next save is a full rewrite, not a delta on top of the lost one.
    let before = a.state_bytes.load(Ordering::Relaxed);
    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("two")), None, 12_000)
        .expect("send");
    deliver(&mut b, &sent, 12_000);
    // (Not `>= state`: the state's size wobbles by a few bytes from one ratchet
    // step to the next, as OpenMLS serializes secrets as JSON numbers.)
    let rewrite = delta(&a.state_bytes, before) as usize;
    assert!(
        rewrite * 10 >= state * 9,
        "a full rewrite after the failed batch: {rewrite} B of a {state} B state"
    );
    // And the one after is a small delta again.
    let before = a.state_bytes.load(Ordering::Relaxed);
    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("three")), None, 13_000)
        .expect("send");
    deliver(&mut b, &sent, 13_000);
    assert!((delta(&a.state_bytes, before) as usize) * 4 < state);

    // Restart Alice from disk: the lost message is not in her log, and her next
    // message still reaches Bob.
    let (keystore, store) = a.engine.into_parts();
    drop(store);
    let store = RedbStore::open(a.dir.path().join("db.redb")).expect("reopen");
    let mut revived = Engine::new(keystore, store, config(), relay_instance()).expect("revive");
    let texts: Vec<String> = revived
        .history(&ch)
        .expect("history")
        .into_iter()
        .filter_map(|m| match m.content {
            Content::Post(post) => Some(post.text),
            _ => None,
        })
        .collect();
    assert_eq!(texts, vec!["one", "two", "three"]);
    let sent = revived
        .send_op(&ch, Content::Post(Post::text("after")), None, 14_000)
        .expect("send after restart");
    deliver(&mut b, &sent, 14_000);
    assert_eq!(b.engine.history(&ch).expect("history").len(), 4);
}

/// A fork point (rule R18) is revived only to undo key refreshes, so the one an
/// add, a removal or a context change leaves keeps no group state: it only says
/// what left the epoch. Only a key refresh's point holds the state (which grows
/// with the member count and carries that epoch's secrets). Before, every
/// membership change wrote the whole state again, about 13 KB per member.
#[test]
fn only_a_key_refresh_keeps_its_epochs_state_in_a_fork_point() {
    let ch = SpaceId::from_label("general");
    let mut a = node("alice");
    let mut others: Vec<Node> = (0..6).map(|i| node(&format!("m{i}"))).collect();
    let mut now = found_and_add(&mut a, &ch, &mut others[..5]);

    // One more member: an add.
    let before = a.record_bytes.load(Ordering::Relaxed);
    let kp = key_exchange(
        &others[5].engine.publish_key_package(&ch).expect("kp"),
        false,
    );
    a.engine.add_member(&ch, &kp, now).expect("add");
    now += 5_000;
    a.engine.tick(now).expect("tick");
    let add = delta(&a.record_bytes, before);

    // A key refresh.
    let before = a.record_bytes.load(Ordering::Relaxed);
    a.engine.self_update(&ch, now).expect("self update");
    now += 5_000;
    a.engine.tick(now).expect("tick");
    let refresh = delta(&a.record_bytes, before);

    let (_, state) = stored_state_bytes(a, &ch);
    assert!(
        refresh as usize >= state / 2,
        "the key refresh's fork point holds the state: {refresh} of {state} bytes"
    );
    // The add still writes its other records (the Welcome mailbox and the
    // like), but not the group state.
    assert!(
        (add as usize) < state / 10,
        "the add's fork point holds the state: the add wrote {add} record bytes, the state is {state}"
    );
}
