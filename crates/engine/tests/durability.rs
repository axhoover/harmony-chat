// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Fsync budget of the message hot path, against the REAL `RedbStore`.
//!
//! A sent or received chat message touches the store twice (log append + MLS
//! state snapshot); the engine coalesces each call's writes into ONE durable
//! commit via `WriteBatch`. These tests pin that budget — an fsync costs
//! milliseconds on macOS (`F_FULLFSYNC`), so a regression here is directly
//! visible as send/receive latency.

use std::sync::atomic::{AtomicU64, Ordering};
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
    let engine = Engine::new(keystore, store, config(), relay_instance()).expect("engine");
    Node {
        engine,
        commits,
        state_writes,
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
    let ch = SpaceId("general".to_string());
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&ch).expect("create");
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

/// A DIRECT catch-up batch replays every frame it carries (each a log append +
/// receive-ratchet snapshot) and persists the cursor: all of it costs ONE
/// durable commit, the same budget as a single live receive.
#[test]
fn applying_a_direct_catch_up_batch_costs_one_durable_commit() {
    let ch = SpaceId("general".to_string());
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&ch).expect("create");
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
    let ch = SpaceId("general".to_string());
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&ch).expect("create");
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
    let ch = SpaceId("general".to_string());
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&ch).expect("create");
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
