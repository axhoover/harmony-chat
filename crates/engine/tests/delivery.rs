//! Per-device op numbering, explicit acknowledgements and delivery marks
//! (docs/sync-model.md D4, D5 and R2).
//!
//! Deterministic and offline: in-memory engines shuttle frames by hand, and a
//! "lost" frame is simply one the test does not deliver.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use harmony_core_types::{
    Content, IdentityId, Message, Post, RepairAsk, RepairOp, SendTime, Signal, SpaceId,
};
use harmony_engine::{Engine, EngineConfig, EngineEvent, EngineStep, KeyExchange, RelayInstance};
use harmony_identity::Keystore;
use harmony_store::MemoryStore;
use tempfile::TempDir;

fn relay_instance() -> RelayInstance {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    RelayInstance(bytes)
}

fn config() -> EngineConfig {
    EngineConfig {
        settle_window_ms: 1_000,
        passive_settle_window_ms: 1,
        ttl_ms: 600_000,
        relay_enabled: true,
        ..EngineConfig::default()
    }
}

fn space() -> SpaceId {
    SpaceId([9u8; 32])
}

struct Dev {
    engine: Engine<MemoryStore>,
    id: IdentityId,
    _dir: TempDir,
}

fn new_account(name: &str) -> Dev {
    let dir = tempfile::tempdir().unwrap();
    let keystore = Keystore::create(dir.path().join("keystore.json"), name, "pw").unwrap();
    let id = keystore.identity();
    let engine = Engine::new(keystore, MemoryStore::new(), config(), relay_instance()).unwrap();
    Dev {
        engine,
        id,
        _dir: dir,
    }
}

fn deliver(step: &EngineStep, to: &mut Dev, from: &IdentityId, now: u64) -> EngineStep {
    let mut acc = EngineStep::default();
    for out in step.outbound() {
        acc.append(
            to.engine
                .handle_inbound(&out.space, from, &out.frame, now)
                .unwrap(),
        );
    }
    acc
}

fn post(text: &str) -> Content {
    Content::Post(Post::text(text))
}

fn has_post(dev: &Dev, text: &str) -> bool {
    dev.engine
        .history(&space())
        .unwrap()
        .iter()
        .any(|m| m.content.post().is_some_and(|p| p.text == text))
}

fn delivered(step: &EngineStep) -> usize {
    step.events
        .iter()
        .filter(|e| matches!(e, EngineEvent::MessageDelivered { .. }))
        .count()
}

/// Alice founds the space and adds Bob; both are at the same epoch.
fn pair() -> (Dev, Dev) {
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    alice.engine.create_space(&space(), "s").unwrap();
    let kp = bob
        .engine
        .publish_key_package(&space())
        .unwrap()
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .unwrap();
    alice.engine.add_member(&space(), &kp, 1_000).unwrap();
    let finalized = alice.engine.tick(1_000).unwrap();
    let welcome = finalized
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .unwrap();
    bob.engine
        .join_from_welcome(&space(), &welcome, 1_000)
        .unwrap();
    (alice, bob)
}

#[test]
fn an_op_bob_acknowledges_is_marked_received_and_no_longer_tracked() {
    let (mut alice, mut bob) = pair();
    let sent = alice
        .engine
        .send_op(&space(), post("hi"), None, 2_000)
        .unwrap();
    assert_eq!(alice.engine.last_op_seq(&space()), 1);
    assert_eq!(alice.engine.undelivered_ops(&space()), 1);
    deliver(&sent, &mut bob, &alice.id.clone(), 2_000);
    assert!(has_post(&bob, "hi"));
    assert!(bob
        .engine
        .held_ops(&space(), &alice.engine.device_id())
        .contains(1));

    // Bob's next tick acknowledges what he holds; Alice reads it.
    let ack = bob.engine.tick(3_000).unwrap();
    let read = deliver(&ack, &mut alice, &bob.id.clone(), 3_000);
    assert_eq!(delivered(&read), 1, "{:?}", read.events);
    assert_eq!(alice.engine.undelivered_ops(&space()), 0);

    // At most once: a repeated acknowledgement marks nothing again.
    let again = bob.engine.tick(70_000).unwrap();
    let read = deliver(&again, &mut alice, &bob.id.clone(), 70_000);
    assert_eq!(delivered(&read), 0);
}

#[test]
fn an_op_lost_on_the_way_is_resent_when_an_acknowledgement_lacks_it() {
    let (mut alice, mut bob) = pair();
    // The first post never reaches Bob; the second does.
    let _lost = alice
        .engine
        .send_op(&space(), post("lost"), None, 2_000)
        .unwrap();
    let kept = alice
        .engine
        .send_op(&space(), post("kept"), None, 2_100)
        .unwrap();
    deliver(&kept, &mut bob, &alice.id.clone(), 2_100);
    assert!(!has_post(&bob, "lost"));

    // Bob acknowledges early: too soon after the send to call it lost.
    let early = bob.engine.tick(3_000).unwrap();
    let read = deliver(&early, &mut alice, &bob.id.clone(), 3_000);
    assert!(read.outbound().is_empty(), "no resend inside the grace");
    assert_eq!(delivered(&read), 1, "the second post counts as received");

    // A minute later Bob's heartbeat still lacks it: Alice resends it, with
    // the same number, under the current epoch.
    let later = bob.engine.tick(64_000).unwrap();
    let read = deliver(&later, &mut alice, &bob.id.clone(), 64_000);
    assert!(
        !read.outbound().is_empty(),
        "Alice resends the missing op: {:?}",
        read.events
    );
    deliver(&read, &mut bob, &alice.id.clone(), 64_000);
    assert!(has_post(&bob, "lost"));
    let held = bob.engine.held_ops(&space(), &alice.engine.device_id());
    assert!(held.contains(1) && held.contains(2));
    assert_eq!(
        alice.engine.last_op_seq(&space()),
        2,
        "a resend keeps its number"
    );

    // Bob's next acknowledgement settles it.
    let ack = bob.engine.tick(70_000).unwrap();
    let read = deliver(&ack, &mut alice, &bob.id.clone(), 70_000);
    assert_eq!(delivered(&read), 1);
    assert_eq!(alice.engine.undelivered_ops(&space()), 0);
}

#[test]
fn a_resend_of_an_op_already_held_is_not_surfaced_twice() {
    let (mut alice, mut bob) = pair();
    let sent = alice
        .engine
        .send_op(&space(), post("once"), None, 2_000)
        .unwrap();
    deliver(&sent, &mut bob, &alice.id.clone(), 2_000);
    // Bob's acknowledgements never reach Alice, and she resends on a (fake)
    // acknowledgement from long ago: here, by re-dispatching the stored op.
    let id = alice.engine.history(&space()).unwrap()[0].id.clone();
    let again = alice.engine.resend(&space(), &id, 80_000).unwrap();
    let got = deliver(&again, &mut bob, &alice.id.clone(), 80_000);
    assert!(
        !got.events
            .iter()
            .any(|e| matches!(e, EngineEvent::MessageReceived(_))),
        "{:?}",
        got.events
    );
}

#[test]
fn a_gap_in_a_devices_numbering_asks_for_catch_up() {
    let (mut alice, mut bob) = pair();
    let first = alice
        .engine
        .send_op(&space(), post("1"), None, 2_000)
        .unwrap();
    let _second = alice
        .engine
        .send_op(&space(), post("2"), None, 2_100)
        .unwrap();
    let third = alice
        .engine
        .send_op(&space(), post("3"), None, 2_200)
        .unwrap();
    let a = alice.id.clone();
    let got = deliver(&first, &mut bob, &a, 2_000);
    assert!(!got
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::GapDetected { .. })));
    let got = deliver(&third, &mut bob, &a, 2_200);
    assert!(
        got.events
            .iter()
            .any(|e| matches!(e, EngineEvent::GapDetected { .. })),
        "{:?}",
        got.events
    );
    assert!(!got.outbound().is_empty(), "a catch-up request goes out");
    assert_eq!(
        bob.engine
            .held_ops(&space(), &alice.engine.device_id())
            .missing(8),
        vec![2]
    );
}

#[test]
fn a_tail_bob_never_got_shows_in_alices_acknowledgement() {
    let (mut alice, mut bob) = pair();
    let a = alice.id.clone();
    let first = alice
        .engine
        .send_op(&space(), post("1"), None, 2_000)
        .unwrap();
    deliver(&first, &mut bob, &a, 2_000);
    // The second post is lost, and nothing follows it: only Alice's own
    // acknowledgement (every op she sent) shows Bob the tail.
    let _lost = alice
        .engine
        .send_op(&space(), post("2"), None, 2_100)
        .unwrap();
    let ack = alice.engine.tick(3_000).unwrap();
    let got = deliver(&ack, &mut bob, &a, 3_000);
    assert!(
        got.events
            .iter()
            .any(|e| matches!(e, EngineEvent::GapDetected { .. })),
        "{:?}",
        got.events
    );
}

#[test]
fn ops_sent_before_a_device_joined_are_neither_asked_for_nor_resent() {
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    alice.engine.create_space(&space(), "s").unwrap();
    // Alice posts while alone.
    alice
        .engine
        .send_op(&space(), post("before"), None, 500)
        .unwrap();
    let kp = bob
        .engine
        .publish_key_package(&space())
        .unwrap()
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .unwrap();
    alice.engine.add_member(&space(), &kp, 1_000).unwrap();
    let welcome = alice
        .engine
        .tick(1_000)
        .unwrap()
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .unwrap();
    bob.engine
        .join_from_welcome(&space(), &welcome, 1_000)
        .unwrap();
    let a = alice.id.clone();
    let b = bob.id.clone();
    // Bob hears Alice's acknowledgement (her head is 1) before any op of hers.
    let ack = alice.engine.tick(2_000).unwrap();
    let got = deliver(&ack, &mut bob, &a, 2_000);
    assert!(!got
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::GapDetected { .. })));
    // Bob's acknowledgements lack it, and Alice never resends it.
    for now in [70_000, 140_000, 210_000] {
        let ack = bob.engine.tick(now).unwrap();
        let read = deliver(&ack, &mut alice, &b, now);
        assert!(read.outbound().is_empty(), "{:?}", read.events);
    }
    assert!(!has_post(&bob, "before"));
}

#[test]
fn the_op_counter_survives_leaving_and_rejoining() {
    let mut alice = new_account("alice");
    alice.engine.create_space(&space(), "s").unwrap();
    alice
        .engine
        .send_op(&space(), post("1"), None, 500)
        .unwrap();
    alice
        .engine
        .send_op(&space(), post("2"), None, 600)
        .unwrap();
    assert_eq!(alice.engine.last_op_seq(&space()), 2);
    alice.engine.leave_space(&space()).unwrap();
    alice.engine.create_space(&space(), "s").unwrap();
    alice
        .engine
        .send_op(&space(), post("3"), None, 700)
        .unwrap();
    assert_eq!(
        alice.engine.last_op_seq(&space()),
        3,
        "a rejoined device never reuses a number its old peers hold"
    );
}

/// Restart `dev`'s engine on the same keystore and store.
fn restart(dev: &mut Dev) {
    let scratch = tempfile::tempdir().unwrap();
    let placeholder = {
        let keystore = Keystore::create(scratch.path().join("keystore.json"), "x", "pw").unwrap();
        Engine::new(keystore, MemoryStore::new(), config(), relay_instance()).unwrap()
    };
    let engine = std::mem::replace(&mut dev.engine, placeholder);
    let (keystore, store) = engine.into_parts();
    dev.engine = Engine::new(keystore, store, config(), relay_instance()).unwrap();
}

/// What Alice tracks of her sent ops survives a restart, op by op: an op that
/// never reached Bob is still resent when his acknowledgement lacks it, one he
/// acknowledged before the restart stays settled, and the counter goes on from
/// where it was.
#[test]
fn sent_ops_are_still_tracked_and_resent_after_a_restart() {
    let (mut alice, mut bob) = pair();
    let _lost = alice
        .engine
        .send_op(&space(), post("lost"), None, 2_000)
        .unwrap();
    let kept = alice
        .engine
        .send_op(&space(), post("kept"), None, 2_100)
        .unwrap();
    deliver(&kept, &mut bob, &alice.id.clone(), 2_100);
    let early = bob.engine.tick(3_000).unwrap();
    let read = deliver(&early, &mut alice, &bob.id.clone(), 3_000);
    assert_eq!(delivered(&read), 1, "the second post counts as received");

    restart(&mut alice);
    assert_eq!(alice.engine.last_op_seq(&space()), 2);
    // Bob, the only other device, holds the second: no longer tracked.
    assert_eq!(alice.engine.undelivered_ops(&space()), 1);

    // A minute later Bob's heartbeat still lacks the first: Alice resends it,
    // with its number, and does not mark the second received again.
    let later = bob.engine.tick(64_000).unwrap();
    let read = deliver(&later, &mut alice, &bob.id.clone(), 64_000);
    assert_eq!(delivered(&read), 0, "{:?}", read.events);
    assert!(!read.outbound().is_empty(), "Alice resends the missing op");
    deliver(&read, &mut bob, &alice.id.clone(), 64_000);
    assert!(has_post(&bob, "lost"));
    let ack = bob.engine.tick(70_000).unwrap();
    let read = deliver(&ack, &mut alice, &bob.id.clone(), 70_000);
    assert_eq!(delivered(&read), 1);
    assert_eq!(alice.engine.undelivered_ops(&space()), 0);

    restart(&mut alice);
    assert_eq!(
        alice.engine.undelivered_ops(&space()),
        0,
        "settled ops stay gone"
    );
    alice
        .engine
        .send_op(&space(), post("next"), None, 71_000)
        .unwrap();
    assert_eq!(alice.engine.last_op_seq(&space()), 3);
}

/// Alice founds the space and adds Bob, then Carol; all three at one epoch.
fn trio() -> (Dev, Dev, Dev) {
    trio_with(|_, _| {})
}

/// [`trio`], running `before` once Alice and Bob are in and Carol is not yet.
fn trio_with(before: impl FnOnce(&mut Dev, &mut Dev)) -> (Dev, Dev, Dev) {
    let (mut alice, mut bob) = pair();
    before(&mut alice, &mut bob);
    let mut carol = new_account("carol");
    let kp = carol
        .engine
        .publish_key_package(&space())
        .unwrap()
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .unwrap();
    let commit = alice.engine.add_member(&space(), &kp, 1_100).unwrap();
    let a = alice.id.clone();
    deliver(&commit, &mut bob, &a, 1_100);
    let finalized = alice.engine.tick(2_200).unwrap();
    // Bob applies the add once his own short settle window has passed.
    bob.engine.tick(2_200).unwrap();
    let welcome = finalized
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .unwrap();
    carol
        .engine
        .join_from_welcome(&space(), &welcome, 2_200)
        .unwrap();
    assert_eq!(alice.engine.epoch(&space()), carol.engine.epoch(&space()));
    assert_eq!(bob.engine.epoch(&space()), carol.engine.epoch(&space()));
    (alice, bob, carol)
}

/// Repair from any member's copy (docs/sync-model.md rule R16): Carol misses
/// one of Alice's posts, Alice is gone before she could resend it, and the
/// space moves on to a new epoch. Bob, who holds it, serves it, and Carol
/// takes it because Alice's next post links to it.
#[test]
fn a_missed_op_is_repaired_from_another_members_copy_when_its_author_is_gone() {
    let (mut alice, mut bob, mut carol) = trio();
    let (a, b) = (alice.id.clone(), bob.id.clone());
    let mut posts = Vec::new();
    for (i, text) in ["first", "lost", "kept"].iter().enumerate() {
        posts.push(
            alice
                .engine
                .send_op(&space(), post(text), None, 3_000 + i as u64)
                .unwrap(),
        );
    }
    for (i, step) in posts.iter().enumerate() {
        deliver(step, &mut bob, &a, 3_010);
        if i != 1 {
            deliver(step, &mut carol, &a, 3_010);
        }
    }
    assert!(has_post(&bob, "lost") && !has_post(&carol, "lost"));
    // From here on Alice is gone: nothing of hers is ticked or delivered.

    // Bob rotates his keys: the epoch of Alice's posts is over, so nobody can
    // decrypt them again from a buffer.
    let update = bob.engine.self_update(&space(), 4_000).unwrap();
    deliver(&update, &mut carol, &b, 4_000);
    let ack = bob.engine.tick(5_100).unwrap();
    carol.engine.tick(5_100).unwrap();
    assert_eq!(bob.engine.epoch(&space()), carol.engine.epoch(&space()));

    // Bob says what he holds (his tick's acknowledgement); Carol reads it.
    deliver(&ack, &mut carol, &b, 6_000);

    // Carol asks once the author has had its chance to resend.
    carol.engine.tick(6_000).unwrap();
    let ask = carol.engine.tick(40_000).unwrap();
    assert!(!ask.outbound().is_empty(), "Carol asks a member for the op");
    let served = deliver(&ask, &mut bob, &carol.id.clone(), 40_000);
    assert!(!served.outbound().is_empty(), "Bob serves it from his log");
    let got = deliver(&served, &mut carol, &b, 40_000);
    assert!(has_post(&carol, "lost"), "{:?}", got.events);
    assert!(carol
        .engine
        .held_ops(&space(), &alice.engine.device_id())
        .contains(2));
    // Served again, it is taken only once.
    let again = deliver(&served, &mut carol, &b, 40_001);
    assert!(!again
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::MessageReceived(_))));
}

/// Deliver one sealed signal (`out`) from `from` to `to`.
fn deliver_out(
    out: &harmony_engine::Outbound,
    to: &mut Dev,
    from: &IdentityId,
    now: u64,
) -> EngineStep {
    to.engine
        .handle_inbound(&out.space, from, &out.frame, now)
        .unwrap()
}

/// Security review of rule R16, finding 1: every current member reads a served
/// op, so a member serves only ops sent once every current member was seated.
/// Carol, who joined after Alice's first posts, asks Bob for them with a
/// crafted ask and gets nothing; the same ask for a post sent after she joined
/// is served.
#[test]
fn a_newcomer_cannot_pull_ops_sent_before_it_joined() {
    let (mut alice, mut bob, mut carol) = trio_with(|alice, bob| {
        let a = alice.id.clone();
        for text in ["old one", "old two", "old three"] {
            let step = alice
                .engine
                .send_op(&space(), post(text), None, 1_050)
                .unwrap();
            deliver(&step, bob, &a, 1_050);
        }
    });
    assert_eq!(alice.engine.last_op_seq(&space()), 3);
    let (a, c) = (alice.id.clone(), carol.id.clone());
    for text in ["new one", "new two"] {
        let step = alice
            .engine
            .send_op(&space(), post(text), None, 3_000)
            .unwrap();
        deliver(&step, &mut bob, &a, 3_000);
    }
    let ask = |from, below| {
        Signal::RepairAsk(RepairAsk {
            sent_ms: 0,
            holder: bob.engine.device_id(),
            device: alice.engine.device_id(),
            from,
            below,
        })
    };
    let (old, new) = (ask(1, 3), ask(4, 5));
    let out = carol.engine.seal_signal_for_test(&space(), &old).unwrap();
    let served = deliver_out(&out, &mut bob, &c, 10_000);
    assert!(
        served.outbound().is_empty(),
        "ops from before Carol joined are not served"
    );
    let out = carol.engine.seal_signal_for_test(&space(), &new).unwrap();
    let served = deliver_out(&out, &mut bob, &c, 20_000);
    assert_eq!(
        served.outbound().len(),
        1,
        "an op Carol could read is served"
    );
}

/// Security review of rule R16, finding 2: an op past its epoch's Lamport cap
/// is dropped by every member, and must not vouch for a served op either, or a
/// member could slip an op stamped near the top of the clock past the cap and
/// pin everyone's clock (F8, L1).
#[test]
fn an_op_dropped_past_the_cap_does_not_vouch_for_a_served_op() {
    let (mut alice, mut bob) = pair();
    let a = alice.id.clone();
    let first = alice
        .engine
        .send_op(&space(), post("first"), None, 2_000)
        .unwrap();
    deliver(&first, &mut bob, &a, 2_000);
    assert_eq!(alice.engine.last_op_seq(&space()), 1);
    let first_id = alice
        .engine
        .history(&space())
        .unwrap()
        .iter()
        .find(|m| m.content.post().is_some_and(|p| p.text == "first"))
        .unwrap()
        .id
        .clone();
    let chain1 = Engine::<MemoryStore>::op_chain_for_test(&first_id, 1, None);
    let crafted = |logical: u64, text: &str| {
        let content = post(text);
        Message {
            id: Engine::<MemoryStore>::message_id_for_test(&a, &space(), logical, &content)
                .unwrap(),
            space: space(),
            author: a.clone(),
            time: SendTime {
                logical,
                wall_clock_ms: 2_100,
            },
            content,
            lifetime_ms: None,
        }
    };
    // Op 2 is never sent live; op 3, stamped past the cap, links to it.
    let pinned = crafted(u64::MAX - 2, "pinned");
    let anchor = crafted(u64::MAX - 1, "anchor");
    let chain2 = Engine::<MemoryStore>::op_chain_for_test(&pinned.id, 2, Some(&chain1));
    let out = alice
        .engine
        .encrypt_linked_op_for_test(&anchor, 3, Some(chain2))
        .unwrap();
    deliver_out(&out, &mut bob, &a, 2_100);
    assert!(!has_post(&bob, "anchor"), "past the cap: dropped");
    // Alice serves op 2 unasked.
    let served = Signal::RepairOp(RepairOp {
        device: alice.engine.device_id(),
        seq: 2,
        prev: Some(chain1),
        author: a.clone(),
        wire: Engine::<MemoryStore>::wire_bytes_for_test(&pinned).unwrap(),
    });
    let out = alice
        .engine
        .seal_signal_for_test(&space(), &served)
        .unwrap();
    deliver_out(&out, &mut bob, &a, 2_200);
    assert!(
        !has_post(&bob, "pinned"),
        "a dropped op vouches for nothing"
    );
    // Bob's clock is not pinned: his next post is stamped low.
    bob.engine
        .send_op(&space(), post("still fine"), None, 2_300)
        .unwrap();
    let logical = bob
        .engine
        .history(&space())
        .unwrap()
        .iter()
        .find(|m| m.content.post().is_some_and(|p| p.text == "still fine"))
        .unwrap()
        .time
        .logical;
    assert!(logical < 1 << 40, "clock pinned at {logical}");
}

/// Rule R17: a read mark names ops by their author device's number, which is
/// the same on every device, so a mark made on one device clears the same ops
/// on another that merges it (here Carol's engine stands in for Alice's second
/// device), and an op neither has seen stays unread on both.
#[test]
fn a_read_mark_from_another_device_clears_the_same_ops() {
    let (mut alice, mut bob, mut carol) = trio();
    let b = bob.id.clone();
    let general = harmony_core_types::ChannelId::GENERAL;
    for text in ["one", "two", "three"] {
        let step = bob
            .engine
            .send_op(&space(), post(text), None, 3_000)
            .unwrap();
        deliver(&step, &mut alice, &b, 3_000);
        deliver(&step, &mut carol, &b, 3_000);
    }
    assert_eq!(
        carol
            .engine
            .unread_lines(&space(), &general, 50)
            .unwrap()
            .len(),
        3
    );
    let mark = alice.engine.mark_read(&space(), &general).unwrap().unwrap();
    assert!(
        alice
            .engine
            .mark_read(&space(), &general)
            .unwrap()
            .is_none(),
        "nothing new"
    );
    assert!(carol
        .engine
        .merge_read_mark(&space(), &general, &mark)
        .unwrap());
    assert!(carol
        .engine
        .unread_lines(&space(), &general, 50)
        .unwrap()
        .is_empty());
    let step = bob
        .engine
        .send_op(&space(), post("four"), None, 4_000)
        .unwrap();
    deliver(&step, &mut alice, &b, 4_000);
    deliver(&step, &mut carol, &b, 4_000);
    for dev in [&mut alice, &mut carol] {
        let unread = dev.engine.unread_lines(&space(), &general, 50).unwrap();
        assert_eq!(unread.len(), 1);
        assert_eq!(unread[0].content.post().unwrap().text, "four");
    }
}

#[test]
fn a_device_whose_acknowledgements_stop_counts_as_quiet() {
    let (mut alice, mut bob) = pair();
    let bob_device = bob.engine.device_id();
    // Never heard: quiet (a split overlay may hide it).
    assert_eq!(
        alice.engine.quiet_devices(&space(), 2_000, 150_000),
        vec![bob_device]
    );
    let ack = bob.engine.tick(3_000).unwrap();
    deliver(&ack, &mut alice, &bob.id.clone(), 3_000);
    // Heard within the window: not quiet; past it: quiet again.
    assert!(alice
        .engine
        .quiet_devices(&space(), 153_000, 150_000)
        .is_empty());
    assert_eq!(
        alice.engine.quiet_devices(&space(), 153_001, 150_000),
        vec![bob_device]
    );
    // Our own device is never listed.
    assert!(!bob
        .engine
        .quiet_devices(&space(), 4_000, 150_000)
        .contains(&bob_device));
}

/// Security review of v0.3.3 (D4 resend): with post history switched off, a
/// newcomer must not read posts sent before it joined. A resend goes to the
/// whole space under the CURRENT epoch, so Alice resending a post Bob missed
/// before Carol joined would hand it to Carol too. The resend waits instead
/// (repair, R16, already refuses the same ops for the same reason).
#[test]
fn a_resend_does_not_show_a_newcomer_posts_from_before_it_joined() {
    use harmony_core_types::PolicyChange;
    let (mut alice, mut bob, mut carol) = trio_with(|alice, bob| {
        let a = alice.id.clone();
        let off = alice
            .engine
            .send_op(
                &space(),
                Content::Policy(PolicyChange::ShareHistory(false)),
                None,
                1_040,
            )
            .unwrap();
        deliver(&off, bob, &a, 1_040);
        // Bob never gets this one.
        alice
            .engine
            .send_op(&space(), post("before carol"), None, 1_050)
            .unwrap();
    });
    let (a, b) = (alice.id.clone(), bob.id.clone());
    // A minute on, Bob's acknowledgement still lacks it.
    let ack = bob.engine.tick(70_000).unwrap();
    let read = deliver(&ack, &mut alice, &b, 70_000);
    deliver(&read, &mut carol, &a, 70_000);
    assert!(
        !has_post(&carol, "before carol"),
        "Carol joined with history off and must not read Alice's older post"
    );
}
