// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Healing a split (docs/sync-model.md rule R18, DEFERRED.md #6): two members
//! that each finalized their own commit for the same epoch end up in ONE group
//! once they hear each other's commit, whichever side restarted meanwhile; and a
//! member removed since cannot use an old commit to undo the removal.

use harmony_core_types::{Content, IdentityId, Post, SpaceId};
use harmony_engine::{
    CommitIntent, Engine, EngineConfig, EngineEvent, EngineStep, KeyExchange, RelayInstance,
};
use harmony_identity::Keystore;
use harmony_store::MemoryStore;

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
        relay_enabled: true,
        ..EngineConfig::default()
    }
}

struct Node {
    engine: Engine<MemoryStore>,
    id: IdentityId,
}

fn node(name: &str) -> Node {
    let dir = tempfile::tempdir().unwrap();
    let keystore = Keystore::create(dir.path().join("keystore.json"), name, "pw").unwrap();
    let id = keystore.identity();
    let engine = Engine::new(keystore, MemoryStore::new(), config(), relay_instance()).unwrap();
    Node { engine, id }
}

fn restart(n: Node) -> Node {
    let (keystore, store) = n.engine.into_parts();
    let engine = Engine::new(keystore, store, config(), relay_instance()).unwrap();
    Node { engine, id: n.id }
}

fn space() -> SpaceId {
    SpaceId::from_label("fork")
}

fn deliver(step: &EngineStep, to: &mut Node, from: &IdentityId, now: u64) -> EngineStep {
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

/// The MLS bytes of the (one) commit `step` broadcasts.
fn commit_bytes(step: &EngineStep) -> Vec<u8> {
    use harmony_relay::TAG_LIVE;
    step.outbound()
        .into_iter()
        .find(|o| o.frame.first() == Some(&TAG_LIVE))
        .map(|o| o.frame[1..].to_vec())
        .expect("a commit")
}

fn hash(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// `founder` creates the space and adds each of `others`, one finalized add at
/// a time, every member applying every commit.
fn found(founder: &mut Node, others: &mut [&mut Node], now: &mut u64) {
    let ch = space();
    founder.engine.create_space(&ch, "fork").unwrap();
    for i in 0..others.len() {
        let published = others[i].engine.publish_key_package(&ch).unwrap();
        let kp = published
            .key_exchange()
            .into_iter()
            .find_map(|k| match k {
                KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .unwrap();
        let add = founder.engine.add_member(&ch, &kp, *now).unwrap();
        for seated in others[..i].iter_mut() {
            deliver(&add, seated, &founder.id, *now);
        }
        *now += 2_000;
        let done = founder.engine.tick(*now).unwrap();
        let welcome = done
            .key_exchange()
            .into_iter()
            .find_map(|k| match k {
                KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .unwrap();
        others[i]
            .engine
            .join_from_welcome(&ch, &welcome, *now)
            .unwrap();
        for seated in others[..i].iter_mut() {
            seated.engine.tick(*now).unwrap();
        }
    }
}

fn same_group(a: &Node, b: &Node) -> bool {
    let ch = space();
    a.engine.epoch_authenticator(&ch).is_some()
        && a.engine.epoch_authenticator(&ch) == b.engine.epoch_authenticator(&ch)
}

fn says(step: &EngineStep, text: &str) -> bool {
    step.events.iter().any(|e| {
        matches!(e, EngineEvent::MessageReceived(m)
            if matches!(&m.content, Content::Post(p) if p.text == text))
    })
}

/// Alice and Bob each self-update in the same epoch and neither hears the
/// other before its settle window ends: both finalize, and the space is split.
/// Returns their commits (MLS bytes).
fn split(a: &mut Node, b: &mut Node, now: &mut u64) -> (Vec<u8>, Vec<u8>) {
    let ch = space();
    let a_step = a.engine.self_update(&ch, *now).unwrap();
    let b_step = b.engine.self_update(&ch, *now).unwrap();
    *now += 2_000;
    a.engine.tick(*now).unwrap();
    b.engine.tick(*now).unwrap();
    assert_eq!(a.engine.epoch(&ch), b.engine.epoch(&ch));
    assert!(!same_group(a, b), "the two sides are split");
    (commit_bytes(&a_step), commit_bytes(&b_step))
}

/// Hand `commit` (MLS bytes) to `to` as a live frame.
fn hand(commit: &[u8], to: &mut Node, from: &IdentityId, now: u64) -> EngineStep {
    let mut frame = vec![harmony_relay::TAG_LIVE];
    frame.extend_from_slice(commit);
    to.engine
        .handle_inbound(&space(), from, &frame, now)
        .unwrap()
}

fn rejected_self_update(step: &EngineStep) -> bool {
    step.events.iter().any(|e| {
        matches!(
            e,
            EngineEvent::CommitRejected {
                intent: CommitIntent::SelfUpdate,
                ..
            }
        )
    })
}

#[test]
fn two_members_who_finalized_different_commits_end_up_in_one_group() {
    let ch = space();
    let (mut a, mut b) = (node("alice"), node("bob"));
    let mut now = 1_000;
    found(&mut a, &mut [&mut b], &mut now);
    let (a_commit, b_commit) = split(&mut a, &mut b, &mut now);

    now += 100;
    let at_a = hand(&b_commit, &mut a, &b.id, now);
    let at_b = hand(&a_commit, &mut b, &a.id, now);
    assert!(same_group(&a, &b), "the split healed");
    // The side whose commit lost hands its intent back, once.
    let a_lost = hash(&b_commit) < hash(&a_commit);
    assert_eq!(rejected_self_update(&at_a), a_lost);
    assert_eq!(rejected_self_update(&at_b), !a_lost);

    // And they read each other again.
    now += 100;
    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("hello again")), None, now)
        .unwrap();
    assert!(says(&deliver(&sent, &mut b, &a.id, now), "hello again"));
    let sent = b
        .engine
        .send_op(&ch, Content::Post(Post::text("hi")), None, now)
        .unwrap();
    assert!(says(&deliver(&sent, &mut a, &b.id, now), "hi"));
}

#[test]
fn a_split_heals_after_both_sides_restarted() {
    let (mut a, mut b) = (node("alice"), node("bob"));
    let mut now = 1_000;
    found(&mut a, &mut [&mut b], &mut now);
    let (a_commit, b_commit) = split(&mut a, &mut b, &mut now);
    let (mut a, mut b) = (restart(a), restart(b));
    now += 100;
    hand(&b_commit, &mut a, &b.id, now);
    hand(&a_commit, &mut b, &a.id, now);
    assert!(same_group(&a, &b), "the split healed after a restart");
}

#[test]
fn a_post_made_on_the_losing_side_still_reaches_the_winning_side() {
    let ch = space();
    let (mut a, mut b) = (node("alice"), node("bob"));
    let mut now = 1_000;
    found(&mut a, &mut [&mut b], &mut now);
    let (a_commit, b_commit) = split(&mut a, &mut b, &mut now);
    // Whoever's commit loses posts while still on its own side.
    let a_lost = hash(&b_commit) < hash(&a_commit);
    let (loser, winner, winning) = if a_lost {
        (&mut a, &mut b, b_commit)
    } else {
        (&mut b, &mut a, a_commit)
    };
    now += 100;
    let post = loser
        .engine
        .send_op(&ch, Content::Post(Post::text("lost?")), None, now)
        .unwrap();
    assert!(!says(&deliver(&post, winner, &loser.id, now), "lost?"));
    hand(&winning, loser, &winner.id, now);
    assert!(same_group(loser, winner));

    // The acknowledgements (D4) bring it across: the winner's lacks the post,
    // so the loser sends it again on the winning side.
    let mut got = false;
    for _ in 0..6 {
        now += 31_000;
        let from_winner = winner.engine.tick(now).unwrap();
        // Reading the winner's acknowledgement is what makes the loser resend.
        let mut from_loser = deliver(&from_winner, loser, &winner.id, now);
        from_loser.append(loser.engine.tick(now).unwrap());
        got |= says(&deliver(&from_loser, winner, &loser.id, now), "lost?");
    }
    assert!(got, "the post made on the losing side never arrived");
}

/// Bob stages a self-update and keeps it. Alice self-updates in the same epoch
/// (Carol follows), then removes Bob. Bob's old commit, handed in later, must
/// not take Alice and Carol back to a group with Bob in it, even when its hash
/// would win the epoch.
#[test]
fn a_removed_member_cannot_undo_its_removal_with_an_old_commit() {
    let ch = space();
    let mut meaningful = false;
    for _ in 0..16 {
        let (mut a, mut b, mut c) = (node("alice"), node("bob"), node("carol"));
        let mut now = 1_000;
        found(&mut a, &mut [&mut b, &mut c], &mut now);

        let bobs = commit_bytes(&b.engine.self_update(&ch, now).unwrap());
        let alices_step = a.engine.self_update(&ch, now).unwrap();
        let alices = commit_bytes(&alices_step);
        deliver(&alices_step, &mut c, &a.id, now);
        now += 2_000;
        a.engine.tick(now).unwrap();
        c.engine.tick(now).unwrap();
        let removal = a.engine.remove_member(&ch, &b.id, now).unwrap();
        deliver(&removal, &mut c, &a.id, now);
        now += 2_000;
        a.engine.tick(now).unwrap();
        c.engine.tick(now).unwrap();
        assert!(same_group(&a, &c));
        assert!(!a.engine.is_member(&ch, &b.id));

        now += 100;
        hand(&bobs, &mut a, &b.id, now);
        hand(&bobs, &mut c, &b.id, now);
        assert!(!a.engine.is_member(&ch, &b.id), "Bob is back for Alice");
        assert!(!c.engine.is_member(&ch, &b.id), "Bob is back for Carol");
        assert!(same_group(&a, &c));
        if hash(&bobs) < hash(&alices) {
            meaningful = true;
            break;
        }
    }
    assert!(
        meaningful,
        "no run where Bob's commit had the smaller hash (1 in 65536)"
    );
}

/// Security review of PR 86: Alice removes Carol while Bob, still a member,
/// refreshes his keys in the same epoch and keeps his own commit. Bob's commit
/// reaches Alice late with the smaller hash. A rollback would put Carol back
/// (Bob could also grind such a commit on purpose), so Alice keeps the removal:
/// a rollback never undoes a change of members, roles or settings.
#[test]
fn a_member_cannot_roll_back_someone_elses_removal() {
    let ch = space();
    let mut meaningful = false;
    for _ in 0..16 {
        let (mut a, mut b, mut c) = (node("alice"), node("bob"), node("carol"));
        let mut now = 1_000;
        found(&mut a, &mut [&mut b, &mut c], &mut now);

        let bobs_step = b.engine.self_update(&ch, now).unwrap();
        let bobs = commit_bytes(&bobs_step);
        let removal = a.engine.remove_member(&ch, &c.id, now).unwrap();
        let alices = commit_bytes(&removal);
        now += 2_000;
        a.engine.tick(now).unwrap();
        b.engine.tick(now).unwrap();
        assert!(!a.engine.is_member(&ch, &c.id));
        assert!(!same_group(&a, &b), "the two sides are split");

        now += 100;
        hand(&bobs, &mut a, &b.id, now);
        assert!(!a.engine.is_member(&ch, &c.id), "Carol is back for Alice");
        if hash(&bobs) < hash(&alices) {
            meaningful = true;
            break;
        }
    }
    assert!(
        meaningful,
        "no run where Bob's commit had the smaller hash (1 in 65536)"
    );
}

/// A frame that looks like a winning commit for the fork epoch but does not
/// apply there (here: a damaged copy) arrives just before the real winner.
/// The failed revive must not make the device drop the real winner for good:
/// catch-up does not hand a commit over twice, so it would stay split. The
/// winner is kept and tried again on a later tick.
#[test]
fn a_winning_commit_right_after_a_bad_one_still_heals_the_split() {
    let (mut a, mut b) = (node("alice"), node("bob"));
    let mut now = 1_000;
    found(&mut a, &mut [&mut b], &mut now);
    let (a_commit, b_commit) = split(&mut a, &mut b, &mut now);
    let a_lost = hash(&b_commit) < hash(&a_commit);
    let (loser, winner, winning, losing) = if a_lost {
        (&mut a, &mut b, b_commit, a_commit)
    } else {
        (&mut b, &mut a, a_commit, b_commit)
    };
    // A damaged copy of the winner (one byte of its tail flipped) that still
    // reads as a commit for the epoch and has a smaller hash than ours.
    let damaged = (0..=255u8)
        .flat_map(|x| (1..64usize).map(move |back| (x, back)))
        .map(|(x, back)| {
            let mut bad = winning.clone();
            let at = bad.len() - back;
            bad[at] ^= x | 1;
            bad
        })
        .find(|bad| hash(bad) < hash(&losing) && harmony_crypto::frame_meta(bad).is_ok())
        .expect("a damaged copy with a smaller hash");

    now += 100;
    hand(&damaged, loser, &winner.id, now);
    assert!(!same_group(loser, winner));
    hand(&winning, loser, &winner.id, now);
    now += 5_000;
    loser.engine.tick(now).unwrap();
    assert!(same_group(loser, winner), "the split never healed");
}

/// The winning side moved on: its commit for the split epoch (`won`) and its
/// next commit (`next`) reach the losing device in the wrong order, `next`
/// first. `next` cannot apply anywhere yet, and catch-up hands neither over
/// again, so dropping it would leave the device one epoch behind for good. It
/// is kept and applied once the device has switched to the winning side.
#[test]
fn a_later_commit_of_the_winning_side_that_came_first_is_not_lost() {
    let ch = space();
    let (mut a, mut b) = (node("alice"), node("bob"));
    let mut now = 1_000;
    found(&mut a, &mut [&mut b], &mut now);
    let (a_commit, b_commit) = split(&mut a, &mut b, &mut now);
    let a_lost = hash(&b_commit) < hash(&a_commit);
    let (loser, winner, won) = if a_lost {
        (&mut a, &mut b, b_commit)
    } else {
        (&mut b, &mut a, a_commit)
    };
    // The winning side commits again (no one else hears it live).
    let next = commit_bytes(&winner.engine.self_update(&ch, now).unwrap());
    now += 2_000;
    winner.engine.tick(now).unwrap();

    now += 100;
    hand(&next, loser, &winner.id, now);
    hand(&won, loser, &winner.id, now);
    for _ in 0..4 {
        now += 5_000;
        loser.engine.tick(now).unwrap();
    }
    assert_eq!(loser.engine.epoch(&ch), winner.engine.epoch(&ch));
    assert!(same_group(loser, winner), "the split never healed");
}
