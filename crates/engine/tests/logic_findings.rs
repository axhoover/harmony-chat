//! Reproductions for the December 2026 logic review ("Find remaining logic bugs").
//!
//! Each test states the behaviour we WANT. A finding not fixed yet is `#[ignore]`d
//! because it fails today: run those with `cargo test -p harmony-engine --test
//! logic_findings -- --ignored`. A fix un-ignores its test.
//!
//! Deterministic and offline: in-memory engines shuttle frames by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use harmony_core_types::{
    AppPayload, Content, ContextEdit, IdentityId, Message, MessageId, Permissions, Post, RoleId,
    RolesEdit, SendTime, SpaceContext, SpaceId,
};
use harmony_engine::{
    authorize_commit, authorize_owner, context_fully_read, decode_space_context, encode_roles,
    encode_space_context, logical_cap, ContextRefusal, Engine, EngineConfig, EngineStep,
    KeyExchange, RelayInstance,
};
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
        ttl_ms: 60_000,
        relay_enabled: true,
        ..EngineConfig::default()
    }
}

fn space_a() -> SpaceId {
    SpaceId([7u8; 32])
}

fn space_b() -> SpaceId {
    SpaceId([8u8; 32])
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
        let produced = to
            .engine
            .handle_inbound(&out.space, from, &out.frame, now)
            .unwrap();
        acc.append(produced);
    }
    acc
}

fn add(ch: &SpaceId, committer: &mut Dev, others: &mut [&mut Dev], joiner: &mut Dev, now: u64) {
    let kp = joiner
        .engine
        .publish_key_package(ch)
        .unwrap()
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("a key package");
    let commit = committer.engine.add_member(ch, &kp, now).unwrap();
    let from = committer.id.clone();
    for other in others.iter_mut() {
        deliver(&commit, other, &from, now);
        other.engine.tick(now + 10).unwrap();
    }
    let finalized = committer.engine.tick(now + 5_000).unwrap();
    let welcome = finalized
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("a welcome");
    joiner
        .engine
        .join_from_welcome(ch, &welcome, now + 5_000)
        .unwrap();
}

fn edit(ch: &SpaceId, committer: &mut Dev, others: &mut [&mut Dev], edit: ContextEdit, now: u64) {
    let staged = committer.engine.edit_space_context(ch, &edit, now).unwrap();
    let from = committer.id.clone();
    for other in others.iter_mut() {
        deliver(&staged, other, &from, now);
        other.engine.tick(now + 10).unwrap();
    }
    committer.engine.tick(now + 5_000).unwrap();
}

fn carol_id() -> IdentityId {
    IdentityId([42u8; 32])
}

fn post(text: &str) -> Content {
    Content::Post(Post::text(text))
}

fn has_post(dev: &Dev, ch: &SpaceId, text: &str) -> bool {
    dev.engine
        .history(ch)
        .unwrap()
        .iter()
        .any(|m| m.content.post().is_some_and(|p| p.text == text))
}

/// Bob sends `text` in `ch` and the frames reach `to`; any commit that send
/// stages (the self-update past a pinned clock) is applied by `others` and
/// finalized, and the post it releases is delivered too.
fn send_and_settle(bob: &mut Dev, ch: &SpaceId, text: &str, others: &mut [&mut Dev], now: u64) {
    let sent = bob.engine.send_op(ch, post(text), None, now).unwrap();
    let bob_id = bob.id.clone();
    for other in others.iter_mut() {
        deliver(&sent, other, &bob_id, now);
        other.engine.tick(now + 10).unwrap();
    }
    let finalized = bob.engine.tick(now + 5_000).unwrap();
    for other in others.iter_mut() {
        deliver(&finalized, other, &bob_id, now + 5_000);
    }
}

/// Mallory seals a post stamped `logical` in `ch` and hands it to `to`.
fn forge(mallory: &mut Dev, ch: &SpaceId, logical: u64, to: &mut [&mut Dev], now: u64) {
    let forged = Message {
        id: MessageId([0u8; 32]),
        space: ch.clone(),
        author: mallory.id.clone(),
        time: SendTime {
            logical,
            wall_clock_ms: now,
        },
        content: post("at the edge of time"),
        lifetime_ms: None,
    };
    let frame = mallory
        .engine
        .encrypt_payload_for_test(ch, &AppPayload::Chat(forged))
        .unwrap();
    let from = mallory.id.clone();
    for dev in to.iter_mut() {
        dev.engine
            .handle_inbound(&frame.space, &from, &frame.frame, now)
            .unwrap();
    }
}

/// Alice founds `a` with Bob and Mallory; Bob founds `b` with Dave only.
fn two_spaces() -> (Dev, Dev, Dev, Dev) {
    let (a, b) = (space_a(), space_b());
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut mallory = new_account("mallory");
    let mut dave = new_account("dave");
    alice.engine.create_space(&a, "a").unwrap();
    add(&a, &mut alice, &mut [], &mut bob, 1_000);
    add(&a, &mut alice, &mut [&mut bob], &mut mallory, 10_000);
    bob.engine.create_space(&b, "b").unwrap();
    add(&b, &mut bob, &mut [], &mut dave, 20_000);
    (alice, bob, mallory, dave)
}

/// L1. An op stamped exactly AT the current epoch's cap is accepted and pins the
/// receivers' clock of THAT space there. Their next op there waits for a
/// self-update (the next epoch raises the cap) and then reaches everyone; their
/// ops in other spaces are not affected at all.
#[test]
fn an_op_at_the_cap_only_delays_its_space_until_the_next_epoch() {
    let (a, b) = (space_a(), space_b());
    let (mut alice, mut bob, mut mallory, mut dave) = two_spaces();
    let cap = bob.engine.current_logical_cap(&a);
    assert_eq!(cap, logical_cap(bob.engine.epoch(&a).unwrap()));
    forge(&mut mallory, &a, cap, &mut [&mut alice, &mut bob], 30_000);

    // The other space is untouched: Bob's post there goes out at once.
    let in_b = bob
        .engine
        .send_op(&b, post("hello b"), None, 31_000)
        .unwrap();
    let bob_id = bob.id.clone();
    deliver(&in_b, &mut dave, &bob_id, 31_000);
    assert!(has_post(&dave, &b, "hello b"));

    // In the pinned space Bob's post waits for a self-update, then arrives.
    let before = bob.engine.epoch(&a).unwrap();
    send_and_settle(
        &mut bob,
        &a,
        "hello a",
        &mut [&mut alice, &mut mallory],
        32_000,
    );
    assert_eq!(
        bob.engine.epoch(&a),
        Some(before + 1),
        "Bob made a new epoch"
    );
    assert_eq!(alice.engine.epoch(&a), Some(before + 1));
    assert!(has_post(&alice, &a, "hello a"), "Alice got Bob's post");
    assert!(has_post(&mallory, &a, "hello a"));
}

/// L1. An op stamped past the cap of the epoch it was sent in is dropped by
/// every member, whatever each had seen before (a member with a fresh clock and
/// one whose clock is far ahead decide the same).
#[test]
fn an_op_past_the_cap_is_dropped_by_every_member_alike() {
    let a = space_a();
    let (mut alice, mut bob, mut mallory, _dave) = two_spaces();
    // Push Alice's clock up first; Bob's stays low.
    let cap = alice.engine.current_logical_cap(&a);
    forge(&mut mallory, &a, cap - 10, &mut [&mut alice], 30_000);
    forge(
        &mut mallory,
        &a,
        cap + 1,
        &mut [&mut alice, &mut bob],
        31_000,
    );
    let past = |dev: &Dev| {
        dev.engine
            .history(&a)
            .unwrap()
            .iter()
            .any(|m| m.time.logical > cap)
    };
    assert!(!past(&alice) && !past(&bob));
    // And neither clock moved past the cap: Bob's next op is under it.
    send_and_settle(&mut bob, &a, "still here", &mut [&mut alice], 32_000);
    assert!(has_post(&alice, &a, "still here"));
}

/// L2. A message composed while its author was offline carries the author's
/// (low) Lamport time. It arrives after the receiver read the channel, so its
/// logical time is BELOW the receiver's read watermark (`Settings.last_read`), and
/// `harmony_model::unread_after` (`logical > marker`) never counts it: no badge,
/// no mention, and it is placed far up the feed.
#[test]
#[ignore = "L2: reproduces on main"]
fn a_post_from_a_returning_member_is_after_the_read_watermark() {
    let a = space_a();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut carol = new_account("carol");
    alice.engine.create_space(&a, "a").unwrap();
    add(&a, &mut alice, &mut [], &mut bob, 1_000);
    add(&a, &mut alice, &mut [&mut bob], &mut carol, 10_000);

    // Bob goes offline and writes a message on the plane.
    let offline = bob
        .engine
        .send_op(&a, post("written offline"), None, 20_000)
        .unwrap();
    // Meanwhile Alice and Carol talk; Alice reads everything.
    for i in 0..20u64 {
        let step = carol
            .engine
            .send_op(&a, post(&format!("chat {i}")), None, 21_000 + i)
            .unwrap();
        let carol_id = carol.id.clone();
        deliver(&step, &mut alice, &carol_id, 21_000 + i);
    }
    let watermark = alice
        .engine
        .history(&a)
        .unwrap()
        .iter()
        .map(|m| m.time.logical)
        .max()
        .unwrap();
    // Bob comes back; his queued frame is delivered.
    let bob_id = bob.id.clone();
    deliver(&offline, &mut alice, &bob_id, 40_000);
    let late = alice
        .engine
        .history(&a)
        .unwrap()
        .into_iter()
        .find(|m| {
            m.content
                .post()
                .is_some_and(|p| p.text == "written offline")
        })
        .expect("Alice holds Bob's post");
    let ops = alice.engine.history(&a).unwrap();
    assert_eq!(
        harmony_model::unread_after(&ops, watermark, &alice.id),
        1,
        "Bob's post (logical {}) is new to Alice (watermark {watermark}) but not unread",
        late.time.logical
    );
}

/// L3. A kicked member loses its roles in the kick's own commit, so a kicked
/// moderator who rejoins with an invite link is an ordinary member.
#[test]
fn a_kick_takes_the_members_roles_away() {
    let a = space_a();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut carol = new_account("carol");
    alice.engine.create_space(&a, "a").unwrap();
    add(&a, &mut alice, &mut [], &mut bob, 1_000);
    add(&a, &mut alice, &mut [&mut bob], &mut carol, 10_000);
    let mut now = 20_000;
    for roles_edit in [
        RolesEdit::CreateRole {
            name: "mod".into(),
            color: None,
            permissions: Permissions::MANAGE_MESSAGES | Permissions::KICK_MEMBERS,
        },
        RolesEdit::Grant {
            account: bob.id.clone(),
            role: RoleId(0),
        },
    ] {
        edit(
            &a,
            &mut alice,
            &mut [&mut bob, &mut carol],
            ContextEdit::Roles(roles_edit),
            now,
        );
        now += 10_000;
    }
    assert!(carol
        .engine
        .role_table(&a)
        .allows(&bob.id, Permissions::KICK_MEMBERS));
    // Alice kicks Bob; Carol applies the commit (her guard checks it).
    let kick = alice.engine.remove_member(&a, &bob.id, now).unwrap();
    let alice_id = alice.id.clone();
    deliver(&kick, &mut carol, &alice_id, now);
    carol.engine.tick(now + 10).unwrap();
    alice.engine.tick(now + 5_000).unwrap();
    let mut left = vec![alice.id.clone(), carol.id.clone()];
    left.sort();
    assert_eq!(alice.engine.members(&a), left);
    assert_eq!(carol.engine.members(&a), left);
    for dev in [&alice, &carol] {
        let table = dev.engine.role_table(&a);
        assert!(
            !table.allows(&bob.id, Permissions::KICK_MEMBERS),
            "Bob was kicked but still holds the moderator role"
        );
        assert!(table.members.iter().all(|m| m.account != bob.id));
    }
    assert_eq!(alice.engine.epoch(&a), carol.engine.epoch(&a));

    // Every member's guard insists on it: removing an account's last leaf while
    // keeping its roles is refused; dropping them needs no Manage roles.
    let mut moderated = alice.engine.space_context(&a).unwrap();
    let mut table = alice.engine.role_table(&a);
    table.members.push(harmony_core_types::MemberRoles {
        account: carol_id(),
        roles: vec![RoleId(0)],
    });
    moderated.roles = encode_roles(&table).unwrap();
    let stripped = SpaceContext {
        roles: encode_roles(&table.without_member(&carol_id())).unwrap(),
        ..moderated.clone()
    };
    let gone = [carol_id()];
    let kicker = alice.id.clone();
    assert_eq!(
        authorize_commit(&moderated, &moderated, &kicker, &[], &gone, &[]),
        Err(ContextRefusal::RolesKept)
    );
    assert_eq!(
        authorize_commit(&moderated, &stripped, &kicker, &[], &gone, &[]),
        Ok(())
    );
    // A device of hers stays seated: she keeps her roles.
    assert_eq!(
        authorize_commit(&moderated, &moderated, &kicker, &[], &gone, &gone),
        Ok(())
    );
    assert!(
        !alice
            .engine
            .role_table(&a)
            .allows(&bob.id, Permissions::KICK_MEMBERS),
        "Bob was kicked but still holds the moderator role"
    );
}

/// L4. A context written by a NEWER build that appended a field still decodes
/// here (postcard ignores trailing bytes), but this build must never write it
/// back without that field: it reads what it knows and refuses to edit
/// (`EngineError::ContextNeedsUpdate`, from `Engine::check_context_editable`).
#[test]
fn a_context_with_fields_from_a_newer_build_is_read_but_not_rewritten() {
    let a = space_a();
    let mut alice = new_account("alice");
    alice.engine.create_space(&a, "a").unwrap();
    let context = alice.engine.space_context(&a).unwrap();
    let ours = encode_space_context(&context).unwrap();
    assert!(context_fully_read(&ours));
    alice.engine.check_context_editable(&a).unwrap();

    let mut newer = ours.clone();
    newer.extend_from_slice(&[1, 42, 42, 42]); // a field this build does not know
    assert_eq!(
        decode_space_context(&newer).unwrap(),
        context,
        "still readable"
    );
    assert!(!context_fully_read(&newer), "but not editable");

    // A context from before `deletion_notice` (one byte shorter), before `parent`
    // too (two), or before `direct` too (three), still reads as the same context
    // and is still editable.
    for missing in 1..=3 {
        let older = &ours[..ours.len() - missing];
        assert_eq!(decode_space_context(older).unwrap(), context);
        assert!(context_fully_read(older));
    }
}

/// L8. Ownership handed to an account that is not in the space (it left, was
/// kicked, or the owner's view was stale) would leave the space with nobody who
/// can delete it or hand it on. Our own engine refuses it, and so does every
/// member's guard ([`authorize_owner`], over the agreed roster after the commit).
#[test]
fn ownership_goes_only_to_a_member() {
    let a = space_a();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let stranger = new_account("stranger");
    alice.engine.create_space(&a, "a").unwrap();
    add(&a, &mut alice, &mut [], &mut bob, 1_000);
    let refused = alice.engine.edit_space_context(
        &a,
        &ContextEdit::Roles(RolesEdit::TransferOwnership {
            to: stranger.id.clone(),
        }),
        20_000,
    );
    assert!(refused.is_err(), "ownership was handed to a non-member");

    // The rule every member applies to a foreign commit.
    let old = alice.engine.space_context(&a).unwrap();
    let mut table = alice.engine.role_table(&a);
    table.owner = Some(stranger.id.clone());
    let new = SpaceContext {
        roles: encode_roles(&table).unwrap(),
        ..old.clone()
    };
    let seated = [alice.id.clone(), bob.id.clone()];
    assert!(authorize_owner(&old, &new, &seated).is_err());
    table.owner = Some(bob.id.clone());
    let to_bob = SpaceContext {
        roles: encode_roles(&table).unwrap(),
        ..old.clone()
    };
    assert!(authorize_owner(&old, &to_bob, &seated).is_ok());
    // Bob leaves in the same commit: refused too.
    assert!(authorize_owner(&old, &to_bob, &[alice.id.clone()]).is_err());
    // A change that keeps the owner passes whoever is seated.
    assert!(authorize_owner(&old, &old, &[]).is_ok());

    // And a transfer to a seated member goes through.
    let to = bob.id.clone();
    edit(
        &a,
        &mut alice,
        &mut [&mut bob],
        ContextEdit::Roles(RolesEdit::TransferOwnership { to }),
        30_000,
    );
    assert!(bob.engine.role_table(&a).is_owner(&bob.id));
}

/// L1 with past-epoch keys (sync D1): an op is judged by the cap of the epoch
/// it was SENT in, not the receiver's current one. Mallory stamps an op just past
/// epoch e's cap; a member who decrypts it only after the next commit (with the
/// previous epoch's keys) must drop it too, exactly as a member still at e does.
#[test]
fn a_previous_epoch_op_is_judged_by_its_own_epochs_cap() {
    let a = space_a();
    let (mut alice, mut bob, mut mallory, _dave) = two_spaces();
    let epoch = alice.engine.epoch(&a).unwrap();
    let cap = logical_cap(epoch);
    let forged = Message {
        id: MessageId([0u8; 32]),
        space: a.clone(),
        author: mallory.id.clone(),
        time: SendTime {
            logical: cap + 1,
            wall_clock_ms: 30_000,
        },
        content: post("from the last epoch"),
        lifetime_ms: None,
    };
    let frame = mallory
        .engine
        .encrypt_payload_for_test(&a, &AppPayload::Chat(forged))
        .unwrap();
    // Alice moves the space to the next epoch before Bob sees Mallory's frame.
    let staged = alice.engine.self_update(&a, 31_000).unwrap();
    let alice_id = alice.id.clone();
    deliver(&staged, &mut bob, &alice_id, 31_000);
    deliver(&staged, &mut mallory, &alice_id, 31_000);
    bob.engine.tick(31_010).unwrap();
    alice.engine.tick(36_000).unwrap();
    assert_eq!(bob.engine.epoch(&a), Some(epoch + 1));
    assert!(cap < logical_cap(epoch + 1));
    let mallory_id = mallory.id.clone();
    bob.engine
        .handle_inbound(&frame.space, &mallory_id, &frame.frame, 37_000)
        .unwrap();
    assert!(!has_post(&bob, &a, "from the last epoch"));
    assert!(bob.engine.current_logical_cap(&a) > cap);
    // Bob's clock did not move past epoch e's cap either.
    send_and_settle(&mut bob, &a, "after", &mut [&mut alice], 38_000);
    let mine = bob
        .engine
        .history(&a)
        .unwrap()
        .into_iter()
        .find(|m| m.content.post().is_some_and(|p| p.text == "after"))
        .unwrap();
    assert!(mine.time.logical <= cap);
}
