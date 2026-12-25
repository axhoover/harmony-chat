//! Reproductions for the December 2026 logic review ("Find remaining logic bugs").
//!
//! Each test states the behaviour we WANT; each is `#[ignore]`d because it fails
//! on main today. Run them with `cargo test -p harmony-engine --test logic_findings
//! -- --ignored`. A fix un-ignores its test.
//!
//! Deterministic and offline: in-memory engines shuttle frames by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use harmony_core_types::{
    AppPayload, Content, ContextEdit, IdentityId, Message, MessageId, Permissions, Post, RoleId,
    RolesEdit, SendTime, SpaceId,
};
use harmony_engine::{
    decode_space_context, encode_space_context, Engine, EngineConfig, EngineStep, KeyExchange,
    RelayInstance, MAX_LOGICAL,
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

/// L1. One op stamped EXACTLY at `MAX_LOGICAL` passes the far-future filter
/// (`logical > MAX_LOGICAL`), moves every receiver's engine-wide clock past the
/// cap, and from then on every op those receivers send is stamped past the cap,
/// so every OTHER member drops it, in every space, even a member who never saw
/// the forged op. One member silences everyone who received it.
#[test]
#[ignore = "L1: reproduces on main"]
fn one_op_at_max_logical_does_not_silence_its_receivers() {
    let (a, b) = (space_a(), space_b());
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut mallory = new_account("mallory");
    let mut dave = new_account("dave");
    alice.engine.create_space(&a, "a").unwrap();
    add(&a, &mut alice, &mut [], &mut bob, 1_000);
    add(&a, &mut alice, &mut [&mut bob], &mut mallory, 10_000);
    // A second space Bob shares with Dave only; Mallory is not in it.
    bob.engine.create_space(&b, "b").unwrap();
    add(&b, &mut bob, &mut [], &mut dave, 20_000);

    let forged = Message {
        id: MessageId([0u8; 32]),
        space: a.clone(),
        author: mallory.id.clone(),
        time: SendTime {
            logical: MAX_LOGICAL,
            wall_clock_ms: 30_000,
        },
        content: post("at the edge of time"),
        lifetime_ms: None,
    };
    let frame = mallory
        .engine
        .encrypt_payload_for_test(&a, &AppPayload::Chat(forged))
        .unwrap();
    let from = mallory.id.clone();
    bob.engine
        .handle_inbound(&frame.space, &from, &frame.frame, 30_000)
        .unwrap();

    // Bob speaks in BOTH spaces afterwards.
    let in_a = bob
        .engine
        .send_op(&a, post("hello a"), None, 31_000)
        .unwrap();
    let in_b = bob
        .engine
        .send_op(&b, post("hello b"), None, 31_000)
        .unwrap();
    let bob_id = bob.id.clone();
    deliver(&in_a, &mut alice, &bob_id, 31_000);
    deliver(&in_b, &mut dave, &bob_id, 31_000);
    assert_eq!(
        (
            has_post(&alice, &a, "hello a"),
            has_post(&dave, &b, "hello b")
        ),
        (true, true),
        "(Alice keeps Bob's post, Dave keeps Bob's post in the other space)"
    );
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

/// L3. Roles are keyed by account and nothing takes them away when the account is
/// kicked (`RoleTable::without_member` is never called outside tests). A kicked
/// moderator who rejoins with any invite link is a moderator again at once.
#[test]
#[ignore = "L3: reproduces on main"]
fn a_kick_takes_the_members_roles_away() {
    let a = space_a();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    alice.engine.create_space(&a, "a").unwrap();
    add(&a, &mut alice, &mut [], &mut bob, 1_000);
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
            &mut [&mut bob],
            ContextEdit::Roles(roles_edit),
            now,
        );
        now += 10_000;
    }
    assert!(alice
        .engine
        .role_table(&a)
        .allows(&bob.id, Permissions::KICK_MEMBERS));
    let kick = alice.engine.remove_member(&a, &bob.id, now).unwrap();
    let _ = kick;
    alice.engine.tick(now + 5_000).unwrap();
    assert_eq!(alice.engine.members(&a), vec![alice.id.clone()]);
    assert!(
        !alice
            .engine
            .role_table(&a)
            .allows(&bob.id, Permissions::KICK_MEMBERS),
        "Bob was kicked but still holds the moderator role"
    );
}

/// L4. A context written by a NEWER build that appended a field decodes on an
/// older build (postcard ignores trailing bytes), and the older build's next
/// context edit re-encodes it WITHOUT that field: an old member silently erases
/// newer state (a future ban list, relay setting, ...), and newer members then
/// judge that commit differently from older ones.
#[test]
#[ignore = "L4: reproduces on main"]
fn an_unknown_trailing_context_field_is_not_silently_dropped() {
    let a = space_a();
    let mut alice = new_account("alice");
    alice.engine.create_space(&a, "a").unwrap();
    let context = alice.engine.space_context(&a).unwrap();
    let mut newer = encode_space_context(&context).unwrap();
    newer.extend_from_slice(&[1, 42, 42, 42]); // a field this build does not know
    match decode_space_context(&newer) {
        Err(_) => {} // refusing to read it is one sensible rule
        Ok(read) => assert_eq!(
            encode_space_context(&read).unwrap(),
            newer,
            "an edit by this build would drop the newer field"
        ),
    }
}

/// L8. Ownership can be handed to an account that is not in the space (it left,
/// was kicked, or the owner's view was stale). Nobody can then delete the space,
/// transfer it again, or lift what only the owner may lift: the space is
/// ownerless for good. Neither the engine nor `authorize_change` checks that the
/// new owner holds a leaf.
#[test]
#[ignore = "L8: reproduces on main"]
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
}
