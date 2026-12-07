//! Roles and permissions: the engine refuses an op we may not send, drops a
//! received op its author was not permitted to send, re-checks a queued send, and
//! lets a moderator remove someone else's message.
//!
//! Deterministic and offline: in-memory engines shuttle frames by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use harmony_core_types::{
    ChannelChange, Content, IdentityId, MessageId, Permissions, Post, RoleId, RoleTable, RolesEdit,
    SpaceId,
};
use harmony_engine::{
    Engine, EngineConfig, EngineError, EngineEvent, EngineStep, KeyExchange, RelayInstance,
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

fn space() -> SpaceId {
    SpaceId("general".to_string())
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

fn add_device(committer: &mut Dev, others: &mut [&mut Dev], joiner: &mut Dev, now: u64) {
    let ch = space();
    let kp = joiner
        .engine
        .publish_key_package(&ch)
        .unwrap()
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("a key package");
    let commit = committer.engine.add_member(&ch, &kp, now).unwrap();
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
        .join_from_welcome(&ch, &welcome, now + 5_000)
        .unwrap();
}

/// Alice owns the space; Bob is a moderator (manage messages); Carol has no role
/// and `everyone` may only send messages. All three hold the same table.
fn alice_bob_carol() -> (Dev, Dev, Dev) {
    let ch = space();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut carol = new_account("carol");
    alice.engine.create_space(&ch).unwrap();
    add_device(&mut alice, &mut [], &mut bob, 1_000);
    add_device(&mut alice, &mut [&mut bob], &mut carol, 10_000);
    let mut table = RoleTable::founded_by(alice.id.clone());
    for edit in [
        RolesEdit::SetEveryone {
            permissions: Permissions::SEND_MESSAGES,
        },
        RolesEdit::CreateRole {
            name: "mod".into(),
            color: None,
            permissions: Permissions::MANAGE_MESSAGES,
        },
        RolesEdit::Grant {
            account: bob.id.clone(),
            role: RoleId(0),
        },
    ] {
        table = table.apply(&edit).unwrap();
    }
    for dev in [&mut alice, &mut bob, &mut carol] {
        dev.engine.set_role_table_for_test(&ch, table.clone());
    }
    (alice, bob, carol)
}

fn post(text: &str) -> Content {
    Content::Post(Post::text(text))
}

fn ids(dev: &Dev) -> Vec<MessageId> {
    dev.engine
        .history(&space())
        .unwrap()
        .into_iter()
        .map(|m| m.id)
        .collect()
}

fn sent_id(step: &EngineStep) -> MessageId {
    step.events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(m.id.clone()),
            _ => None,
        })
        .expect("a local echo")
}

#[test]
fn send_op_refuses_what_our_roles_do_not_allow() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let create = Content::Channel(ChannelChange::Create {
        name: "design".into(),
    });
    // Carol may post, but not manage channels; the refusal changes nothing.
    assert!(carol.engine.send_op(&ch, post("hi"), None, 20_000).is_ok());
    let before = ids(&carol);
    assert!(matches!(
        carol.engine.send_op(&ch, create.clone(), None, 20_001),
        Err(EngineError::NotPermitted { needed }) if needed == Permissions::MANAGE_CHANNELS
    ));
    assert_eq!(ids(&carol), before);
    // Bob moderates messages but does not manage channels either.
    assert!(matches!(
        bob.engine.send_op(&ch, create.clone(), None, 20_002),
        Err(EngineError::NotPermitted { .. })
    ));
    // The owner may.
    assert!(alice.engine.send_op(&ch, create, None, 20_003).is_ok());
    assert_eq!(alice.engine.permissions(&ch, &alice.id), Permissions::ALL);
    assert_eq!(
        alice.engine.permissions(&ch, &carol.id),
        Permissions::SEND_MESSAGES
    );
}

#[test]
fn a_received_op_its_author_may_not_send_is_never_stored() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    // A modified client: Carol's engine believes she may do anything.
    carol
        .engine
        .set_role_table_for_test(&ch, RoleTable::default());
    let create = carol
        .engine
        .send_op(
            &ch,
            Content::Channel(ChannelChange::Create {
                name: "mine".into(),
            }),
            None,
            20_000,
        )
        .unwrap();
    for peer in [&mut alice, &mut bob] {
        let before = ids(peer);
        let got = deliver(&create, peer, &carol.id, 20_010);
        assert!(
            !got.events
                .iter()
                .any(|e| matches!(e, EngineEvent::MessageReceived(_))),
            "an unpermitted op is not surfaced"
        );
        assert!(got
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::Warning(_))));
        assert_eq!(ids(peer), before, "nor stored");
    }
    // Her ordinary post still lands.
    let hello = carol
        .engine
        .send_op(&ch, post("hello"), None, 20_020)
        .unwrap();
    let got = deliver(&hello, &mut alice, &carol.id, 20_030);
    assert!(got
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::MessageReceived(_))));
}

#[test]
fn a_moderator_removes_someone_elses_message_for_everyone() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let spam = carol
        .engine
        .send_op(&ch, post("spam"), None, 20_000)
        .unwrap();
    let target = sent_id(&spam);
    deliver(&spam, &mut alice, &carol.id, 20_010);
    deliver(&spam, &mut bob, &carol.id, 20_010);

    // Carol cannot remove Bob's messages, and Bob cannot "moderate" his own.
    let bobs = bob.engine.send_op(&ch, post("mine"), None, 20_020).unwrap();
    let bobs_id = sent_id(&bobs);
    deliver(&bobs, &mut carol, &bob.id, 20_030);
    assert!(matches!(
        carol.engine.send_op(
            &ch,
            Content::Moderate {
                target: bobs_id.clone()
            },
            None,
            20_040
        ),
        Err(EngineError::NotPermitted { .. })
    ));
    assert!(matches!(
        bob.engine
            .send_op(&ch, Content::Moderate { target: bobs_id }, None, 20_041),
        Err(EngineError::NotRevisable { .. })
    ));

    // Bob removes Carol's post: gone from his log at once...
    let removal = bob
        .engine
        .send_op(
            &ch,
            Content::Moderate {
                target: target.clone(),
            },
            None,
            20_050,
        )
        .unwrap();
    assert!(removal
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::MessageDeleted { message, .. } if *message == target)));
    assert!(!ids(&bob).contains(&target));
    // ...and from Alice's and Carol's when it arrives.
    for peer in [&mut alice, &mut carol] {
        let got = deliver(&removal, peer, &bob.id, 20_060);
        assert!(got.events.iter().any(
            |e| matches!(e, EngineEvent::MessageDeleted { message, .. } if *message == target)
        ));
        assert!(!ids(peer).contains(&target));
    }
}

#[test]
fn a_removal_that_arrives_first_keeps_the_message_out() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let spam = carol
        .engine
        .send_op(&ch, post("spam"), None, 20_000)
        .unwrap();
    let target = sent_id(&spam);
    deliver(&spam, &mut bob, &carol.id, 20_010);
    let removal = bob
        .engine
        .send_op(
            &ch,
            Content::Moderate {
                target: target.clone(),
            },
            None,
            20_020,
        )
        .unwrap();
    // Alice sees the removal BEFORE the post.
    deliver(&removal, &mut alice, &bob.id, 20_030);
    let got = deliver(&spam, &mut alice, &carol.id, 20_040);
    assert!(!got
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::MessageReceived(_))));
    assert!(!ids(&alice).contains(&target));
}

#[test]
fn a_removal_by_someone_without_the_permission_is_dropped() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let note = bob
        .engine
        .send_op(&ch, post("keep me"), None, 20_000)
        .unwrap();
    let target = sent_id(&note);
    deliver(&note, &mut alice, &bob.id, 20_010);
    deliver(&note, &mut carol, &bob.id, 20_010);
    // A modified client again.
    carol
        .engine
        .set_role_table_for_test(&ch, RoleTable::default());
    let forged = carol
        .engine
        .send_op(
            &ch,
            Content::Moderate {
                target: target.clone(),
            },
            None,
            20_020,
        )
        .unwrap();
    deliver(&forged, &mut alice, &carol.id, 20_030);
    deliver(&forged, &mut bob, &carol.id, 20_030);
    assert!(ids(&alice).contains(&target));
    assert!(ids(&bob).contains(&target));
}
