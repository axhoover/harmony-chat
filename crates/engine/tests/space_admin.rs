//! Space administration (DEFERRED.md #119): handing ownership over while the
//! new owner is offline, deleting a space for everyone, and the durable commit
//! buffer that lets a member who was offline catch up on such a change after the
//! peer holding it restarted.
//!
//! Deterministic and offline: in-memory engines shuttle frames by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use harmony_core_types::{
    Admission, Content, ContextEdit, IdentityId, InviteRefusal, MessageId, Permissions, Post,
    RoleId, RolesEdit, SpaceId,
};
use harmony_engine::{
    Engine, EngineConfig, EngineError, EngineEvent, EngineStep, KeyExchange, RelayInstance,
};
use harmony_identity::Keystore;
use harmony_store::{MemoryStore, RelayMarkStore};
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
    SpaceId([7u8; 32])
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

/// `committer` stages a context edit, `others` apply it, and it finalizes.
fn edit(committer: &mut Dev, others: &mut [&mut Dev], edit: ContextEdit, now: u64) {
    let staged = committer
        .engine
        .edit_space_context(&space(), &edit, now)
        .unwrap();
    let from = committer.id.clone();
    for other in others.iter_mut() {
        deliver(&staged, other, &from, now);
        other.engine.tick(now + 10).unwrap();
    }
    committer.engine.tick(now + 5_000).unwrap();
}

/// Alice owns the space; Bob is a moderator (manage messages); Carol has no role
/// and `everyone` may only send messages. All three hold the same table.
fn alice_bob_carol() -> (Dev, Dev, Dev) {
    let ch = space();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut carol = new_account("carol");
    alice.engine.create_space(&ch, "general").unwrap();
    add_device(&mut alice, &mut [], &mut bob, 1_000);
    add_device(&mut alice, &mut [&mut bob], &mut carol, 10_000);
    let mut now = 20_000;
    for roles_edit in [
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
        edit(
            &mut alice,
            &mut [&mut bob, &mut carol],
            ContextEdit::Roles(roles_edit),
            now,
        );
        now += 10_000;
    }
    let table = alice.engine.role_table(&ch);
    assert!(table.is_owner(&alice.id), "the founder owns the space");
    assert_eq!(bob.engine.role_table(&ch), table);
    assert_eq!(carol.engine.role_table(&ch), table);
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

fn deleted_event(step: &EngineStep) -> bool {
    step.events
        .iter()
        .any(|e| matches!(e, EngineEvent::SpaceDeleted { .. }))
}

/// Restart `dev` from what its store holds (a fresh relay run, as after a quit).
fn restart(dev: Dev) -> Dev {
    let Dev { engine, id, _dir } = dev;
    let (keystore, store) = engine.into_parts();
    let engine = Engine::new(keystore, store, config(), relay_instance()).unwrap();
    Dev { engine, id, _dir }
}

/// `to` asks `from` for what it missed and applies the answer.
fn catch_up(to: &mut Dev, from: &Dev, now: u64) {
    let ch = space();
    let request = to.engine.request_catch_up(&ch).unwrap();
    let frame = &request.outbound().first().expect("a request").frame;
    let batch = from
        .engine
        .answer_catch_up(&ch, frame)
        .unwrap()
        .expect("a non-empty batch");
    to.engine.apply_catch_up(&ch, &batch, now).unwrap();
}

/// Ownership moves by an ordinary commit, so the new owner need not be online:
/// Alice hands the space to Carol while Carol is away, Alice QUITS (nobody else
/// heard the commit), and Carol still learns she owns the space when she comes
/// back, because Alice kept the commit on disk.
#[test]
fn ownership_reaches_a_new_owner_who_was_offline_even_after_a_restart() {
    let ch = space();
    let (mut alice, _bob, mut carol) = alice_bob_carol();
    let staged = alice
        .engine
        .edit_space_context(
            &ch,
            &ContextEdit::Roles(RolesEdit::TransferOwnership {
                to: carol.id.clone(),
            }),
            100_000,
        )
        .unwrap();
    assert!(!staged.outbound().is_empty(), "the commit goes out");
    alice.engine.tick(105_000).unwrap();
    assert!(alice.engine.role_table(&ch).is_owner(&carol.id));
    assert!(!carol.engine.role_table(&ch).is_owner(&carol.id));

    let alice = restart(alice);
    catch_up(&mut carol, &alice, 110_000);
    assert_eq!(carol.engine.epoch(&ch), alice.engine.epoch(&ch));
    assert!(carol.engine.role_table(&ch).is_owner(&carol.id));
    // The old owner is an ordinary member now and may leave.
    assert!(!alice.engine.role_table(&ch).is_owner(&alice.id));
}

/// The durable commit buffer follows the relay's prunes: once the TTL passes,
/// the rows are gone too.
#[test]
fn the_durable_commit_buffer_is_trimmed_with_the_relay() {
    let ch = space();
    let (mut alice, _bob, _carol) = alice_bob_carol();
    alice.engine.self_update(&ch, 100_000).unwrap();
    alice.engine.tick(105_000).unwrap();
    let alice = restart(alice);
    let (keystore, store) = alice.engine.into_parts();
    let held: usize = store
        .list_relay_commits()
        .unwrap()
        .iter()
        .map(|(_, c)| c.len())
        .sum();
    assert!(held >= 1, "the commit outlived the restart");
    let mut engine = Engine::new(keystore, store, config(), relay_instance()).unwrap();
    // Past the TTL (60 s in this config) every commit is reaped.
    engine.tick(1_000_000).unwrap();
    let (_, store) = engine.into_parts();
    assert!(store.list_relay_commits().unwrap().is_empty());
}

/// The owner deletes the space: every member erases its history, sends nothing
/// more, and admits nobody. Carol was offline and gets the deletion later.
#[test]
fn the_owner_deletes_the_space_for_everyone() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let sent = carol
        .engine
        .send_op(&ch, post("bye"), None, 90_000)
        .unwrap();
    deliver(&sent, &mut alice, &carol.id, 90_000);
    deliver(&sent, &mut bob, &carol.id, 90_000);
    assert!(!ids(&bob).is_empty());

    let staged = alice.engine.delete_space(&ch, 100_000).unwrap();
    deliver(&staged, &mut bob, &alice.id, 100_000);
    let applied = bob.engine.tick(100_010).unwrap();
    let finalized = alice.engine.tick(105_000).unwrap();
    assert!(deleted_event(&applied) && deleted_event(&finalized));
    for dev in [&alice, &bob] {
        assert!(ids(dev).is_empty(), "history erased");
        let deletion = dev.engine.space_deletion(&ch).expect("deleted");
        assert_eq!(deletion.by, alice.id);
        assert_eq!(dev.engine.deleted_spaces().len(), 1);
    }
    assert!(matches!(
        bob.engine.send_op(&ch, post("still here?"), None, 106_000),
        Err(EngineError::SpaceDeleted(_))
    ));
    // Final: not even the owner can change it again.
    assert!(alice
        .engine
        .edit_space_context(&ch, &ContextEdit::Approve(IdentityId([9; 32])), 107_000)
        .is_err());

    // Carol was away; she catches up from Bob and gets the deletion too.
    assert!(!ids(&carol).is_empty());
    catch_up(&mut carol, &bob, 110_000);
    assert!(carol.engine.space_deletion(&ch).is_some());
    assert!(ids(&carol).is_empty());

    // Nobody gets in any more, not even a new device of a member.
    let mut dave = new_account("dave");
    let kp = dave
        .engine
        .publish_key_package(&ch)
        .unwrap()
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .unwrap();
    let check = alice.engine.admission(&ch, &kp, None, 111_000).unwrap();
    assert_eq!(
        check.admission,
        Admission::Refused(InviteRefusal::SpaceDeleted)
    );
    assert!(alice.engine.add_member(&ch, &kp, 111_000).is_err());
    let _ = dave.engine.identity();

    // The deletion survives a restart (it lives in the agreed context).
    let bob = restart(bob);
    assert!(bob.engine.space_deletion(&ch).is_some());
}

/// Only the owner may delete, and every member checks it: an administrator's own
/// engine refuses, and the rule every member runs on a foreign commit refuses a
/// deletion by anyone but the owner, or in someone else's name.
#[test]
fn only_the_owner_may_delete_a_space() {
    use harmony_core_types::SpaceDeletion;
    use harmony_engine::{authorize_commit, ContextRefusal};
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let bob_id = bob.id.clone();
    // Even with every permission but ownership.
    edit(
        &mut alice,
        &mut [&mut bob, &mut carol],
        ContextEdit::Roles(RolesEdit::CreateRole {
            name: "admin".into(),
            color: None,
            permissions: Permissions::ADMINISTRATOR,
        }),
        100_000,
    );
    edit(
        &mut alice,
        &mut [&mut bob, &mut carol],
        ContextEdit::Roles(RolesEdit::Grant {
            account: bob_id.clone(),
            role: RoleId(1),
        }),
        110_000,
    );
    assert!(bob
        .engine
        .permissions(&ch, &bob_id)
        .contains(Permissions::ADMINISTRATOR));
    assert!(matches!(
        bob.engine.delete_space(&ch, 120_000),
        Err(EngineError::InvalidSpaceContext(_))
    ));

    let old = alice.engine.space_context(&ch).unwrap();
    let deleted_by = |by: &IdentityId| {
        let mut new = old.clone();
        new.deleted = Some(SpaceDeletion {
            by: by.clone(),
            at_ms: 1,
        });
        new
    };
    // An administrator who is not the owner.
    assert_eq!(
        authorize_commit(&old, &deleted_by(&bob_id), &bob_id, &[], &[], &[]),
        Err(ContextRefusal::Delete)
    );
    // The owner's deletion, committed by someone else in the owner's name.
    assert_eq!(
        authorize_commit(&old, &deleted_by(&alice.id), &bob_id, &[], &[], &[]),
        Err(ContextRefusal::Delete)
    );
    // The owner, in their own name.
    assert_eq!(
        authorize_commit(&old, &deleted_by(&alice.id), &alice.id, &[], &[], &[]),
        Ok(())
    );
    // Once deleted, nothing changes again, even undeleting by the owner.
    let gone = deleted_by(&alice.id);
    assert_eq!(
        authorize_commit(&gone, &old, &alice.id, &[], &[], &[]),
        Err(ContextRefusal::Deleted)
    );
}

/// A founder alone in a space has nobody who could commit at the same epoch, so a
/// settings change finalizes at the next tick instead of waiting out the settle
/// window (it used to show "Catching up…" for 30 s). Once someone else holds a
/// leaf, the window applies again: they could be committing at the same time.
#[test]
fn a_change_made_alone_finalizes_at_once_but_waits_with_company() {
    let ch = space();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    alice.engine.create_space(&ch, "general").unwrap();
    let rename = |dev: &mut Dev, name: &str, now: u64| {
        let mut meta = dev.engine.space_context(&space()).unwrap().meta;
        meta.name = name.into();
        dev.engine
            .edit_space_context(&space(), &ContextEdit::SetMeta(meta), now)
            .unwrap()
    };

    rename(&mut alice, "solo", 1_000);
    assert!(alice.engine.has_pending_commit(&ch));
    let epoch = alice.engine.epoch(&ch).unwrap();
    // Well inside the 1 s test settle window.
    let step = alice.engine.tick(1_010).unwrap();
    assert!(!alice.engine.has_pending_commit(&ch), "alone: no wait");
    assert_eq!(alice.engine.epoch(&ch), Some(epoch + 1));
    assert!(step
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::CommitFinalized { .. })));
    assert_eq!(alice.engine.space_context(&ch).unwrap().meta.name, "solo");

    add_device(&mut alice, &mut [], &mut bob, 10_000);
    rename(&mut alice, "pair", 20_000);
    alice.engine.tick(20_010).unwrap();
    assert!(
        alice.engine.has_pending_commit(&ch),
        "with another member the settle window still applies"
    );
    alice.engine.tick(21_000).unwrap();
    assert!(!alice.engine.has_pending_commit(&ch));
}

/// Our own pending change says so (`own_change`), so the app can word it as
/// "Applying a change" rather than "Catching up"; finalizing clears both flags.
#[test]
fn our_own_pending_change_is_flagged_as_ours() {
    let ch = space();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    alice.engine.create_space(&ch, "general").unwrap();
    add_device(&mut alice, &mut [], &mut bob, 1_000);
    let mut meta = alice.engine.space_context(&ch).unwrap().meta;
    meta.name = "renamed".into();
    let staged = alice
        .engine
        .edit_space_context(&ch, &ContextEdit::SetMeta(meta), 10_000)
        .unwrap();
    let sync = |step: &EngineStep| {
        step.events
            .iter()
            .filter_map(|e| match e {
                EngineEvent::SyncStateChanged {
                    syncing,
                    own_change,
                    ..
                } => Some((*syncing, *own_change)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(sync(&staged), vec![(true, true)]);
    let done = alice.engine.tick(11_000).unwrap();
    assert_eq!(sync(&done), vec![(false, false)]);
}
