//! Leaving a space so the other members know (DEFERRED.md #35): the logged
//! `Leave`, removal of the account's leaves by ONE designated member, the
//! account-wide leave across devices, durability of the owed removal, and rejoin.
//!
//! Deterministic and offline: in-memory engines shuttle frames by hand (the same
//! harness as `identity.rs`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use harmony_core_types::{Content, IdentityId, SpaceId};
use harmony_engine::{Engine, EngineConfig, EngineEvent, EngineStep, KeyExchange, RelayInstance};
use harmony_identity::{Keystore, PendingDevice};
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
    SpaceId::from_label("general")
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

/// Link a new device to `primary`'s account: certify its key (announced on
/// every space `primary` is in; returned) and hand it the record + root.
fn link(primary: &mut Dev, now: u64) -> (Dev, EngineStep) {
    let pending = PendingDevice::generate();
    let step = primary
        .engine
        .certify_device(pending.public_key(), "phone", now)
        .unwrap();
    let record = primary.engine.keystore().account().to_record();
    let grant = primary.engine.keystore().grant_root();
    let dir = tempfile::tempdir().unwrap();
    let keystore = pending
        .finish(
            dir.path().join("keystore.json"),
            "alice",
            "pw",
            &record,
            grant,
        )
        .unwrap();
    assert_eq!(keystore.identity(), primary.id);
    let engine = Engine::new(keystore, MemoryStore::new(), config(), relay_instance()).unwrap();
    let dev = Dev {
        engine,
        id: primary.id.clone(),
        _dir: dir,
    };
    (dev, step)
}

/// Feed every outbound frame of `step` to `to`, collecting what it produced.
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

fn key_package(step: &EngineStep) -> Vec<u8> {
    step.key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("a key package")
}

fn welcome(step: &EngineStep) -> Vec<u8> {
    step.key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("a welcome")
}

/// `committer` adds the device behind `kp`; the commit reaches `others`, the
/// Welcome reaches `joiner`. Every party ends at the same epoch.
fn add_device(committer: &mut Dev, others: &mut [&mut Dev], joiner: &mut Dev, now: u64) {
    let ch = space();
    let kp = key_package(&joiner.engine.publish_key_package(&ch).unwrap());
    let commit = committer.engine.add_member(&ch, &kp, now).unwrap();
    let from = committer.id.clone();
    for other in others.iter_mut() {
        deliver(&commit, other, &from, now);
        other.engine.tick(now + 10).unwrap();
    }
    let finalized = committer.engine.tick(now + 5_000).unwrap();
    joiner
        .engine
        .join_from_welcome(&ch, &welcome(&finalized), now + 5_000)
        .unwrap();
}

/// Alice (laptop) founds the space and adds Bob, then links her phone and
/// adds it. Returns (laptop, phone, bob), all at the same epoch.
fn alice_two_devices_and_bob() -> (Dev, Dev, Dev) {
    let ch = space();
    let mut laptop = new_account("alice");
    let mut bob = new_account("bob");
    laptop.engine.create_space(&ch, "test").unwrap();
    add_device(&mut laptop, &mut [], &mut bob, 1_000);

    let (mut phone, announce) = link(&mut laptop, 10_000);
    // The laptop announced the updated record (now with two devices) to Bob.
    assert!(!announce.outbound().is_empty(), "the new cert is announced");
    let at_bob = deliver(&announce, &mut bob, &laptop.id, 10_000);
    assert!(at_bob.events.iter().any(|e| matches!(
        e,
        EngineEvent::AccountChanged { identity, .. } if identity == &laptop.id
    )));

    add_device(&mut laptop, &mut [&mut bob], &mut phone, 20_000);
    (laptop, phone, bob)
}

/// Alice founds the space and adds Bob, then Carol. Returns all three at the
/// same epoch.
fn alice_bob_carol() -> (Dev, Dev, Dev) {
    let ch = space();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut carol = new_account("carol");
    alice.engine.create_space(&ch, "test").unwrap();
    add_device(&mut alice, &mut [], &mut bob, 1_000);
    add_device(&mut alice, &mut [&mut bob], &mut carol, 10_000);
    (alice, bob, carol)
}

fn sorted(mut ids: Vec<IdentityId>) -> Vec<IdentityId> {
    ids.sort();
    ids
}

fn logged_leave_from(step: &EngineStep) -> Option<IdentityId> {
    step.events.iter().find_map(|e| match e {
        EngineEvent::MessageReceived(m) if matches!(m.content, Content::Leave) => {
            Some(m.author.clone())
        }
        _ => None,
    })
}

#[test]
fn a_leave_is_logged_and_the_designated_member_removes_the_leaver() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let carol_key = carol.engine.device_key();

    // Carol announces her leave, then purges her local state.
    let leave = carol.engine.announce_leave(&ch, 30_000).unwrap();
    assert_eq!(leave.outbound().len(), 1, "one Leave frame");
    assert!(
        leave.events.is_empty(),
        "no local echo into a log about to go"
    );
    carol.engine.leave_space(&ch).unwrap();
    assert!(carol.engine.epoch(&ch).is_none());

    // Bob logs it (a feed line) and marks Carol's leaf, but is NOT the remover.
    let at_bob = deliver(&leave, &mut bob, &carol.id, 30_000);
    assert_eq!(logged_leave_from(&at_bob), Some(carol.id.clone()));
    assert!(bob.engine.is_departing(&ch, &carol_key));
    assert!(!bob.engine.has_pending_commit(&ch), "Bob stages nothing");
    assert!(at_bob.outbound().is_empty());

    // Alice (lowest leaf) stages the removal at once.
    let at_alice = deliver(&leave, &mut alice, &carol.id, 30_000);
    assert_eq!(logged_leave_from(&at_alice), Some(carol.id.clone()));
    assert!(
        alice.engine.has_pending_commit(&ch),
        "the designated member commits"
    );
    assert_eq!(at_alice.outbound().len(), 1, "the removal commit");

    // The commit reaches Bob; Alice finalizes after the settle window.
    deliver(&at_alice, &mut bob, &alice.id, 30_100);
    bob.engine.tick(30_200).unwrap();
    alice.engine.tick(35_000).unwrap();
    let expected = sorted(vec![alice.id.clone(), bob.id.clone()]);
    assert_eq!(alice.engine.members(&ch), expected);
    assert_eq!(bob.engine.members(&ch), expected);
    assert_eq!(alice.engine.epoch(&ch), bob.engine.epoch(&ch));
    // The removal is no longer owed by anyone.
    assert!(!alice.engine.is_departing(&ch, &carol_key));
    assert!(!bob.engine.is_departing(&ch, &carol_key));
}

#[test]
fn leaving_on_one_device_leaves_the_whole_account() {
    let ch = space();
    let (mut laptop, mut phone, mut bob) = alice_two_devices_and_bob();
    let (laptop_key, phone_key) = (laptop.engine.device_key(), phone.engine.device_key());

    // Alice owns the space, and nobody else may remove an owner's devices, so
    // she cannot just leave: she makes Bob the owner first.
    assert!(matches!(
        phone.engine.announce_leave(&ch, 30_000),
        Err(harmony_engine::EngineError::OwnerMustTransfer)
    ));
    let handover = laptop
        .engine
        .edit_space_context(
            &ch,
            &harmony_core_types::ContextEdit::Roles(
                harmony_core_types::RolesEdit::TransferOwnership { to: bob.id.clone() },
            ),
            30_000,
        )
        .unwrap();
    deliver(&handover, &mut phone, &laptop.id, 30_000);
    deliver(&handover, &mut bob, &laptop.id, 30_000);
    phone.engine.tick(31_100).unwrap();
    bob.engine.tick(31_100).unwrap();
    laptop.engine.tick(35_000).unwrap();
    assert!(bob.engine.role_table(&ch).is_owner(&bob.id));

    let leave = phone.engine.announce_leave(&ch, 40_000).unwrap();
    phone.engine.leave_space(&ch).unwrap();

    // The laptop is told to leave too (the host then leaves without a new notice).
    let at_laptop = deliver(&leave, &mut laptop, &phone.id, 40_000);
    assert!(at_laptop
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::AccountLeftSpace(c) if c == &ch)));
    assert!(
        !laptop.engine.has_pending_commit(&ch),
        "a leaver never commits"
    );

    // Bob, the only member left, removes BOTH of Alice's leaves in one commit.
    let at_bob = deliver(&leave, &mut bob, &phone.id, 40_000);
    assert!(bob.engine.is_departing(&ch, &laptop_key));
    assert!(bob.engine.is_departing(&ch, &phone_key));
    assert!(bob.engine.has_pending_commit(&ch));
    assert_eq!(at_bob.outbound().len(), 1);
    laptop.engine.leave_space(&ch).unwrap();
    bob.engine.tick(45_000).unwrap();
    assert_eq!(bob.engine.members(&ch), vec![bob.id.clone()]);
    assert!(!bob.engine.is_departing(&ch, &laptop_key));
    assert!(!bob.engine.is_departing(&ch, &phone_key));
}

#[test]
fn an_owed_removal_survives_a_restart() {
    let ch = space();
    let (_alice, mut bob, mut carol) = alice_bob_carol();
    let carol_key = carol.engine.device_key();
    let leave = carol.engine.announce_leave(&ch, 30_000).unwrap();
    deliver(&leave, &mut bob, &carol.id, 30_000);
    assert!(bob.engine.is_departing(&ch, &carol_key));

    // Restart Bob: the Leave will never be processed again, so the mark must be
    // durable.
    // Bob's keystore dir stays alive in `bob._dir`.
    let (keystore, store) = bob.engine.into_parts();
    let revived = Engine::new(keystore, store, config(), relay_instance()).unwrap();
    assert!(revived.is_departing(&ch, &carol_key));
}

#[test]
fn a_departed_device_can_rejoin_once_its_old_leaf_is_removed() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let carol_key = carol.engine.device_key();
    let leave = carol.engine.announce_leave(&ch, 30_000).unwrap();
    carol.engine.leave_space(&ch).unwrap();
    deliver(&leave, &mut bob, &carol.id, 30_000);

    // Before the removal lands, Carol's device is still seated but departing:
    // an inviter can tell it is returning, not reconnecting.
    assert!(bob.engine.has_device(&ch, &carol_key));
    assert!(bob.engine.is_departing(&ch, &carol_key));

    let removal = deliver(&leave, &mut alice, &carol.id, 30_000);
    deliver(&removal, &mut bob, &alice.id, 30_100);
    bob.engine.tick(30_200).unwrap();
    alice.engine.tick(35_000).unwrap();
    assert!(!alice.engine.has_device(&ch, &carol_key));

    // The same device joins again with a fresh KeyPackage and is seated.
    add_device(&mut alice, &mut [&mut bob], &mut carol, 50_000);
    let expected = sorted(vec![alice.id.clone(), bob.id.clone(), carol.id.clone()]);
    assert_eq!(alice.engine.members(&ch), expected);
    assert_eq!(bob.engine.members(&ch), expected);
    assert_eq!(carol.engine.members(&ch), expected);
    assert!(!bob.engine.is_departing(&ch, &carol_key));
}

#[test]
fn an_account_that_left_needs_an_invite_for_a_new_device() {
    use harmony_core_types::{Admission, InviteRefusal};

    let ch = space();
    let (_alice, mut bob, mut carol) = alice_bob_carol();
    // Carol links a phone while still a member, so Bob learns its cert.
    let (mut phone, announce) = link(&mut carol, 20_000);
    deliver(&announce, &mut bob, &carol.id, 20_000);
    let kp = key_package(&phone.engine.publish_key_package(&ch).unwrap());
    let before = bob.engine.admission(&ch, &kp, None, 20_100).unwrap();
    assert_eq!(before.admission, Admission::Admit { invite: None });

    // Carol leaves: every leaf of her account is departing at Bob.
    let leave = carol.engine.announce_leave(&ch, 30_000).unwrap();
    deliver(&leave, &mut bob, &carol.id, 30_000);
    let after = bob.engine.admission(&ch, &kp, None, 30_100).unwrap();
    assert_eq!(
        after.admission,
        Admission::Refused(InviteRefusal::Unknown),
        "a departed account comes back through an invite"
    );
}
