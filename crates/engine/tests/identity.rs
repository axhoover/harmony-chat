//! Identity v2 through the engine: one account on two devices, device linking,
//! revocation (frames dropped, leaves removed), and the signed-out signal.
//!
//! Deterministic and offline: three in-memory engines shuttle frames by hand.
//! The keystores live in temp dirs that outlive each test, because certifying
//! and revoking persist the keystore file.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use harmony_core_types::{Content, IdentityId, Post, SpaceId};
use harmony_engine::{
    Effect, Engine, EngineConfig, EngineError, EngineEvent, EngineStep, KeyExchange, RelayInstance,
};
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

fn text_from(step: &EngineStep) -> Option<(IdentityId, String)> {
    step.events.iter().find_map(|e| match e {
        EngineEvent::MessageReceived(m) => m
            .content
            .text_and_mentions()
            .map(|(t, _)| (m.author.clone(), t.to_string())),
        _ => None,
    })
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

#[test]
fn a_second_device_joins_and_speaks_as_the_account() {
    let ch = space();
    let (laptop, mut phone, mut bob) = alice_two_devices_and_bob();

    // One account, two leaves.
    assert_eq!(bob.engine.members(&ch), {
        let mut m = vec![laptop.id.clone(), bob.id.clone()];
        m.sort();
        m
    });
    let alice_devices: Vec<_> = bob
        .engine
        .peer_devices(&ch)
        .into_iter()
        .filter(|(_, owner)| owner == &laptop.id)
        .collect();
    assert_eq!(alice_devices.len(), 2, "Bob sees both of Alice's devices");
    assert_eq!(
        bob.engine
            .device_owner(&ch, &phone.engine.device_id())
            .as_ref(),
        Some(&laptop.id)
    );

    // The phone's message is authored by the ACCOUNT.
    let sent = phone
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("from my phone")),
            None,
            30_000,
        )
        .unwrap();
    let got = deliver(&sent, &mut bob, &phone.id, 30_000);
    assert_eq!(
        text_from(&got),
        Some((laptop.id.clone(), "from my phone".to_string()))
    );
}

#[test]
fn a_revoked_device_is_dropped_then_removed_and_signed_out() {
    let ch = space();
    let (mut laptop, mut phone, mut bob) = alice_two_devices_and_bob();
    let phone_key = phone.engine.device_key();

    // The laptop revokes the phone: it announces the record and, as the
    // designated member (the account's own lowest-leaf live device), stages
    // the removal commit in the same step.
    let revoke = laptop
        .engine
        .revoke_device(phone_key.clone(), 40_000)
        .unwrap();
    assert_eq!(
        revoke.outbound().len(),
        2,
        "the record, then the removal commit"
    );
    assert!(laptop.engine.has_pending_commit(&ch));

    // Bob learns the revocation from the record alone (the first frame) ...
    let record_only = EngineStep {
        effects: vec![Effect::Broadcast(revoke.outbound()[0].clone())],
        ..EngineStep::default()
    };
    let at_bob = deliver(&record_only, &mut bob, &laptop.id, 40_000);
    assert!(at_bob.events.iter().any(|e| matches!(
        e,
        EngineEvent::AccountChanged { identity, revoked, .. }
            if identity == &laptop.id && revoked == &vec![phone_key.clone()]
    )));
    assert!(!bob.engine.device_is_valid(&laptop.id, &phone_key));

    // ... so the phone's frames are dropped before its leaf is even gone.
    let sent = phone
        .engine
        .send_op(&ch, Content::Post(Post::text("still here?")), None, 40_100)
        .unwrap();
    let got = deliver(&sent, &mut bob, &phone.id, 40_100);
    assert_eq!(text_from(&got), None, "a revoked device cannot speak");
    assert!(got
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::Dropped { .. })));

    // The phone learns it was signed out.
    let at_phone = deliver(&record_only, &mut phone, &laptop.id, 40_200);
    assert!(at_phone
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::DeviceSignedOut)));

    // The removal commit lands: the phone's leaf is gone everywhere.
    let commit_only = EngineStep {
        effects: vec![Effect::Broadcast(revoke.outbound()[1].clone())],
        ..EngineStep::default()
    };
    deliver(&commit_only, &mut bob, &laptop.id, 40_300);
    bob.engine.tick(40_400).unwrap();
    laptop.engine.tick(45_000).unwrap();
    assert!(!laptop.engine.has_device(&ch, &phone_key));
    assert!(!bob.engine.has_device(&ch, &phone_key));
    assert_eq!(laptop.engine.epoch(&ch), bob.engine.epoch(&ch));
    assert!(
        bob.engine.is_member(&ch, &laptop.id),
        "the account stays a member on its laptop"
    );

    // Nobody seats the revoked device again.
    let other = SpaceId::from_label("other");
    bob.engine.create_space(&other, "test").unwrap();
    let kp = key_package(&phone.engine.publish_key_package(&other).unwrap());
    assert!(matches!(
        bob.engine.add_member(&other, &kp, 50_000),
        Err(EngineError::DeviceNotValid)
    ));
}

#[test]
fn only_the_designated_member_removes_a_revoked_leaf() {
    let ch = space();
    let (mut laptop, phone, mut bob) = alice_two_devices_and_bob();
    let phone_key = phone.engine.device_key();

    // Bob learns of the revocation but does NOT commit: Alice's laptop (a live
    // device of the affected account) is the designated remover.
    let revoke = laptop
        .engine
        .revoke_device(phone_key.clone(), 40_000)
        .unwrap();
    let record_only = EngineStep {
        effects: vec![Effect::Broadcast(revoke.outbound()[0].clone())],
        ..EngineStep::default()
    };
    deliver(&record_only, &mut bob, &laptop.id, 40_000);
    let tick = bob.engine.tick(41_000).unwrap();
    assert!(!bob.engine.has_pending_commit(&ch));
    assert!(tick.outbound().is_empty(), "Bob stages no competing commit");
}

#[test]
fn account_state_survives_a_restart() {
    let (laptop, phone, bob) = alice_two_devices_and_bob();
    let phone_key = phone.engine.device_key();
    // Restart Bob (his keystore dir stays alive in `bob._dir`).
    let (keystore, store) = bob.engine.into_parts();
    let revived = Engine::new(keystore, store, config(), relay_instance()).unwrap();
    assert!(revived.device_is_valid(&laptop.id, &phone_key));
    assert_eq!(
        revived
            .account_of(&laptop.id)
            .map(|a| a.live_devices().len()),
        Some(2)
    );
}

#[test]
fn a_roster_credential_is_admitted_once_per_run() {
    let ch = space();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut carol = new_account("carol");
    alice.engine.create_space(&ch, "test").unwrap();
    assert_eq!(
        alice.engine.admitted_credentials_for_test(),
        0,
        "our own credential is never remembered"
    );

    add_device(&mut alice, &mut [], &mut bob, 1_000);
    assert_eq!(alice.engine.admitted_credentials_for_test(), 1);
    assert_eq!(bob.engine.admitted_credentials_for_test(), 1);

    // A new member adds exactly one credential on each peer already there; the
    // ones seen before are skipped, not admitted again.
    add_device(&mut alice, &mut [&mut bob], &mut carol, 10_000);
    assert_eq!(alice.engine.admitted_credentials_for_test(), 2);
    assert_eq!(bob.engine.admitted_credentials_for_test(), 2);
    assert_eq!(carol.engine.admitted_credentials_for_test(), 2);

    // Skipping changes nothing anyone can observe: everyone still holds every
    // other account, with its device valid, and frames flow.
    let (bob_key, carol_key) = (bob.engine.device_key(), carol.engine.device_key());
    assert!(alice.engine.device_is_valid(&bob.id, &bob_key));
    assert!(alice.engine.device_is_valid(&carol.id, &carol_key));
    assert!(bob.engine.device_is_valid(&carol.id, &carol_key));
    let sent = carol
        .engine
        .send_op(&ch, Content::Post(Post::text("hello")), None, 20_000)
        .unwrap();
    let got = deliver(&sent, &mut bob, &carol.id, 20_000);
    assert_eq!(
        text_from(&got),
        Some((carol.id.clone(), "hello".to_string()))
    );
}

/// When the designated member's removal commit for a revoked device is too large
/// to send, nothing is staged and the engine says so LOUDLY (the device can still
/// decrypt until it is removed), instead of a quiet warning.
#[test]
fn an_oversized_removal_of_a_revoked_device_is_reported_loudly() {
    let ch = space();
    let (mut laptop, phone, _bob) = alice_two_devices_and_bob();
    let phone_key = phone.engine.device_key();
    let epoch = laptop.engine.epoch(&ch);
    laptop.engine.set_max_commit_frame_bytes_for_test(64);
    let step = laptop
        .engine
        .revoke_device(phone_key.clone(), 40_000)
        .unwrap();
    let reported: Vec<_> = step
        .events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::RevokedDevicesNotRemoved {
                space,
                devices,
                len,
                max,
            } => Some((space.clone(), *devices, *len, *max)),
            _ => None,
        })
        .collect();
    assert_eq!(reported.len(), 1, "{:?}", step.events);
    let (space_of, devices, len, max) = &reported[0];
    assert_eq!(space_of, &ch);
    assert_eq!(*devices, 1);
    assert_eq!(*max, 64);
    assert!(len > max);
    // Nothing staged, epoch unchanged; the revocation itself still stands.
    assert!(!laptop.engine.has_pending_commit(&ch));
    assert_eq!(laptop.engine.epoch(&ch), epoch);
    assert!(!laptop.engine.device_is_valid(&laptop.id, &phone_key));
}

#[test]
fn a_remembered_credential_does_not_shield_a_revoked_device() {
    let (mut laptop, phone, mut bob) = alice_two_devices_and_bob();
    let phone_key = phone.engine.device_key();
    // Bob admitted the phone's credential when its leaf was seated.
    assert!(bob.engine.device_is_valid(&laptop.id, &phone_key));
    let remembered = bob.engine.admitted_credentials_for_test();
    assert_eq!(remembered, 2, "the laptop's and the phone's credentials");

    // Bob learns the revocation from the record alone; the phone's leaf stays.
    let revoke = laptop
        .engine
        .revoke_device(phone_key.clone(), 40_000)
        .unwrap();
    let record_only = EngineStep {
        effects: vec![Effect::Broadcast(revoke.outbound()[0].clone())],
        ..EngineStep::default()
    };
    deliver(&record_only, &mut bob, &laptop.id, 40_000);
    assert!(!bob.engine.device_is_valid(&laptop.id, &phone_key));

    // A later epoch change walks the roster again with the phone's credential
    // still in it (the removal commit seats nothing new but does advance the
    // epoch). The remembered credential is skipped, and must not bring the
    // revoked device back.
    let commit_only = EngineStep {
        effects: vec![Effect::Broadcast(revoke.outbound()[1].clone())],
        ..EngineStep::default()
    };
    deliver(&commit_only, &mut bob, &laptop.id, 40_300);
    bob.engine.tick(40_400).unwrap();
    assert!(!bob.engine.device_is_valid(&laptop.id, &phone_key));
    assert_eq!(bob.engine.admitted_credentials_for_test(), remembered);
}

/// Every message text in `step`'s events, in order.
fn texts(step: &EngineStep) -> Vec<String> {
    step.events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::MessageReceived(m) => {
                m.content.text_and_mentions().map(|(t, _)| t.to_string())
            }
            _ => None,
        })
        .collect()
}

/// Sync model F2 (docs/sync-model.md): the peer buffer holds a frame until every
/// DEVICE of the roster has acknowledged it. When acknowledgements were counted
/// per ACCOUNT, the laptop's reply acknowledged Bob's message for the phone too,
/// so Bob pruned it and the phone, back online, could never catch up on it.
#[test]
fn a_sibling_does_not_acknowledge_frames_for_an_offline_device() {
    let ch = space();
    let (mut laptop, mut phone, mut bob) = alice_two_devices_and_bob();

    // The phone is offline. Bob writes; the laptop reads it and answers.
    let m = bob
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("while you were out")),
            None,
            30_000,
        )
        .unwrap();
    deliver(&m, &mut laptop, &bob.id, 30_000);
    let n = laptop
        .engine
        .send_op(&ch, Content::Post(Post::text("seen it")), None, 31_000)
        .unwrap();
    deliver(&n, &mut bob, &laptop.id, 31_000);
    // Bob's buffer prunes on its tick.
    bob.engine.tick(32_000).unwrap();

    // The phone comes back and catches up from Bob.
    let request = phone.engine.request_catch_up(&ch).unwrap();
    let batch = deliver(&request, &mut bob, &phone.id, 33_000);
    let replayed = deliver(&batch, &mut phone, &bob.id, 33_000);
    let got = texts(&replayed);
    assert!(
        got.contains(&"while you were out".to_string()),
        "the phone must still get Bob's message; got {got:?}"
    );
    assert!(
        got.contains(&"seen it".to_string()),
        "and its sibling's reply"
    );
}

/// Sync model F4 (docs/sync-model.md): member state is kept per DEVICE and shown
/// per account as a join. When it was keyed per account, the phone's goodbye
/// (sent as iOS suspends the app) marked Alice offline while her laptop was
/// still online, and the phone's heartbeat (not sharing) ended the laptop's
/// screen share on every watcher's screen.
#[test]
fn sibling_devices_do_not_overwrite_each_others_member_state() {
    let ch = space();
    let (mut laptop, mut phone, mut bob) = alice_two_devices_and_bob();

    // The laptop is online and shares its screen.
    let online = laptop.engine.send_member_state(&ch, true, 40_000).unwrap();
    let at_bob = deliver(&online, &mut bob, &laptop.id, 40_000);
    assert!(at_bob.events.iter().any(|e| matches!(
        e,
        EngineEvent::PresenceChanged { identity, online: true, .. } if identity == &laptop.id
    )));
    let share = laptop.engine.send_screen_share(&ch, true, 41_000).unwrap();
    let at_bob = deliver(&share, &mut bob, &laptop.id, 41_000);
    assert!(at_bob.events.iter().any(|e| matches!(
        e,
        EngineEvent::ScreenShareChanged { identity, sharing: true, .. } if identity == &laptop.id
    )));

    // The phone beats (not sharing), then says goodbye as it goes to the background.
    let beat = phone.engine.send_member_state(&ch, true, 42_000).unwrap();
    let at_bob = deliver(&beat, &mut bob, &phone.id, 42_000);
    let bye = phone.engine.send_member_state(&ch, false, 43_000).unwrap();
    let after_bye = deliver(&bye, &mut bob, &phone.id, 43_000);
    for e in at_bob.events.iter().chain(after_bye.events.iter()) {
        assert!(
            !matches!(e, EngineEvent::ScreenShareChanged { sharing: false, .. }),
            "the phone's beat must not end the laptop's share: {e:?}"
        );
        assert!(
            !matches!(e, EngineEvent::PresenceChanged { online: false, .. }),
            "Alice is still online on her laptop: {e:?}"
        );
    }
    assert!(bob
        .engine
        .presence(&ch)
        .contains(&(laptop.id.clone(), true)));

    // Once the laptop says goodbye too, Alice is offline and no longer sharing.
    let bye = laptop.engine.send_member_state(&ch, false, 44_000).unwrap();
    let at_bob = deliver(&bye, &mut bob, &laptop.id, 44_000);
    assert!(at_bob.events.iter().any(|e| matches!(
        e,
        EngineEvent::PresenceChanged { identity, online: false, .. } if identity == &laptop.id
    )));
}

/// Sync model F6 (docs/sync-model.md): two devices of one account that edit the
/// profile before hearing of each other's edit write the SAME version. Every
/// device must then keep the same record, whatever order the two arrived in;
/// with "accept only a strictly greater version" each kept the one it saw first.
#[test]
fn concurrent_profile_edits_from_two_devices_converge() {
    let ch = space();
    let (mut laptop, mut phone, mut bob) = alice_two_devices_and_bob();
    let from_laptop = laptop
        .engine
        .set_profile("Alice (laptop)", "#112233", "", None, 50_000)
        .unwrap();
    let from_phone = phone
        .engine
        .set_profile("Alice (phone)", "#445566", "", None, 50_001)
        .unwrap();
    // Each device hears the other's edit; Bob hears the phone's first.
    deliver(&from_phone, &mut laptop, &phone.id, 50_100);
    deliver(&from_laptop, &mut phone, &laptop.id, 50_100);
    deliver(&from_phone, &mut bob, &phone.id, 50_100);
    deliver(&from_laptop, &mut bob, &laptop.id, 50_100);

    let name = |dev: &Dev| {
        dev.engine
            .profile(&laptop.id)
            .map(|p| p.display_name)
            .unwrap_or_default()
    };
    let (l, p, b) = (name(&laptop), name(&phone), name(&bob));
    assert_eq!(l, p, "the laptop and the phone show different profiles");
    assert_eq!(l, b, "Bob shows a different profile than Alice's devices");
    let _ = ch;
}

/// GUI test 2026-12-26: a member's name showed as a hex id on the other device
/// of an account that was already in the space, because members re-announced
/// their profile only when a new ACCOUNT joined, not a new device of one.
#[test]
fn a_new_device_of_a_member_account_learns_the_other_members_names() {
    let ch = space();
    let mut laptop = new_account("alice");
    let mut bob = new_account("bob");
    laptop.engine.create_space(&ch, "test").unwrap();
    add_device(&mut laptop, &mut [], &mut bob, 1_000);
    let named = bob
        .engine
        .set_profile("Bob", "#336699", "", None, 2_000)
        .unwrap();
    deliver(&named, &mut laptop, &bob.id, 2_000);
    assert_eq!(
        laptop.engine.profile(&bob.id).map(|p| p.display_name),
        Some("Bob".to_string())
    );

    let (mut phone, announce) = link(&mut laptop, 10_000);
    deliver(&announce, &mut bob, &laptop.id, 10_000);
    // The laptop adds the phone; Bob processes the commit and the tick after it,
    // and whatever Bob sends then reaches the phone once it has joined.
    let kp = key_package(&phone.engine.publish_key_package(&ch).unwrap());
    let commit = laptop.engine.add_member(&ch, &kp, 20_000).unwrap();
    let mut from_bob = deliver(&commit, &mut bob, &laptop.id, 20_000);
    from_bob.append(bob.engine.tick(20_010).unwrap());
    let finalized = laptop.engine.tick(25_000).unwrap();
    phone
        .engine
        .join_from_welcome(&ch, &welcome(&finalized), 25_000)
        .unwrap();
    from_bob.append(bob.engine.tick(25_010).unwrap());
    deliver(&from_bob, &mut phone, &bob.id, 25_020);

    assert_eq!(
        phone.engine.profile(&bob.id).map(|p| p.display_name),
        Some("Bob".to_string()),
        "the phone shows Bob's id instead of his name"
    );
}

/// GUI test 2026-12-26: on the other device of the sender's account, a message
/// sat under "Sending…" forever, because the app could not tell this device's
/// local echo from a message another device of the account sent.
#[test]
fn only_the_sending_device_marks_a_message_as_sent_from_here() {
    let ch = space();
    let (mut laptop, mut phone, _bob) = alice_two_devices_and_bob();
    let sent = phone
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("from my phone")),
            None,
            30_000,
        )
        .unwrap();
    let sent_here = |step: &EngineStep| {
        step.events
            .iter()
            .filter(|e| matches!(e, EngineEvent::SentFromHere { .. }))
            .count()
    };
    assert_eq!(sent_here(&sent), 1, "the phone's own echo is marked");
    let at_laptop = deliver(&sent, &mut laptop, &phone.id, 30_000);
    assert!(text_from(&at_laptop).is_some(), "the laptop got the post");
    assert_eq!(
        sent_here(&at_laptop),
        0,
        "the laptop would show the phone's post as still sending"
    );
}

#[test]
/// Alex, 2026-12-29: the phone joined a call before it had caught up on what the
/// laptop (same account) did earlier, so its join carried a LOWER Lamport time
/// than the laptop's earlier leave, and Windows showed the account out of the
/// call until the phone caught up and joined again. Call ops are ordered by the
/// author's wall clock first, so the person's newest act counts.
fn a_phone_that_was_away_shows_in_the_call_it_joins_after_its_laptop_left() {
    use harmony_core_types::{CallEvent, ChannelChange, ChannelId};
    let ch = space();
    let (mut laptop, mut phone, mut bob) = alice_two_devices_and_bob();
    let create = laptop
        .engine
        .send_op(
            &ch,
            Content::Channel(ChannelChange::CreateVoice {
                name: "General".into(),
            }),
            None,
            30_000,
        )
        .unwrap();
    deliver(&create, &mut bob, &laptop.id, 30_000);
    deliver(&create, &mut phone, &laptop.id, 30_000);
    let voice = ChannelId::created_by(&sent_message(&create).id);

    // The phone is away. Laptop and Bob call and chat; the laptop leaves.
    let mut t = 31_000;
    let j = laptop
        .engine
        .send_op(&ch, Content::Call(CallEvent::Join(voice)), None, t)
        .unwrap();
    deliver(&j, &mut bob, &laptop.id, t);
    for _ in 0..5 {
        t += 100;
        let p = bob
            .engine
            .send_op(&ch, Content::Post(Post::text("hi")), None, t)
            .unwrap();
        deliver(&p, &mut laptop, &bob.id, t);
    }
    t += 100;
    let l = laptop
        .engine
        .send_op(&ch, Content::Call(CallEvent::Leave(voice)), None, t)
        .unwrap();
    deliver(&l, &mut bob, &laptop.id, t);

    // The phone comes back and joins the call before catching up.
    t += 100;
    let pj = phone
        .engine
        .send_op(&ch, Content::Call(CallEvent::Join(voice)), None, t)
        .unwrap();
    deliver(&pj, &mut bob, &phone.id, t);

    let rooms = harmony_model::fold_calls(&bob.engine.history(&ch).unwrap()).rooms;
    assert_eq!(
        rooms.get(&laptop.id),
        Some(&voice),
        "Bob sees Alice (on her phone) in the call"
    );

    // The phone catches up later: it agrees, and so does the laptop.
    deliver(&j, &mut phone, &laptop.id, t);
    deliver(&l, &mut phone, &laptop.id, t);
    deliver(&pj, &mut laptop, &phone.id, t);
    for dev in [&phone, &laptop] {
        let rooms = harmony_model::fold_calls(&dev.engine.history(&ch).unwrap()).rooms;
        assert_eq!(rooms.get(&laptop.id), Some(&voice));
    }
}

#[test]
fn a_call_op_is_stamped_after_every_call_op_of_its_account_it_has_seen() {
    use harmony_core_types::{CallEvent, ChannelChange, ChannelId};
    let ch = space();
    let (mut laptop, mut phone, mut bob) = alice_two_devices_and_bob();
    let create = laptop
        .engine
        .send_op(
            &ch,
            Content::Channel(ChannelChange::CreateVoice {
                name: "General".into(),
            }),
            None,
            30_000,
        )
        .unwrap();
    deliver(&create, &mut bob, &laptop.id, 30_000);
    deliver(&create, &mut phone, &laptop.id, 30_000);
    let voice = ChannelId::created_by(&sent_message(&create).id);

    // The laptop's clock runs 2 s ahead of the phone's. The phone sees its join,
    // then joins itself one second later by its own clock: it takes the call.
    let j = laptop
        .engine
        .send_op(&ch, Content::Call(CallEvent::Join(voice)), None, 42_000)
        .unwrap();
    deliver(&j, &mut phone, &laptop.id, 40_000);
    let pj = phone
        .engine
        .send_op(&ch, Content::Call(CallEvent::Join(voice)), None, 41_000)
        .unwrap();
    let laptop_join = sent_message(&j);
    let phone_join = sent_message(&pj);
    assert!(
        harmony_model::call_order_key(&phone_join) > harmony_model::call_order_key(&laptop_join)
    );
    assert_eq!(phone_join.time.wall_clock_ms, 42_001);

    // A sibling stamped far in the future is not followed (its clock is wrong).
    let far = laptop
        .engine
        .send_op(
            &ch,
            Content::Call(CallEvent::Leave(voice)),
            None,
            10_000_000,
        )
        .unwrap();
    deliver(&far, &mut phone, &laptop.id, 50_000);
    let next = phone
        .engine
        .send_op(&ch, Content::Call(CallEvent::Leave(voice)), None, 50_000)
        .unwrap();
    assert_eq!(sent_message(&next).time.wall_clock_ms, 50_000);
}

fn sent_message(step: &EngineStep) -> harmony_core_types::Message {
    step.events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(m.clone()),
            _ => None,
        })
        .expect("a local echo")
}
