//! A Welcome delivered through the relay folder: the topic key rides SEALED under
//! the Welcome epoch's newcomer exporter, and the newcomer opens it while joining
//! (docs/relay.md §8).

use harmony_core_types::SpaceId;
use harmony_identity::Keystore;
use harmony_store::MemoryStore;

use crate::{Engine, EngineConfig, EngineError, EngineStep, KeyExchange};

fn node(name: &str) -> Engine<MemoryStore> {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keystore.json");
    let keystore = Keystore::create(&path, name, "correct horse").expect("create keystore");
    let config = EngineConfig {
        settle_window_ms: 1_000,
        passive_settle_window_ms: 1,
        ..EngineConfig::default()
    };
    Engine::new(
        keystore,
        MemoryStore::new(),
        config,
        crate::test_relay_instance(),
    )
    .expect("engine::new")
}

fn key_package(step: &EngineStep) -> Vec<u8> {
    step.key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            KeyExchange::Welcome { .. } => None,
        })
        .expect("key package")
}

/// `a` (holding `topic`) admits `b`; returns the Welcome and its sealed key.
fn admit(
    a: &mut Engine<MemoryStore>,
    b: &mut Engine<MemoryStore>,
    space: &SpaceId,
) -> (Vec<u8>, Option<Vec<u8>>) {
    let kp = key_package(&b.publish_key_package(space).expect("publish"));
    a.add_member(space, &kp, 1_000).expect("add");
    let finalized = a.tick(6_000).expect("tick");
    finalized
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome {
                bytes,
                newcomer_key,
                ..
            } => Some((bytes.clone(), newcomer_key.clone())),
            KeyExchange::KeyPackage { .. } => None,
        })
        .expect("a released welcome")
}

#[test]
fn a_sealed_topic_key_opens_while_joining_and_is_saved() {
    let space = SpaceId::from_label("s");
    let mut a = node("alice");
    let mut b = node("bob");
    a.create_space(&space, "test").expect("create");
    let topic = [5u8; 32];
    a.save_topic_key(&space, &topic).expect("save key");
    let (welcome, sealed) = admit(&mut a, &mut b, &space);
    let sealed = sealed.expect("the welcome carries a sealed key");
    assert!(
        !sealed.windows(32).any(|w| w == topic),
        "never in the clear"
    );
    let (_, key) = b
        .join_from_sealed_welcome(&space, &welcome, &sealed, &|_| true, 6_000)
        .expect("join");
    assert_eq!(key, topic);
    assert_eq!(b.topic_key(&space).expect("load"), Some(topic));
    assert!(b.epoch(&space).is_some());
}

#[test]
fn a_bad_sealed_key_fails_the_join_and_keeps_it_pending() {
    let space = SpaceId::from_label("s");
    let mut a = node("alice");
    let mut b = node("bob");
    a.create_space(&space, "test").expect("create");
    a.save_topic_key(&space, &[5u8; 32]).expect("save key");
    let (welcome, sealed) = admit(&mut a, &mut b, &space);
    let mut bad = sealed.expect("sealed");
    if let Some(last) = bad.last_mut() {
        *last ^= 1;
    }
    assert!(b
        .join_from_sealed_welcome(&space, &welcome, &bad, &|_| true, 6_000)
        .is_err());
    assert!(b.epoch(&space).is_none());
    assert_eq!(b.topic_key(&space).expect("load"), None);
    // The join is still in progress: the genuine key still works.
    let (_, key) = b
        .join_from_sealed_welcome(
            &space,
            &welcome,
            &{
                let mut good = bad.clone();
                if let Some(last) = good.last_mut() {
                    *last ^= 1;
                }
                good
            },
            &|k| *k == [5u8; 32],
            6_000,
        )
        .expect("join with the genuine key");
    assert_eq!(key, [5u8; 32]);
}

#[test]
fn a_welcome_into_another_group_than_the_invited_one_is_refused() {
    // Anyone holding the invite can welcome our KeyPackage into a group of its
    // own; the invite's topic-key check is what tells the real space apart.
    let space = SpaceId::from_label("s");
    let mut a = node("alice");
    let mut b = node("bob");
    a.create_space(&space, "test").expect("create");
    a.save_topic_key(&space, &[5u8; 32]).expect("save key");
    let (welcome, sealed) = admit(&mut a, &mut b, &space);
    let sealed = sealed.expect("sealed");
    let refused =
        b.join_from_sealed_welcome(&space, &welcome, &sealed, &|k| *k == [9u8; 32], 6_000);
    assert!(matches!(refused, Err(EngineError::NotTheInvitedSpace(_))));
    assert!(b.epoch(&space).is_none());
    assert_eq!(b.topic_key(&space).expect("load"), None);
    // Still joining: the matching check accepts the same Welcome.
    b.join_from_sealed_welcome(&space, &welcome, &sealed, &|k| *k == [5u8; 32], 6_000)
        .expect("join");
    assert!(b.epoch(&space).is_some());
}

#[test]
fn no_stored_topic_key_means_no_sealed_key() {
    let space = SpaceId::from_label("s");
    let mut a = node("alice");
    let mut b = node("bob");
    a.create_space(&space, "test").expect("create");
    let (_, sealed) = admit(&mut a, &mut b, &space);
    assert!(sealed.is_none());
}
