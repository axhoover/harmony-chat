//! In-crate tests for what a newcomer's STATE BUNDLE may carry.
//!
//! They live in-crate because they forge a bundle with the `#[cfg(test)]`
//! [`Engine::seal_forged_bundle`] hook: an honest build never puts a call op in a
//! bundle, so only a forged one can show that the receiver refuses it.

use harmony_core_types::{
    CallEvent, ChannelId, Content, IdentityId, Message, MessageId, Post, SendTime, SpaceId,
};
use harmony_identity::Keystore;
use harmony_store::MemoryStore;

use crate::{Engine, EngineConfig, EngineEvent, EngineStep, KeyExchange};

struct Node {
    engine: Engine<MemoryStore>,
    id: IdentityId,
}

fn node(name: &str) -> Node {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keystore.json");
    let keystore = Keystore::create(&path, name, "correct horse").expect("create keystore");
    let id = keystore.identity();
    let config = EngineConfig {
        settle_window_ms: 1_000,
        passive_settle_window_ms: 1,
        ..EngineConfig::default()
    };
    let engine = Engine::new(
        keystore,
        MemoryStore::new(),
        config,
        crate::test_relay_instance(),
    )
    .expect("engine::new");
    Node { engine, id }
}

fn welcome(step: &EngineStep) -> (Vec<u8>, Option<Vec<u8>>) {
    step.key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, state, .. } => Some((bytes.clone(), state.clone())),
            KeyExchange::KeyPackage { .. } => None,
        })
        .expect("a released welcome")
}

/// `a` admits `b`; returns the honest bundle `a` built for it.
fn admit(a: &mut Node, b: &mut Node, space: &SpaceId, now: u64) -> Vec<u8> {
    let published = b.engine.publish_key_package(space).expect("publish");
    let kp = published
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            KeyExchange::Welcome { .. } => None,
        })
        .expect("key package");
    a.engine.add_member(space, &kp, now).expect("add");
    let finalized = a.engine.tick(now + 5_000).expect("tick");
    let (bytes, state) = welcome(&finalized);
    b.engine
        .join_from_welcome(space, &bytes, now + 5_000)
        .expect("join");
    state.expect("a bundle")
}

fn has_call(node: &Node, space: &SpaceId) -> bool {
    node.engine
        .history(space)
        .expect("history")
        .iter()
        .any(|m| matches!(m.content, Content::Call(_)))
}

#[test]
fn an_honest_bundle_leaves_call_ops_out() {
    let space = SpaceId::from_label("s");
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&space, "test").expect("create");
    a.engine
        .send_op(&space, Content::Post(Post::text("hello")), None, 500)
        .expect("post");
    let voice = a
        .engine
        .send_op(
            &space,
            Content::Channel(harmony_core_types::ChannelChange::CreateVoice {
                name: "lounge".into(),
            }),
            None,
            550,
        )
        .expect("voice channel")
        .events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(ChannelId::created_by(&m.id)),
            _ => None,
        })
        .expect("echo");
    a.engine
        .send_op(&space, Content::Call(CallEvent::Join(voice)), None, 600)
        .expect("join the call");
    assert!(has_call(&a, &space));
    let bundle = admit(&mut a, &mut b, &space, 1_000);
    b.engine
        .apply_state_bundle(&space, &bundle, 7_000)
        .expect("apply");
    let history = b.engine.history(&space).expect("history");
    assert!(history
        .iter()
        .any(|m| matches!(m.content, Content::Post(_))));
    assert!(!has_call(&b, &space));
}

/// The admitter forges "the victim joined another room" with a huge logical clock,
/// which would outrank every real call op the victim ever sends. The newcomer must
/// neither store nor surface it, so the voice-room filter never sees it.
#[test]
fn a_forged_call_op_in_a_bundle_is_never_stored_or_surfaced() {
    let space = SpaceId::from_label("s");
    let mut a = node("alice");
    let mut b = node("bob");
    let victim = node("victim").id;
    a.engine.create_space(&space, "test").expect("create");
    let _honest = admit(&mut a, &mut b, &space, 1_000);
    let forged_room = ChannelId([7; 32]);
    let op = |content: Content, logical: u64| Message {
        id: MessageId([0; 32]),
        space: space.clone(),
        author: victim.clone(),
        time: SendTime {
            logical,
            wall_clock_ms: 6_500,
        },
        content,
        lifetime_ms: None,
    };
    let forged = a
        .engine
        .seal_forged_bundle(
            &space,
            &[
                op(Content::Call(CallEvent::Join(forged_room)), u64::MAX - 1),
                op(Content::Post(Post::text("invented")), 3),
            ],
        )
        .expect("seal");
    let step = b
        .engine
        .apply_state_bundle(&space, &forged, 7_000)
        .expect("apply");
    assert!(!has_call(&b, &space));
    assert!(!step.events.iter().any(|e| matches!(
        e,
        EngineEvent::MessageReceived(m) if matches!(m.content, Content::Call(_))
    )));
    // The rest of the bundle still applies (history is labelled as shared, not trusted).
    assert!(step
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::HistoryShared { count: 1, .. })));
    // The space-wide ops the runner seeds its room map from hold no call op either.
    assert!(!b
        .engine
        .space_meta(&space)
        .expect("meta")
        .iter()
        .any(|m| matches!(m.content, Content::Call(_))));
}
