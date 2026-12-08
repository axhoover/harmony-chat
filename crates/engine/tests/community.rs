// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Community features: the admitter's STATE BUNDLE (history for new members), and
//! the send-side checks and propagation of pins, polls and threads.

use harmony_core_types::{
    ChannelChange, Content, ContextEdit, IdentityId, Permissions, Post, RolesEdit, SpaceId,
};
use harmony_engine::{
    Engine, EngineConfig, EngineError, EngineEvent, EngineStep, KeyExchange, RelayInstance,
    NEWCOMER_HISTORY_OPS,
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

struct Node {
    engine: Engine<MemoryStore>,
    id: IdentityId,
}

fn node(name: &str) -> Node {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore =
        Keystore::create(dir.path().join("keystore.json"), name, "correct horse").expect("ks");
    let id = keystore.identity();
    let config = EngineConfig {
        settle_window_ms: 1_000,
        passive_settle_window_ms: 1,
        ttl_ms: 60_000,
        relay_enabled: true,
        ..EngineConfig::default()
    };
    let engine = Engine::new(keystore, MemoryStore::new(), config, relay_instance()).expect("new");
    Node { engine, id }
}

fn deliver(step: &EngineStep, to: &mut Node, now: u64) {
    for out in step.outbound() {
        to.engine
            .handle_inbound(&out.space, &IdentityId([0; 32]), &out.frame, now)
            .expect("inbound");
    }
}

/// The (welcome, state bundle) a finalizing add released.
fn welcome(step: &EngineStep) -> (Vec<u8>, Option<Vec<u8>>) {
    step.key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, state, .. } => Some((bytes.clone(), state.clone())),
            KeyExchange::KeyPackage { .. } => None,
        })
        .expect("a released welcome")
}

/// `admitter` adds `joiner` to `space` and the joiner joins; returns the bundle.
fn admit(admitter: &mut Node, joiner: &mut Node, space: &SpaceId, now: u64) -> Option<Vec<u8>> {
    let published = joiner.engine.publish_key_package(space).expect("publish");
    let kp = published
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            KeyExchange::Welcome { .. } => None,
        })
        .expect("key package");
    admitter.engine.add_member(space, &kp, now).expect("add");
    let finalized = admitter.engine.tick(now + 5_000).expect("tick");
    let (bytes, state) = welcome(&finalized);
    joiner
        .engine
        .join_from_welcome(space, &bytes, now + 5_000)
        .expect("join");
    state
}

/// The owner `owner` gives every member `extra` on top of the defaults (the commit
/// is delivered to `peer` and settles on both).
fn let_everyone(owner: &mut Node, peer: &mut Node, space: &SpaceId, extra: Permissions, now: u64) {
    let grant = owner
        .engine
        .edit_space_context(
            space,
            &ContextEdit::Roles(RolesEdit::SetEveryone {
                permissions: Permissions(Permissions::DEFAULT_EVERYONE.0 | extra.0),
            }),
            now,
        )
        .expect("grant");
    deliver(&grant, peer, now);
    owner.engine.tick(now + 5_000).expect("tick");
    peer.engine.tick(now + 5_000).expect("tick");
}

fn post(text: &str) -> Content {
    Content::Post(Post::text(text))
}

#[test]
fn a_newcomer_receives_channels_and_recent_history() {
    let space = SpaceId::from_label("s");
    let mut a = node("alice");
    let mut b = node("bob");
    let mut c = node("carol");
    a.engine.create_space(&space, "test").expect("create");
    // Bob joins first and talks, so the bundle carries more than one author.
    let state = admit(&mut a, &mut b, &space, 1_000);
    b.engine
        .apply_state_bundle(&space, &state.expect("bundle"), 7_000)
        .expect("apply empty");
    // Bob admits Carol below with no invite, which needs Admit members.
    let_everyone(&mut a, &mut b, &space, Permissions::ADMIT_MEMBERS, 7_500);
    let create = a
        .engine
        .send_op(
            &space,
            Content::Channel(ChannelChange::Create {
                name: "design".into(),
            }),
            None,
            10_000,
        )
        .expect("create channel");
    deliver(&create, &mut b, 10_000);
    let hi = a
        .engine
        .send_op(&space, post("hi"), None, 11_000)
        .expect("post");
    deliver(&hi, &mut b, 11_000);
    let reply = b
        .engine
        .send_op(&space, post("hello alice"), None, 12_000)
        .expect("post");
    deliver(&reply, &mut a, 12_000);
    // A deleted post must stay gone for the newcomer too.
    let gone = a
        .engine
        .send_op(&space, post("oops"), None, 13_000)
        .expect("post");
    deliver(&gone, &mut b, 13_000);
    let gone_id = a
        .engine
        .history(&space)
        .expect("h")
        .last()
        .expect("m")
        .id
        .clone();
    let delete = a
        .engine
        .send_op(
            &space,
            Content::Delete {
                target: gone_id.clone(),
            },
            None,
            14_000,
        )
        .expect("delete");
    deliver(&delete, &mut b, 14_000);

    // Carol joins (admitted by Bob, so the bundle is Bob's view of the space).
    let state = admit(&mut b, &mut c, &space, 20_000).expect("bundle");
    assert!(c.engine.history(&space).expect("h").is_empty());
    let applied = c
        .engine
        .apply_state_bundle(&space, &state, 26_000)
        .expect("apply");
    let shared = applied.events.iter().find_map(|e| match e {
        EngineEvent::HistoryShared { from, count, .. } => Some((from.clone(), *count)),
        _ => None,
    });
    assert_eq!(shared.map(|(from, _)| from), Some(b.id.clone()));

    let history = c.engine.history(&space).expect("history");
    // Same ids as the members hold: content addressing survives the bundle.
    let a_ids: Vec<_> = a
        .engine
        .history(&space)
        .expect("h")
        .iter()
        .map(|m| m.id.clone())
        .collect();
    for m in &history {
        assert!(a_ids.contains(&m.id), "unknown id in the bundle");
    }
    let model = harmony_model::SpaceModel::build(&history);
    let names: Vec<_> = model.channels.iter().map(|c| c.name.clone()).collect();
    assert_eq!(names, vec!["general", "design"]);
    let texts: Vec<_> = history
        .iter()
        .filter_map(|m| m.content.post().map(|p| p.text.clone()))
        .collect();
    assert_eq!(texts, vec!["hi".to_string(), "hello alice".to_string()]);
    assert!(history.iter().all(|m| m.id != gone_id));
    let authors: Vec<_> = history
        .iter()
        .filter(|m| m.content.post().is_some())
        .map(|m| m.author.clone())
        .collect();
    assert_eq!(authors, vec![a.id.clone(), b.id.clone()]);

    // Applying the same bundle again changes nothing.
    let again = c
        .engine
        .apply_state_bundle(&space, &state, 27_000)
        .expect("again");
    assert!(!again
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::MessageReceived(_))));

    // A post after the join still arrives the normal way and orders after history
    // (from Bob, who committed Carol's add; Alice never saw that commit here).
    let later = b
        .engine
        .send_op(&space, post("welcome carol"), None, 30_000)
        .expect("post");
    deliver(&later, &mut c, 30_000);
    let last = c
        .engine
        .history(&space)
        .expect("h")
        .last()
        .cloned()
        .expect("m");
    assert_eq!(
        last.content.post().map(|p| p.text.as_str()),
        Some("welcome carol")
    );
    // Carol's own next post orders after everything she was given.
    let own = c
        .engine
        .send_op(&space, post("thanks"), None, 31_000)
        .expect("post");
    let own_logical = own
        .events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(m.time.logical),
            _ => None,
        })
        .expect("echo");
    assert!(history.iter().all(|m| m.time.logical < own_logical));
}

#[test]
fn old_channels_survive_the_history_window() {
    let space = SpaceId::from_label("s");
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&space, "test").expect("create");
    let create = a
        .engine
        .send_op(
            &space,
            Content::Channel(ChannelChange::Create { name: "old".into() }),
            None,
            1_000,
        )
        .expect("create channel");
    drop(create);
    for i in 0..(NEWCOMER_HISTORY_OPS + 20) {
        a.engine
            .send_op(&space, post(&format!("m{i}")), None, 2_000 + i as u64)
            .expect("post");
    }
    let state = admit(&mut a, &mut b, &space, 100_000).expect("bundle");
    b.engine
        .apply_state_bundle(&space, &state, 106_000)
        .expect("apply");
    let history = b.engine.history(&space).expect("h");
    let posts = history
        .iter()
        .filter(|m| m.content.post().is_some())
        .count();
    assert_eq!(posts, NEWCOMER_HISTORY_OPS);
    let model = harmony_model::SpaceModel::build(&history);
    assert!(model.channels.iter().any(|c| c.name == "old"));
    // The newest posts are the ones kept.
    let last = history.last().and_then(|m| m.content.post()).expect("post");
    assert_eq!(last.text, format!("m{}", NEWCOMER_HISTORY_OPS + 19));
}

#[test]
fn a_bundle_from_another_space_or_a_tampered_one_is_dropped() {
    let s1 = SpaceId::from_label("one");
    let s2 = SpaceId::from_label("two");
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&s1, "test").expect("create");
    a.engine.create_space(&s2, "test").expect("create");
    a.engine
        .send_op(&s1, post("secret"), None, 500)
        .expect("post");
    let bundle1 = admit(&mut a, &mut b, &s1, 1_000).expect("bundle");
    let _ = admit(&mut a, &mut b, &s2, 10_000).expect("bundle");
    // Space one's bundle does not open in space two.
    let crossed = b
        .engine
        .apply_state_bundle(&s2, &bundle1, 20_000)
        .expect("apply");
    assert!(crossed
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::Dropped { .. })));
    assert!(b.engine.history(&s2).expect("h").is_empty());
    let mut bad = bundle1.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let tampered = b
        .engine
        .apply_state_bundle(&s1, &bad, 20_000)
        .expect("apply");
    assert!(tampered
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::Dropped { .. })));
    assert!(b.engine.history(&s1).expect("h").is_empty());
    b.engine
        .apply_state_bundle(&s1, &bundle1, 20_000)
        .expect("apply");
    assert_eq!(b.engine.history(&s1).expect("h").len(), 1);
}

/// The id of the last op in `node`'s log.
fn last_id(node: &Node, space: &SpaceId) -> harmony_core_types::MessageId {
    node.engine
        .history(space)
        .expect("h")
        .last()
        .expect("an op")
        .id
        .clone()
}

#[test]
fn pins_polls_and_threads_are_checked_on_send_and_fold_on_the_peer() {
    use harmony_core_types::{ChannelId, PinChange, PinOp, Vote};
    let space = SpaceId::from_label("s");
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&space, "test").expect("create");
    let _ = admit(&mut a, &mut b, &space, 1_000);
    // Pinning needs Manage messages; the owner lets everyone pin here.
    let_everyone(&mut a, &mut b, &space, Permissions::MANAGE_MESSAGES, 7_000);

    let sent = a
        .engine
        .send_op(&space, post("root"), None, 10_000)
        .expect("post");
    deliver(&sent, &mut b, 10_000);
    let root = last_id(&a, &space);
    let asked = a
        .engine
        .send_op(
            &space,
            Content::Post(Post::text("lunch?").with_poll(vec!["yes".into(), "no".into()], false)),
            None,
            11_000,
        )
        .expect("poll");
    deliver(&asked, &mut b, 11_000);
    let poll = last_id(&a, &space);

    // Bob pins the root, votes, and replies in its thread.
    let pinned = b
        .engine
        .send_op(
            &space,
            Content::Pin(PinChange {
                target: root.clone(),
                op: PinOp::Add,
            }),
            None,
            12_000,
        )
        .expect("pin");
    deliver(&pinned, &mut a, 12_000);
    let voted = b
        .engine
        .send_op(
            &space,
            Content::Vote(Vote {
                poll: poll.clone(),
                choices: vec![1],
            }),
            None,
            13_000,
        )
        .expect("vote");
    deliver(&voted, &mut a, 13_000);
    let replied = b
        .engine
        .send_op(
            &space,
            Content::Post(Post::text("re").in_thread(root.clone())),
            None,
            14_000,
        )
        .expect("thread reply");
    deliver(&replied, &mut a, 14_000);
    let reply = last_id(&b, &space);

    let model = harmony_model::SpaceModel::build(&a.engine.history(&space).expect("h"));
    assert_eq!(
        model.pins.get(&root).map(|p| p.by.clone()),
        Some(b.id.clone())
    );
    assert_eq!(
        model.polls.get(&poll).map(|t| t.counts.clone()),
        Some(vec![0, 1])
    );
    assert_eq!(model.threads.get(&root).map(|t| t.replies), Some(1));

    // Refused before anything is sent.
    let bad_vote = |choices: Vec<u8>, poll: &harmony_core_types::MessageId| {
        Content::Vote(Vote {
            poll: poll.clone(),
            choices,
        })
    };
    assert!(matches!(
        b.engine
            .send_op(&space, bad_vote(vec![0, 1], &poll), None, 15_000),
        Err(EngineError::BadTarget { .. })
    ));
    assert!(matches!(
        b.engine
            .send_op(&space, bad_vote(vec![5], &poll), None, 15_000),
        Err(EngineError::BadTarget { .. })
    ));
    assert!(matches!(
        b.engine
            .send_op(&space, bad_vote(vec![0], &root), None, 15_000),
        Err(EngineError::BadTarget { .. })
    ));
    assert!(matches!(
        b.engine.send_op(
            &space,
            Content::Post(Post::text("nested").in_thread(reply)),
            None,
            15_000
        ),
        Err(EngineError::BadTarget { .. })
    ));
    assert!(matches!(
        b.engine.send_op(
            &space,
            Content::Post(
                Post::text("x")
                    .in_thread(root.clone())
                    .in_channel(ChannelId([9; 32]))
            ),
            None,
            15_000
        ),
        Err(EngineError::BadTarget { .. })
    ));
    assert!(matches!(
        b.engine.send_op(
            &space,
            Content::Pin(PinChange {
                target: harmony_core_types::MessageId([3; 32]),
                op: PinOp::Add,
            }),
            None,
            15_000
        ),
        Err(EngineError::BadTarget { .. })
    ));
    assert!(matches!(
        b.engine.send_op(
            &space,
            Content::Post(Post::text("q").with_poll(vec!["only".into()], false)),
            None,
            15_000
        ),
        Err(EngineError::InvalidContent(_))
    ));
}

#[test]
fn a_pinned_post_older_than_the_window_reaches_a_newcomer() {
    use harmony_core_types::{PinChange, PinOp};
    let space = SpaceId::from_label("s");
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&space, "test").expect("create");
    a.engine
        .send_op(&space, post("rules"), None, 1_000)
        .expect("post");
    let rules = last_id(&a, &space);
    a.engine
        .send_op(
            &space,
            Content::Pin(PinChange {
                target: rules.clone(),
                op: PinOp::Add,
            }),
            None,
            1_500,
        )
        .expect("pin");
    for i in 0..(NEWCOMER_HISTORY_OPS + 5) {
        a.engine
            .send_op(&space, post(&format!("m{i}")), None, 2_000 + i as u64)
            .expect("post");
    }
    let state = admit(&mut a, &mut b, &space, 100_000).expect("bundle");
    b.engine
        .apply_state_bundle(&space, &state, 106_000)
        .expect("apply");
    let model = harmony_model::SpaceModel::build(&b.engine.history(&space).expect("h"));
    assert!(
        model.pins.contains_key(&rules),
        "the pin and its post both arrived"
    );
}

/// With history sharing switched off, a newcomer gets the space's state (channels
/// and the policy itself, so it honours it too) but no posts. Switching it back on
/// is refused (DEFERRED.md #118: it moves into the space context).
#[test]
fn a_space_that_stopped_sharing_history_sends_state_only() {
    use harmony_core_types::PolicyChange;
    let space = SpaceId::from_label("s");
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&space, "test").expect("create");
    a.engine
        .send_op(
            &space,
            Content::Channel(ChannelChange::Create {
                name: "design".into(),
            }),
            None,
            1_000,
        )
        .expect("channel");
    a.engine
        .send_op(&space, post("secret"), None, 1_100)
        .expect("post");
    a.engine
        .send_op(
            &space,
            Content::Policy(PolicyChange::ShareHistory(false)),
            None,
            1_200,
        )
        .expect("switch off");
    assert!(matches!(
        a.engine.send_op(
            &space,
            Content::Policy(PolicyChange::ShareHistory(true)),
            None,
            1_300
        ),
        Err(EngineError::BadTarget { .. })
    ));
    let state = admit(&mut a, &mut b, &space, 2_000).expect("bundle");
    b.engine
        .apply_state_bundle(&space, &state, 8_000)
        .expect("apply");
    let history = b.engine.history(&space).expect("history");
    assert!(history
        .iter()
        .any(|m| matches!(m.content, Content::Channel(_))));
    assert!(history.iter().any(|m| matches!(
        m.content,
        Content::Policy(PolicyChange::ShareHistory(false))
    )));
    assert!(
        !history
            .iter()
            .any(|m| matches!(m.content, Content::Post(_))),
        "no post may reach the newcomer"
    );
}
