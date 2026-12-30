// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Direct messages (docs/direct-messages.md): requests through a shared space,
//! accepting, carrying by members who are not in the conversation, catch-up for
//! whoever was offline, linked devices, notes to self, and pausing when no space
//! is shared any more. Every frame goes through a small in-memory network that
//! hands each broadcast to every other node that is in its space.

use harmony_core_types::{Content, IdentityId, Message, Permissions, Post, RolesEdit, SpaceId};
use harmony_engine::{
    DirectPolicy, DirectStatus, Effect, Engine, EngineConfig, EngineError, EngineEvent, EngineStep,
    KeyExchange, RelayInstance, MAX_REQUEST_ITEMS,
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

struct Node {
    engine: Engine<MemoryStore>,
    id: IdentityId,
    online: bool,
    _dir: TempDir,
}

fn node(name: &str) -> Node {
    let dir = tempfile::tempdir().unwrap();
    let keystore = Keystore::create(dir.path().join("keystore.json"), name, "pw").unwrap();
    let id = keystore.identity();
    let engine = Engine::new(keystore, MemoryStore::new(), config(), relay_instance()).unwrap();
    Node {
        engine,
        id,
        online: true,
        _dir: dir,
    }
}

/// A second device of `primary`'s account (certified; the certification step
/// is returned for delivery).
fn link(primary: &mut Node, now: u64) -> (Node, EngineStep) {
    let pending = PendingDevice::generate();
    let step = primary
        .engine
        .certify_device(pending.public_key(), "phone", now)
        .unwrap();
    let record = primary.engine.keystore().account().to_record();
    let grant = primary.engine.keystore().grant_root();
    let dir = tempfile::tempdir().unwrap();
    let keystore = pending
        .finish(dir.path().join("keystore.json"), "me", "pw", &record, grant)
        .unwrap();
    let engine = Engine::new(keystore, MemoryStore::new(), config(), relay_instance()).unwrap();
    let dev = Node {
        engine,
        id: primary.id.clone(),
        online: true,
        _dir: dir,
    };
    (dev, step)
}

/// The host's job: route a step's direct-conversation effects through shared
/// spaces (the runner does this after each handler).
fn routed(n: &mut Node, step: EngineStep, now: u64) -> EngineStep {
    let (direct, rest): (Vec<Effect>, Vec<Effect>) =
        step.effects.into_iter().partition(|e| match e {
            Effect::Broadcast(o) => n.engine.is_direct(&o.space),
            Effect::KeyExchange(KeyExchange::KeyPackage { space, .. })
            | Effect::KeyExchange(KeyExchange::Welcome { space, .. }) => n.engine.is_direct(space),
            _ => false,
        });
    let mut out = EngineStep {
        events: step.events,
        effects: rest,
    };
    if !direct.is_empty() {
        out.append(n.engine.route_direct(direct, now).unwrap());
    }
    out
}

/// The network: hand every broadcast of `step` (from `from`) to every other
/// ONLINE node in that space, and keep going with what they answer. Returns the
/// events every node produced, per node.
fn pump(nodes: &mut [&mut Node], from: usize, step: EngineStep, now: u64) -> Vec<Vec<EngineEvent>> {
    let mut events: Vec<Vec<EngineEvent>> = nodes.iter().map(|_| Vec::new()).collect();
    let mut queue = vec![(from, step)];
    let mut rounds = 0;
    while let Some((origin, step)) = queue.pop() {
        rounds += 1;
        assert!(rounds < 10_000, "the network must settle");
        let step = routed(nodes[origin], step, now);
        events[origin].extend(step.events);
        for effect in step.effects {
            let Effect::Broadcast(out) = effect else {
                continue;
            };
            for (i, n) in nodes.iter_mut().enumerate() {
                if i == origin || !n.online || !n.engine.active_spaces().contains(&out.space) {
                    continue;
                }
                if let Ok(produced) =
                    n.engine
                        .handle_inbound(&out.space, &IdentityId([0; 32]), &out.frame, now)
                {
                    queue.push((i, produced));
                }
            }
        }
    }
    events
}

/// Tick every online node and deliver what the ticks produce.
fn tick_all(nodes: &mut [&mut Node], now: u64) -> Vec<Vec<EngineEvent>> {
    let mut events: Vec<Vec<EngineEvent>> = nodes.iter().map(|_| Vec::new()).collect();
    for i in 0..nodes.len() {
        if !nodes[i].online {
            continue;
        }
        let step = nodes[i].engine.tick(now).unwrap();
        for (j, e) in pump(nodes, i, step, now).into_iter().enumerate() {
            events[j].extend(e);
        }
    }
    events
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

/// `nodes[0]` founds a space and admits every other node.
fn shared_space(nodes: &mut [&mut Node], name: &str, now: u64) -> SpaceId {
    shared_space_ticks(nodes, name, now).0
}

/// [`shared_space`], also returning the broadcasts of `nodes[0]`'s ticks.
fn shared_space_ticks(nodes: &mut [&mut Node], name: &str, now: u64) -> (SpaceId, Vec<EngineStep>) {
    let mut founder_ticks = Vec::new();
    let space = SpaceId([name.len() as u8 + 100; 32]);
    nodes[0].engine.create_space(&space, name).unwrap();
    for i in 1..nodes.len() {
        let published = nodes[i].engine.publish_key_package(&space).unwrap();
        let add = nodes[0]
            .engine
            .add_member(&space, &key_package(&published), now)
            .unwrap();
        pump(nodes, 0, add, now);
        let finalized = nodes[0].engine.tick(now + 2_000).unwrap();
        founder_ticks.push(EngineStep {
            events: Vec::new(),
            effects: finalized
                .effects
                .iter()
                .filter(|e| matches!(e, Effect::Broadcast(_)))
                .cloned()
                .collect(),
        });
        let welcome = finalized
            .key_exchange()
            .iter()
            .find_map(|k| match k {
                KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .expect("welcome");
        let joined = nodes[i]
            .engine
            .join_from_welcome(&space, &welcome, now + 2_000)
            .unwrap();
        pump(nodes, 0, finalized, now + 2_000);
        pump(nodes, i, joined, now + 2_000);
        for (j, n) in nodes.iter_mut().enumerate() {
            let step = n.engine.tick(now + 4_000).unwrap();
            if j == 0 {
                founder_ticks.push(step);
            }
        }
    }
    (space, founder_ticks)
}

fn post(text: &str) -> Content {
    Content::Post(Post::text(text))
}

fn texts(n: &Node, conversation: &SpaceId) -> Vec<String> {
    let mut messages: Vec<Message> = n.engine.history(conversation).unwrap();
    messages.sort_by_key(|m| m.time.logical);
    messages
        .iter()
        .filter_map(|m| m.content.post().map(|p| p.text.clone()))
        .collect()
}

fn status(n: &Node, conversation: &SpaceId) -> Option<DirectStatus> {
    n.engine.direct_summary(conversation).map(|s| s.status)
}

const DM: SpaceId = SpaceId([7; 32]);
const KEY: [u8; 32] = [9; 32];

#[test]
fn a_request_is_accepted_and_both_sides_talk() {
    let mut a = node("alice");
    let mut b = node("bob");
    let now = 1_000_000;
    shared_space(&mut [&mut a, &mut b], "club", now);
    let t = now + 10_000;

    let start = a.engine.start_direct(&DM, KEY, &b.id, t).unwrap();
    pump(&mut [&mut a, &mut b], 0, start, t);
    let sent = a.engine.send_op(&DM, post("hi bob"), None, t).unwrap();
    pump(&mut [&mut a, &mut b], 0, sent, t);

    // Bob sees a request with the first message, and nothing in his log yet.
    match status(&b, &DM) {
        Some(DirectStatus::RequestReceived { preview, .. }) => {
            assert_eq!(preview.len(), 1);
            assert_eq!(preview[0].author, a.id);
        }
        other => panic!("expected a request, got {other:?}"),
    }
    assert!(texts(&b, &DM).is_empty());
    assert!(matches!(
        status(&a, &DM),
        Some(DirectStatus::RequestSent { .. })
    ));

    let accept = b.engine.accept_direct(&DM, t + 1).unwrap();
    pump(&mut [&mut a, &mut b], 1, accept, t + 1);
    assert_eq!(texts(&b, &DM), vec!["hi bob"]);
    // The add settles and the Welcome reaches Alice.
    let settled = tick_all(&mut [&mut a, &mut b], t + 5_000);
    assert_eq!(status(&a, &DM), Some(DirectStatus::Active));
    // The request delivered "hi bob": it counts as sent on Alice's side even
    // with nobody to confirm its re-send over the group.
    let first = a.engine.history(&DM).unwrap()[0].id.clone();
    assert!(settled[0].iter().any(|e| matches!(e,
        EngineEvent::MessageSent { space, message } if space == &DM && message == &first)));
    assert_eq!(status(&b, &DM), Some(DirectStatus::Active));

    let reply = b
        .engine
        .send_op(&DM, post("hey alice"), None, t + 6_000)
        .unwrap();
    pump(&mut [&mut a, &mut b], 1, reply, t + 6_000);
    let more = a
        .engine
        .send_op(&DM, post("lunch?"), None, t + 7_000)
        .unwrap();
    pump(&mut [&mut a, &mut b], 0, more, t + 7_000);

    assert_eq!(texts(&a, &DM), vec!["hi bob", "hey alice", "lunch?"]);
    assert_eq!(texts(&b, &DM), vec!["hi bob", "hey alice", "lunch?"]);
}

#[test]
fn a_member_who_is_not_in_the_conversation_carries_it_but_cannot_read_it() {
    let mut a = node("alice");
    let mut b = node("bob");
    let mut c = node("carol");
    let now = 1_000_000;
    let space = shared_space(&mut [&mut a, &mut b, &mut c], "club", now);
    let t = now + 10_000;

    // Bob is offline: Carol carries the request in her buffer.
    b.online = false;
    let start = a.engine.start_direct(&DM, KEY, &b.id, t).unwrap();
    pump(&mut [&mut a, &mut b, &mut c], 0, start, t);
    let sent = a.engine.send_op(&DM, post("secret"), None, t).unwrap();
    pump(&mut [&mut a, &mut b, &mut c], 0, sent, t);
    assert!(status(&b, &DM).is_none());
    assert!(status(&c, &DM).is_none(), "carol learns nothing");

    // Alice goes away; Bob comes back and catches up from Carol.
    a.online = false;
    b.online = true;
    let ask = b.engine.request_catch_up(&space).unwrap();
    pump(&mut [&mut a, &mut b, &mut c], 1, ask, t + 1_000);
    assert!(matches!(
        status(&b, &DM),
        Some(DirectStatus::RequestReceived { .. })
    ));
}

#[test]
fn no_shared_space_no_request_and_requests_hold_a_few_messages() {
    let mut a = node("alice");
    let b = node("bob");
    let now = 1_000_000;
    assert!(matches!(
        a.engine.start_direct(&DM, KEY, &b.id, now),
        Err(EngineError::NoSharedSpace(_))
    ));

    let mut b = b;
    shared_space(&mut [&mut a, &mut b], "club", now);
    a.engine
        .start_direct(&DM, KEY, &b.id, now + 10_000)
        .unwrap();
    assert!(matches!(
        a.engine.start_direct(&SpaceId([8; 32]), KEY, &b.id, now),
        Err(EngineError::DirectExists(_))
    ));
    for i in 0..MAX_REQUEST_ITEMS {
        a.engine
            .send_op(&DM, post(&format!("m{i}")), None, now + 10_001)
            .unwrap();
    }
    assert!(matches!(
        a.engine
            .send_op(&DM, post("one too many"), None, now + 10_002),
        Err(EngineError::DirectRequestFull)
    ));
    // Only messages travel in a conversation.
    assert!(matches!(
        a.engine.send_op(
            &DM,
            Content::Channel(harmony_core_types::ChannelChange::Create {
                name: "nope".into()
            }),
            None,
            now
        ),
        Err(EngineError::NotInDirect)
    ));
}

#[test]
fn blocked_closed_and_unpermitted_requests_are_dropped_unseen() {
    let now = 1_000_000;
    let t = now + 10_000;

    // Blocked.
    let mut a = node("alice");
    let mut b = node("bob");
    shared_space(&mut [&mut a, &mut b], "club", now);
    b.engine.set_direct_policy(DirectPolicy {
        blocked: [a.id.clone()].into(),
        ..DirectPolicy::default()
    });
    let start = a.engine.start_direct(&DM, KEY, &b.id, t).unwrap();
    pump(&mut [&mut a, &mut b], 0, start, t);
    assert!(status(&b, &DM).is_none());

    // A space Bob closed to requests.
    let mut a = node("alice");
    let mut b = node("bob");
    let space = shared_space(&mut [&mut a, &mut b], "club", now);
    b.engine.set_direct_policy(DirectPolicy {
        closed_spaces: [space].into(),
        ..DirectPolicy::default()
    });
    let start = a.engine.start_direct(&DM, KEY, &b.id, t).unwrap();
    pump(&mut [&mut a, &mut b], 0, start, t);
    assert!(status(&b, &DM).is_none());

    // A space where members may not send direct messages: Bob (the founder)
    // takes the permission away from everyone, so Alice cannot even start.
    let mut b = node("bob");
    let mut a = node("alice");
    let space = shared_space(&mut [&mut b, &mut a], "club", now);
    let revoke = b
        .engine
        .edit_space_context(
            &space,
            &harmony_core_types::ContextEdit::Roles(RolesEdit::SetEveryone {
                permissions: Permissions(
                    Permissions::DEFAULT_EVERYONE.0 & !Permissions::SEND_DIRECT_MESSAGES.0,
                ),
            }),
            now + 5_000,
        )
        .unwrap();
    pump(&mut [&mut b, &mut a], 0, revoke, now + 5_000);
    tick_all(&mut [&mut b, &mut a], now + 8_000);
    assert!(matches!(
        a.engine.start_direct(&DM, KEY, &b.id, t),
        Err(EngineError::NoSharedSpace(_))
    ));
}

#[test]
fn a_forged_envelope_is_dropped_by_members() {
    let mut a = node("alice");
    let mut b = node("bob");
    let now = 1_000_000;
    let space = shared_space(&mut [&mut a, &mut b], "club", now);
    let start = a.engine.start_direct(&DM, KEY, &b.id, now + 1).unwrap();
    let mut frame = start.outbound()[0].frame.clone();
    let last = frame.len() - 1;
    frame[last] ^= 1;
    let step = b
        .engine
        .handle_inbound(&space, &IdentityId([0; 32]), &frame, now + 2)
        .unwrap();
    assert!(step
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::Dropped { .. })));
    assert!(status(&b, &DM).is_none());
}

#[test]
fn requests_crossing_settle_on_one_conversation() {
    let mut a = node("alice");
    let mut b = node("bob");
    let now = 1_000_000;
    shared_space(&mut [&mut a, &mut b], "club", now);
    let t = now + 10_000;
    let small = SpaceId([1; 32]);
    let big = SpaceId([2; 32]);

    // Both start before either hears from the other.
    let from_a = a.engine.start_direct(&big, [3; 32], &b.id, t).unwrap();
    let sent = a.engine.send_op(&big, post("from alice"), None, t).unwrap();
    let from_b = b.engine.start_direct(&small, [4; 32], &a.id, t).unwrap();
    pump(&mut [&mut a, &mut b], 0, from_a, t);
    pump(&mut [&mut a, &mut b], 0, sent, t);
    pump(&mut [&mut a, &mut b], 1, from_b, t);
    tick_all(&mut [&mut a, &mut b], t + 5_000);
    tick_all(&mut [&mut a, &mut b], t + 10_000);

    // Alice took Bob's (smaller) conversation and moved her message into it.
    assert!(status(&a, &big).is_none());
    assert_eq!(status(&a, &small), Some(DirectStatus::Active));
    assert_eq!(status(&b, &small), Some(DirectStatus::Active));
    assert!(texts(&b, &small).contains(&"from alice".to_string()));
}

#[test]
fn a_linked_device_joins_the_conversation_and_the_note_to_self() {
    let mut a = node("alice");
    let mut b = node("bob");
    let now = 1_000_000;
    let space = shared_space(&mut [&mut a, &mut b], "club", now);

    // Alice links a phone and brings it into the space.
    let (mut phone, certified) = link(&mut a, now + 5_000);
    pump(&mut [&mut a, &mut b, &mut phone], 0, certified, now + 5_000);
    let published = phone.engine.publish_key_package(&space).unwrap();
    let add = a
        .engine
        .add_member(&space, &key_package(&published), now + 6_000)
        .unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 0, add, now + 6_000);
    let finalized = a.engine.tick(now + 8_000).unwrap();
    let welcome = finalized
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 0, finalized, now + 8_000);
    let joined = phone
        .engine
        .join_from_welcome(&space, &welcome, now + 8_000)
        .unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 2, joined, now + 8_000);
    tick_all(&mut [&mut a, &mut b, &mut phone], now + 10_000);

    // A conversation with Bob, and a note to self.
    let t = now + 20_000;
    let notes = SpaceId([5; 32]);
    let start = a.engine.start_direct(&DM, KEY, &b.id, t).unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 0, start, t);
    let accept = b.engine.accept_direct(&DM, t).unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 1, accept, t);
    let start = a.engine.start_direct(&notes, [6; 32], &a.id, t).unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 0, start, t);
    let note = a.engine.send_op(&notes, post("buy milk"), None, t).unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 0, note, t);

    // Ticks: the Welcome to Alice, the sibling notices to the phone, its asks,
    // Alice's adds and their Welcomes.
    for k in 1..8 {
        tick_all(
            &mut [&mut a, &mut b, &mut phone],
            t + k * 2 * 60 * 60 * 1000,
        );
    }
    assert_eq!(status(&phone, &DM), Some(DirectStatus::Active));
    assert_eq!(status(&phone, &notes), Some(DirectStatus::Active));
    assert_eq!(texts(&phone, &notes), vec!["buy milk"]);
    assert!(status(&b, &notes).is_none(), "bob never sees the notes");

    // A message from the phone reaches Bob and Alice's laptop.
    let later = t + 20 * 60 * 60 * 1000;
    let sent = phone
        .engine
        .send_op(&DM, post("from my phone"), None, later)
        .unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 2, sent, later);
    assert!(texts(&b, &DM).contains(&"from my phone".to_string()));
    assert!(texts(&a, &DM).contains(&"from my phone".to_string()));

    // What the laptop read in the conversation, the phone reads too once the
    // mark reaches it (rule R17; the runner sends conversation marks through
    // the note to self like a space's, Alex 2026-12-29).
    let general = harmony_core_types::ChannelId::GENERAL;
    let reply = b
        .engine
        .send_op(&DM, post("read me anywhere"), None, later + 1)
        .unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 1, reply, later + 1);
    let unread = |dev: &mut Node| dev.engine.unread_lines(&DM, &general, 50).unwrap().len();
    assert!(unread(&mut a) > 0 && unread(&mut phone) > 0);
    let mark = a.engine.mark_read(&DM, &general).unwrap().unwrap();
    assert_eq!(unread(&mut a), 0);
    assert!(phone.engine.merge_read_mark(&DM, &general, &mark).unwrap());
    assert_eq!(
        unread(&mut phone),
        0,
        "read on the laptop, read on the phone"
    );
}

fn follow_entry(space: &SpaceId, joined: bool) -> Content {
    Content::Personal(harmony_core_types::PersonalEntry {
        key: harmony_core_types::PersonalKey::Space(space.clone()),
        value: Some(harmony_core_types::PersonalValue::Space(
            harmony_core_types::SpaceFollow {
                joined,
                name: "club".to_string(),
                contacts: Vec::new(),
                topic_check: None,
            },
        )),
    })
}

/// R12: a person's own entries go only into their own note to self, where their
/// other devices fold them; a space or a conversation with someone else refuses
/// one.
#[test]
fn personal_entries_live_only_in_the_note_to_self() {
    let mut a = node("alice");
    let mut b = node("bob");
    let now = 1_000_000;
    let space = shared_space(&mut [&mut a, &mut b], "club", now);
    let (mut phone, certified) = link(&mut a, now + 5_000);
    pump(&mut [&mut a, &mut b, &mut phone], 0, certified, now + 5_000);
    let published = phone.engine.publish_key_package(&space).unwrap();
    let add = a
        .engine
        .add_member(&space, &key_package(&published), now + 6_000)
        .unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 0, add, now + 6_000);
    let finalized = a.engine.tick(now + 8_000).unwrap();
    let welcome = finalized
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 0, finalized, now + 8_000);
    let joined = phone
        .engine
        .join_from_welcome(&space, &welcome, now + 8_000)
        .unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 2, joined, now + 8_000);
    tick_all(&mut [&mut a, &mut b, &mut phone], now + 10_000);

    let t = now + 20_000;
    let notes = SpaceId([5; 32]);
    let start = a.engine.start_direct(&DM, KEY, &b.id, t).unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 0, start, t);
    let accept = b.engine.accept_direct(&DM, t).unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 1, accept, t);
    let start = a.engine.start_direct(&notes, [6; 32], &a.id, t).unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 0, start, t);
    // The phone made its own note to self before it heard of the laptop's:
    // each device joins the other's, so neither stays split (R12).
    let phone_notes = SpaceId([7; 32]);
    let start = phone
        .engine
        .start_direct(&phone_notes, [8; 32], &a.id, t)
        .unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 2, start, t);

    // Not in a space, not in a conversation with Bob.
    for elsewhere in [&space, &DM] {
        let refused = a
            .engine
            .send_op(elsewhere, follow_entry(&space, true), None, t);
        assert!(
            matches!(
                refused,
                Err(EngineError::NotPermitted { .. } | EngineError::NotInDirect)
            ),
            "{refused:?}"
        );
    }
    let sent = a
        .engine
        .send_op(&notes, follow_entry(&space, true), None, t)
        .unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 0, sent, t);
    for k in 1..8 {
        tick_all(
            &mut [&mut a, &mut b, &mut phone],
            t + k * 2 * 60 * 60 * 1000,
        );
    }
    assert_eq!(status(&phone, &notes), Some(DirectStatus::Active));
    assert_eq!(status(&a, &phone_notes), Some(DirectStatus::Active));
    assert_eq!(phone.engine.direct_with(&a.id), Some(notes.clone()));
    let folded = harmony_model::fold_personal(&phone.engine.history(&notes).unwrap(), &a.id);
    assert_eq!(
        folded.joined_spaces().len(),
        1,
        "the phone reads Alice's entry"
    );
    assert_eq!(folded.joined_spaces()[0].0, space);

    // R17: what the laptop read reaches the phone the same way.
    let t = t + 8 * 2 * 60 * 60 * 1000;
    let general = harmony_core_types::ChannelId::GENERAL;
    let posted = b
        .engine
        .send_op(
            &space,
            Content::Post(harmony_core_types::Post::text("read me")),
            None,
            t,
        )
        .unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 1, posted, t);
    let unread = |dev: &mut Node| dev.engine.unread_lines(&space, &general, 50).unwrap().len();
    assert_eq!((unread(&mut a), unread(&mut phone)), (1, 1));
    let mark = a.engine.mark_read(&space, &general).unwrap().unwrap();
    assert_eq!(unread(&mut a), 0);
    let entry = Content::Personal(harmony_core_types::PersonalEntry {
        key: harmony_core_types::PersonalKey::ReadMark {
            space: space.clone(),
            channel: general,
        },
        value: Some(harmony_core_types::PersonalValue::ReadMark(mark)),
    });
    let sent = a
        .engine
        .send_op(&notes, entry, Some(30 * 24 * 60 * 60 * 1000), t)
        .unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 0, sent, t);
    tick_all(&mut [&mut a, &mut b, &mut phone], t + 5_000);
    let folded = harmony_model::fold_personal(&phone.engine.history(&notes).unwrap(), &a.id);
    let synced = &folded.read_marks[&(space.clone(), general)];
    assert!(phone
        .engine
        .merge_read_mark(&space, &general, synced)
        .unwrap());
    assert_eq!(
        unread(&mut phone),
        0,
        "read on the laptop, read on the phone"
    );

    // A device that joins the note to self later gets each key's newest entry
    // only, so old read marks never crowd the person's spaces out of the bundle.
    for k in 1..4u64 {
        let again = Content::Personal(harmony_core_types::PersonalEntry {
            key: harmony_core_types::PersonalKey::ReadMark {
                space: space.clone(),
                channel: general,
            },
            value: Some(harmony_core_types::PersonalValue::ReadMark(
                harmony_core_types::ReadMark {
                    logical: k,
                    devices: Default::default(),
                },
            )),
        });
        let sent = a
            .engine
            .send_op(&notes, again, Some(30 * 24 * 60 * 60 * 1000), t + k)
            .unwrap();
        pump(&mut [&mut a, &mut b, &mut phone], 0, sent, t + k);
    }
    let bundled = a
        .engine
        .state_bundle_contents_for_test(&notes, t + 10)
        .unwrap();
    let personal: Vec<_> = bundled
        .iter()
        .filter_map(|c| match c {
            Content::Personal(entry) => Some(entry.key.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        personal,
        vec![
            harmony_core_types::PersonalKey::Space(space.clone()),
            harmony_core_types::PersonalKey::ReadMark {
                space: space.clone(),
                channel: general,
            },
        ],
        "one entry per key"
    );

    // The newest change wins (Alex, 2026-12-30): the phone sets Bob's volume
    // before it has heard the laptop's change, which the laptop makes EARLIER in
    // real time but with a later Lamport time (its clock ran on).
    let t2 = t + 60_000;
    let (alice_id, bob_id) = (a.id.clone(), b.id.clone());
    let volume = move |permille: u16| {
        Content::Personal(harmony_core_types::PersonalEntry {
            key: harmony_core_types::PersonalKey::Volume(bob_id.clone()),
            value: Some(harmony_core_types::PersonalValue::Volume(permille)),
        })
    };
    let from_phone = phone
        .engine
        .send_op(&notes, volume(1_500), None, t2 + 50_000)
        .unwrap();
    for k in 0..3 {
        let other = Content::Personal(harmony_core_types::PersonalEntry {
            key: harmony_core_types::PersonalKey::Notify(None),
            value: Some(harmony_core_types::PersonalValue::Notify(
                harmony_core_types::NotifyChoice::Nothing,
            )),
        });
        let sent = a.engine.send_op(&notes, other, None, t2 + k).unwrap();
        pump(&mut [&mut a, &mut b, &mut phone], 0, sent, t2 + k);
    }
    let from_laptop = a
        .engine
        .send_op(&notes, volume(500), None, t2 + 1_000)
        .unwrap();
    pump(
        &mut [&mut a, &mut b, &mut phone],
        0,
        from_laptop,
        t2 + 1_000,
    );
    pump(
        &mut [&mut a, &mut b, &mut phone],
        2,
        from_phone,
        t2 + 50_000,
    );
    let volume_on = |dev: &Node| {
        let folded = harmony_model::fold_personal(&dev.engine.history(&notes).unwrap(), &alice_id);
        folded
            .settings()
            .into_iter()
            .find(|e| matches!(e.key, harmony_core_types::PersonalKey::Volume(_)))
            .and_then(|e| e.value)
    };
    let lamport_of = |dev: &Node, permille: u16| {
        dev.engine
            .history(&notes)
            .unwrap()
            .iter()
            .find(|m| m.content == volume(permille))
            .map(|m| m.time.logical)
            .unwrap()
    };
    assert!(
        lamport_of(&a, 500) > lamport_of(&a, 1_500),
        "the laptop's older change has the later Lamport time"
    );
    for dev in [&a, &phone] {
        assert_eq!(
            volume_on(dev),
            Some(harmony_core_types::PersonalValue::Volume(1_500)),
            "the phone's newer change wins on every device"
        );
    }
    let bundled = a
        .engine
        .state_bundle_contents_for_test(&notes, t2 + 60_000)
        .unwrap();
    assert!(
        bundled.contains(&volume(1_500)) && !bundled.contains(&volume(500)),
        "a device joining later gets the newest change too"
    );

    // A wrong clock: the laptop dates a change far in the future. The phone,
    // having seen it, still overrides it with its next change, which it stamps
    // just after the held one instead of at its own (correct) time.
    let far = t2 + 100 * 365 * 24 * 60 * 60 * 1000;
    let wrong = a.engine.send_op(&notes, volume(800), None, far).unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 0, wrong, far);
    let t3 = t2 + 120_000;
    let fixed = phone.engine.send_op(&notes, volume(300), None, t3).unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 2, fixed, t3);
    for dev in [&a, &phone] {
        assert_eq!(
            volume_on(dev),
            Some(harmony_core_types::PersonalValue::Volume(300)),
            "a change made after seeing a far-future one wins over it"
        );
    }
    // Only the newest-wins keys follow a held entry: the phone's next post in
    // the note to self keeps its own clock.
    let note = phone
        .engine
        .send_op(&notes, post("hi me"), None, t3 + 1)
        .unwrap();
    pump(&mut [&mut a, &mut b, &mut phone], 2, note, t3 + 1);
    let stamped = phone
        .engine
        .history(&notes)
        .unwrap()
        .iter()
        .find(|m| m.content == post("hi me"))
        .map(|m| m.time.wall_clock_ms);
    assert_eq!(stamped, Some(t3 + 1));
}

#[test]
fn with_no_shared_space_messages_wait_and_go_when_there_is_one_again() {
    let mut a = node("alice");
    let mut b = node("bob");
    let now = 1_000_000;
    let space = shared_space(&mut [&mut a, &mut b], "club", now);
    let t = now + 10_000;
    let start = a.engine.start_direct(&DM, KEY, &b.id, t).unwrap();
    pump(&mut [&mut a, &mut b], 0, start, t);
    let accept = b.engine.accept_direct(&DM, t).unwrap();
    pump(&mut [&mut a, &mut b], 1, accept, t);
    tick_all(&mut [&mut a, &mut b], t + 5_000);
    assert_eq!(status(&a, &DM), Some(DirectStatus::Active));

    // Alice (the founder) removes Bob from the only space they shared.
    let kick = a.engine.remove_member(&space, &b.id, t + 6_000).unwrap();
    pump(&mut [&mut a, &mut b], 0, kick, t + 6_000);
    tick_all(&mut [&mut a, &mut b], t + 9_000);
    assert!(a.engine.direct_summary(&DM).unwrap().routes.is_empty());

    let sent = a
        .engine
        .send_op(&DM, post("are you there?"), None, t + 10_000)
        .unwrap();
    let events = pump(&mut [&mut a, &mut b], 0, sent, t + 10_000);
    let held = events[0]
        .iter()
        .find_map(|e| match e {
            EngineEvent::DirectWaiting { message, .. } => Some(message.clone()),
            _ => None,
        })
        .expect("the message waits");
    assert_eq!(a.engine.direct_summary(&DM).unwrap().waiting, 1);
    assert!(!texts(&b, &DM).contains(&"are you there?".to_string()));

    // They share a space again: the next tick sends what waited.
    let (other, ticks) = shared_space_ticks(&mut [&mut a, &mut b], "second club", t + 20_000);
    assert!(a
        .engine
        .direct_summary(&DM)
        .unwrap()
        .routes
        .contains(&other));
    // The held message goes out carrying its id, so its send outcome
    // ("sent" / "failed") reaches the app.
    assert!(
        ticks
            .iter()
            .flat_map(|step| step.outbound())
            .any(|o| o.origin.as_ref() == Some(&held) && o.conversation.as_ref() == Some(&DM)),
        "the flushed frame reports the held message"
    );
    tick_all(&mut [&mut a, &mut b], t + 30_000);
    assert!(texts(&b, &DM).contains(&"are you there?".to_string()));
    assert_eq!(a.engine.direct_summary(&DM).unwrap().waiting, 0);
}

#[test]
fn deleting_a_request_forgets_it_and_requests_expire() {
    let mut a = node("alice");
    let mut b = node("bob");
    let now = 1_000_000;
    shared_space(&mut [&mut a, &mut b], "club", now);
    let start = a.engine.start_direct(&DM, KEY, &b.id, now + 1).unwrap();
    pump(&mut [&mut a, &mut b], 0, start, now + 1);
    assert!(status(&b, &DM).is_some());
    let removed = b.engine.remove_direct(&DM).unwrap();
    assert!(removed
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::DirectRemoved { .. })));
    assert!(b.engine.direct_conversations().is_empty());

    // A fresh request that nobody answers is gone after 30 days.
    let other = SpaceId([3; 32]);
    a.engine.remove_direct(&DM).unwrap();
    let start = a.engine.start_direct(&other, KEY, &b.id, now + 2).unwrap();
    pump(&mut [&mut a, &mut b], 0, start, now + 2);
    assert!(status(&b, &other).is_some());
    b.engine
        .tick(now + 2 + harmony_engine::REQUEST_EXPIRY_MS)
        .unwrap();
    assert!(status(&b, &other).is_none());
}

#[test]
fn a_conversation_admits_only_its_two_accounts_and_never_changes() {
    use harmony_core_types::{DirectParties, SpaceContext};
    use harmony_crypto::AddedLeaf;
    use harmony_engine::{authorize_commit, ContextRefusal};
    let a = IdentityId([1; 32]);
    let b = IdentityId([2; 32]);
    let c = IdentityId([3; 32]);
    let dm = SpaceContext {
        direct: Some(DirectParties::new(&a, &b)),
        ..SpaceContext::default()
    };
    let leaf = |account: &IdentityId, already_member| AddedLeaf {
        account: account.clone(),
        already_member,
    };
    // Either party adds either party's devices and removes leaves.
    assert!(authorize_commit(&dm, &dm, &b, &[leaf(&a, false)], &[], &[]).is_ok());
    assert!(authorize_commit(
        &dm,
        &dm,
        &a,
        &[leaf(&a, true)],
        std::slice::from_ref(&b),
        &[]
    )
    .is_ok());
    // Nobody else comes in, nobody else commits.
    assert!(matches!(
        authorize_commit(&dm, &dm, &a, &[leaf(&c, false)], &[], &[]),
        Err(ContextRefusal::Direct)
    ));
    assert!(matches!(
        authorize_commit(&dm, &dm, &c, &[], std::slice::from_ref(&a), &[]),
        Err(ContextRefusal::Direct)
    ));
    // The context is fixed, and a space never turns into a conversation.
    let mut renamed = dm.clone();
    renamed.direct = Some(DirectParties::new(&a, &c));
    assert!(authorize_commit(&dm, &renamed, &a, &[], &[], &[]).is_err());
    let space = SpaceContext::new("club".into());
    let mut converted = space.clone();
    converted.direct = Some(DirectParties::new(&a, &b));
    assert!(authorize_commit(&space, &converted, &a, &[], &[], &[]).is_err());
    // A conversation is never joined by invite.
    assert!(SpaceContext {
        meta: harmony_core_types::SpaceMeta {
            name: "named".into(),
            ..Default::default()
        },
        ..dm.clone()
    }
    .validate()
    .is_err());
}

/// A context stored before `SpaceContext::direct` existed (v0.3.0) still
/// decodes, as a space that is not a conversation, so existing data survives
/// the update without a schema bump.
#[test]
fn a_context_from_before_direct_messages_still_decodes() {
    use harmony_core_types::SpaceContext;
    use harmony_engine::{decode_space_context, encode_space_context};
    let mut context = SpaceContext::new("club".into());
    context.approved.push(IdentityId([5; 32]));
    let mut old = encode_space_context(&context).expect("encode");
    // The new field is last: an absent `direct` is one 0x00 byte at the end.
    assert_eq!(old.pop(), Some(0));
    assert_eq!(decode_space_context(&old).expect("old decodes"), context);
    // A conversation's context keeps its parties.
    let dm = SpaceContext {
        direct: Some(harmony_core_types::DirectParties::new(
            &IdentityId([1; 32]),
            &IdentityId([2; 32]),
        )),
        ..SpaceContext::default()
    };
    let bytes = encode_space_context(&dm).expect("encode");
    assert_eq!(decode_space_context(&bytes).expect("decodes"), dm);
}

/// Every broadcast frame of `step` (after routing), by space.
fn frames(n: &mut Node, step: EngineStep, now: u64) -> Vec<(SpaceId, Vec<u8>)> {
    routed(n, step, now)
        .effects
        .into_iter()
        .filter_map(|e| match e {
            Effect::Broadcast(o) => Some((o.space, o.frame)),
            _ => None,
        })
        .collect()
}

/// Bob is offline when Alice writes, and the shared space moves on two epochs
/// before he is back. He reads the message from the space's relay folder,
/// although its envelope's epoch is older than any carrier key he still has
/// (it is not carried on, but its contents authenticate themselves).
#[test]
fn a_message_waits_in_the_relay_folder_across_epochs() {
    use harmony_engine::{DepotFrame, TAG_DIRECT};
    let mut a = node("alice");
    let mut b = node("bob");
    let now = 1_000_000;
    let club = shared_space(&mut [&mut a, &mut b], "club", now);
    let t = now + 10_000;
    let start = a.engine.start_direct(&DM, KEY, &b.id, t).unwrap();
    pump(&mut [&mut a, &mut b], 0, start, t);
    let accept = b.engine.accept_direct(&DM, t + 1).unwrap();
    pump(&mut [&mut a, &mut b], 1, accept, t + 1);
    tick_all(&mut [&mut a, &mut b], t + 5_000);
    assert_eq!(status(&a, &DM), Some(DirectStatus::Active));

    let t = t + 10_000;
    let sent = a
        .engine
        .send_op(&DM, post("while you were away"), None, t)
        .unwrap();
    let envelopes: Vec<Vec<u8>> = frames(&mut a, sent, t)
        .into_iter()
        .filter(|(space, frame)| space == &club && frame.first() == Some(&TAG_DIRECT))
        .map(|(_, frame)| frame)
        .collect();
    assert_eq!(envelopes.len(), 1, "one route, one envelope");

    // Two commits in the shared space while Bob is away.
    let mut commits = Vec::new();
    for i in 0..2u64 {
        let at = t + 1_000 + i * 10_000;
        let update = a.engine.self_update(&club, at).unwrap();
        commits.extend(frames(&mut a, update, at));
        let settled = a.engine.tick(at + 5_000).unwrap();
        commits.extend(frames(&mut a, settled, at + 5_000));
    }
    let back = t + 60_000;
    for (space, frame) in &commits {
        if space == &club {
            let step = b
                .engine
                .handle_inbound(space, &IdentityId([0; 32]), frame, back)
                .unwrap();
            frames(&mut b, step, back);
            let settled = b.engine.tick(back + 10).unwrap();
            frames(&mut b, settled, back + 10);
        }
    }
    assert_eq!(b.engine.epoch(&club), a.engine.epoch(&club));
    assert!(texts(&b, &DM).is_empty());

    let read = b
        .engine
        .apply_depot_frames(
            &club,
            &[DepotFrame {
                mls: envelopes[0].clone(),
                stored_ms: t,
            }],
            back,
            back,
        )
        .unwrap();
    assert_eq!(read.settled, vec![true]);
    assert_eq!(texts(&b, &DM), vec!["while you were away"]);
}

/// Security review of PR 64, finding 1: a request whose conversation id is a
/// space Bob is in must not turn that space into a "conversation" (its posts
/// would leave as envelopes, and deleting or expiring the request would wipe it).
#[test]
fn a_request_naming_a_real_space_is_ignored() {
    let mut m = node("mallory");
    let mut b = node("bob");
    let mut c = node("carol");
    let now = 1_000_000;
    shared_space(&mut [&mut m, &mut b], "club", now);
    let private = shared_space(&mut [&mut b, &mut c], "private-space", now);
    let t = now + 10_000;
    let start = m.engine.start_direct(&private, KEY, &b.id, t).unwrap();
    pump(&mut [&mut m, &mut b], 0, start, t);
    assert!(!b.engine.is_direct(&private));
    assert!(b.engine.direct_conversations().is_empty());
    b.engine
        .tick(t + harmony_engine::REQUEST_EXPIRY_MS)
        .unwrap();
    assert!(b.engine.active_spaces().contains(&private));
    // Bob's posts there still reach Carol.
    let sent = b
        .engine
        .send_op(&private, post("still a space"), None, t + 1)
        .unwrap();
    pump(&mut [&mut b, &mut c], 0, sent, t + 1);
    assert_eq!(texts(&c, &private), vec!["still a space"]);
}

/// Deleting a request we received forgets only the request: no space of that
/// id is touched, and nothing else goes.
#[test]
fn deleting_a_received_request_only_forgets_it() {
    let mut a = node("alice");
    let mut b = node("bob");
    let now = 1_000_000;
    let club = shared_space(&mut [&mut a, &mut b], "club", now);
    let t = now + 10_000;
    let start = a.engine.start_direct(&DM, KEY, &b.id, t).unwrap();
    pump(&mut [&mut a, &mut b], 0, start, t);
    assert!(matches!(
        status(&b, &DM),
        Some(DirectStatus::RequestReceived { .. })
    ));
    let removed = b.engine.remove_direct(&DM).unwrap();
    assert!(removed
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::DirectRemoved { conversation } if conversation == &DM)));
    assert!(status(&b, &DM).is_none());
    assert!(b.engine.active_spaces().contains(&club));
    // A space can never be created under a conversation's id either.
    assert!(matches!(
        a.engine.create_space(&DM, "sneaky"),
        Err(EngineError::AlreadyJoined(_))
    ));
}

/// Finding 2: the other party holds our KeyPackage and the conversation key,
/// so it could welcome us into a group of its own making (an ordinary space,
/// where it may then add a third account). The Welcome is refused unless the
/// group is exactly our conversation.
#[test]
fn a_welcome_into_anything_but_the_conversation_is_refused() {
    let mut a = node("alice");
    let mut b = node("bob");
    let now = 1_000_000;
    shared_space(&mut [&mut a, &mut b], "club", now);
    let t = now + 10_000;
    let start = a.engine.start_direct(&DM, KEY, &b.id, t).unwrap();
    pump(&mut [&mut a, &mut b], 0, start, t);
    // Bob has Alice's KeyPackage from the request (the same one she re-emits
    // while she waits)…
    let kp = key_package(&a.engine.publish_key_package(&DM).unwrap());
    // …and welcomes it into an ordinary space of the same id.
    let mut forger = node("bob-forger");
    forger
        .engine
        .create_space(&DM, "not a conversation")
        .unwrap();
    forger.engine.add_member(&DM, &kp, t).unwrap();
    let finalized = forger.engine.tick(t + 2_000).unwrap();
    let welcome = finalized
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("welcome");
    assert!(a
        .engine
        .join_from_welcome(&DM, &welcome, t + 2_000)
        .is_err());
    assert!(matches!(
        status(&a, &DM),
        Some(DirectStatus::RequestSent { .. })
    ));
    assert!(!a.engine.active_spaces().contains(&DM));
}

/// A file attached to a message in a request that is not accepted yet must stay
/// in the blob GC keep-set on the sender's device: the request may wait for days,
/// and the recipient fetches the file from the sender after accepting. Found
/// while checking PR 98's class of bug (stored data deleted by clean-up before
/// anything refers to it).
#[test]
fn a_file_in_a_request_not_yet_accepted_is_kept_by_the_sender() {
    let mut a = node("alice");
    let mut b = node("bob");
    let now = 1_000_000;
    shared_space(&mut [&mut a, &mut b], "club", now);
    let t = now + 10_000;
    let start = a.engine.start_direct(&DM, KEY, &b.id, t).unwrap();
    pump(&mut [&mut a, &mut b], 0, start, t);
    let file = harmony_core_types::FileRef {
        hash: [42; 32],
        size: 1_000,
        name: "photo.png".into(),
        mime: "image/png".into(),
    };
    let mut with_file = Post::text("look");
    with_file.attachments = vec![file.clone()];
    let sent = a
        .engine
        .send_op(&DM, Content::Post(with_file), None, t)
        .unwrap();
    pump(&mut [&mut a, &mut b], 0, sent, t);
    assert!(matches!(
        status(&a, &DM),
        Some(DirectStatus::RequestSent { .. })
    ));
    assert!(
        a.engine.referenced_blob_hashes().contains(&file.hash),
        "the sender's own file in a pending request was left to the blob clean-up"
    );
}

/// How many times `events` surface the message `id` as received.
fn surfaced(events: &[EngineEvent], id: &harmony_core_types::MessageId) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, EngineEvent::MessageReceived(m) if &m.id == id))
        .count()
}

/// Alex 2026-12-29: unread badges on direct messages counted messages twice.
/// A request's first messages reach the recipient inside the request, and the
/// requester sends them again over the group once it is accepted: the second
/// copy must not surface as a new message (it bumped the badge again).
#[test]
fn a_first_message_that_comes_twice_counts_as_one_unread() {
    let mut a = node("alice");
    let mut b = node("bob");
    let now = 1_000_000;
    shared_space(&mut [&mut a, &mut b], "club", now);
    let t = now + 10_000;
    let start = a.engine.start_direct(&DM, KEY, &b.id, t).unwrap();
    pump(&mut [&mut a, &mut b], 0, start, t);
    let sent = a.engine.send_op(&DM, post("hi bob"), None, t).unwrap();
    pump(&mut [&mut a, &mut b], 0, sent, t);
    let first = a.engine.history(&DM).unwrap()[0].id.clone();

    let mut seen = Vec::new();
    let accept = b.engine.accept_direct(&DM, t + 1).unwrap();
    seen.extend(pump(&mut [&mut a, &mut b], 1, accept, t + 1).swap_remove(1));
    for k in 1..4 {
        seen.extend(tick_all(&mut [&mut a, &mut b], t + k * 5_000).swap_remove(1));
    }
    assert_eq!(status(&b, &DM), Some(DirectStatus::Active));
    assert_eq!(surfaced(&seen, &first), 1, "surfaced once");
    assert_eq!(
        b.engine
            .unread_lines(&DM, &harmony_core_types::ChannelId::GENERAL, 50)
            .unwrap()
            .len(),
        1
    );
}

/// Direct-message ops carry no number, so a read mark falls back to Lamport
/// time there. A message the other person wrote while offline carries a LOW time
/// (they had not seen ours yet): reading the conversation before it arrives must
/// not count it read (logic review L2, for conversations; Alex 2026-12-29).
#[test]
fn a_direct_message_written_offline_is_unread_when_it_lands() {
    let mut a = node("alice");
    let mut b = node("bob");
    let now = 1_000_000;
    shared_space(&mut [&mut a, &mut b], "club", now);
    let t = now + 10_000;
    let start = a.engine.start_direct(&DM, KEY, &b.id, t).unwrap();
    pump(&mut [&mut a, &mut b], 0, start, t);
    let accept = b.engine.accept_direct(&DM, t + 1).unwrap();
    pump(&mut [&mut a, &mut b], 1, accept, t + 1);
    tick_all(&mut [&mut a, &mut b], t + 5_000);
    assert_eq!(status(&a, &DM), Some(DirectStatus::Active));
    let general = harmony_core_types::ChannelId::GENERAL;

    // Bob writes while offline; Alice, meanwhile, writes twice and reads.
    let held = b
        .engine
        .send_op(&DM, post("written offline"), None, t + 6_000)
        .unwrap();
    let held = routed(&mut b, held, t + 6_000);
    b.online = false;
    for (k, text) in ["one", "two"].into_iter().enumerate() {
        let sent = a
            .engine
            .send_op(&DM, post(text), None, t + 7_000 + k as u64)
            .unwrap();
        pump(&mut [&mut a, &mut b], 0, sent, t + 7_000 + k as u64);
    }
    a.engine.mark_read(&DM, &general).unwrap();

    // Bob is back: his message lands with a Lamport time below Alice's.
    b.online = true;
    let events = pump(&mut [&mut a, &mut b], 1, held, t + 9_000);
    assert!(events[0]
        .iter()
        .any(|e| matches!(e, EngineEvent::MessageReceived(m) if m.author == b.id)));
    let unread = a.engine.unread_lines(&DM, &general, 50).unwrap();
    assert_eq!(unread.len(), 1, "Bob's late message is unread");
    assert_eq!(unread[0].content.post().unwrap().text, "written offline");
}
