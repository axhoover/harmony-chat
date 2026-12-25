// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Deterministic, in-memory integration tests for `harmony-engine`.
//!
//! No async, no network, no real clock: every test wires up two or three engines
//! (each a `MemoryStore` + real crypto/relay + a real unlocked keystore) and a
//! HARNESS that shuttles each [`Outbound`] into another engine's
//! [`Engine::handle_inbound`]. Time is the caller-supplied `now_ms`. This is the
//! whole point of the sans-io design — the ordering / conflict / catch-up logic
//! is provable without spinning up iroh or a window.

use harmony_core_types::{
    AppPayload, AvatarMime, AvatarRef, CallEvent, ChannelChange, ChannelId, Content, EmojiChange,
    EmojiRef, FileRef, IdentityId, MemberState, Message, MessageId, Post, PresenceState,
    ProfileRecord, Reaction, ReactionOp, Signal, SpaceId, MAX_AVATAR_BYTES,
    MAX_MESSAGE_CONTENT_BYTES, STATUS_CUSTOM_MAX_SCALARS,
};
use harmony_engine::{
    CommitIntent, Effect, Engine, EngineConfig, EngineError, EngineEvent, EngineStep, FileEffect,
    KeyExchange, Outbound, PeerHint, ProfileEffect, RelayInstance, PROTOCOL_VERSION,
};
use harmony_identity::Keystore;
use harmony_store::MemoryStore;

/// A [`RelayInstance`] unique within this test binary, standing in for the host's
/// fresh-from-the-CSPRNG instance per [`Engine::new`] (a rebuilt engine is a new
/// run and gets a new one, exactly like a restarted app).
fn relay_instance() -> RelayInstance {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    RelayInstance(bytes)
}

/// Small settle window so a single `tick` past the issue time finalizes. The passive
/// foreign-commit settle window (HIGH-1) is TINY (1 ms) so a `tick` just past a live
/// commit delivery resolves the passive buffer — a PASSIVE peer (no pending commit of
/// its own) now DEFERS a live foreign commit until the next such tick.
fn config() -> EngineConfig {
    EngineConfig {
        settle_window_ms: 1_000,
        passive_settle_window_ms: 1,
        ttl_ms: 60_000,
        relay_enabled: true,
        // Call-key fields keep their documented defaults (AES-256-GCM, E=8).
        ..EngineConfig::default()
    }
}

/// One in-memory engine plus its identity. The keystore file lives in a tempdir
/// that we drop immediately: after `create`, the unlocked keystore is fully
/// in-memory (the signer seed is exported from memory), so the file is never read
/// again.
struct Node {
    engine: Engine<MemoryStore>,
    id: IdentityId,
}

fn node(name: &str) -> Node {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keystore.json");
    let keystore = Keystore::create(&path, name, "correct horse").expect("create keystore");
    let id = keystore.identity();
    let engine =
        Engine::new(keystore, MemoryStore::new(), config(), relay_instance()).expect("engine::new");
    Node { engine, id }
}

fn space() -> SpaceId {
    SpaceId::from_label("general")
}

// === Harness ===

/// Route every [`Outbound`] in `step` into `to`'s `handle_inbound`, accumulating
/// the resulting effects. `from` is the (untrusted) transport-neighbour hint.
fn deliver_all(step: &EngineStep, to: &mut Node, from: &IdentityId, now_ms: u64) -> EngineStep {
    let mut acc = EngineStep::default();
    for out in step.outbound() {
        let produced = to
            .engine
            .handle_inbound(&out.space, from, &out.frame, now_ms)
            .expect("handle_inbound");
        absorb(&mut acc, produced);
    }
    acc
}

fn absorb(acc: &mut EngineStep, step: EngineStep) {
    acc.append(step);
}

fn first_key_package(step: &EngineStep) -> Vec<u8> {
    step.key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            KeyExchange::Welcome { .. } => None,
        })
        .expect("a published key package")
}

fn first_welcome(step: &EngineStep) -> Vec<u8> {
    step.key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            KeyExchange::KeyPackage { .. } => None,
        })
        .expect("a released welcome")
}

/// The first `MessageReceived` event's (author, text).
/// The outbound frames of `step` other than signal-lane beats (acknowledgements
/// go out on every tick, docs/sync-model.md D5).
fn non_signal(step: &EngineStep) -> Vec<&harmony_engine::Outbound> {
    const TAG_SIGNAL: u8 = 0x02;
    step.outbound()
        .into_iter()
        .filter(|o| o.frame.first() != Some(&TAG_SIGNAL))
        .collect()
}

fn received(step: &EngineStep) -> Option<(&IdentityId, &str)> {
    step.events.iter().find_map(|e| match e {
        EngineEvent::MessageReceived(Message {
            author,
            content: Content::Post(post),
            ..
        }) => Some((author, post.text.as_str())),
        _ => None,
    })
}

/// The logical (Lamport) timestamp of the first `MessageReceived` echo, used to
/// prove a rejected send consumed no clock tick.
fn received_logical(step: &EngineStep) -> Option<u64> {
    step.events.iter().find_map(|e| match e {
        EngineEvent::MessageReceived(m) => Some(m.time.logical),
        _ => None,
    })
}

fn count<P: Fn(&EngineEvent) -> bool>(step: &EngineStep, pred: P) -> usize {
    step.events.iter().filter(|e| pred(e)).count()
}

fn is_finalized(e: &EngineEvent) -> bool {
    matches!(e, EngineEvent::CommitFinalized { .. })
}

fn is_rejected(e: &EngineEvent) -> bool {
    matches!(e, EngineEvent::CommitRejected { .. })
}

/// The `(display_name, color, status)` of the first `ProfileUpdated` event for
/// `who`, if any.
fn profile_update_for<'a>(
    step: &'a EngineStep,
    who: &IdentityId,
) -> Option<(&'a str, &'a str, &'a str)> {
    step.events.iter().find_map(|e| match e {
        EngineEvent::ProfileUpdated {
            identity,
            display_name,
            color,
            status,
        } if identity == who => Some((display_name.as_str(), color.as_str(), status.as_str())),
        _ => None,
    })
}

fn is_dropped(e: &EngineEvent) -> bool {
    matches!(e, EngineEvent::Dropped { .. })
}

/// Wrap a single crafted [`Outbound`] (from `encrypt_payload_for_test`) so the
/// `deliver_all` harness can shuttle it into a peer.
fn one(out: Outbound) -> EngineStep {
    EngineStep {
        effects: vec![Effect::Broadcast(out)],
        ..EngineStep::default()
    }
}

/// Whether `step` carries ANY `ProfileUpdated` event (for asserting a forgery /
/// stale record produced none).
fn any_profile_update(step: &EngineStep) -> bool {
    step.events
        .iter()
        .any(|e| matches!(e, EngineEvent::ProfileUpdated { .. }))
}

/// A founds `ch`, B publishes a key package, A adds B and ticks to finalize, B
/// joins from the released welcome. Leaves A and B active at epoch 1, lock-step.
fn found_and_add(a: &mut Node, b: &mut Node, ch: &SpaceId, now: u64) {
    a.engine.create_space(ch, "test").expect("create");
    let published = b.engine.publish_key_package(ch).expect("publish kp");
    let kp = first_key_package(&published);
    a.engine.add_member(ch, &kp, now).expect("add b");
    // Uncontested: the settle window finalizes it and releases B's welcome.
    let finalized = a.engine.tick(now + 5_000).expect("tick");
    let welcome = first_welcome(&finalized);
    b.engine
        .join_from_welcome(ch, &welcome, now + 5_000)
        .expect("b joins");
}

// === 1. Two-party happy path ===

#[test]
fn two_party_happy_path() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    assert_eq!(a.engine.epoch(&ch), Some(1));
    assert_eq!(b.engine.epoch(&ch), Some(1));

    // A sends; the local echo is authored by A.
    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("hello bob")), None, 5_000)
        .expect("send");
    assert_eq!(received(&sent), Some((&a.id, "hello bob")));

    // B receives it with the correct author (verified against the MLS sender).
    let got = deliver_all(&sent, &mut b, &a.id, 5_000);
    assert_eq!(received(&got), Some((&a.id, "hello bob")));

    // And B's durable log has exactly that one message.
    let history = b.engine.history(&ch).expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].author, a.id);
    assert!(history[0]
        .content
        .text_and_mentions()
        .is_some_and(|(t, _)| t == "hello bob"));
}

/// A call presence signal ([`Content::Call`]) rides the SAME rail as chat: it
/// local-echoes on the sender, propagates to the peer with the authenticated author,
/// and lands in the durable log — so every peer can fold who is in a call. Calls
/// live only in VOICE channels: a join anywhere else is refused before anything is
/// sent.
#[test]
fn call_event_propagates_like_chat() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // No voice channel yet: a join in #general (text) is invalid, and a join in a
    // channel that does not exist, or a TEXT channel, is refused.
    let made = a
        .engine
        .send_op(
            &ch,
            Content::Channel(ChannelChange::Create {
                name: "chat".into(),
            }),
            None,
            2_000,
        )
        .expect("create a text channel");
    deliver_all(&made, &mut b, &a.id, 2_000);
    let text_ch = ChannelId::created_by(&sent_id(&made));
    assert!(matches!(
        a.engine.send_op(
            &ch,
            Content::Call(CallEvent::Join(ChannelId::GENERAL)),
            None,
            2_100
        ),
        Err(EngineError::InvalidContent(_))
    ));
    for channel in [text_ch, ChannelId([0x77; 32])] {
        assert!(matches!(
            a.engine
                .send_op(&ch, Content::Call(CallEvent::Join(channel)), None, 2_100),
            Err(EngineError::NotAVoiceChannel(c)) if c == channel
        ));
    }

    let made = a
        .engine
        .send_op(
            &ch,
            Content::Channel(ChannelChange::CreateVoice {
                name: "lounge".into(),
            }),
            None,
            3_000,
        )
        .expect("create a voice channel");
    deliver_all(&made, &mut b, &a.id, 3_000);
    let voice = ChannelId::created_by(&sent_id(&made));

    // A "joins the call": the local echo is a Content::Call(Join) authored by A.
    let sent = a
        .engine
        .send_op(&ch, Content::Call(CallEvent::Join(voice)), None, 5_000)
        .expect("send call join");
    let echoed = sent.events.iter().find_map(|e| match e {
        EngineEvent::MessageReceived(m) => Some(m),
        _ => None,
    });
    let echoed = echoed.expect("local echo");
    assert_eq!(echoed.author, a.id);
    assert_eq!(echoed.content, Content::Call(CallEvent::Join(voice)));

    // B receives it with the MLS-verified author and the same content.
    let got = deliver_all(&sent, &mut b, &a.id, 5_000);
    let got = got
        .events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(m),
            _ => None,
        })
        .expect("delivered");
    assert_eq!(got.author, a.id);
    assert_eq!(got.content, Content::Call(CallEvent::Join(voice)));

    // B's durable log holds the two channels and the one call event, which its
    // model folds into the voice channel's room.
    let history = b.engine.history(&ch).expect("history");
    assert_eq!(history.len(), 3);
    let model = harmony_model::SpaceModel::build(&history);
    assert_eq!(model.calls.in_room(&voice), vec![a.id.clone()]);

    // A leave may name the channel even once it is gone (deleted under the caller).
    let gone = a
        .engine
        .send_op(
            &ch,
            Content::Channel(ChannelChange::Delete { target: voice }),
            None,
            6_000,
        )
        .expect("delete the voice channel");
    deliver_all(&gone, &mut b, &a.id, 6_000);
    a.engine
        .send_op(&ch, Content::Call(CallEvent::Leave(voice)), None, 6_100)
        .expect("leave a deleted voice channel's call");
    assert!(matches!(
        a.engine
            .send_op(&ch, Content::Call(CallEvent::Join(voice)), None, 6_200),
        Err(EngineError::NotAVoiceChannel(_))
    ));
}

/// The id of the op `step` local-echoed.
fn sent_id(step: &EngineStep) -> MessageId {
    step.events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(m.id.clone()),
            _ => None,
        })
        .expect("a local echo")
}

/// Spaces: a channel is made by a logged `Channel` op (no commit), and a post into
/// it carries its channel to the peer. The peer's model lists the channel and the
/// post sits in it; an invalid channel op is refused before anything is sent.
#[test]
fn channel_ops_and_channel_posts_travel_without_a_commit() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    let epoch_before = a.engine.history(&ch).expect("history").len();

    let create = a
        .engine
        .send_op(
            &ch,
            Content::Channel(ChannelChange::Create {
                name: "design".to_string(),
            }),
            None,
            5_000,
        )
        .expect("create channel");
    assert!(
        create.key_exchange().is_empty(),
        "creating a channel is not a membership change"
    );
    deliver_all(&create, &mut b, &a.id, 5_000);
    let made = a.engine.history(&ch).expect("history")[epoch_before]
        .id
        .clone();
    let design = ChannelId::created_by(&made);

    let post = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("in design").in_channel(design)),
            None,
            6_000,
        )
        .expect("post in channel");
    deliver_all(&post, &mut b, &a.id, 6_000);

    let history = b.engine.history(&ch).expect("history");
    let model = harmony_model::SpaceModel::build(&history);
    let listed: Vec<_> = model.channels.iter().map(|c| c.name.clone()).collect();
    assert_eq!(listed, vec!["general", "design"]);
    let got = history
        .iter()
        .find_map(|m| m.content.post().filter(|p| p.text == "in design"))
        .expect("post delivered");
    assert_eq!(got.channel, design);

    assert!(matches!(
        a.engine.send_op(
            &ch,
            Content::Channel(ChannelChange::Delete {
                target: ChannelId::GENERAL,
            }),
            None,
            7_000,
        ),
        Err(EngineError::InvalidContent(_))
    ));
}

/// An @-mention message ([`Content::Mention`]) rides the SAME rail as chat: it
/// carries its EXACT captured id list to the peer with the authenticated author,
/// and a frame whose self-declared author != MLS sender is dropped (the §sender
/// binding is content-agnostic — a mention is just another chat payload).
#[test]
fn mention_propagates_and_claimed_author_is_ignored() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A mentions B by B's exact id (as the composer autocomplete would capture it).
    let mentions = vec![b.id.clone()];
    let sent = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("hey @bob").with_mentions(mentions.clone())),
            None,
            5_000,
        )
        .expect("send mention");

    // B receives it: identical text + identical id list, MLS-verified author.
    let got = deliver_all(&sent, &mut b, &a.id, 5_000);
    let received = got
        .events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(m),
            _ => None,
        })
        .expect("delivered");
    assert_eq!(received.author, a.id);
    assert_eq!(
        received.content,
        Content::Post(Post::text("hey @bob").with_mentions(mentions.clone()))
    );

    // Claimed author: A crafts a Mention claiming to be authored by B. The wire
    // carries no author, so the receiver attributes it to the MLS sender (A).
    let forged = Message {
        id: MessageId([0u8; 32]),
        space: ch.clone(),
        author: b.id.clone(),
        time: harmony_core_types::SendTime {
            logical: 99,
            wall_clock_ms: 6_000,
        },
        content: Content::Post(Post::text("i am bob").with_mentions(vec![a.id.clone()])),
        lifetime_ms: None,
    };
    let frame = a
        .engine
        .encrypt_payload_for_test(&ch, &AppPayload::Chat(forged))
        .expect("encrypt forged mention");
    deliver_all(&one(frame), &mut b, &a.id, 6_000);
    let history = b.engine.history(&ch).expect("history");
    assert_eq!(history.len(), 2);
    assert!(
        history.iter().all(|m| m.author == a.id),
        "nothing is attributed to bob"
    );
}

/// Cross-version graceful skip (Compat-M1; DEFERRED.md #93): a V2 app frame whose
/// envelope KIND this peer does not understand (a newer peer's feature) is SKIPPED
/// — no store append, no panic, a single Warning, NOT a Dropped — and the receive
/// ratchet still advanced through it, so a SUBSEQUENT known-kind frame from the
/// same sender still decodes and lands.
#[test]
fn unknown_app_kind_is_skipped_then_recovers() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A real chat first, so B's log baseline is exactly one message.
    let first = a
        .engine
        .send_op(&ch, Content::Post(Post::text("before")), None, 5_000)
        .expect("send before");
    deliver_all(&first, &mut b, &a.id, 5_000);
    assert_eq!(b.engine.history(&ch).expect("history").len(), 1);

    // A mints a frame carrying an UNKNOWN wire kind (99), as a future-version peer
    // would. It is MLS-authenticated as A (so it decrypts); the envelope skip is
    // the behavior under test.
    let unknown = a
        .engine
        .encrypt_unknown_kind_for_test(&ch, 99, vec![0xde, 0xad, 0xbe, 0xef])
        .expect("encrypt unknown kind");
    let out = deliver_all(&one(unknown), &mut b, &a.id, 6_000);

    assert_eq!(
        b.engine.history(&ch).expect("history").len(),
        1,
        "an unknown-kind frame appends nothing to the log"
    );
    assert!(
        !out.events
            .iter()
            .any(|e| matches!(e, EngineEvent::MessageReceived(_))),
        "no message surfaced for a skipped kind"
    );
    assert!(
        !out.events.iter().any(is_dropped),
        "a skip is NOT a Dropped — the frame is understood, just unsupported"
    );
    assert_eq!(
        count(
            &out,
            |e| matches!(e, EngineEvent::Warning(w) if w.contains("unsupported app-payload kind"))
        ),
        1,
        "exactly one skip Warning is surfaced (visible, not silent)"
    );

    // The receive ratchet advanced THROUGH the skipped frame, so the next real
    // chat from A still decodes and lands (the engine was not wedged).
    let after = a
        .engine
        .send_op(&ch, Content::Post(Post::text("after")), None, 7_000)
        .expect("send after");
    let got = deliver_all(&after, &mut b, &a.id, 7_000);
    assert_eq!(received(&got), Some((&a.id, "after")));
    assert_eq!(
        b.engine.history(&ch).expect("history").len(),
        2,
        "the ratchet was not rewound; the subsequent message lands"
    );
}

/// A chat frame carrying a content kind THIS build does not understand does NOT
/// vanish: it becomes a `Content::Unknown` placeholder with the id its sender
/// computed, is STORED in order, SURFACED as a `MessageReceived`, and FORWARDED (the
/// original ciphertext) so a peer catching up later still receives it.
#[test]
fn framed_unknown_content_becomes_placeholder_and_forwards() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut carol = node("carol");
    found_and_add(&mut a, &mut b, &ch, 1_000); // A, B at epoch 1

    // Add C as a member that can later catch up; all three end at epoch 2.
    let kp_c = first_key_package(&carol.engine.publish_key_package(&ch).expect("kp c"));
    let add_c = a.engine.add_member(&ch, &kp_c, 2_000).expect("add c");
    deliver_all(&add_c, &mut b, &a.id, 2_000);
    // B is a PASSIVE peer: the live foreign commit is buffered until a tick past the
    // (tiny) passive settle window, then applied (HIGH-1).
    b.engine.tick(3_000).expect("settle b");
    let finalized = a.engine.tick(4_000).expect("tick");
    let welcome = first_welcome(&finalized);
    carol
        .engine
        .join_from_welcome(&ch, &welcome, 4_000)
        .expect("c joins");
    assert_eq!(a.engine.epoch(&ch), Some(2));
    assert_eq!(b.engine.epoch(&ch), Some(2));
    assert_eq!(carol.engine.epoch(&ch), Some(2));

    // A (acting as a FUTURE build) mints a message with an unknown content kind (77).
    // Only the header's space, time and lifetime travel.
    let header = Message {
        id: MessageId([0x5a; 32]),
        space: ch.clone(),
        author: a.id.clone(),
        time: harmony_core_types::SendTime {
            logical: 7,
            wall_clock_ms: 8_000,
        },
        content: Content::Post(Post::text(String::new())),
        lifetime_ms: None,
    };
    let framed = a
        .engine
        .encrypt_framed_content_for_test(&header, 77, vec![1, 2, 3, 4])
        .expect("mint framed");

    // B receives it (C is "offline" and misses it).
    let got = deliver_all(&one(framed), &mut b, &a.id, 8_000);
    let surfaced = got
        .events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(m),
            _ => None,
        })
        .expect("a MessageReceived for the placeholder");
    // The id is the one A computed (it hashes the wire bytes, whatever the kind);
    // the unsupported content folded to the placeholder.
    let expected_id = Engine::<MemoryStore>::message_id_for_test(
        &a.id,
        &ch,
        7,
        &Content::Unknown {
            kind: 77,
            raw: vec![1, 2, 3, 4],
        },
    )
    .expect("id");
    assert_eq!(surfaced.id, expected_id);
    assert_eq!(surfaced.author, a.id);
    assert!(
        matches!(&surfaced.content, Content::Unknown { kind, raw } if *kind == 77 && raw == &[1, 2, 3, 4]),
        "unsupported framed content surfaces as the placeholder"
    );
    assert!(
        !got.events.iter().any(is_dropped),
        "a placeholder is NOT a Dropped (the frame is authentic, just unsupported)"
    );
    assert!(
        b.engine
            .history(&ch)
            .expect("history")
            .iter()
            .any(|m| m.id == expected_id && matches!(m.content, Content::Unknown { .. })),
        "the placeholder is stored in B's log"
    );

    // C returns and catches up from B: the placeholder was FORWARDED (B relay-observed
    // the original ciphertext), so C reconstructs the SAME placeholder.
    let request = carol
        .engine
        .request_catch_up(&ch)
        .expect("catch-up request");
    let batch = deliver_all(&request, &mut b, &carol.id, 9_000);
    deliver_all(&batch, &mut carol, &b.id, 9_000);
    assert!(
        carol
            .engine
            .history(&ch)
            .expect("history")
            .iter()
            .any(|m| m.id == expected_id
                && matches!(&m.content, Content::Unknown { kind, raw } if *kind == 77 && raw == &[1, 2, 3, 4])),
        "the placeholder forwarded to a catching-up peer"
    );
}

/// An unknown-content frame is attributed to its MLS sender too: a header that names
/// someone else has no effect, because the wire carries no author.
#[test]
fn unknown_content_is_attributed_to_the_mls_sender() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A mints a frame whose (local) header claims B as the author.
    let header = Message {
        id: MessageId([0x11; 32]),
        space: ch.clone(),
        author: b.id.clone(), // forged
        time: harmony_core_types::SendTime {
            logical: 3,
            wall_clock_ms: 5_000,
        },
        content: Content::Post(Post::text(String::new())),
        lifetime_ms: None,
    };
    let framed = a
        .engine
        .encrypt_framed_content_for_test(&header, 55, vec![9, 9])
        .expect("mint framed");
    deliver_all(&one(framed), &mut b, &a.id, 5_000);
    let history = b.engine.history(&ch).expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].author, a.id, "attributed to the MLS sender");
}

/// A [`Content::Reply`] reaches a peer with its real author: its `reply_to`, `text`
/// and captured @-mention ids reconstruct identically. A claimed author is ignored,
/// so a reply cannot impersonate either.
#[test]
fn reply_propagates_and_claimed_author_is_ignored() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A sends an original message, then replies to it (mentioning B by exact id).
    let _ = a
        .engine
        .send_op(&ch, Content::Post(Post::text("original")), None, 5_000)
        .expect("send original");
    let target_id = a
        .engine
        .history(&ch)
        .expect("history")
        .last()
        .expect("original is logged")
        .id
        .clone();
    let mentions = vec![b.id.clone()];
    let sent = a
        .engine
        .send_op(
            &ch,
            Content::Post(
                Post::text("agreed @bob")
                    .with_mentions(mentions.clone())
                    .replying_to(target_id.clone()),
            ),
            None,
            6_000,
        )
        .expect("send reply");

    // B receives it: identical reply_to + text + id list, MLS-verified author.
    let got = deliver_all(&sent, &mut b, &a.id, 6_000);
    let received = got
        .events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(m),
            _ => None,
        })
        .expect("delivered reply");
    assert_eq!(received.author, a.id);
    assert_eq!(
        received.content,
        Content::Post(
            Post::text("agreed @bob")
                .with_mentions(mentions.clone())
                .replying_to(target_id.clone())
        ),
        "the reply reconstructs identically through the framed path"
    );

    // Claimed author: A crafts a Reply claiming to be authored by B; it lands as A's.
    let forged = Message {
        id: MessageId([0u8; 32]),
        space: ch.clone(),
        author: b.id.clone(),
        time: harmony_core_types::SendTime {
            logical: 99,
            wall_clock_ms: 7_000,
        },
        content: Content::Post(
            Post::text("i am bob")
                .with_mentions(vec![a.id.clone()])
                .replying_to(target_id.clone()),
        ),
        lifetime_ms: None,
    };
    let frame = a
        .engine
        .encrypt_payload_for_test(&ch, &AppPayload::Chat(forged))
        .expect("encrypt forged reply");
    deliver_all(&one(frame), &mut b, &a.id, 7_000);
    let history = b.engine.history(&ch).expect("history");
    assert_eq!(history.len(), 2);
    assert!(
        history.iter().all(|m| m.author == a.id),
        "nothing is attributed to bob"
    );
}

/// A [`MemberState`] at our own version, online, `Active`, not sharing, stamped
/// `sent_ms`: the base the signal tests override one field of.
fn state_at(sent_ms: u64) -> MemberState {
    MemberState {
        online: true,
        availability: PresenceState::Active,
        custom: String::new(),
        sharing_screen: false,
        protocol: PROTOCOL_VERSION,
        sent_ms,
    }
}

/// Counts the `PeerVersionAhead` events in `step`.
fn version_warnings(step: &EngineStep) -> usize {
    count(step, |e| matches!(e, EngineEvent::PeerVersionAhead { .. }))
}

/// Compat-M3 (#93): an inbound [`MemberState`] advertising a protocol NEWER than ours
/// surfaces a FLIP-ONLY [`EngineEvent::PeerVersionAhead`] — exactly once. A repeat beat
/// at the same version emits nothing (flip guard); a beat at or below our version emits
/// nothing. Each beat is a FRESH MLS app frame (a distinct ratchet generation), since a
/// frame can only be decrypted once.
#[test]
fn newer_peer_version_warns_flip_only() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // 1. A beat AT our own version: not ahead, so nothing is surfaced.
    let same = a
        .engine
        .seal_signal_for_test(
            &ch,
            &Signal::State(MemberState {
                protocol: PROTOCOL_VERSION,
                ..state_at(0)
            }),
        )
        .expect("mint same-version beat");
    let got = deliver_all(&one(same), &mut b, &a.id, 5_000);
    assert_eq!(
        version_warnings(&got),
        0,
        "a peer on our own version is not 'ahead'"
    );

    // 2. A beat ABOVE our version: exactly one warning, naming A and the version.
    let ahead = a
        .engine
        .seal_signal_for_test(
            &ch,
            &Signal::State(MemberState {
                protocol: PROTOCOL_VERSION + 1,
                ..state_at(0)
            }),
        )
        .expect("mint ahead beat");
    let got = deliver_all(&one(ahead), &mut b, &a.id, 6_000);
    assert_eq!(version_warnings(&got), 1, "a newer peer warns exactly once");
    assert!(
        got.events.iter().any(|e| matches!(
            e,
            EngineEvent::PeerVersionAhead { space, identity, peer_protocol }
                if space == &ch && identity == &a.id && *peer_protocol == PROTOCOL_VERSION + 1
        )),
        "the warning names the ahead peer and its advertised version"
    );

    // 3. A SECOND beat at the SAME ahead version: flip-only, so nothing more.
    let ahead_again = a
        .engine
        .seal_signal_for_test(
            &ch,
            &Signal::State(MemberState {
                protocol: PROTOCOL_VERSION + 1,
                ..state_at(0)
            }),
        )
        .expect("mint second ahead beat");
    let got = deliver_all(&one(ahead_again), &mut b, &a.id, 7_000);
    assert_eq!(
        version_warnings(&got),
        0,
        "a repeat beat at the same version re-emits nothing (flip-only)"
    );
}

/// Bounded trust (#93 hygiene): an advertised version is self-asserted, so a forged
/// implausibly-high `protocol` (e.g. `u32::MAX`) must NOT raise the "update" banner —
/// it would name an impossible version. A version within the believable lookahead
/// window (here `+1`) still warns. Each beat is a FRESH MLS app frame.
#[test]
fn absurd_peer_version_does_not_warn() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // 1. A forged, implausibly-high version: out of the lookahead band -> no banner.
    let absurd = a
        .engine
        .seal_signal_for_test(
            &ch,
            &Signal::State(MemberState {
                protocol: u32::MAX,
                ..state_at(0)
            }),
        )
        .expect("mint absurd-version beat");
    let got = deliver_all(&one(absurd), &mut b, &a.id, 5_000);
    assert_eq!(
        version_warnings(&got),
        0,
        "an implausibly-high forged version must not raise the update banner"
    );

    // 2. A far-but-finite version (PROTOCOL_VERSION + 100) is also out of band.
    let far = a
        .engine
        .seal_signal_for_test(
            &ch,
            &Signal::State(MemberState {
                protocol: PROTOCOL_VERSION + 100,
                ..state_at(0)
            }),
        )
        .expect("mint far-version beat");
    let got = deliver_all(&one(far), &mut b, &a.id, 6_000);
    assert_eq!(
        version_warnings(&got),
        0,
        "a version beyond the lookahead window does not warn"
    );

    // 3. A plausible +1 still warns (the legit upgrade case is unaffected).
    let plausible = a
        .engine
        .seal_signal_for_test(
            &ch,
            &Signal::State(MemberState {
                protocol: PROTOCOL_VERSION + 1,
                ..state_at(0)
            }),
        )
        .expect("mint plausible-ahead beat");
    let got = deliver_all(&one(plausible), &mut b, &a.id, 7_000);
    assert_eq!(
        version_warnings(&got),
        1,
        "a believable newer version still warns exactly once"
    );
}

/// The `(identity, sharing)` of every `ScreenShareChanged` event in `step`.
fn screen_share_changes(step: &EngineStep) -> Vec<(IdentityId, bool)> {
    step.events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::ScreenShareChanged {
                identity, sharing, ..
            } => Some((identity.clone(), *sharing)),
            _ => None,
        })
        .collect()
}

/// #85a: `send_screen_share` broadcasts one live frame and also reports OUR OWN
/// transition locally; the receiver surfaces `ScreenShareChanged` naming the sender.
/// Neither side logs it (ephemeral, like presence/status).
#[test]
fn screen_share_start_and_stop_reach_the_viewer() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    let a_history = a.engine.history(&ch).expect("history").len();
    let b_history = b.engine.history(&ch).expect("history").len();

    let start = a
        .engine
        .send_screen_share(&ch, true, 5_000)
        .expect("send start");
    assert_eq!(start.outbound().len(), 1, "one live frame");
    assert_eq!(
        screen_share_changes(&start),
        vec![(a.id.clone(), true)],
        "the sender's own step reports its start"
    );
    let got = deliver_all(&start, &mut b, &a.id, 5_000);
    assert_eq!(screen_share_changes(&got), vec![(a.id.clone(), true)]);

    let stop = a
        .engine
        .send_screen_share(&ch, false, 6_000)
        .expect("send stop");
    assert_eq!(screen_share_changes(&stop), vec![(a.id.clone(), false)]);
    let got = deliver_all(&stop, &mut b, &a.id, 6_000);
    assert_eq!(screen_share_changes(&got), vec![(a.id.clone(), false)]);

    assert_eq!(
        a.engine.history(&ch).expect("history").len(),
        a_history,
        "the sender does not log a screen-share beat"
    );
    assert_eq!(
        b.engine.history(&ch).expect("history").len(),
        b_history,
        "the receiver does not log a screen-share beat"
    );
}

/// #85a: a late-arriving OLDER "started" beat never undoes a newer "stopped" one
/// (reorder guard on `sent_ms`); the event is flip-only, so a repeated state (every
/// heartbeat carries it) emits nothing, and a lost "started" is corrected by the next
/// heartbeat that still says "sharing".
#[test]
fn screen_share_beats_are_reorder_guarded() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let mint = |a: &mut Node, sharing: bool, sent_ms: u64| {
        a.engine
            .seal_signal_for_test(
                &ch,
                &Signal::State(MemberState {
                    sharing_screen: sharing,
                    ..state_at(sent_ms)
                }),
            )
            .expect("mint screen-share beat")
    };
    // Minted in send order (start@5000, then stop@6000), delivered REVERSED.
    let start = mint(&mut a, true, 5_000);
    let stop = mint(&mut a, false, 6_000);

    // An unknown member counts as not sharing, so the stop changes nothing...
    let got = deliver_all(&one(stop), &mut b, &a.id, 6_100);
    assert!(screen_share_changes(&got).is_empty());
    // ...and the older start that arrives after it must not flip the viewer on.
    let got = deliver_all(&one(start), &mut b, &a.id, 6_200);
    assert!(
        screen_share_changes(&got).is_empty(),
        "an older start arriving after a newer stop is dropped"
    );

    // A heartbeat repeating "not sharing" emits nothing (flip-only).
    let stop_again = mint(&mut a, false, 9_000);
    let got = deliver_all(&one(stop_again), &mut b, &a.id, 9_000);
    assert!(screen_share_changes(&got).is_empty(), "no change, no event");

    // A heartbeat saying "sharing" (its transition beat was lost) flips the viewer.
    let heartbeat = mint(&mut a, true, 10_000);
    let got = deliver_all(&one(heartbeat), &mut b, &a.id, 10_000);
    assert_eq!(screen_share_changes(&got), vec![(a.id.clone(), true)]);
}

/// #85a: off-space `send_screen_share` is a quiet no-op (empty step), like
/// `send_member_state`, so the runner can call it without a membership pre-check.
#[test]
fn screen_share_on_an_unknown_space_is_a_no_op() {
    let mut a = node("alice");
    let step = a
        .engine
        .send_screen_share(&SpaceId::from_label("nowhere"), false, 1_000)
        .expect("no error");
    assert!(step.outbound().is_empty() && step.events.is_empty());
}

/// Counts the `StatusChanged` events in `step`.
fn status_changes(step: &EngineStep) -> usize {
    count(step, |e| matches!(e, EngineEvent::StatusChanged { .. }))
}

/// Presence-status milestone: an inbound [`MemberState`] surfaces a FLIP-ONLY
/// [`EngineEvent::StatusChanged`]. A first beat is a change (newly seen); a repeat
/// IDENTICAL beat emits nothing; a beat with a different `(state, custom)` emits once
/// more. Each beat is a FRESH MLS app frame (a distinct ratchet generation).
#[test]
fn inbound_status_change_is_flip_only() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // 1. First status (Away + custom): a change — exactly one event, naming A.
    let away = a
        .engine
        .seal_signal_for_test(
            &ch,
            &Signal::State(MemberState {
                availability: PresenceState::Away,
                custom: "brb".to_string(),
                ..state_at(5_000)
            }),
        )
        .expect("mint away beat");
    let got = deliver_all(&one(away), &mut b, &a.id, 5_000);
    assert_eq!(status_changes(&got), 1, "a first status is a change");
    assert!(
        got.events.iter().any(|e| matches!(
            e,
            EngineEvent::StatusChanged { space, identity, state, custom }
                if space == &ch && identity == &a.id
                    && *state == PresenceState::Away && custom == "brb"
        )),
        "the event names the member, state, and custom message"
    );

    // 2. An IDENTICAL repeat beat (newer stamp): no change, so nothing is emitted.
    let same = a
        .engine
        .seal_signal_for_test(
            &ch,
            &Signal::State(MemberState {
                availability: PresenceState::Away,
                custom: "brb".to_string(),
                ..state_at(6_000)
            }),
        )
        .expect("mint identical beat");
    let got = deliver_all(&one(same), &mut b, &a.id, 6_000);
    assert_eq!(
        status_changes(&got),
        0,
        "a repeat identical status re-emits nothing (flip-only)"
    );

    // 3. A different state (Dnd, custom cleared): one more change event.
    let dnd = a
        .engine
        .seal_signal_for_test(
            &ch,
            &Signal::State(MemberState {
                availability: PresenceState::Dnd,
                custom: String::new(),
                ..state_at(7_000)
            }),
        )
        .expect("mint dnd beat");
    let got = deliver_all(&one(dnd), &mut b, &a.id, 7_000);
    assert_eq!(
        status_changes(&got),
        1,
        "a changed status emits exactly once"
    );
    assert!(
        got.events.iter().any(|e| matches!(
            e,
            EngineEvent::StatusChanged { state, custom, .. }
                if *state == PresenceState::Dnd && custom.is_empty()
        )),
        "the event carries the new state and cleared custom"
    );
}

/// `set_status` validates the custom message length: an over-cap custom is rejected
/// with [`EngineError::Status`] and changes nothing.
#[test]
fn set_status_rejects_over_cap_custom() {
    let ch = space();
    let mut a = node("alice");
    a.engine.create_space(&ch, "test").expect("create");
    let too_long = "x".repeat(STATUS_CUSTOM_MAX_SCALARS + 1);
    assert!(
        matches!(
            a.engine.set_status(PresenceState::Away, &too_long),
            Err(EngineError::Status(_))
        ),
        "an over-cap custom status is rejected"
    );
    // An in-cap custom is accepted and rides the next beat.
    a.engine
        .set_status(PresenceState::Away, "brb")
        .expect("in-cap status accepted");
    let step = a.engine.send_member_state(&ch, true, 5_000).expect("beat");
    assert!(!step.outbound().is_empty(), "the beat goes out");
}

/// The manual status is ephemeral like presence — NEVER appended to the message log
/// and NEVER observed by the store-and-forward relay, so a peer catching up later
/// never receives a stale status advertisement.
#[test]
fn status_beat_is_not_logged_or_relayed() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut carol = node("carol");
    found_and_add(&mut a, &mut b, &ch, 1_000); // A, B at epoch 1

    // Add C as a member that can later catch up; all three end at epoch 2.
    let kp_c = first_key_package(&carol.engine.publish_key_package(&ch).expect("kp c"));
    let add_c = a.engine.add_member(&ch, &kp_c, 2_000).expect("add c");
    deliver_all(&add_c, &mut b, &a.id, 2_000);
    b.engine.tick(3_000).expect("settle b"); // passive: apply the buffered commit
    let finalized = a.engine.tick(4_000).expect("tick");
    let welcome = first_welcome(&finalized);
    carol
        .engine
        .join_from_welcome(&ch, &welcome, 4_000)
        .expect("carol joins");

    // A broadcasts a status; B applies it live.
    a.engine
        .set_status(PresenceState::Dnd, "busy")
        .expect("status");
    let status = a.engine.send_member_state(&ch, true, 5_000).expect("beat");
    deliver_all(&status, &mut b, &a.id, 5_000);

    // C catches up: it must NOT receive any StatusChanged (status is never buffered).
    let request = carol.engine.request_catch_up(&ch).expect("catch-up req");
    let batch = deliver_all(&request, &mut b, &carol.id, 9_000);
    let replayed = deliver_all(&batch, &mut carol, &b.id, 9_000);
    assert_eq!(
        status_changes(&replayed),
        0,
        "a stale status is never replayed to a catching-up peer"
    );
    // And A's own log holds no status row (it was never logged).
    assert!(
        a.engine
            .history(&ch)
            .expect("history")
            .iter()
            .all(|m| !matches!(m.content, Content::Unknown { .. })),
        "status is not logged as chat"
    );
}

/// Compat-M3 (#93): a [`MemberState`] is ephemeral exactly like presence — NEVER
/// appended to the message log and NEVER observed by the store-and-forward relay, so a
/// peer catching up later never receives a stale version advertisement.
#[test]
fn version_beat_is_not_logged_or_relayed() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut carol = node("carol");
    found_and_add(&mut a, &mut b, &ch, 1_000); // A, B at epoch 1

    // Add C as a member that can later catch up; all three end at epoch 2.
    let kp_c = first_key_package(&carol.engine.publish_key_package(&ch).expect("kp c"));
    let add_c = a.engine.add_member(&ch, &kp_c, 2_000).expect("add c");
    deliver_all(&add_c, &mut b, &a.id, 2_000);
    b.engine.tick(3_000).expect("settle b"); // passive: apply the buffered commit
    let finalized = a.engine.tick(4_000).expect("tick");
    let welcome = first_welcome(&finalized);
    carol
        .engine
        .join_from_welcome(&ch, &welcome, 4_000)
        .expect("c joins");

    let before = b.engine.history(&ch).expect("history").len();

    // A advertises a NEWER version; B receives it live (C is "offline" and misses it).
    let beat = a
        .engine
        .seal_signal_for_test(
            &ch,
            &Signal::State(MemberState {
                protocol: PROTOCOL_VERSION + 1,
                ..state_at(0)
            }),
        )
        .expect("mint version beat");
    let got = deliver_all(&one(beat), &mut b, &a.id, 5_000);
    assert_eq!(
        version_warnings(&got),
        1,
        "the live receiver did surface the warning"
    );
    // NOT logged: B's durable history is unchanged (a version beat is never stored).
    assert_eq!(
        b.engine.history(&ch).expect("history").len(),
        before,
        "a version beat is never appended to the message log"
    );

    // NOT relay-observed: C returns and catches up from B but receives NOTHING for the
    // beat — no warning, and its log stays empty (the beat was never buffered).
    let request = carol
        .engine
        .request_catch_up(&ch)
        .expect("catch-up request");
    let batch = deliver_all(&request, &mut b, &carol.id, 9_000);
    let replayed = deliver_all(&batch, &mut carol, &b.id, 9_000);
    assert_eq!(
        version_warnings(&replayed),
        0,
        "a stale version beat is never replayed to a catching-up peer"
    );
    assert!(
        carol.engine.history(&ch).expect("history").is_empty(),
        "no version beat reached the catching-up peer's log"
    );
}

/// A reaction ([`Content::Reaction`]) rides the SAME rail as chat: A's reaction `send_op`
/// carries its target/emoji/op to B with the MLS-verified author, and a frame whose
/// self-declared author != MLS sender is dropped (the sender binding is
/// content-agnostic — a reaction is just another chat payload, never interpreted by
/// the engine).
#[test]
fn reaction_propagates_and_claimed_author_is_ignored() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A reacts 👍 to some target message id (the app supplies the real target; the
    // engine never inspects it — it logs/relays the reaction like any chat message).
    let target = MessageId([42u8; 32]);
    let sent = a
        .engine
        .send_op(
            &ch,
            Content::Reaction(Reaction {
                target: target.clone(),
                emoji: EmojiRef::Unicode("👍".to_string()),
                op: ReactionOp::Add,
            }),
            None,
            5_000,
        )
        .expect("send reaction");

    // B receives it: identical target / emoji / op, MLS-verified author.
    let got = deliver_all(&sent, &mut b, &a.id, 5_000);
    let received = got
        .events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(m),
            _ => None,
        })
        .expect("delivered");
    assert_eq!(received.author, a.id);
    assert!(matches!(
        &received.content,
        Content::Reaction(r)
            if r.target == target
                && r.emoji == EmojiRef::Unicode("👍".to_string())
                && r.op == ReactionOp::Add
    ));

    // Claimed author: A crafts a Reaction claiming to be authored by B. It lands as
    // A's, so a peer cannot forge someone else's reaction.
    let forged = Message {
        id: MessageId([0u8; 32]),
        space: ch.clone(),
        author: b.id.clone(),
        time: harmony_core_types::SendTime {
            logical: 99,
            wall_clock_ms: 6_000,
        },
        content: Content::Reaction(Reaction {
            target: target.clone(),
            emoji: EmojiRef::Unicode("🎉".to_string()),
            op: ReactionOp::Add,
        }),
        lifetime_ms: None,
    };
    let frame = a
        .engine
        .encrypt_payload_for_test(&ch, &AppPayload::Chat(forged))
        .expect("encrypt forged reaction");
    deliver_all(&one(frame), &mut b, &a.id, 6_000);
    let history = b.engine.history(&ch).expect("history");
    assert_eq!(history.len(), 2);
    assert!(
        history.iter().all(|m| m.author == a.id),
        "nothing is attributed to bob"
    );
}

// === 2. Conflict convergence ===

#[test]
fn concurrent_commits_converge_and_still_message() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // Both self-update in the SAME epoch — a concurrent collision.
    let a_commit = a.engine.self_update(&ch, 5_000).expect("a self-update");
    let b_commit = b.engine.self_update(&ch, 5_000).expect("b self-update");
    assert!(a.engine.has_pending_commit(&ch));
    assert!(b.engine.has_pending_commit(&ch));

    // Shuttle each other's commit; each engine resolves the epoch on receipt.
    let a_out = deliver_all(&b_commit, &mut a, &b.id, 5_100);
    let b_out = deliver_all(&a_commit, &mut b, &a.id, 5_100);

    // The coordinator-free tie-break makes exactly one win and one lose.
    assert_eq!(
        count(&a_out, is_finalized) + count(&b_out, is_finalized),
        1,
        "exactly one peer's commit wins"
    );
    assert_eq!(
        count(&a_out, is_rejected) + count(&b_out, is_rejected),
        1,
        "exactly one peer's commit loses"
    );

    // Both converged to the same new epoch with nothing left pending.
    assert!(!a.engine.has_pending_commit(&ch));
    assert!(!b.engine.has_pending_commit(&ch));
    assert_eq!(a.engine.epoch(&ch), b.engine.epoch(&ch));
    assert_eq!(a.engine.epoch(&ch), Some(2));

    // Engine-level proof on top of the resolver: they STILL message afterwards.
    let sent = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("after convergence")),
            None,
            6_000,
        )
        .expect("send");
    let got = deliver_all(&sent, &mut b, &a.id, 6_000);
    assert_eq!(received(&got), Some((&a.id, "after convergence")));
}

// === 3. Settle-window finalization ===

#[test]
fn pending_commit_finalizes_only_after_the_settle_window() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // Issue an uncontested self-update at t=10_000 (settle window is 1_000 ms).
    a.engine.self_update(&ch, 10_000).expect("self-update");
    assert!(a.engine.has_pending_commit(&ch));

    // Tick BEFORE the window elapses: still pending, nothing finalized.
    let early = a.engine.tick(10_500).expect("early tick");
    assert_eq!(count(&early, is_finalized), 0);
    assert!(a.engine.has_pending_commit(&ch));
    assert_eq!(a.engine.epoch(&ch), Some(1));

    // Tick AFTER the window: finalized + merged.
    let late = a.engine.tick(11_000).expect("late tick");
    assert_eq!(count(&late, is_finalized), 1);
    assert!(!a.engine.has_pending_commit(&ch));
    assert_eq!(a.engine.epoch(&ch), Some(2));
}

// === 4. Loser re-originates (engine never auto-retries) ===

#[test]
fn loser_re_originates_its_membership_intent() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    // Adding a newcomer with no invite needs the admit-members permission (every
    // member checks it on the commit), so the owner gives it to everyone first.
    let everyone = harmony_core_types::Permissions(
        harmony_core_types::Permissions::DEFAULT_EVERYONE.0
            | harmony_core_types::Permissions::ADMIT_MEMBERS.0,
    );
    let grant = a
        .engine
        .edit_space_context(
            &ch,
            &harmony_core_types::ContextEdit::Roles(harmony_core_types::RolesEdit::SetEveryone {
                permissions: everyone,
            }),
            2_000,
        )
        .expect("alice lets everyone admit");
    deliver_all(&grant, &mut b, &a.id, 2_000);
    b.engine.tick(3_010).expect("b settles");
    a.engine.tick(4_000).expect("a finalizes");
    assert_eq!(a.engine.epoch(&ch), b.engine.epoch(&ch));

    // Two newcomers publish key packages.
    let mut carol = node("carol");
    let mut dave = node("dave");
    let kp_c = first_key_package(&carol.engine.publish_key_package(&ch).expect("kp c"));
    let kp_d = first_key_package(&dave.engine.publish_key_package(&ch).expect("kp d"));

    // A and B concurrently add DIFFERENT members — two competing membership
    // commits in the same epoch.
    let a_add = a.engine.add_member(&ch, &kp_c, 5_000).expect("a adds c");
    let b_add = b.engine.add_member(&ch, &kp_d, 5_000).expect("b adds d");

    // Shuttle; the BLAKE3 tie-break decides a single winner.
    let a_out = deliver_all(&b_add, &mut a, &b.id, 5_100);
    let b_out = deliver_all(&a_add, &mut b, &a.id, 5_100);

    let a_lost = count(&a_out, is_rejected) == 1;
    let b_lost = count(&b_out, is_rejected) == 1;
    assert!(a_lost ^ b_lost, "exactly one peer loses");

    // Bind to the loser and the target it was trying to add.
    let (loser, loser_out, loser_kp) = if a_lost {
        (&mut a, &a_out, kp_c.clone())
    } else {
        (&mut b, &b_out, kp_d.clone())
    };

    // The engine rolled back the COMMIT, not the INTENT: no pending commit
    // lingers (no auto-retry), and the rejected event carries the exact intent.
    assert!(!loser.engine.has_pending_commit(&ch));
    let rejected_intent = loser_out
        .events
        .iter()
        .find_map(|e| match e {
            EngineEvent::CommitRejected { intent, .. } => Some(intent.clone()),
            _ => None,
        })
        .expect("a CommitRejected event");
    assert_eq!(
        rejected_intent,
        CommitIntent::AddMember {
            key_package: loser_kp.clone()
        }
    );

    // The loser converged onto the winner's epoch (3), and its own add did NOT
    // take effect yet.
    assert_eq!(loser.engine.epoch(&ch), Some(3));

    // The HOST chooses to re-originate the intent on the new epoch; now it lands.
    loser
        .engine
        .add_member(&ch, &loser_kp, 7_000)
        .expect("re-issue add");
    let refinal = loser.engine.tick(9_000).expect("tick");
    assert_eq!(count(&refinal, is_finalized), 1);
    assert_eq!(loser.engine.epoch(&ch), Some(4));
}

// === 5. Catch-up on rejoin ===

#[test]
fn catch_up_replays_commit_then_app_frame_in_order() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut carol = node("carol");
    found_and_add(&mut a, &mut b, &ch, 1_000); // A, B at epoch 1

    // A adds C; B applies the add live; A finalizes; C joins via the welcome.
    let kp_c = first_key_package(&carol.engine.publish_key_package(&ch).expect("kp c"));
    let add_c = a.engine.add_member(&ch, &kp_c, 2_000).expect("add c");
    deliver_all(&add_c, &mut b, &a.id, 2_000); // B buffers (passive)
    b.engine.tick(3_000).expect("settle b"); // B -> epoch 2
    let finalized = a.engine.tick(4_000).expect("tick"); // A -> epoch 2
    let welcome = first_welcome(&finalized);
    carol
        .engine
        .join_from_welcome(&ch, &welcome, 4_000)
        .expect("c joins"); // C -> epoch 2
    assert_eq!(a.engine.epoch(&ch), Some(2));
    assert_eq!(b.engine.epoch(&ch), Some(2));
    assert_eq!(carol.engine.epoch(&ch), Some(2));

    // C goes offline. A self-updates (a COMMIT); B applies it; A finalizes.
    let upd = a.engine.self_update(&ch, 5_000).expect("self-update");
    deliver_all(&upd, &mut b, &a.id, 5_000); // B buffers (passive)
    b.engine.tick(6_000).expect("settle b"); // B -> epoch 3
    a.engine.tick(7_000).expect("tick"); // A -> epoch 3
    assert_eq!(a.engine.epoch(&ch), Some(3));
    assert_eq!(b.engine.epoch(&ch), Some(3));

    // A sends an app frame at epoch 3; B receives it. C misses BOTH the commit
    // and this frame.
    let sent = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("after C went away")),
            None,
            8_000,
        )
        .expect("send");
    deliver_all(&sent, &mut b, &a.id, 8_000);
    assert_eq!(carol.engine.epoch(&ch), Some(2), "C is still behind");

    // C returns and pulls catch-up from B (a buffering relay that never pruned).
    let request = carol
        .engine
        .request_catch_up(&ch)
        .expect("catch-up request");
    let batch = deliver_all(&request, &mut b, &carol.id, 9_000);
    let applied = deliver_all(&batch, &mut carol, &b.id, 9_000);

    // The replay advanced C across the missed commit BEFORE the app frame, so C
    // both reached epoch 3 and decrypted the message encrypted to it.
    assert_eq!(
        carol.engine.epoch(&ch),
        Some(3),
        "C replayed the missed commit"
    );
    assert_eq!(received(&applied), Some((&a.id, "after C went away")));
    let history = carol.engine.history(&ch).expect("history");
    assert!(history.iter().any(|m| m
        .content
        .text_and_mentions()
        .is_some_and(|(t, _)| t == "after C went away")));
}

// === 6. Restart ===

#[test]
fn restart_revives_group_state_and_keeps_decrypting() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A message before the restart, persisted into B's log.
    let sent = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("before restart")),
            None,
            5_000,
        )
        .expect("send");
    deliver_all(&sent, &mut b, &a.id, 5_000);
    assert_eq!(b.engine.history(&ch).expect("history").len(), 1);

    // "Restart" B: recover its keystore + durable store and rebuild from them
    // alone. Rebuilding is pure construction — it emits no catch-up request, so
    // a restarted member does NOT re-pull history it already has.
    let b_id = b.id.clone();
    let (keystore, store) = b.engine.into_parts();
    let mut b = Node {
        engine: Engine::new(keystore, store, config(), relay_instance()).expect("rebuild"),
        id: b_id,
    };

    // The log survived, and the space revived at the right epoch.
    assert_eq!(b.engine.history(&ch).expect("history").len(), 1);
    assert_eq!(b.engine.epoch(&ch), Some(1));

    // A sends AFTER the restart; B — reconstructed purely from disk — decrypts.
    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("after restart")), None, 6_000)
        .expect("send");
    let got = deliver_all(&sent, &mut b, &a.id, 6_000);
    assert_eq!(received(&got), Some((&a.id, "after restart")));
    assert_eq!(b.engine.history(&ch).expect("history").len(), 2);
}

/// A peer that SENT before a restart must still send decryptably AFTER it.
///
/// `send_op` advances the MLS sender ratchet (a secret-tree generation the
/// receiver consumes once and then refuses to re-accept, for forward secrecy).
/// That advance must be persisted: if only COMMITS persist group state, a restart
/// reloads the ratchet from the last commit and REWINDS it, so the next send
/// reuses an already-consumed generation. The receiver then rejects it with MLS's
/// `SecretReuseError` ("ciphertext generation out of bounds") and silently drops
/// every message from the reconnected peer — the reported disconnect/reconnect
/// "can no longer send" symptom. This is the deterministic guard for that.
#[test]
fn restart_after_send_does_not_rewind_the_sender_ratchet() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // B sends BEFORE restarting — advancing B's sender ratchet; A consumes that
    // generation. (No commit happens here, so without the fix this advance is lost.)
    let sent = b
        .engine
        .send_op(&ch, Content::Post(Post::text("b-before")), None, 5_000)
        .expect("send");
    let got = deliver_all(&sent, &mut a, &b.id, 5_000);
    assert_eq!(received(&got), Some((&b.id, "b-before")));

    // Restart B from its durable store alone.
    let b_id = b.id.clone();
    let (keystore, store) = b.engine.into_parts();
    let mut b = Node {
        engine: Engine::new(keystore, store, config(), relay_instance()).expect("rebuild"),
        id: b_id,
    };

    // B sends AGAIN. With the ratchet correctly persisted this uses a FRESH
    // generation and A decrypts it; with the rewind bug it reuses "b-before"'s
    // generation and A rejects it as undecryptable (no MessageReceived).
    let sent = b
        .engine
        .send_op(&ch, Content::Post(Post::text("b-after")), None, 6_000)
        .expect("send");
    let got = deliver_all(&sent, &mut a, &b.id, 6_000);
    assert_eq!(
        received(&got),
        Some((&b.id, "b-after")),
        "A must decrypt the reconnected peer's message (sender ratchet not rewound)"
    );
}

/// `send_op` tags its outbound frame with the message id (so the async shell can
/// report that send's outcome), and `delete_message` removes a locally-held message
/// from the log and announces it — the durable half of discarding a failed send.
#[test]
fn send_tags_origin_and_delete_message_removes_it() {
    let ch = space();
    let mut a = node("alice");
    a.engine.create_space(&ch, "test").expect("create");

    let step = a
        .engine
        .send_op(&ch, Content::Post(Post::text("to-be-deleted")), None, 1_000)
        .expect("send");
    assert_eq!(step.outbound().len(), 1, "exactly one broadcast frame");
    let id = step.outbound()[0]
        .origin
        .clone()
        .expect("a chat send tags its frame with the message id");
    assert_eq!(a.engine.history(&ch).expect("history").len(), 1);

    let deleted = a.engine.delete_message(&ch, &id).expect("delete");
    assert!(
        matches!(
            deleted.events.as_slice(),
            [EngineEvent::MessageDeleted { space, message }] if space == &ch && message == &id
        ),
        "delete announces exactly the removed message"
    );
    assert!(
        a.engine.history(&ch).expect("history").is_empty(),
        "the message is gone from the durable log"
    );

    // Deleting an already-absent id is a harmless no-op (still announces).
    let again = a
        .engine
        .delete_message(&ch, &id)
        .expect("idempotent delete");
    assert!(matches!(
        again.events.as_slice(),
        [EngineEvent::MessageDeleted { .. }]
    ));
    assert!(a.engine.history(&ch).expect("history").is_empty());
}

// === 7. Identity binding ===

#[test]
fn membership_and_authorship_are_bound_to_the_keystore_identity() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // An app frame's verified author == the sender's keystore IdentityId, in both
    // directions (the engine drops any frame whose author != MLS-authed sender).
    let from_a = a
        .engine
        .send_op(&ch, Content::Post(Post::text("from alice")), None, 5_000)
        .expect("a send");
    let at_b = deliver_all(&from_a, &mut b, &a.id, 5_000);
    assert_eq!(received(&at_b), Some((&a.id, "from alice")));

    let from_b = b
        .engine
        .send_op(&ch, Content::Post(Post::text("from bob")), None, 6_000)
        .expect("b send");
    let at_a = deliver_all(&from_b, &mut a, &b.id, 6_000);
    assert_eq!(received(&at_a), Some((&b.id, "from bob")));

    // Membership is keyed by IdentityId: A can remove B by B's IdentityId, which
    // resolves to a leaf ONLY because B's MLS credential identity == B's
    // keystore IdentityId.
    a.engine
        .remove_member(&ch, &b.id, 7_000)
        .expect("remove b by identity");
    let finalized = a.engine.tick(9_000).expect("tick");
    assert_eq!(count(&finalized, is_finalized), 1);

    // After the removal takes effect, B can no longer decrypt A's messages.
    let after = a
        .engine
        .send_op(&ch, Content::Post(Post::text("members only")), None, 10_000)
        .expect("send");
    let at_b = deliver_all(&after, &mut b, &a.id, 10_000);
    assert!(received(&at_b).is_none(), "evicted B cannot read on");
}

/// A removed member is TOLD: applying the commit that removes this device emits
/// `RemovedFromSpace` naming the remover (so the host can leave and say why),
/// instead of a `MembershipChanged` that would leave a space it can no longer use.
#[test]
fn a_removed_member_learns_it_was_removed() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let removal = a.engine.remove_member(&ch, &b.id, 7_000).expect("remove b");
    // B gets the commit live; a passive member settles it after the window.
    let mut at_b = deliver_all(&removal, &mut b, &a.id, 7_100);
    absorb(&mut at_b, b.engine.tick(60_000).expect("b settles"));
    let removed: Vec<_> = at_b
        .events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::RemovedFromSpace { space, by } => Some((space.clone(), by.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(removed, vec![(ch.clone(), Some(a.id.clone()))]);
    assert_eq!(count(&at_b, is_membership_changed), 0);
    // A member that stays is not told it was removed.
    let finalized = a.engine.tick(60_000).expect("a finalizes");
    assert!(!finalized
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::RemovedFromSpace { .. })));
    assert!(a.engine.removed_spaces().is_empty());

    // Stopped before the host left: a restart still finds the removal.
    let (keystore, store) = b.engine.into_parts();
    let b = Engine::new(keystore, store, config(), relay_instance()).expect("rebuild");
    assert_eq!(b.removed_spaces(), vec![ch]);
}

// === 8. Inviter-side duplicate-member guard (the primitive the runner uses) ===

/// The inviter dedup primitive: once B is a member, A recognizes B's key package
/// as belonging to an EXISTING member and would therefore SKIP the add — because
/// re-adding B errors (MLS's duplicate-signature-key check). This is exactly the
/// `is_member` + `key_package_identity` guard the runner branches on to tell a
/// reconnect apart from a new join (a stale/redelivered key package for someone
/// already in the group).
#[test]
fn inviter_detects_existing_member_and_re_add_errors() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");

    // Found + add B by hand so we can KEEP B's published key package and replay it
    // after B is a member (the duplicate a reconnecting peer would re-deliver).
    a.engine.create_space(&ch, "test").expect("create");
    let kp_b = first_key_package(&b.engine.publish_key_package(&ch).expect("publish kp"));
    a.engine.add_member(&ch, &kp_b, 1_000).expect("add b");
    let finalized = a.engine.tick(6_000).expect("tick");
    let welcome = first_welcome(&finalized);
    b.engine
        .join_from_welcome(&ch, &welcome, 6_000)
        .expect("b joins");
    assert_eq!(a.engine.epoch(&ch), Some(1));

    // B is now a member; a never-seen identity is not.
    assert!(
        a.engine.is_member(&ch, &b.id),
        "B is a member of the channel"
    );
    let outsider = node("carol");
    assert!(
        !a.engine.is_member(&ch, &outsider.id),
        "an outsider is not a member"
    );

    // B's key package names B's device; the runner's guard is
    // `has_device(space, key_package_device(kp).device_key)`, which fires here.
    let invitee = a.engine.key_package_device(&kp_b).expect("read device");
    assert_eq!(invitee.identity, b.id, "the key package names B's account");
    assert_eq!(invitee.device_key, b.engine.device_key());
    assert!(
        a.engine.has_device(&ch, &invitee.device_key),
        "the inbound key package is for a seated device -> skip the add"
    );

    // The WHY behind skipping: re-adding an existing member is the duplicate-key
    // error, and it leaves no pending commit and does not advance the epoch.
    let err = a
        .engine
        .add_member(&ch, &kp_b, 7_000)
        .expect_err("re-adding an existing member must error");
    assert!(
        matches!(err, EngineError::Crypto(_)),
        "duplicate add surfaces a crypto error, got {err:?}"
    );
    assert!(!a.engine.has_pending_commit(&ch));
    assert_eq!(a.engine.epoch(&ch), Some(1));
}

// === Additive accessors used by the runner/UI (milestone: app) ===

/// `active_spaces` lists exactly the spaces we hold an active membership for
/// (the set `Engine::new` revives on restart), and `set_ttl_ms` plumbs through to
/// the relay without disturbing membership. Pure, no network.
#[test]
fn active_spaces_lists_members_and_set_ttl_is_accepted() {
    let mut a = node("alice");
    assert!(a.engine.active_spaces().is_empty());

    let ch = space();
    a.engine.create_space(&ch, "test").expect("create");
    assert_eq!(a.engine.active_spaces(), vec![ch.clone()]);

    let other = SpaceId::from_label("random");
    a.engine.create_space(&other, "test").expect("create other");
    let mut got = a.engine.active_spaces();
    got.sort_by_key(|x| x.0);
    assert_eq!(got, vec![ch.clone(), other]);

    // Runtime TTL change is accepted and does not drop our memberships.
    a.engine.set_ttl_ms(1_000);
    a.engine.set_ttl_ms(7 * 24 * 60 * 60 * 1_000);
    assert_eq!(a.engine.active_spaces().len(), 2);
    assert!(a.engine.epoch(&ch).is_some());
}

// === 9. Epoch-divergence recovery (behind-detection -> catch-up) ===

/// True for the warnings the OLD code mislabeled a "behind" frame with: a frame
/// whose cleartext epoch is AHEAD of ours is NOT stale/wrong-epoch/undecryptable.
fn is_stale_or_undecryptable_warning(e: &EngineEvent) -> bool {
    matches!(e, EngineEvent::Warning(w)
        if w.contains("stale") || w.contains("wrong-epoch") || w.contains("undecryptable"))
}

/// The exact field setup. A,B reach epoch 1; B sends at epoch 1 (so it is a
/// CURRENT originator on A's relay — its ack mark is up to date). Then A adds C and
/// finalizes to epoch 2, but the add-commit is NEVER delivered to B (the single
/// dropped frame), so B is stranded at epoch 1. C joins. Returns A's app message
/// sent AT epoch 2 (not yet delivered to B) — the frame whose cleartext epoch will
/// reveal to B that it is behind.
fn strand_b_behind_at_epoch1(
    a: &mut Node,
    b: &mut Node,
    carol: &mut Node,
    ch: &SpaceId,
) -> EngineStep {
    found_and_add(a, b, ch, 1_000); // A, B at epoch 1.

    // B participates at epoch 1 (several frames), so A buffers B as a current
    // originator — exactly the field condition that kept the missed commit retained.
    for (i, t) in [(1, 7_000), (2, 7_100), (3, 7_200)] {
        let m = b
            .engine
            .send_op(ch, Content::Post(Post::text(format!("b-msg-{i}"))), None, t)
            .expect("b send at epoch 1");
        deliver_all(&m, a, &b.id, t);
    }
    assert_eq!(a.engine.epoch(ch), Some(1));
    assert_eq!(b.engine.epoch(ch), Some(1));

    // A adds C and finalizes to epoch 2. The add-commit IS broadcast (returned by
    // add_member) but we deliberately drop it to B (never deliver), so B never
    // advances. C joins from the released welcome.
    let kp_c = first_key_package(&carol.engine.publish_key_package(ch).expect("kp c"));
    a.engine.add_member(ch, &kp_c, 8_000).expect("a adds c"); // commit dropped to B
    let finalized = a.engine.tick(9_500).expect("tick finalize");
    let welcome = first_welcome(&finalized);
    carol
        .engine
        .join_from_welcome(ch, &welcome, 9_500)
        .expect("c joins");
    assert_eq!(a.engine.epoch(ch), Some(2));
    assert_eq!(carol.engine.epoch(ch), Some(2));
    assert_eq!(
        b.engine.epoch(ch),
        Some(1),
        "B missed the add-commit and is stranded at epoch 1"
    );

    // A speaks at epoch 2; this is the frame whose cleartext epoch (2) tells B it
    // is behind. Buffered by A's relay (seq advances), not yet delivered to B.
    a.engine
        .send_op(
            ch,
            Content::Post(Post::text("after C joined")),
            None,
            10_000,
        )
        .expect("a send at epoch 2")
}

/// TEST 1 (THE FIELD FAILURE): a member that missed a commit detects it is BEHIND
/// from the cleartext epoch, pulls catch-up, applies the missed commit, reaches the
/// current epoch, decrypts the message it could not read, and can SEND again.
#[test]
fn behind_peer_detects_missed_commit_and_recovers() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut carol = node("carol");
    let sent = strand_b_behind_at_epoch1(&mut a, &mut b, &mut carol, &ch);

    // Live-deliver A's epoch-2 frame to B (still at epoch 1). B must DETECT behind
    // (cleartext epoch 2 > local 1) — NOT mislabel it stale/wrong-epoch/undecryptable
    // — and not apply it.
    let at_b = deliver_all(&sent, &mut b, &a.id, 10_000);
    let target = at_b.events.iter().find_map(|e| match e {
        EngineEvent::BehindDetected {
            space,
            target_epoch,
        } if space == &ch => Some(*target_epoch),
        _ => None,
    });
    assert_eq!(target, Some(2), "B detects it is behind, target epoch 2");
    assert!(
        !at_b.events.iter().any(is_stale_or_undecryptable_warning),
        "the behind frame must NOT be mislabeled stale/wrong-epoch/undecryptable"
    );
    assert_eq!(
        b.engine.epoch(&ch),
        Some(1),
        "the behind frame was not applied (it is not at our epoch)"
    );

    // A prunes (a tick) BEFORE B pulls. The missed add-commit must SURVIVE: B has
    // not acked past it, and roster-keyed retention holds commits for every member.
    // (B was a current originator, so even the pre-fix GC retained it — this is the
    // priority note's point that Part 1 is THE fix; we assert recovery succeeds.)
    a.engine.tick(11_000).expect("a prune tick");

    // The host reacts to BehindDetected by pulling catch-up. In the runner this is
    // routed over the reliable DIRECT space; here the harness shuttles it. The
    // batch replays the missed add-commit BEFORE the app frame encrypted to epoch 2.
    let request = b.engine.request_catch_up(&ch).expect("catch-up request");
    let batch = deliver_all(&request, &mut a, &b.id, 11_500);
    let applied = deliver_all(&batch, &mut b, &a.id, 11_500);

    // B advanced across the missed commit to epoch 2 and decrypted A's message.
    assert_eq!(
        b.engine.epoch(&ch),
        Some(2),
        "B caught up across the missed commit (it was NOT pruned)"
    );
    assert_eq!(received(&applied), Some((&a.id, "after C joined")));
    assert!(b.engine.history(&ch).expect("history").iter().any(|m| m
        .content
        .text_and_mentions()
        .is_some_and(|(t, _)| t == "after C joined")));

    // The field symptom was 'lost the ability to send'. B can SEND again now, and A
    // (at the same epoch) receives it.
    let reply = b
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("b can speak again")),
            None,
            12_000,
        )
        .expect("b send after recovery");
    let at_a = deliver_all(&reply, &mut a, &b.id, 12_000);
    assert_eq!(received(&at_a), Some((&b.id, "b can speak again")));
}

/// TEST 3 (STALE STILL IGNORED): a past-epoch commit (cleartext epoch < local) is
/// ignored quietly — NOT flagged behind, and it triggers NO catch-up (no loop, no
/// regression of the existing stale-drop behavior).
#[test]
fn past_epoch_commit_is_ignored_without_catch_up() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // epoch 1

    // A self-updates at epoch 1 and broadcasts the commit; B applies it live -> 2;
    // A finalizes -> 2. Both are now at epoch 2.
    let upd = a.engine.self_update(&ch, 5_000).expect("a self-update");
    deliver_all(&upd, &mut b, &a.id, 5_000); // B buffers (passive)
    b.engine.tick(6_000).expect("settle b"); // B -> epoch 2
    a.engine.tick(7_000).expect("a finalize"); // A -> epoch 2
    assert_eq!(a.engine.epoch(&ch), Some(2));
    assert_eq!(b.engine.epoch(&ch), Some(2));

    // Re-deliver the SAME (epoch-1-framed) commit to B, now at epoch 2: a genuinely
    // STALE, past-epoch commit (meta.epoch 1 < local 2 -> NOT buffered, classified stale).
    let stale = deliver_all(&upd, &mut b, &a.id, 8_000);
    assert!(
        !stale
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::BehindDetected { .. })),
        "a past-epoch commit must NOT be flagged behind"
    );
    assert!(
        stale.outbound().is_empty(),
        "a stale commit must trigger NO catch-up request (no loop)"
    );
    assert_eq!(
        count(&stale, |e| matches!(
            e,
            EngineEvent::MembershipChanged { .. }
        )),
        0,
        "the stale commit changes nothing"
    );
    assert_eq!(
        b.engine.epoch(&ch),
        Some(2),
        "epoch is unchanged by the stale commit"
    );
}

/// TEST 4 (RESTART AFTER RECOVERY): a peer that recovered to the current epoch via
/// catch-up persisted that recovery, so a restart (Engine::new over the same store)
/// comes back at the recovered epoch — it does NOT re-strand.
#[test]
fn recovered_epoch_survives_restart() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut carol = node("carol");
    let sent = strand_b_behind_at_epoch1(&mut a, &mut b, &mut carol, &ch);

    // B detects behind and recovers to epoch 2 via catch-up (as in test 1).
    deliver_all(&sent, &mut b, &a.id, 10_000);
    a.engine.tick(11_000).expect("a prune");
    let request = b.engine.request_catch_up(&ch).expect("catch-up request");
    let batch = deliver_all(&request, &mut a, &b.id, 11_500);
    deliver_all(&batch, &mut b, &a.id, 11_500);
    assert_eq!(b.engine.epoch(&ch), Some(2), "B recovered to epoch 2");

    // Restart B from its persisted store alone. The recovered epoch was saved as the
    // missed commit was applied, so B revives at epoch 2 — not re-stranded at 1.
    let b_id = b.id.clone();
    let (keystore, store) = b.engine.into_parts();
    let mut b = Node {
        engine: Engine::new(keystore, store, config(), relay_instance()).expect("rebuild"),
        id: b_id,
    };
    assert_eq!(
        b.engine.epoch(&ch),
        Some(2),
        "the recovered epoch persisted across restart"
    );

    // And B — rebuilt purely from disk — still decrypts A's epoch-2 traffic.
    let after = a
        .engine
        .send_op(&ch, Content::Post(Post::text("post-restart")), None, 13_000)
        .expect("a send");
    let got = deliver_all(&after, &mut b, &a.id, 13_000);
    assert_eq!(received(&got), Some((&a.id, "post-restart")));
}

// === PROFILE PROPAGATION (the signed-record rail) ===
//
// These exercise the same sans-io harness: an announce is an ordinary
// `Outbound` app frame, so `deliver_all` shuttles it into a peer's
// `handle_inbound`, which decodes `AppPayload::Profile` and emits `ProfileUpdated`.

/// 1. PROPAGATION: A sets a profile; B (same space) receives `ProfileUpdated`
///    with A's name/colour and B's cached view of A is updated.
#[test]
fn profile_propagates_to_a_peer_in_the_space() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A sets a profile: a local self-`ProfileUpdated` plus an announce outbound.
    let set = a
        .engine
        .set_profile("alice", "#ff8800", "say hi", None, 5_000)
        .expect("set profile");
    assert_eq!(
        profile_update_for(&set, &a.id),
        Some(("alice", "#ff8800", "say hi")),
        "A's own view updates immediately"
    );
    assert_eq!(
        a.engine.own_profile().map(|p| p.display_name),
        Some("alice".to_string())
    );

    // B receives the announce and learns A.
    let got = deliver_all(&set, &mut b, &a.id, 5_000);
    assert_eq!(
        profile_update_for(&got, &a.id),
        Some(("alice", "#ff8800", "say hi"))
    );
    let b_view = b.engine.profile(&a.id).expect("B knows A now");
    assert_eq!(b_view.display_name, "alice");
    assert_eq!(b_view.color, "#ff8800");
    assert_eq!(b_view.status, "say hi");
}

/// 2. LATE JOINER LEARNS EVERYONE: A,B set profiles; C joins; C learns A's and
///    B's profiles (announce-on-new-member), and A,B learn C's (announce-on-join).
#[test]
fn late_joiner_learns_everyone_and_is_learned() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // A,B at epoch 1

    // A and B each set a profile and exchange them so they already know each other.
    let a_set = a
        .engine
        .set_profile("alice", "#aa0000", "", None, 5_000)
        .expect("a");
    let b_set = b
        .engine
        .set_profile("bob", "#00bb00", "", None, 5_000)
        .expect("b");
    deliver_all(&a_set, &mut b, &a.id, 5_000);
    deliver_all(&b_set, &mut a, &b.id, 5_000);
    assert_eq!(b.engine.profile(&a.id).unwrap().display_name, "alice");
    assert_eq!(a.engine.profile(&b.id).unwrap().display_name, "bob");

    // C joins. C sets its profile BEFORE joining so its announce-on-join carries it.
    let mut carol = node("carol");
    carol
        .engine
        .set_profile("carol", "#0000cc", "new here", None, 6_000)
        .expect("c set");

    let kp_c = first_key_package(&carol.engine.publish_key_package(&ch).expect("kp c"));
    let a_add = a.engine.add_member(&ch, &kp_c, 6_000).expect("a adds c");

    // B is PASSIVE: it BUFFERS the live add commit, then applies it on the next tick
    // past the passive settle window — at which point the roster grows to include C
    // and B re-announces. The re-announce therefore rides the TICK step, not the
    // deliver step (HIGH-1).
    deliver_all(&a_add, &mut b, &a.id, 6_000); // B buffers the add
    let b_reannounce = b.engine.tick(7_000).expect("settle b"); // B -> epoch 2, re-announces

    // A finalizes the add -> releases C's welcome AND re-announces to the new roster.
    let a_final = a.engine.tick(8_000).expect("a finalize"); // A -> epoch 2
    let welcome = first_welcome(&a_final);

    // C joins from the welcome -> announce-on-join produces C's own profile frame.
    let c_join = carol
        .engine
        .join_from_welcome(&ch, &welcome, 8_000)
        .expect("c joins");
    assert_eq!(carol.engine.epoch(&ch), Some(2));

    // Deliver A's and B's re-announces to C: C learns both existing members.
    let c_learns_a = deliver_all(&a_final, &mut carol, &a.id, 8_000);
    let c_learns_b = deliver_all(&b_reannounce, &mut carol, &b.id, 8_000);
    assert_eq!(
        profile_update_for(&c_learns_a, &a.id).map(|p| p.0),
        Some("alice"),
        "C learns A via announce-on-new-member"
    );
    assert_eq!(
        profile_update_for(&c_learns_b, &b.id).map(|p| p.0),
        Some("bob"),
        "C learns B via announce-on-new-member"
    );
    assert_eq!(carol.engine.profile(&a.id).unwrap().display_name, "alice");
    assert_eq!(carol.engine.profile(&b.id).unwrap().display_name, "bob");

    // Deliver C's announce-on-join to A and B: they learn C.
    let a_learns_c = deliver_all(&c_join, &mut a, &carol.id, 8_000);
    let b_learns_c = deliver_all(&c_join, &mut b, &carol.id, 8_000);
    assert_eq!(
        profile_update_for(&a_learns_c, &carol.id),
        Some(("carol", "#0000cc", "new here"))
    );
    assert_eq!(
        profile_update_for(&b_learns_c, &carol.id).map(|p| p.0),
        Some("carol")
    );
    assert_eq!(a.engine.profile(&carol.id).unwrap().display_name, "carol");
    assert_eq!(b.engine.profile(&carol.id).unwrap().display_name, "carol");
}

/// 2b. A LATE JOINER WHO MISSED A RE-ANNOUNCE LIVE pulls it from ANOTHER member's
///     catch-up. Found in the multi-instance GUI test: members re-announce when
///     they see the add commit, before the newcomer is on the topic, and a member
///     relayed only its OWN announces, so a newcomer whose catch-up went to the
///     admitter never learned the other members' names. A received profile or
///     account frame is now relay-buffered like a chat message.
#[test]
fn late_joiner_pulls_a_missed_reannounce_from_another_members_catch_up() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    let b_set = b
        .engine
        .set_profile("bob", "#00bb00", "", None, 5_000)
        .expect("b");
    deliver_all(&b_set, &mut a, &b.id, 5_000);

    let mut carol = node("carol");
    let kp_c = first_key_package(&carol.engine.publish_key_package(&ch).expect("kp c"));
    let a_add = a.engine.add_member(&ch, &kp_c, 6_000).expect("a adds c");
    deliver_all(&a_add, &mut b, &a.id, 6_000);
    let b_reannounce = b.engine.tick(7_000).expect("settle b"); // B re-announces
    let a_final = a.engine.tick(8_000).expect("a finalize");
    // A receives B's re-announce live; carol is not on the topic yet and misses it.
    deliver_all(&b_reannounce, &mut a, &b.id, 8_000);
    let welcome = first_welcome(&a_final);
    carol
        .engine
        .join_from_welcome(&ch, &welcome, 8_000)
        .expect("c joins");

    // Carol catches up from A only, and still learns B.
    let request = carol.engine.request_catch_up(&ch).expect("catch-up req");
    let batch = deliver_all(&request, &mut a, &carol.id, 9_000);
    let replayed = deliver_all(&batch, &mut carol, &a.id, 9_000);
    assert_eq!(
        profile_update_for(&replayed, &b.id).map(|p| p.0),
        Some("bob"),
        "A relays the profile frame it received from B"
    );
}

/// 3. LAST-WRITER-WINS: A announces version 2, then a reordered stale version 1
///    arrives -> the v1 is ignored; the newest wins.
#[test]
fn newer_profile_wins_and_reordered_stale_is_ignored() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A's first and second profile announcements (versions 1 then 2).
    let v1 = a
        .engine
        .set_profile("alice-v1", "#111111", "", None, 5_000)
        .expect("v1");
    let v2 = a
        .engine
        .set_profile("alice-v2", "#222222", "", None, 6_000)
        .expect("v2");

    // The newer announcement arrives first and is accepted.
    let got2 = deliver_all(&v2, &mut b, &a.id, 6_000);
    assert_eq!(
        profile_update_for(&got2, &a.id).map(|p| p.0),
        Some("alice-v2")
    );
    assert_eq!(b.engine.profile(&a.id).unwrap().display_name, "alice-v2");

    // The reordered, stale v1 arrives later: ignored, no event, view unchanged.
    let got1 = deliver_all(&v1, &mut b, &a.id, 7_000);
    assert!(
        !any_profile_update(&got1),
        "a stale (lower-version) profile produces no ProfileUpdated"
    );
    assert_eq!(
        b.engine.profile(&a.id).unwrap().display_name,
        "alice-v2",
        "the newest version still wins after the stale arrival"
    );
}

/// 4. FORGERY REJECTED: a Profile frame whose `identity` != MLS sender, OR whose
///    signature is invalid, is dropped — no cache update, a typed `Dropped` event.
#[test]
fn forged_profiles_are_dropped() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // (a) Identity mismatch: A sends a profile claiming to be B's. The signature is
    // irrelevant here — the identity != sender check drops it first.
    let impersonation = ProfileRecord {
        identity: b.id.clone(),
        device_key: a.engine.device_key(),
        version: 9,
        display_name: "not-really-bob".to_string(),
        color: "#123456".to_string(),
        status: String::new(),
        updated_ms: 5_000,
        avatar: None,
        signature: Vec::new(),
    };
    let frame = a
        .engine
        .encrypt_payload_for_test(&ch, &AppPayload::Profile(impersonation))
        .expect("encrypt forged profile");
    let out = deliver_all(&one(frame), &mut b, &a.id, 5_000);
    assert!(
        !any_profile_update(&out),
        "an impersonating profile produces no ProfileUpdated"
    );
    assert!(out.events.iter().any(is_dropped), "it is dropped, typed");
    assert!(
        b.engine.profile(&b.id).is_none() && b.engine.profile(&a.id).is_none(),
        "no cache entry was created by the forgery"
    );

    // (b) Bad signature: A sends a profile FOR ITSELF (identity == sender) but with
    // a bogus signature. It passes the identity check, then fails verification.
    let bad_sig = ProfileRecord {
        identity: a.id.clone(),
        device_key: a.engine.device_key(),
        version: 1,
        display_name: "alice".to_string(),
        color: "#abcdef".to_string(),
        status: String::new(),
        updated_ms: 5_000,
        avatar: None,
        signature: vec![7u8; harmony_core_types::SIGNATURE_LEN], // not a valid signature over the record
    };
    let frame = a
        .engine
        .encrypt_payload_for_test(&ch, &AppPayload::Profile(bad_sig))
        .expect("encrypt bad-sig profile");
    let out = deliver_all(&one(frame), &mut b, &a.id, 5_000);
    assert!(
        !any_profile_update(&out),
        "a bad-signature profile produces no ProfileUpdated"
    );
    assert!(out.events.iter().any(is_dropped), "it is dropped, typed");
    assert!(
        b.engine.profile(&a.id).is_none(),
        "the bad-signature profile was not cached"
    );

    // Sanity: a LEGITIMATE profile from A (after the forgeries) is still accepted.
    let good = a
        .engine
        .set_profile("alice", "#00ff00", "", None, 6_000)
        .expect("good");
    let out = deliver_all(&good, &mut b, &a.id, 6_000);
    assert_eq!(profile_update_for(&out, &a.id).map(|p| p.0), Some("alice"));
    assert_eq!(b.engine.profile(&a.id).unwrap().display_name, "alice");
}

/// 5. PERSISTENCE: profiles (both ours and a learned peer's) survive an
///    `Engine::new` restart — known names still render with no re-announce.
#[test]
fn profiles_survive_restart() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // B sets its own profile; A announces and B caches A's profile.
    b.engine
        .set_profile("bob", "#00bb00", "brb", None, 5_000)
        .expect("b set");
    let a_set = a
        .engine
        .set_profile("alice", "#aa0000", "", None, 5_000)
        .expect("a set");
    deliver_all(&a_set, &mut b, &a.id, 5_000);
    assert_eq!(b.engine.profile(&a.id).unwrap().display_name, "alice");
    assert_eq!(b.engine.own_profile().unwrap().display_name, "bob");

    // "Restart" B from its persisted store + keystore alone.
    let b_id = b.id.clone();
    let (keystore, store) = b.engine.into_parts();
    let b = Node {
        engine: Engine::new(keystore, store, config(), relay_instance()).expect("rebuild"),
        id: b_id,
    };

    // Both the learned (A) and the own (B) profile survived — no re-announce needed
    // to still render known names.
    assert_eq!(
        b.engine.profile(&a.id).map(|p| p.display_name),
        Some("alice".to_string()),
        "a learned peer's profile persists across restart"
    );
    let own = b.engine.own_profile().expect("own profile persists");
    assert_eq!(own.display_name, "bob");
    assert_eq!(own.status, "brb");
}

// === Milestone 1A: out-of-space profile pull + avatar fetch ===

/// Encode a record signed by `node`'s keystore into the opaque bytes the runner
/// would pull over the profile ALPN.
fn pulled_record(node: &Node, name: &str, version: u64, avatar: Option<AvatarRef>) -> Vec<u8> {
    let record = node
        .engine
        .keystore()
        .sign_profile(name, "#112233", "hi", avatar, version, 1_000)
        .expect("sign profile");
    node.engine
        .encode_profile_answer(record)
        .expect("encode answer")
}

fn fetch_avatar_effect(step: &EngineStep) -> Option<AvatarRef> {
    step.profile_io().iter().find_map(|e| match e {
        ProfileEffect::FetchAvatar { avatar, .. } => Some(*avatar),
        _ => None,
    })
}

fn is_profile_update_for(step: &EngineStep, id: &IdentityId) -> bool {
    step.events
        .iter()
        .any(|e| matches!(e, EngineEvent::ProfileUpdated { identity, .. } if identity == id))
}

/// Acceptance #4 (pull path): a pulled record is accepted only when strictly
/// newer; equal/older are ignored. And its avatar (unknown locally) triggers a
/// FetchAvatar to the SAME provider.
#[test]
fn pulled_profile_is_lww_and_triggers_avatar_fetch() {
    let alice = node("alice");
    let mut bob = node("bob");
    let avatar = AvatarRef {
        hash: [1u8; 32],
        size: 100,
        mime: AvatarMime::Png,
    };
    let peer = PeerHint(vec![9, 9, 9]);

    // v1 accepted; avatar bytes unknown -> FetchAvatar from the provider.
    let v1 = pulled_record(&alice, "alice", 1, Some(avatar));
    let step = bob
        .engine
        .on_profile_record_received(&v1, peer.clone())
        .expect("ingest v1");
    assert!(is_profile_update_for(&step, &alice.id), "v1 accepted");
    assert_eq!(bob.engine.profile(&alice.id).unwrap().display_name, "alice");
    assert_eq!(
        fetch_avatar_effect(&step),
        Some(avatar),
        "an unknown avatar triggers a fetch from the same provider"
    );

    // The same record again is ignored: no ProfileUpdated, no new fetch.
    let step = bob
        .engine
        .on_profile_record_received(&v1, peer.clone())
        .expect("ingest equal");
    assert!(
        !is_profile_update_for(&step, &alice.id),
        "a repeated record is ignored"
    );

    // A DIFFERENT record at the same seq (two devices edited at once) is decided
    // by the content hash, the same way on every peer (docs/sync-model.md, F6).
    let rival = pulled_record(&alice, "alice-dup", 1, Some(avatar));
    let key = |name: &str| {
        let record = alice
            .engine
            .keystore()
            .sign_profile(name, "#112233", "hi", Some(avatar), 1, 1_000)
            .expect("sign profile");
        *blake3::hash(&record.signing_bytes()).as_bytes()
    };
    let rival_wins = key("alice-dup") > key("alice");
    let step = bob
        .engine
        .on_profile_record_received(&rival, peer.clone())
        .expect("ingest rival");
    assert_eq!(is_profile_update_for(&step, &alice.id), rival_wins);
    assert_eq!(
        bob.engine.profile(&alice.id).unwrap().display_name,
        if rival_wins { "alice-dup" } else { "alice" },
        "the greater (version, hash) wins"
    );

    // Strictly-newer seq (2) accepted.
    let v2 = pulled_record(&alice, "alice-v2", 2, None);
    let step = bob
        .engine
        .on_profile_record_received(&v2, peer)
        .expect("ingest v2");
    assert!(is_profile_update_for(&step, &alice.id), "v2 accepted");
    assert_eq!(
        bob.engine.profile(&alice.id).unwrap().display_name,
        "alice-v2"
    );
}

/// Acceptance #5 (ingest cap): a pulled record whose AvatarRef.size exceeds the
/// cap is rejected at ingest, BEFORE any fetch — even with a valid signature.
#[test]
fn pulled_profile_with_oversize_avatar_is_rejected_before_fetch() {
    let alice = node("alice");
    let mut bob = node("bob");
    // Hand-build a record with an oversize avatar and a VALID signature (sign_profile
    // would refuse to make this, so we sign the canonical bytes directly).
    let mut record = ProfileRecord {
        identity: alice.id.clone(),
        device_key: alice.engine.device_key(),
        version: 1,
        display_name: "alice".to_string(),
        color: "#112233".to_string(),
        status: String::new(),
        updated_ms: 0,
        avatar: Some(AvatarRef {
            hash: [2u8; 32],
            size: MAX_AVATAR_BYTES + 1,
            mime: AvatarMime::Png,
        }),
        signature: Vec::new(),
    };
    record.signature = {
        use harmony_identity::harmony_sig::SigningKey;
        let seed = alice.engine.keystore().export_device_seed();
        SigningKey::from_seed(&seed)
            .sign(&record.signing_bytes())
            .expect("sign")
    };
    let bytes = alice.engine.encode_profile_answer(record).expect("encode");

    let step = bob
        .engine
        .on_profile_record_received(&bytes, PeerHint(vec![1]))
        .expect("ingest");
    assert!(
        !is_profile_update_for(&step, &alice.id),
        "oversize-avatar record is not accepted"
    );
    assert!(
        fetch_avatar_effect(&step).is_none(),
        "no fetch is attempted for a rejected record"
    );
    assert!(
        bob.engine.profile(&alice.id).is_none(),
        "nothing was cached"
    );
}

/// Acceptance #5 (fetched bytes): AvatarFetched with mismatched bytes is rejected
/// (no AvatarUpdated, no panic); the correct bytes are accepted and surfaced.
#[test]
fn fetched_avatar_bytes_are_verified() {
    let alice = node("alice");
    let mut bob = node("bob");
    let avatar_bytes = b"the-real-avatar-bytes".to_vec();
    let hash = *blake3::hash(&avatar_bytes).as_bytes();
    let avatar = AvatarRef {
        hash,
        size: avatar_bytes.len() as u32,
        mime: AvatarMime::Png,
    };
    let record = pulled_record(&alice, "alice", 1, Some(avatar));
    bob.engine
        .on_profile_record_received(&record, PeerHint(vec![7]))
        .expect("ingest");

    // Wrong bytes: hash mismatch -> rejected, no AvatarUpdated.
    let step = bob.engine.on_avatar_fetched(hash, b"WRONG");
    assert!(
        !step
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::AvatarUpdated { .. })),
        "mismatched avatar bytes produce no AvatarUpdated"
    );

    // Correct bytes: accepted, AvatarUpdated for alice.
    let step = bob.engine.on_avatar_fetched(hash, &avatar_bytes);
    assert!(
        step.events.iter().any(|e| matches!(
            e,
            EngineEvent::AvatarUpdated { identity, hash: h }
                if identity == &alice.id && h == &hash
        )),
        "verified avatar bytes surface AvatarUpdated"
    );
}

/// Acceptance #10 (pull path): a pulled record with a bad signature is rejected at
/// the engine and never cached.
#[test]
fn pulled_profile_with_bad_signature_is_rejected() {
    let alice = node("alice");
    let mut bob = node("bob");
    let record = ProfileRecord {
        identity: alice.id.clone(),
        device_key: alice.engine.device_key(),
        version: 1,
        display_name: "alice".to_string(),
        color: "#112233".to_string(),
        status: String::new(),
        updated_ms: 0,
        avatar: None,
        signature: vec![7u8; harmony_core_types::SIGNATURE_LEN], // not a valid signature over the record
    };
    let bytes = alice.engine.encode_profile_answer(record).expect("encode");
    let step = bob
        .engine
        .on_profile_record_received(&bytes, PeerHint(vec![1]))
        .expect("ingest");
    assert!(!is_profile_update_for(&step, &alice.id));
    assert!(
        bob.engine.profile(&alice.id).is_none(),
        "a bad-signature pulled record is never cached"
    );
}

/// refresh_profile emits a RequestProfileRecord effect addressed to the given peer
/// hint (the runner performs the actual pull).
#[test]
fn refresh_profile_emits_request_effect() {
    let mut bob = node("bob");
    let alice = node("alice");
    let peer = PeerHint(vec![1, 2, 3]);
    let step = bob.engine.refresh_profile(&alice.id, peer.clone());
    assert!(
        step.profile_io().iter().any(|e| matches!(
            e,
            ProfileEffect::RequestProfileRecord { identity, peer: p }
                if identity == &alice.id && p == &peer
        )),
        "refresh_profile requests the record from the given peer"
    );
}

// === Leave space ===

// Leaving purges ALL local state for the space (membership + history) and emits
// ChannelLeft, while a DIFFERENT joined space is untouched. The leave is local:
// it never errors and needs no other peer.
#[test]
fn leave_space_purges_local_state_and_spares_others() {
    let ch = space();
    let other = SpaceId::from_label("other");
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    a.engine.create_space(&other, "test").expect("create other");
    a.engine.save_topic_key(&ch, &[7u8; 32]).expect("save key");
    a.engine
        .save_topic_key(&other, &[8u8; 32])
        .expect("save other key");

    a.engine
        .send_op(&ch, Content::Post(Post::text("hello")), None, 5_000)
        .expect("send");
    assert_eq!(a.engine.history(&ch).expect("history").len(), 1);
    assert_eq!(a.engine.epoch(&ch), Some(1));

    // Alice leaves `ch`.
    let step = a.engine.leave_space(&ch).expect("leave");
    assert!(
        step.events
            .iter()
            .any(|e| matches!(e, EngineEvent::SpaceLeft(c) if c == &ch)),
        "leave emits ChannelLeft"
    );

    // Local state for `ch` is gone: not a member, no history, not listed.
    assert_eq!(a.engine.epoch(&ch), None);
    assert!(a.engine.history(&ch).expect("history").is_empty());
    let active = a.engine.active_spaces();
    assert!(!active.contains(&ch), "left channel is no longer active");
    assert!(active.contains(&other), "the other channel is untouched");
    // The durable gossip topic key (#105) is purged too; the other space's stays.
    assert_eq!(a.engine.topic_key(&ch).expect("load key"), None);
    assert_eq!(
        a.engine.topic_key(&other).expect("load other key"),
        Some([8u8; 32])
    );

    // Bob is unaffected — still a member with his own history.
    assert_eq!(b.engine.epoch(&ch), Some(1));

    // Idempotent: leaving again (now not a member) is a clean no-op + event.
    let again = a.engine.leave_space(&ch).expect("leave again");
    assert!(again
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::SpaceLeft(_))));
}

// === Presence heartbeats (feature 3b) ===

/// Every `(identity, online)` carried by a step's `PresenceChanged` events.
fn presence_changes(step: &EngineStep) -> Vec<(IdentityId, bool)> {
    step.events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::PresenceChanged {
                identity, online, ..
            } => Some((identity.clone(), *online)),
            _ => None,
        })
        .collect()
}

/// The cached online flag for `who` in `node`'s presence snapshot of `ch`.
fn presence_of(node: &Node, ch: &SpaceId, who: &IdentityId) -> Option<bool> {
    node.engine
        .presence(ch)
        .into_iter()
        .find(|(id, _)| id == who)
        .map(|(_, online)| online)
}

/// A heartbeat marks the sender online on the receiver; a goodbye marks it
/// offline. The beat is authenticated to its MLS sender and is NEVER logged.
#[test]
fn presence_beat_marks_online_then_goodbye_offline() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // B beats online; A learns B is online.
    let beat = b.engine.send_member_state(&ch, true, 5_000).expect("beat");
    // A heartbeat is a live broadcast with no user-visible origin to track.
    assert!(beat.outbound().iter().all(|o| o.origin.is_none()));
    let at_a = deliver_all(&beat, &mut a, &b.id, 5_000);
    assert_eq!(presence_changes(&at_a), vec![(b.id.clone(), true)]);
    assert_eq!(presence_of(&a, &ch, &b.id), Some(true));

    // Presence is ephemeral: receiving a beat appends nothing to the log.
    assert!(a.engine.history(&ch).expect("history").is_empty());
    assert!(received(&at_a).is_none());

    // B says goodbye; A flips B offline.
    let bye = b.engine.send_member_state(&ch, false, 6_000).expect("bye");
    let at_a = deliver_all(&bye, &mut a, &b.id, 6_000);
    assert_eq!(presence_changes(&at_a), vec![(b.id.clone(), false)]);
    assert_eq!(presence_of(&a, &ch, &b.id), Some(false));
}

/// A duplicate beat in the same state is idempotent — no redundant event fires.
#[test]
fn presence_repeat_in_same_state_emits_no_event() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let beat = b.engine.send_member_state(&ch, true, 5_000).expect("beat");
    let at_a = deliver_all(&beat, &mut a, &b.id, 5_000);
    assert_eq!(presence_changes(&at_a), vec![(b.id.clone(), true)]);

    // A second online beat does not re-announce (state unchanged).
    let beat2 = b
        .engine
        .send_member_state(&ch, true, 60_000)
        .expect("beat2");
    let at_a = deliver_all(&beat2, &mut a, &b.id, 60_000);
    assert!(presence_changes(&at_a).is_empty());
    assert_eq!(presence_of(&a, &ch, &b.id), Some(true));
}

/// The `tick` staleness sweep flips a member offline once its last beat ages past
/// the freshness window, even without a goodbye.
#[test]
fn presence_staleness_sweep_flips_offline() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let beat = b.engine.send_member_state(&ch, true, 5_000).expect("beat");
    deliver_all(&beat, &mut a, &b.id, 5_000);
    assert_eq!(presence_of(&a, &ch, &b.id), Some(true));

    // A tick well within the window does not flip B.
    let early = a.engine.tick(60_000).expect("tick early");
    assert!(presence_changes(&early).is_empty());
    assert_eq!(presence_of(&a, &ch, &b.id), Some(true));

    // A tick past the freshness window (11 min) sweeps B offline.
    let late = a.engine.tick(5_000 + 12 * 60_000).expect("tick late");
    assert_eq!(presence_changes(&late), vec![(b.id.clone(), false)]);
    assert_eq!(presence_of(&a, &ch, &b.id), Some(false));

    // Idempotent: a further tick does not re-announce the already-offline member.
    let again = a.engine.tick(5_000 + 13 * 60_000).expect("tick again");
    assert!(presence_changes(&again).is_empty());
}

/// A FRESH chat message marks its sender online without any explicit beat (a
/// chatty member never needs a heartbeat).
#[test]
fn recent_message_marks_sender_online() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // B has not beaten; A does not know B's presence yet.
    assert_eq!(presence_of(&a, &ch, &b.id), None);

    // B sends a message stamped now; A receives it now -> B is marked online.
    let sent = b
        .engine
        .send_op(&ch, Content::Post(Post::text("hi alice")), None, 5_000)
        .expect("send");
    let at_a = deliver_all(&sent, &mut a, &b.id, 5_000);
    assert!(at_a
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::PresenceChanged { online: true, .. })));
    assert_eq!(presence_of(&a, &ch, &b.id), Some(true));
}

/// A redelivered/catch-up message older than the recency window does NOT mark its
/// sender online (the sender may be long gone).
#[test]
fn stale_message_does_not_mark_sender_online() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // B's message is stamped at 5_000 but only reaches A 10 minutes later.
    let sent = b
        .engine
        .send_op(&ch, Content::Post(Post::text("old news")), None, 5_000)
        .expect("send");
    let at_a = deliver_all(&sent, &mut a, &b.id, 5_000 + 10 * 60_000);

    // The message is still received and logged, but presence is untouched.
    assert!(received(&at_a).is_some());
    assert!(at_a
        .events
        .iter()
        .all(|e| !matches!(e, EngineEvent::PresenceChanged { .. })));
    assert_eq!(presence_of(&a, &ch, &b.id), None);
}

/// A late-arriving, older-stamped beat never overrides a newer presence state
/// (the `sent_ms` reorder guard).
#[test]
fn presence_reorder_guard_ignores_older_beat() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A newer online beat (stamped 2000) is delivered first.
    let newer = b.engine.send_member_state(&ch, true, 2_000).expect("newer");
    // An older goodbye (stamped 1000) is produced after but is reordered behind it.
    let older = b
        .engine
        .send_member_state(&ch, false, 1_000)
        .expect("older");

    deliver_all(&newer, &mut a, &b.id, 5_000);
    assert_eq!(presence_of(&a, &ch, &b.id), Some(true));

    // The stale goodbye must not flip B offline (its sent_ms is older).
    let at_a = deliver_all(&older, &mut a, &b.id, 5_100);
    assert!(presence_changes(&at_a).is_empty());
    assert_eq!(presence_of(&a, &ch, &b.id), Some(true));
}

/// Leaving a space purges its presence state.
#[test]
fn leave_space_clears_presence() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let beat = b.engine.send_member_state(&ch, true, 5_000).expect("beat");
    deliver_all(&beat, &mut a, &b.id, 5_000);
    assert_eq!(presence_of(&a, &ch, &b.id), Some(true));

    a.engine.leave_space(&ch).expect("leave");
    assert!(a.engine.presence(&ch).is_empty());
}

// === Message auto-deletion (feature 1) ===

/// The id of the first `MessageReceived` in a step (our own local echo).
fn first_received_id(step: &EngineStep) -> MessageId {
    step.events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(m.id.clone()),
            _ => None,
        })
        .expect("a MessageReceived event")
}

/// Every `MessageDeleted` id carried by a step.
fn deleted_ids(step: &EngineStep) -> Vec<MessageId> {
    step.events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::MessageDeleted { message, .. } => Some(message.clone()),
            _ => None,
        })
        .collect()
}

/// A message past its lifetime is swept from the log by `tick`, emitting
/// `MessageDeleted`. (Our OWN message: every peer runs the same sweep over its copy.)
#[test]
fn auto_delete_sweeps_expired_message() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // Lives only 1s (sent at wall 10_000 -> expires at 11_000).
    let sent = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("self destruct")),
            Some(1_000),
            10_000,
        )
        .expect("send");
    let id = first_received_id(&sent);
    assert_eq!(a.engine.history(&ch).expect("history").len(), 1);

    // A tick past both the expiry and the sweep-throttle interval purges it.
    let step = a.engine.tick(50_000).expect("tick");
    assert_eq!(deleted_ids(&step), vec![id]);
    assert!(a.engine.history(&ch).expect("history").is_empty());
}

/// A `None` (forever) lifetime is never swept, no matter how far the clock runs.
#[test]
fn forever_message_is_never_swept() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    a.engine
        .send_op(&ch, Content::Post(Post::text("permanent")), None, 10_000)
        .expect("send");
    let step = a.engine.tick(10_000_000).expect("tick far future");
    assert!(deleted_ids(&step).is_empty());
    assert_eq!(a.engine.history(&ch).expect("history").len(), 1);
}

/// A message that has already expired by the time it reaches a peer is dropped:
/// never logged, surfaced, or relayed onward.
#[test]
fn expired_inbound_message_is_dropped() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // Sent at wall 5_000, lifetime 1s -> expires at 6_000; reaches B at 10_000.
    let sent = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("ephemeral")),
            Some(1_000),
            5_000,
        )
        .expect("send");
    let got = deliver_all(&sent, &mut b, &a.id, 10_000);
    assert!(received(&got).is_none());
    assert!(b.engine.history(&ch).expect("history").is_empty());
}

/// A message still within its lifetime delivers and logs normally.
#[test]
fn message_within_lifetime_is_delivered() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let sent = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("still good")),
            Some(1_000_000),
            5_000,
        )
        .expect("send");
    let got = deliver_all(&sent, &mut b, &a.id, 6_000);
    assert_eq!(received(&got), Some((&a.id, "still good")));
    assert_eq!(b.engine.history(&ch).expect("history").len(), 1);
}

// === Deferred sends across a pending commit + re-encrypting resend (feature 2) ===

/// A message sent WHILE a local commit is pending is held back (local-echoed but
/// not put on the wire at the soon-superseded epoch), then flushed at the new epoch
/// once the commit finalizes — so it reaches the just-added member instead of being
/// silently eaten.
#[test]
fn send_during_pending_add_flushes_at_new_epoch() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");

    // A founds; B publishes a key package; A begins adding B (commit pending @ ep 0).
    a.engine.create_space(&ch, "test").expect("create");
    let published = b.engine.publish_key_package(&ch).expect("publish kp");
    let kp = first_key_package(&published);
    a.engine.add_member(&ch, &kp, 1_000).expect("add b");
    assert!(a.engine.has_pending_commit(&ch));

    // A sends while the commit is pending: it must be QUEUED, not on the wire.
    let queued = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("during the add")),
            None,
            2_000,
        )
        .expect("send");
    assert!(
        queued.outbound().is_empty(),
        "a send during a pending commit must not go out at the soon-dead epoch"
    );
    // It is still local-echoed immediately (shown + logged).
    assert_eq!(received(&queued), Some((&a.id, "during the add")));

    // Finalize the add: the Welcome releases AND the queued send flushes at epoch 1.
    let fin = a.engine.tick(1_000 + 5_000).expect("tick finalize");
    assert_eq!(a.engine.epoch(&ch), Some(1));
    assert!(
        fin.outbound().iter().any(|o| o.origin.is_some()),
        "the queued send must flush as a tagged outbound at the new epoch"
    );

    // B joins from the released Welcome (now at epoch 1).
    let welcome = first_welcome(&fin);
    b.engine
        .join_from_welcome(&ch, &welcome, 6_000)
        .expect("b joins");
    assert_eq!(b.engine.epoch(&ch), Some(1));

    // Deliver A's flushed frame to B: B decrypts "during the add" at epoch 1 —
    // exactly the message that, sent at epoch 0, B could never have decrypted.
    let got = deliver_all(&fin, &mut b, &a.id, 7_000);
    assert_eq!(received(&got), Some((&a.id, "during the add")));
    assert_eq!(b.engine.history(&ch).expect("history").len(), 1);
}

/// Resend re-encrypts at the space's CURRENT epoch, so a message resent after an
/// epoch change is decryptable — unlike replaying its stale original bytes.
#[test]
fn resend_re_encrypts_at_the_current_epoch() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // both at epoch 1

    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("msg")), None, 5_000)
        .expect("send");
    let id = first_received_id(&sent);
    // The epoch-1 frame never reaches B (a resend of an op B already holds is
    // not surfaced again, docs/sync-model.md D4).
    let _lost = sent;

    // Advance BOTH to epoch 2 via an uncontested self-update.
    let upd = a.engine.self_update(&ch, 6_000).expect("self update");
    deliver_all(&upd, &mut b, &a.id, 6_000); // B buffers the commit (passive)
    b.engine.tick(7_000).expect("settle b"); // B applies -> epoch 2
    a.engine.tick(6_000 + 5_000).expect("finalize update"); // A merges -> epoch 2
    assert_eq!(a.engine.epoch(&ch), Some(2));
    assert_eq!(b.engine.epoch(&ch), Some(2));

    // Resend with no commit pending: re-encrypts at epoch 2.
    let re = a.engine.resend(&ch, &id, 12_000).expect("resend");
    assert!(re.outbound().iter().any(|o| o.origin == Some(id.clone())));

    // B (at epoch 2) decrypts the re-encrypted frame. Stale epoch-1 bytes would not.
    let got = deliver_all(&re, &mut b, &a.id, 12_000);
    assert_eq!(received(&got), Some((&a.id, "msg")));
}

/// Deleting a still-queued message (discarded before its pending commit finalized)
/// drops it from the flush — it never goes on the wire.
#[test]
fn delete_while_queued_is_not_flushed() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");

    a.engine.create_space(&ch, "test").expect("create");
    let kp = first_key_package(&b.engine.publish_key_package(&ch).expect("kp"));
    a.engine.add_member(&ch, &kp, 1_000).expect("add b");

    let queued = a
        .engine
        .send_op(&ch, Content::Post(Post::text("oops")), None, 2_000)
        .expect("send");
    let id = first_received_id(&queued);
    assert!(queued.outbound().is_empty());

    // Discard it while still queued.
    let del = a.engine.delete_message(&ch, &id).expect("delete");
    assert!(del
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::MessageDeleted { .. })));

    // Finalizing the add must NOT resurrect the deleted message.
    let fin = a.engine.tick(1_000 + 5_000).expect("tick finalize");
    assert!(
        fin.outbound().iter().all(|o| o.origin.is_none()),
        "a deleted queued send must not flush"
    );
    assert!(a.engine.history(&ch).expect("history").is_empty());
}

// === M4: epoch-change awareness (defer-while-behind + flip-only SyncStateChanged) ===

/// Every `SyncStateChanged.syncing` value for `ch` carried by `step`, in order. The
/// engine emits this FLIP-ONLY, so a correct sequence is a short, alternating list.
fn sync_states(step: &EngineStep, ch: &SpaceId) -> Vec<bool> {
    step.events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::SyncStateChanged { space, syncing, .. } if space == ch => Some(*syncing),
            _ => None,
        })
        .collect()
}

/// THE M4 GAP: a send issued WHILE BEHIND (a peer committed; we have not caught up) is
/// held back — local-echoed but NOT put on the wire at the soon-superseded epoch — then
/// flushed at the converged epoch once catch-up applies the missed commit, so ahead
/// peers do NOT silently drop it. Mirrors the own-commit deferral
/// (`send_during_pending_add_flushes_at_new_epoch`) for the behind case.
#[test]
fn send_while_behind_defers_then_flushes_on_catch_up() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut carol = node("carol");
    // A,B,C reach the field condition: B is stranded at epoch 1; `sent` is A's app
    // frame produced at epoch 2 (not yet delivered to B).
    let sent = strand_b_behind_at_epoch1(&mut a, &mut b, &mut carol, &ch);

    // Deliver A's epoch-2 frame to B (still at epoch 1): B WITNESSES epoch 2 and is now
    // behind (witnessed 2 > current 1), but does not advance.
    let at_b = deliver_all(&sent, &mut b, &a.id, 10_000);
    assert!(
        at_b.events
            .iter()
            .any(|e| matches!(e, EngineEvent::BehindDetected { .. })),
        "B must detect it is behind from the future-epoch frame"
    );
    assert_eq!(b.engine.epoch(&ch), Some(1), "B has not advanced yet");

    // B sends while behind: LOCAL-ECHOED but QUEUED — NO outbound at the stale epoch.
    let queued = b
        .engine
        .send_op(&ch, Content::Post(Post::text("while behind")), None, 10_100)
        .expect("send while behind");
    assert!(
        queued.outbound().is_empty(),
        "a send while behind must not go out at the soon-superseded epoch"
    );
    assert_eq!(received(&queued), Some((&b.id, "while behind")));

    // B pulls catch-up; the missed commit advances B to epoch 2 and the SAME flush at
    // the Applied site (already present for our-own-commit deferral) puts the queued
    // message on the wire at the converged epoch.
    a.engine.tick(11_000).expect("a prune");
    let request = b.engine.request_catch_up(&ch).expect("catch-up request");
    let batch = deliver_all(&request, &mut a, &b.id, 11_500);
    let applied = deliver_all(&batch, &mut b, &a.id, 11_500);
    assert_eq!(
        b.engine.epoch(&ch),
        Some(2),
        "B caught up across the missed commit"
    );
    assert!(
        applied.outbound().iter().any(|o| o.origin.is_some()),
        "the queued send must flush as a tagged outbound at the converged epoch"
    );

    // A (at epoch 2) decrypts B's flushed message — it was NOT silently eaten.
    let at_a = deliver_all(&applied, &mut a, &b.id, 11_500);
    assert_eq!(received(&at_a), Some((&b.id, "while behind")));
}

/// `SyncStateChanged` is FLIP-ONLY for our OWN commit: exactly one `true` when the
/// commit enters pending, exactly one `false` when it finalizes — never per frame.
#[test]
fn sync_state_flips_once_on_own_commit_and_finalize() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // epoch 1, lockstep, baseline not syncing

    // Enter pending: exactly one `true`.
    let upd = a.engine.self_update(&ch, 5_000).expect("self update");
    assert_eq!(
        sync_states(&upd, &ch),
        vec![true],
        "entering a pending commit flips syncing true exactly once"
    );

    // Finalize uncontested: exactly one `false`.
    let fin = a.engine.tick(5_000 + 5_000).expect("finalize");
    assert_eq!(
        sync_states(&fin, &ch),
        vec![false],
        "finalizing the commit flips syncing false exactly once"
    );
}

/// `SyncStateChanged` is FLIP-ONLY for the BEHIND case: exactly one `true` when a
/// future-epoch frame reveals we are behind, exactly one `false` when catch-up
/// converges us back to the witnessed epoch.
#[test]
fn sync_state_flips_once_on_behind_and_recovery() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut carol = node("carol");
    let sent = strand_b_behind_at_epoch1(&mut a, &mut b, &mut carol, &ch);

    // Crossing into behind: exactly one `true`.
    let at_b = deliver_all(&sent, &mut b, &a.id, 10_000);
    assert_eq!(
        sync_states(&at_b, &ch),
        vec![true],
        "crossing into behind flips syncing true exactly once"
    );

    // Recover via catch-up: exactly one `false`.
    a.engine.tick(11_000).expect("a prune");
    let request = b.engine.request_catch_up(&ch).expect("catch-up request");
    let batch = deliver_all(&request, &mut a, &b.id, 11_500);
    let applied = deliver_all(&batch, &mut b, &a.id, 11_500);
    assert_eq!(b.engine.epoch(&ch), Some(2));
    assert_eq!(
        sync_states(&applied, &ch),
        vec![false],
        "converging to the witnessed epoch flips syncing false exactly once"
    );
}

/// STEADY STATE: with no pending commit and nothing witnessed ahead, a normal send goes
/// out IMMEDIATELY (no spurious deferral) and NO `SyncStateChanged` is emitted — neither
/// on the send nor on an in-epoch receive.
#[test]
fn steady_state_send_is_immediate_and_not_syncing() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // epoch 1, lockstep

    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("hello")), None, 5_000)
        .expect("send");
    assert!(
        sent.outbound().iter().any(|o| o.origin.is_some()),
        "a steady-state send must go out immediately, not be deferred"
    );
    assert!(
        sync_states(&sent, &ch).is_empty(),
        "a steady-state send emits no SyncStateChanged"
    );

    // B receives the in-epoch frame: still no syncing flip (witnessed == current).
    let at_b = deliver_all(&sent, &mut b, &a.id, 5_000);
    assert_eq!(received(&at_b), Some((&a.id, "hello")));
    assert!(
        sync_states(&at_b, &ch).is_empty(),
        "receiving an in-epoch message must not flip syncing"
    );
}

// === File attachments (feature 4) ===

/// Whether a step carries a `MessageReceived` whose content is a file with `hash`.
fn received_file(step: &EngineStep, hash: &[u8; 32]) -> bool {
    step.events.iter().any(|e| {
        matches!(e, EngineEvent::MessageReceived(m)
            if m.content.file_refs().iter().any(|f| &f.hash == hash))
    })
}

/// The id of the first file message in a node's history for `ch`.
fn first_file_id(node: &Node, ch: &SpaceId) -> MessageId {
    node.engine
        .history(ch)
        .expect("history")
        .into_iter()
        .find(|m| !m.content.file_refs().is_empty())
        .map(|m| m.id)
        .expect("a file message in history")
}

/// Sending a file broadcasts ONLY its metadata; the receiver logs the file message
/// (bytes are NOT carried — they are fetched on demand).
#[test]
fn send_file_delivers_metadata_only() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let bytes = b"the actual file bytes".to_vec();
    let hash = *blake3::hash(&bytes).as_bytes();
    let file = FileRef {
        hash,
        size: bytes.len() as u64,
        name: "pic.png".to_string(),
        mime: "image/png".to_string(),
    };
    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::file(file)), None, 5_000)
        .expect("send file");
    // Local echo is a File message; it goes out as a normal tagged outbound.
    assert!(received_file(&sent, &hash));
    assert!(sent.outbound().iter().any(|o| o.origin.is_some()));

    // B receives the file METADATA and logs it.
    let got = deliver_all(&sent, &mut b, &a.id, 5_000);
    assert!(received_file(&got, &hash));
    assert!(b.engine.history(&ch).expect("history").iter().any(|m| m
        .content
        .file_refs()
        .iter()
        .any(|f| f.hash == hash)));
}

/// #7 hard guard: a post whose postcard size exceeds
/// `MAX_MESSAGE_CONTENT_BYTES` is rejected with `EngineError::MessageTooLarge` and
/// mutates NOTHING — no log append and no Lamport tick consumed (proven by the next
/// valid send keeping a consecutive logical timestamp).
#[test]
fn oversize_message_is_rejected_without_mutating_state() {
    let ch = space();
    let mut a = node("alice");
    a.engine.create_space(&ch, "test").expect("create");

    // A small send first: it takes the next Lamport tick and lands in the log.
    let ok = a
        .engine
        .send_op(&ch, Content::Post(Post::text("hi")), None, 1_000)
        .expect("small send");
    let first_logical = received_logical(&ok).expect("a received echo");
    assert_eq!(a.engine.history(&ch).expect("history").len(), 1);

    // A text just OVER the cap. postcard(Content::Text) = variant tag + length
    // varint + the UTF-8 bytes, so MAX+1 bytes of payload is safely over the cap.
    let huge = "x".repeat(MAX_MESSAGE_CONTENT_BYTES + 1);
    let err = a
        .engine
        .send_op(&ch, Content::Post(Post::text(&huge)), None, 2_000)
        .expect_err("oversize must be rejected");
    assert!(
        matches!(
            err,
            EngineError::MessageTooLarge { len, max }
                if len > max && max == MAX_MESSAGE_CONTENT_BYTES
        ),
        "got {err:?}",
    );

    // Nothing changed: still exactly the one earlier message in the log.
    assert_eq!(a.engine.history(&ch).expect("history").len(), 1);

    // The Lamport clock did NOT advance for the rejected send: the next valid send
    // is logical = first_logical + 1 (consecutive), not +2.
    let ok2 = a
        .engine
        .send_op(&ch, Content::Post(Post::text("ok")), None, 3_000)
        .expect("post-reject send");
    assert_eq!(received_logical(&ok2), Some(first_logical + 1));
    assert_eq!(a.engine.history(&ch).expect("history").len(), 2);
}

/// #7 hard guard: a post whose full postcard size is just UNDER the cap
/// is accepted and logged normally (the guard is an upper bound, not an off-by-one
/// rejection of borderline-but-legal messages).
#[test]
fn near_cap_message_is_accepted() {
    let ch = space();
    let mut a = node("alice");
    a.engine.create_space(&ch, "test").expect("create");

    // postcard(Content::Post(Post::text(String))) overhead is the variant tag (1 byte),
    // a length varint (2 bytes for lengths in 128..16384), the empty lists and the
    // 32-byte channel id; 8 more bytes of slack keep the full encoding <= the cap.
    let body = "y".repeat(MAX_MESSAGE_CONTENT_BYTES - 32 - 8);
    let ok = a
        .engine
        .send_op(&ch, Content::Post(Post::text(&body)), None, 1_000)
        .expect("near-cap send is accepted");
    assert!(received(&ok).is_some());
    assert_eq!(a.engine.history(&ch).expect("history").len(), 1);
}

/// `fetch_file_if_missing` emits a fetch until the bytes are held; `on_file_fetched`
/// marks them available and emits `FileAvailable`, after which the fetch is a no-op.
/// (Hash and size verification happen in the transport while streaming.)
#[test]
fn file_fetch_lifecycle() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let bytes = b"hello file contents over here".to_vec();
    let hash = *blake3::hash(&bytes).as_bytes();
    let file = FileRef {
        hash,
        size: bytes.len() as u64,
        name: "doc.bin".to_string(),
        mime: String::new(),
    };
    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::file(file)), None, 5_000)
        .expect("send file");
    deliver_all(&sent, &mut b, &a.id, 5_000);
    let msg = first_file_id(&b, &ch);
    let hint = PeerHint(vec![1, 2, 3]);

    // B holds no bytes yet -> a fetch is emitted.
    let s1 = b
        .engine
        .fetch_file_if_missing(&ch, &msg, hint.clone())
        .expect("fetch-if-missing");
    assert!(s1
        .file_io()
        .iter()
        .any(|e| matches!(e, FileEffect::FetchFile { file, .. } if file.hash == hash)));

    // The ref-based variant (what the runner uses for a live-received file, with no
    // log lookup) agrees.
    let by_ref = b.engine.fetch_file_ref_if_missing(
        b.engine
            .message(&ch, &msg)
            .expect("lookup")
            .and_then(|m| m.content.file_refs().first().map(|f| (*f).clone()))
            .expect("logged file message"),
        hint.clone(),
    );
    assert!(by_ref
        .file_io()
        .iter()
        .any(|e| matches!(e, FileEffect::FetchFile { file, .. } if file.hash == hash)));
    // An unknown id is a no-op.
    let none = b
        .engine
        .fetch_file_if_missing(&ch, &MessageId([0xee; 32]), hint.clone())
        .expect("unknown id");
    assert!(none.file_io().is_empty());

    // The bytes arrive and verify -> FileAvailable.
    let s2 = b.engine.on_file_fetched(hash);
    assert!(s2
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::FileAvailable { hash: h } if *h == hash)));

    // Now we hold them -> a further fetch-if-missing is a no-op.
    let s3 = b
        .engine
        .fetch_file_if_missing(&ch, &msg, hint)
        .expect("fetch-if-missing again");
    assert!(s3.file_io().is_empty());
    assert!(b
        .engine
        .fetch_file_ref_if_missing(
            FileRef {
                hash,
                size: bytes.len() as u64,
                name: "doc.bin".to_string(),
                mime: String::new(),
            },
            PeerHint(vec![1]),
        )
        .file_io()
        .is_empty());

    // The sender already holds its own file: it never emits a fetch for it.
    let a_msg = first_file_id(&a, &ch);
    let sa = a
        .engine
        .fetch_file_if_missing(&ch, &a_msg, PeerHint(vec![9]))
        .expect("sender fetch-if-missing");
    assert!(sa.file_io().is_empty());
}

/// A failed fetch surfaces a soft `FileUnavailable` (carrying the hash) so the UI
/// can clear its "downloading" state and offer a retry — not a hard error.
#[test]
fn on_file_fetch_failed_surfaces_file_unavailable() {
    let mut a = node("alice");
    let step = a
        .engine
        .on_file_fetch_failed([5u8; 32], "timed out (sender may be offline)".to_string());
    assert!(step.events.iter().any(|e| matches!(
        e,
        EngineEvent::FileUnavailable { hash, .. } if *hash == [5u8; 32]
    )));
}

/// The first `MessageReceived` event's whole message.
fn received_message(step: &EngineStep) -> Option<Message> {
    step.events.iter().find_map(|e| match e {
        EngineEvent::MessageReceived(m) => Some(m.clone()),
        _ => None,
    })
}

fn emoji_image(tag: u8) -> FileRef {
    FileRef {
        hash: [tag; 32],
        size: 4_096,
        name: format!("{tag}.png"),
        mime: "image/png".to_string(),
    }
}

/// #90: a custom-emoji add reaches the other member as a logged `Content::Emoji`, and
/// a reaction with a custom emoji round-trips; both keep their images in the blob GC
/// keep-set on the receiver.
#[test]
fn custom_emoji_add_and_reaction_reach_the_peer_and_protect_the_image() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let added = a
        .engine
        .send_op(
            &ch,
            Content::Emoji(EmojiChange {
                name: "parrot".to_string(),
                image: emoji_image(1),
                op: ReactionOp::Add,
            }),
            None,
            2_000,
        )
        .expect("send emoji");
    let got = deliver_all(&added, &mut b, &a.id, 2_000);
    let change = received_message(&got).expect("B receives the emoji change");
    assert!(matches!(
        &change.content,
        Content::Emoji(c) if c.name == "parrot" && c.image == emoji_image(1) && c.op == ReactionOp::Add
    ));
    assert_eq!(change.lifetime_ms, None, "the emoji set never auto-deletes");

    let text = a
        .engine
        .send_op(&ch, Content::Post(Post::text("hi :parrot:")), None, 3_000)
        .expect("text");
    let got = deliver_all(&text, &mut b, &a.id, 3_000);
    let target = received_message(&got).expect("B gets the text").id;
    let react = b
        .engine
        .send_op(
            &ch,
            Content::Reaction(Reaction {
                target,
                emoji: EmojiRef::Custom {
                    name: "parrot".to_string(),
                    image: emoji_image(2),
                },
                op: ReactionOp::Add,
            }),
            None,
            4_000,
        )
        .expect("react");
    let got = deliver_all(&react, &mut a, &b.id, 4_000);
    assert!(matches!(
        received_message(&got).map(|m| m.content),
        Some(Content::Reaction(r)) if r.emoji.custom().map(|(_, i)| i.hash) == Some([2; 32])
    ));

    let keep = b.engine.referenced_blob_hashes();
    assert!(
        keep.contains(&[1; 32]),
        "the channel emoji image is protected"
    );
    assert!(
        keep.contains(&[2; 32]),
        "a reaction's custom image is protected"
    );
}

/// #90: an invalid custom emoji is refused before anything is sent: a bad name, a
/// non-image, or an oversize image, both as a set change and as a reaction.
#[test]
fn invalid_custom_emoji_is_refused_before_sending() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    let before = a.engine.history(&ch).expect("history").len();

    let mut big = emoji_image(1);
    big.size = harmony_core_types::MAX_CUSTOM_EMOJI_BYTES + 1;
    let mut pdf = emoji_image(1);
    pdf.mime = "application/pdf".to_string();
    for (name, image) in [("Bad Name", emoji_image(1)), ("big", big), ("pdf", pdf)] {
        let err = a
            .engine
            .send_op(
                &ch,
                Content::Emoji(EmojiChange {
                    name: name.to_string(),
                    image: image.clone(),
                    op: ReactionOp::Add,
                }),
                None,
                2_000,
            )
            .expect_err("invalid emoji");
        assert!(matches!(err, EngineError::InvalidContent(_)), "{err:?}");
        let err = a
            .engine
            .send_op(
                &ch,
                Content::Reaction(Reaction {
                    target: MessageId([1; 32]),
                    emoji: EmojiRef::Custom {
                        name: name.to_string(),
                        image,
                    },
                    op: ReactionOp::Add,
                }),
                None,
                2_000,
            )
            .expect_err("invalid custom reaction");
        assert!(matches!(err, EngineError::InvalidContent(_)), "{err:?}");
    }
    assert_eq!(
        a.engine.history(&ch).expect("history").len(),
        before,
        "nothing was logged"
    );
}

/// The blob GC keep-set tracks file hashes (from live messages) + avatar hashes
/// (from profiles), and an expired file's hash drops out once it is swept — so its
/// bytes become reclaimable while avatars and live files stay protected.
#[test]
fn referenced_blob_hashes_drops_expired_files() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // An avatar (via our own profile) and a short-lived file both contribute.
    let avatar_hash = [4u8; 32];
    a.engine
        .set_profile(
            "alice",
            "#101010",
            "",
            Some(AvatarRef {
                hash: avatar_hash,
                size: 10,
                mime: AvatarMime::Png,
            }),
            2_000,
        )
        .expect("set profile");
    let file_hash = [5u8; 32];
    let file = FileRef {
        hash: file_hash,
        size: 100,
        name: "p.png".to_string(),
        mime: "image/png".to_string(),
    };
    // Sent at wall 3_000, lifetime 1s -> expires at 4_000.
    a.engine
        .send_op(&ch, Content::Post(Post::file(file)), Some(1_000), 3_000)
        .expect("send file");

    let keep = a.engine.referenced_blob_hashes();
    assert!(keep.contains(&avatar_hash));
    assert!(keep.contains(&file_hash));

    // Past expiry + sweep, the file's hash drops out; the avatar stays.
    a.engine.tick(50_000).expect("tick sweep");
    let keep = a.engine.referenced_blob_hashes();
    assert!(keep.contains(&avatar_hash), "avatar still referenced");
    assert!(
        !keep.contains(&file_hash),
        "an expired file is no longer referenced (reclaimable)"
    );
}

// === Receive-path hardening (security fixes A/B/C/D) ===

/// The wire carries no message id: the receiver computes it from the author, space,
/// logical time and content bytes, so a sender cannot choose an id.
#[test]
fn claimed_message_id_is_ignored() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // The claimed id is NOT the hash of its content.
    let forged = Message {
        id: MessageId([0xab; 32]),
        space: ch.clone(),
        author: a.id.clone(),
        time: harmony_core_types::SendTime {
            logical: 5,
            wall_clock_ms: 5_000,
        },
        content: Content::Post(Post::text("forged id".to_string())),
        lifetime_ms: None,
    };
    let frame = a
        .engine
        .encrypt_payload_for_test(&ch, &AppPayload::Chat(forged))
        .expect("encrypt forged-id chat");
    deliver_all(&one(frame), &mut b, &a.id, 5_000);
    let hist = b.engine.history(&ch).expect("history");
    assert_eq!(hist.len(), 1);
    let expected = Engine::<MemoryStore>::message_id_for_test(
        &a.id,
        &ch,
        5,
        &Content::Post(Post::text("forged id".to_string())),
    )
    .expect("id");
    assert_eq!(hist[0].id, expected, "the receiver computed the id");
    assert_ne!(hist[0].id, MessageId([0xab; 32]));
}

/// A frame claiming a REAL message's `(space, logical, id)` with DIFFERENT content
/// cannot CENSOR-AND-REPLACE it: the receiver computes a different id for different
/// content, so it lands as a separate row and the real one is untouched.
#[test]
fn forged_id_cannot_censor_a_real_message() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A real message lands in B's log; capture its (logical, id).
    let real = a
        .engine
        .send_op(&ch, Content::Post(Post::text("real msg")), None, 5_000)
        .expect("send");
    deliver_all(&real, &mut b, &a.id, 5_000);
    let stored = b.engine.history(&ch).expect("history");
    assert_eq!(stored.len(), 1);
    let real_id = stored[0].id.clone();
    let real_logical = stored[0].time.logical;

    // A crafts a frame claiming the SAME (space, logical, id) with new content.
    let censor = Message {
        id: real_id.clone(),
        space: ch.clone(),
        author: a.id.clone(),
        time: harmony_core_types::SendTime {
            logical: real_logical,
            wall_clock_ms: 6_000,
        },
        content: Content::Post(Post::text("CENSORED".to_string())),
        lifetime_ms: None,
    };
    let frame = a
        .engine
        .encrypt_payload_for_test(&ch, &AppPayload::Chat(censor))
        .expect("encrypt censor frame");
    deliver_all(&one(frame), &mut b, &a.id, 6_000);

    // The real message is intact; the new content is a separate row with its own id.
    let after = b.engine.history(&ch).expect("history");
    assert_eq!(after.len(), 2);
    assert!(
        after.iter().any(|m| m.id == real_id
            && m.content
                .text_and_mentions()
                .is_some_and(|(t, _)| t == "real msg")),
        "the real message was NOT replaced"
    );
    assert!(after.iter().any(|m| m.id != real_id
        && m.content
            .text_and_mentions()
            .is_some_and(|(t, _)| t == "CENSORED")));
}

/// Cross-space binding: a message is logged in the space whose MLS group carried
/// it, never in one the sender names, so a member of one space cannot plant a row
/// into another space's log.
#[test]
fn chat_lands_in_the_arrival_space() {
    let ch = space();
    let other = SpaceId::from_label("other-channel");
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A genuinely sends on `other` (A is its sole member), yielding a real Message with
    // `space == other` and a VALID content-addressed id over `other`.
    a.engine.create_space(&other, "test").expect("create other");
    let echo = a
        .engine
        .send_op(&other, Content::Post(Post::text("planted")), None, 5_000)
        .expect("send on other");
    let planted = echo
        .events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(m.clone()),
            _ => None,
        })
        .expect("local echo on other");
    assert_eq!(planted.space, other, "the message is bound to `other`");

    // Encrypt that other-space message UNDER ch's MLS group and deliver it to B ON
    // ch: it is logged in ch, with an id over ch.
    let frame = a
        .engine
        .encrypt_payload_for_test(&ch, &AppPayload::Chat(planted.clone()))
        .expect("encrypt cross-channel chat under ch");
    deliver_all(&one(frame), &mut b, &a.id, 5_000);
    let hist = b.engine.history(&ch).expect("history");
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].space, ch);
    assert_ne!(hist[0].id, planted.id);
}

/// ITEM B (engine-1): a frame whose MLS group id differs from the space's is
/// ignored for EPOCH purposes — it must NOT bump `witnessed_epoch`, set is_behind,
/// or trigger catch-up. Closes the non-member cleartext-epoch poisoning gap.
#[test]
fn wrong_group_frame_does_not_poison_behind_or_trigger_catch_up() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // ch: both at epoch 1

    // A separate space (a DIFFERENT MLS group id) bumped ABOVE ch's epoch.
    let other = SpaceId::from_label("other-channel");
    a.engine.create_space(&other, "test").expect("create other");
    a.engine.self_update(&other, 2_000).expect("self-update 1");
    a.engine.tick(3_500).expect("finalize 1"); // other -> epoch 1
    a.engine.self_update(&other, 4_000).expect("self-update 2");
    a.engine.tick(5_500).expect("finalize 2"); // other -> epoch 2
    assert!(
        a.engine.epoch(&other).unwrap() > a.engine.epoch(&ch).unwrap(),
        "the foreign group is at a HIGHER epoch than ch"
    );

    // An app frame on `other` (higher cleartext epoch, WRONG group id), delivered to
    // B on CH (B is not a member of `other`).
    let foreign = a
        .engine
        .encrypt_payload_for_test(
            &other,
            &AppPayload::Chat(Message {
                id: MessageId([0u8; 32]),
                space: other.clone(),
                author: a.id.clone(),
                time: harmony_core_types::SendTime {
                    logical: 1,
                    wall_clock_ms: 6_000,
                },
                content: Content::Post(Post::text("from another group".to_string())),
                lifetime_ms: None,
            }),
        )
        .expect("encrypt foreign-group frame");
    let out = b
        .engine
        .handle_inbound(&ch, &a.id, &foreign.frame, 6_000)
        .expect("inbound returns Ok (frame ignored, not errored)");

    assert!(
        !out.events
            .iter()
            .any(|e| matches!(e, EngineEvent::BehindDetected { .. })),
        "a wrong-group frame must NOT flag behind"
    );
    assert!(
        out.outbound().is_empty(),
        "a wrong-group frame triggers NO outbound (no catch-up request)"
    );
    assert!(
        !b.engine.is_syncing(&ch),
        "is_behind / is_syncing stays false (witnessed_epoch unpoisoned)"
    );

    // And B can SEND immediately — the send is NOT deferred into pending_sends.
    let sent = b
        .engine
        .send_op(&ch, Content::Post(Post::text("still sends")), None, 7_000)
        .expect("send");
    assert!(
        !sent.outbound().is_empty(),
        "the send goes out live, proving it was not stalled by the injected frame"
    );
}

/// ITEM B (engine-1) HIGH-1 / MED-2: an injected, NEVER-REAL cleartext epoch (here
/// `u64::MAX`) on the channel's OWN (public) group id is ABOVE the bounded look-ahead,
/// so it must NOT mark us behind, NOT defer our sends, and NOT pin the syncing UI — and
/// it cannot be SUSTAINED by interleaving genuine authenticated commits (there is no
/// timer left to keep resetting; the forged epoch is simply out of the trusted window).
#[test]
fn crafted_high_epoch_never_stalls_sends_even_with_interleaved_commits() {
    use harmony_relay::frame_live;

    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // A, B at epoch 1

    // A forges a frame whose cleartext epoch is u64::MAX — the RIGHT group id (so it
    // passes the sanity filter) but broken MLS auth. The bound, not the gate, stops it.
    let forged = a
        .engine
        .forge_frame_epoch_for_test(&ch, u64::MAX)
        .expect("forge a u64::MAX-epoch frame");

    // B receives it. An out-of-window epoch is ignored for behind/defer/UI: no syncing,
    // and a send goes out LIVE (not deferred into pending_sends).
    b.engine
        .handle_inbound(&ch, &a.id, &frame_live(&forged), 6_000)
        .expect("inbound returns Ok (forged frame ignored, not errored)");
    assert!(
        !b.engine.is_syncing(&ch),
        "a forged out-of-window epoch must NOT pin syncing / mark behind"
    );
    let sent = b
        .engine
        .send_op(&ch, Content::Post(Post::text("still sends")), None, 7_000)
        .expect("send");
    assert!(
        !sent.outbound().is_empty(),
        "the send goes out live — NOT deferred by the forged epoch"
    );

    // HIGH-1: interleave a GENUINE authenticated commit (A self-updates -> epoch 2),
    // apply it on B, then RE-INJECT the forged frame. With the self-heal timer gone
    // there is nothing for a trickle of real commits to keep resetting; B is never
    // wedged, before or after.
    let upd = a.engine.self_update(&ch, 8_000).expect("a self-update");
    deliver_all(&upd, &mut b, &a.id, 8_000); // B buffers the real commit (passive)
    b.engine.tick(9_000).expect("settle b"); // B applies the real commit -> epoch 2
    a.engine.tick(13_000).expect("a finalize");
    assert_eq!(b.engine.epoch(&ch), Some(2), "B applied the genuine commit");

    b.engine
        .handle_inbound(&ch, &a.id, &frame_live(&forged), 14_000)
        .expect("re-injected forged frame ignored");
    assert!(
        !b.engine.is_syncing(&ch),
        "still not wedged after a real commit + a re-injected forged epoch"
    );
    let sent2 = b
        .engine
        .send_op(&ch, Content::Post(Post::text("after commit")), None, 15_000)
        .expect("send");
    assert!(
        !sent2.outbound().is_empty(),
        "the send STILL goes out live — the forged epoch never stalled B"
    );
}

/// ITEM B (engine-1) MED-3 / NO DATA LOSS: with the self-heal TIMER removed, a `tick`
/// never flushes a deferred send at a STALE epoch (the old lossy path — an ahead peer
/// dropped it). A genuinely-behind peer keeps its send QUEUED across any amount of
/// wall-clock until the REAL catch-up commit lands, then flushes at the CONVERGED epoch
/// (where every peer can decrypt it). Replaces the old timer self-heal test.
#[test]
fn deferred_send_is_never_flushed_at_a_stale_epoch_by_a_tick() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut carol = node("carol");
    let sent = strand_b_behind_at_epoch1(&mut a, &mut b, &mut carol, &ch);

    // B is genuinely behind (witnessed 2 > current 1, WITHIN the look-ahead).
    let at_b = deliver_all(&sent, &mut b, &a.id, 10_000);
    assert!(at_b
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::BehindDetected { .. })));
    assert!(b.engine.is_syncing(&ch), "B is behind -> syncing");

    // B's send is deferred (local-echoed, nothing on the wire).
    let queued = b
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("queued while behind")),
            None,
            10_100,
        )
        .expect("send while behind");
    assert!(
        queued.outbound().is_empty(),
        "a send while behind is deferred (no wire frame)"
    );
    assert!(
        queued
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::MessageReceived(_))),
        "the deferred send is still local-echoed"
    );

    // A `tick` FAR past the old 30s self-heal window must NOT flush at the stale epoch:
    // no outbound (the old data-loss edge is gone) and B stays behind. The send is held,
    // never re-encrypted at the soon-superseded epoch an ahead peer would drop.
    let ticked = b
        .engine
        .tick(10_100 + 10 * 60_000)
        .expect("a far-future tick");
    assert!(
        non_signal(&ticked).is_empty(),
        "a tick must NOT flush a deferred send at a stale epoch (no silent data loss)"
    );
    assert!(
        b.engine.is_syncing(&ch),
        "a tick does not clear the behind state — only a real commit does"
    );

    // The send flushes ONLY when the genuine catch-up commit applies, at the CONVERGED
    // epoch, and reaches A intact (epoch-2 framed — never dropped as stale).
    a.engine.tick(11_000).expect("a prune");
    let request = b.engine.request_catch_up(&ch).expect("catch-up request");
    let batch = deliver_all(&request, &mut a, &b.id, 11_500);
    let applied = deliver_all(&batch, &mut b, &a.id, 11_500);
    assert_eq!(b.engine.epoch(&ch), Some(2), "B caught up");
    assert!(!b.engine.is_syncing(&ch), "no longer behind");
    assert!(
        !applied.outbound().is_empty(),
        "the deferred send flushed at the converged epoch on commit apply"
    );
    let at_a = deliver_all(&applied, &mut a, &b.id, 11_600);
    assert_eq!(received(&at_a), Some((&b.id, "queued while behind")));
}

/// ITEM B (engine-1) M4 NON-REGRESSION: a GENUINE behind (real higher epoch, right
/// group) still DEFERS a send and FLUSHES it the instant the missed commit applies
/// via catch-up — the legit deferred-send path is preserved.
#[test]
fn genuine_behind_defers_then_flushes_on_catch_up_commit() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut carol = node("carol");
    let sent = strand_b_behind_at_epoch1(&mut a, &mut b, &mut carol, &ch);

    deliver_all(&sent, &mut b, &a.id, 10_000);
    assert!(b.engine.is_syncing(&ch), "B is genuinely behind");

    // B sends while behind -> deferred.
    let queued = b
        .engine
        .send_op(&ch, Content::Post(Post::text("deferred")), None, 10_100)
        .expect("send while behind");
    assert!(queued.outbound().is_empty(), "deferred while behind");

    // B pulls catch-up; applying the missed commit advances B to epoch 2 AND flushes.
    a.engine.tick(11_000).expect("a prune");
    let request = b.engine.request_catch_up(&ch).expect("catch-up request");
    let batch = deliver_all(&request, &mut a, &b.id, 11_500);
    let applied = deliver_all(&batch, &mut b, &a.id, 11_500);
    assert_eq!(b.engine.epoch(&ch), Some(2), "B caught up");
    assert!(!b.engine.is_syncing(&ch), "no longer behind");
    assert!(
        !applied.outbound().is_empty(),
        "the deferred send flushed on commit apply"
    );

    // A (now at the same epoch) receives the flushed message.
    let at_a = deliver_all(&applied, &mut a, &b.id, 11_600);
    assert_eq!(received(&at_a), Some((&b.id, "deferred")));
}

/// ITEM C: a spoofed commit (leaf-identity binding violation) sitting in a CATCH-UP
/// BATCH is dropped gracefully (a Warning, not an error) and the batch CONTINUES —
/// the honest frame after it still applies. Before the fix, the spoofed frame
/// `?`-aborted the whole batch.
#[test]
fn spoofed_commit_in_catch_up_batch_is_dropped_and_batch_continues() {
    use harmony_relay::{decode_frame, frame_relay, BufferedFrame, InboundFrame, RelayMsg};

    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // A, B at epoch 1

    // A (a modified client) mints a spoofed commit WITHOUT advancing its own epoch,
    // plus a separate HONEST chat frame at the same epoch.
    let spoofed = a
        .engine
        .spoofed_commit_for_test(&ch)
        .expect("mint spoofed commit");
    assert_eq!(
        a.engine.epoch(&ch),
        Some(1),
        "minting the spoofed commit left A at epoch 1"
    );
    let honest = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("after the spoof")),
            None,
            5_000,
        )
        .expect("honest send");
    let honest_mls = match decode_frame(&honest.outbound()[0].frame).expect("decode honest") {
        InboundFrame::Live(mls) => mls,
        other => panic!("expected a live frame, got {other:?}"),
    };

    // Build a catch-up batch with the spoofed commit FIRST, the honest chat SECOND.
    let batch = RelayMsg::CatchUpBatch {
        space: ch.clone(),
        instance: relay_instance(),
        head: 9_002,
        after: 0,
        more: false,
        frames: vec![
            BufferedFrame {
                direct: false,
                seq: 9_001,
                bytes: spoofed,
            },
            BufferedFrame {
                direct: false,
                seq: 9_002,
                bytes: honest_mls,
            },
        ],
    };
    let framed = frame_relay(&batch).expect("frame batch");
    let out = b
        .engine
        .handle_inbound(&ch, &a.id, &framed, 5_000)
        .expect("the batch must NOT return an EngineError");

    assert!(
        out.events
            .iter()
            .any(|e| matches!(e, EngineEvent::Warning(w) if w.contains("leaf identity"))),
        "the spoofed commit surfaced a leaf-identity Warning"
    );
    assert_eq!(
        received(&out),
        Some((&a.id, "after the spoof")),
        "the honest frame AFTER the spoofed one still applied (the batch continued)"
    );
    assert!(b.engine.history(&ch).expect("history").iter().any(|m| m
        .content
        .text_and_mentions()
        .is_some_and(|(t, _)| t == "after the spoof")));
    assert_eq!(
        b.engine.epoch(&ch),
        Some(1),
        "the spoofed commit never advanced B's epoch"
    );
}

/// ITEM C (companion) + HIGH-1: a spoofed commit (leaf-identity binding violation)
/// delivered as a LIVE frame to a PASSIVE peer is BUFFERED for the settle window (no
/// apply, no error, no warning at arrival); at the resolve it fails authentication, so
/// NOTHING applies, a single Warning is surfaced, and the peer stays at its epoch (it
/// is genuinely behind the real network and heals via catch-up). The load-bearing
/// safety property: a forged/unauthenticatable commit is never applied.
#[test]
fn spoofed_commit_delivered_live_is_dropped_without_error() {
    use harmony_relay::frame_live;

    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let spoofed = a
        .engine
        .spoofed_commit_for_test(&ch)
        .expect("mint spoofed commit");
    // Delivered LIVE: B (passive) BUFFERS it — no apply, no warning yet (HIGH-1).
    let live = b
        .engine
        .handle_inbound(&ch, &a.id, &frame_live(&spoofed), 5_000)
        .expect("handle_inbound must NOT error on a spoofed commit");
    assert!(
        !live
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::Warning(_))),
        "buffering a same-epoch commit surfaces no warning at arrival"
    );
    assert_eq!(
        b.engine.epoch(&ch),
        Some(1),
        "the spoofed commit is not applied on arrival (it is buffered)"
    );

    // At the settle resolve the spoofed commit fails the leaf-identity binding, so the
    // trial-in-hash-order winner search rejects it; NOTHING applies and a single
    // Warning is surfaced. B stays at epoch 1 — never advancing onto a forged branch.
    let resolved = b
        .engine
        .tick(6_000)
        .expect("settle tick must NOT error on a forged commit");
    assert!(
        resolved
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::Warning(w) if w.contains("no applicable commit"))),
        "the all-forged buffer surfaces a Warning at resolve"
    );
    assert_eq!(
        b.engine.epoch(&ch),
        Some(1),
        "the spoofed commit never advanced B's epoch"
    );
    assert!(b.engine.history(&ch).expect("history").is_empty());
}

/// ITEM D: an inbound member state whose `custom` violates the caps / control-char
/// rules is RE-VALIDATED on receipt and DROPPED (not stored raw); a subsequent valid
/// status from the same sender still applies (the ratchet was not wedged).
#[test]
fn inbound_status_with_invalid_custom_is_dropped() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A crafts a status with a control character (a bell) in `custom` — rejected on
    // send, but a modified client could ship it.
    let bad = MemberState {
        availability: PresenceState::Dnd,
        custom: "evil\u{7}line".to_string(),
        ..state_at(5_000)
    };
    let frame = a
        .engine
        .seal_signal_for_test(&ch, &Signal::State(bad))
        .expect("encrypt bad status");
    let out = deliver_all(&one(frame), &mut b, &a.id, 5_000);
    assert!(
        out.events
            .iter()
            .any(|e| matches!(e, EngineEvent::Warning(w) if w.contains("invalid member state"))),
        "an invalid status beat surfaces a Warning"
    );
    assert!(
        !out.events
            .iter()
            .any(|e| matches!(e, EngineEvent::StatusChanged { .. })),
        "an invalid status beat does NOT produce a StatusChanged (it was not stored)"
    );

    // A subsequent VALID status from A still applies (ratchet advanced; not wedged).
    let good = MemberState {
        availability: PresenceState::Away,
        custom: "brb".to_string(),
        ..state_at(6_000)
    };
    let frame2 = a
        .engine
        .seal_signal_for_test(&ch, &Signal::State(good))
        .expect("encrypt valid status");
    let out2 = deliver_all(&one(frame2), &mut b, &a.id, 6_000);
    assert!(
        out2.events.iter().any(|e| matches!(
            e,
            EngineEvent::StatusChanged { state, custom, .. }
                if *state == PresenceState::Away && custom == "brb"
        )),
        "a valid status after the rejected one still applies"
    );
}

// === HIGH-1: passive-peer same-epoch settle window (concurrent-commit reordering) ===
//
// A PASSIVE peer (no pending commit of its own) that receives a LIVE foreign commit
// for its CURRENT epoch now BUFFERS same-epoch competitors for a short window and
// applies only the BLAKE3 min-hash AUTHENTIC winner — converging with the committers
// even if a relay delivered the LOSER first. The committer path (a peer WITH its own
// pending commit) is unchanged: it still resolves on the first foreign arrival.

/// Decode the first LIVE broadcast frame's raw MLS bytes out of a step (e.g. a commit
/// or app frame), for tests that re-frame or hash a commit directly.
fn first_live_mls(step: &EngineStep) -> Vec<u8> {
    use harmony_relay::{decode_frame, InboundFrame};
    let frame = &step.outbound().first().expect("an outbound frame").frame;
    match decode_frame(frame).expect("decode frame") {
        InboundFrame::Live(mls) => mls,
        other => panic!("expected a live frame, got {other:?}"),
    }
}

/// Deliver raw MLS `mls` as a LIVE frame into `to`'s `handle_inbound` on `ch`.
fn deliver_live(
    ch: &SpaceId,
    mls: &[u8],
    to: &mut Node,
    from: &IdentityId,
    now_ms: u64,
) -> EngineStep {
    use harmony_relay::frame_live;
    to.engine
        .handle_inbound(ch, from, &frame_live(mls), now_ms)
        .expect("handle_inbound live")
}

/// Add `c` to a space where `a` and `b` are already members at the same epoch,
/// settling all three one epoch higher (A finalizes its add; B — passive — settles the
/// buffered add; C joins from the welcome). Leaves A, B, C lock-step.
fn add_third(a: &mut Node, b: &mut Node, c: &mut Node, ch: &SpaceId, now: u64) {
    let kp_c = first_key_package(&c.engine.publish_key_package(ch).expect("kp c"));
    let add_c = a.engine.add_member(ch, &kp_c, now).expect("a adds c");
    deliver_all(&add_c, b, &a.id, now); // B buffers (passive)
    b.engine.tick(now + 5_000).expect("b settle"); // B applies the buffered add
    let finalized = a.engine.tick(now + 5_000).expect("a finalize");
    let welcome = first_welcome(&finalized);
    c.engine
        .join_from_welcome(ch, &welcome, now + 5_000)
        .expect("c joins");
}

fn is_membership_changed(e: &EngineEvent) -> bool {
    matches!(e, EngineEvent::MembershipChanged { .. })
}

/// HEADLINE: a PASSIVE peer that receives two CONCURRENT same-epoch commits in
/// LOSER-FIRST order converges on the BLAKE3 min-hash WINNER, not the loser delivered
/// first. This is the same-epoch divergence-by-reordering the fix closes — before it, C
/// applied whichever arrived first and stranded on a different E+1 branch (same epoch
/// NUMBER, so catch-up never healed it).
#[test]
fn passive_peer_converges_on_min_hash_winner_loser_first() {
    use harmony_relay::winner;

    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut c = node("carol");
    found_and_add(&mut a, &mut b, &ch, 1_000); // A, B at epoch 1
    add_third(&mut a, &mut b, &mut c, &ch, 2_000); // A, B, C at epoch 2
    assert_eq!(a.engine.epoch(&ch), Some(2));
    assert_eq!(b.engine.epoch(&ch), Some(2));
    assert_eq!(c.engine.epoch(&ch), Some(2));

    // A and B issue CONCURRENT self-updates at epoch 2 (two competitors).
    let a_commit = a.engine.self_update(&ch, 10_000).expect("a self-update");
    let b_commit = b.engine.self_update(&ch, 10_000).expect("b self-update");
    let ca = first_live_mls(&a_commit);
    let cb = first_live_mls(&b_commit);

    // Coordinator-free tie-break: W = min-hash, L = the other.
    let competitors = [ca.clone(), cb.clone()];
    let w_is_a = winner(&competitors).expect("a winner") == 0;
    let (winning, losing) = if w_is_a {
        (ca.clone(), cb.clone())
    } else {
        (cb.clone(), ca.clone())
    };

    // Deliver to C (PASSIVE) LIVE in LOSER-FIRST order.
    deliver_live(&ch, &losing, &mut c, &a.id, 10_100);
    deliver_live(&ch, &winning, &mut c, &a.id, 10_150);
    assert_eq!(
        c.engine.epoch(&ch),
        Some(2),
        "C buffered both competitors; nothing applied on arrival"
    );

    // The committers converge pairwise to the SAME winner (epoch 3).
    deliver_all(&b_commit, &mut a, &b.id, 10_200);
    deliver_all(&a_commit, &mut b, &a.id, 10_200);
    assert_eq!(a.engine.epoch(&ch), Some(3));
    assert_eq!(b.engine.epoch(&ch), Some(3));

    // Settle C: it must apply the WINNER, not the loser that arrived first.
    let resolved = c.engine.tick(11_000).expect("c settle");
    assert!(
        count(&resolved, is_membership_changed) == 1,
        "C applied exactly one commit at settle"
    );
    assert_eq!(c.engine.epoch(&ch), Some(3), "C advanced to E+1");

    // STRONG check: epoch-3 traffic from the winner branch decrypts for C. Had C
    // applied the LOSER it would be on a DIFFERENT epoch-3 branch (different keys) and
    // could not decrypt this — so a successful decrypt proves C converged on W, not L.
    let sent = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("on the winner branch")),
            None,
            12_000,
        )
        .expect("a send");
    let got = deliver_all(&sent, &mut c, &a.id, 12_000);
    assert_eq!(
        received(&got),
        Some((&a.id, "on the winner branch")),
        "C decrypts winner-branch traffic => it converged on W, not the loser"
    );
}

/// ORDER INDEPENDENCE: the same convergence holds when the WINNER arrives first — the
/// passive peer still applies the min-hash winner regardless of delivery order.
#[test]
fn passive_peer_converges_on_min_hash_winner_winner_first() {
    use harmony_relay::winner;

    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut c = node("carol");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    add_third(&mut a, &mut b, &mut c, &ch, 2_000);

    let a_commit = a.engine.self_update(&ch, 10_000).expect("a self-update");
    let b_commit = b.engine.self_update(&ch, 10_000).expect("b self-update");
    let ca = first_live_mls(&a_commit);
    let cb = first_live_mls(&b_commit);
    let competitors = [ca.clone(), cb.clone()];
    let w_is_a = winner(&competitors).expect("a winner") == 0;
    let (winning, losing) = if w_is_a {
        (ca.clone(), cb.clone())
    } else {
        (cb.clone(), ca.clone())
    };

    // WINNER first this time.
    deliver_live(&ch, &winning, &mut c, &a.id, 10_100);
    deliver_live(&ch, &losing, &mut c, &a.id, 10_150);
    assert_eq!(c.engine.epoch(&ch), Some(2), "buffered, not applied yet");

    deliver_all(&b_commit, &mut a, &b.id, 10_200);
    deliver_all(&a_commit, &mut b, &a.id, 10_200);

    c.engine.tick(11_000).expect("c settle");
    assert_eq!(c.engine.epoch(&ch), Some(3));

    let sent = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("winner first too")),
            None,
            12_000,
        )
        .expect("a send");
    let got = deliver_all(&sent, &mut c, &a.id, 12_000);
    assert_eq!(received(&got), Some((&a.id, "winner first too")));
}

/// FORGED-COMMIT SKIP: a forged same-epoch commit crafted with a LOWER hash than the
/// authentic winner is tried FIRST by the ascending-hash trial, fails authentication,
/// and is skipped — the authentic winner is applied. A forged low-hash injection cannot
/// hijack the tie-break.
#[test]
fn passive_settle_skips_forged_low_hash_and_applies_authentic_winner() {
    use harmony_relay::CommitId;

    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut c = node("carol");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    add_third(&mut a, &mut b, &mut c, &ch, 2_000); // A, B, C at epoch 2

    // The authentic winner W: A's uncontested self-update (left pending; finalized below).
    let w_commit = a.engine.self_update(&ch, 10_000).expect("a self-update");
    let w = first_live_mls(&w_commit);
    let w_id = CommitId::of(&w);

    // A forged commit (leaf-identity binding violation) with a hash LOWER than W, so the
    // trial-in-hash-order tries it FIRST. Minted by B (a member) without advancing B's
    // own epoch; a fresh attacker key per call randomizes the hash, so a lower one is
    // found almost immediately.
    let forged = loop {
        let f = b
            .engine
            .spoofed_commit_for_test(&ch)
            .expect("mint spoofed commit");
        if CommitId::of(&f) < w_id {
            break f;
        }
    };

    // C (passive) buffers the FORGED (low-hash) commit and then the authentic W.
    deliver_live(&ch, &forged, &mut c, &a.id, 10_100);
    deliver_live(&ch, &w, &mut c, &a.id, 10_150);
    assert_eq!(c.engine.epoch(&ch), Some(2), "buffered, not applied yet");

    // Settle: the forged one is tried first (lower hash) and skipped; W is applied.
    let resolved = c.engine.tick(11_000).expect("c settle");
    assert_eq!(
        count(&resolved, is_membership_changed),
        1,
        "exactly the authentic winner applied"
    );
    assert_eq!(
        c.engine.epoch(&ch),
        Some(3),
        "C advanced via the authentic W"
    );

    // A finalizes its own W uncontested; C decrypts A's epoch-3 traffic (same branch).
    a.engine.tick(15_000).expect("a finalize");
    assert_eq!(a.engine.epoch(&ch), Some(3));
    let sent = a
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("authentic branch")),
            None,
            16_000,
        )
        .expect("a send");
    let got = deliver_all(&sent, &mut c, &a.id, 16_000);
    assert_eq!(received(&got), Some((&a.id, "authentic branch")));
}

/// UNCONTESTED NO-REGRESSION: a SINGLE foreign commit (no competitor) is buffered on a
/// passive peer and still applies after the settle window — membership changes, the peer
/// reaches E+1, and it matches the committer. (The only behavior change is the small
/// added latency.)
#[test]
fn uncontested_foreign_commit_applies_after_settle() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // epoch 1

    let upd = a.engine.self_update(&ch, 5_000).expect("a self-update");
    let at_b = deliver_all(&upd, &mut b, &a.id, 5_000);
    assert_eq!(
        b.engine.epoch(&ch),
        Some(1),
        "the single foreign commit is buffered, not applied on arrival"
    );
    assert_eq!(
        count(&at_b, is_membership_changed),
        0,
        "no membership change at arrival"
    );

    let settled = b.engine.tick(6_000).expect("b settle");
    assert_eq!(
        count(&settled, is_membership_changed),
        1,
        "the uncontested commit applies at the settle resolve"
    );
    assert_eq!(b.engine.epoch(&ch), Some(2));

    a.engine.tick(10_000).expect("a finalize");
    assert_eq!(
        a.engine.epoch(&ch),
        b.engine.epoch(&ch),
        "passive peer matches the committer"
    );

    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("post commit")), None, 11_000)
        .expect("send");
    let got = deliver_all(&sent, &mut b, &a.id, 11_000);
    assert_eq!(received(&got), Some((&a.id, "post commit")));
}

/// REGRESSION GUARD: a catch-up BATCH carrying [commit @ E, app @ E+1] applies the
/// commit IMMEDIATELY (in the SAME `handle_inbound`, no tick), so the app frame decrypts
/// at once. Buffering must NOT leak into the batch path — a batch serves ALREADY-resolved
/// winners in order, and deferring the commit would strand the replay.
#[test]
fn catch_up_batch_commit_is_not_buffered() {
    use harmony_relay::{frame_relay, BufferedFrame, RelayMsg};

    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // epoch 1

    // A commits (epoch-1-framed), finalizes to epoch 2, then sends an app frame @ epoch 2.
    let upd = a.engine.self_update(&ch, 5_000).expect("a self-update");
    let commit_mls = first_live_mls(&upd);
    a.engine.tick(7_000).expect("a finalize"); // A -> epoch 2
    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("after commit")), None, 8_000)
        .expect("send");
    let app_mls = first_live_mls(&sent);

    // B is still at epoch 1 (it never saw the commit live). A catch-up batch carries the
    // commit THEN the app frame encrypted to epoch 2, in seq order.
    let batch = RelayMsg::CatchUpBatch {
        space: ch.clone(),
        instance: relay_instance(),
        head: 1_002,
        after: 0,
        more: false,
        frames: vec![
            BufferedFrame {
                direct: false,
                seq: 1_001,
                bytes: commit_mls,
            },
            BufferedFrame {
                direct: false,
                seq: 1_002,
                bytes: app_mls,
            },
        ],
    };
    let framed = frame_relay(&batch).expect("frame batch");

    // ONE handle_inbound, NO tick.
    let out = b
        .engine
        .handle_inbound(&ch, &a.id, &framed, 9_000)
        .expect("batch");
    assert_eq!(
        b.engine.epoch(&ch),
        Some(2),
        "the batch commit applied immediately (not buffered into the settle window)"
    );
    assert_eq!(
        received(&out),
        Some((&a.id, "after commit")),
        "the app frame decrypted in the same handle_inbound as the commit"
    );
}

/// EPOCH-ADVANCED-BEFORE-SETTLE: if a passive peer catches up to E+1 (via the batch
/// path) while a same-epoch loser is still buffered, the later settle tick finds the
/// buffer STALE (its epoch != current) and DISCARDS it — no apply, no error, no
/// double-advance.
#[test]
fn passive_settle_discards_buffer_when_epoch_advanced() {
    use harmony_relay::winner;

    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut c = node("carol");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    add_third(&mut a, &mut b, &mut c, &ch, 2_000); // A, B, C at epoch 2

    // A, B compete; C (passive) buffers only the LOSER.
    let a_commit = a.engine.self_update(&ch, 10_000).expect("a self-update");
    let b_commit = b.engine.self_update(&ch, 10_000).expect("b self-update");
    let ca = first_live_mls(&a_commit);
    let cb = first_live_mls(&b_commit);
    let w_is_a = winner(&[ca.clone(), cb.clone()]).expect("winner") == 0;
    let losing = if w_is_a { cb.clone() } else { ca.clone() };
    deliver_live(&ch, &losing, &mut c, &a.id, 10_100); // C buffers the loser at epoch 2

    // A and B converge to the winner (epoch 3); the winner is observed in A's relay.
    deliver_all(&b_commit, &mut a, &b.id, 10_200);
    deliver_all(&a_commit, &mut b, &a.id, 10_200);
    assert_eq!(a.engine.epoch(&ch), Some(3));

    // C catches up to epoch 3 via the BATCH path (applies the WINNER immediately) WHILE
    // its loser buffer is still open — no tick yet, so the buffer is not resolved here.
    let request = c.engine.request_catch_up(&ch).expect("catch-up request");
    let served = deliver_all(&request, &mut a, &c.id, 10_300);
    deliver_all(&served, &mut c, &a.id, 10_300);
    assert_eq!(
        c.engine.epoch(&ch),
        Some(3),
        "C caught up to the winner branch"
    );

    // The later settle tick finds the buffer's epoch (2) != current (3): STALE -> discard.
    let ticked = c.engine.tick(11_000).expect("c settle tick");
    assert_eq!(
        count(&ticked, is_membership_changed),
        0,
        "the stale buffer applies NOTHING (no double-advance)"
    );
    assert!(
        !ticked
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::Warning(_))),
        "discarding a stale buffer is silent (no error/warning)"
    );
    assert_eq!(
        c.engine.epoch(&ch),
        Some(3),
        "C stays at the caught-up epoch"
    );

    // And C is on the winner branch: it decrypts A's epoch-3 traffic (never applied L).
    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("winner only")), None, 12_000)
        .expect("send");
    let got = deliver_all(&sent, &mut c, &a.id, 12_000);
    assert_eq!(received(&got), Some((&a.id, "winner only")));
}

/// ALL-FORGED SAFE: a buffer of ONLY forged (unauthenticatable) commits applies
/// nothing, emits a single Warning, and leaves the peer at its epoch — genuinely behind
/// the real network, to be healed by catch-up. The load-bearing safety property: never
/// apply a non-winning authentic commit; applying nothing is always safe.
#[test]
fn all_forged_settle_buffer_applies_nothing_and_warns() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // epoch 1

    // Two DISTINCT forged commits at epoch 1 (each seats an impersonating leaf).
    let f1 = b.engine.spoofed_commit_for_test(&ch).expect("forged 1");
    let f2 = b.engine.spoofed_commit_for_test(&ch).expect("forged 2");
    assert_ne!(f1, f2, "two distinct forged commits");

    // A (passive) buffers both LIVE.
    deliver_live(&ch, &f1, &mut a, &b.id, 5_000);
    deliver_live(&ch, &f2, &mut a, &b.id, 5_001);
    assert_eq!(a.engine.epoch(&ch), Some(1), "buffered, not applied");

    // Resolve: nothing authenticates -> apply nothing, warn, stay at epoch 1.
    let resolved = a.engine.tick(6_000).expect("settle");
    assert!(
        resolved
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::Warning(w) if w.contains("no applicable commit"))),
        "an all-forged buffer surfaces one Warning"
    );
    assert_eq!(
        count(&resolved, is_membership_changed),
        0,
        "no commit applied from an all-forged buffer"
    );
    assert_eq!(
        a.engine.epoch(&ch),
        Some(1),
        "A stays at epoch 1 (not diverged onto a forged branch)"
    );

    // A is not wedged: it still decrypts a normal epoch-1 message afterward.
    let sent = b
        .engine
        .send_op(&ch, Content::Post(Post::text("still works")), None, 7_000)
        .expect("b send");
    let got = deliver_all(&sent, &mut a, &b.id, 7_000);
    assert_eq!(received(&got), Some((&b.id, "still works")));
}

/// ITEM 5: a peer cannot issue its OWN commit while a passive settle buffer is open at
/// the current epoch (the epoch is already contested) — it is refused with
/// `CommitInFlight`, symmetric with refusing a second local commit while one is pending.
/// After the buffer resolves, the local commit succeeds.
#[test]
fn local_commit_refused_while_passive_settle_open() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // epoch 1

    // B (passive) buffers A's live self-update commit.
    let upd = a.engine.self_update(&ch, 5_000).expect("a self-update");
    deliver_all(&upd, &mut b, &a.id, 5_000);

    // While the settle buffer is open, B cannot stage its OWN commit.
    let err = b
        .engine
        .self_update(&ch, 5_100)
        .expect_err("a local commit must be refused while settling");
    assert!(matches!(err, EngineError::CommitInFlight(_)), "got {err:?}");
    assert!(
        !b.engine.has_pending_commit(&ch),
        "the refused commit left nothing pending"
    );

    // After the buffer resolves (the commit applies), B can commit again.
    b.engine.tick(6_000).expect("b settle");
    assert_eq!(b.engine.epoch(&ch), Some(2));
    b.engine
        .self_update(&ch, 7_000)
        .expect("B can commit once the settle resolved");
    assert!(b.engine.has_pending_commit(&ch));
}

/// HIGH-1 L1 / Nit-2: a send issued by a PASSIVE peer WHILE its settle buffer is open is
/// DEFERRED (we are mid-resolution at epoch E while the committers may already be at E+1,
/// which would DROP a frame encrypted at E), and FLUSHES at the converged epoch when the
/// buffer resolves. The open buffer also makes the space report `is_syncing` (Nit-2).
#[test]
fn passive_peer_defers_send_while_settle_buffer_open() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // A, B at epoch 1

    // A self-updates; B (passive) BUFFERS the live commit and stays at epoch 1.
    let upd = a.engine.self_update(&ch, 2_000).expect("a self-update");
    deliver_all(&upd, &mut b, &a.id, 2_100);
    assert_eq!(b.engine.epoch(&ch), Some(1), "B buffered, not applied yet");
    assert!(
        b.engine.is_syncing(&ch),
        "an open settle buffer makes the channel syncing (Nit-2)"
    );

    // B sends WHILE the buffer is open -> deferred (local echo only, nothing on the wire).
    let queued = b
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("sent mid-settle")),
            None,
            2_150,
        )
        .expect("send mid-settle");
    assert!(
        queued.outbound().is_empty(),
        "a send while the settle buffer is open is deferred (no wire frame at E)"
    );
    assert!(
        queued
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::MessageReceived(_))),
        "the deferred send is still local-echoed immediately"
    );

    // The settle tick applies A's commit (epoch 2) and FLUSHES the queued send at the
    // converged epoch.
    let resolved = b.engine.tick(2_200).expect("b settle");
    assert_eq!(b.engine.epoch(&ch), Some(2), "B advanced to E+1 at settle");
    assert!(!b.engine.is_syncing(&ch), "no longer syncing after resolve");
    assert!(
        !resolved.outbound().is_empty(),
        "the deferred send flushed at the converged epoch on resolve"
    );

    // A finalizes its own commit, then decrypts B's flushed (epoch-2) message — proving it
    // was held back from the superseded epoch 1 and shipped only at the converged epoch.
    a.engine.tick(8_000).expect("a finalize");
    assert_eq!(a.engine.epoch(&ch), Some(2));
    let at_a = deliver_all(&resolved, &mut a, &b.id, 8_100);
    assert_eq!(
        received(&at_a),
        Some((&b.id, "sent mid-settle")),
        "A decrypts the flushed message at the converged epoch"
    );
}

// === Store-and-forward catch-up: per-responder cursors (trust-model F1) and
// === byte-bounded windows (DEFERRED.md #103)

/// Every `MessageReceived` text in `step`, in order.
fn texts(step: &EngineStep) -> Vec<String> {
    step.events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::MessageReceived(Message {
                content: Content::Post(post),
                ..
            }) => Some(post.text.clone()),
            _ => None,
        })
        .collect()
}

/// A founds `ch` and adds B then C; all three end at epoch 2 in lock-step.
fn trio(ch: &SpaceId) -> (Node, Node, Node) {
    let mut a = node("alice");
    let mut b = node("bob");
    let mut c = node("carol");
    found_and_add(&mut a, &mut b, ch, 1_000);
    let kp_c = first_key_package(&c.engine.publish_key_package(ch).expect("kp c"));
    let add_c = a.engine.add_member(ch, &kp_c, 2_000).expect("add c");
    deliver_all(&add_c, &mut b, &a.id, 2_000);
    b.engine.tick(3_000).expect("settle b");
    let finalized = a.engine.tick(4_000).expect("tick");
    let welcome = first_welcome(&finalized);
    c.engine
        .join_from_welcome(ch, &welcome, 4_000)
        .expect("c joins");
    assert_eq!(c.engine.epoch(ch), Some(2));
    (a, b, c)
}

/// Rebuild `n`'s engine over its own store and keystore: a restart, which is a new
/// relay run (a fresh [`RelayInstance`]) with an empty in-memory buffer.
fn restart(n: Node, config: EngineConfig) -> Node {
    let id = n.id.clone();
    let (keystore, store) = n.engine.into_parts();
    Node {
        engine: Engine::new(keystore, store, config, relay_instance()).expect("restart"),
        id,
    }
}

/// `requester` pulls everything `responder` has for it over the DIRECT entry
/// points, following `follow_up` exactly as the runner does. Returns the
/// accumulated replay effects and the number of batches it took.
fn direct_catch_up(
    requester: &mut Node,
    responder: &Node,
    ch: &SpaceId,
    now_ms: u64,
) -> (EngineStep, usize) {
    let request = requester.engine.request_catch_up(ch).expect("request");
    let mut frame = request.outbound()[0].frame.clone();
    let mut acc = EngineStep::default();
    let mut batches = 0;
    while let Some(batch) = responder
        .engine
        .answer_catch_up(ch, &frame)
        .expect("answer")
    {
        batches += 1;
        assert!(batches < 10_000, "catch-up must terminate");
        let applied = requester
            .engine
            .apply_catch_up(ch, &batch, now_ms)
            .expect("apply");
        absorb(&mut acc, applied.step);
        match applied.follow_up {
            Some(next) => frame = next,
            None => break,
        }
    }
    (acc, batches)
}

/// F1, honest case: C catches up from B, then B RESTARTS (its buffer counter starts
/// over) and relays new traffic. With one per-space mark C asked the restarted B
/// for "after <old seq>" and got nothing; per-run cursors pull all of it.
#[test]
fn catch_up_from_a_restarted_member_misses_nothing() {
    let ch = space();
    let (mut a, mut b, mut c) = trio(&ch);

    // C is offline; B hears five messages live.
    for i in 0..5u64 {
        let sent = a
            .engine
            .send_op(
                &ch,
                Content::Post(Post::text(format!("before {i}"))),
                None,
                5_000 + i,
            )
            .expect("send");
        deliver_all(&sent, &mut b, &a.id, 5_000 + i);
    }
    let (got, _) = direct_catch_up(&mut c, &b, &ch, 6_000);
    assert_eq!(
        texts(&got),
        (0..5).map(|i| format!("before {i}")).collect::<Vec<_>>()
    );

    // B restarts and hears two more; C is still offline.
    let mut b = restart(b, config());
    for i in 0..2u64 {
        let sent = a
            .engine
            .send_op(
                &ch,
                Content::Post(Post::text(format!("after {i}"))),
                None,
                7_000 + i,
            )
            .expect("send");
        deliver_all(&sent, &mut b, &a.id, 7_000 + i);
    }
    let (got, _) = direct_catch_up(&mut c, &b, &ch, 8_000);
    assert_eq!(
        texts(&got),
        vec!["after 0".to_string(), "after 1".to_string()],
        "the restarted member's frames are not skipped"
    );
    // And once current, there is nothing more to send.
    let request = c.engine.request_catch_up(&ch).expect("request");
    assert!(b
        .engine
        .answer_catch_up(&ch, &request.outbound()[0].frame)
        .expect("answer")
        .is_none());
}

/// #103 over the direct space: a small budget splits the backlog into many
/// windows, every batch fits the budget, and following `follow_up` delivers every
/// message once, in order.
#[test]
fn direct_catch_up_is_byte_bounded_and_completes_through_follow_ups() {
    let ch = space();
    let (mut a, b, mut c) = trio(&ch);
    // Each frame is ~3 KB (a 200-byte post plus its 2 484-byte hybrid MLS
    // signature), so this holds two frames per window.
    let budget = 8_000;
    let mut b = restart(
        b,
        EngineConfig {
            catch_up_direct_budget: budget,
            ..config()
        },
    );
    let mut expected = Vec::new();
    for i in 0..30u64 {
        let text = format!("message {i} {}", "x".repeat(200));
        let sent = a
            .engine
            .send_op(&ch, Content::Post(Post::text(&text)), None, 5_000 + i)
            .expect("send");
        deliver_all(&sent, &mut b, &a.id, 5_000 + i);
        expected.push(text);
    }

    let request = c.engine.request_catch_up(&ch).expect("request");
    let mut frame = request.outbound()[0].frame.clone();
    let mut got = EngineStep::default();
    let mut batches = 0;
    while let Some(batch) = b.engine.answer_catch_up(&ch, &frame).expect("answer") {
        // B's restart re-buffered the add commits from its durable commit buffer
        // (DEFERRED.md #119). They come first, and each is bigger than this tiny
        // budget, so each is served alone (a frame never splits); every window of
        // posts after them fits.
        assert!(
            batch.len() <= budget || texts(&got).is_empty(),
            "batch {batches} is {} bytes",
            batch.len()
        );
        batches += 1;
        let applied = c.engine.apply_catch_up(&ch, &batch, 9_000).expect("apply");
        absorb(&mut got, applied.step);
        match applied.follow_up {
            Some(next) => frame = next,
            None => break,
        }
    }
    assert_eq!(texts(&got), expected);
    assert!(
        batches >= 5,
        "the budget forced several windows, got {batches}"
    );
}

/// The largest `n` for which `send(n)` is accepted (a rejected send mutates
/// nothing, so probing is safe).
fn largest_accepted(mut send: impl FnMut(usize) -> Result<EngineStep, EngineError>) -> EngineStep {
    for n in (1..=MAX_MESSAGE_CONTENT_BYTES).rev() {
        match send(n) {
            Ok(step) => return step,
            Err(EngineError::MessageTooLarge { .. }) => continue,
            Err(e) => panic!("unexpected send error: {e:?}"),
        }
    }
    panic!("no size accepted");
}

/// #103 over gossip with worst-case frames: the longest space name (30 four-byte
/// scalars, which is also the MLS group id inside every frame) and messages at the
/// content cap. Every served batch fits the default gossip budget, carries at least
/// one frame, and the requester's follow-up broadcasts pull everything.
#[test]
fn gossip_catch_up_fits_max_size_frames_and_completes_through_follow_ups() {
    let ch = SpaceId([0xFF; 32]);
    let (mut a, mut b, mut c) = trio(&ch);
    // Enough max-size (~3.3 KB) frames to overflow at least two default budgets, so
    // the follow-up path is exercised whatever the budget is.
    let count = (2 * harmony_engine::CATCH_UP_GOSSIP_BUDGET / MAX_MESSAGE_CONTENT_BYTES + 2) as u64;
    let mut expected = Vec::new();
    let mut total_bytes = 0usize;
    for i in 0..count {
        let now = 5_000 + i;
        let sent = if i % 2 == 0 {
            largest_accepted(|n| {
                a.engine.send_op(
                    &ch,
                    Content::Post(Post::text("t".repeat(n))),
                    Some(u64::MAX),
                    now,
                )
            })
        } else {
            let reply_to = MessageId([7; 32]);
            largest_accepted(|n| {
                a.engine.send_op(
                    &ch,
                    Content::Post(
                        Post::text("r".repeat(n))
                            .with_mentions(Vec::new())
                            .replying_to(reply_to.clone()),
                    ),
                    None,
                    now,
                )
            })
        };
        expected.extend(texts(&sent));
        total_bytes += sent.outbound().iter().map(|o| o.frame.len()).sum::<usize>();
        deliver_all(&sent, &mut b, &a.id, now);
    }
    assert_eq!(expected.len() as u64, count);

    let mut to_b = c.engine.request_catch_up(&ch).expect("request");
    let mut got = EngineStep::default();
    let mut batches = 0;
    loop {
        let served = deliver_all(&to_b, &mut b, &c.id, 9_000);
        let Some(out) = served.outbound().into_iter().next() else {
            break;
        };
        assert_eq!(served.outbound().len(), 1);
        assert!(
            out.frame.len() <= harmony_engine::CATCH_UP_GOSSIP_BUDGET,
            "a {}-byte batch would not cross gossip",
            out.frame.len()
        );
        match harmony_relay::decode_frame(&out.frame).expect("decode") {
            harmony_relay::InboundFrame::Relay(harmony_relay::RelayMsg::CatchUpBatch {
                frames,
                ..
            }) => assert!(!frames.is_empty()),
            other => panic!("expected a batch, got {other:?}"),
        }
        batches += 1;
        assert!(batches < 100, "catch-up must terminate");
        let mut replayed = deliver_all(&served, &mut c, &b.id, 9_000);
        let follow_up = replayed.take_outbound();
        absorb(
            &mut got,
            EngineStep {
                events: replayed.events,
                ..EngineStep::default()
            },
        );
        // The only frame C emits is its follow-up request.
        to_b = EngineStep {
            effects: follow_up.into_iter().map(Effect::Broadcast).collect(),
            ..EngineStep::default()
        };
        if to_b.outbound().is_empty() {
            break;
        }
    }
    assert_eq!(texts(&got), expected, "every max-size message arrives once");
    let min_batches = total_bytes.div_ceil(harmony_engine::CATCH_UP_GOSSIP_BUDGET);
    assert!(
        batches >= min_batches.max(2),
        "{batches} batches for {total_bytes} bytes: windows must be cut at the budget"
    );
}

/// A relay message naming another space than the one it arrived on is refused
/// (it would serve one space's buffer onto another's carrier, or move one
/// space's cursor while replaying against another's group), and the direct entry
/// points refuse the wrong message kind.
#[test]
fn catch_up_messages_are_bound_to_their_carrier_space() {
    let ch = space();
    let other = SpaceId::from_label("other");
    let (mut a, mut b, mut c) = trio(&ch);
    a.engine.create_space(&other, "test").expect("other");
    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("hi")), None, 5_000)
        .expect("send");
    deliver_all(&sent, &mut b, &a.id, 5_000);

    let request = c.engine.request_catch_up(&ch).expect("request");
    let frame = &request.outbound()[0].frame;
    assert!(matches!(
        b.engine.handle_inbound(&other, &c.id, frame, 6_000),
        Err(EngineError::CatchUpSpaceMismatch { .. })
    ));
    assert!(matches!(
        b.engine.answer_catch_up(&other, frame),
        Err(EngineError::CatchUpSpaceMismatch { .. })
    ));

    let batch = b
        .engine
        .answer_catch_up(&ch, frame)
        .expect("answer")
        .expect("a batch");
    assert!(matches!(
        c.engine.apply_catch_up(&other, &batch, 6_000),
        Err(EngineError::CatchUpSpaceMismatch { .. })
    ));
    assert!(matches!(
        b.engine.answer_catch_up(&ch, &batch),
        Err(EngineError::UnexpectedFrame(_))
    ));
    assert!(matches!(
        c.engine.apply_catch_up(&ch, frame, 6_000),
        Err(EngineError::UnexpectedFrame(_))
    ));
    // The refusals moved nothing: the real batch still applies.
    let applied = c.engine.apply_catch_up(&ch, &batch, 6_000).expect("apply");
    assert_eq!(texts(&applied.step), vec!["hi".to_string()]);
}

// === Restart mid-commit (DEFERRED.md #6c) ===

/// B stages a self-update and goes down before anyone sees it. On restart the commit
/// is RESUMED (not discarded): the first tick re-broadcasts it and restarts its settle
/// window, it finalizes uncontested, and both peers converge on it.
#[test]
fn restart_mid_commit_resumes_the_staged_commit() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let _never_delivered = b.engine.self_update(&ch, 7_000).expect("stage");
    let mut b = restart(b, config());
    assert!(
        b.engine.has_pending_commit(&ch),
        "the staged commit was revived"
    );
    assert_eq!(b.engine.epoch(&ch), Some(1));

    // First tick: re-broadcast, settle window restarted (a tick far past the ORIGINAL
    // issue time must not finalize it — we could not hear competitors while down).
    let rearmed = b.engine.tick(60_000).expect("first tick");
    assert_eq!(non_signal(&rearmed).len(), 1, "the commit is re-broadcast");
    assert!(
        b.engine.has_pending_commit(&ch),
        "not finalized on the re-arm tick"
    );
    assert_eq!(count(&rearmed, is_finalized), 0);

    deliver_all(&rearmed, &mut a, &b.id, 60_000);
    a.engine.tick(60_100).expect("a applies (passive settle)");
    let done = b.engine.tick(61_000).expect("settle window elapsed");
    assert_eq!(count(&done, is_finalized), 1);
    assert_eq!(a.engine.epoch(&ch), Some(2));
    assert_eq!(b.engine.epoch(&ch), Some(2));

    let sent = b
        .engine
        .send_op(&ch, Content::Post(Post::text("converged")), None, 62_000)
        .expect("send");
    let at_a = deliver_all(&sent, &mut a, &b.id, 62_000);
    assert_eq!(received(&at_a), Some((&b.id, "converged")));
}

/// The fork case: B's commit REACHED the network (A applied it) before B went down.
/// After restart, catch-up replays B's own commit back to it; B recognises the commit
/// it holds staged, finalizes it, and is on A's epoch-2 branch — decrypting A's
/// traffic — instead of being unable to process its own commit forever (or minting a
/// divergent epoch 2 with a fresh commit).
#[test]
fn restart_mid_commit_finalizes_when_catch_up_replays_our_own_commit() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let staged = b.engine.self_update(&ch, 7_000).expect("stage");
    deliver_all(&staged, &mut a, &b.id, 7_000);
    a.engine.tick(8_000).expect("a applies b's commit");
    assert_eq!(a.engine.epoch(&ch), Some(2));

    let mut b = restart(b, config());
    assert!(b.engine.has_pending_commit(&ch));

    // A talks at epoch 2; B is behind and pulls catch-up from A.
    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("at 2")), None, 9_000)
        .expect("send");
    deliver_all(&sent, &mut b, &a.id, 9_000);
    let request = b.engine.request_catch_up(&ch).expect("request");
    let batch = deliver_all(&request, &mut a, &b.id, 9_500);
    let applied = deliver_all(&batch, &mut b, &a.id, 9_500);

    assert_eq!(count(&applied, is_finalized), 1, "own commit confirmed");
    assert!(!b.engine.has_pending_commit(&ch));
    assert_eq!(b.engine.epoch(&ch), Some(2), "B is on A's branch");
    assert_eq!(received(&applied), Some((&a.id, "at 2")));

    let reply = b
        .engine
        .send_op(&ch, Content::Post(Post::text("back")), None, 10_000)
        .expect("send");
    let at_a = deliver_all(&reply, &mut a, &b.id, 10_000);
    assert_eq!(received(&at_a), Some((&b.id, "back")));
}

/// An add staged just before a restart keeps its Welcome ROUTE: when the resumed
/// commit finalizes, the Welcome comes back with the host's opaque route, so it can
/// still be delivered, and the invitee joins with it.
#[test]
fn restart_mid_add_keeps_the_welcome_route() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&ch, "test").expect("create");
    let kp = first_key_package(&b.engine.publish_key_package(&ch).expect("kp"));
    let route = PeerHint(vec![7, 7, 7]);
    a.engine
        .add_member_routed(&ch, &kp, Some(route.clone()), 1_000)
        .expect("add");

    let mut a = restart(a, config());
    // Alice is alone in the space, so the first tick re-arms AND finalizes the
    // revived add (nobody else could commit at this epoch).
    let finalized = a.engine.tick(50_000).expect("re-arm and finalize");
    let (welcome, got_route) = finalized
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, route, .. } => Some((bytes.clone(), route.clone())),
            KeyExchange::KeyPackage { .. } => None,
        })
        .expect("welcome released");
    assert_eq!(got_route, Some(route));
    b.engine
        .join_from_welcome(&ch, &welcome, 51_000)
        .expect("b joins with the revived welcome");
    assert_eq!(b.engine.epoch(&ch), a.engine.epoch(&ch));
}

// === Message edit / delete-for-everyone / typing ===

/// The newest logged message in `node`'s history for `ch`.
fn last_logged(node: &Node, ch: &SpaceId) -> Message {
    node.engine
        .history(ch)
        .expect("history")
        .last()
        .cloned()
        .expect("a logged message")
}

/// An edit rides the framed path to the peer intact, and a delete-for-everyone
/// erases the target AND its edits from both logs while the delete itself stays
/// logged (so a later redelivery of the target can still be hidden).
#[test]
fn edit_then_delete_for_everyone_reaches_the_peer_and_erases_the_target() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("helo")), None, 5_000)
        .expect("send");
    deliver_all(&sent, &mut b, &a.id, 5_000);
    let target = last_logged(&a, &ch).id;

    let edit = a
        .engine
        .send_op(
            &ch,
            Content::Edit {
                target: target.clone(),
                text: "hello @bob".to_string(),
                mentions: vec![b.id.clone()],
            },
            None,
            6_000,
        )
        .expect("edit");
    let got = deliver_all(&edit, &mut b, &a.id, 6_000);
    let received = got
        .events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(m.clone()),
            _ => None,
        })
        .expect("the edit is delivered");
    assert_eq!(received.author, a.id);
    assert!(matches!(
        &received.content,
        Content::Edit { target: t, text, mentions }
            if *t == target && text == "hello @bob" && mentions == &vec![b.id.clone()]
    ));
    let edit_id = received.id.clone();

    let delete = a
        .engine
        .send_op(
            &ch,
            Content::Delete {
                target: target.clone(),
            },
            None,
            7_000,
        )
        .expect("delete");
    assert_eq!(
        deleted_ids(&delete),
        vec![target.clone(), edit_id.clone()],
        "the sender erases the target and its edit at once"
    );
    let got = deliver_all(&delete, &mut b, &a.id, 7_000);
    assert_eq!(deleted_ids(&got), vec![target.clone(), edit_id]);

    for node in [&a, &b] {
        let history = node.engine.history(&ch).expect("history");
        assert_eq!(history.len(), 1, "only the delete itself stays logged");
        assert!(matches!(&history[0].content, Content::Delete { target: t } if *t == target));
    }
}

/// Erasure does not depend on arrival order: when a delete reaches B BEFORE its
/// target and the target's edit (catch-up reorders frames), B never logs or
/// surfaces either of them; only the delete is kept.
#[test]
fn a_delete_that_arrives_first_still_erases_its_target_and_edits() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let post = a
        .engine
        .send_op(&ch, Content::Post(Post::text("oops")), None, 5_000)
        .expect("send");
    let target = last_logged(&a, &ch).id;
    let edit = a
        .engine
        .send_op(
            &ch,
            Content::Edit {
                target: target.clone(),
                text: "oops!".to_string(),
                mentions: vec![],
            },
            None,
            6_000,
        )
        .expect("edit");
    let delete = a
        .engine
        .send_op(
            &ch,
            Content::Delete {
                target: target.clone(),
            },
            None,
            7_000,
        )
        .expect("delete");

    let first = deliver_all(&delete, &mut b, &a.id, 7_000);
    assert!(deleted_ids(&first).is_empty(), "nothing to erase yet");
    for late in [&post, &edit] {
        let got = deliver_all(late, &mut b, &a.id, 7_500);
        assert!(
            !got.events
                .iter()
                .any(|e| matches!(e, EngineEvent::MessageReceived(_))),
            "a deleted post or its edit is never surfaced"
        );
    }
    let history = b.engine.history(&ch).expect("history");
    assert_eq!(history.len(), 1, "only the delete is logged");
    assert!(matches!(&history[0].content, Content::Delete { target: t } if *t == target));
    // The late frames still advanced B's clock, so B's next send orders after them.
    let next = b
        .engine
        .send_op(&ch, Content::Post(Post::text("ok")), None, 8_000)
        .expect("send");
    assert!(received_logical(&next).expect("echo") > history[0].time.logical);
}

/// `send_op` runs the validation table and refuses the decode-only placeholder,
/// both before the clock ticks or anything is logged or sent.
#[test]
fn send_op_refuses_invalid_and_placeholder_content_without_side_effects() {
    let ch = space();
    let mut a = node("alice");
    a.engine.create_space(&ch, "test").expect("create");
    let first = a
        .engine
        .send_op(&ch, Content::Post(Post::text("one")), None, 5_000)
        .expect("send");
    let before = received_logical(&first).expect("echo");

    let empty = a
        .engine
        .send_op(&ch, Content::Post(Post::default()), None, 5_100);
    assert!(
        matches!(
            empty,
            Err(EngineError::InvalidContent(
                harmony_core_types::ContentError::EmptyPost
            ))
        ),
        "{empty:?}"
    );
    let bad_emoji = a.engine.send_op(
        &ch,
        Content::Reaction(Reaction {
            target: MessageId([1u8; 32]),
            emoji: EmojiRef::Unicode(String::new()),
            op: ReactionOp::Add,
        }),
        None,
        5_200,
    );
    assert!(matches!(bad_emoji, Err(EngineError::InvalidContent(_))));
    let unknown = a.engine.send_op(
        &ch,
        Content::Unknown {
            kind: 77,
            raw: vec![1, 2],
        },
        None,
        5_300,
    );
    assert!(matches!(unknown, Err(EngineError::UnsendableContent(77))));

    assert_eq!(a.engine.history(&ch).expect("history").len(), 1);
    let next = a
        .engine
        .send_op(&ch, Content::Post(Post::text("two")), None, 5_400)
        .expect("send");
    assert_eq!(
        received_logical(&next),
        Some(before + 1),
        "no refused op consumed a tick"
    );
}

/// Edit and delete are refused for a message we did not write, for a missing
/// message, and (for edit) for a file, all before anything is sent.
#[test]
fn edit_and_delete_are_refused_for_foreign_missing_or_file_messages() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let sent = a
        .engine
        .send_op(&ch, Content::Post(Post::text("mine")), None, 5_000)
        .expect("send");
    deliver_all(&sent, &mut b, &a.id, 5_000);
    let alices = last_logged(&b, &ch).id;

    let refused =
        |r: Result<EngineStep, EngineError>| matches!(r, Err(EngineError::NotRevisable { .. }));
    assert!(refused(b.engine.send_op(
        &ch,
        Content::Edit {
            target: alices.clone(),
            text: "x".to_string(),
            mentions: vec![]
        },
        None,
        6_000
    )));
    assert!(refused(b.engine.send_op(
        &ch,
        Content::Delete {
            target: alices.clone()
        },
        None,
        6_000
    )));
    let missing = MessageId([7u8; 32]);
    assert!(refused(a.engine.send_op(
        &ch,
        Content::Edit {
            target: missing.clone(),
            text: "x".to_string(),
            mentions: vec![]
        },
        None,
        6_000
    )));
    assert!(refused(a.engine.send_op(
        &ch,
        Content::Delete { target: missing },
        None,
        6_000
    )));

    let file = FileRef {
        hash: [9u8; 32],
        size: 3,
        name: "a.txt".to_string(),
        mime: "text/plain".to_string(),
    };
    a.engine
        .send_op(&ch, Content::Post(Post::file(file)), None, 6_500)
        .expect("send file");
    let file_id = last_logged(&a, &ch).id;
    assert!(refused(a.engine.send_op(
        &ch,
        Content::Edit {
            target: file_id.clone(),
            text: "x".to_string(),
            mentions: vec![]
        },
        None,
        7_000
    )));
    // A file can still be deleted.
    a.engine
        .send_op(&ch, Content::Delete { target: file_id }, None, 7_000)
        .expect("delete file");
    // Nothing refused reached B's log.
    assert_eq!(b.engine.history(&ch).expect("history").len(), 1);
}

/// A member cannot erase someone ELSE's message by sending a delete for it: the
/// delete is logged (the app ignores it, since the authors differ) but the target
/// stays in the log.
#[test]
fn a_delete_for_someone_elses_message_erases_nothing() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let sent = b
        .engine
        .send_op(&ch, Content::Post(Post::text("bob's")), None, 5_000)
        .expect("send");
    deliver_all(&sent, &mut a, &b.id, 5_000);
    let bobs = last_logged(&b, &ch).id;

    // A crafts a correctly addressed delete of B's message, authored by A.
    let content = Content::Delete {
        target: bobs.clone(),
    };
    let logical = 50;
    let forged = Message {
        id: Engine::<MemoryStore>::message_id_for_test(&a.id, &ch, logical, &content).expect("id"),
        space: ch.clone(),
        author: a.id.clone(),
        time: harmony_core_types::SendTime {
            logical,
            wall_clock_ms: 6_000,
        },
        content,
        lifetime_ms: None,
    };
    let frame = a
        .engine
        .encrypt_payload_for_test(&ch, &AppPayload::Chat(forged))
        .expect("encrypt");
    let got = deliver_all(&one(frame), &mut b, &a.id, 6_000);
    assert!(deleted_ids(&got).is_empty(), "nothing is erased");
    assert!(
        b.engine.message(&ch, &bobs).expect("lookup").is_some(),
        "B's message survives"
    );
}

/// An edit of a disappearing message expires when the message does, never later.
#[test]
fn an_edit_inherits_the_targets_remaining_lifetime() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    a.engine
        .send_op(&ch, Content::Post(Post::text("brief")), Some(10_000), 5_000)
        .expect("send");
    let target = last_logged(&a, &ch);
    a.engine
        .send_op(
            &ch,
            Content::Edit {
                target: target.id.clone(),
                text: "briefer".to_string(),
                mentions: vec![],
            },
            None,
            8_000,
        )
        .expect("edit");
    let edit = last_logged(&a, &ch);
    assert_eq!(edit.expires_at(), target.expires_at());
    // Once the target has expired it can no longer be edited.
    assert!(matches!(
        a.engine.send_op(
            &ch,
            Content::Edit {
                target: target.id,
                text: "late".to_string(),
                mentions: vec![]
            },
            None,
            15_000
        ),
        Err(EngineError::NotRevisable { .. })
    ));
}

/// A typing beat reaches the peer as a `Typing` event and, like every ephemeral
/// beat, is never logged.
#[test]
fn typing_beat_is_surfaced_and_not_logged() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let beat = a
        .engine
        .send_typing(&ch, ChannelId::GENERAL, 5_000)
        .expect("typing");
    let got = deliver_all(&beat, &mut b, &a.id, 5_000);
    assert!(got.events.iter().any(|e| matches!(
        e,
        EngineEvent::Typing { space: c, identity, .. } if *c == ch && *identity == a.id
    )));
    assert!(a.engine.history(&ch).expect("history").is_empty());
    assert!(b.engine.history(&ch).expect("history").is_empty());
}

/// A watching beat names the sharers a device watches: the receiver learns whether
/// it names THEM, from which device, and nothing is logged. Too many sharers is
/// refused on send.
#[test]
fn watching_beat_tells_a_sharer_who_watches() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let watching = |step: &EngineStep| {
        step.events
            .iter()
            .filter_map(|e| match e {
                EngineEvent::WatchBeat {
                    space,
                    identity,
                    device,
                    watching_us,
                    sent_ms,
                } if *space == ch => Some((identity.clone(), *device, *watching_us, *sent_ms)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };

    let beat = b
        .engine
        .send_watching(&ch, std::slice::from_ref(&a.id), 5_000)
        .expect("watch");
    let got = deliver_all(&beat, &mut a, &b.id, 5_000);
    assert_eq!(
        watching(&got),
        vec![(b.id.clone(), b.engine.device_id(), true, 5_000)]
    );

    // Stopping is an empty list: still from bob's device, no longer naming alice.
    let stop = b.engine.send_watching(&ch, &[], 6_000).expect("stop");
    let got = deliver_all(&stop, &mut a, &b.id, 6_000);
    assert_eq!(
        watching(&got),
        vec![(b.id.clone(), b.engine.device_id(), false, 6_000)]
    );
    assert!(a.engine.history(&ch).expect("history").is_empty());

    let many: Vec<IdentityId> = (0..=harmony_core_types::MAX_WATCHED_SHARES as u8)
        .map(|n| IdentityId([n; 32]))
        .collect();
    assert!(matches!(
        b.engine.send_watching(&ch, &many, 7_000),
        Err(EngineError::TooManyWatched(_))
    ));
}

// === Signal lane ===

/// Beats ride the signal lane: tagged `TAG_SIGNAL`, delivered as events, and never
/// in the log. A member removed by a commit can no longer inject one, even sealed
/// under the epoch it still held.
#[test]
fn signals_are_delivered_and_a_removed_member_cannot_send_them() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let beat = b
        .engine
        .send_member_state(&ch, true, 5_000)
        .expect("presence");
    assert_eq!(beat.outbound().len(), 1);
    assert_eq!(beat.outbound()[0].frame[0], harmony_relay::TAG_SIGNAL);
    let got = deliver_all(&beat, &mut a, &b.id, 5_000);
    assert!(got.events.iter().any(|e| matches!(
        e,
        EngineEvent::PresenceChanged { identity, online: true, .. } if identity == &b.id
    )));
    let typing = b
        .engine
        .send_typing(&ch, ChannelId::GENERAL, 5_100)
        .expect("typing");
    let got = deliver_all(&typing, &mut a, &b.id, 5_100);
    assert!(got
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::Typing { identity, .. } if identity == &b.id)));
    assert!(a.engine.history(&ch).expect("history").is_empty());

    // B seals a goodbye while still a member; A then removes B.
    let held = b.engine.send_member_state(&ch, false, 6_000).expect("held");
    a.engine.remove_member(&ch, &b.id, 7_000).expect("remove b");
    a.engine.tick(9_000).expect("finalize");

    for (step, now) in [
        (held, 10_000),
        (
            b.engine.send_member_state(&ch, true, 10_100).expect("s"),
            10_100,
        ),
    ] {
        let out = deliver_all(&step, &mut a, &b.id, now);
        assert!(
            out.events.iter().any(is_dropped),
            "a removed member's signal is dropped"
        );
        assert!(!out.events.iter().any(|e| matches!(
            e,
            EngineEvent::PresenceChanged { .. } | EngineEvent::StatusChanged { .. }
        )));
    }
}

// === Oversized commits are refused, not forked ===

fn node_with(name: &str, config: EngineConfig) -> Node {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore =
        Keystore::create(dir.path().join("keystore.json"), name, "pw").expect("keystore");
    let id = keystore.identity();
    let engine = Engine::new(keystore, MemoryStore::new(), config, relay_instance()).expect("new");
    Node { engine, id }
}

#[test]
fn a_commit_over_the_carrier_limit_is_rolled_back_with_a_typed_error() {
    let ch = space();
    // A commit frame limit far below any real commit (the smallest is a few KB).
    let mut alice = node_with(
        "alice",
        EngineConfig {
            max_commit_frame_bytes: 64,
            ..config()
        },
    );
    let mut bob = node("bob");
    alice.engine.create_space(&ch, "test").expect("create");
    let epoch = alice.engine.epoch(&ch);
    let kp = first_key_package(&bob.engine.publish_key_package(&ch).expect("kp"));

    for attempt in [
        alice.engine.add_member(&ch, &kp, 1_000),
        alice.engine.self_update(&ch, 1_000),
        alice.engine.remove_member(&ch, &bob.id, 1_000),
    ] {
        match attempt {
            Err(EngineError::CommitTooLarge { what, len, max, .. }) => {
                assert_eq!(what, "commit");
                assert!(len > max);
                assert_eq!(max, 64);
            }
            // Removing a non-member fails before any commit is built.
            Err(EngineError::Crypto(_)) => {}
            other => panic!("expected CommitTooLarge, got {other:?}"),
        }
        // Nothing staged, nothing broadcast, epoch unchanged: no fork.
        assert!(!alice.engine.has_pending_commit(&ch));
        assert_eq!(alice.engine.epoch(&ch), epoch);
    }
    // A tick long after does not finalize anything either.
    let step = alice.engine.tick(100_000).expect("tick");
    assert!(non_signal(&step).is_empty());
    assert_eq!(alice.engine.epoch(&ch), epoch);

    // The space still works: chat goes out at the unchanged epoch.
    let sent = alice
        .engine
        .send_op(&ch, Content::Post(Post::text("still here")), None, 100_100)
        .expect("send");
    assert_eq!(sent.outbound().len(), 1);
}

#[test]
fn a_welcome_over_the_direct_limit_rolls_the_add_back() {
    let ch = space();
    let mut alice = node_with(
        "alice",
        EngineConfig {
            max_welcome_bytes: 64,
            ..config()
        },
    );
    let mut bob = node("bob");
    alice.engine.create_space(&ch, "test").expect("create");
    let kp = first_key_package(&bob.engine.publish_key_package(&ch).expect("kp"));
    match alice.engine.add_member(&ch, &kp, 1_000) {
        Err(EngineError::CommitTooLarge { what, .. }) => assert_eq!(what, "welcome"),
        other => panic!("expected CommitTooLarge, got {other:?}"),
    }
    assert!(!alice.engine.has_pending_commit(&ch));
    // A self-update (no Welcome) is unaffected by the Welcome limit.
    alice.engine.self_update(&ch, 2_000).expect("self update");
    assert!(alice.engine.has_pending_commit(&ch));
}

#[test]
fn the_default_limits_admit_a_normal_add() {
    let ch = space();
    let mut alice = node("alice");
    let mut bob = node("bob");
    alice.engine.create_space(&ch, "test").expect("create");
    let kp = first_key_package(&bob.engine.publish_key_package(&ch).expect("kp"));
    alice.engine.add_member(&ch, &kp, 1_000).expect("add");
    let w = first_welcome(&alice.engine.tick(5_000).expect("tick"));
    bob.engine.join_from_welcome(&ch, &w, 5_000).expect("join");
    assert_eq!(alice.engine.epoch(&ch), bob.engine.epoch(&ch));
}

// === Paged history ===

#[test]
fn history_page_returns_a_window_with_its_dependants_and_says_when_more_remain() {
    let ch = space();
    let mut alice = node("alice");
    alice.engine.create_space(&ch, "test").expect("create");
    for i in 0..10u64 {
        alice
            .engine
            .send_op(
                &ch,
                Content::Post(Post::text(format!("p{i}"))),
                None,
                1_000 + i,
            )
            .expect("send");
    }
    let ids: Vec<MessageId> = alice
        .engine
        .history(&ch)
        .expect("history")
        .into_iter()
        .map(|m| m.id)
        .collect();
    assert_eq!(ids.len(), 10);
    // A reaction on the 7th post, sent after every post.
    alice
        .engine
        .send_op(
            &ch,
            Content::Reaction(Reaction {
                target: ids[6].clone(),
                emoji: EmojiRef::Unicode("👍".into()),
                op: ReactionOp::Add,
            }),
            None,
            2_000,
        )
        .expect("react");

    // Newest 4 posts (6..=9) and the reaction on post 6.
    let page = alice
        .engine
        .history_page(&ch, &ChannelId::GENERAL, None, 4)
        .expect("page");
    assert!(page.more);
    let posts: Vec<_> = page
        .messages
        .iter()
        .filter(|m| m.content.post().is_some())
        .map(|m| m.id.clone())
        .collect();
    assert_eq!(posts, ids[6..].to_vec());
    assert_eq!(page.messages.len(), 5, "the reaction rides with its target");
    assert!(page
        .messages
        .windows(2)
        .all(|w| w[0].time.logical <= w[1].time.logical));

    // The next page starts before the oldest line shown and runs out.
    let oldest = page
        .messages
        .iter()
        .find(|m| m.id == ids[6])
        .expect("oldest line");
    let older = alice
        .engine
        .history_page(
            &ch,
            &ChannelId::GENERAL,
            Some((oldest.time.logical, &oldest.id)),
            10,
        )
        .expect("older");
    assert!(!older.more);
    let older_posts: Vec<_> = older.messages.iter().map(|m| m.id.clone()).collect();
    assert_eq!(older_posts, ids[..6].to_vec());
    // A reply to the oldest post, sent last: its page carries the quoted target
    // on the side, not as a line of the page.
    alice
        .engine
        .send_op(
            &ch,
            Content::Post(Post::text("re").replying_to(ids[0].clone())),
            None,
            3_000,
        )
        .expect("reply");
    let page = alice
        .engine
        .history_page(&ch, &ChannelId::GENERAL, None, 1)
        .expect("reply page");
    assert_eq!(page.messages.len(), 1);
    assert_eq!(
        page.reply_targets
            .iter()
            .map(|m| m.id.clone())
            .collect::<Vec<_>>(),
        vec![ids[0].clone()]
    );
    // Another channel's page is empty; nothing leaks across.
    let empty = alice
        .engine
        .history_page(&ch, &ChannelId([7; 32]), None, 10)
        .expect("empty");
    assert!(empty.messages.is_empty() && !empty.more);
}

/// F8 (docs/trust-model.md): a member could stamp an op with a Lamport time near
/// `u64::MAX`. Every receiver's clock would saturate there, so every later op
/// would carry the same time and order by id alone, and the forged op would win
/// every "newest wins" fold (renames, topics, pins) for good. An op stamped past
/// [`harmony_engine::MAX_LOGICAL`] is dropped, and the clock does not move.
#[test]
fn an_op_from_the_far_future_is_dropped_and_does_not_pin_the_clock() {
    let ch = space();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    let forged = Message {
        id: MessageId([0u8; 32]),
        space: ch.clone(),
        author: a.id.clone(),
        time: harmony_core_types::SendTime {
            logical: u64::MAX - 1,
            wall_clock_ms: 6_000,
        },
        content: Content::Post(Post::text("from the end of time")),
        lifetime_ms: None,
    };
    let frame = a
        .engine
        .encrypt_payload_for_test(&ch, &AppPayload::Chat(forged))
        .expect("encrypt");
    deliver_all(&one(frame), &mut b, &a.id, 6_000);
    assert!(
        b.engine.history(&ch).expect("history").is_empty(),
        "the far-future op is not stored"
    );

    // Bob's next op is stamped from his own clock, far below the cap.
    let sent = b
        .engine
        .send_op(&ch, Content::Post(Post::text("still sane")), None, 7_000)
        .expect("send");
    let mine = b.engine.history(&ch).expect("history");
    assert_eq!(mine.len(), 1);
    assert!(mine[0].time.logical < b.engine.current_logical_cap(&ch));
    let _ = sent;
}
