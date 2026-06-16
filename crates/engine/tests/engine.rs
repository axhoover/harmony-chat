//! Deterministic, in-memory integration tests for `harmony-engine`.
//!
//! No async, no network, no real clock: every test wires up two or three engines
//! (each a `MemoryStore` + real crypto/relay + a real unlocked keystore) and a
//! HARNESS that shuttles each [`Outbound`] into another engine's
//! [`Engine::handle_inbound`]. Time is the caller-supplied `now_ms`. This is the
//! whole point of the sans-io design — the ordering / conflict / catch-up logic
//! is provable without spinning up iroh or a window.

use harmony_core_types::{ChannelId, Content, IdentityId, Message};
use harmony_engine::{
    CommitIntent, Engine, EngineConfig, EngineError, EngineEvent, EngineStep, KeyExchange,
};
use harmony_identity::Keystore;
use harmony_store::MemoryStore;

/// Small settle window so a single `tick` past the issue time finalizes.
fn config() -> EngineConfig {
    EngineConfig {
        settle_window_ms: 1_000,
        ttl_ms: 60_000,
        relay_enabled: true,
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
    let engine = Engine::new(keystore, MemoryStore::new(), config()).expect("engine::new");
    Node { engine, id }
}

fn channel() -> ChannelId {
    ChannelId("general".to_string())
}

// === Harness ===

/// Route every [`Outbound`] in `step` into `to`'s `handle_inbound`, accumulating
/// the resulting effects. `from` is the (untrusted) transport-neighbour hint.
fn deliver_all(step: &EngineStep, to: &mut Node, from: &IdentityId, now_ms: u64) -> EngineStep {
    let mut acc = EngineStep::default();
    for out in &step.outbound {
        let produced = to
            .engine
            .handle_inbound(&out.channel, from, &out.frame, now_ms)
            .expect("handle_inbound");
        absorb(&mut acc, produced);
    }
    acc
}

fn absorb(acc: &mut EngineStep, step: EngineStep) {
    acc.events.extend(step.events);
    acc.outbound.extend(step.outbound);
    acc.key_exchange.extend(step.key_exchange);
}

fn first_key_package(step: &EngineStep) -> Vec<u8> {
    step.key_exchange
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            KeyExchange::Welcome { .. } => None,
        })
        .expect("a published key package")
}

fn first_welcome(step: &EngineStep) -> Vec<u8> {
    step.key_exchange
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            KeyExchange::KeyPackage { .. } => None,
        })
        .expect("a released welcome")
}

/// The first `MessageReceived` event's (author, text).
fn received(step: &EngineStep) -> Option<(&IdentityId, &str)> {
    step.events.iter().find_map(|e| match e {
        EngineEvent::MessageReceived(Message {
            author,
            content: Content::Text(text),
            ..
        }) => Some((author, text.as_str())),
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

/// A founds `ch`, B publishes a key package, A adds B and ticks to finalize, B
/// joins from the released welcome. Leaves A and B active at epoch 1, lock-step.
fn found_and_add(a: &mut Node, b: &mut Node, ch: &ChannelId, now: u64) {
    a.engine.create_channel(ch).expect("create");
    let published = b.engine.publish_key_package(ch).expect("publish kp");
    let kp = first_key_package(&published);
    a.engine.add_member(ch, &kp, now).expect("add b");
    // Uncontested: the settle window finalizes it and releases B's welcome.
    let finalized = a.engine.tick(now + 5_000).expect("tick");
    let welcome = first_welcome(&finalized);
    b.engine.join_from_welcome(ch, &welcome).expect("b joins");
}

// === 1. Two-party happy path ===

#[test]
fn two_party_happy_path() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    assert_eq!(a.engine.epoch(&ch), Some(1));
    assert_eq!(b.engine.epoch(&ch), Some(1));

    // A sends; the local echo is authored by A.
    let sent = a.engine.send_text(&ch, "hello bob", 5_000).expect("send");
    assert_eq!(received(&sent), Some((&a.id, "hello bob")));

    // B receives it with the correct author (verified against the MLS sender).
    let got = deliver_all(&sent, &mut b, &a.id, 5_000);
    assert_eq!(received(&got), Some((&a.id, "hello bob")));

    // And B's durable log has exactly that one message.
    let history = b.engine.history(&ch).expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].author, a.id);
    assert!(matches!(&history[0].content, Content::Text(t) if t == "hello bob"));
}

// === 2. Conflict convergence ===

#[test]
fn concurrent_commits_converge_and_still_message() {
    let ch = channel();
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
        .send_text(&ch, "after convergence", 6_000)
        .expect("send");
    let got = deliver_all(&sent, &mut b, &a.id, 6_000);
    assert_eq!(received(&got), Some((&a.id, "after convergence")));
}

// === 3. Settle-window finalization ===

#[test]
fn pending_commit_finalizes_only_after_the_settle_window() {
    let ch = channel();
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
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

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

    // The loser converged onto the winner's epoch (2), and its own add did NOT
    // take effect yet.
    assert_eq!(loser.engine.epoch(&ch), Some(2));

    // The HOST chooses to re-originate the intent on the new epoch; now it lands.
    loser
        .engine
        .add_member(&ch, &loser_kp, 7_000)
        .expect("re-issue add");
    let refinal = loser.engine.tick(9_000).expect("tick");
    assert_eq!(count(&refinal, is_finalized), 1);
    assert_eq!(loser.engine.epoch(&ch), Some(3));
}

// === 5. Catch-up on rejoin ===

#[test]
fn catch_up_replays_commit_then_app_frame_in_order() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut carol = node("carol");
    found_and_add(&mut a, &mut b, &ch, 1_000); // A, B at epoch 1

    // A adds C; B applies the add live; A finalizes; C joins via the welcome.
    let kp_c = first_key_package(&carol.engine.publish_key_package(&ch).expect("kp c"));
    let add_c = a.engine.add_member(&ch, &kp_c, 2_000).expect("add c");
    deliver_all(&add_c, &mut b, &a.id, 2_000); // B -> epoch 2
    let finalized = a.engine.tick(4_000).expect("tick"); // A -> epoch 2
    let welcome = first_welcome(&finalized);
    carol
        .engine
        .join_from_welcome(&ch, &welcome)
        .expect("c joins"); // C -> epoch 2
    assert_eq!(a.engine.epoch(&ch), Some(2));
    assert_eq!(b.engine.epoch(&ch), Some(2));
    assert_eq!(carol.engine.epoch(&ch), Some(2));

    // C goes offline. A self-updates (a COMMIT); B applies it; A finalizes.
    let upd = a.engine.self_update(&ch, 5_000).expect("self-update");
    deliver_all(&upd, &mut b, &a.id, 5_000); // B -> epoch 3
    a.engine.tick(7_000).expect("tick"); // A -> epoch 3
    assert_eq!(a.engine.epoch(&ch), Some(3));
    assert_eq!(b.engine.epoch(&ch), Some(3));

    // A sends an app frame at epoch 3; B receives it. C misses BOTH the commit
    // and this frame.
    let sent = a
        .engine
        .send_text(&ch, "after C went away", 8_000)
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
    assert!(history
        .iter()
        .any(|m| matches!(&m.content, Content::Text(t) if t == "after C went away")));
}

// === 6. Restart ===

#[test]
fn restart_revives_group_state_and_keeps_decrypting() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // A message before the restart, persisted into B's log.
    let sent = a
        .engine
        .send_text(&ch, "before restart", 5_000)
        .expect("send");
    deliver_all(&sent, &mut b, &a.id, 5_000);
    assert_eq!(b.engine.history(&ch).expect("history").len(), 1);

    // "Restart" B: recover its keystore + durable store and rebuild from them
    // alone. Rebuilding is pure construction — it emits no catch-up request, so
    // a restarted member does NOT re-pull history it already has.
    let b_id = b.id.clone();
    let (keystore, store) = b.engine.into_parts();
    let mut b = Node {
        engine: Engine::new(keystore, store, config()).expect("rebuild"),
        id: b_id,
    };

    // The log survived, and the channel revived at the right epoch.
    assert_eq!(b.engine.history(&ch).expect("history").len(), 1);
    assert_eq!(b.engine.epoch(&ch), Some(1));

    // A sends AFTER the restart; B — reconstructed purely from disk — decrypts.
    let sent = a
        .engine
        .send_text(&ch, "after restart", 6_000)
        .expect("send");
    let got = deliver_all(&sent, &mut b, &a.id, 6_000);
    assert_eq!(received(&got), Some((&a.id, "after restart")));
    assert_eq!(b.engine.history(&ch).expect("history").len(), 2);
}

// === 7. Identity binding ===

#[test]
fn membership_and_authorship_are_bound_to_the_keystore_identity() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);

    // An app frame's verified author == the sender's keystore IdentityId, in both
    // directions (the engine drops any frame whose author != MLS-authed sender).
    let from_a = a
        .engine
        .send_text(&ch, "from alice", 5_000)
        .expect("a send");
    let at_b = deliver_all(&from_a, &mut b, &a.id, 5_000);
    assert_eq!(received(&at_b), Some((&a.id, "from alice")));

    let from_b = b.engine.send_text(&ch, "from bob", 6_000).expect("b send");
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
        .send_text(&ch, "members only", 10_000)
        .expect("send");
    let at_b = deliver_all(&after, &mut b, &a.id, 10_000);
    assert!(received(&at_b).is_none(), "evicted B cannot read on");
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
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");

    // Found + add B by hand so we can KEEP B's published key package and replay it
    // after B is a member (the duplicate a reconnecting peer would re-deliver).
    a.engine.create_channel(&ch).expect("create");
    let kp_b = first_key_package(&b.engine.publish_key_package(&ch).expect("publish kp"));
    a.engine.add_member(&ch, &kp_b, 1_000).expect("add b");
    let finalized = a.engine.tick(6_000).expect("tick");
    let welcome = first_welcome(&finalized);
    b.engine.join_from_welcome(&ch, &welcome).expect("b joins");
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

    // B's key package names B's identity; the runner's guard is
    // `is_member(channel, key_package_identity(kp))`, which fires here.
    assert_eq!(
        a.engine.key_package_identity(&kp_b).expect("read identity"),
        b.id,
        "the key package names B's identity"
    );
    let invitee = a.engine.key_package_identity(&kp_b).expect("read identity");
    assert!(
        a.engine.is_member(&ch, &invitee),
        "the inbound key package is for an existing member -> skip the add"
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

/// `active_channels` lists exactly the channels we hold an active membership for
/// (the set `Engine::new` revives on restart), and `set_ttl_ms` plumbs through to
/// the relay without disturbing membership. Pure, no network.
#[test]
fn active_channels_lists_members_and_set_ttl_is_accepted() {
    let mut a = node("alice");
    assert!(a.engine.active_channels().is_empty());

    let ch = channel();
    a.engine.create_channel(&ch).expect("create");
    assert_eq!(a.engine.active_channels(), vec![ch.clone()]);

    let other = ChannelId("random".to_string());
    a.engine.create_channel(&other).expect("create other");
    let mut got = a.engine.active_channels();
    got.sort_by(|x, y| x.0.cmp(&y.0));
    assert_eq!(got, vec![ch.clone(), other]);

    // Runtime TTL change is accepted and does not drop our memberships.
    a.engine.set_ttl_ms(1_000);
    a.engine.set_ttl_ms(7 * 24 * 60 * 60 * 1_000);
    assert_eq!(a.engine.active_channels().len(), 2);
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
    ch: &ChannelId,
) -> EngineStep {
    found_and_add(a, b, ch, 1_000); // A, B at epoch 1.

    // B participates at epoch 1 (several frames), so A buffers B as a current
    // originator — exactly the field condition that kept the missed commit retained.
    for (i, t) in [(1, 7_000), (2, 7_100), (3, 7_200)] {
        let m = b
            .engine
            .send_text(ch, &format!("b-msg-{i}"), t)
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
        .join_from_welcome(ch, &welcome)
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
        .send_text(ch, "after C joined", 10_000)
        .expect("a send at epoch 2")
}

/// TEST 1 (THE FIELD FAILURE): a member that missed a commit detects it is BEHIND
/// from the cleartext epoch, pulls catch-up, applies the missed commit, reaches the
/// current epoch, decrypts the message it could not read, and can SEND again.
#[test]
fn behind_peer_detects_missed_commit_and_recovers() {
    let ch = channel();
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
            channel,
            target_epoch,
        } if channel == &ch => Some(*target_epoch),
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
    // routed over the reliable DIRECT channel; here the harness shuttles it. The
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
    assert!(b
        .engine
        .history(&ch)
        .expect("history")
        .iter()
        .any(|m| matches!(&m.content, Content::Text(t) if t == "after C joined")));

    // The field symptom was 'lost the ability to send'. B can SEND again now, and A
    // (at the same epoch) receives it.
    let reply = b
        .engine
        .send_text(&ch, "b can speak again", 12_000)
        .expect("b send after recovery");
    let at_a = deliver_all(&reply, &mut a, &b.id, 12_000);
    assert_eq!(received(&at_a), Some((&b.id, "b can speak again")));
}

/// TEST 3 (STALE STILL IGNORED): a past-epoch commit (cleartext epoch < local) is
/// ignored quietly — NOT flagged behind, and it triggers NO catch-up (no loop, no
/// regression of the existing stale-drop behavior).
#[test]
fn past_epoch_commit_is_ignored_without_catch_up() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000); // epoch 1

    // A self-updates at epoch 1 and broadcasts the commit; B applies it live -> 2;
    // A finalizes -> 2. Both are now at epoch 2.
    let upd = a.engine.self_update(&ch, 5_000).expect("a self-update");
    deliver_all(&upd, &mut b, &a.id, 5_000); // B -> epoch 2
    a.engine.tick(7_000).expect("a finalize"); // A -> epoch 2
    assert_eq!(a.engine.epoch(&ch), Some(2));
    assert_eq!(b.engine.epoch(&ch), Some(2));

    // Re-deliver the SAME (epoch-1-framed) commit to B, now at epoch 2: a genuinely
    // STALE, past-epoch commit.
    let stale = deliver_all(&upd, &mut b, &a.id, 8_000);
    assert!(
        !stale
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::BehindDetected { .. })),
        "a past-epoch commit must NOT be flagged behind"
    );
    assert!(
        stale.outbound.is_empty(),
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
    let ch = channel();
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
        engine: Engine::new(keystore, store, config()).expect("rebuild"),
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
        .send_text(&ch, "post-restart", 13_000)
        .expect("a send");
    let got = deliver_all(&after, &mut b, &a.id, 13_000);
    assert_eq!(received(&got), Some((&a.id, "post-restart")));
}
