//! In-crate acceptance tests for the engine MEDIA lane (`media-core` integration;
//! milestone "engine media lane — no transport/codec").
//!
//! DETERMINISTIC + OFFLINE: there is no socket and the clock is the injected
//! `now_ms`. Real OpenMLS key material is random per run (random Ed25519 signers), so
//! the raw SFrame ciphertext bytes vary run-to-run; every assertion here is on a
//! deterministic OUTCOME (recipients, fragment counts, frame_seq, decoded payloads,
//! event kinds, round-trip success/failure) — exactly as the handoff requires.
//!
//! They live in-crate (not in `tests/engine.rs`) because they reach the `pub(crate)`
//! [`Engine::call_keys`] surface and the `#[cfg(test)]` staleness hook, which an
//! external integration crate cannot name.

use harmony_core_types::{ChannelId, IdentityId};
use harmony_identity::Keystore;
use harmony_media_sframe::{BaseKeyProvider, FrameProtector};
use harmony_store::MemoryStore;

use crate::{
    Engine, EngineConfig, EngineError, EngineEvent, EngineStep, KeyExchange, TrackId, TrackKind,
};

// === Harness (mirrors call_keys_tests.rs) ===

struct Node {
    engine: Engine<MemoryStore>,
    id: IdentityId,
}

fn node_with(name: &str, config: EngineConfig) -> Node {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keystore.json");
    let keystore = Keystore::create(&path, name, "correct horse").expect("create keystore");
    let id = keystore.identity();
    let engine = Engine::new(
        keystore,
        MemoryStore::new(),
        config,
        crate::test_relay_instance(),
    )
    .expect("engine::new");
    Node { engine, id }
}

fn node(name: &str) -> Node {
    node_with(name, config())
}

fn channel() -> ChannelId {
    ChannelId("call".to_string())
}

/// Small settle window so a single `tick` past the issue time finalizes; the passive
/// foreign-commit settle window (HIGH-1) is likewise tiny so a `tick` just past a live
/// commit delivery applies it. Call-key fields keep their documented defaults.
fn config() -> EngineConfig {
    EngineConfig {
        settle_window_ms: 1_000,
        passive_settle_window_ms: 1,
        ttl_ms: 60_000,
        relay_enabled: true,
        ..EngineConfig::default()
    }
}

/// Like [`config`] but with a SMALL media datagram payload so `media-core`'s
/// fragmentation/reassembly path is exercised. Production keeps the large default
/// ([`EngineConfig::media_max_datagram_payload`] = 1 MB), which rides one whole frame
/// per transport stream and never fragments — so only fragmentation-specific tests
/// opt into this small MTU.
fn config_fragmenting() -> EngineConfig {
    EngineConfig {
        media_max_datagram_payload: 1_100,
        ..config()
    }
}

const VOICE: TrackId = TrackId(1);
const SCREEN: TrackId = TrackId(2);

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

/// Route every message-plane [`crate::Outbound`] in `step` into `to`'s `handle_inbound`.
fn deliver_all(step: &EngineStep, to: &mut Node, from: &IdentityId, now_ms: u64) {
    for out in &step.outbound {
        to.engine
            .handle_inbound(&out.channel, from, &out.frame, now_ms)
            .expect("handle_inbound");
    }
}

/// A founds `ch`, B publishes a key package, A adds B and ticks to finalize, B joins
/// from the released welcome. Leaves A and B active at epoch 1, lock-step.
fn found_and_add(a: &mut Node, b: &mut Node, ch: &ChannelId, now: u64) {
    a.engine.create_channel(ch).expect("create");
    let published = b.engine.publish_key_package(ch).expect("publish kp");
    let kp = first_key_package(&published);
    a.engine.add_member(ch, &kp, now).expect("add b");
    let finalized = a.engine.tick(now + 5_000).expect("tick");
    let welcome = first_welcome(&finalized);
    b.engine
        .join_from_welcome(ch, &welcome, now + 5_000)
        .expect("b joins");
}

/// Add a third member `c` to a 2-member channel founded by `a` (B is already in).
/// `a` adds, ticks to finalize, the welcome goes to `c`, and `b` — a PASSIVE peer —
/// buffers `a`'s add-commit and applies it on the settle tick, so all three converge to
/// the same epoch (HIGH-1).
fn add_third(a: &mut Node, b: &mut Node, c: &mut Node, ch: &ChannelId, now: u64) {
    let published = c.engine.publish_key_package(ch).expect("c publish kp");
    let kp = first_key_package(&published);
    let add = a.engine.add_member(ch, &kp, now).expect("add c");
    // B (passive) BUFFERS A's add-commit; the settle tick applies it.
    deliver_all(&add, b, &a.id, now);
    b.engine.tick(now + 5_000).expect("b settle"); // B -> new epoch
    let finalized = a.engine.tick(now + 5_000).expect("tick");
    let welcome = first_welcome(&finalized);
    c.engine
        .join_from_welcome(ch, &welcome, now + 5_000)
        .expect("c joins");
}

/// Register the same VOICE track on every node so each can both send and receive it
/// (the call-global track-kind namespace).
fn register_voice(nodes: &mut [&mut Node], ch: &ChannelId) {
    for n in nodes {
        n.engine
            .add_local_track(ch, VOICE, TrackKind::Voice)
            .expect("add voice track");
    }
}

/// All datagram byte-vectors a `send_media` step produced (one per fragment).
fn datagrams(step: &EngineStep) -> Vec<Vec<u8>> {
    step.media.iter().map(|m| m.datagram.clone()).collect()
}

/// The decoded payload of the single [`EngineEvent::MediaFrame`] in `step` (panics if
/// there is not exactly one).
fn one_media_frame(step: &EngineStep) -> (IdentityId, TrackId, u32, Vec<u8>) {
    let mut found = None;
    for ev in &step.events {
        if let EngineEvent::MediaFrame {
            sender,
            track,
            frame_seq,
            payload,
            ..
        } = ev
        {
            assert!(found.is_none(), "expected exactly one MediaFrame");
            found = Some((sender.clone(), *track, *frame_seq, payload.clone()));
        }
    }
    found.expect("a MediaFrame event")
}

fn count_media_frames(step: &EngineStep) -> usize {
    step.events
        .iter()
        .filter(|e| matches!(e, EngineEvent::MediaFrame { .. }))
        .count()
}

// === 1. Lane round-trip ===

#[test]
fn lane_round_trip_two_members() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    register_voice(&mut [&mut a, &mut b], &ch);

    let sent = a
        .engine
        .send_media(&ch, VOICE, b"hello-voice", false, 10_000)
        .expect("send_media");
    // At least one datagram, and B is among the recipients.
    assert!(!sent.media.is_empty(), "send produced datagrams");
    assert!(
        sent.media
            .iter()
            .all(|m| m.recipients.contains(&b.id) && !m.recipients.contains(&a.id)),
        "every fragment fans out to B (and never to self)"
    );

    // Feed each fragment to B. A single small frame is one fragment → completes on the
    // last fragment and (screen would emit now; voice waits for playout). Since this is
    // voice with target delay, the frame is buffered; release happens on tick.
    for dg in datagrams(&sent) {
        let step = b
            .engine
            .handle_media_inbound(&ch, a.id.clone(), &dg, 10_000)
            .expect("handle_media_inbound");
        assert_eq!(
            count_media_frames(&step),
            0,
            "voice held for jitter playout"
        );
    }
    // Tick past the jitter target delay → the frame is released, byte-identical.
    let released = b.engine.tick(10_200).expect("tick releases voice");
    let (sender, track, seq, payload) = one_media_frame(&released);
    assert_eq!(sender, a.id);
    assert_eq!(track, VOICE);
    assert_eq!(seq, 0);
    assert_eq!(payload, b"hello-voice");
}

// === 2. Multi-fragment ===

#[test]
fn multi_fragment_reassembles_to_one_frame() {
    let ch = channel();
    // Small MTU so the 3 KB payload actually fragments (production never does).
    let mut a = node_with("alice", config_fragmenting());
    let mut b = node_with("bob", config_fragmenting());
    found_and_add(&mut a, &mut b, &ch, 1_000);
    // SCREEN so the reassembled frame is emitted immediately on the last fragment.
    for n in [&mut a, &mut b] {
        n.engine
            .add_local_track(&ch, SCREEN, TrackKind::Screen)
            .expect("add screen track");
    }

    // A payload well over the 1100-byte datagram payload → several fragments.
    let payload = vec![0xABu8; 3_000];
    let sent = a
        .engine
        .send_media(&ch, SCREEN, &payload, true, 10_000)
        .expect("send_media");
    let frags = datagrams(&sent);
    assert!(frags.len() >= 3, "3000B payload spans multiple datagrams");

    // Feed all but the last: no frame yet (incomplete).
    let mut released_payload = None;
    for (i, dg) in frags.iter().enumerate() {
        let step = b
            .engine
            .handle_media_inbound(&ch, a.id.clone(), dg, 10_000)
            .expect("inbound");
        if i + 1 < frags.len() {
            assert_eq!(count_media_frames(&step), 0, "incomplete: no frame yet");
        } else {
            // Last fragment completes the screen frame → emitted immediately.
            let (_, track, seq, p) = one_media_frame(&step);
            assert_eq!(track, SCREEN);
            assert_eq!(seq, 0);
            released_payload = Some(p);
        }
    }
    assert_eq!(
        released_payload.as_deref(),
        Some(&payload[..]),
        "reassembled payload is byte-identical to the 3000-byte original"
    );
}

// === 3. Binding through the lane ===

#[test]
fn binding_rejects_forged_and_non_roster_senders() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    let carol = node("carol"); // never added to the group
    found_and_add(&mut a, &mut b, &ch, 1_000);
    register_voice(&mut [&mut a, &mut b], &ch);

    let sent = a
        .engine
        .send_media(&ch, VOICE, b"from-alice", false, 10_000)
        .expect("send");
    let dg = datagrams(&sent).remove(0);

    // (a) A non-roster sender → UnknownPeer inside media-core → Warning, no frame.
    let step = b
        .engine
        .handle_media_inbound(&ch, carol.id.clone(), &dg, 10_000)
        .expect("inbound continues");
    assert_eq!(count_media_frames(&step), 0);
    assert!(step
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::Warning(_))));

    // (b) A roster sender (B) but the datagram is stamped with A's KID → the §7.2
    // binding (header KID != expected B KID) rejects it → Warning, no frame.
    let step = b
        .engine
        .handle_media_inbound(&ch, b.id.clone(), &dg, 10_000)
        .expect("inbound continues");
    assert_eq!(count_media_frames(&step), 0);
    assert!(step
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::Warning(_))));

    // (c) Control: the engine is still usable — the correctly-attributed frame lands.
    b.engine
        .handle_media_inbound(&ch, a.id.clone(), &dg, 10_000)
        .expect("inbound");
    let released = b.engine.tick(10_200).expect("tick");
    let (_, _, _, payload) = one_media_frame(&released);
    assert_eq!(payload, b"from-alice");
}

// === 4. Epoch change mid-call ===

#[test]
fn epoch_change_rekeys_and_retains_window() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    register_voice(&mut [&mut a, &mut b], &ch);
    let epoch1 = a.engine.epoch(&ch).unwrap();

    // Capture an epoch-1 frame at the protector level (the lane is single-epoch, so a
    // straggler from a prior epoch can't decode through it — DEFERRED #53; the proof
    // that the OLD key is RETAINED is at the protector level).
    let (old_kid, old_ct) = {
        let (prot, local, _) = a.engine.call_keys(&ch).unwrap();
        (local, prot.protect(epoch1, local, b"old-epoch").unwrap())
    };

    // A self-updates → epoch 2; B (passive) buffers, then applies on the settle tick;
    // A finalizes its own.
    let commit = a.engine.self_update(&ch, 2_000).expect("self_update");
    deliver_all(&commit, &mut b, &a.id, 2_100);
    b.engine.tick(2_200).expect("b settle");
    a.engine.tick(8_000).expect("finalize");
    let epoch2 = a.engine.epoch(&ch).unwrap();
    assert_eq!(epoch2, epoch1 + 1);
    assert_eq!(b.engine.epoch(&ch), Some(epoch2));

    // A frame SENT AFTER the advance decrypts at the new epoch through the lane.
    let sent = a
        .engine
        .send_media(&ch, VOICE, b"new-epoch", false, 9_000)
        .expect("send at epoch 2");
    for dg in datagrams(&sent) {
        b.engine
            .handle_media_inbound(&ch, a.id.clone(), &dg, 9_000)
            .expect("inbound");
    }
    let released = b.engine.tick(9_200).expect("tick");
    let (_, _, _, payload) = one_media_frame(&released);
    assert_eq!(payload, b"new-epoch");

    // The OLD epoch's base_key is still in the window: the captured epoch-1 frame
    // still decrypts at the protector level.
    let (prot, _, _) = a.engine.call_keys(&ch).unwrap();
    assert!(
        prot.provider().base_key(epoch1, old_kid).is_some(),
        "epoch 1's base_key retained within the reorder window"
    );
    assert_eq!(
        prot.unprotect(epoch1, old_kid, &old_ct).unwrap(),
        b"old-epoch",
        "an in-window old-epoch frame still decrypts"
    );
}

// === 5. Membership change updates the media roster ===

#[test]
fn membership_change_updates_recipients() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    let mut c = node("carol");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    add_third(&mut a, &mut b, &mut c, &ch, 2_000);
    assert_eq!(a.engine.members(&ch).len(), 3, "three members");
    register_voice(&mut [&mut a, &mut b, &mut c], &ch);

    // A send now fans out to BOTH B and C (never self).
    let sent = a
        .engine
        .send_media(&ch, VOICE, b"hi-all", false, 10_000)
        .expect("send");
    let recipients = &sent.media.first().expect("a fragment").recipients;
    assert!(recipients.contains(&b.id) && recipients.contains(&c.id));
    assert!(!recipients.contains(&a.id));
    assert_eq!(recipients.len(), 2);

    // Remove C → epoch advances → the media roster drops C.
    let rm = a
        .engine
        .remove_member(&ch, &c.id, 11_000)
        .expect("remove c");
    deliver_all(&rm, &mut b, &a.id, 11_100);
    a.engine.tick(17_000).expect("finalize remove");
    assert_eq!(a.engine.members(&ch).len(), 2);

    let sent = a
        .engine
        .send_media(&ch, VOICE, b"hi-bob", false, 18_000)
        .expect("send after remove");
    let recipients = &sent.media.first().expect("a fragment").recipients;
    assert_eq!(
        recipients,
        &vec![b.id.clone()],
        "only B remains a recipient"
    );
}

// === 6. Voice semantics surface as events (drop-old + loss-on-gap) ===

#[test]
fn voice_drop_old_and_loss_surface_through_events() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    register_voice(&mut [&mut a, &mut b], &ch);

    // A sends seq 0, 1, 2; capture each frame's datagrams.
    let f0 = datagrams(&a.engine.send_media(&ch, VOICE, b"f0", false, 0).unwrap());
    let _f1 = datagrams(&a.engine.send_media(&ch, VOICE, b"f1", false, 0).unwrap());
    let f2 = datagrams(&a.engine.send_media(&ch, VOICE, b"f2", false, 0).unwrap());

    // Deliver 0 and 2 (skip 1) at t=0; nothing due yet.
    for dg in f0.iter().chain(f2.iter()) {
        let step = b
            .engine
            .handle_media_inbound(&ch, a.id.clone(), dg, 0)
            .unwrap();
        assert_eq!(count_media_frames(&step), 0);
    }
    // Tick past the playout delay: frame 0 releases, the gap at 1 is declared lost,
    // frame 2 releases — all via the jitter buffer through tick.
    let step = b.engine.tick(200).unwrap();
    let frames: Vec<_> = step
        .events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::MediaFrame {
                frame_seq, payload, ..
            } => Some((*frame_seq, payload.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(frames, vec![(0, b"f0".to_vec()), (2, b"f2".to_vec())]);
    let losses: Vec<u32> = step
        .events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::MediaLoss { missing_seq, .. } => Some(*missing_seq),
            _ => None,
        })
        .collect();
    assert_eq!(losses, vec![1], "the skipped seq surfaces as a loss");

    // DROP-OLD: re-deliver frame 0 now that playout has passed it → no new frame.
    for dg in &f0 {
        let step = b
            .engine
            .handle_media_inbound(&ch, a.id.clone(), dg, 300)
            .unwrap();
        assert_eq!(count_media_frames(&step), 0, "a too-late frame is dropped");
    }
    let step = b.engine.tick(500).unwrap();
    assert_eq!(count_media_frames(&step), 0);
}

// === 7. Tick drives handle_timeout (release + incomplete GC) ===

#[test]
fn tick_releases_voice_and_gcs_incomplete() {
    let ch = channel();
    // Small MTU so part (b)'s 3 KB screen frame fragments (so an incomplete partial
    // can be GC'd); production never fragments.
    let mut a = node_with("alice", config_fragmenting());
    let mut b = node_with("bob", config_fragmenting());
    found_and_add(&mut a, &mut b, &ch, 1_000);
    register_voice(&mut [&mut a, &mut b], &ch);
    for n in [&mut a, &mut b] {
        n.engine
            .add_local_track(&ch, SCREEN, TrackKind::Screen)
            .expect("add screen");
    }

    // (a) Voice: a delivered frame is released ONLY by a later tick.
    let f0 = datagrams(&a.engine.send_media(&ch, VOICE, b"v0", false, 0).unwrap());
    for dg in &f0 {
        b.engine
            .handle_media_inbound(&ch, a.id.clone(), dg, 0)
            .unwrap();
    }
    assert_eq!(
        count_media_frames(&b.engine.tick(10).unwrap()),
        0,
        "not due yet"
    );
    assert_eq!(
        count_media_frames(&b.engine.tick(200).unwrap()),
        1,
        "tick past the target delay releases it"
    );

    // (b) Screen incomplete GC: deliver only fragment 0 of a multi-fragment frame,
    // tick past the incomplete deadline (1000ms), then deliver the rest → the original
    // partial was reaped, so the frame never completes (no MediaFrame).
    let big = vec![7u8; 3_000];
    let frags = datagrams(&a.engine.send_media(&ch, SCREEN, &big, true, 1_000).unwrap());
    assert!(frags.len() >= 2);
    b.engine
        .handle_media_inbound(&ch, a.id.clone(), &frags[0], 1_000)
        .unwrap();
    // Tick well past first_seen + incomplete_frame_deadline_ms (1000) → GC.
    let gc = b.engine.tick(2_500).unwrap();
    assert_eq!(count_media_frames(&gc), 0);
    // The remaining fragments arrive after GC: only a partial again, never completes.
    for dg in &frags[1..] {
        let step = b
            .engine
            .handle_media_inbound(&ch, a.id.clone(), dg, 2_600)
            .unwrap();
        assert_eq!(
            count_media_frames(&step),
            0,
            "GC'd partial does not complete"
        );
    }
}

// === 8. Staleness guard ===

#[test]
fn send_media_refuses_a_stale_epoch() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    register_voice(&mut [&mut a, &mut b], &ch);

    // Arm forced derivation failure, then advance the MLS epoch: refresh_call_keys
    // fails (warns) so the media epoch lags the group epoch.
    a.engine.test_fail_call_key_derivation(&ch, true);
    a.engine.self_update(&ch, 2_000).expect("self_update");
    a.engine
        .tick(8_000)
        .expect("finalize (call-key derive warns)");
    assert_eq!(a.engine.epoch(&ch), Some(2), "MLS epoch advanced");

    // send_media re-attempts derivation (still fails) → MediaKeysStale, nothing emitted.
    match a.engine.send_media(&ch, VOICE, b"x", false, 9_000) {
        Err(EngineError::MediaKeysStale(c)) => assert_eq!(c, ch),
        other => panic!("expected MediaKeysStale, got {other:?}"),
    }

    // Disarm: now a fresh derivation heals the lag and the send proceeds.
    a.engine.test_fail_call_key_derivation(&ch, false);
    let sent = a
        .engine
        .send_media(&ch, VOICE, b"x", false, 9_500)
        .expect("send after heal");
    assert!(!sent.media.is_empty());
}

// === 9. Leave drops media state ===

#[test]
fn leaving_channel_drops_media_state() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    register_voice(&mut [&mut a, &mut b], &ch);
    a.engine
        .send_media(&ch, VOICE, b"pre", false, 10_000)
        .expect("send works");

    a.engine.leave_channel(&ch).expect("leave");
    assert!(
        a.engine.call_keys(&ch).is_none(),
        "no call-key state survives leave"
    );
    assert!(matches!(
        a.engine.send_media(&ch, VOICE, b"post", false, 11_000),
        Err(EngineError::NotJoined(_))
    ));
    assert!(matches!(
        a.engine
            .handle_media_inbound(&ch, b.id.clone(), &[1, 2, 3], 11_000),
        Err(EngineError::NotJoined(_))
    ));
    assert!(a
        .engine
        .add_local_track(&ch, VOICE, TrackKind::Voice)
        .is_err());
}

// === 10. Determinism: structural outcome identical across runs ===

#[test]
fn media_lane_outcome_is_deterministic() {
    fn run() -> (usize, Vec<IdentityId>, u32, Vec<u8>) {
        let ch = channel();
        let mut a = node("alice");
        let mut b = node("bob");
        found_and_add(&mut a, &mut b, &ch, 1_000);
        register_voice(&mut [&mut a, &mut b], &ch);

        let sent = a
            .engine
            .send_media(&ch, VOICE, b"determinism-probe", false, 10_000)
            .expect("send");
        let frag_count = sent.media.len();
        let recipients = sent.media.first().unwrap().recipients.clone();
        for dg in datagrams(&sent) {
            b.engine
                .handle_media_inbound(&ch, a.id.clone(), &dg, 10_000)
                .unwrap();
        }
        let released = b.engine.tick(10_200).unwrap();
        let (_, _, seq, payload) = one_media_frame(&released);
        (frag_count, recipients, seq, payload)
    }

    let first = run();
    for _ in 0..3 {
        // The KEYS (and thus the ciphertext bytes / per-run identities) are random,
        // but the observable STRUCTURE — fragment count, frame_seq, and the decoded
        // payload — is fully deterministic. (recipients, field 1, is intentionally NOT
        // compared: the random keystores give different IdentityIds each run.)
        let r = run();
        assert_eq!(r.0, first.0);
        assert_eq!(r.2, first.2);
        assert_eq!(r.3, first.3);
    }
    assert_eq!(first.0, 1, "a short voice frame is one fragment");
    assert_eq!(first.2, 0, "first frame_seq is 0");
    assert_eq!(first.3, b"determinism-probe");
}

// === 11. Boundary: the media lane exposes only opaque bytes + Id/Track types ===

#[test]
fn media_lane_surface_is_opaque_bytes_and_ids() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    register_voice(&mut [&mut a, &mut b], &ch);

    let sent = a
        .engine
        .send_media(&ch, VOICE, b"opaque", false, 10_000)
        .expect("send");
    // Destructure OutboundMedia: recipients are IdentityId, datagram is opaque bytes.
    for out in &sent.media {
        let crate::OutboundMedia {
            recipients,
            datagram,
        } = out;
        let _ids: &Vec<IdentityId> = recipients;
        let _bytes: &Vec<u8> = datagram;
    }
    for dg in datagrams(&sent) {
        b.engine
            .handle_media_inbound(&ch, a.id.clone(), &dg, 10_000)
            .unwrap();
    }
    let released = b.engine.tick(10_200).unwrap();
    // Destructure MediaFrame: only ChannelId / IdentityId / TrackId / u32 / bool / bytes.
    let mut saw_frame = false;
    for ev in &released.events {
        if let EngineEvent::MediaFrame {
            channel,
            sender,
            track,
            frame_seq,
            keyframe,
            payload,
        } = ev
        {
            let _c: &ChannelId = channel;
            let _s: &IdentityId = sender;
            let _t: &TrackId = track;
            let _q: &u32 = frame_seq;
            let _k: &bool = keyframe;
            let _p: &Vec<u8> = payload;
            saw_frame = true;
        }
    }
    assert!(saw_frame, "a MediaFrame surfaced for inspection");
}

// === Restart nonce-safety: durable send-counter reserve-ahead (media-nonce-persist) ===
//
// THE nonce-safety proof for the ACTIVE half's new default. A sends N media frames at a
// fixed epoch (consuming SFrame send counters 0..N). The runner's reserve-ahead persists a
// reservation R >= N. A "restarts" (`into_parts` -> `Engine::new`): its in-memory protector
// counter resets to 0 at the SAME epoch + base_key, which WOULD replay a (key, nonce) pair
// at CTR 0. Restoring from the durable reservation seeds the counter to R, so the resumed
// CTR is >= R > every used CTR and NO used CTR is ever emitted again — letting the call
// start INSTANTLY (no forced epoch advance) while staying nonce-safe.
#[test]
fn restart_resumes_send_counter_past_every_used_value() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    register_voice(&mut [&mut a, &mut b], &ch);

    // A emits N frames -> consumes CTRs 0..N at (epoch, local_kid). Max USED CTR is N-1.
    const N: u64 = 5;
    for i in 0..N {
        a.engine
            .send_media(&ch, VOICE, b"voice", false, 10_000 + i)
            .expect("send_media");
    }
    let (epoch, kid, live) = a.engine.media_send_ctr(&ch).expect("ctr");
    assert_eq!(live, N, "next CTR is the count of frames sent");
    let used_max = N - 1;

    // Runner reserve-ahead: persist a reservation R >= live, durable BEFORE any reuse.
    let reserved = live + 1024;
    a.engine
        .save_media_counter(&ch, epoch, kid.0, reserved)
        .expect("persist reservation");

    // RESTART A over the SAME store + keystore. The revived group is at the SAME epoch
    // (same base_key); the fresh protector's CTR is back at 0 (the reuse hazard).
    let (ks, store) = a.engine.into_parts();
    let mut a2 =
        Engine::new(ks, store, config(), crate::test_relay_instance()).expect("revive engine");
    // Local tracks are not persisted; re-register so the revived engine can send.
    a2.add_local_track(&ch, VOICE, TrackKind::Voice)
        .expect("re-register voice");

    let (epoch2, kid2, fresh) = a2.media_send_ctr(&ch).expect("ctr after restart");
    assert_eq!(epoch2, epoch, "revived at the same epoch (same base_key)");
    assert_eq!(kid2, kid, "same leaf + epoch => same local KID");
    assert_eq!(fresh, 0, "the fresh protector reset the in-memory CTR to 0");

    // RESTORE from the durable reservation: seed the counter to R (>= every used CTR).
    let restored = a2
        .load_media_counter(&ch, epoch2, kid2.0)
        .expect("load")
        .expect("a reservation was persisted");
    assert_eq!(restored, reserved);
    a2.seed_media_send_ctr(&ch, epoch2, kid2, restored);

    let (_, _, resumed) = a2.media_send_ctr(&ch).expect("ctr after restore");
    assert_eq!(
        resumed, reserved,
        "resumed exactly at the durable reservation"
    );
    assert!(
        resumed > used_max,
        "the resumed CTR ({resumed}) is past every used CTR (<= {used_max}) => no reuse"
    );

    // Emit more frames post-restart and prove NONE reuses a pre-restart CTR (0..=used_max).
    for i in 0..10 {
        let (_, _, before) = a2.media_send_ctr(&ch).expect("ctr");
        assert!(
            before >= reserved && before > used_max,
            "every post-restart CTR ({before}) stays >= the reservation and past used CTRs"
        );
        a2.send_media(&ch, VOICE, b"voice", false, 20_000 + i)
            .expect("send after restore");
    }
    let (_, _, after) = a2.media_send_ctr(&ch).expect("ctr");
    assert_eq!(
        after,
        reserved + 10,
        "counter advanced contiguously from the reservation"
    );
}

// seed_media_send_ctr is monotonic AND scoped to the CURRENT epoch: a reservation for a
// SUPERSEDED epoch (or a backward value) never moves the live counter. Only the current
// epoch's key matters on restore — a fresh epoch is already CTR-0-safe.
#[test]
fn seed_media_send_ctr_is_monotonic_and_current_epoch_only() {
    let ch = channel();
    let mut a = node("alice");
    let mut b = node("bob");
    found_and_add(&mut a, &mut b, &ch, 1_000);
    register_voice(&mut [&mut a, &mut b], &ch);

    let (epoch, kid, _) = a.engine.media_send_ctr(&ch).expect("ctr");
    // A stale (older) epoch's reservation must NOT touch the live counter.
    a.engine
        .seed_media_send_ctr(&ch, epoch.wrapping_sub(1), kid, 9999);
    assert_eq!(a.engine.media_send_ctr(&ch).expect("ctr").2, 0);

    // A seed at the CURRENT epoch + kid takes (forward).
    a.engine.seed_media_send_ctr(&ch, epoch, kid, 4242);
    assert_eq!(a.engine.media_send_ctr(&ch).expect("ctr").2, 4242);
    // A backward seed at the current epoch is ignored (monotonic).
    a.engine.seed_media_send_ctr(&ch, epoch, kid, 1);
    assert_eq!(
        a.engine.media_send_ctr(&ch).expect("ctr").2,
        4242,
        "seeding is monotonic; backward is ignored"
    );

    // An inactive channel is a no-op (no panic, None coordinates).
    let nope = ChannelId("nope".to_string());
    a.engine.seed_media_send_ctr(&nope, 0, kid, 7);
    assert_eq!(a.engine.media_send_ctr(&nope), None);
}
