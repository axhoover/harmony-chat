//! Deterministic, fully-offline acceptance tests for the media core. They use the
//! fake AEAD ([`crate::test_util::FakeProtector`]) and a caller-driven clock — no
//! sockets, no real crypto, no randomness. The panic-family lints are relaxed here
//! (test code asserts and unwraps freely).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use crate::test_util::FakeProtector;
use crate::wire::{FragmentHeader, FLAG_FRAME_END, FLAG_KEYFRAME, HEADER_LEN, WIRE_VERSION};
use crate::{Kid, MediaConfig, MediaEngine, MediaEvent, OutboundMedia, PeerId, TrackId, TrackKind};

const KID_A: Kid = Kid(0x0A);
const KID_B: Kid = Kid(0x0B);
const VOICE: TrackId = TrackId(0);
const SCREEN: TrackId = TrackId(1);

fn pid(b: u8) -> PeerId {
    harmony_core_types::DeviceId([b; 16])
}

fn cfg(max_datagram_payload: usize, voice_target_delay_ms: u64, incomplete: u64) -> MediaConfig {
    // Adaptation OFF (cap 0) so these acceptance tests exercise the fixed-delay
    // semantics exactly; the adaptive jitter target has its own tests (`adaptive_*`
    // below + the unit tests in `receive.rs`).
    cfg_adaptive(max_datagram_payload, voice_target_delay_ms, 0, incomplete)
}

fn cfg_adaptive(
    max_datagram_payload: usize,
    voice_target_delay_ms: u64,
    voice_max_adaptive_delay_ms: u64,
    incomplete: u64,
) -> MediaConfig {
    MediaConfig {
        max_datagram_payload,
        voice_target_delay_ms,
        voice_max_adaptive_delay_ms,
        incomplete_frame_deadline_ms: incomplete,
    }
}

fn drain_outbound<P: crate::FrameProtector>(e: &mut MediaEngine<P>) -> Vec<OutboundMedia> {
    let mut out = Vec::new();
    while let Some(o) = e.poll_outbound() {
        out.push(o);
    }
    out
}

fn drain_events<P: crate::FrameProtector>(e: &mut MediaEngine<P>) -> Vec<MediaEvent> {
    let mut out = Vec::new();
    while let Some(ev) = e.poll_event() {
        out.push(ev);
    }
    out
}

/// A sender/receiver pair sharing kids, tracks, and epoch 0.
fn pair(config: MediaConfig) -> (MediaEngine<FakeProtector>, MediaEngine<FakeProtector>) {
    let mut a = MediaEngine::new(pid(1), KID_A, config, FakeProtector::new());
    a.add_peer(pid(2), KID_B);
    a.add_local_track(VOICE, TrackKind::Voice);
    a.add_local_track(SCREEN, TrackKind::Screen);

    let mut b = MediaEngine::new(pid(2), KID_B, config, FakeProtector::new());
    b.add_peer(pid(1), KID_A);
    b.add_local_track(VOICE, TrackKind::Voice);
    b.add_local_track(SCREEN, TrackKind::Screen);
    (a, b)
}

// 1. Single-fragment voice round-trip: send -> 1 datagram -> handle_inbound -> Frame.
#[test]
fn single_fragment_voice_round_trip() {
    let (mut a, mut b) = pair(cfg(1200, 0, 1000));
    a.send_frame(VOICE, b"hello", false, 0).unwrap();
    let out = drain_outbound(&mut a);
    assert_eq!(out.len(), 1, "small frame fits one datagram");
    assert_eq!(out[0].recipients, vec![pid(2)]);

    b.handle_inbound(pid(1), &out[0].datagram, 0).unwrap();
    let events = drain_events(&mut b);
    assert_eq!(
        events,
        vec![MediaEvent::Frame {
            sender: pid(1),
            track: VOICE,
            frame_seq: 0,
            keyframe: false,
            payload: b"hello".to_vec(),
        }]
    );
}

// 2. Multi-fragment screen round-trip with exact wire metadata; frame emitted only
//    after the LAST fragment.
#[test]
fn multi_fragment_screen_round_trip() {
    // usable = 16 - 12 = 4 bytes/fragment.
    let (mut a, mut b) = pair(cfg(HEADER_LEN + 4, 0, 1000));
    let plaintext: Vec<u8> = (0..20u8).collect();
    a.send_frame(SCREEN, &plaintext, true, 0).unwrap();
    let out = drain_outbound(&mut a);
    // ciphertext = 20 plaintext + 4 tag = 24 bytes -> 6 fragments of 4.
    assert_eq!(out.len(), 6);
    for (i, o) in out.iter().enumerate() {
        let (h, _) = FragmentHeader::decode(&o.datagram).unwrap();
        assert_eq!(h.track, SCREEN);
        assert_eq!(h.frag_count, 6);
        assert_eq!(h.frag_index, i as u16);
        assert_eq!(h.frame_seq, 0);
        assert!(h.keyframe);
        assert_eq!(h.frame_end, i == 5, "frame_end only on the last fragment");
    }

    for o in out.iter().take(5) {
        b.handle_inbound(pid(1), &o.datagram, 0).unwrap();
        assert!(
            drain_events(&mut b).is_empty(),
            "no frame before last fragment"
        );
    }
    b.handle_inbound(pid(1), &out[5].datagram, 0).unwrap();
    assert_eq!(
        drain_events(&mut b),
        vec![MediaEvent::Frame {
            sender: pid(1),
            track: SCREEN,
            frame_seq: 0,
            keyframe: true,
            payload: plaintext,
        }]
    );
}

// 3. Out-of-order fragment arrival still reassembles correctly.
#[test]
fn out_of_order_fragments_reassemble() {
    let (mut a, mut b) = pair(cfg(HEADER_LEN + 4, 0, 1000));
    let plaintext: Vec<u8> = (100..120u8).collect();
    a.send_frame(SCREEN, &plaintext, true, 0).unwrap();
    let mut out = drain_outbound(&mut a);
    out.reverse(); // deliver last-to-first
    for o in out.iter().take(out.len() - 1) {
        b.handle_inbound(pid(1), &o.datagram, 0).unwrap();
        assert!(drain_events(&mut b).is_empty());
    }
    let last = out.last().unwrap();
    b.handle_inbound(pid(1), &last.datagram, 0).unwrap();
    assert_eq!(
        drain_events(&mut b),
        vec![MediaEvent::Frame {
            sender: pid(1),
            track: SCREEN,
            frame_seq: 0,
            keyframe: true,
            payload: plaintext,
        }]
    );
}

// 4. Missing fragment: frame never emitted; dropped (counter) after the deadline.
#[test]
fn missing_fragment_dropped_after_deadline() {
    let (mut a, mut b) = pair(cfg(HEADER_LEN + 4, 0, 100));
    let plaintext: Vec<u8> = (0..20u8).collect();
    a.send_frame(SCREEN, &plaintext, true, 0).unwrap();
    let out = drain_outbound(&mut a);
    // Deliver all but the third fragment at t=0.
    for (i, o) in out.iter().enumerate() {
        if i == 2 {
            continue;
        }
        b.handle_inbound(pid(1), &o.datagram, 0).unwrap();
    }
    assert!(drain_events(&mut b).is_empty());
    assert_eq!(b.stats().incomplete_dropped, 0);

    // Past the incomplete deadline, the partial is reaped — no panic, no event.
    b.handle_timeout(101).unwrap();
    assert!(drain_events(&mut b).is_empty());
    assert_eq!(b.stats().incomplete_dropped, 1);
}

// 5. Voice playout: jittered arrivals released in seq order at the right now_ms; a
//    frame arriving after its playout position has passed is DROPPED, not late.
#[test]
fn voice_playout_in_order_and_drop_old() {
    let (mut a, mut b) = pair(cfg(1200, 60, 1000));
    for seq in 0u8..3 {
        a.send_frame(VOICE, &[seq; 3], false, 0).unwrap();
    }
    let out = drain_outbound(&mut a);
    assert_eq!(out.len(), 3);

    // Jittered, out-of-order arrivals — none due before t=60.
    b.handle_inbound(pid(1), &out[0].datagram, 0).unwrap();
    b.handle_inbound(pid(1), &out[2].datagram, 5).unwrap();
    b.handle_inbound(pid(1), &out[1].datagram, 10).unwrap();
    assert!(
        drain_events(&mut b).is_empty(),
        "held for the playout delay"
    );

    b.handle_timeout(60).unwrap();
    b.handle_timeout(70).unwrap();
    let events = drain_events(&mut b);
    let seqs: Vec<u32> = events
        .iter()
        .map(|e| match e {
            MediaEvent::Frame { frame_seq, .. } => *frame_seq,
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(seqs, vec![0, 1, 2], "released strictly in sequence order");
    for (i, e) in events.iter().enumerate() {
        match e {
            MediaEvent::Frame { payload, .. } => assert_eq!(payload, &vec![i as u8; 3]),
            other => panic!("unexpected {other:?}"),
        }
    }

    // A late re-arrival of seq 0 (playout already passed) is dropped, not replayed.
    b.handle_inbound(pid(1), &out[0].datagram, 100).unwrap();
    assert!(drain_events(&mut b).is_empty());
    assert_eq!(b.stats().late_dropped, 1);
}

// 6. Voice loss: a missing seq yields MediaEvent::Loss; later frames still play.
#[test]
fn voice_loss_emits_then_continues() {
    let (mut a, mut b) = pair(cfg(1200, 60, 1000));
    for seq in 0u8..3 {
        a.send_frame(VOICE, &[seq; 3], false, 0).unwrap();
    }
    let out = drain_outbound(&mut a);

    // Deliver seq 0 and seq 2 only (seq 1 is lost on the wire).
    b.handle_inbound(pid(1), &out[0].datagram, 0).unwrap();
    b.handle_inbound(pid(1), &out[2].datagram, 0).unwrap();
    b.handle_timeout(60).unwrap();

    let events = drain_events(&mut b);
    assert_eq!(
        events,
        vec![
            MediaEvent::Frame {
                sender: pid(1),
                track: VOICE,
                frame_seq: 0,
                keyframe: false,
                payload: vec![0; 3],
            },
            MediaEvent::Loss {
                sender: pid(1),
                track: VOICE,
                missing_seq: 1,
            },
            MediaEvent::Frame {
                sender: pid(1),
                track: VOICE,
                frame_seq: 2,
                keyframe: false,
                payload: vec![2; 3],
            },
        ]
    );
}

// 7. Screen keyframe supersedes older incomplete inter-frames.
#[test]
fn screen_keyframe_supersedes_incomplete() {
    let (mut a, mut b) = pair(cfg(HEADER_LEN + 4, 0, 10_000));

    // An inter-frame (seq 0) that we will only PARTIALLY deliver.
    a.send_frame(SCREEN, &(0..20u8).collect::<Vec<_>>(), false, 0)
        .unwrap();
    let inter = drain_outbound(&mut a);
    // A later keyframe (seq 1).
    let key_plaintext: Vec<u8> = (200..220u8).collect();
    a.send_frame(SCREEN, &key_plaintext, true, 0).unwrap();
    let keyframe = drain_outbound(&mut a);

    // Partial inter-frame: only fragments 0 and 1 arrive.
    b.handle_inbound(pid(1), &inter[0].datagram, 0).unwrap();
    b.handle_inbound(pid(1), &inter[1].datagram, 0).unwrap();
    assert!(drain_events(&mut b).is_empty());

    // The keyframe arrives in full and supersedes the stale inter-frame partial.
    for o in &keyframe {
        b.handle_inbound(pid(1), &o.datagram, 0).unwrap();
    }
    assert_eq!(
        drain_events(&mut b),
        vec![MediaEvent::Frame {
            sender: pid(1),
            track: SCREEN,
            frame_seq: 1,
            keyframe: true,
            payload: key_plaintext,
        }]
    );

    // The leftover inter-frame fragments are now stale and never produce a frame.
    for o in inter.iter().skip(2) {
        b.handle_inbound(pid(1), &o.datagram, 0).unwrap();
    }
    assert!(
        drain_events(&mut b).is_empty(),
        "superseded frame stays dropped"
    );
}

// 8. Crypto failure path: wrong epoch / wrong kid -> typed error, frame dropped,
//    engine continues.
#[test]
fn unprotect_failure_is_typed_and_recoverable() {
    use crate::{MediaCoreError, ProtectError};

    let (mut a, mut b) = pair(cfg(1200, 0, 1000));
    a.set_epoch(5);
    b.set_epoch(6); // mismatched epoch -> AEAD tag fails

    a.send_frame(VOICE, b"secret", false, 0).unwrap();
    let out = drain_outbound(&mut a);
    let err = b.handle_inbound(pid(1), &out[0].datagram, 0).unwrap_err();
    assert_eq!(err, MediaCoreError::Protect(ProtectError::AeadFailed));
    assert!(
        drain_events(&mut b).is_empty(),
        "failed frame produced no event"
    );

    // Wrong kid for the sender also fails, and the engine keeps working.
    b.set_epoch(5);
    b.add_peer(pid(1), Kid(0xFF)); // wrong key id
    a.send_frame(VOICE, b"again", false, 0).unwrap();
    let out = drain_outbound(&mut a);
    let err = b.handle_inbound(pid(1), &out[0].datagram, 0).unwrap_err();
    assert_eq!(err, MediaCoreError::Protect(ProtectError::AeadFailed));

    // Correct the key id; a subsequent frame decrypts fine — the engine is intact.
    b.add_peer(pid(1), KID_A);
    a.send_frame(VOICE, b"third", false, 0).unwrap();
    let out = drain_outbound(&mut a);
    b.handle_inbound(pid(1), &out[0].datagram, 0).unwrap();
    let events = drain_events(&mut b);
    assert_eq!(events.len(), 1);
    match &events[0] {
        MediaEvent::Frame { payload, .. } => assert_eq!(payload, b"third"),
        other => panic!("unexpected {other:?}"),
    }
}

// 9. Mesh fan-out: roster of 4 -> one send yields one datagram addressed to all 4,
//    with identical ciphertext (not re-encrypted per recipient).
#[test]
fn mesh_fanout_identical_ciphertext() {
    let mut a = MediaEngine::new(pid(1), KID_A, cfg(1200, 0, 1000), FakeProtector::new());
    for p in 2..=5u8 {
        a.add_peer(pid(p), Kid(u64::from(p)));
    }
    a.add_local_track(VOICE, TrackKind::Voice);

    a.send_frame(VOICE, b"broadcast", false, 0).unwrap();
    let out = drain_outbound(&mut a);
    assert_eq!(out.len(), 1, "single fragment -> single outbound");
    assert_eq!(
        out[0].recipients,
        vec![pid(2), pid(3), pid(4), pid(5)],
        "fanned to the whole sorted roster"
    );
    // Identical ciphertext is the one datagram shared across all recipients.
    assert!(out[0].datagram.len() > HEADER_LEN);
}

// 9b. Audience: `send_frame_to` fans a frame out only to the roster peers named
//     (strangers ignored); an audience with nobody in the roster enqueues nothing
//     but still spends the track's frame_seq, so a left-out peer sees a gap.
#[test]
fn audience_limits_recipients_and_keeps_seq_moving() {
    use std::collections::BTreeSet;
    let mut a = MediaEngine::new(pid(1), KID_A, cfg(1200, 0, 1000), FakeProtector::new());
    for p in 2..=5u8 {
        a.add_peer(pid(p), Kid(u64::from(p)));
    }
    a.add_local_track(SCREEN, TrackKind::Screen);

    let audience: BTreeSet<PeerId> = [pid(3), pid(5), pid(9)].into_iter().collect();
    a.send_frame_to(SCREEN, b"one", true, 0, Some(&audience))
        .unwrap();
    let out = drain_outbound(&mut a);
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].recipients,
        vec![pid(3), pid(5)],
        "only the audience, in roster order"
    );
    let (h0, _) = FragmentHeader::decode(&out[0].datagram).unwrap();
    assert_eq!(h0.frame_seq, 0);

    // Nobody listening: nothing is protected or queued.
    let nobody: BTreeSet<PeerId> = [pid(9)].into_iter().collect();
    a.send_frame_to(SCREEN, b"two", false, 0, Some(&nobody))
        .unwrap();
    assert!(
        drain_outbound(&mut a).is_empty(),
        "no recipient, no datagram"
    );

    // The skipped frame still took seq 1, so the next one is seq 2 (a gap for viewers).
    a.send_frame_to(SCREEN, b"three", false, 0, None).unwrap();
    let out = drain_outbound(&mut a);
    assert_eq!(out[0].recipients, vec![pid(2), pid(3), pid(4), pid(5)]);
    let (h2, _) = FragmentHeader::decode(&out[0].datagram).unwrap();
    assert_eq!(h2.frame_seq, 2);
}

// 10. Golden wire bytes: a crafted header encodes to the exact expected bytes and
//     round-trips through decode.
#[test]
fn golden_wire_bytes() {
    let header = FragmentHeader {
        track: TrackId(7),
        keyframe: true,
        frame_end: true,
        frag_count: 1,
        frag_index: 0,
        frame_seq: 0x0403_0201,
    };
    let datagram = header.encode(&[0xAA, 0xBB]);
    let expected: &[u8] = &[
        WIRE_VERSION,                   // version
        0x07,                           // track
        FLAG_KEYFRAME | FLAG_FRAME_END, // flags = 0x03
        0x00,                           // reserved
        0x01,
        0x00, // frag_count = 1 (LE)
        0x00,
        0x00, // frag_index = 0 (LE)
        0x01,
        0x02,
        0x03,
        0x04, // frame_seq = 0x04030201 (LE)
        0xAA,
        0xBB, // payload
    ];
    assert_eq!(datagram, expected);

    let (decoded, payload) = FragmentHeader::decode(&datagram).unwrap();
    assert_eq!(decoded, header);
    assert_eq!(payload, &[0xAA, 0xBB]);
}

// 11. poll_timeout is consistent and drives handle_timeout to release due frames.
#[test]
fn poll_timeout_drives_release() {
    let (mut a, mut b) = pair(cfg(1200, 60, 1000));
    a.send_frame(VOICE, b"v", false, 0).unwrap();
    let out = drain_outbound(&mut a);

    assert_eq!(b.poll_timeout(), None, "nothing buffered yet");
    b.handle_inbound(pid(1), &out[0].datagram, 0).unwrap();
    assert_eq!(
        b.poll_timeout(),
        Some(60),
        "playout instant is arrival + delay"
    );

    b.handle_timeout(30).unwrap();
    assert!(drain_events(&mut b).is_empty(), "not due yet");
    assert_eq!(b.poll_timeout(), Some(60), "still pending");

    b.handle_timeout(60).unwrap();
    assert_eq!(
        drain_events(&mut b).len(),
        1,
        "released at the polled instant"
    );
    assert_eq!(b.poll_timeout(), None, "buffer drained");
}

// 12. Determinism: identical input + now_ms schedule => identical output sequences.
#[test]
fn deterministic_across_runs() {
    fn run() -> (Vec<OutboundMedia>, Vec<MediaEvent>) {
        let (mut a, mut b) = pair(cfg(HEADER_LEN + 6, 40, 500));
        let mut sent = Vec::new();

        a.send_frame(VOICE, &[1, 2, 3], false, 0).unwrap();
        a.send_frame(VOICE, &[4, 5, 6], false, 0).unwrap();
        a.send_frame(SCREEN, &(0..15u8).collect::<Vec<_>>(), true, 0)
            .unwrap();
        let out = drain_outbound(&mut a);
        sent.extend(out.iter().cloned());

        // A fixed, jittered delivery schedule.
        let schedule = [(0usize, 0u64), (2, 5), (1, 12)];
        for (idx, now) in schedule {
            if let Some(o) = out.get(idx) {
                b.handle_inbound(pid(1), &o.datagram, now).unwrap();
            }
        }
        // Deliver the screen fragments (everything from index 2 onward of the voice
        // sends were single-fragment, so screen fragments are the tail).
        for o in out.iter().skip(2) {
            b.handle_inbound(pid(1), &o.datagram, 12).unwrap();
        }
        for now in [40, 52, 100] {
            b.handle_timeout(now).unwrap();
        }
        (sent, drain_events(&mut b))
    }

    let (out1, ev1) = run();
    let (out2, ev2) = run();
    assert_eq!(out1, out2, "outbound is reproducible");
    assert_eq!(ev1, ev2, "events are reproducible");
    assert!(!ev1.is_empty(), "scenario actually produced events");
}

// 13. Adaptive jitter target (#72a), end-to-end through the public API: an IDENTICAL
//     bursty + reordered delivery schedule is replayed against a FIXED buffer
//     (cap 0) and an ADAPTIVE one (cap 200). The fixed buffer late-drops the
//     reordered frame; the adaptive buffer's widened hold keeps it. Asserts the
//     adaptive engine reports fewer `late_dropped` than the fixed one.
#[test]
fn adaptive_jitter_target_reduces_late_drops() {
    // Build A's 7 single-fragment voice datagrams (seq 0..=6), shared by both runs.
    fn voice_datagrams() -> Vec<OutboundMedia> {
        let mut a = MediaEngine::new(pid(1), KID_A, cfg_adaptive(1200, 20, 200, 1000), {
            FakeProtector::new()
        });
        a.add_peer(pid(2), KID_B);
        a.add_local_track(VOICE, TrackKind::Voice);
        for seq in 0u32..7 {
            a.send_frame(VOICE, &[seq as u8], false, 0).unwrap();
        }
        drain_outbound(&mut a)
    }

    // (seq via datagram index, arrival now_ms): a burst, a jump, a release driver,
    // then the reordered late arrival.
    let schedule = [
        (0usize, 0u64),
        (1, 0),
        (2, 0),
        (3, 0),
        (5, 100),
        (6, 130),
        (4, 140),
    ];

    fn late_drops_for(cap: u64, out: &[OutboundMedia], schedule: &[(usize, u64)]) -> u64 {
        let mut b = MediaEngine::new(pid(2), KID_B, cfg_adaptive(1200, 20, cap, 1000), {
            FakeProtector::new()
        });
        b.add_peer(pid(1), KID_A);
        b.add_local_track(VOICE, TrackKind::Voice);
        for &(idx, now) in schedule {
            b.handle_inbound(pid(1), &out[idx].datagram, now).unwrap();
        }
        b.stats().late_dropped
    }

    let out = voice_datagrams();
    assert_eq!(out.len(), 7, "seven single-fragment voice frames");

    let fixed = late_drops_for(0, &out, &schedule);
    let adaptive = late_drops_for(200, &out, &schedule);

    assert_eq!(fixed, 1, "the fixed buffer late-drops the reordered frame");
    assert_eq!(adaptive, 0, "the adaptive buffer keeps it in time");
    assert!(adaptive < fixed, "adaptation strictly reduces late drops");
}
