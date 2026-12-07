//! Community-scale probe: how do the MEMBERSHIP costs of one space grow with its
//! member count? Complements `core_perf` (per-message costs, already flat).
//!
//! Run: `cargo run --release -p harmony-engine --example scale_perf -- [MAX_SIZE]`
//! (default 512). One space is grown by a single adder (the app's invite flow) and
//! at each checkpoint size it prints the BYTES each kind of frame puts on the wire
//! (the gossip cap is 256 KiB) and the CPU each step costs; it stops where the
//! engine refuses an add as too large (`HARMONY_NO_LIMITS=1` measures past that).
//! Not part of the tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use harmony_core_types::{Content, IdentityId, Post, SpaceId};
use harmony_engine::{Engine, EngineConfig, EngineStep, KeyExchange, RelayInstance};
use harmony_identity::Keystore;
use harmony_store::RedbStore;

fn relay_instance() -> RelayInstance {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    RelayInstance(bytes)
}

fn config() -> EngineConfig {
    // `HARMONY_NO_LIMITS=1` lifts the carrier limits, to measure past them.
    let unlimited = std::env::var_os("HARMONY_NO_LIMITS").is_some();
    EngineConfig {
        settle_window_ms: 1_000,
        passive_settle_window_ms: 1,
        max_commit_frame_bytes: if unlimited {
            usize::MAX
        } else {
            harmony_engine::MAX_COMMIT_FRAME_BYTES
        },
        max_welcome_bytes: if unlimited {
            usize::MAX
        } else {
            harmony_engine::MAX_WELCOME_BYTES
        },
        ..EngineConfig::default()
    }
}

struct Node {
    engine: Engine<RedbStore>,
    id: IdentityId,
    dir: tempfile::TempDir,
}

fn node(name: &str) -> Node {
    let dir = tempfile::tempdir().expect("tempdir");
    let ks = Keystore::create(dir.path().join("keystore.json"), name, "pw").expect("keystore");
    let id = ks.identity();
    let store = RedbStore::open(dir.path().join("db.redb")).expect("store");
    let engine = Engine::new(ks, store, config(), relay_instance()).expect("engine");
    Node { engine, id, dir }
}

fn kp(step: &EngineStep) -> Vec<u8> {
    step.key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("kp")
}

fn welcome(step: &EngineStep) -> Option<Vec<u8>> {
    step.key_exchange().iter().find_map(|k| match k {
        KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
        _ => None,
    })
}

fn frame_bytes(step: &EngineStep) -> usize {
    step.outbound().iter().map(|o| o.frame.len()).sum()
}

fn deliver(step: &EngineStep, from: &IdentityId, to: &mut Node, now: u64) {
    for out in step.outbound() {
        to.engine
            .handle_inbound(&out.space, from, &out.frame, now)
            .unwrap();
    }
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

fn main() {
    let max: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(512);
    let ch = SpaceId([7; 32]);
    let mut now = 1_000u64;
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(&ch, "general").unwrap();
    let pk = kp(&b.engine.publish_key_package(&ch).unwrap());
    a.engine.add_member(&ch, &pk, now).unwrap();
    now += 5_000;
    let w = welcome(&a.engine.tick(now).unwrap()).expect("welcome");
    b.engine.join_from_welcome(&ch, &w, now).unwrap();

    println!(
        "{:>5} {:>10} {:>10} {:>10} {:>9} {:>9} {:>10} {:>10} {:>10} {:>9} {:>9} {:>8} {:>8} {:>8} {:>10}",
        "N",
        "commit B",
        "welcome B",
        "kp B",
        "beat B",
        "chat B",
        "add ms",
        "recv-add",
        "join ms",
        "revive",
        "members()",
        "send ms",
        "recv ms",
        "tick ms",
        "beat rx us"
    );
    let mut size = 2usize;
    let mut next_report = 4usize;
    while size < max {
        let mut filler = node(&format!("filler{size}"));
        let pk = kp(&filler.engine.publish_key_package(&ch).unwrap());
        let t = Instant::now();
        let add = match a.engine.add_member(&ch, &pk, now) {
            Ok(add) => add,
            Err(harmony_engine::EngineError::CommitTooLarge { what, len, max, .. }) => {
                println!(
                    "stopped at {size} members: the next add's {what} is {len} bytes, over the {max}-byte limit"
                );
                return;
            }
            Err(e) => panic!("add failed: {e}"),
        };
        let commit_bytes = frame_bytes(&add);
        now += 5_000;
        let tick = a.engine.tick(now).unwrap();
        let add_ms = ms(t);
        let t = Instant::now();
        deliver(&add, &a.id.clone(), &mut b, now);
        // Past B's passive settle window, so the commit is applied inside the timing.
        now += 5_000;
        let _ = b.engine.tick(now).unwrap();
        let recv_ms = ms(t);
        assert_eq!(b.engine.epoch(&ch), a.engine.epoch(&ch));
        size += 1;
        if size == next_report || size == max {
            next_report *= 2;
            let w = welcome(&tick).or_else(|| welcome(&add)).expect("welcome");
            let t = Instant::now();
            filler.engine.join_from_welcome(&ch, &w, now).unwrap();
            let join_ms = ms(t);
            let beat_step = a.engine.send_member_state(&ch, true, now).unwrap();
            let beat = frame_bytes(&beat_step);
            // Receiving one member-state beat (signature + AEAD on the signal lane).
            let t = Instant::now();
            for _ in 0..100 {
                deliver(&beat_step, &a.id.clone(), &mut b, now);
            }
            let beat_recv_us = ms(t) * 10.0;
            let chat_step = a
                .engine
                .send_op(&ch, Content::Post(Post::text("x".repeat(100))), None, now)
                .unwrap();
            let chat = frame_bytes(&chat_step);
            deliver(&chat_step, &a.id.clone(), &mut b, now);
            // Per-message and idle costs at this size (means over 100 runs).
            let (mut send_ms, mut recv_ms2) = (0.0, 0.0);
            for i in 0..100 {
                now += 10;
                let t = Instant::now();
                let step = a
                    .engine
                    .send_op(&ch, Content::Post(Post::text(format!("m{i}"))), None, now)
                    .unwrap();
                send_ms += ms(t);
                let t = Instant::now();
                deliver(&step, &a.id.clone(), &mut b, now);
                recv_ms2 += ms(t);
            }
            let t = Instant::now();
            for _ in 0..100 {
                now += 1_000;
                let _ = b.engine.tick(now).unwrap();
            }
            let tick_ms = ms(t) / 100.0;
            let _ = a.engine.tick(now).unwrap();
            // Restart cost of the joiner (one space of this size).
            let (ks, store) = filler.engine.into_parts();
            let t = Instant::now();
            let engine = Engine::new(ks, store, config(), relay_instance()).unwrap();
            let revive = ms(t);
            let t = Instant::now();
            for _ in 0..100 {
                std::hint::black_box(engine.members(&ch));
            }
            let members = ms(t) / 100.0;
            println!(
                "{:>5} {:>10} {:>10} {:>10} {:>9} {:>9} {:>10.1} {:>10.1} {:>10.1} {:>9.1} {:>9.3} {:>8.3} {:>8.3} {:>8.3} {:>10.1}",
                size,
                commit_bytes,
                w.len(),
                pk.len(),
                beat,
                chat,
                add_ms,
                recv_ms,
                join_ms,
                revive,
                members,
                send_ms / 100.0,
                recv_ms2 / 100.0,
                tick_ms,
                beat_recv_us
            );
        } else {
            drop(filler.engine);
        }
        filler.dir.close().ok();
    }
}
