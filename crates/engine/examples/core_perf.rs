//! Core profiling harness: where does the message plane spend its time as a
//! space grows (more members, more history, more traffic)?
//!
//! Run: `cargo run --release -p harmony-engine --example core_perf -- [SECTION]`
//! where SECTION is one of `group`, `catchup`, `history`, `backlog`,
//! `delivery [GxK]`, `relay`, or `all` (default). Everything goes through the REAL engine (real OpenMLS, real
//! `RedbStore` on disk), so the numbers are end to end. Timings on a cloud VM
//! understate fsync cost (see `msg_perf`); the interesting output here is how
//! each cost SCALES with group size / history length / buffer size.
//!
//! Not part of the test suite.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use harmony_core_types::{
    Content, FileRef, IdentityId, Message, MessageId, Post, SendTime, SpaceId,
};
use harmony_crypto::SpaceGroup;
use harmony_engine::{Engine, EngineConfig, EngineStep, KeyExchange, RelayInstance};
use harmony_identity::Keystore;
use harmony_relay::{FrameTag, OpRef, Relay};
use harmony_store::{GroupStateStore, MessageLog, RedbStore, WriteBatch};

fn relay_instance() -> RelayInstance {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    RelayInstance(bytes)
}

fn config() -> EngineConfig {
    EngineConfig {
        settle_window_ms: 1_000,
        passive_settle_window_ms: 1,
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

/// Bytes this process has passed to write-family syscalls so far (`wchar` in
/// `/proc/self/io`); 0 where unavailable. redb writes through `pwrite`, so the
/// delta across a loop is the store's write volume.
fn wchar() -> u64 {
    std::fs::read_to_string("/proc/self/io")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("wchar: ")
                    .and_then(|v| v.trim().parse().ok())
            })
        })
        .unwrap_or(0)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

fn mean(v: &[Duration]) -> f64 {
    ms(v.iter().sum::<Duration>()) / v.len().max(1) as f64
}

/// Deliver every outbound frame of `step` (from `from`) to `to`.
fn deliver(step: &EngineStep, from: &IdentityId, to: &mut Node, now: u64) {
    for out in step.outbound() {
        to.engine
            .handle_inbound(&out.space, from, &out.frame, now)
            .unwrap();
    }
}

/// A two-real-node space (A founder, B joined) grown to `size` members by
/// adding `size - 2` filler identities that only publish a KeyPackage (they never
/// process anything; A and B are the measured peers). B processes every add.
fn grown_group(size: usize, ch: &SpaceId, now: &mut u64) -> (Node, Node) {
    let mut a = node("alice");
    let mut b = node("bob");
    a.engine.create_space(ch, "test").unwrap();
    let pk = kp(&b.engine.publish_key_package(ch).unwrap());
    a.engine.add_member(ch, &pk, *now).unwrap();
    *now += 5_000;
    let w = welcome(&a.engine.tick(*now).unwrap()).expect("welcome");
    b.engine.join_from_welcome(ch, &w, *now).unwrap();
    for i in 2..size {
        let mut filler = node(&format!("filler{i}"));
        let pk = kp(&filler.engine.publish_key_package(ch).unwrap());
        let add = a.engine.add_member(ch, &pk, *now).unwrap();
        deliver(&add, &a.id.clone(), &mut b, *now);
        *now += 5_000;
        let _ = a.engine.tick(*now).unwrap();
        let _ = b.engine.tick(*now).unwrap();
        drop(filler.engine);
        filler.dir.close().ok();
    }
    assert_eq!(a.engine.members(ch).len(), size);
    assert_eq!(b.engine.epoch(ch), a.engine.epoch(ch));
    (a, b)
}

fn section_group(sizes: &[usize]) {
    println!("\n== group: per-message cost vs member count ==");
    println!(
        "{:>5} {:>11} {:>10} {:>12} {:>12} {:>12} {:>12} {:>12} {:>15} {:>15}",
        "G",
        "MLS state",
        "diff",
        "load",
        "send_op (text)",
        "recv",
        "presence",
        "add_member",
        "KB written/send",
        "KB written/beat"
    );
    for &g in sizes {
        let ch = SpaceId::from_label("general");
        let mut now = 1_000u64;
        let t = Instant::now();
        let (mut a, mut b) = grown_group(g, &ch, &mut now);
        let build = t.elapsed();

        // Crypto-only: diff A's whole OpenMLS key-value store against its persisted
        // copy (what the engine does on EVERY send and receive, `persist_group`,
        // before writing only the changed entries), and revive it from the store's
        // entries (startup).
        let (ks, store) = a.engine.into_parts();
        let entries = store.load_state(&ch).unwrap();
        let state_bytes: usize = entries.iter().map(|(k, v)| k.len() + v.len()).sum();
        a.engine = Engine::new(ks, store, config(), relay_instance()).unwrap();
        let group = SpaceGroup::load_state(&ch, entries.clone()).unwrap();
        let reps = 50;
        let t = Instant::now();
        for _ in 0..reps {
            std::hint::black_box(group.state_delta().unwrap());
        }
        let kv_save = t.elapsed() / reps;
        let t = Instant::now();
        for _ in 0..reps {
            std::hint::black_box(SpaceGroup::load_state(&ch, entries.clone()).unwrap());
        }
        let kv_load = t.elapsed() / reps;

        let n = 200;
        let mut send = Vec::with_capacity(n);
        let mut recv = Vec::with_capacity(n);
        let mut written = 0u64;
        for i in 0..n {
            now += 10;
            let w0 = wchar();
            let t = Instant::now();
            let step = a
                .engine
                .send_op(
                    &ch,
                    Content::Post(Post::text(format!("message {i} with some body text"))),
                    None,
                    now,
                )
                .unwrap();
            send.push(t.elapsed());
            written += wchar() - w0;
            let t = Instant::now();
            deliver(&step, &a.id.clone(), &mut b, now);
            recv.push(t.elapsed());
        }
        let mut pres = Vec::new();
        let w0 = wchar();
        for _ in 0..50 {
            now += 10;
            let t = Instant::now();
            let _ = a.engine.send_member_state(&ch, true, now).unwrap();
            pres.push(t.elapsed());
        }
        let beat_written = (wchar() - w0) as f64 / 50.0 / 1024.0;
        // One more add (commit + Welcome) at this size.
        let mut extra = node("extra");
        let pk = kp(&extra.engine.publish_key_package(&ch).unwrap());
        let t = Instant::now();
        let _ = a.engine.add_member(&ch, &pk, now).unwrap();
        now += 5_000;
        let _ = a.engine.tick(now).unwrap();
        let add = t.elapsed();
        extra.dir.close().ok();

        println!(
            "{:>5} {:>9}KB {:>8.3}ms {:>10.3}ms {:>10.3}ms {:>10.3}ms {:>10.3}ms {:>10.3}ms {:>14.1} {:>14.1}   (setup {:.1}s)",
            g,
            state_bytes / 1024,
            ms(kv_save),
            ms(kv_load),
            mean(&send),
            mean(&recv),
            mean(&pres),
            ms(add),
            written as f64 / n as f64 / 1024.0,
            beat_written,
            build.as_secs_f64(),
        );
    }
}

fn section_catchup(g: usize, n: usize) {
    println!("\n== catchup: {g} members; B offline while A sends {n}, then B pulls over the direct channel ==");
    let ch = SpaceId::from_label("general");
    let mut now = 1_000u64;
    let (mut a, mut b) = grown_group(g, &ch, &mut now);
    let t = Instant::now();
    for i in 0..n {
        now += 10;
        let _ = a
            .engine
            .send_op(
                &ch,
                Content::Post(Post::text(format!(
                    "missed message {i} with some body text"
                ))),
                None,
                now,
            )
            .unwrap();
    }
    println!(
        "A sends (buffered by A's relay)       {:>9.1}ms",
        ms(t.elapsed())
    );

    let mut req = b.engine.request_catch_up(&ch).unwrap().outbound()[0]
        .frame
        .clone();
    let mut serve = Duration::ZERO;
    let mut apply = Duration::ZERO;
    let mut batches = 0;
    let mut bytes = 0usize;
    let w0 = wchar();
    loop {
        let t = Instant::now();
        let Some(batch) = a.engine.answer_catch_up(&ch, &req).unwrap() else {
            break;
        };
        serve += t.elapsed();
        batches += 1;
        bytes += batch.len();
        let t = Instant::now();
        let applied = b.engine.apply_catch_up(&ch, &batch, now).unwrap();
        apply += t.elapsed();
        match applied.follow_up {
            Some(next) => req = next,
            None => break,
        }
    }
    let written = wchar() - w0;
    let got = b.engine.history(&ch).unwrap().len();
    println!(
        "served {batches} batches, {} KiB; B now holds {got} messages",
        bytes / 1024
    );
    println!(
        "serve total {:>9.1}ms   apply total {:>9.1}ms   apply per frame {:>7.3}ms   store writes {:.1} MiB",
        ms(serve),
        ms(apply),
        ms(apply) / n as f64,
        written as f64 / (1024.0 * 1024.0)
    );
}

fn synthetic(ch: &SpaceId, author: &IdentityId, i: u64, logical: u64) -> Message {
    let content = if i.is_multiple_of(100) {
        Content::Post(Post::file(FileRef {
            hash: *blake3::hash(&i.to_le_bytes()).as_bytes(),
            size: 1024,
            name: format!("file{i}.png"),
            mime: "image/png".into(),
        }))
    } else {
        Content::Post(Post::text(format!(
            "synthetic history message {i} with a typical body length"
        )))
    };
    let mut seed = i.to_le_bytes().to_vec();
    seed.extend_from_slice(&ch.0);
    Message {
        id: MessageId(*blake3::hash(&seed).as_bytes()),
        space: ch.clone(),
        author: author.clone(),
        time: SendTime {
            logical,
            wall_clock_ms: 1_000 + i,
        },
        content,
        lifetime_ms: None,
    }
}

fn section_history(n: u64) {
    println!("\n== history: startup + whole-log scans with {n} stored messages ==");
    let ch = SpaceId::from_label("general");
    let a = node("alice");
    let mut engine = a.engine;
    engine.create_space(&ch, "test").unwrap();
    let id = a.id.clone();
    let (ks, mut store) = engine.into_parts();
    store.begin_batch();
    for i in 0..n {
        store.append(synthetic(&ch, &id, i, i + 1)).unwrap();
    }
    store.end_batch().unwrap();
    drop(store);

    let t = Instant::now();
    let store = RedbStore::open(a.dir.path().join("db.redb")).unwrap();
    let open = t.elapsed();
    let t = Instant::now();
    let mut engine = Engine::new(ks, store, config(), relay_instance()).unwrap();
    let new = t.elapsed();
    let t = Instant::now();
    let h = engine.history(&ch).unwrap();
    let hist = t.elapsed();
    let oldest = h[0].id.clone();
    let newest = h[h.len() - 1].id.clone();
    // What the app now loads instead of `history()`: the space-wide ops and the
    // newest page of a channel (with the ops that target it).
    let t = Instant::now();
    let meta = engine.space_meta(&ch).unwrap();
    let page = engine
        .history_page(&ch, &harmony_core_types::ChannelId::GENERAL, None, 300)
        .unwrap();
    let windowed = t.elapsed();
    let t = Instant::now();
    let keep = engine.referenced_blob_hashes();
    let refs = t.elapsed();
    let t = Instant::now();
    engine.message(&ch, &newest).unwrap();
    let get_new = t.elapsed();
    let t = Instant::now();
    engine.message(&ch, &oldest).unwrap();
    let get_old = t.elapsed();
    let t = Instant::now();
    let _ = engine.delete_message(&ch, &oldest);
    let del_old = t.elapsed();
    println!("RedbStore::open                       {:>9.3}ms", ms(open));
    println!("Engine::new (revive 1 channel)        {:>9.3}ms", ms(new));
    println!(
        "history() -> {} msgs              {:>9.3}ms",
        h.len(),
        ms(hist)
    );
    println!(
        "space_meta + history_page -> {} msgs  {:>9.3}ms",
        meta.len() + page.messages.len(),
        ms(windowed)
    );
    println!(
        "referenced_blob_hashes ({} hashes)    {:>9.3}ms",
        keep.len(),
        ms(refs)
    );
    println!(
        "message(newest)                       {:>9.3}ms",
        ms(get_new)
    );
    println!(
        "message(oldest)                       {:>9.3}ms",
        ms(get_old)
    );
    println!(
        "delete_message(oldest)                {:>9.3}ms",
        ms(del_old)
    );
}

fn section_relay() {
    println!("\n== relay: buffer at its byte cap (every observe evicts) ==");
    for frames in [2_000usize, 8_000, 32_000] {
        let mut relay = Relay::new(relay_instance());
        let ch = SpaceId::from_label("general");
        let origin = harmony_core_types::DeviceId([7; 16]);
        let tag = |seq: u64| {
            FrameTag::app(
                1,
                Some(OpRef {
                    device: origin,
                    seq,
                }),
            )
        };
        // Cap = `frames` 1 KiB frames; we push 2x that, so the second half evicts.
        relay.set_max_buffered_bytes(frames * 1024);
        let t = Instant::now();
        for i in 0..frames {
            relay.observe(&ch, i as u64, tag(i as u64 + 1), vec![0u8; 1024]);
        }
        let fill = t.elapsed();
        let t = Instant::now();
        for i in 0..frames {
            relay.observe(&ch, i as u64, tag(i as u64 + 1), vec![0u8; 1024]);
        }
        let evicting = t.elapsed();
        let t = Instant::now();
        relay.prune(10, |_, tag| tag.op.is_some_and(|op| op.seq % 2 == 0));
        let prune = t.elapsed();
        println!(
            "{frames:>6} frames: observe {:>7.3}us/frame filling, {:>9.3}us/frame at cap; prune {:>7.3}ms",
            fill.as_secs_f64() * 1e6 / frames as f64,
            evicting.as_secs_f64() * 1e6 / frames as f64,
            ms(prune)
        );
    }
}

/// A tight send+receive loop at `g` members, for running under a profiler
/// (`valgrind --tool=callgrind --toggle-collect='*send_loop*'`).
#[inline(never)]
fn send_loop(a: &mut Node, b: &mut Node, ch: &SpaceId, now: &mut u64, n: usize) {
    let from = a.id.clone();
    for i in 0..n {
        *now += 10;
        let step = a
            .engine
            .send_op(
                ch,
                Content::Post(Post::text(format!("message {i} with some body text"))),
                None,
                *now,
            )
            .unwrap();
        deliver(&step, &from, b, *now);
    }
}

fn section_profile(g: usize) {
    let ch = SpaceId::from_label("general");
    let mut now = 1_000u64;
    let (mut a, mut b) = grown_group(g, &ch, &mut now);
    send_loop(&mut a, &mut b, &ch, &mut now, 200);
}

/// What a send costs while some device has not acknowledged our recent ops (it
/// is offline, so every op we send stays tracked for resends): per window of
/// sends, the mean time and bytes written per send. Flat is good.
fn section_backlog(total: usize) {
    println!("\n== backlog: A sends {total} posts that one device never acknowledges ==");
    println!(
        "{:>12} {:>12} {:>12} {:>16}",
        "sent so far", "send_op", "recv", "KB written/send"
    );
    let ch = SpaceId::from_label("general");
    let mut now = 1_000u64;
    let (mut a, mut b) = grown_group(3, &ch, &mut now);
    let window = 500;
    let (mut send, mut recv, mut written) = (Vec::new(), Vec::new(), 0u64);
    for i in 0..total {
        now += 10;
        let w0 = wchar();
        let t = Instant::now();
        let step = a
            .engine
            .send_op(
                &ch,
                Content::Post(Post::text(format!("message {i} with some body text"))),
                None,
                now,
            )
            .unwrap();
        send.push(t.elapsed());
        written += wchar() - w0;
        let t = Instant::now();
        deliver(&step, &a.id.clone(), &mut b, now);
        recv.push(t.elapsed());
        if (i + 1) % window == 0 {
            println!(
                "{:>12} {:>10.3}ms {:>10.3}ms {:>16.1}",
                i + 1,
                mean(&send),
                mean(&recv),
                written as f64 / window as f64 / 1024.0
            );
            send.clear();
            recv.clear();
            written = 0;
        }
    }
}

/// The delivery bookkeeping's periodic and per-acknowledgement costs at `g`
/// members while A tracks `k` ops one device never acknowledged: A's idle
/// `tick`, and A receiving one acknowledgement from B.
fn section_delivery(g: usize, k: usize) {
    let ch = SpaceId::from_label("general");
    let mut now = 1_000u64;
    let (mut a, mut b) = grown_group(g, &ch, &mut now);
    for i in 0..k {
        now += 10;
        let step = a
            .engine
            .send_op(
                &ch,
                Content::Post(Post::text(format!("message {i}"))),
                None,
                now,
            )
            .unwrap();
        deliver(&step, &a.id.clone(), &mut b, now);
    }
    // Settle both sides' first ticks.
    now += 100_000;
    let _ = a.engine.tick(now).unwrap();
    let _ = b.engine.tick(now).unwrap();
    let reps = 50;
    let mut tick = Vec::new();
    for _ in 0..reps {
        now += 1_000;
        let t = Instant::now();
        let _ = a.engine.tick(now).unwrap();
        tick.push(t.elapsed());
    }
    let mut ack = Vec::new();
    for _ in 0..reps {
        // B's next acknowledgement (its heartbeat), delivered to A.
        now += 61_000;
        let step = b.engine.tick(now).unwrap();
        let t = Instant::now();
        deliver(&step, &b.id.clone(), &mut a, now);
        ack.push(t.elapsed());
    }
    println!(
        "{:>5} {:>8} {:>10.3}ms {:>10.3}ms",
        g,
        k,
        mean(&tick),
        mean(&ack)
    );
}

fn main() {
    let section = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    let all = section == "all";
    if all || section == "group" {
        section_group(&[2, 10, 50, 128]);
    }
    if all || section == "catchup" {
        section_catchup(2, 2_000);
        section_catchup(50, 2_000);
    }
    if all || section == "history" {
        section_history(50_000);
    }
    if let Some(g) = section.strip_prefix("profile") {
        section_profile(g.parse().unwrap_or(50));
    }
    if all || section == "backlog" {
        section_backlog(4_000);
    }
    if all || section == "delivery" {
        println!("\n== delivery: A tracks K unacknowledged ops ==");
        println!(
            "{:>5} {:>8} {:>12} {:>12}",
            "G", "K", "A tick", "B's ack at A"
        );
        let only: Option<(usize, usize)> = std::env::args().nth(2).map(|v| {
            let (g, k) = v.split_once('x').unwrap();
            (g.parse().unwrap(), k.parse().unwrap())
        });
        let cases = only.map_or(
            vec![
                (2, 0),
                (2, 4_000),
                (64, 0),
                (64, 1_000),
                (128, 0),
                (128, 4_000),
            ],
            |c| vec![c],
        );
        for (g, k) in cases {
            section_delivery(g, k);
        }
    }
    if all || section == "relay" {
        section_relay();
    }
}
