//! Message-plane micro-benchmark: send / receive latency through the REAL engine
//! (real OpenMLS, real `RedbStore` on disk), plus a startup (revive) measurement.
//!
//! Run: `cargo run --release -p harmony-engine --example msg_perf -- [N_MSGS]`
//!
//! Not part of the test suite; the timings depend heavily on the machine's fsync
//! cost (cheap on most Linux VMs, milliseconds with macOS `F_FULLFSYNC`), so it
//! also prints the platform-independent number: durable commits (fsyncs) per call.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use harmony_core_types::{Content, IdentityId, Post, SpaceId};
use harmony_engine::{Engine, EngineConfig, EngineStep, KeyExchange, RelayInstance};
use harmony_identity::Keystore;
use harmony_store::{GroupStateStore, RedbStore};

/// A [`RelayInstance`] unique within this process, standing in for the host's
/// fresh-from-the-CSPRNG instance per [`Engine::new`].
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
    commits: Arc<AtomicU64>,
    _dir: tempfile::TempDir,
}

fn keystore(dir: &std::path::Path, name: &str) -> Keystore {
    Keystore::create(dir.join("keystore.json"), name, "pw").expect("keystore")
}

fn node(name: &str) -> Node {
    let dir = tempfile::tempdir().expect("tempdir");
    let ks = keystore(dir.path(), name);
    let id = ks.identity();
    let store = RedbStore::open(dir.path().join("db.redb")).expect("store");
    let commits = store.durable_commit_counter();
    let engine = Engine::new(ks, store, config(), relay_instance()).expect("engine");
    Node {
        engine,
        id,
        commits,
        _dir: dir,
    }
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

fn welcome(step: &EngineStep) -> Vec<u8> {
    step.key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("welcome")
}

fn pct(v: &mut [Duration], p: f64) -> Duration {
    v.sort();
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[i]
}

fn report(label: &str, v: &mut [Duration]) {
    let total: Duration = v.iter().sum();
    println!(
        "{label:<34} n={:<5} mean={:>8.3}ms p50={:>8.3}ms p99={:>8.3}ms",
        v.len(),
        total.as_secs_f64() * 1e3 / v.len() as f64,
        pct(v, 0.5).as_secs_f64() * 1e3,
        pct(v, 0.99).as_secs_f64() * 1e3,
    );
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let ch = SpaceId::from_label("general");
    let mut now = 1_000u64;

    let t = Instant::now();
    let mut a = node("alice");
    let mut b = node("bob");
    println!(
        "two keystores + engines created       {:>8.3}ms",
        t.elapsed().as_secs_f64() * 1e3
    );

    a.engine.create_space(&ch, "test").unwrap();
    let pk = kp(&b.engine.publish_key_package(&ch).unwrap());
    a.engine.add_member(&ch, &pk, now).unwrap();
    now += 5_000;
    let w = welcome(&a.engine.tick(now).unwrap());
    b.engine.join_from_welcome(&ch, &w, now).unwrap();

    let (a0, b0) = (
        a.commits.load(Ordering::Relaxed),
        b.commits.load(Ordering::Relaxed),
    );
    let mut send = Vec::with_capacity(n);
    let mut recv = Vec::with_capacity(n);
    for i in 0..n {
        now += 10;
        let text = format!("message number {i} with a little bit of body text");
        let t = Instant::now();
        let step = a
            .engine
            .send_op(&ch, Content::Post(Post::text(text)), None, now)
            .unwrap();
        send.push(t.elapsed());
        for out in step.outbound() {
            let t = Instant::now();
            b.engine
                .handle_inbound(&out.space, &a.id, &out.frame, now)
                .unwrap();
            recv.push(t.elapsed());
        }
    }
    report("send_text (A)", &mut send);
    report("handle_inbound (B)", &mut recv);
    println!(
        "durable commits per send / receive     {:.2} / {:.2}",
        (a.commits.load(Ordering::Relaxed) - a0) as f64 / n as f64,
        (b.commits.load(Ordering::Relaxed) - b0) as f64 / n as f64,
    );

    // Presence heartbeats ride the same encrypt+persist path.
    let mut pres = Vec::new();
    for _ in 0..50 {
        now += 10;
        let t = Instant::now();
        let _ = a.engine.send_member_state(&ch, true, now).unwrap();
        pres.push(t.elapsed());
    }
    report("send_member_state (A)", &mut pres);

    // Revive B from disk (startup path): unlock keystore + open store + Engine::new.
    let dir = b._dir;
    drop(b.engine);
    let t = Instant::now();
    let ks = Keystore::open(dir.path().join("keystore.json"))
        .unwrap()
        .unlock_with_password("pw")
        .unwrap();
    let unlock = t.elapsed();
    let t = Instant::now();
    let store = RedbStore::open(dir.path().join("db.redb")).unwrap();
    let blob: usize = store
        .load_state(&ch)
        .unwrap()
        .iter()
        .map(|(k, v)| k.len() + v.len())
        .sum();
    let engine = Engine::new(ks, store, config(), relay_instance()).unwrap();
    let revive = t.elapsed();
    println!(
        "keystore unlock                         {:>8.3}ms",
        unlock.as_secs_f64() * 1e3
    );
    println!(
        "store open + Engine::new ({n} msgs)      {:>8.3}ms",
        revive.as_secs_f64() * 1e3
    );
    let t = Instant::now();
    let h = engine.history(&ch).unwrap();
    println!(
        "history() of {} msgs                    {:>8.3}ms",
        h.len(),
        t.elapsed().as_secs_f64() * 1e3
    );
    println!("persisted MLS state (B)                 {blob} bytes");
}
