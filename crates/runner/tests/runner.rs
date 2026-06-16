//! REAL multi-peer end-to-end tests for `harmony-runner`.
//!
//! Every peer is a real [`Runner`] over a real [`IrohTransport`] (offline iroh
//! config: loopback, relays disabled, manual bootstrap via exchanged
//! [`PeerAddr`]), a real [`RedbStore`] in a tempdir, and a real unlocked
//! [`Keystore`]. No mocks: joining, key exchange, commits, and offline catch-up
//! all happen over the wire. Every await is wrapped in a timeout, and we await
//! real events instead of sleeping.

use std::path::PathBuf;
use std::time::Duration;

use harmony_core_types::{ChannelId, Content};
use harmony_engine::{Engine, EngineConfig, EngineEvent};
use harmony_identity::Keystore;
use harmony_runner::{Runner, RunnerConfig, RunnerError, RunnerHandle};
use harmony_store::RedbStore;
use harmony_transport::{IrohTransport, NetMode};
use tempfile::TempDir;
use tokio::sync::mpsc::Receiver;
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// Generous per-await budget for real in-process iroh handshakes; long enough to
/// avoid CI flakes, short enough that a hang fails loudly.
const T: Duration = Duration::from_secs(20);

const PASSWORD: &str = "correct horse battery staple";

/// Engine config with a SHORT settle window so an uncontested commit finalizes
/// within a tick or two (the default is 30s — far too slow for a test).
fn engine_config() -> EngineConfig {
    EngineConfig {
        settle_window_ms: 50,
        ttl_ms: 600_000,
        relay_enabled: true,
    }
}

/// Runner config with a fast tick so commits finalize and the Welcome releases
/// promptly.
fn runner_config() -> RunnerConfig {
    RunnerConfig {
        tick_interval: Duration::from_millis(50),
        connectivity_timeout: Duration::from_secs(15),
        catch_up_attempts: 5,
        catch_up_interval: Duration::from_millis(300),
        command_buffer: 256,
        event_buffer: 1024,
    }
}

fn channel() -> ChannelId {
    ChannelId("general".to_string())
}

/// A spawned peer plus the on-disk paths needed to restart it from the SAME
/// persisted store + keystore.
struct Peer {
    handle: RunnerHandle,
    join: JoinHandle<()>,
    /// Identity id, captured for author assertions and restart re-spawns.
    id: harmony_core_types::IdentityId,
    keystore_path: PathBuf,
    store_path: PathBuf,
    /// Held so the tempdir (keystore + store files) outlives the peer.
    _dir: TempDir,
}

/// Build keystore + store on disk, an engine over them, a real transport, and
/// spawn a runner.
async fn spawn_peer(name: &str) -> Peer {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore_path = dir.path().join("keystore.json");
    let store_path = dir.path().join("store.redb");

    let keystore = Keystore::create(&keystore_path, name, PASSWORD).expect("create keystore");
    let id = keystore.identity();
    let store = RedbStore::open(&store_path).expect("open store");
    let engine = Engine::new(keystore, store, engine_config()).expect("engine::new");
    let transport = IrohTransport::spawn(NetMode::Local, None)
        .await
        .expect("spawn transport");
    let (handle, join) = Runner::spawn(engine, transport, runner_config());

    Peer {
        handle,
        join,
        id,
        keystore_path,
        store_path,
        _dir: dir,
    }
}

/// Shut a peer down, await its task (so the engine — and the redb file lock —
/// are fully dropped), then rebuild a fresh runner from the SAME persisted store
/// + keystore. This IS the restart path: `Engine::new` over the same store.
async fn restart_peer(peer: Peer) -> Peer {
    let Peer {
        handle,
        join,
        id,
        keystore_path,
        store_path,
        _dir,
    } = peer;

    handle.shutdown().await;
    timeout(T, join)
        .await
        .expect("task ended")
        .expect("no panic");

    let keystore = Keystore::open(&keystore_path)
        .expect("reopen keystore")
        .unlock_with_password(PASSWORD)
        .expect("unlock");
    let store = RedbStore::open(&store_path).expect("reopen store");
    let engine = Engine::new(keystore, store, engine_config()).expect("rebuild engine");
    let transport = IrohTransport::spawn(NetMode::Local, None)
        .await
        .expect("respawn transport");
    let (handle, join) = Runner::spawn(engine, transport, runner_config());

    Peer {
        handle,
        join,
        id,
        keystore_path,
        store_path,
        _dir,
    }
}

/// Initialize tracing once so the runner's warnings surface in test output.
fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("harmony_runner=warn")),
        )
        .with_test_writer()
        .try_init();
}

/// Await the first event matching `pred`, with a timeout. Panics on timeout or a
/// closed stream — both are real failures for these tests. `label` identifies
/// the await in a timeout panic.
async fn wait_for(
    rx: &mut Receiver<EngineEvent>,
    label: &str,
    pred: impl Fn(&EngineEvent) -> bool,
) -> EngineEvent {
    timeout(T, async {
        loop {
            match rx.recv().await {
                Some(ev) if pred(&ev) => return ev,
                Some(_) => continue,
                None => panic!("event stream closed before awaiting {label}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {label}"))
}

fn is_joined(ev: &EngineEvent, ch: &ChannelId) -> bool {
    matches!(ev, EngineEvent::ChannelJoined(c) if c == ch)
}

fn is_finalized(ev: &EngineEvent) -> bool {
    matches!(ev, EngineEvent::CommitFinalized { .. })
}

fn is_text(ev: &EngineEvent, want: &str) -> bool {
    matches!(ev, EngineEvent::MessageReceived(m)
        if matches!(&m.content, Content::Text(t) if t == want))
}

fn text_of(ev: &EngineEvent) -> Option<(&harmony_core_types::IdentityId, &str)> {
    match ev {
        EngineEvent::MessageReceived(m) => match &m.content {
            Content::Text(t) => Some((&m.author, t.as_str())),
        },
        _ => None,
    }
}

// =============================================================================
// 1. TWO PEERS, LIVE
// =============================================================================

/// A founds a channel; B joins over the wire (KeyPackage -> add_member ->
/// Welcome -> join); A sends "hello" and B's event stream yields it, authored by
/// A's real IdentityId.
#[tokio::test]
async fn two_peers_live_message() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");

    let ch = channel();
    let a_addr = a.handle.local_peer_addr();

    timeout(T, a.handle.create_channel(ch.clone()))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, b.handle.join_channel(ch.clone(), vec![a_addr]))
        .await
        .expect("join timeout")
        .expect("join ok");

    // B becomes an active member only once A's Welcome lands.
    wait_for(&mut b_events, "B joined (two-peer)", |e| is_joined(e, &ch)).await;

    timeout(T, a.handle.send_text(ch.clone(), "hello".to_string()))
        .await
        .expect("send timeout")
        .expect("send ok");

    let ev = wait_for(&mut b_events, "B got hello", |e| is_text(e, "hello")).await;
    let (author, text) = text_of(&ev).expect("a text message");
    assert_eq!(author, &a.id, "author must be A's real identity");
    assert_eq!(text, "hello");

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

// =============================================================================
// 2. THE CAPSTONE — OFFLINE CATCH-UP
// =============================================================================

/// A, B, C in a channel. C shuts down. A commits (self_update) AND sends app
/// messages while C is gone — buffered by the still-online peer(s). C restarts
/// (SAME store, so marks persist) and rejoins; C receives the missed commit and
/// then decrypts the missed app messages IN ORDER, ending CONSISTENT with A.
///
/// We do NOT assert which peer served the catch-up (implicit-ack GC means it may
/// be a buffering peer, not the committer) — only the end state.
#[tokio::test]
async fn offline_catch_up_capstone() {
    init_tracing();
    let ch = channel();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let c = spawn_peer("carol").await;

    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let mut c_events = c.handle.events().expect("c events");

    let a_addr = a.handle.local_peer_addr();
    let b_addr = b.handle.local_peer_addr();

    // A founds; B joins (inviter = A); C joins (inviter = A, also seeds B for
    // gossip). Only A receives each KeyPackage, so only A adds — no double-add.
    timeout(T, a.handle.create_channel(ch.clone()))
        .await
        .expect("create timeout")
        .expect("create ok");

    timeout(T, b.handle.join_channel(ch.clone(), vec![a_addr.clone()]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined (capstone)", |e| is_joined(e, &ch)).await;

    timeout(
        T,
        c.handle
            .join_channel(ch.clone(), vec![a_addr.clone(), b_addr.clone()]),
    )
    .await
    .expect("c join timeout")
    .expect("c join ok");
    wait_for(&mut c_events, "C joined (capstone)", |e| is_joined(e, &ch)).await;

    // C participates before leaving (sends one message). This makes C a KNOWN
    // ORIGINATOR with a frozen implicit-ack mark: the store-and-forward GC then
    // RETAINS every frame after C's last activity for C, instead of pruning it the
    // moment the only other talker (A) acks its own frames. Waiting for A to
    // receive it confirms A buffered C as an originator, so A will serve C's
    // catch-up. (This is the implicit-ack GC working as designed — a lurker that
    // never originates is covered only by the TTL backstop.)
    timeout(T, c.handle.send_text(ch.clone(), "c-was-here".to_string()))
        .await
        .expect("c send timeout")
        .expect("c send ok");
    wait_for(&mut a_events, "A saw C's message", |e| {
        is_text(e, "c-was-here")
    })
    .await;

    // C goes offline. Awaiting the task guarantees its store (redb lock) is freed
    // before we reopen it on restart. `c_dir` keeps C's tempdir (its store +
    // keystore files) alive across the restart.
    c.handle.shutdown().await;
    let c_keystore = c.keystore_path.clone();
    let c_store = c.store_path.clone();
    let _c_dir = c._dir;
    timeout(T, c.join).await.expect("c ended").expect("c clean");

    // While C is down: A issues a commit, waits for it to FINALIZE (so A is at the
    // new epoch and the commit is buffered IN ORDER), THEN sends app frames at the
    // new epoch. Each `send_text(..).await` returns only after the engine has
    // appended + buffered that frame, so on return A's relay holds
    // [commit, m1, m2] in send order — exactly what C will replay.
    //
    // NOTE: we do NOT assert B received these live. Best-effort gossip can deliver
    // app frames out of order, and MLS's sender ratchet then legitimately skips an
    // older generation it has already advanced past — which is precisely why
    // catch-up replays an ORDERED stream. The capstone's guarantee is C-vs-A
    // end-state consistency, served by whichever peer still buffers (A always
    // does, as the committer/author).
    timeout(T, a.handle.self_update(ch.clone()))
        .await
        .expect("self_update timeout")
        .expect("self_update ok");
    wait_for(&mut a_events, "A commit finalized", is_finalized).await;

    timeout(T, a.handle.send_text(ch.clone(), "m1".to_string()))
        .await
        .expect("m1 timeout")
        .expect("m1 ok");
    timeout(T, a.handle.send_text(ch.clone(), "m2".to_string()))
        .await
        .expect("m2 timeout")
        .expect("m2 ok");
    // Keep B's stream from filling its buffer while it sits unused.
    drop(b_events);

    // C restarts from the SAME store + keystore and rejoins. It is already a
    // member (persisted), so the runner reconnects and fires a connectivity-gated
    // catch-up — no re-join handshake.
    let keystore = Keystore::open(&c_keystore)
        .expect("reopen c keystore")
        .unlock_with_password(PASSWORD)
        .expect("unlock c");
    let store = RedbStore::open(&c_store).expect("reopen c store");
    let engine = Engine::new(keystore, store, engine_config()).expect("rebuild c");
    let transport = IrohTransport::spawn(NetMode::Local, None)
        .await
        .expect("respawn c transport");
    let (c_handle, c_join) = Runner::spawn(engine, transport, runner_config());
    let mut c_events = c_handle.events().expect("c2 events");

    timeout(
        T,
        c_handle.join_channel(ch.clone(), vec![a_addr.clone(), b_addr.clone()]),
    )
    .await
    .expect("c rejoin timeout")
    .expect("c rejoin ok");

    // C must replay the missed COMMIT before the app frames encrypted to the new
    // epoch — so it first sees a membership change, then decrypts m1 then m2.
    wait_for(
        &mut c_events,
        "C replayed commit",
        |e| matches!(e, EngineEvent::MembershipChanged { channel } if channel == &ch),
    )
    .await;
    wait_for(&mut c_events, "C caught up m1", |e| is_text(e, "m1")).await;
    wait_for(&mut c_events, "C caught up m2", |e| is_text(e, "m2")).await;

    // End-state consistency with A (NOT a claim about who served the catch-up).
    let a_epoch = timeout(T, a.handle.epoch(ch.clone()))
        .await
        .expect("a epoch timeout")
        .expect("a epoch ok");
    let c_epoch = timeout(T, c_handle.epoch(ch.clone()))
        .await
        .expect("c epoch timeout")
        .expect("c epoch ok");
    assert_eq!(a_epoch, c_epoch, "C converged to A's epoch");
    assert!(a_epoch.is_some());

    let a_hist = timeout(T, a.handle.history(ch.clone()))
        .await
        .expect("a history timeout")
        .expect("a history ok");
    let c_hist = timeout(T, c_handle.history(ch.clone()))
        .await
        .expect("c history timeout")
        .expect("c history ok");
    let texts = |h: &[harmony_core_types::Message]| -> Vec<String> {
        h.iter()
            .map(|m| match &m.content {
                Content::Text(t) => t.clone(),
            })
            .collect()
    };
    // Identical ordered logs is the strongest end-state consistency check; it also
    // implies m1 precedes m2 in C's log, in the one order that decrypts.
    let a_texts = texts(&a_hist);
    let c_texts = texts(&c_hist);
    assert_eq!(a_texts, c_texts, "C's ordered log matches A's");
    let m1 = c_texts.iter().position(|t| t == "m1");
    let m2 = c_texts.iter().position(|t| t == "m2");
    assert!(
        matches!((m1, m2), (Some(i), Some(j)) if i < j),
        "m1 precedes m2 in C's ordered log: {c_texts:?}"
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    c_handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
    timeout(T, c_join).await.expect("c ended").expect("c clean");
}

// =============================================================================
// 3. RESTART CONTINUITY
// =============================================================================

/// A peer rebuilt from its persisted store (Engine::new over the same tempdir)
/// keeps its history WITHOUT re-pulling it, and continues to BOTH send and
/// receive after reconnecting.
#[tokio::test]
async fn restart_continuity() {
    init_tracing();
    let ch = channel();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, a.handle.create_channel(ch.clone()))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, b.handle.join_channel(ch.clone(), vec![a_addr.clone()]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined (restart)", |e| is_joined(e, &ch)).await;

    // A message from A, received live by B...
    timeout(T, a.handle.send_text(ch.clone(), "before".to_string()))
        .await
        .expect("send timeout")
        .expect("send ok");
    wait_for(&mut b_events, "B got before", |e| is_text(e, "before")).await;

    // ...and a message FROM B, so B is a known originator. (This both proves B can
    // send and, via the implicit-ack GC, makes A retain frames after B's last
    // activity for B to pull on its return — see the capstone for the same point.)
    timeout(T, b.handle.send_text(ch.clone(), "from-b".to_string()))
        .await
        .expect("b send timeout")
        .expect("b send ok");
    wait_for(&mut a_events, "A got from-b", |e| is_text(e, "from-b")).await;
    drop(b_events);

    // Restart B from disk alone.
    let b = restart_peer(b).await;
    let mut b_events = b.handle.events().expect("b2 events");

    // Both pre-restart messages survived on disk — proving no full re-pull is
    // needed for continuity (Engine::new emits no catch-up request).
    let hist = timeout(T, b.handle.history(ch.clone()))
        .await
        .expect("history timeout")
        .expect("history ok");
    let texts: Vec<String> = hist
        .iter()
        .map(|m| match &m.content {
            Content::Text(t) => t.clone(),
        })
        .collect();
    assert_eq!(texts.len(), 2, "the log survived the restart: {texts:?}");
    assert!(texts.contains(&"before".to_string()) && texts.contains(&"from-b".to_string()));

    // Reconnect the transport (B is already a member) and receive a NEW message
    // sent after the restart.
    timeout(T, b.handle.join_channel(ch.clone(), vec![a_addr]))
        .await
        .expect("rejoin timeout")
        .expect("rejoin ok");
    timeout(T, a.handle.send_text(ch.clone(), "after".to_string()))
        .await
        .expect("send2 timeout")
        .expect("send2 ok");
    wait_for(&mut b_events, "B got after", |e| is_text(e, "after")).await;

    let hist = timeout(T, b.handle.history(ch.clone()))
        .await
        .expect("history2 timeout")
        .expect("history2 ok");
    assert_eq!(hist.len(), 3, "exactly the three messages, no duplicates");

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

// =============================================================================
// 4. CLEAN SHUTDOWN
// =============================================================================

/// shutdown() ends the task; a second shutdown is a no-op (not a panic); and a
/// command after shutdown returns a typed error rather than hanging or panicking.
#[tokio::test]
async fn clean_shutdown_is_idempotent() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let handle = a.handle.clone();

    handle.shutdown().await;
    timeout(T, a.join)
        .await
        .expect("task ended after shutdown")
        .expect("no panic");

    // Second shutdown after the task is gone: a no-op, never a panic.
    handle.shutdown().await;

    // A command after shutdown maps the closed channel onto a typed error.
    let err = handle
        .send_text(channel(), "into the void".to_string())
        .await
        .expect_err("command after shutdown must error");
    assert!(
        matches!(err, RunnerError::Send | RunnerError::Recv),
        "expected a closed-channel error, got {err:?}"
    );
}

// =============================================================================
// 6. ADDITIVE HANDLE READS/KNOBS (channels + set_ttl_ms)
// =============================================================================

/// `channels()` reflects engine membership (empty, then the founded channel),
/// and `set_ttl_ms()` is accepted at runtime. Single peer, no wire traffic.
#[tokio::test]
async fn channels_and_set_ttl() {
    init_tracing();
    let a = spawn_peer("alice").await;

    assert!(
        timeout(T, a.handle.channels())
            .await
            .expect("channels timeout")
            .expect("channels ok")
            .is_empty(),
        "no channels before creating one"
    );

    let ch = channel();
    timeout(T, a.handle.create_channel(ch.clone()))
        .await
        .expect("create timeout")
        .expect("create ok");

    let listed = timeout(T, a.handle.channels())
        .await
        .expect("channels timeout")
        .expect("channels ok");
    assert_eq!(listed, vec![ch.clone()], "founded channel is listed");

    timeout(T, a.handle.set_ttl_ms(60_000))
        .await
        .expect("set_ttl timeout")
        .expect("set_ttl ok");

    a.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
}
