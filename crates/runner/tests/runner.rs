// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! REAL multi-peer end-to-end tests for `harmony-runner`.
//!
//! Every peer is a real [`Runner`] over a real [`IrohTransport`] (offline iroh
//! config: loopback, relays disabled, manual bootstrap via exchanged
//! [`PeerAddr`]), a real [`RedbStore`] in a tempdir, and a real unlocked
//! [`Keystore`]. No mocks: joining, key exchange, commits, and offline catch-up
//! all happen over the wire. Every await is wrapped in a timeout, and we await
//! real events instead of sleeping.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use harmony_core_types::{AvatarMime, Content, IdentityId, Post, SpaceId};
use harmony_engine::{Engine, EngineConfig, EngineEvent};
use harmony_identity::Keystore;
use harmony_media_io::{
    frames_rms, AudioSink, AudioSource, NoiseSuppression, ToneSource, VoiceProcessing,
};
use harmony_runner::{
    fresh_relay_instance, CallStats, DynMediaBackend, InviteOptions, JoinTicket, MediaBackend,
    MediaEvents, MediaTrackId, RawFile, RawImage, Runner, RunnerConfig, RunnerError, RunnerHandle,
    StateEvents, CALL_SCREEN_TRACK, CALL_VOICE_TRACK,
};
use harmony_store::{RedbStore, SpaceTopicStore};
use harmony_transport::{IrohTransport, NetMode};
use tempfile::TempDir;
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// Generous per-await budget for real in-process iroh handshakes; long enough to
/// avoid CI flakes, short enough that a hang fails loudly.
const T: Duration = Duration::from_secs(20);

const PASSWORD: &str = "correct horse battery staple";

/// Engine config with a SHORT settle window so an uncontested commit finalizes
/// within a tick or two (the default is 30s — far too slow for a test). The passive
/// foreign-commit settle window (HIGH-1) is likewise short so a PASSIVE peer applies a
/// live foreign commit within a tick (the runner ticks every 50 ms) instead of waiting
/// the 3s default.
fn engine_config() -> EngineConfig {
    EngineConfig {
        settle_window_ms: 50,
        passive_settle_window_ms: 50,
        ttl_ms: 600_000,
        relay_enabled: true,
        ..EngineConfig::default()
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
        // Short so a no-peer send is reported failed quickly in tests.
        send_ack_timeout: Duration::from_secs(2),
        // Long so periodic presence beats don't fire mid-test (a goodbye still
        // fires once on shutdown). The first tick is immediate but a no-op until a
        // space exists.
        presence_interval: Duration::from_secs(3600),
        command_buffer: 256,
        avatar_dir: None,
        depot_backends: Default::default(),
    }
}

/// Engine config with a chosen settle window. A longer window keeps the post-restart
/// media re-key commit observably PENDING for long enough that a test can see
/// `send_media` refused before it finalizes.
fn engine_config_settle(settle_window_ms: u64) -> EngineConfig {
    EngineConfig {
        settle_window_ms,
        ..engine_config()
    }
}

fn space() -> SpaceId {
    SpaceId::from_label("general")
}

/// Invite seeds minted by [`found`], by (founder endpoint, space), so [`join`]
/// can present the founder's invite (DEFERRED.md #117).
type MintedInvite = ([u8; 32], SpaceId, [u8; 32]);
static INVITES: Mutex<Vec<MintedInvite>> = Mutex::new(Vec::new());

/// Found `ch` on `h` and open it with an unlimited invite, as the app does.
async fn found(h: &RunnerHandle, ch: &SpaceId) -> Result<(), RunnerError> {
    h.create_space_as(ch.clone(), "test").await?;
    let seed = h
        .create_invite(
            ch.clone(),
            InviteOptions {
                valid_for_ms: None,
                ..InviteOptions::default()
            },
        )
        .await?;
    let me = h.local_peer_addr().endpoint_pubkey;
    INVITES.lock().unwrap().push((me, ch.clone(), seed));
    Ok(())
}

/// Join `ch` via `bootstrap`, presenting the invite of the first contact that
/// founded it with [`found`] (none: a reconnect or a linked device).
async fn join(
    h: &RunnerHandle,
    ch: &SpaceId,
    bootstrap: Vec<harmony_transport::PeerAddr>,
) -> Result<(), RunnerError> {
    let invite = {
        let invites = INVITES.lock().unwrap();
        bootstrap.iter().find_map(|peer| {
            invites
                .iter()
                .rev()
                .find(|(ep, space, _)| ep == &peer.endpoint_pubkey && space == ch)
                .map(|(_, _, seed)| *seed)
        })
    };
    let ticket = JoinTicket {
        invite,
        name: "joiner".into(),
        note: String::new(),
        relay: None,
        topic_check: None,
        followed: false,
    };
    h.join_space_with(ch.clone(), bootstrap, ticket).await
}

/// A spawned peer plus the on-disk paths needed to restart it from the SAME
/// persisted store + keystore.
struct Peer {
    handle: RunnerHandle,
    join: JoinHandle<()>,
    /// Identity id, captured for author assertions and restart re-spawns.
    id: harmony_core_types::IdentityId,
    /// This peer's device (its media-plane id).
    device: harmony_core_types::DeviceId,
    keystore_path: PathBuf,
    store_path: PathBuf,
    /// Held so the tempdir (keystore + store files) outlives the peer.
    _dir: TempDir,
}

/// Build keystore + store on disk, an engine over them, a real transport, and
/// spawn a runner.
async fn spawn_peer(name: &str) -> Peer {
    spawn_peer_cfg(name, engine_config()).await
}

/// Like [`spawn_peer`] but with a caller-chosen [`EngineConfig`] (e.g. a longer settle
/// window for the post-restart media re-key test).
async fn spawn_peer_cfg(name: &str, config: EngineConfig) -> Peer {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore_path = dir.path().join("keystore.json");
    let store_path = dir.path().join("store.redb");

    let keystore = Keystore::create(&keystore_path, name, PASSWORD).expect("create keystore");
    let id = keystore.identity();
    let device = keystore.device_id();
    let store = RedbStore::open(&store_path).expect("open store");
    let engine = Engine::new(
        keystore,
        store,
        config,
        fresh_relay_instance().expect("rng"),
    )
    .expect("engine::new");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        None,
        std::sync::Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("spawn transport");
    let (handle, join) = Runner::spawn(engine, transport, runner_config());

    Peer {
        handle,
        join,
        id,
        device,
        keystore_path,
        store_path,
        _dir: dir,
    }
}

/// Shut a peer down, await its task (so the engine — and the redb file lock —
/// are fully dropped), then rebuild a fresh runner from the SAME persisted store
/// + keystore. This IS the restart path: `Engine::new` over the same store.
async fn restart_peer(peer: Peer) -> Peer {
    restart_peer_cfg(peer, engine_config()).await
}

/// Like [`restart_peer`] but with a caller-chosen [`EngineConfig`].
async fn restart_peer_cfg(peer: Peer, config: EngineConfig) -> Peer {
    restart_peer_with(peer, config, runner_config()).await
}

/// Like [`restart_peer_cfg`] with a caller-chosen [`RunnerConfig`] too.
async fn restart_peer_with(peer: Peer, config: EngineConfig, runner: RunnerConfig) -> Peer {
    let Peer {
        handle,
        join,
        id,
        device,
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
    let engine = Engine::new(
        keystore,
        store,
        config,
        fresh_relay_instance().expect("rng"),
    )
    .expect("rebuild engine");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        None,
        std::sync::Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("respawn transport");
    let (handle, join) = Runner::spawn(engine, transport, runner);

    Peer {
        handle,
        join,
        id,
        device,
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
    rx: &mut StateEvents,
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

/// [`wait_for`] on the lossy media stream.
async fn wait_for_media(
    rx: &mut MediaEvents,
    label: &str,
    pred: impl Fn(&EngineEvent) -> bool,
) -> EngineEvent {
    timeout(T, async {
        loop {
            match rx.recv().await {
                Some(ev) if pred(&ev) => return ev,
                Some(_) => continue,
                None => panic!("media stream closed before awaiting {label}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {label}"))
}

fn is_joined(ev: &EngineEvent, ch: &SpaceId) -> bool {
    matches!(ev, EngineEvent::SpaceJoined(c) if c == ch)
}

fn is_finalized(ev: &EngineEvent) -> bool {
    matches!(ev, EngineEvent::CommitFinalized { .. })
}

/// A plain text post.
fn post(text: &str) -> Content {
    Content::Post(Post::text(text))
}

fn is_text(ev: &EngineEvent, want: &str) -> bool {
    matches!(ev, EngineEvent::MessageReceived(m)
        if m.content.text_and_mentions().is_some_and(|(t, _)| t == want))
}

fn text_of(ev: &EngineEvent) -> Option<(&harmony_core_types::IdentityId, &str)> {
    match ev {
        EngineEvent::MessageReceived(m) => m
            .content
            .text_and_mentions()
            .map(|(text, _)| (&m.author, text)),
        _ => None,
    }
}

/// What a person reads in a logged message: a post's text, else its first
/// attachment's name; empty for any other op.
fn line_text(m: &harmony_core_types::Message) -> String {
    match m.content.post() {
        Some(post) if !post.text.is_empty() => post.text.clone(),
        Some(post) => post
            .attachments
            .first()
            .map(|f| f.name.clone())
            .unwrap_or_default(),
        None => String::new(),
    }
}

// =============================================================================
// 1. TWO PEERS, LIVE
// =============================================================================

/// A founds a space; B joins over the wire (KeyPackage -> add_member ->
/// Welcome -> join); A sends "hello" and B's event stream yields it, authored by
/// A's real IdentityId.
#[tokio::test]
async fn two_peers_live_message() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");

    let ch = space();
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("join timeout")
        .expect("join ok");

    // B becomes an active member only once A's Welcome lands.
    wait_for(&mut b_events, "B joined (two-peer)", |e| is_joined(e, &ch)).await;

    timeout(T, a.handle.send_op(ch.clone(), post("hello"), None))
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

/// A phone app leaving the screen (`set_foreground(false)`) says goodbye at once, so
/// its peers show it offline; coming back shows it online again (docs/ios.md).
#[tokio::test]
async fn going_to_the_background_shows_offline_then_online() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");

    let ch = space();
    let a_addr = a.handle.local_peer_addr();
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("join timeout")
        .expect("join ok");
    let a_id = a.id.clone();
    let presence = move |e: &EngineEvent, want: bool| {
        matches!(e, EngineEvent::PresenceChanged { identity, online, .. }
            if *identity == a_id && *online == want)
    };
    // A's first online beat can land before B's join event, or be lost before the
    // mesh forms (signals are never buffered), so note it in passing, warm the mesh
    // with a message, and only then ask A to beat again if B has not seen it yet.
    let seen_online = std::cell::Cell::new(false);
    let note = |e: &EngineEvent| {
        if presence(e, true) {
            seen_online.set(true);
        }
    };
    wait_for(&mut b_events, "B joined", |e| {
        note(e);
        is_joined(e, &ch)
    })
    .await;
    timeout(T, a.handle.send_op(ch.clone(), post("warm"), None))
        .await
        .expect("warm send timeout")
        .expect("warm send ok");
    wait_for(&mut b_events, "B got warm", |e| {
        note(e);
        is_text(e, "warm")
    })
    .await;
    if !seen_online.get() {
        timeout(T, a.handle.set_foreground(true))
            .await
            .expect("foreground timeout")
            .expect("foreground ok");
        wait_for(&mut b_events, "B sees A online", |e| presence(e, true)).await;
    }

    timeout(T, a.handle.set_foreground(false))
        .await
        .expect("background timeout")
        .expect("background ok");
    wait_for(&mut b_events, "B sees A offline", |e| presence(e, false)).await;

    timeout(T, a.handle.set_foreground(true))
        .await
        .expect("foreground timeout")
        .expect("foreground ok");
    wait_for(&mut b_events, "B sees A online again", |e| {
        presence(e, true)
    })
    .await;

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// A phone in a call keeps running when it leaves the screen (its audio session holds
/// the app), so it stays ONLINE then, and says goodbye only once the call ends.
#[tokio::test]
async fn leaving_the_screen_in_a_call_stays_online_until_the_call_ends() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();
    let a_id = a.id.clone();
    let presence = move |e: &EngineEvent, want: bool| {
        matches!(e, EngineEvent::PresenceChanged { identity, online, .. }
            if *identity == a_id && *online == want)
    };
    let offline = |e: &EngineEvent| presence(e, false);
    // B must see A online first (presence events are flip-only); see
    // `going_to_the_background_shows_offline_then_online` for why this dance.
    let seen_online = std::cell::Cell::new(false);
    let note = |e: &EngineEvent| {
        if presence(e, true) {
            seen_online.set(true);
        }
    };
    let a_addr = a.handle.local_peer_addr();
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut b_events, "B joined", |e| {
        note(e);
        is_joined(e, &ch)
    })
    .await;
    let room = voice_channel(&a.handle, &ch).await;
    wait_for_channel(&b.handle, &ch, room).await;
    if !seen_online.get() {
        timeout(T, a.handle.set_foreground(true))
            .await
            .expect("foreground timeout")
            .expect("foreground ok");
        wait_for(&mut b_events, "B sees A online", |e| presence(e, true)).await;
    }
    timeout(T, start_voice(&a.handle, &ch, room))
        .await
        .expect("start_call timeout")
        .expect("start_call ok");
    timeout(T, a.handle.set_foreground(false))
        .await
        .expect("background timeout")
        .expect("background ok");
    // A goodbye would reach B within milliseconds; none may come while A is in the call.
    let early = timeout(Duration::from_secs(2), async {
        loop {
            match b_events.recv().await {
                Some(ev) if offline(&ev) => return,
                Some(_) => continue,
                None => std::future::pending::<()>().await,
            }
        }
    })
    .await;
    assert!(early.is_err(), "A said goodbye while still in the call");

    timeout(T, a.handle.end_call(ch.clone()))
        .await
        .expect("end_call timeout")
        .expect("end_call ok");
    wait_for(&mut b_events, "B sees A offline after the call", |e| {
        offline(e)
    })
    .await;

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// Shutdown is BOUNDED even when a neighbour vanished without closing anything: B's
/// runner task is aborted (its endpoint is dropped with no QUIC close and no
/// gossip goodbye), so A's goodbye, gossip `Disconnect` and connection close all
/// target a peer that will never answer. A's runner must still end well inside the
/// shutdown budget (goodbye 2 s + helpers 2 s + router 8 s + endpoint close 3 s),
/// rather than waiting on the dead peer.
#[tokio::test]
async fn shutdown_is_bounded_after_a_neighbour_vanishes() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a.handle.local_peer_addr()]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut b_events, "B joined (vanish)", |e| is_joined(e, &ch)).await;
    timeout(T, b.handle.send_op(ch.clone(), post("here"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    wait_for(&mut a_events, "A got here", |e| is_text(e, "here")).await;

    // B disappears abruptly: abort, never a clean shutdown.
    b.join.abort();
    let _ = b.join.await;

    a.handle.shutdown().await;
    timeout(Duration::from_secs(16), a.join)
        .await
        .expect("A's shutdown must stay within its bounded budget")
        .expect("a clean");
}

// =============================================================================
// 2. THE CAPSTONE — OFFLINE CATCH-UP
// =============================================================================

/// A, B, C in a space. C shuts down. A commits (self_update) AND sends app
/// messages while C is gone — buffered by the still-online peer(s). C restarts
/// (SAME store, so marks persist) and rejoins; C receives the missed commit and
/// then decrypts the missed app messages IN ORDER, ending CONSISTENT with A.
///
/// We do NOT assert which peer served the catch-up (implicit-ack GC means it may
/// be a buffering peer, not the committer) — only the end state.
#[tokio::test]
async fn offline_catch_up_capstone() {
    init_tracing();
    let ch = space();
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
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");

    timeout(T, join(&b.handle, &ch, vec![a_addr.clone()]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined (capstone)", |e| is_joined(e, &ch)).await;

    timeout(
        T,
        join(&c.handle, &ch, vec![a_addr.clone(), b_addr.clone()]),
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
    timeout(T, c.handle.send_op(ch.clone(), post("c-was-here"), None))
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
    // new epoch. Each `send_op(..).await` returns only after the engine has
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

    timeout(T, a.handle.send_op(ch.clone(), post("m1"), None))
        .await
        .expect("m1 timeout")
        .expect("m1 ok");
    timeout(T, a.handle.send_op(ch.clone(), post("m2"), None))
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
    let engine = Engine::new(
        keystore,
        store,
        engine_config(),
        fresh_relay_instance().expect("rng"),
    )
    .expect("rebuild c");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        None,
        std::sync::Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("respawn c transport");
    let (c_handle, c_join) = Runner::spawn(engine, transport, runner_config());
    let mut c_events = c_handle.events().expect("c2 events");

    timeout(
        T,
        join(&c_handle, &ch, vec![a_addr.clone(), b_addr.clone()]),
    )
    .await
    .expect("c rejoin timeout")
    .expect("c rejoin ok");

    // C must replay the missed COMMIT before the app frames encrypted to the new
    // epoch — so it first sees a membership change, then decrypts m1 and m2.
    //
    // m1/m2 may surface in EITHER order: C requests catch-up from both A and B, and
    // B's buffer can hold the frames in a different order than A sent them (live
    // gossip to B is best-effort). MLS's per-sender ratchet keeps the skipped key, so
    // the later-arriving one still decrypts, and display order comes from the
    // logical clock, not arrival. Waiting for m1 THEN m2 discarded an early m2 and
    // timed out (~1 run in 6).
    wait_for(
        &mut c_events,
        "C replayed commit",
        |e| matches!(e, EngineEvent::MembershipChanged { space } if space == &ch),
    )
    .await;
    let (mut got_m1, mut got_m2) = (false, false);
    while !(got_m1 && got_m2) {
        let ev = wait_for(&mut c_events, "C caught up m1 and m2", |e| {
            is_text(e, "m1") || is_text(e, "m2")
        })
        .await;
        got_m1 |= is_text(&ev, "m1");
        got_m2 |= is_text(&ev, "m2");
    }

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
    let texts =
        |h: &[harmony_core_types::Message]| -> Vec<String> { h.iter().map(line_text).collect() };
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
    let ch = space();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr.clone()]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined (restart)", |e| is_joined(e, &ch)).await;

    // A message from A, received live by B...
    timeout(T, a.handle.send_op(ch.clone(), post("before"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    wait_for(&mut b_events, "B got before", |e| is_text(e, "before")).await;

    // ...and a message FROM B, so B is a known originator. (This both proves B can
    // send and, via the implicit-ack GC, makes A retain frames after B's last
    // activity for B to pull on its return — see the capstone for the same point.)
    timeout(T, b.handle.send_op(ch.clone(), post("from-b"), None))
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
    let texts: Vec<String> = hist.iter().map(line_text).collect();
    assert_eq!(texts.len(), 2, "the log survived the restart: {texts:?}");
    assert!(texts.contains(&"before".to_string()) && texts.contains(&"from-b".to_string()));

    // Reconnect the transport (B is already a member) and receive a NEW message
    // sent after the restart.
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("rejoin timeout")
        .expect("rejoin ok");
    timeout(T, a.handle.send_op(ch.clone(), post("after"), None))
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
// 3b. REGRESSION — reconnect after restart pulls messages sent while offline
// =============================================================================

/// Guards the reported "disconnect/reconnect severs the connection; backlog never
/// arrives" bug (case b, process restart). A peer that restarts and reconnects must
/// PULL the messages a still-online peer sent while it was down — not merely resume
/// live traffic. `restart_continuity` covers the live-resume direction; this adds
/// the offline-BACKLOG direction for the minimal two-peer, chat-only case (the
/// 3-peer capstone additionally exercises a missed commit; this is the focused
/// guard for the exact symptom).
///
/// `harmony-app` reconnects on restart by replaying `join_space` with the
/// bootstrap peers it persisted on the original join (see `run_event_pump` and the
/// `peers` sidecar). This test drives that same runner reconnect path directly: the
/// fix it guards is that the restart path re-subscribes the overlay at all.
#[tokio::test]
async fn reconnect_after_restart_pulls_offline_messages() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr.clone()]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined (offline-backlog)", |e| {
        is_joined(e, &ch)
    })
    .await;

    // Both originate so A retains post-departure frames for B (implicit-ack GC).
    timeout(T, a.handle.send_op(ch.clone(), post("before"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    wait_for(&mut b_events, "B got before", |e| is_text(e, "before")).await;
    timeout(T, b.handle.send_op(ch.clone(), post("from-b"), None))
        .await
        .expect("b send timeout")
        .expect("b send ok");
    wait_for(&mut a_events, "A got from-b", |e| is_text(e, "from-b")).await;
    drop(b_events);

    // Restart B (rebuilds engine + a FRESH transport, exactly like the app). It is
    // NOT yet reconnected — its new transport has joined no topic.
    let b = restart_peer(b).await;
    let mut b_events = b.handle.events().expect("b2 events");

    // While B is rebuilt-but-not-reconnected, A sends a message B misses live. A is
    // the only other talker and B is a known originator, so A buffers it FOR B.
    timeout(T, a.handle.send_op(ch.clone(), post("while-away"), None))
        .await
        .expect("away send timeout")
        .expect("away send ok");

    // B reconnects exactly as harmony-app does: `join_space` with the remembered
    // bootstrap peer. Already a member, so this re-subscribes the overlay and pulls
    // catch-up over the direct space — no key-package/welcome dance.
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("rejoin timeout")
        .expect("rejoin ok");

    // The crux: the message sent while B was offline arrives via catch-up — the
    // backlog the severance bug dropped on the floor.
    wait_for(&mut b_events, "B pulled while-away backlog", |e| {
        is_text(e, "while-away")
    })
    .await;

    // History is consistent and duplicate-free across the restart + catch-up.
    let hist = timeout(T, b.handle.history(ch.clone()))
        .await
        .expect("history timeout")
        .expect("history ok");
    let texts: Vec<String> = hist.iter().map(line_text).collect();
    assert_eq!(
        texts.len(),
        3,
        "before + from-b + while-away, no duplicates: {texts:?}"
    );
    assert!(
        texts.contains(&"while-away".to_string()),
        "offline backlog was pulled on reconnect: {texts:?}"
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

// =============================================================================
// 3c. REGRESSION — a reconnected peer can still SEND decryptably
// =============================================================================

/// Guards the reported "after reconnect, the peer can no longer send" bug over the
/// real stack (real iroh + the redb `GroupStateStore`, which the deterministic
/// engine test `restart_after_send_does_not_rewind_the_sender_ratchet` exercises
/// with an in-memory store). A peer that SENT before restarting advanced its MLS
/// sender ratchet; if that advance was not persisted, the restart rewinds it and
/// the next send reuses a consumed generation, which every receiver rejects with
/// `SecretReuseError` — the messages vanish. Here B sends before AND after a
/// restart, and A must decrypt the post-restart message.
#[tokio::test]
async fn reconnected_peer_can_still_send() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr.clone()]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined (send-after-restart)", |e| {
        is_joined(e, &ch)
    })
    .await;

    // B sends BEFORE restarting — A consumes B's first sender-ratchet generation.
    timeout(T, b.handle.send_op(ch.clone(), post("b-before"), None))
        .await
        .expect("b1 send timeout")
        .expect("b1 send ok");
    wait_for(&mut a_events, "A got b-before", |e| is_text(e, "b-before")).await;
    drop(b_events);

    // Restart B and reconnect (replays join_channel like harmony-app does).
    let b = restart_peer(b).await;
    let mut b_events = b.handle.events().expect("b2 events");
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("rejoin timeout")
        .expect("rejoin ok");

    // Warm the mesh in the RELIABLE direction first (established A -> rejoined B), so
    // A and B are gossip neighbours before B broadcasts back. A freshly-rejoined
    // peer's own broadcasts reach established members only once the mesh integrates
    // (see `restart_continuity` / `reconnect_member_issues_no_add`); this is a
    // transport timing concern, orthogonal to the ratchet bug under test here.
    timeout(T, a.handle.send_op(ch.clone(), post("warm"), None))
        .await
        .expect("warm send timeout")
        .expect("warm send ok");
    // "warm" can reach B through its catch-up request (a direct connection) before
    // B's gossip link is back (on macOS with iroh 1.7 the gossip dial after a
    // restart takes about a second), so also wait until B's overlay is connected:
    // a broadcast into an empty overlay is lost, which is not what this test is about.
    let b_connected = std::cell::Cell::new(false);
    let note_connected = |e: &EngineEvent| {
        if let EngineEvent::ConnectionChanged { space, connected } = e {
            if *space == ch {
                b_connected.set(*connected);
            }
        }
    };
    wait_for(&mut b_events, "B got warm", |e| {
        note_connected(e);
        is_text(e, "warm")
    })
    .await;
    if !b_connected.get() {
        wait_for(&mut b_events, "B's overlay connected", |e| {
            matches!(e, EngineEvent::ConnectionChanged { space, connected: true } if *space == ch)
        })
        .await;
    }

    // B sends AGAIN. With the ratchet persisted this uses a fresh generation and A
    // decrypts it; with the rewind bug it reuses "b-before"'s generation and A
    // drops it as undecryptable (SecretReuseError) — the message never arrives.
    timeout(T, b.handle.send_op(ch.clone(), post("b-after"), None))
        .await
        .expect("b2 send timeout")
        .expect("b2 send ok");
    wait_for(&mut a_events, "A got b-after (reconnected send)", |e| {
        is_text(e, "b-after")
    })
    .await;

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

// =============================================================================
// 3d. SEND STATUS — pending / sent / failed, plus resend & delete
// =============================================================================

/// A send with NO connected peer is reported failed (the severed-after-reconnect
/// case the UI greys then flags), and the failed message is RETAINED locally — not
/// dropped — so the user can resend or delete it.
#[tokio::test]
async fn send_without_a_peer_is_reported_failed() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let mut a_events = a.handle.events().expect("a events");
    let ch = space();
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");

    timeout(T, a.handle.send_op(ch.clone(), post("nobody-home"), None))
        .await
        .expect("send timeout")
        .expect("send ok");

    wait_for(
        &mut a_events,
        "send failed (no peer)",
        |e| matches!(e, EngineEvent::MessageSendFailed { space, .. } if space == &ch),
    )
    .await;
    assert_eq!(
        timeout(T, a.handle.history(ch.clone()))
            .await
            .expect("hist timeout")
            .expect("hist ok")
            .len(),
        1,
        "a failed send is retained locally, not dropped"
    );

    a.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
}

/// A send on a space with a connected peer is reported sent (UI clears the
/// "sending…" state), and the peer receives it.
#[tokio::test]
async fn send_with_a_connected_peer_is_reported_sent() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined (sent)", |e| is_joined(e, &ch)).await;

    timeout(T, a.handle.send_op(ch.clone(), post("hello"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    wait_for(
        &mut a_events,
        "A send confirmed sent",
        |e| matches!(e, EngineEvent::MessageSent { space, .. } if space == &ch),
    )
    .await;
    wait_for(&mut b_events, "B got hello", |e| is_text(e, "hello")).await;

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// Deleting a failed message removes it from the durable log (and announces it).
#[tokio::test]
async fn delete_removes_a_failed_message() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let mut a_events = a.handle.events().expect("a events");
    let ch = space();
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, a.handle.send_op(ch.clone(), post("oops"), None))
        .await
        .expect("send timeout")
        .expect("send ok");

    let ev = wait_for(&mut a_events, "failed", |e| {
        matches!(e, EngineEvent::MessageSendFailed { .. })
    })
    .await;
    let EngineEvent::MessageSendFailed { message, .. } = ev else {
        unreachable!()
    };

    timeout(T, a.handle.delete_message(ch.clone(), message.clone()))
        .await
        .expect("delete timeout")
        .expect("delete ok");
    wait_for(
        &mut a_events,
        "deleted",
        |e| matches!(e, EngineEvent::MessageDeleted { message: m, .. } if m == &message),
    )
    .await;
    assert!(
        timeout(T, a.handle.history(ch.clone()))
            .await
            .expect("hist timeout")
            .expect("hist ok")
            .is_empty(),
        "the deleted message is gone from the log"
    );

    a.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
}

/// Resending a failed message re-broadcasts its RETAINED frame and re-confirms.
/// With still no peer it fails again for the SAME id — proving the frame was kept
/// and re-attempted (rather than minting a new message).
#[tokio::test]
async fn resend_reattempts_a_failed_message() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let mut a_events = a.handle.events().expect("a events");
    let ch = space();
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, a.handle.send_op(ch.clone(), post("retry-me"), None))
        .await
        .expect("send timeout")
        .expect("send ok");

    let ev = wait_for(&mut a_events, "failed once", |e| {
        matches!(e, EngineEvent::MessageSendFailed { .. })
    })
    .await;
    let EngineEvent::MessageSendFailed { message, .. } = ev else {
        unreachable!()
    };

    timeout(T, a.handle.resend(ch.clone(), message.clone()))
        .await
        .expect("resend timeout")
        .expect("resend ok");
    wait_for(
        &mut a_events,
        "failed again (resend)",
        |e| matches!(e, EngineEvent::MessageSendFailed { message: m, .. } if m == &message),
    )
    .await;

    a.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
}

// =============================================================================
// 3e. FOUNDER RECONNECT + CONNECTION INDICATOR
// =============================================================================

/// The space CREATOR reconnects after a restart using ONLY its persisted learned
/// peers — no bootstrap re-supplied. A founder has no join-time inviter, so before
/// this fix it dialed nobody on reconnect and was severed. The runner now remembers
/// every member it learns (here, B, from B's KeyPackage envelope) and re-dials them.
#[tokio::test]
async fn founder_reconnects_without_re_passing_peers() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await; // the founder
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    // B joins → A receives B's KeyPackage and persists B's address.
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined (founder-reconnect)", |e| {
        is_joined(e, &ch)
    })
    .await;

    // Exchange both ways so the live mesh is established and B is a known originator.
    timeout(T, a.handle.send_op(ch.clone(), post("a1"), None))
        .await
        .expect("a1 timeout")
        .expect("a1 ok");
    wait_for(&mut b_events, "B got a1", |e| is_text(e, "a1")).await;
    timeout(T, b.handle.send_op(ch.clone(), post("b1"), None))
        .await
        .expect("b1 timeout")
        .expect("b1 ok");
    wait_for(&mut a_events, "A got b1", |e| is_text(e, "b1")).await;
    drop(a_events);

    // Restart the FOUNDER and reconnect with NO bootstrap — exactly what the app's
    // run_event_pump does (`join_space(ch, [])`). The founder must re-dial its
    // PERSISTED member B; pre-fix this timed out, severed.
    let a = restart_peer(a).await;
    let mut a_events = a.handle.events().expect("a2 events");
    timeout(T, join(&a.handle, &ch, Vec::new()))
        .await
        .expect("rejoin timeout")
        .expect("rejoin ok");

    // B sends; the reconnected founder receives it — proving it re-formed the mesh
    // from persisted peers alone.
    timeout(T, b.handle.send_op(ch.clone(), post("b2"), None))
        .await
        .expect("b2 timeout")
        .expect("b2 ok");
    wait_for(&mut a_events, "founder got b2 after reconnect", |e| {
        is_text(e, "b2")
    })
    .await;

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// Joining a space that gains a neighbour emits `ConnectionChanged{connected:true}`
/// — the per-space online indicator.
#[tokio::test]
async fn connection_changed_is_emitted_on_join() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined (conn)", |e| is_joined(e, &ch)).await;

    // Once the mesh forms, A observes its space go connected.
    wait_for(
        &mut a_events,
        "A sees connected",
        |e| matches!(e, EngineEvent::ConnectionChanged { space, connected: true } if space == &ch),
    )
    .await;

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

// =============================================================================
// 3b. PRIVATE GOSSIP TOPICS (DEFERRED.md #105)
// =============================================================================

/// Shut `peer` down and wait for its task, releasing the redb lock so a test can
/// inspect (or tamper with) its store. Returns the store path + a peer shell that
/// [`restart_peer`] can revive.
async fn stop_peer(peer: Peer) -> (PathBuf, Peer) {
    let Peer {
        handle,
        join,
        id,
        device,
        keystore_path,
        store_path,
        _dir,
    } = peer;
    handle.shutdown().await;
    timeout(T, join)
        .await
        .expect("task ended")
        .expect("no panic");
    let path = store_path.clone();
    let shell = Peer {
        handle,
        // Already awaited; `restart_peer` awaits this trivially finished task.
        join: tokio::spawn(async {}),
        id,
        device,
        keystore_path,
        store_path,
        _dir,
    };
    (path, shell)
}

fn stored_topic_key(path: &std::path::Path, ch: &SpaceId) -> Option<[u8; 32]> {
    RedbStore::open(path)
        .expect("open store")
        .load_topic_key(ch)
        .expect("load key")
}

/// The founder mints a random topic key and the joiner receives the SAME key
/// with its Welcome (both persist it), while an unrelated founder of a space
/// with the SAME NAME gets a different key, so the two never share a topic.
#[tokio::test]
async fn welcome_carries_the_founders_topic_key() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let c = spawn_peer("carol").await; // founds an unrelated same-named space
    let mut b_events = b.handle.events().expect("b events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, found(&c.handle, &ch))
        .await
        .expect("c create timeout")
        .expect("c create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined (topic key)", |e| is_joined(e, &ch)).await;
    timeout(T, a.handle.send_op(ch.clone(), post("keyed"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    wait_for(&mut b_events, "B got keyed", |e| is_text(e, "keyed")).await;

    let (a_path, _a) = stop_peer(a).await;
    let (b_path, _b) = stop_peer(b).await;
    let (c_path, _c) = stop_peer(c).await;
    let a_key = stored_topic_key(&a_path, &ch).expect("founder persisted its key");
    let b_key = stored_topic_key(&b_path, &ch).expect("joiner persisted its key");
    let c_key = stored_topic_key(&c_path, &ch).expect("other founder persisted its key");
    assert_eq!(
        a_key, b_key,
        "the Welcome hands the joiner the founder's key"
    );
    assert_ne!(a_key, c_key, "same-named channels get independent keys");
}

/// History for new members: what the founder posted BEFORE the joiner was admitted
/// (which the joiner can never decrypt) reaches it in the state bundle beside the
/// Welcome, and is in its history by the time `SpaceJoined` fires.
#[tokio::test]
async fn a_joiner_sees_history_from_before_it_joined() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(
        T,
        a.handle.send_op(ch.clone(), post("before you came"), None),
    )
    .await
    .expect("send timeout")
    .expect("send ok");
    timeout(T, join(&b.handle, &ch, vec![a.handle.local_peer_addr()]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut b_events, "B joined", |e| is_joined(e, &ch)).await;
    let history = timeout(T, b.handle.history(ch.clone()))
        .await
        .expect("history timeout")
        .expect("history ok");
    assert!(
        history.iter().any(|m| m
            .content
            .post()
            .is_some_and(|p| p.text == "before you came")),
        "the pre-join post arrived in the state bundle"
    );
}

/// Sync model F1 / rule R1: a file reaches a device by WHATEVER carried its
/// message. A photo posted before the joiner arrived reaches it only in the state
/// bundle beside the Welcome (not live gossip, not catch-up); the joiner must
/// still download it without a click.
#[tokio::test]
async fn a_joiner_downloads_a_photo_from_before_it_joined() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    let bytes = make_test_png(8, 8, 3);
    let hash = *blake3::hash(&bytes).as_bytes();
    timeout(
        T,
        a.handle.send_file(
            ch.clone(),
            harmony_core_types::ChannelId::GENERAL,
            RawFile {
                bytes: bytes.clone(),
                name: "photo.png".to_string(),
            },
            None,
        ),
    )
    .await
    .expect("send timeout")
    .expect("send ok");
    timeout(T, join(&b.handle, &ch, vec![a.handle.local_peer_addr()]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(
        &mut b_events,
        "B has the photo",
        |e| matches!(e, EngineEvent::FileAvailable { hash: h } if *h == hash),
    )
    .await;
    assert!(
        timeout(T, b.handle.has_file(hash))
            .await
            .expect("has_file timeout")
            .expect("has_file ok"),
        "B holds the photo from before it joined"
    );
    a.handle.shutdown().await;
    b.handle.shutdown().await;
}

/// Several files and a caption go out as ONE post (the app's upload tray): the
/// receiver gets a single message with the text and every attachment, and fetches
/// each file. A batch holding an empty file sends nothing.
#[tokio::test]
async fn several_files_and_text_send_as_one_post() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a.handle.local_peer_addr()]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut b_events, "B joined", |e| is_joined(e, &ch)).await;

    // An empty file in the batch: refused before anything is served or sent.
    let refused = timeout(
        T,
        a.handle.send_post_with_files(
            ch.clone(),
            harmony_core_types::Post::text("nope".to_string()),
            vec![
                RawFile {
                    bytes: b"x".to_vec(),
                    name: "a.txt".to_string(),
                },
                RawFile {
                    bytes: Vec::new(),
                    name: "empty.txt".to_string(),
                },
            ],
            None,
        ),
    )
    .await
    .expect("send timeout");
    assert!(matches!(refused, Err(RunnerError::File(_))), "{refused:?}");

    let one = make_test_png(8, 8, 3);
    let two = b"meeting notes".to_vec();
    let hashes = [
        *blake3::hash(&one).as_bytes(),
        *blake3::hash(&two).as_bytes(),
    ];
    let id = timeout(
        T,
        a.handle.send_post_with_files(
            ch.clone(),
            harmony_core_types::Post::text("two files".to_string()),
            vec![
                RawFile {
                    bytes: one,
                    name: "photo.png".to_string(),
                },
                RawFile {
                    bytes: two,
                    name: "notes.txt".to_string(),
                },
            ],
            None,
        ),
    )
    .await
    .expect("send timeout")
    .expect("send ok")
    .expect("the post has an id");

    let got = wait_for(
        &mut b_events,
        "B gets the post",
        |e| matches!(e, EngineEvent::MessageReceived(m) if m.id == id),
    )
    .await;
    let EngineEvent::MessageReceived(message) = got else {
        unreachable!("matched above")
    };
    let post = message.content.post().expect("a post");
    assert_eq!(post.text, "two files");
    let names: Vec<&str> = post.attachments.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["photo.png", "notes.txt"]);
    assert_eq!(post.attachments[0].mime, "image/png");
    for hash in hashes {
        if !timeout(T, b.handle.has_file(hash))
            .await
            .expect("has_file timeout")
            .expect("has_file ok")
        {
            wait_for(
                &mut b_events,
                "B has the file",
                |e| matches!(e, EngineEvent::FileAvailable { hash: h } if *h == hash),
            )
            .await;
        }
    }
    // The refused batch never reached B.
    let history = timeout(T, b.handle.history(ch.clone()))
        .await
        .expect("history timeout")
        .expect("history ok");
    assert!(!history
        .iter()
        .any(|m| m.content.post().is_some_and(|p| p.text == "nope")));
    a.handle.shutdown().await;
    b.handle.shutdown().await;
}

/// A member whose stored topic key is missing is REFUSED on rejoin with a typed
/// error, never silently dropped onto some other (guessable) topic.
#[tokio::test]
async fn rejoin_without_a_stored_topic_key_is_refused() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");

    let (path, shell) = stop_peer(a).await;
    {
        let mut store = RedbStore::open(&path).expect("open store");
        assert!(store.load_topic_key(&ch).expect("load").is_some());
        store.delete_topic_key(&ch).expect("tamper: delete key");
    }
    let a = restart_peer(shell).await;
    let result = timeout(T, join(&a.handle, &ch, Vec::new()))
        .await
        .expect("rejoin timeout");
    assert!(
        matches!(result, Err(RunnerError::MissingTopicKey(ref c)) if c == &ch),
        "expected MissingTopicKey, got {result:?}"
    );

    a.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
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

    // A command after shutdown maps the closed space onto a typed error.
    let err = handle
        .send_op(space(), post("into the void"), None)
        .await
        .expect_err("command after shutdown must error");
    assert!(
        matches!(err, RunnerError::Send | RunnerError::Recv),
        "expected a closed-channel error, got {err:?}"
    );
}

// =============================================================================
// 5. RECONNECT ISSUES NO ADD (BUG 1)
// =============================================================================

/// A member rebuilt via `Engine::new` over its persisted store "joins" the
/// space again. This is a RECONNECT, not a new join: the runner must NOT run
/// the key-package/welcome dance (which would try to re-add an identity already
/// in the group — MLS's "duplicate signature key" error). We prove it by checking
/// the inviter's epoch is UNCHANGED across the reconnect (no re-add commit), and
/// that the reconnected peer still both sends and receives.
#[tokio::test]
async fn reconnect_member_issues_no_add() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr.clone()]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined (reconnect)", |e| is_joined(e, &ch)).await;

    // Exchange both directions so B is a known originator (its frames are retained
    // for catch-up) and the add has fully settled.
    timeout(T, a.handle.send_op(ch.clone(), post("before"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    wait_for(&mut b_events, "B got before", |e| is_text(e, "before")).await;
    timeout(T, b.handle.send_op(ch.clone(), post("from-b"), None))
        .await
        .expect("b send timeout")
        .expect("b send ok");
    wait_for(&mut a_events, "A got from-b", |e| is_text(e, "from-b")).await;

    // The inviter's epoch after exactly one add (B). The reconnect must NOT bump it.
    let epoch_before = timeout(T, a.handle.epoch(ch.clone()))
        .await
        .expect("a epoch timeout")
        .expect("a epoch ok");
    assert_eq!(
        epoch_before,
        Some(2),
        "epoch after the invite commit and the single add of B"
    );
    drop(b_events);

    // Restart B from disk alone, then RECONNECT (B is already a member). The
    // engine was revived by `Engine::new`, so a join here must take the reconnect
    // path: resubscribe + catch-up, with NO key package and NO add.
    let b = restart_peer(b).await;
    let mut b_events = b.handle.events().expect("b2 events");
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("rejoin timeout")
        .expect("rejoin ok");

    // B receives a NEW message after reconnect — proving it resubscribed and is
    // delivered to without any re-join handshake. (B already proved it can SEND
    // via "from-b" before the restart; a freshly-rejoined peer's own broadcasts
    // reach established members only after the mesh re-integrates, so — like
    // `restart_continuity` — we assert the reliable receive direction here.)
    timeout(T, a.handle.send_op(ch.clone(), post("after"), None))
        .await
        .expect("send2 timeout")
        .expect("send2 ok");
    wait_for(&mut b_events, "B got after (reconnect)", |e| {
        is_text(e, "after")
    })
    .await;

    // The inviter issued NO re-add: its epoch is exactly what it was before the
    // reconnect (a re-add — the BUG-1 symptom — would have advanced it, if it did
    // not first fail outright with a duplicate-signature-key error).
    let epoch_after = timeout(T, a.handle.epoch(ch.clone()))
        .await
        .expect("a epoch2 timeout")
        .expect("a epoch2 ok");
    assert_eq!(
        epoch_after, epoch_before,
        "reconnect must not issue an add; A's epoch is unchanged"
    );

    // B's log is intact with no duplicates from the rejoin/catch-up: the two
    // pre-restart messages plus the one received after.
    let hist = timeout(T, b.handle.history(ch.clone()))
        .await
        .expect("history timeout")
        .expect("history ok");
    let texts: Vec<String> = hist.iter().map(line_text).collect();
    assert_eq!(
        texts.len(),
        3,
        "exactly three messages, no duplicates: {texts:?}"
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

// =============================================================================
// 6. TWO CONCURRENT JOINERS, SERIALIZED (BUG 2)
// =============================================================================

/// A founds a space; B and C request to join AT THE SAME TIME, both with A as
/// their (sole) inviter. Two adds race for A's single in-flight commit slot. The
/// runner serializes them: each gets its Welcome (so both fire `SpaceJoined`),
/// A's epoch advances by exactly two (two distinct, ordered adds), and both
/// newcomers go on to send and receive. Without serialization, the second add is
/// rejected and its Welcome is orphaned ("no invitee recorded for welcome"),
/// stranding one joiner in the gossip topic but never an MLS member.
#[tokio::test]
async fn two_concurrent_joiners_are_both_admitted() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let c = spawn_peer("carol").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let mut c_events = c.handle.events().expect("c events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");

    // B and C fire their join requests CONCURRENTLY — both publish a KeyPackage to
    // A, so A sees the two adds racing for its one in-flight commit slot.
    let (rb, rc) = tokio::join!(
        timeout(T, join(&b.handle, &ch, vec![a_addr.clone()])),
        timeout(T, join(&c.handle, &ch, vec![a_addr.clone()])),
    );
    rb.expect("b join timeout").expect("b join ok");
    rc.expect("c join timeout").expect("c join ok");

    // Both newcomers receive their Welcome — the serialized adds BOTH landed. This
    // is the crux: without serialization, the second add is rejected and its
    // Welcome is orphaned, so one of these `SpaceJoined`s would never arrive.
    wait_for(&mut b_events, "B joined (concurrent)", |e| {
        is_joined(e, &ch)
    })
    .await;
    wait_for(&mut c_events, "C joined (concurrent)", |e| {
        is_joined(e, &ch)
    })
    .await;

    // Exactly two adds happened, in sequence: create(0) -> invite(1) -> +first ->
    // +second == 3. (Without serialization the second add is rejected; A would be
    // at epoch 2.)
    let a_epoch = timeout(T, a.handle.epoch(ch.clone()))
        .await
        .expect("a epoch timeout")
        .expect("a epoch ok");
    assert_eq!(
        a_epoch,
        Some(3),
        "the invite commit and two serialized adds advanced A to epoch 3"
    );

    // The two adds are ordered, so one joiner was added SECOND (joining directly at
    // epoch 3, in lock-step with A) and the other FIRST (joining at epoch 2). Which
    // is which is nondeterministic, so discover it: the one already at A's epoch is
    // a fresh full-member that can talk to A live (like the capstone's C).
    let b_epoch = timeout(T, b.handle.epoch(ch.clone()))
        .await
        .expect("b epoch timeout")
        .expect("b epoch ok");
    let c_epoch = timeout(T, c.handle.epoch(ch.clone()))
        .await
        .expect("c epoch timeout")
        .expect("c epoch ok");
    let (live_h, live_ev, lagging_h) = if b_epoch == Some(3) {
        (&b.handle, &mut b_events, &c.handle)
    } else {
        (&c.handle, &mut c_events, &b.handle)
    };

    // BOTH joiners hold an MLS membership (each got its Welcome) — neither is the
    // stranded "in the topic but not a member" victim of the orphaned-Welcome bug.
    assert!(
        b_epoch.is_some() && c_epoch.is_some(),
        "both are active members"
    );

    // SEND proof: the in-lock-step joiner sends, and A receives it.
    timeout(T, live_h.send_op(ch.clone(), post("from-joiner"), None))
        .await
        .expect("joiner send timeout")
        .expect("joiner send ok");
    wait_for(&mut a_events, "A got from-joiner", |e| {
        is_text(e, "from-joiner")
    })
    .await;

    // RECEIVE proof: A broadcasts and the in-lock-step joiner gets it live.
    timeout(T, a.handle.send_op(ch.clone(), post("all-welcome"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    wait_for(live_ev, "live joiner got all-welcome", |e| {
        is_text(e, "all-welcome")
    })
    .await;

    // NOTE on the OTHER joiner: it was added first, so it sits one epoch behind A
    // until it applies the second add. Bringing an online-but-behind *lurker* (one
    // that never originated a frame) fully current is the store-and-forward /
    // catch-up concern — its missed commit can be implicit-ack GC'd before it pulls
    // it, exactly the caveat the offline-catch-up capstone documents — and is
    // orthogonal to this fix. So, like the capstone with its middle peer, we assert
    // it is an admitted member (above) but do not re-assert its live convergence
    // here. The serialized admission of BOTH joiners is the property under test.
    let _ = lagging_h;

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    c.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
    timeout(T, c.join).await.expect("c ended").expect("c clean");
}

// =============================================================================
// 8. PROFILE PROPAGATION OVER THE WIRE
// =============================================================================

fn is_profile(ev: &EngineEvent, who: &IdentityId, name: &str) -> bool {
    matches!(ev, EngineEvent::ProfileUpdated { identity, display_name, .. }
        if identity == who && display_name == name)
}

/// #24: a received file is auto-fetched INTO THE LOCAL STORE with throttled progress
/// reports, then `FileAvailable`; the receiver can confirm it holds the file without
/// reading its bytes (`has_file`), and the bytes read back byte-identically.
#[tokio::test]
async fn received_file_streams_into_the_store_with_progress() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();
    let a_addr = a.handle.local_peer_addr();
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut b_events, "B joined (file)", |e| is_joined(e, &ch)).await;

    // ~1.2 MiB: several bao chunk groups, so the fetch reports progress.
    let bytes = b"harmony-file-progress-".repeat(55_000);
    let hash = *blake3::hash(&bytes).as_bytes();
    let total = bytes.len() as u64;
    timeout(
        T,
        a.handle.send_file(
            ch.clone(),
            harmony_core_types::ChannelId::GENERAL,
            RawFile {
                bytes: bytes.clone(),
                name: "notes.bin".to_string(),
            },
            None,
        ),
    )
    .await
    .expect("send timeout")
    .expect("send ok");

    let mut progress = Vec::new();
    timeout(T, async {
        loop {
            match b_events.recv().await {
                Some(EngineEvent::FileProgress {
                    hash: h,
                    received,
                    total: t,
                }) if h == hash => {
                    assert_eq!(t, total, "progress carries the FileRef size");
                    progress.push(received);
                }
                Some(EngineEvent::FileAvailable { hash: h }) if h == hash => return,
                Some(_) => continue,
                None => panic!("event stream closed before FileAvailable"),
            }
        }
    })
    .await
    .expect("timed out waiting for the file to arrive");

    assert!(!progress.is_empty(), "the fetch reported progress");
    assert!(
        progress.windows(2).all(|w| w[0] <= w[1]),
        "progress never goes backwards: {progress:?}"
    );
    assert!(progress.iter().all(|&n| n <= total), "{progress:?}");
    assert!(
        timeout(T, b.handle.has_file(hash))
            .await
            .expect("has_file timeout")
            .expect("has_file ok"),
        "B holds the file completely"
    );
    let read = timeout(T, b.handle.file_bytes(hash))
        .await
        .expect("read timeout")
        .expect("read ok")
        .expect("B holds the file bytes");
    assert_eq!(read, bytes, "the streamed file reads back byte-identically");

    a.handle.shutdown().await;
    b.handle.shutdown().await;
}

/// Over a warmed-up mesh, `set_profile` propagates a name/colour to the other
/// peer in BOTH directions, and the `profile()` / `profiles()` read-throughs then
/// reflect it — the GUI's update + initial-paint paths, exercised end to end.
///
/// We first exchange a chat message each way so the gossip overlay is established
/// in both directions before announcing. (Reliably delivering a profile to a
/// brand-new, not-yet-meshed joiner is the same store-and-forward "lurker gap"
/// that bounds chat history — DEFERRED.md — and is covered deterministically
/// by the engine's late-joiner test, not asserted over best-effort gossip here.)
#[tokio::test]
async fn profile_propagates_over_the_wire() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut b_events, "B joined (profile)", |e| is_joined(e, &ch)).await;

    // Warm the mesh BOTH ways so later profile broadcasts are reliably delivered.
    timeout(T, a.handle.send_op(ch.clone(), post("hi"), None))
        .await
        .expect("a send timeout")
        .expect("a send ok");
    wait_for(&mut b_events, "B got hi", |e| is_text(e, "hi")).await;
    timeout(T, b.handle.send_op(ch.clone(), post("yo"), None))
        .await
        .expect("b send timeout")
        .expect("b send ok");
    wait_for(&mut a_events, "A got yo", |e| is_text(e, "yo")).await;

    // A announces a profile; B learns it.
    timeout(
        T,
        a.handle
            .set_profile("alice".into(), "#ff8800".into(), "say hi".into()),
    )
    .await
    .expect("a set_profile timeout")
    .expect("a set_profile ok");
    wait_for(&mut b_events, "B learns A's profile", |e| {
        is_profile(e, &a.id, "alice")
    })
    .await;
    let a_seen = timeout(T, b.handle.profile(a.id.clone()))
        .await
        .expect("profile timeout")
        .expect("profile ok");
    assert_eq!(
        a_seen.map(|p| (p.display_name, p.color)),
        Some(("alice".to_string(), "#ff8800".to_string())),
        "B's read-through view of A reflects the announced profile"
    );

    // B announces its own profile; A learns it.
    timeout(
        T,
        b.handle
            .set_profile("bob".into(), "#00bb00".into(), String::new()),
    )
    .await
    .expect("b set_profile timeout")
    .expect("b set_profile ok");
    wait_for(&mut a_events, "A learns B's profile", |e| {
        is_profile(e, &b.id, "bob")
    })
    .await;

    // `profiles()` lists both identities for the GUI's initial paint.
    let listed = timeout(T, a.handle.profiles())
        .await
        .expect("profiles timeout")
        .expect("profiles ok");
    assert!(
        listed
            .iter()
            .any(|p| p.identity == a.id && p.display_name == "alice")
            && listed
                .iter()
                .any(|p| p.identity == b.id && p.display_name == "bob"),
        "A's profile cache holds both profiles: {listed:?}"
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// A member who set a profile BEFORE someone joined is still named for the joiner.
/// Found in the multi-instance GUI test: the admitter's re-announce at add-finalize
/// went out before the joiner was on the topic, and the dedup mark then counted the
/// joiner as reached, so a newcomer saw the admitter as a hex id indefinitely.
#[tokio::test]
async fn a_joiner_learns_existing_members_profiles() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(
        T,
        a.handle
            .set_profile("alice".into(), "#ff8800".into(), String::new()),
    )
    .await
    .expect("a set_profile timeout")
    .expect("a set_profile ok");
    timeout(T, join(&b.handle, &ch, vec![a.handle.local_peer_addr()]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut b_events, "B learns A's profile after joining", |e| {
        is_profile(e, &a.id, "alice")
    })
    .await;
    a.handle.shutdown().await;
    b.handle.shutdown().await;
}

// =============================================================================
// 7. ADDITIVE HANDLE READS/KNOBS (spaces + set_ttl_ms)
// =============================================================================

/// `spaces()` reflects engine membership (empty, then the founded space),
/// and `set_ttl_ms()` is accepted at runtime. Single peer, no wire traffic.
#[tokio::test]
async fn spaces_and_set_ttl() {
    init_tracing();
    let a = spawn_peer("alice").await;

    assert!(
        timeout(T, a.handle.spaces())
            .await
            .expect("channels timeout")
            .expect("channels ok")
            .is_empty(),
        "no channels before creating one"
    );

    let ch = space();
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");

    let listed = timeout(T, a.handle.spaces())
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

// =============================================================================
// PROFILE + AVATAR PULL (milestone 1A capstone)
// =============================================================================

fn is_avatar(ev: &EngineEvent, who: &IdentityId) -> bool {
    matches!(ev, EngineEvent::AvatarUpdated { identity, .. } if identity == who)
}

/// A fresh PNG; `seed` varies the content so two avatars get different hashes.
fn make_test_png(w: u32, h: u32, seed: u8) -> Vec<u8> {
    let img = image::RgbImage::from_fn(w, h, |x, y| {
        image::Rgb([
            (x as u8).wrapping_add(seed),
            (y as u8).wrapping_mul(2),
            seed.wrapping_add(50),
        ])
    });
    let mut bytes = Vec::new();
    image::DynamicImage::ImageRgb8(img)
        .write_to(
            &mut std::io::Cursor::new(&mut bytes),
            image::ImageFormat::Png,
        )
        .expect("encode test png");
    bytes
}

fn hash_of(ev: &EngineEvent) -> [u8; 32] {
    match ev {
        EngineEvent::AvatarUpdated { hash, .. } => *hash,
        other => panic!("expected AvatarUpdated, got {other:?}"),
    }
}

/// Acceptance #9: B sets a profile WITH an avatar; A pulls it directly (out of
/// space) and ends up holding B's name/status AND the avatar bytes (BLAKE3 ==
/// ref). B updates the avatar (seq+1); A's next refresh yields the new hash/bytes.
/// The profile record (= the ALPN response) carries NO avatar bytes — only the
/// reference. A re-pull of the same (non-newer) record does not downgrade A.
#[tokio::test]
async fn profile_and_avatar_pull_round_trip() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let b_addr = b.handle.local_peer_addr();

    // B sets a profile with a v1 avatar. No space is involved — this is the
    // out-of-band, pull-on-demand path.
    let image_v1 = make_test_png(300, 200, 1);
    timeout(
        T,
        b.handle
            .set_profile_with_avatar("bob".into(), "#00bb00".into(), "hi".into(), image_v1),
    )
    .await
    .expect("b set timeout")
    .expect("b set ok");

    // A pulls B's profile directly; the avatar bytes are then fetched automatically.
    timeout(T, a.handle.refresh_profile(b.id.clone(), b_addr.clone()))
        .await
        .expect("refresh timeout")
        .expect("refresh ok");
    wait_for(&mut a_events, "A learns B's profile", |e| {
        is_profile(e, &b.id, "bob")
    })
    .await;
    let hash1 =
        hash_of(&wait_for(&mut a_events, "A gets B's avatar", |e| is_avatar(e, &b.id)).await);

    // A holds the record (name/status + an AvatarRef) and the avatar BYTES.
    let rec1 = timeout(T, a.handle.profile(b.id.clone()))
        .await
        .expect("p timeout")
        .expect("p ok")
        .expect("present");
    assert_eq!(rec1.display_name, "bob");
    assert_eq!(rec1.status, "hi");
    let ref1 = rec1.avatar.expect("record carries an avatar ref");
    assert_eq!(ref1.hash, hash1);

    let bytes1 = timeout(T, a.handle.avatar_bytes(hash1))
        .await
        .expect("ab timeout")
        .expect("ab ok")
        .expect("avatar bytes present");
    assert_eq!(
        blake3::hash(&bytes1).as_bytes(),
        &hash1,
        "fetched avatar bytes hash to the referenced hash"
    );
    assert_eq!(
        bytes1.len() as u32,
        ref1.size,
        "byte length matches the ref"
    );

    // CORE INVARIANT: the profile RECORD (the ALPN response payload) carries NO
    // avatar bytes — only a small fixed-size reference. Its wire encoding is far
    // smaller than the image it points at.
    let record_wire = postcard::to_allocvec(&rec1).expect("encode record");
    // The record carries the hybrid device key + signature (~3.8 KB) plus a
    // small fixed-size avatar ref: bounded by those, never by the image.
    let record_cap =
        harmony_core_types::SIGNATURE_KEY_LEN + harmony_core_types::SIGNATURE_LEN + 1024;
    assert!(
        record_wire.len() < record_cap
            && !record_wire
                .windows(bytes1.len().min(64))
                .any(|w| w == &bytes1[..bytes1.len().min(64)]),
        "the profile record is a tiny reference, not an image ({} bytes)",
        record_wire.len()
    );

    // B updates its avatar (version bumps); A's next refresh yields the new bytes.
    let image_v2 = make_test_png(256, 256, 2);
    timeout(
        T,
        b.handle
            .set_profile_with_avatar("bob".into(), "#00bb00".into(), "v2".into(), image_v2),
    )
    .await
    .expect("b set2 timeout")
    .expect("b set2 ok");
    timeout(T, a.handle.refresh_profile(b.id.clone(), b_addr.clone()))
        .await
        .expect("refresh2 timeout")
        .expect("refresh2 ok");
    let hash2 = hash_of(
        &wait_for(&mut a_events, "A gets B's v2 avatar", |e| {
            matches!(e, EngineEvent::AvatarUpdated { identity, hash }
                if identity == &b.id && hash != &hash1)
        })
        .await,
    );
    assert_ne!(hash2, hash1, "the updated avatar has a new content hash");
    let bytes2 = timeout(T, a.handle.avatar_bytes(hash2))
        .await
        .expect("ab2 timeout")
        .expect("ab2 ok")
        .expect("v2 avatar bytes");
    assert_eq!(blake3::hash(&bytes2).as_bytes(), &hash2);
    let rec2 = timeout(T, a.handle.profile(b.id.clone()))
        .await
        .expect("p2 timeout")
        .expect("p2 ok")
        .expect("present");
    assert_eq!(rec2.status, "v2", "A advanced to the newer record");
    let v2 = rec2.version;

    // A re-pulls the SAME (now non-newer) record: last-writer-wins means it does
    // NOT downgrade or duplicate. (Strictly-older replay is unit-tested in the
    // engine; here we prove an equal-seq re-pull is a no-op for A's cached state.)
    timeout(T, a.handle.refresh_profile(b.id.clone(), b_addr.clone()))
        .await
        .expect("refresh3 timeout")
        .expect("refresh3 ok");
    let rec3 = timeout(T, a.handle.profile(b.id.clone()))
        .await
        .expect("p3 timeout")
        .expect("p3 ok")
        .expect("present");
    assert_eq!(
        rec3.version, v2,
        "an equal-seq re-pull does not change A's record"
    );
    assert_eq!(rec3.status, "v2");

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

// =============================================================================
// PROFILE UI VIEW-MODEL
// =============================================================================

/// Acceptance #1: `set_own_profile` rejects an over-cap name with the core-types
/// typed error (surfaced for the GUI), while a valid call with an image yields a
/// ProfileUpdated and a `ProfileView` whose avatar bytes are locally available.
/// (Own-avatar bytes are already local, so there is no `AvatarUpdated` for self —
/// availability is observed through the view-model.)
#[tokio::test]
async fn set_own_profile_validates_and_yields_a_view() {
    init_tracing();
    let a = spawn_peer("alice").await;

    // Over the 64-scalar display-name cap -> the core-types typed error, surfaced.
    let too_long = "x".repeat(65);
    let err = timeout(
        T,
        a.handle
            .set_own_profile(too_long, String::new(), "#6d28d9".into(), None),
    )
    .await
    .expect("set timeout")
    .expect_err("over-cap name must be rejected");
    assert!(
        format!("{err}").contains("display name"),
        "the runner surfaces the core-types validation error, got: {err}"
    );

    // Valid, WITH an image: a ProfileUpdated for ourselves, and the view-model then
    // exposes the avatar bytes (served locally — no cross-peer fetch needed).
    let mut a_events = a.handle.events().expect("a events");
    let image = make_test_png(160, 120, 11);
    timeout(
        T,
        a.handle.set_own_profile(
            "alice".into(),
            "here".into(),
            "#6d28d9".into(),
            Some(RawImage {
                bytes: image,
                mime_hint: Some("png".into()),
                crop: None,
            }),
        ),
    )
    .await
    .expect("set timeout")
    .expect("valid set ok");
    wait_for(&mut a_events, "own profile updated", |e| {
        is_profile(e, &a.id, "alice")
    })
    .await;

    let view = timeout(T, a.handle.profile_view(a.id.clone()))
        .await
        .expect("view timeout")
        .expect("view ok")
        .expect("own view present");
    assert_eq!(view.display_name, "alice");
    assert_eq!(view.status, "here");
    let image = view.avatar.expect("own view carries the held avatar");
    assert_eq!(image.mime, AvatarMime::Png);
    // The view carries the REF (not the bytes); the bytes it points at are held
    // locally and readable by that hash (what the GUI's asset protocol serves).
    let bytes = timeout(T, a.handle.file_bytes(image.hash))
        .await
        .expect("bytes timeout")
        .expect("bytes ok")
        .expect("the referenced avatar bytes are held locally");
    assert!(!bytes.is_empty());
    assert_eq!(bytes.len(), image.size as usize);
    assert_eq!(blake3::hash(&bytes).as_bytes(), &image.hash);
    // `has_file` answers the same question WITHOUT reading the bytes: true for a
    // held blob, false for a hash we never stored.
    assert!(timeout(T, a.handle.has_file(image.hash))
        .await
        .expect("has_file timeout")
        .expect("has_file ok"));
    assert!(!timeout(T, a.handle.has_file([0xAB; 32]))
        .await
        .expect("has_file timeout")
        .expect("has_file ok"));

    a.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
}

/// Acceptance #2 (over the wire): `open_peer_profile` returns the cached view AND
/// fires exactly one refresh when a provider is resolvable (B shares our space
/// and we learned its address), pulling B's profile; and for a stranger we share
/// no space with, it fires NO fetch and returns no cached view.
#[tokio::test]
async fn open_peer_profile_refreshes_only_when_resolvable() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut b_events, "B joined", |e| is_joined(e, &ch)).await;
    // A's add of B finalizes: now B is a member from A's view and A has learned B's
    // address (from B's key-package envelope) — so B is a resolvable provider.
    wait_for(&mut a_events, "A finalized B's add", is_finalized).await;

    timeout(
        T,
        b.handle
            .set_own_profile("bob".into(), "yo".into(), "#00bb00".into(), None),
    )
    .await
    .expect("b set timeout")
    .expect("b set ok");

    // Stranger: we share no space, so no provider resolves -> no fetch, no view.
    let stranger = IdentityId([42u8; 32]);
    let opened = timeout(T, a.handle.open_peer_profile(stranger))
        .await
        .expect("open timeout")
        .expect("open ok");
    assert!(!opened.refreshing, "no provider for a stranger -> no fetch");
    assert!(opened.view.is_none(), "no cached view for a stranger");

    // Resolvable: B is a member of our shared space and we hold its address.
    let opened = timeout(T, a.handle.open_peer_profile(b.id.clone()))
        .await
        .expect("open timeout")
        .expect("open ok");
    assert!(
        opened.refreshing,
        "B is resolvable -> exactly one refresh fired"
    );
    // The direct pull (point-to-point, reliable) delivers B's profile to A.
    wait_for(&mut a_events, "A learns B via open_peer_profile", |e| {
        is_profile(e, &b.id, "bob")
    })
    .await;
    let view = timeout(T, a.handle.profile_view(b.id.clone()))
        .await
        .expect("view timeout")
        .expect("view ok")
        .expect("B view present");
    assert_eq!(view.display_name, "bob");
    assert_eq!(view.status, "yo");

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// Acceptance #3: own-avatar re-serve shim. A sets an avatar (persisted to its
/// `avatar_dir`); after a simulated restart that wipes the in-memory blob store,
/// the runner re-serves the avatar from disk on launch, so a second peer can still
/// fetch it and the bytes' BLAKE3 equals the referenced hash.
#[tokio::test]
async fn own_avatar_is_reserved_from_disk_after_restart() {
    init_tracing();
    let a_dir = tempfile::tempdir().expect("tempdir");
    let avatars = a_dir.path().join("avatars");
    let keystore_path = a_dir.path().join("keystore.json");
    let store_path = a_dir.path().join("store.redb");

    let mut config = runner_config();
    config.avatar_dir = Some(avatars.clone());

    // First run: set an avatar, capture its ref.
    let keystore = Keystore::create(&keystore_path, "alice", PASSWORD).expect("create ks");
    let a_id = keystore.identity();
    let store = RedbStore::open(&store_path).expect("open store");
    let engine = Engine::new(
        keystore,
        store,
        engine_config(),
        fresh_relay_instance().expect("rng"),
    )
    .expect("engine");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        None,
        std::sync::Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("transport");
    let (handle, join) = Runner::spawn(engine, transport, config.clone());

    let image = make_test_png(220, 180, 23);
    timeout(
        T,
        handle.set_own_profile(
            "alice".into(),
            String::new(),
            "#6d28d9".into(),
            Some(RawImage {
                bytes: image,
                mime_hint: Some("png".into()),
                crop: None,
            }),
        ),
    )
    .await
    .expect("set timeout")
    .expect("set ok");
    let record = timeout(T, handle.profile(a_id.clone()))
        .await
        .expect("profile timeout")
        .expect("profile ok")
        .expect("record present");
    let avatar_ref = record.avatar.expect("record carries an avatar ref");

    // Simulate a restart: shut down, then rebuild engine + a FRESH transport (empty
    // in-memory blob store) from the SAME store + avatar_dir.
    handle.shutdown().await;
    timeout(T, join).await.expect("ended").expect("clean");
    let keystore = Keystore::open(&keystore_path)
        .expect("reopen ks")
        .unlock_with_password(PASSWORD)
        .expect("unlock");
    let store = RedbStore::open(&store_path).expect("reopen store");
    let engine = Engine::new(
        keystore,
        store,
        engine_config(),
        fresh_relay_instance().expect("rng"),
    )
    .expect("rebuild engine");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        None,
        std::sync::Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("respawn transport");
    let a_addr = transport.local_peer_addr();
    let (handle, join) = Runner::spawn(engine, transport, config);

    // A second peer pulls A's profile + avatar; the re-served blob is fetchable.
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    timeout(T, b.handle.refresh_profile(a_id.clone(), a_addr))
        .await
        .expect("refresh timeout")
        .expect("refresh ok");
    let hash = hash_of(
        &wait_for(&mut b_events, "B fetches A's re-served avatar", |e| {
            is_avatar(e, &a_id)
        })
        .await,
    );
    assert_eq!(
        hash, avatar_ref.hash,
        "the re-served avatar has the same hash"
    );
    let bytes = timeout(T, b.handle.avatar_bytes(hash))
        .await
        .expect("bytes timeout")
        .expect("bytes ok")
        .expect("avatar bytes present");
    assert_eq!(
        blake3::hash(&bytes).as_bytes(),
        &avatar_ref.hash,
        "re-served bytes hash to the referenced hash"
    );
    assert_eq!(bytes.len() as u32, avatar_ref.size);

    handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
    drop(a_dir);
}

/// Regression: a peer's avatar appears WITHOUT a click. When A announces a profile
/// with an avatar over the space, the in-space rail caches only the ref; the
/// runner auto-fetches the bytes from a resolvable provider so B ends up holding
/// the image (the bug was that an already-cached ref was never turned into bytes).
#[tokio::test]
async fn avatar_auto_fetches_from_a_space_announce() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut b_events, "B joined", |e| is_joined(e, &ch)).await;

    // Warm the mesh both ways so the later announce reliably reaches B.
    timeout(T, a.handle.send_op(ch.clone(), post("hi"), None))
        .await
        .expect("a send timeout")
        .expect("a send ok");
    wait_for(&mut b_events, "B got hi", |e| is_text(e, "hi")).await;
    timeout(T, b.handle.send_op(ch.clone(), post("yo"), None))
        .await
        .expect("b send timeout")
        .expect("b send ok");
    wait_for(&mut a_events, "A got yo", |e| is_text(e, "yo")).await;

    // A sets an avatar; B learns the record over the space AND auto-fetches the
    // bytes (no click / explicit refresh).
    let image = make_test_png(180, 140, 31);
    timeout(
        T,
        a.handle
            .set_profile_with_avatar("alice".into(), "#ff8800".into(), "hi".into(), image),
    )
    .await
    .expect("set timeout")
    .expect("set ok");
    wait_for(&mut b_events, "B learns A's profile", |e| {
        is_profile(e, &a.id, "alice")
    })
    .await;
    let hash = hash_of(
        &wait_for(&mut b_events, "B auto-fetches A's avatar", |e| {
            is_avatar(e, &a.id)
        })
        .await,
    );

    let view = timeout(T, b.handle.profile_view(a.id.clone()))
        .await
        .expect("view timeout")
        .expect("view ok")
        .expect("B view present");
    let image = view
        .avatar
        .expect("B holds A's avatar bytes (auto-fetched)");
    assert_eq!(image.hash, hash, "the view references the fetched avatar");
    let bytes = timeout(T, b.handle.file_bytes(image.hash))
        .await
        .expect("bytes timeout")
        .expect("bytes ok")
        .expect("B holds the referenced avatar bytes");
    assert_eq!(
        blake3::hash(&bytes).as_bytes(),
        &hash,
        "the auto-fetched bytes hash to the referenced avatar"
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

// =============================================================================
// MEDIA PLANE — runner assembly (dispatch + inbound + lifecycle + nonce-safety)
//
// Every peer is a real Runner over a real IrohTransport with the real
// per-frame-stream, mutually-attested media carrier. Frames are SCREEN (emitted on
// receipt, no jitter wait) so delivery is deterministic. Because a media connection
// establishes ASYNCHRONOUSLY (an attestation handshake) and media is loss-tolerant,
// the helpers SEND CONTINUOUSLY until a frame arrives — exactly as a real call does.
// =============================================================================

/// A founds `ch`; B joins (inviter = A) and becomes active. Returns once B has emitted
/// `SpaceJoined`.
async fn found_and_join(a: &Peer, b: &Peer, b_events: &mut StateEvents, ch: &SpaceId) {
    let a_addr = a.handle.local_peer_addr();
    timeout(T, found(&a.handle, ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, ch, vec![a_addr]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(b_events, "B joined (media)", |e| is_joined(e, ch)).await;
}

/// True if `ev` is a media frame from `sender` carrying exactly `payload`.
fn is_media_from(ev: &EngineEvent, sender: &IdentityId, payload: &[u8]) -> bool {
    // A frame on the screen track surfaces as a runner-translated `ScreenFrame` (its bytes
    // in `data`); voice (and any other) frames stay `MediaFrame` (bytes in `payload`).
    // These round-trip tests drive the SCREEN track, so accept either shape.
    match ev {
        EngineEvent::MediaFrame {
            sender: s,
            payload: p,
            ..
        } => s == sender && p.as_slice() == payload,
        EngineEvent::ScreenFrame {
            sender: s, data, ..
        } => s == sender && data.as_slice() == payload,
        _ => false,
    }
}

/// Drive `sender` to repeatedly send `payload` on `track` of `space` until
/// `receiver_events` yields a matching `MediaFrame` (or the overall budget elapses).
/// The media connection establishes async and media is loss-tolerant, so early frames
/// are simply dropped (NoMediaConnection) — a real call sends continuously, which is
/// what this mirrors. Returns the matching event.
async fn send_until_received(
    sender: &RunnerHandle,
    sender_id: &IdentityId,
    receiver_events: &mut MediaEvents,
    space: &SpaceId,
    track: MediaTrackId,
    payload: &[u8],
) -> EngineEvent {
    timeout(T, async {
        loop {
            // Best-effort send (Ok even when dropped at the transport).
            let _ = sender
                .send_media(space.clone(), track, payload.to_vec(), true)
                .await;
            match tokio::time::timeout(Duration::from_millis(200), receiver_events.recv()).await {
                Ok(Some(ev)) if is_media_from(&ev, sender_id, payload) => return ev,
                Ok(Some(_)) => continue, // another event; keep sending
                Ok(None) => panic!("receiver event stream closed"),
                Err(_) => continue, // nothing yet this window; send again
            }
        }
    })
    .await
    .expect("timed out waiting for a media frame")
}

/// Create a voice channel in `ch` from `founder` (calls live only in voice
/// channels) and return its id. Each call makes a new channel.
async fn voice_channel(founder: &RunnerHandle, ch: &SpaceId) -> harmony_core_types::ChannelId {
    let op = timeout(
        T,
        founder.send_op(
            ch.clone(),
            Content::Channel(harmony_core_types::ChannelChange::CreateVoice {
                name: "Voice".into(),
            }),
            None,
        ),
    )
    .await
    .expect("create voice channel timeout")
    .expect("create voice channel ok")
    .expect("a sent op has an id");
    harmony_core_types::ChannelId::created_by(&op)
}

/// Start `handle`'s call in the voice channel `room` once its log holds the
/// channel (the engine refuses a call anywhere else).
async fn start_voice(
    handle: &RunnerHandle,
    ch: &SpaceId,
    room: harmony_core_types::ChannelId,
) -> Result<(), harmony_runner::RunnerError> {
    wait_for_channel(handle, ch, room).await;
    handle.start_call(ch.clone(), room).await
}

/// Wait until `handle`'s log holds the op that created `room`.
async fn wait_for_channel(
    handle: &RunnerHandle,
    ch: &SpaceId,
    room: harmony_core_types::ChannelId,
) {
    loop {
        if let Ok(ops) = handle.space_meta(ch.clone()).await {
            if ops
                .iter()
                .any(|op| harmony_core_types::ChannelId::created_by(&op.id) == room)
            {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Poll `handle.epoch(ch)` until it exceeds `floor`, returning the new epoch.
async fn wait_epoch_above(handle: &RunnerHandle, ch: &SpaceId, floor: u64) -> u64 {
    timeout(T, async {
        loop {
            if let Ok(Some(epoch)) = handle.epoch(ch.clone()).await {
                if epoch > floor {
                    return epoch;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("timed out waiting for the epoch to advance")
}

/// 1. END-TO-END: two peers in one space, both in a call; A sends a screen frame and
///    B's event stream yields a `MediaFrame` with `sender == A` and a byte-identical
///    payload — the full path engine -> attested transport stream -> engine -> event.
#[tokio::test]
async fn media_frame_end_to_end() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    let mut b_media = b.handle.media_events().expect("b media");
    let ch = space();

    found_and_join(&a, &b, &mut b_events, &ch).await;

    // Both start the call: registers the shared track layout; A dials B (and B dials A).
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, start_voice(&a.handle, &ch, room))
        .await
        .expect("a start_call timeout")
        .expect("a start_call ok");
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b start_call timeout")
        .expect("b start_call ok");

    let ev = send_until_received(
        &a.handle,
        &a.id,
        &mut b_media,
        &ch,
        CALL_SCREEN_TRACK,
        b"hello-media",
    )
    .await;
    assert!(
        is_media_from(&ev, &a.id, b"hello-media"),
        "B received A's media frame with the authenticated sender + exact payload"
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// 2. LARGE FRAME: a ~64 KiB screen-keyframe-sized payload survives intact (whole frame
///    per stream — no fragmentation, since the engine's media MTU is set LARGE).
#[tokio::test]
async fn media_large_frame_survives_intact() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    let mut b_media = b.handle.media_events().expect("b media");
    let ch = space();

    found_and_join(&a, &b, &mut b_events, &ch).await;
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, start_voice(&a.handle, &ch, room))
        .await
        .expect("a start")
        .expect("a start ok");
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b start")
        .expect("b start ok");

    // 64 KiB of varied bytes so a truncation/corruption would be caught.
    let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    let ev = send_until_received(
        &a.handle,
        &a.id,
        &mut b_media,
        &ch,
        CALL_SCREEN_TRACK,
        &payload,
    )
    .await;
    assert!(
        is_media_from(&ev, &a.id, &payload),
        "the full 64 KiB payload arrived byte-identical in one frame"
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// 4. BINDING: a media frame from a peer that is NOT a space member is dropped (the
///    runner attributes it to no media-active space for that sender), the loop
///    survives, and legitimate frames from a real member still flow.
#[tokio::test]
async fn media_frame_from_non_member_is_dropped() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    let mut b_media = b.handle.media_events().expect("b media");
    let ch = space();

    found_and_join(&a, &b, &mut b_events, &ch).await;
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, start_voice(&a.handle, &ch, room))
        .await
        .expect("a start")
        .expect("a start ok");
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b start")
        .expect("b start ok");

    // Carol: a bare attested transport, NOT a member of `ch`. She attests to B and
    // injects media frames. B must drop them (sender is in no media-active space of
    // B's) without crashing — and A's real frames must still arrive.
    let carol_dir = tempfile::tempdir().expect("carol dir");
    let carol_keystore = Keystore::create(carol_dir.path().join("ks.json"), "carol", PASSWORD)
        .expect("carol keystore");
    let carol_id = carol_keystore.identity();
    let carol_transport = IrohTransport::spawn(
        NetMode::Local,
        None,
        std::sync::Arc::new(carol_keystore.attestation_signer().expect("signer")),
    )
    .await
    .expect("carol transport");
    let b_addr = b.handle.local_peer_addr();
    timeout(T, carol_transport.connect_media(&b_addr, b.device))
        .await
        .expect("carol connect timeout")
        .expect("carol attested to B");
    for _ in 0..3 {
        carol_transport
            .send_media_frame(b.device, b"forged-from-non-member".to_vec())
            .await
            .expect("carol send");
    }

    // A's legitimate frame still arrives, authored by A (never Carol).
    let ev = send_until_received(
        &a.handle,
        &a.id,
        &mut b_media,
        &ch,
        CALL_SCREEN_TRACK,
        b"legit-from-member",
    )
    .await;
    assert!(is_media_from(&ev, &a.id, b"legit-from-member"));
    assert_ne!(
        &a.id, &carol_id,
        "sanity: A and Carol are distinct identities"
    );

    carol_transport.shutdown().await;
    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// 5. MEMBERSHIP: a 3rd member added MID-CALL gets a media connection established to it
///    (the runner's per-tick roster diff dials new members) and receives frames.
#[tokio::test]
async fn media_reaches_a_member_added_mid_call() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let c = spawn_peer("carol").await;
    let mut b_events = b.handle.events().expect("b events");
    let mut c_events = c.handle.events().expect("c events");
    let mut c_media = c.handle.media_events().expect("c media");
    let ch = space();
    let a_addr = a.handle.local_peer_addr();

    // A + B in a call first.
    found_and_join(&a, &b, &mut b_events, &ch).await;
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, start_voice(&a.handle, &ch, room))
        .await
        .expect("a start")
        .expect("a start ok");
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b start")
        .expect("b start ok");

    // C joins (inviter = A) DURING the call, then starts its call.
    timeout(T, join(&c.handle, &ch, vec![a_addr]))
        .await
        .expect("c join timeout")
        .expect("c join ok");
    wait_for(&mut c_events, "C joined", |e| is_joined(e, &ch)).await;
    timeout(T, start_voice(&c.handle, &ch, room))
        .await
        .expect("c start")
        .expect("c start ok");

    // A's per-tick roster diff dials the new member C; A's frames reach C.
    let ev = send_until_received(
        &a.handle,
        &a.id,
        &mut c_media,
        &ch,
        CALL_SCREEN_TRACK,
        b"hello-carol",
    )
    .await;
    assert!(is_media_from(&ev, &a.id, b"hello-carol"));

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    c.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
    timeout(T, c.join).await.expect("c ended").expect("c clean");
}

/// 7. ACTIVE NONCE-SAFETY — FALLBACK path: a peer that resumes a space WITHOUT a
///    restorable send-counter reservation (here B never sent media before restarting, so
///    nothing was persisted) must advance the MLS epoch ONCE before media may be sent.
///    `send_media` is refused (`MediaRekeying`) until the forced `self_update` finalizes
///    (epoch advances exactly once), after which it is allowed — so SFrame CTR=0 only ever
///    rides a FRESH base_key. (The instant-resume DEFAULT, when a reservation IS restored,
///    is covered by `clean_restart_resumes_media_without_epoch_advance`.)
#[tokio::test]
async fn media_send_forces_epoch_advance_after_restart() {
    init_tracing();
    let ch = space();
    // A settle window comfortably longer than a tick so the re-key commit is observably
    // pending (send refused) before it finalizes.
    let cfg = engine_config_settle(500);
    let a = spawn_peer_cfg("alice", cfg.clone()).await;
    let b = spawn_peer_cfg("bob", cfg.clone()).await;
    let mut b_events = b.handle.events().expect("b events");
    let a_addr = a.handle.local_peer_addr();

    found_and_join(&a, &b, &mut b_events, &ch).await;
    // The voice channel exists before the restart (B holds it in its log).
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, wait_for_channel(&b.handle, &ch, room))
        .await
        .expect("b sees the voice channel");
    let epoch_before = b
        .handle
        .epoch(ch.clone())
        .await
        .expect("epoch ok")
        .expect("b is a member");
    drop(b_events);

    // Restart B from the SAME store + keystore: it resumes `ch` at `epoch_before`.
    let b = restart_peer_cfg(b, cfg).await;
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("b rejoin timeout")
        .expect("b rejoin ok");

    // Starting the call forces the post-restart epoch advance (a single self_update),
    // but it has not finalized yet — so an immediate send is REFUSED, not encrypted on
    // the resumed (already-used) epoch.
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b start")
        .expect("b start ok");
    let refused = b
        .handle
        .send_media(ch.clone(), CALL_SCREEN_TRACK, b"too-early".to_vec(), true)
        .await;
    assert!(
        matches!(refused, Err(RunnerError::MediaRekeying(_))),
        "send refused until the post-restart epoch advance completes, got {refused:?}"
    );

    // The forced self_update finalizes → epoch advances EXACTLY ONCE.
    let epoch_after = wait_epoch_above(&b.handle, &ch, epoch_before).await;
    assert_eq!(
        epoch_after,
        epoch_before + 1,
        "exactly one epoch advance after restart"
    );

    // Now media send is allowed (CTR=0 rides the FRESH epoch's base_key).
    timeout(
        T,
        b.handle
            .send_media(ch.clone(), CALL_SCREEN_TRACK, b"now-ok".to_vec(), true),
    )
    .await
    .expect("send timeout")
    .expect("send allowed after the epoch advanced");

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// 7b. ACTIVE NONCE-SAFETY — INSTANT-RESUME default (milestone media-nonce-persist): a
///     peer that DID send media (so a durable send-counter reservation was persisted)
///     resumes that counter on a clean restart and may send media IMMEDIATELY — NO forced
///     epoch advance, NO `MediaRekeying` refusal. The resumed counter is past every value
///     used pre-restart (it sent CTR 0; it resumes at >= 1), so CTR 0 never recurs under
///     the unchanged `base_key`. This is the slow-start fix: the common case is now instant.
#[tokio::test]
async fn clean_restart_resumes_media_without_epoch_advance() {
    init_tracing();
    let ch = space();
    let cfg = engine_config_settle(500);
    let a = spawn_peer_cfg("alice", cfg.clone()).await;
    let b = spawn_peer_cfg("bob", cfg.clone()).await;
    let mut b_events = b.handle.events().expect("b events");
    let a_addr = a.handle.local_peer_addr();

    found_and_join(&a, &b, &mut b_events, &ch).await;
    let epoch_before = b
        .handle
        .epoch(ch.clone())
        .await
        .expect("epoch ok")
        .expect("b is a member");

    // B starts a call (registers tracks) and sends ONE media frame — this durably RESERVES
    // the SFrame send counter at `epoch_before` (consuming CTR 0).
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b start")
        .expect("b start ok");
    timeout(
        T,
        b.handle
            .send_media(ch.clone(), CALL_SCREEN_TRACK, b"frame".to_vec(), true),
    )
    .await
    .expect("send timeout")
    .expect("first send ok (fresh session, no gate)");
    drop(b_events);

    // Clean restart: the reservation is persisted, so B RESUMES its counter on revival.
    let b = restart_peer_cfg(b, cfg).await;
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("b rejoin timeout")
        .expect("b rejoin ok");

    // Start the call and send IMMEDIATELY: ALLOWED on the FIRST try — no rekey, because the
    // resumed counter (>= 1) already rides past the used CTR 0 under the same base_key.
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b start 2")
        .expect("b start 2 ok");
    timeout(
        T,
        b.handle
            .send_media(ch.clone(), CALL_SCREEN_TRACK, b"now".to_vec(), true),
    )
    .await
    .expect("send timeout")
    .expect("media allowed instantly after a clean restart (no epoch advance)");

    // And the epoch did NOT advance — no forced self_update fired (the slow path is skipped).
    let epoch_now = b
        .handle
        .epoch(ch.clone())
        .await
        .expect("epoch ok")
        .expect("b is a member");
    assert_eq!(
        epoch_now, epoch_before,
        "instant resume must not advance the epoch"
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// 9. NO-BLOCK: a burst of media sends (dispatched fire-and-forget) never stalls
///    command processing — a normal `send_op` still round-trips promptly after.
#[tokio::test]
async fn media_burst_does_not_block_the_loop() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();

    found_and_join(&a, &b, &mut b_events, &ch).await;
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, start_voice(&a.handle, &ch, room))
        .await
        .expect("a start")
        .expect("a start ok");

    // Fire a burst of media frames. Each command returns fast (dispatch is detached),
    // even before the media connection exists; none must block the engine loop.
    for n in 0..200u32 {
        timeout(
            Duration::from_secs(2),
            a.handle
                .send_media(ch.clone(), CALL_SCREEN_TRACK, vec![n as u8; 1024], true),
        )
        .await
        .expect("media send did not stall the loop")
        .expect("media send ok");
    }

    // The loop is still responsive: a normal text message round-trips to B.
    timeout(T, a.handle.send_op(ch.clone(), post("still-here"), None))
        .await
        .expect("send_op timeout")
        .expect("send_op ok");
    wait_for(
        &mut b_events,
        "B still receives chat after the media burst",
        |e| is_text(e, "still-here"),
    )
    .await;

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

// =============================================================================
// MEDIA LOOP: the runner's voice capture/playback
// loops, driven by a SYNTHETIC audio backend over the REAL send_media -> SFrame ->
// attested QUIC stream -> MediaFrame -> decode -> sink stack. Voice frames ride the
// jitter buffer (released on `tick`), so the helpers poll the observed sink over a
// wall-time budget. Energy is asserted (Opus output is build-specific), not bytes.
// =============================================================================

/// A shared playback buffer the test reads while the runner owns the sink that fills it.
type SharedFrames = Arc<Mutex<Vec<Vec<i16>>>>;

/// An [`AudioSink`] that appends every played frame into a shared, test-observable buffer.
struct SharedSink(SharedFrames);
impl AudioSink for SharedSink {
    fn play_frame(&mut self, pcm: &[i16]) {
        if let Ok(mut frames) = self.0.lock() {
            frames.push(pcm.to_vec());
        }
    }
}

/// A muted [`AudioSource`]: never yields a frame (a listen-only peer's mic).
struct SilentSource;
impl AudioSource for SilentSource {
    fn next_frame(&mut self) -> Option<Vec<i16>> {
        None
    }
}

/// A test [`MediaBackend`]: `capture` is either a continuous tone or silence; `playback`
/// records into the shared `played` buffer so the test can assert on the decoded audio.
struct TestBackend {
    /// `Some(freq_hz)` => a [`ToneSource`] mic; `None` => a silent (listen-only) mic.
    tone_hz: Option<f32>,
    /// How many 20 ms frames the tone lasts (pick it well over the test's tick budget).
    tone_frames: usize,
    /// Where this backend's playback frames land.
    played: SharedFrames,
}

impl MediaBackend for TestBackend {
    fn capture(&self) -> Box<dyn AudioSource + Send> {
        match self.tone_hz {
            Some(hz) => Box::new(ToneSource::new(hz, 8_000, self.tone_frames)),
            None => Box::new(SilentSource),
        }
    }
    fn playback(&self) -> Box<dyn AudioSink + Send> {
        Box::new(SharedSink(Arc::clone(&self.played)))
    }
}

/// A backend whose mic plays a 440 Hz tone for ~20 minutes of frames (far past any test
/// budget) and whose speaker records into `played`.
fn tone_backend(played: SharedFrames) -> DynMediaBackend {
    tone_backend_hz(440.0, played)
}

/// Like [`tone_backend`] but at a caller-chosen frequency — so a multi-speaker test can
/// give each sender a DISTINCT tone and verify both survive the mixer in one output.
fn tone_backend_hz(hz: f32, played: SharedFrames) -> DynMediaBackend {
    Arc::new(TestBackend {
        tone_hz: Some(hz),
        tone_frames: 60_000,
        played,
    })
}

/// A listen-only backend: silent mic, recording speaker.
fn listen_backend(played: SharedFrames) -> DynMediaBackend {
    Arc::new(TestBackend {
        tone_hz: None,
        tone_frames: 0,
        played,
    })
}

/// Spawn a peer whose runner is wired with `backend` (via [`Runner::spawn_with_media`]).
async fn spawn_peer_with_media(name: &str, backend: DynMediaBackend) -> Peer {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore_path = dir.path().join("keystore.json");
    let store_path = dir.path().join("store.redb");

    let keystore = Keystore::create(&keystore_path, name, PASSWORD).expect("create keystore");
    let id = keystore.identity();
    let device = keystore.device_id();
    let store = RedbStore::open(&store_path).expect("open store");
    let engine = Engine::new(
        keystore,
        store,
        engine_config(),
        fresh_relay_instance().expect("rng"),
    )
    .expect("engine::new");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        None,
        std::sync::Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("spawn transport");
    let (handle, join) =
        Runner::spawn_with_media(engine, transport, runner_config(), Some(backend));

    Peer {
        handle,
        join,
        id,
        device,
        keystore_path,
        store_path,
        _dir: dir,
    }
}

/// Poll `buf` until it holds at least `min` frames (or the budget elapses), returning a
/// snapshot. Mirrors `send_until_received`'s "keep waiting over the async-establishing
/// connection" style — the sender's capture loop emits continuously on its own.
async fn wait_for_frames(buf: &SharedFrames, min: usize) -> Vec<Vec<i16>> {
    timeout(T, async {
        loop {
            {
                let frames = buf.lock().expect("sink lock");
                if frames.len() >= min {
                    return frames.clone();
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("timed out waiting for played audio frames")
}

/// 1. HEADLINE — a captured tone survives the full stack. A captures a 440 Hz tone; B
///    listens. B's playback sink accumulates decoded frames carrying the tone's energy
///    (NOT silence), and B sees a voice `MediaFrame` whose authenticated sender is A.
#[tokio::test]
async fn voice_tone_survives_the_full_stack() {
    init_tracing();
    let a_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let b_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let a = spawn_peer_with_media("alice", tone_backend(Arc::clone(&a_played))).await;
    let b = spawn_peer_with_media("bob", listen_backend(Arc::clone(&b_played))).await;
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();

    found_and_join(&a, &b, &mut b_events, &ch).await;
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, start_voice(&a.handle, &ch, room))
        .await
        .expect("a start")
        .expect("a start ok");
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b start")
        .expect("b start ok");

    // B receives A's captured tone as a VOICE MediaFrame; binding => sender is A.
    let mut b_media = b.handle.media_events().expect("b media");
    let ev = wait_for_media(&mut b_media, "B receives a voice MediaFrame from A", |e| {
        matches!(e, EngineEvent::MediaFrame { sender, track, .. }
            if sender == &a.id && *track == CALL_VOICE_TRACK)
    })
    .await;
    assert!(
        matches!(ev, EngineEvent::MediaFrame { ref sender, track, .. }
            if sender == &a.id && track == CALL_VOICE_TRACK),
        "the authenticated sender of the decoded voice frame is A"
    );

    // B's speaker accumulated decoded tone frames whose energy is clearly not silence.
    // Allow a short warmup ramp by averaging over several steady-state frames.
    let frames = wait_for_frames(&b_played, 8).await;
    assert!(
        frames.iter().all(|f| f.len() == 960),
        "every played frame is one whole 20 ms Opus frame (960 samples)"
    );
    let rms = frames_rms(&frames);
    assert!(
        rms > 200.0,
        "decoded tone should carry energy, not silence: rms={rms}"
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// 2a. TEARDOWN (end_call) stops audio. Once tone flows, A `end_call`s; its capture loop
///     is dropped, so after the jitter buffer drains no new frames reach B's sink.
#[tokio::test]
async fn ending_a_call_stops_captured_audio() {
    init_tracing();
    let a_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let b_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let a = spawn_peer_with_media("alice", tone_backend(Arc::clone(&a_played))).await;
    let b = spawn_peer_with_media("bob", listen_backend(Arc::clone(&b_played))).await;
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();

    found_and_join(&a, &b, &mut b_events, &ch).await;
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, start_voice(&a.handle, &ch, room))
        .await
        .expect("a start")
        .expect("a start ok");
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b start")
        .expect("b start ok");

    // Audio is flowing.
    wait_for_frames(&b_played, 5).await;

    // A ends the call: capture stops (its MediaCallIo is dropped) and A disconnects.
    timeout(T, a.handle.end_call(ch.clone()))
        .await
        .expect("end_call timeout")
        .expect("end_call ok");

    // Let any in-flight frames + the jitter buffer drain, then confirm playback froze:
    // the count is stable across a window spanning many (~50) capture ticks.
    tokio::time::sleep(Duration::from_millis(800)).await;
    let baseline = b_played.lock().expect("lock").len();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let after = b_played.lock().expect("lock").len();
    assert_eq!(
        after, baseline,
        "no further audio reaches B after A end_call (capture stopped)"
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// 2b. TEARDOWN (leave_channel) likewise stops audio (it routes through the same
///     `do_end_call` path that drops the call's `MediaCallIo`).
#[tokio::test]
async fn leaving_a_space_stops_captured_audio() {
    init_tracing();
    let a_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let b_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let a = spawn_peer_with_media("alice", tone_backend(Arc::clone(&a_played))).await;
    let b = spawn_peer_with_media("bob", listen_backend(Arc::clone(&b_played))).await;
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();

    found_and_join(&a, &b, &mut b_events, &ch).await;
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, start_voice(&a.handle, &ch, room))
        .await
        .expect("a start")
        .expect("a start ok");
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b start")
        .expect("b start ok");

    wait_for_frames(&b_played, 5).await;

    // A founded the space, and an owner must hand it over before leaving.
    assert!(matches!(
        timeout(T, a.handle.leave_space(ch.clone()))
            .await
            .expect("leave timeout"),
        Err(harmony_runner::RunnerError::Engine(
            harmony_engine::EngineError::OwnerMustTransfer
        ))
    ));
    timeout(
        T,
        a.handle.edit_space_context(
            ch.clone(),
            harmony_core_types::ContextEdit::Roles(
                harmony_core_types::RolesEdit::TransferOwnership { to: b.id.clone() },
            ),
        ),
    )
    .await
    .expect("transfer timeout")
    .expect("transfer ok");
    timeout(T, async {
        loop {
            let table = a.handle.role_table(ch.clone()).await.expect("role table");
            if table.is_owner(&b.id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the transfer lands");

    // A leaves the space entirely: do_leave -> do_end_call drops the MediaCallIo.
    timeout(T, a.handle.leave_space(ch.clone()))
        .await
        .expect("leave timeout")
        .expect("leave ok");

    tokio::time::sleep(Duration::from_millis(800)).await;
    let baseline = b_played.lock().expect("lock").len();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let after = b_played.lock().expect("lock").len();
    assert_eq!(
        after, baseline,
        "no further audio reaches B after A leaves the channel"
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// 3. NO-BACKEND back-compat. A peer spawned via plain [`Runner::spawn`] (no backend)
///    runs a call exactly as before: the capture loop is a no-op (no `media_io`), and an
///    explicit caller-supplied `send_media` still round-trips end to end.
#[tokio::test]
async fn no_media_backend_explicit_send_still_round_trips() {
    init_tracing();
    // Plain spawn — no MediaBackend.
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    let mut b_media = b.handle.media_events().expect("b media");
    let ch = space();

    found_and_join(&a, &b, &mut b_events, &ch).await;
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, start_voice(&a.handle, &ch, room))
        .await
        .expect("a start")
        .expect("a start ok");
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b start")
        .expect("b start ok");

    // An explicit screen-track send (deterministic on-receipt delivery) still works,
    // proving the new capture ticker did not disturb the no-backend default.
    let ev = send_until_received(
        &a.handle,
        &a.id,
        &mut b_media,
        &ch,
        CALL_SCREEN_TRACK,
        b"explicit-no-backend",
    )
    .await;
    assert!(is_media_from(&ev, &a.id, b"explicit-no-backend"));

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// 4. SELF-MONITOR ("hear myself"). With NO call/space, the
///    runner's self-test pulls the mic (a tone), encodes+decodes it, and plays it
///    straight back into the SAME backend's sink — proving real mic+codec+speaker on
///    one machine with zero network.
#[tokio::test]
async fn audio_self_test_plays_mic_back_locally() {
    init_tracing();
    let played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    // A tone backend: capture() is a 440 Hz tone, playback() records into `played`.
    let a = spawn_peer_with_media("alice", tone_backend(Arc::clone(&played))).await;

    // No space, no call — just the local monitor.
    timeout(T, a.handle.start_self_test())
        .await
        .expect("self-test start timeout")
        .expect("self-test start ok");

    // The self-test loop reproduces the tone locally; the sink fills with energy.
    let frames = wait_for_frames(&played, 8).await;
    assert!(
        frames.iter().all(|f| f.len() == 960),
        "every self-monitored frame is one whole 20 ms Opus frame"
    );
    assert!(
        frames_rms(&frames) > 200.0,
        "the self-monitored tone carries energy (real mic+codec+speaker)"
    );

    // Stopping it freezes playback.
    timeout(T, a.handle.stop_self_test())
        .await
        .expect("self-test stop timeout")
        .expect("self-test stop ok");
    tokio::time::sleep(Duration::from_millis(600)).await;
    let baseline = played.lock().expect("lock").len();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        played.lock().expect("lock").len(),
        baseline,
        "no further audio after stop_self_test"
    );

    a.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
}

/// 5. CALL STATS. During a live call the per-call counters
///    climb in both directions: A's `frames_sent` (its tone capture loop) and B's
///    `frames_recv` (decoded inbound voice). `call_stats` is `None` once the call ends.
#[tokio::test]
async fn call_stats_track_sent_and_received() {
    init_tracing();
    let a_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let b_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let a = spawn_peer_with_media("alice", tone_backend(Arc::clone(&a_played))).await;
    let b = spawn_peer_with_media("bob", listen_backend(Arc::clone(&b_played))).await;
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();

    found_and_join(&a, &b, &mut b_events, &ch).await;
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, start_voice(&a.handle, &ch, room))
        .await
        .expect("a start")
        .expect("a start ok");
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b start")
        .expect("b start ok");

    // A is sending its captured tone: A.frames_sent climbs.
    let a_sent = wait_for_call_stats(&a.handle, &ch, |s| s.frames_sent > 0).await;
    assert!(a_sent.bytes_sent > 0, "A counts bytes sent: {a_sent:?}");
    // B is decoding inbound voice: B.frames_recv climbs (decode_errors stay ~0).
    let b_recv = wait_for_call_stats(&b.handle, &ch, |s| s.frames_recv > 0).await;
    assert!(b_recv.bytes_recv > 0, "B counts bytes received: {b_recv:?}");
    assert_eq!(b_recv.decode_errors, 0, "no decode errors: {b_recv:?}");

    // After ending the call, stats for the space are gone.
    timeout(T, a.handle.end_call(ch.clone()))
        .await
        .expect("a end")
        .expect("a end ok");
    assert_eq!(
        a.handle.call_stats(ch.clone()).await.expect("call_stats"),
        None,
        "no stats once the call ended"
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// A call per channel: a member in ANOTHER channel's call of the same space is not
/// heard, and is not even sent to. A captures a tone in room X; B, in another voice
/// channel's call, gets none of it; once B moves to room X the tone arrives.
#[tokio::test]
async fn a_call_in_another_channel_is_not_heard() {
    use harmony_core_types::CallEvent;
    init_tracing();
    let a_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let b_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let a = spawn_peer_with_media("alice", tone_backend(Arc::clone(&a_played))).await;
    let b = spawn_peer_with_media("bob", listen_backend(Arc::clone(&b_played))).await;
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();

    found_and_join(&a, &b, &mut b_events, &ch).await;
    let room = voice_channel(&a.handle, &ch).await;
    let lobby = voice_channel(&a.handle, &ch).await;
    timeout(T, a.handle.start_call(ch.clone(), room))
        .await
        .expect("a start")
        .expect("a start ok");
    // B learns which room A is in from the logged call op, BEFORE it joins a call
    // (a member whose room is not known yet is let through).
    wait_for(&mut b_events, "B sees A join room X", |e| {
        matches!(e, EngineEvent::MessageReceived(m)
            if m.content == Content::Call(CallEvent::Join(room)))
    })
    .await;
    timeout(T, start_voice(&b.handle, &ch, lobby))
        .await
        .expect("b start")
        .expect("b start ok");

    // A is capturing, but sends nothing to B (in the other voice channel's call): once
    // A has seen B's join, A's sent count stands still, and B decodes none of it.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let a_before = a
        .handle
        .call_stats(ch.clone())
        .await
        .expect("call_stats")
        .expect("a is in a call");
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    let a_after = a
        .handle
        .call_stats(ch.clone())
        .await
        .expect("call_stats")
        .expect("a is in a call");
    assert_eq!(
        a_after.frames_sent, a_before.frames_sent,
        "no voice goes to a member of another room"
    );
    let b_stats = b
        .handle
        .call_stats(ch.clone())
        .await
        .expect("call_stats")
        .expect("b is in a call");
    assert_eq!(
        b_stats.frames_recv, 0,
        "a member of another room must not be heard: {b_stats:?}"
    );
    assert!(
        b_played
            .lock()
            .expect("lock")
            .iter()
            .all(|f| frames_rms(std::slice::from_ref(f)) < 50.0),
        "nothing but silence reached B's speaker"
    );

    // B moves to room X: the same tone now arrives.
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b move")
        .expect("b move ok");
    let b_recv = wait_for_call_stats(&b.handle, &ch, |s| s.frames_recv > 0).await;
    assert_eq!(b_recv.decode_errors, 0, "no decode errors: {b_recv:?}");

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// Poll `call_stats(space)` until `pred` holds (or the budget elapses), returning
/// the satisfying snapshot. Mirrors `wait_for_frames`' poll-over-a-budget style.
async fn wait_for_call_stats(
    handle: &RunnerHandle,
    space: &SpaceId,
    pred: impl Fn(&CallStats) -> bool,
) -> CallStats {
    timeout(T, async {
        loop {
            if let Ok(Some(stats)) = handle.call_stats(space.clone()).await {
                if pred(&stats) {
                    return stats;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("timed out waiting for call stats")
}

// =============================================================================
// N-PARTY MIXER (milestone media-mixer): 3 peers in one call. A and B each transmit
// a DISTINCT tone; C listens. C's playback sink must carry frames containing BOTH
// tones at once — proving the runner mixes 2+ remote speakers into one output rather
// than interleaving them (the old per-sender direct-to-sink behaviour, which would
// produce single-tone frames and fail this test).
// =============================================================================

/// Goertzel power of `freq_hz` in `samples` at the 48 kHz codec rate. Only used for
/// RELATIVE comparison (tone vs. a control frequency), so the constant scaling is
/// irrelevant; never negative.
fn goertzel(samples: &[i16], freq_hz: f32) -> f64 {
    let w = 2.0 * std::f64::consts::PI * f64::from(freq_hz) / 48_000.0;
    let coeff = 2.0 * w.cos();
    let (mut s1, mut s2) = (0.0f64, 0.0f64);
    for &x in samples {
        let s = f64::from(x) + coeff * s1 - s2;
        s2 = s1;
        s1 = s;
    }
    (s1 * s1 + s2 * s2 - coeff * s1 * s2).max(0.0)
}

/// True if ONE 20 ms frame carries BOTH `hz_a` and `hz_b` well above the noise floor
/// (a control frequency at which neither pure tone — nor, absent clipping, any
/// harmonic — has energy). A single-tone frame (the un-mixed/interleaved case) fails:
/// its absent tone sits at the noise floor.
fn frame_carries_both_tones(frame: &[i16], hz_a: f32, hz_b: f32) -> bool {
    const CONTROL_HZ: f32 = 1500.0;
    const RATIO: f64 = 20.0;
    let noise = goertzel(frame, CONTROL_HZ).max(1.0);
    goertzel(frame, hz_a) > RATIO * noise && goertzel(frame, hz_b) > RATIO * noise
}

/// Poll `buf` until at least `want` recorded frames each carry BOTH tones at once (or
/// the budget elapses), returning how many did. Early frames (before both senders'
/// media connections are up) are single-tone and simply skipped.
async fn wait_for_mixed_frames(buf: &SharedFrames, hz_a: f32, hz_b: f32, want: usize) -> usize {
    timeout(T, async {
        loop {
            {
                let frames = buf.lock().expect("sink lock");
                let both = frames
                    .iter()
                    .filter(|f| frame_carries_both_tones(f, hz_a, hz_b))
                    .count();
                if both >= want {
                    return both;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("timed out waiting for playback frames carrying BOTH remote tones (the mix)")
}

/// True if ONE frame carries `hz_a` well above the noise floor while `hz_b` is essentially
/// ABSENT — its power only a small fraction of A's (mere spectral leakage, not a present
/// tone). This is the post-mute case: C set B's local volume to 0, so only A survives the
/// mix. A both-tones frame fails it (B's power ≈ A's), so it observes the mute, not history.
fn frame_carries_a_without_b(frame: &[i16], hz_a: f32, hz_b: f32) -> bool {
    const CONTROL_HZ: f32 = 1500.0;
    const RATIO: f64 = 20.0;
    let noise = goertzel(frame, CONTROL_HZ).max(1.0);
    let pa = goertzel(frame, hz_a);
    let pb = goertzel(frame, hz_b);
    pa > RATIO * noise && pb < pa / 8.0
}

/// Poll `buf` for frames recorded AT OR AFTER index `from` that carry only A (not B),
/// until `want` of them accumulate. Skipping the first `from` frames ignores everything
/// mixed while B was still audible, so this measures the EFFECT of muting B, not the
/// pre-mute history.
async fn wait_for_a_only_frames(
    buf: &SharedFrames,
    hz_a: f32,
    hz_b: f32,
    from: usize,
    want: usize,
) -> usize {
    timeout(T, async {
        loop {
            {
                let frames = buf.lock().expect("sink lock");
                let count = frames
                    .iter()
                    .skip(from)
                    .filter(|f| frame_carries_a_without_b(f, hz_a, hz_b))
                    .count();
                if count >= want {
                    return count;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("timed out waiting for playback frames carrying ONLY A after muting B")
}

/// 6. N-PARTY MIX. A (440 Hz) and B (660 Hz) both transmit; C (silent mic) listens.
///    C's sink accumulates frames carrying BOTH tones simultaneously — the saturating
///    sum of two remote speakers — which a single decode-and-play-each path could not
///    produce.
#[tokio::test]
async fn three_party_voice_mixes_both_speakers() {
    init_tracing();
    const HZ_A: f32 = 440.0;
    const HZ_B: f32 = 660.0;
    let a_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let b_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let c_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let a = spawn_peer_with_media("alice", tone_backend_hz(HZ_A, Arc::clone(&a_played))).await;
    let b = spawn_peer_with_media("bob", tone_backend_hz(HZ_B, Arc::clone(&b_played))).await;
    // C's mic is silent (listen-only); its speaker records the mixed output.
    let c = spawn_peer_with_media("carol", listen_backend(Arc::clone(&c_played))).await;
    let mut b_events = b.handle.events().expect("b events");
    let mut c_events = c.handle.events().expect("c events");
    let ch = space();

    // A founds; B joins (inviter = A); C joins (inviter = A, also seeds B as a bootstrap
    // so B learns C's address from C's catch-up request and can dial it for media).
    let a_addr = a.handle.local_peer_addr();
    let b_addr = b.handle.local_peer_addr();
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr.clone()]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined (mixer)", |e| is_joined(e, &ch)).await;
    timeout(T, join(&c.handle, &ch, vec![a_addr, b_addr]))
        .await
        .expect("c join timeout")
        .expect("c join ok");
    wait_for(&mut c_events, "C joined (mixer)", |e| is_joined(e, &ch)).await;

    // Voice processing off: noise suppression treats a steady test tone as noise and
    // fades it over a long (slow-runner) call, which would starve the energy check.
    // This test is about the mixer, not the DSP.
    for peer in [&a, &b, &c] {
        timeout(T, peer.handle.set_voice_processing(VoiceProcessing::OFF))
            .await
            .expect("set timeout")
            .expect("set ok");
    }

    // All three enter the call: A and B fan their tones out to the roster (incl. C).
    let room = voice_channel(&a.handle, &ch).await;
    for peer in [&a, &b, &c] {
        timeout(T, start_voice(&peer.handle, &ch, room))
            .await
            .expect("start timeout")
            .expect("start ok");
    }

    // C's sink carries frames with BOTH tones at once: the mixer combined A and B.
    let mixed = wait_for_mixed_frames(&c_played, HZ_A, HZ_B, 10).await;
    assert!(
        mixed >= 10,
        "C should hear many frames carrying both remote tones (the mix): {mixed}"
    );

    // Sanity: every played frame is one whole 20 ms frame, and the output is energetic.
    let frames = c_played.lock().expect("lock").clone();
    assert!(
        frames.iter().all(|f| f.len() == 960),
        "every mixed frame is one whole 20 ms frame (960 samples)"
    );
    assert!(
        frames_rms(&frames) > 200.0,
        "the mixed output carries energy, not silence: {}",
        frames_rms(&frames)
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    c.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
    timeout(T, c.join).await.expect("c ended").expect("c clean");
}

/// 7. CALL-UI (active-speaker + per-user volume). The same 3-party call as test 6, but
///    now C exercises the milestone call-ui features on the LISTENER side:
///    (a) C emits `SpeakingChanged{A, true}` once A's decoded voice crosses the VAD
///        threshold (active-speaker detection, computed on the PRE-gain energy);
///    (b) C sets B's LOCAL volume to 0.0, after which B drops out of C's mixed output
///        entirely — C now plays frames carrying ONLY A's tone — while A is unaffected.
///    Both are local, playback-side: they never touch capture, the wire, or A/B.
#[tokio::test]
async fn three_party_call_ui_speaking_and_local_volume() {
    init_tracing();
    const HZ_A: f32 = 440.0;
    const HZ_B: f32 = 660.0;
    let a_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let b_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let c_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let a = spawn_peer_with_media("alice", tone_backend_hz(HZ_A, Arc::clone(&a_played))).await;
    let b = spawn_peer_with_media("bob", tone_backend_hz(HZ_B, Arc::clone(&b_played))).await;
    let c = spawn_peer_with_media("carol", listen_backend(Arc::clone(&c_played))).await;
    let mut b_events = b.handle.events().expect("b events");
    let mut c_events = c.handle.events().expect("c events");
    let ch = space();

    // A founds; B joins (inviter = A); C joins (inviter = A, seeds B so B learns C's
    // address for media) — identical bring-up to the mixer test.
    let a_addr = a.handle.local_peer_addr();
    let b_addr = b.handle.local_peer_addr();
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr.clone()]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined (call-ui)", |e| is_joined(e, &ch)).await;
    timeout(T, join(&c.handle, &ch, vec![a_addr, b_addr]))
        .await
        .expect("c join timeout")
        .expect("c join ok");
    wait_for(&mut c_events, "C joined (call-ui)", |e| is_joined(e, &ch)).await;

    let room = voice_channel(&a.handle, &ch).await;
    for peer in [&a, &b, &c] {
        timeout(T, start_voice(&peer.handle, &ch, room))
            .await
            .expect("start timeout")
            .expect("start ok");
    }

    // (a) C's runner detects A talking and emits SpeakingChanged{A, true}. Computed on C
    //     from A's decoded PRE-gain energy — A never sends this; the engine never sees PCM.
    let mut c_media = c.handle.media_events().expect("c media");
    let ev = wait_for_media(&mut c_media, "C flags A as speaking", |e| {
        matches!(e, EngineEvent::SpeakingChanged { identity, speaking, space }
            if identity == &a.id && *speaking && space == &ch)
    })
    .await;
    assert!(
        matches!(ev, EngineEvent::SpeakingChanged { ref identity, speaking: true, .. }
            if identity == &a.id),
        "C surfaced A as an active speaker"
    );

    // Confirm the mix really carries BOTH tones first (so the mute below is what removes
    // B, not B never having been audible).
    wait_for_mixed_frames(&c_played, HZ_A, HZ_B, 10).await;

    // (b) C locally mutes B. A purely local, listener-side preference — A and B are
    //     untouched and keep transmitting.
    timeout(T, c.handle.set_volume(b.id.clone(), 0.0))
        .await
        .expect("set_volume timeout")
        .expect("set_volume ok");

    // Baseline: ignore everything mixed before the mute took effect, then require many
    // fresh frames that carry ONLY A — B has dropped out of C's mix.
    let from = c_played.lock().expect("lock").len();
    let a_only = wait_for_a_only_frames(&c_played, HZ_A, HZ_B, from, 10).await;
    assert!(
        a_only >= 10,
        "after muting B, C plays frames carrying only A's tone: {a_only}"
    );

    // (c) C DEAFENS: the call stays up, but C plays nothing at all. Local only, like
    //     the volume: A keeps transmitting (it is still flagged speaking above).
    timeout(T, c.handle.set_deafened(true))
        .await
        .expect("set_deafened timeout")
        .expect("set_deafened ok");
    // A frame mixed just before the command landed may still be counted: settle first.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let deaf_from = c_played.lock().expect("lock").len();
    tokio::time::sleep(Duration::from_millis(600)).await;
    let deaf_to = c_played.lock().expect("lock").len();
    assert_eq!(deaf_from, deaf_to, "a deafened C plays no frames");

    // Undeafen: A is heard again.
    timeout(T, c.handle.set_deafened(false))
        .await
        .expect("set_deafened timeout")
        .expect("set_deafened ok");
    let heard = wait_for_a_only_frames(&c_played, HZ_A, HZ_B, deaf_to, 10).await;
    assert!(heard >= 10, "after undeafening, C hears A again: {heard}");

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    c.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
    timeout(T, c.join).await.expect("c ended").expect("c clean");
}

/// Identity v2 linking end to end: Alice's laptop links a new device over the
/// link space (both sides see the same number), the phone finishes its
/// keystore as the SAME account, imports the space history, joins the space
/// bootstrapping from the laptop, and speaks as Alice.
#[tokio::test]
async fn a_linked_device_gets_history_joins_and_speaks_as_the_account() {
    use harmony_runner::link::{open_link, NewDeviceLink};
    use harmony_store::MessageLog;

    init_tracing();
    let laptop = spawn_peer("alice").await;
    let ch = space();
    let mut laptop_events = laptop.handle.events().expect("laptop events");
    timeout(T, found(&laptop.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(
        T,
        laptop
            .handle
            .send_op(ch.clone(), post("before the phone"), None),
    )
    .await
    .expect("send timeout")
    .expect("send ok");

    // The phone shows a code; the laptop dials it.
    let phone_link = NewDeviceLink::start(NetMode::Local, "phone".into())
        .await
        .expect("start link");
    let code = phone_link.code();
    let phone_side = tokio::spawn(phone_link.connected());
    let request = timeout(T, open_link(NetMode::Local, &code))
        .await
        .expect("dial timeout")
        .expect("dial ok");
    let linking = phone_side.await.expect("join").expect("phone connected");
    assert_eq!(request.confirmation(), linking.confirmation());
    assert_eq!(request.label(), "phone");

    // Both users confirm.
    let receiving = tokio::spawn(linking.receive());
    timeout(
        T,
        request.approve(&laptop.handle, b"{\"theme\":\"dark\"}".to_vec()),
    )
    .await
    .expect("approve timeout")
    .expect("approve ok");
    let linked = receiving.await.expect("join").expect("received");
    assert_eq!(linked.username(), "alice");

    let dir = tempfile::tempdir().expect("tempdir");
    let (keystore, state) = linked
        .finish(dir.path().join("keystore.json"), PASSWORD)
        .expect("finish keystore");
    assert_eq!(keystore.identity(), laptop.id);
    assert!(keystore.holds_root(), "decision D1: the root travels");
    assert_eq!(state.spaces, vec![ch.clone()]);
    assert_eq!(state.settings, b"{\"theme\":\"dark\"}");

    let mut store = RedbStore::open(dir.path().join("store.redb")).expect("store");
    state.import_history(&mut store).expect("import");
    assert!(store.history(&ch).expect("history").iter().any(|m| m
        .content
        .text_and_mentions()
        .is_some_and(|(t, _)| t == "before the phone")));

    let devices = laptop.handle.devices().await.expect("devices");
    assert_eq!(devices.devices.len(), 2, "the laptop now lists two devices");

    let engine = Engine::new(
        keystore,
        store,
        engine_config(),
        fresh_relay_instance().expect("rng"),
    )
    .expect("engine");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        None,
        Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("transport");
    let (phone, _phone_join) = Runner::spawn(engine, transport, runner_config());
    let mut phone_events = phone.events().expect("phone events");
    timeout(T, join(&phone, &ch, vec![state.bootstrap.clone()]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut phone_events, "phone joined", |e| is_joined(e, &ch)).await;

    timeout(T, phone.send_op(ch.clone(), post("hi from my phone"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    let got = wait_for(&mut laptop_events, "laptop sees the phone", |e| {
        is_text(e, "hi from my phone")
    })
    .await;
    assert_eq!(
        text_of(&got).map(|(a, _)| a.clone()),
        Some(laptop.id.clone())
    );
    phone.shutdown().await;
}

/// Sync rule R12: a space the person creates AFTER linking reaches the linked
/// device by itself (the bug: linking copied the space list once, so a space
/// made later on the laptop never showed on the phone), and leaving it on the
/// laptop takes the phone out too. The laptop records each in its note to self;
/// the phone follows the entries.
#[tokio::test]
async fn a_space_made_after_linking_follows_the_person_to_the_linked_device() {
    use harmony_runner::link::{open_link, NewDeviceLink};

    init_tracing();
    let laptop = spawn_peer("alice").await;
    let ch = space();
    timeout(T, found(&laptop.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");

    let phone_link = NewDeviceLink::start(NetMode::Local, "phone".into())
        .await
        .expect("start link");
    let code = phone_link.code();
    let phone_side = tokio::spawn(phone_link.connected());
    let request = timeout(T, open_link(NetMode::Local, &code))
        .await
        .expect("dial timeout")
        .expect("dial ok");
    let linking = phone_side.await.expect("join").expect("phone connected");
    let receiving = tokio::spawn(linking.receive());
    timeout(T, request.approve(&laptop.handle, Vec::new()))
        .await
        .expect("approve timeout")
        .expect("approve ok");
    let linked = receiving.await.expect("join").expect("received");
    let dir = tempfile::tempdir().expect("tempdir");
    let (keystore, state) = linked
        .finish(dir.path().join("keystore.json"), PASSWORD)
        .expect("finish keystore");
    let mut store = RedbStore::open(dir.path().join("store.redb")).expect("store");
    state.import_history(&mut store).expect("import");
    let engine = Engine::new(
        keystore,
        store,
        engine_config(),
        fresh_relay_instance().expect("rng"),
    )
    .expect("engine");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        None,
        Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("transport");
    let (phone, _phone_join) = Runner::spawn(engine, transport, runner_config());
    let mut phone_events = phone.events().expect("phone events");
    // As the app does: the spaces linking copied are joined as FOLLOWED joins,
    // which record nothing (the laptop's entries already say so).
    let followed = JoinTicket {
        followed: true,
        ..JoinTicket::default()
    };
    timeout(
        T,
        phone.join_space_with(ch.clone(), vec![state.bootstrap.clone()], followed),
    )
    .await
    .expect("join timeout")
    .expect("join ok");
    wait_for(&mut phone_events, "phone joined", |e| is_joined(e, &ch)).await;

    // A space made on the laptop now reaches the phone with no invite (the
    // laptop, no longer alone in its account, starts its note to self for it).
    let later = SpaceId::from_label("made later");
    timeout(T, found(&laptop.handle, &later))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(Duration::from_secs(60), async {
        loop {
            match phone_events.recv().await {
                Some(e) if is_joined(&e, &later) => return,
                Some(_) => continue,
                None => panic!("phone events closed"),
            }
        }
    })
    .await
    .expect("the phone never followed the new space");

    // Leaving it on the laptop takes the phone out too.
    timeout(T, laptop.handle.leave_space(later.clone()))
        .await
        .expect("leave timeout")
        .expect("leave ok");
    wait_for(
        &mut phone_events,
        "phone left",
        |e| matches!(e, EngineEvent::SpaceLeft(s) if *s == later),
    )
    .await;
    assert!(!phone.spaces().await.expect("spaces").contains(&later));
    assert!(phone.spaces().await.expect("spaces").contains(&ch));
    phone.shutdown().await;
}

/// Wait until `events` reports the file `hash` held locally.
async fn wait_file_available(events: &mut StateEvents, what: &str, hash: [u8; 32]) {
    wait_for(
        events,
        what,
        |e| matches!(e, EngineEvent::FileAvailable { hash: h } if *h == hash),
    )
    .await;
}

/// A photo sent from one device of an account reaches the account's OTHER
/// device: live, it is fetched with no click (the bug: the auto-fetch skipped
/// every message authored by our own account, so a picture sent from the
/// laptop never showed on a newly linked phone), and one sent before the link
/// (in the transferred history) downloads by itself too.
#[tokio::test]
async fn a_linked_device_gets_the_files_its_sibling_sends() {
    use harmony_runner::link::{open_link, NewDeviceLink};

    init_tracing();
    let laptop = spawn_peer("alice").await;
    let ch = space();
    timeout(T, found(&laptop.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    let photo = |seed: &str| {
        let bytes = format!("harmony-sibling-photo-{seed}-")
            .repeat(4_000)
            .into_bytes();
        let hash = *blake3::hash(&bytes).as_bytes();
        (bytes, hash)
    };
    let send_photo = |bytes: Vec<u8>, name: &str| {
        laptop.handle.send_file(
            ch.clone(),
            harmony_core_types::ChannelId::GENERAL,
            RawFile {
                bytes,
                name: name.to_string(),
            },
            None,
        )
    };
    let (before, before_hash) = photo("before");
    timeout(T, send_photo(before, "before.jpg"))
        .await
        .expect("send timeout")
        .expect("send ok");
    let before_id = timeout(T, laptop.handle.history(ch.clone()))
        .await
        .expect("history timeout")
        .expect("history ok")
        .into_iter()
        .find(|m| m.content.file_refs().iter().any(|f| f.hash == before_hash))
        .map(|m| m.id)
        .expect("the laptop logged its photo");

    // Link a phone and bring it into the space.
    let phone_link = NewDeviceLink::start(NetMode::Local, "phone".into())
        .await
        .expect("start link");
    let code = phone_link.code();
    let phone_side = tokio::spawn(phone_link.connected());
    let request = timeout(T, open_link(NetMode::Local, &code))
        .await
        .expect("dial timeout")
        .expect("dial ok");
    let linking = phone_side.await.expect("join").expect("phone connected");
    let receiving = tokio::spawn(linking.receive());
    timeout(T, request.approve(&laptop.handle, Vec::new()))
        .await
        .expect("approve timeout")
        .expect("approve ok");
    let linked = receiving.await.expect("join").expect("received");
    let dir = tempfile::tempdir().expect("tempdir");
    let (keystore, state) = linked
        .finish(dir.path().join("keystore.json"), PASSWORD)
        .expect("finish keystore");
    let mut store = RedbStore::open(dir.path().join("store.redb")).expect("store");
    state.import_history(&mut store).expect("import");
    let engine = Engine::new(
        keystore,
        store,
        engine_config(),
        fresh_relay_instance().expect("rng"),
    )
    .expect("engine");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        None,
        Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("transport");
    let (phone, _phone_join) = Runner::spawn(engine, transport, runner_config());
    let mut phone_events = phone.events().expect("phone events");
    timeout(T, join(&phone, &ch, vec![state.bootstrap.clone()]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut phone_events, "phone joined", |e| is_joined(e, &ch)).await;

    // Live: the laptop posts a photo and the phone pulls it with no click.
    let (live, live_hash) = photo("live");
    timeout(T, send_photo(live.clone(), "live.jpg"))
        .await
        .expect("send timeout")
        .expect("send ok");
    wait_file_available(
        &mut phone_events,
        "phone auto-fetches the live photo",
        live_hash,
    )
    .await;
    let read = timeout(T, phone.file_bytes(live_hash))
        .await
        .expect("read timeout")
        .expect("read ok")
        .expect("the phone holds the photo");
    assert_eq!(read, live, "the photo reads back byte-identically");

    // From the linked history: no click needed either (sync model rule R1: a
    // file is wanted because a live message references it, whatever carried
    // the message), and a click on Download still works.
    timeout(T, async {
        loop {
            if phone.has_file(before_hash).await.expect("has_file ok") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the phone downloads the photo from the transferred history");
    timeout(T, phone.fetch_file(ch.clone(), before_id))
        .await
        .expect("fetch timeout")
        .expect("fetch ok");

    phone.shutdown().await;
    laptop.handle.shutdown().await;
}

/// Poll `h` until it holds the picture of `who`'s profile (the view carries an
/// avatar only when its bytes are held locally).
async fn wait_profile_picture(h: &RunnerHandle, who: &IdentityId, what: &str) -> [u8; 32] {
    timeout(T, async {
        loop {
            if let Ok(Some(view)) = h.profile_view(who.clone()).await {
                if let Some(image) = view.avatar {
                    return image.hash;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out: {what}"))
}

/// A device kept its OWN new profile picture only by luck: the picture was put
/// into the on-disk blob store untagged and joined the store's keep-set only at
/// the next keep-set refresh (every 10 s), so a store clean-up in between deleted
/// it. The person saw their picture vanish "after a time" and nobody else could
/// ever download it (Alex's Windows device, 2026-12-29).
#[tokio::test]
async fn a_new_profile_picture_survives_the_blob_store_clean_up() {
    init_tracing();
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore = Keystore::create(dir.path().join("keystore.json"), "alice", PASSWORD)
        .expect("create keystore");
    let me = keystore.identity();
    let store = RedbStore::open(dir.path().join("store.redb")).expect("open store");
    let engine = Engine::new(
        keystore,
        store,
        engine_config(),
        fresh_relay_instance().expect("rng"),
    )
    .expect("engine::new");
    // The on-disk store, cleaned up every 100 ms instead of every minute.
    let transport = IrohTransport::spawn_with_blob_gc(
        NetMode::Local,
        None,
        Some(dir.path().join("blobs")),
        std::sync::Arc::new(engine.keystore().attestation_signer().expect("signer")),
        Duration::from_millis(100),
    )
    .await
    .expect("spawn transport");
    let (handle, join) = Runner::spawn(engine, transport, runner_config());
    // Let the first periodic keep-set refresh pass, so the next one is 10 s out.
    tokio::time::sleep(Duration::from_millis(300)).await;

    timeout(
        T,
        handle.set_own_profile(
            "alice".into(),
            String::new(),
            "#6d28d9".into(),
            Some(RawImage {
                bytes: make_test_png(120, 90, 7),
                mime_hint: Some("png".into()),
                crop: None,
            }),
        ),
    )
    .await
    .expect("set timeout")
    .expect("set ok");
    // Several clean-ups, all before the periodic keep-set refresh.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let view = timeout(T, handle.profile_view(me.clone()))
        .await
        .expect("view timeout")
        .expect("view ok")
        .expect("own profile");
    assert!(
        view.avatar.is_some(),
        "our own new picture must still be in the blob store after a clean-up"
    );

    handle.shutdown().await;
    timeout(T, join).await.expect("ended").expect("clean");
}

/// Sync rule R19: a device that holds a member's profile but not its picture
/// fetches the picture by itself, with no new profile to set it off. The bug: the
/// picture was fetched once, when the record first arrived, so after a restart
/// (or one failed try) the person showed initials forever (Alex's phone showed
/// no picture for the account it was linked to).
#[tokio::test]
async fn a_profile_picture_missing_after_a_restart_downloads_by_itself() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();
    let a_addr = a.handle.local_peer_addr();
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr.clone()]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut b_events, "B joined", |e| is_joined(e, &ch)).await;

    // Alice sets a picture; Bob learns her profile and fetches it.
    timeout(
        T,
        a.handle.set_profile_with_avatar(
            "alice".into(),
            "#bb0000".into(),
            "hi".into(),
            make_test_png(64, 64, 3),
        ),
    )
    .await
    .expect("set timeout")
    .expect("set ok");
    let hash = wait_profile_picture(&b.handle, &a.id, "B gets Alice's picture").await;
    drop(b_events);

    // Bob restarts with an empty blob store: he keeps Alice's record, not the
    // bytes. Alice changes nothing, so no new record will come.
    let b = restart_peer(b).await;
    let view = timeout(T, b.handle.profile_view(a.id.clone()))
        .await
        .expect("view timeout")
        .expect("view ok")
        .expect("Bob kept Alice's profile");
    assert!(
        view.avatar.is_none(),
        "the restart lost the picture's bytes"
    );
    timeout(T, join(&b.handle, &ch, vec![a_addr]))
        .await
        .expect("rejoin timeout")
        .expect("rejoin ok");

    // The picture comes back by itself.
    let again = wait_profile_picture(&b.handle, &a.id, "B fetches Alice's picture again").await;
    assert_eq!(again, hash);

    a.handle.shutdown().await;
    b.handle.shutdown().await;
}

/// Sync rule R19: a picture set on one device before another device of the
/// account was linked shows on the new device too (it is our OWN profile there,
/// whose bytes that device never had).
#[tokio::test]
async fn a_linked_device_shows_the_profile_picture_its_sibling_set() {
    use harmony_runner::link::{open_link, NewDeviceLink};

    init_tracing();
    let laptop = spawn_peer("alice").await;
    let ch = space();
    timeout(T, found(&laptop.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(
        T,
        laptop.handle.set_profile_with_avatar(
            "alice".into(),
            "#bb0000".into(),
            "from the laptop".into(),
            make_test_png(64, 64, 5),
        ),
    )
    .await
    .expect("set timeout")
    .expect("set ok");
    let hash = laptop
        .handle
        .profile(laptop.id.clone())
        .await
        .expect("profile ok")
        .and_then(|p| p.avatar)
        .expect("the laptop's profile has a picture")
        .hash;

    let phone_link = NewDeviceLink::start(NetMode::Local, "phone".into())
        .await
        .expect("start link");
    let code = phone_link.code();
    let phone_side = tokio::spawn(phone_link.connected());
    let request = timeout(T, open_link(NetMode::Local, &code))
        .await
        .expect("dial timeout")
        .expect("dial ok");
    let linking = phone_side.await.expect("join").expect("phone connected");
    let receiving = tokio::spawn(linking.receive());
    timeout(T, request.approve(&laptop.handle, Vec::new()))
        .await
        .expect("approve timeout")
        .expect("approve ok");
    let linked = receiving.await.expect("join").expect("received");
    let dir = tempfile::tempdir().expect("tempdir");
    let (keystore, state) = linked
        .finish(dir.path().join("keystore.json"), PASSWORD)
        .expect("finish keystore");
    let mut store = RedbStore::open(dir.path().join("store.redb")).expect("store");
    state.import_history(&mut store).expect("import");
    let engine = Engine::new(
        keystore,
        store,
        engine_config(),
        fresh_relay_instance().expect("rng"),
    )
    .expect("engine");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        None,
        Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("transport");
    let (phone, _phone_join) = Runner::spawn(engine, transport, runner_config());
    let mut phone_events = phone.events().expect("phone events");
    timeout(T, join(&phone, &ch, vec![state.bootstrap.clone()]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut phone_events, "phone joined", |e| is_joined(e, &ch)).await;

    let got =
        wait_profile_picture(&phone, &laptop.id, "the phone shows the account's picture").await;
    assert_eq!(got, hash);
    let view = phone
        .profile_view(laptop.id.clone())
        .await
        .expect("view ok")
        .expect("the phone holds the account's profile");
    assert_eq!(view.status, "from the laptop");

    phone.shutdown().await;
    laptop.handle.shutdown().await;
}

// ---------------------------------------------------------------------------
// Voice processing (DEFERRED.md #69): echo cancellation end to end.
// ---------------------------------------------------------------------------

/// A deterministic, speech-like mic: noise under a syllable-rate envelope (a broadband
/// signal, which is what an echo canceller must learn; a pure tone is a poor probe).
struct BabbleSource {
    state: u64,
    sample: u64,
}

impl AudioSource for BabbleSource {
    fn next_frame(&mut self) -> Option<Vec<i16>> {
        let mut frame = Vec::with_capacity(960);
        for _ in 0..960 {
            self.state = self
                .state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let noise = ((self.state >> 33) as f32 / (1u64 << 31) as f32) * 2.0 - 1.0;
            let env = (self.sample as f32 / 48_000.0 * 3.0).sin().abs();
            self.sample += 1;
            frame.push((noise * 8_000.0 * env) as i16);
        }
        Some(frame)
    }
}

/// A "room": what the speaker plays comes back into the mic a few frames later at half
/// level, like laptop speakers next to a laptop mic. Every frame the sink plays is queued;
/// each mic poll takes the next one (silence if the speaker was idle) through a fixed
/// delay line.
#[derive(Clone, Default)]
struct Room {
    speaker: Arc<Mutex<std::collections::VecDeque<Vec<i16>>>>,
}

struct RoomSink(Room);
impl AudioSink for RoomSink {
    fn play_frame(&mut self, pcm: &[i16]) {
        if let Ok(mut q) = self.0.speaker.lock() {
            q.push_back(pcm.to_vec());
            // A real speaker cannot fall behind forever; keep the backlog bounded.
            while q.len() > 10 {
                q.pop_front();
            }
        }
    }
}

struct RoomMic {
    room: Room,
    delay_line: std::collections::VecDeque<Vec<i16>>,
}
impl AudioSource for RoomMic {
    fn next_frame(&mut self) -> Option<Vec<i16>> {
        let heard = self
            .room
            .speaker
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .unwrap_or_else(|| vec![0; 960]);
        self.delay_line
            .push_back(heard.iter().map(|&s| s / 2).collect());
        if self.delay_line.len() > 3 {
            self.delay_line.pop_front()
        } else {
            Some(vec![0; 960])
        }
    }
}

/// B's backend: its mic hears only its own speaker (B says nothing itself).
struct RoomBackend(Room);
impl MediaBackend for RoomBackend {
    fn capture(&self) -> Box<dyn AudioSource + Send> {
        Box::new(RoomMic {
            room: self.0.clone(),
            delay_line: std::collections::VecDeque::new(),
        })
    }
    fn playback(&self) -> Box<dyn AudioSink + Send> {
        Box::new(RoomSink(self.0.clone()))
    }
}

/// A's backend: a talking mic and a recording speaker.
struct TalkerBackend(SharedFrames);
impl MediaBackend for TalkerBackend {
    fn capture(&self) -> Box<dyn AudioSource + Send> {
        Box::new(BabbleSource {
            state: 99,
            sample: 0,
        })
    }
    fn playback(&self) -> Box<dyn AudioSink + Send> {
        Box::new(SharedSink(Arc::clone(&self.0)))
    }
}

/// RMS of the last `n` frames A has played (what A hears of B).
fn tail_rms(buf: &SharedFrames, n: usize) -> f64 {
    let frames = buf.lock().expect("lock").clone();
    let start = frames.len().saturating_sub(n);
    frames_rms(frames.get(start..).unwrap_or_default())
}

/// 6. ECHO CANCELLATION, end to end. A talks; B sits in a "room" where its speaker leaks
///    straight back into its mic. With voice processing OFF, A hears itself echoed back
///    through B. With B's echo canceller on (changed mid-call), that echo collapses.
#[tokio::test]
async fn echo_canceller_stops_the_far_end_hearing_itself() {
    init_tracing();
    let a_played: SharedFrames = Arc::new(Mutex::new(Vec::new()));
    let a = spawn_peer_with_media("alice", Arc::new(TalkerBackend(Arc::clone(&a_played)))).await;
    let b = spawn_peer_with_media("bob", Arc::new(RoomBackend(Room::default()))).await;
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();

    // B starts with processing OFF: the echo goes back to A untouched.
    timeout(T, b.handle.set_voice_processing(VoiceProcessing::OFF))
        .await
        .expect("set timeout")
        .expect("set ok");
    found_and_join(&a, &b, &mut b_events, &ch).await;
    let room = voice_channel(&a.handle, &ch).await;
    for peer in [&a, &b] {
        timeout(T, start_voice(&peer.handle, &ch, room))
            .await
            .expect("start timeout")
            .expect("start ok");
    }

    // Phase 1: let the echo path settle, then measure what A hears.
    let _ = wait_for_frames(&a_played, 150).await;
    let echo_off = tail_rms(&a_played, 100);
    assert!(
        echo_off > 300.0,
        "with processing off A should hear its own echo back: rms={echo_off}"
    );

    // Phase 2: B turns echo cancellation on mid-call; give AEC3 a few seconds to find the
    // delay and converge, then measure again over the same window length.
    timeout(
        T,
        b.handle.set_voice_processing(VoiceProcessing {
            echo_cancellation: true,
            noise_suppression: NoiseSuppression::Off,
            auto_gain: false,
        }),
    )
    .await
    .expect("set timeout")
    .expect("set ok");
    tokio::time::sleep(Duration::from_secs(6)).await;
    let echo_on = tail_rms(&a_played, 100);
    assert!(
        echo_on * 4.0 < echo_off,
        "echo cancellation should cut A's echo by over 12 dB: off={echo_off:.0} on={echo_on:.0}"
    );

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

// =============================================================================
// LEAVE NOTICES (#35) AND OFFLINE INVITES (#8)
// =============================================================================

/// Like [`spawn_peer_cfg`] but with a FIXED transport endpoint key, so a restart
/// keeps the same endpoint id (as the app does): only the bound port changes.
async fn spawn_peer_keyed(name: &str, secret: [u8; 32], config: EngineConfig) -> Peer {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore_path = dir.path().join("keystore.json");
    let store_path = dir.path().join("store.redb");
    let keystore = Keystore::create(&keystore_path, name, PASSWORD).expect("create keystore");
    let id = keystore.identity();
    let device = keystore.device_id();
    let store = RedbStore::open(&store_path).expect("open store");
    let engine = Engine::new(
        keystore,
        store,
        config,
        fresh_relay_instance().expect("rng"),
    )
    .expect("engine::new");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        Some(secret),
        std::sync::Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("spawn transport");
    let (handle, join) = Runner::spawn(engine, transport, runner_config());
    Peer {
        handle,
        join,
        id,
        device,
        keystore_path,
        store_path,
        _dir: dir,
    }
}

/// [`restart_peer`] keeping the endpoint key `secret`.
async fn restart_peer_keyed(peer: Peer, secret: [u8; 32]) -> Peer {
    let (_, shell) = stop_peer(peer).await;
    let Peer {
        id,
        device,
        keystore_path,
        store_path,
        _dir,
        ..
    } = shell;
    let keystore = Keystore::open(&keystore_path)
        .expect("reopen keystore")
        .unlock_with_password(PASSWORD)
        .expect("unlock");
    let store = RedbStore::open(&store_path).expect("reopen store");
    let engine = Engine::new(
        keystore,
        store,
        engine_config(),
        fresh_relay_instance().expect("rng"),
    )
    .expect("rebuild engine");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        Some(secret),
        std::sync::Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("respawn transport");
    let (handle, join) = Runner::spawn(engine, transport, runner_config());
    Peer {
        handle,
        join,
        id,
        device,
        keystore_path,
        store_path,
        _dir,
    }
}

async fn shutdown_all(peers: Vec<Peer>) {
    for peer in peers {
        peer.handle.shutdown().await;
        timeout(T, peer.join)
            .await
            .expect("task ended")
            .expect("no panic");
    }
}

fn is_leave_from(ev: &EngineEvent, who: &IdentityId) -> bool {
    matches!(ev, EngineEvent::MessageReceived(m)
        if matches!(m.content, Content::Leave) && &m.author == who)
}

/// #35 over the wire: a member who leaves is shown as a "left" line to the
/// others, and its leaf is removed from the roster.
#[tokio::test]
async fn leaving_notifies_the_others_and_removes_the_leaf() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let c = spawn_peer("carol").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let mut c_events = c.handle.events().expect("c events");
    found_and_join(&a, &b, &mut b_events, &ch).await;
    let a_addr = a.handle.local_peer_addr();
    timeout(T, join(&c.handle, &ch, vec![a_addr]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut c_events, "C joined", |e| is_joined(e, &ch)).await;
    // Let the roster settle at B too (C's add reached it).
    timeout(T, async {
        while b.handle.members(ch.clone()).await.expect("members").len() < 3 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("B sees three members");

    timeout(T, c.handle.leave_space(ch.clone()))
        .await
        .expect("leave timeout")
        .expect("leave ok");
    wait_for(
        &mut c_events,
        "C left",
        |e| matches!(e, EngineEvent::SpaceLeft(x) if x == &ch),
    )
    .await;
    let carol = c.id.clone();
    wait_for(&mut a_events, "A got C's leave", |e| {
        is_leave_from(e, &carol)
    })
    .await;
    wait_for(&mut b_events, "B got C's leave", |e| {
        is_leave_from(e, &carol)
    })
    .await;

    // The designated member removes C's leaf; both remaining members converge.
    let mut expected = vec![a.id.clone(), b.id.clone()];
    expected.sort();
    for (name, handle) in [("A", &a.handle), ("B", &b.handle)] {
        timeout(T, async {
            loop {
                let mut members = handle.members(ch.clone()).await.expect("members");
                members.sort();
                if members == expected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{name} still lists the leaver"));
    }
    shutdown_all(vec![a, b, c]).await;
}

/// #8: the inviter is offline, so the joiner asks the invite's next contact,
/// another member, who admits it.
#[tokio::test]
async fn another_contact_admits_when_the_inviter_is_offline() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let c = spawn_peer("carol").await;
    let mut b_events = b.handle.events().expect("b events");
    let mut c_events = c.handle.events().expect("c events");
    found_and_join(&a, &b, &mut b_events, &ch).await;
    let (a_addr, b_addr) = (a.handle.local_peer_addr(), b.handle.local_peer_addr());
    // The inviter goes offline before the invite is redeemed.
    let (_, a_down) = stop_peer(a).await;

    timeout(T, join(&c.handle, &ch, vec![a_addr, b_addr]))
        .await
        .expect("join timeout")
        .expect("join ok");
    assert_eq!(
        c.handle.joining_spaces().await.expect("joining"),
        vec![ch.clone()],
        "the join is pending"
    );
    timeout(Duration::from_secs(60), async {
        loop {
            match c_events.recv().await {
                Some(ev) if is_joined(&ev, &ch) => break,
                Some(_) => continue,
                None => panic!("stream closed"),
            }
        }
    })
    .await
    .expect("C admitted by B while A is offline");
    let mut members = c.handle.members(ch.clone()).await.expect("members");
    members.sort();
    let mut expected = vec![a_down.id.clone(), b.id.clone(), c.id.clone()];
    expected.sort();
    assert_eq!(members, expected);
    assert!(c.handle.joining_spaces().await.expect("joining").is_empty());
    shutdown_all(vec![b, c]).await;
}

/// #8: the joiner restarts (new port, same endpoint) after its request reached
/// the admitter but before the Welcome: it resumes the join with the SAME
/// KeyPackage, and the admitter redirects the mailbox Welcome to the new address.
#[tokio::test]
async fn a_join_survives_a_restart_of_the_joiner() {
    init_tracing();
    let ch = space();
    // A slow settle window keeps A's add pending while C restarts.
    let a = spawn_peer_cfg("alice", engine_config_settle(3_000)).await;
    let c_secret = [42u8; 32];
    let c = spawn_peer_keyed("carol", c_secret, engine_config()).await;
    let mut a_events = a.handle.events().expect("a events");
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    let a_addr = a.handle.local_peer_addr();
    timeout(T, join(&c.handle, &ch, vec![a_addr]))
        .await
        .expect("join timeout")
        .expect("join ok");
    // A staged C's add (its commit is pending, so the space shows syncing).
    wait_for(&mut a_events, "A staged the add", |e| {
        matches!(e, EngineEvent::SyncStateChanged { syncing: true, .. })
    })
    .await;

    let c = restart_peer_keyed(c, c_secret).await;
    let mut c_events = c.handle.events().expect("c events");
    assert_eq!(
        c.handle.joining_spaces().await.expect("joining"),
        vec![ch.clone()],
        "the join was resumed from disk"
    );
    timeout(Duration::from_secs(60), async {
        loop {
            match c_events.recv().await {
                Some(ev) if is_joined(&ev, &ch) => break,
                Some(_) => continue,
                None => panic!("stream closed"),
            }
        }
    })
    .await
    .expect("C joined after restarting mid-join");
    // C is a working member: A hears it.
    timeout(T, c.handle.send_op(ch.clone(), post("back again"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    wait_for(&mut a_events, "A got C's post", |e| {
        is_text(e, "back again")
    })
    .await;
    shutdown_all(vec![a, c]).await;
}

// =============================================================================
// Invites v2 (DEFERRED.md #117)
// =============================================================================

/// A join with no invite is refused by the member asked, and the joiner hears
/// why; a card request with a live invite returns the space's name and size.
#[tokio::test]
async fn invites_v2_refuse_without_invite_and_serve_a_card_with_one() {
    init_tracing();
    let ch = SpaceId([0x31; 32]);
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, a.handle.create_space_as(ch.clone(), "Rust Club"))
        .await
        .expect("create timeout")
        .expect("create ok");
    let seed = timeout(
        T,
        a.handle.create_invite(ch.clone(), InviteOptions::default()),
    )
    .await
    .expect("invite timeout")
    .expect("invite ok");

    // The card: name and one account, for a holder of the invite.
    let card = timeout(
        T,
        b.handle
            .fetch_space_card(ch.clone(), seed, vec![a_addr.clone()]),
    )
    .await
    .expect("card timeout")
    .expect("card ok");
    assert_eq!(card.meta.name, "Rust Club");
    assert_eq!(card.members, 1);

    // No invite: refused, and told why.
    timeout(T, b.handle.join_space(ch.clone(), vec![a_addr.clone()]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut b_events, "B refused", |e| {
        matches!(
            e,
            EngineEvent::JoinRefused { space, reason: harmony_core_types::InviteRefusal::Unknown }
                if space == &ch
        )
    })
    .await;
    assert_eq!(
        timeout(T, b.handle.epoch(ch.clone()))
            .await
            .unwrap()
            .unwrap(),
        None,
        "not a member"
    );
}

/// An approval-mode invite holds the joiner, logs a join request a member sees,
/// and admits the joiner once a member approves it.
#[tokio::test]
async fn invites_v2_approval_mode_admits_after_approval() {
    init_tracing();
    let ch = SpaceId([0x32; 32]);
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, a.handle.create_space_as(ch.clone(), "gated"))
        .await
        .expect("create timeout")
        .expect("create ok");
    let seed = timeout(
        T,
        a.handle.create_invite(
            ch.clone(),
            InviteOptions {
                approval: true,
                ..InviteOptions::default()
            },
        ),
    )
    .await
    .expect("invite timeout")
    .expect("invite ok");
    wait_for(&mut a_events, "invite landed", |e| {
        matches!(e, EngineEvent::SpaceContextChanged { space, context } if space == &ch && context.invites.len() == 1)
    })
    .await;

    let ticket = JoinTicket {
        invite: Some(seed),
        name: "Bob".into(),
        note: "from the meetup".into(),
        relay: None,
        topic_check: None,
        followed: false,
    };
    timeout(
        T,
        b.handle
            .join_space_with(ch.clone(), vec![a_addr.clone()], ticket.clone()),
    )
    .await
    .expect("join timeout")
    .expect("join ok");
    wait_for(
        &mut b_events,
        "B awaits approval",
        |e| matches!(e, EngineEvent::JoinAwaitingApproval { space } if space == &ch),
    )
    .await;
    let request = wait_for(&mut a_events, "A logged the request", |e| {
        matches!(e, EngineEvent::MessageReceived(m)
            if matches!(m.content, Content::Admission(harmony_core_types::AdmissionOp::Request { .. })))
    })
    .await;
    let EngineEvent::MessageReceived(m) = request else {
        unreachable!()
    };
    let Content::Admission(harmony_core_types::AdmissionOp::Request {
        account,
        name,
        note,
        ..
    }) = m.content
    else {
        unreachable!()
    };
    assert_eq!(account, b.id);
    assert_eq!((name.as_str(), note.as_str()), ("Bob", "from the meetup"));

    timeout(
        T,
        a.handle.edit_space_context(
            ch.clone(),
            harmony_core_types::ContextEdit::Approve(account),
        ),
    )
    .await
    .expect("approve timeout")
    .expect("approve ok");
    wait_for(&mut a_events, "approval landed", |e| {
        matches!(e, EngineEvent::SpaceContextChanged { space, context } if space == &ch && context.approved.len() == 1)
    })
    .await;

    // Ask again (the app's "ask again"; otherwise the next retry does it).
    timeout(
        T,
        b.handle.join_space_with(ch.clone(), vec![a_addr], ticket),
    )
    .await
    .expect("rejoin timeout")
    .expect("rejoin ok");
    wait_for(&mut b_events, "B joined", |e| is_joined(e, &ch)).await;
    let context = timeout(T, b.handle.space_context(ch.clone()))
        .await
        .unwrap()
        .unwrap()
        .expect("a context");
    assert!(context.approved.is_empty(), "the approval was consumed");
    assert_eq!(context.invites[0].uses, 1);
}

/// Anyone who sees a joiner's KeyPackage can welcome it into a group of their
/// own. The invite's topic check makes the joiner refuse a direct Welcome whose
/// topic key is not the invited space's (docs/relay.md §8): here the check is
/// wrong, which is what a fake group's Welcome looks like to the joiner. With the
/// genuine check another joiner of the same invite gets in.
#[tokio::test]
async fn a_welcome_failing_the_invites_topic_check_is_refused() {
    init_tracing();
    let ch = SpaceId([0x3c; 32]);
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let c = spawn_peer("carol").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut c_events = c.handle.events().expect("c events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, a.handle.create_space_as(ch.clone(), "checked"))
        .await
        .expect("create timeout")
        .expect("create ok");
    let seed = timeout(
        T,
        a.handle.create_invite(ch.clone(), InviteOptions::default()),
    )
    .await
    .expect("invite timeout")
    .expect("invite ok");
    wait_for(&mut a_events, "invite landed", |e| {
        matches!(e, EngineEvent::SpaceContextChanged { space, context } if space == &ch && context.invites.len() == 1)
    })
    .await;
    let check = timeout(T, a.handle.invite_check(ch.clone()))
        .await
        .expect("check timeout")
        .expect("check ok")
        .expect("A holds the topic key");

    let wrong = JoinTicket {
        invite: Some(seed),
        name: "Bob".into(),
        note: String::new(),
        relay: None,
        topic_check: Some([0u8; 32]),
        followed: false,
    };
    timeout(
        T,
        b.handle
            .join_space_with(ch.clone(), vec![a_addr.clone()], wrong.clone()),
    )
    .await
    .expect("join timeout")
    .expect("join ok");
    // A admits B and sends the Welcome; B must refuse it.
    wait_for(&mut a_events, "A admitted B", |e| {
        matches!(e, EngineEvent::SpaceContextChanged { space, context }
            if space == &ch && context.invites.first().is_some_and(|i| i.uses == 1))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        timeout(T, b.handle.epoch(ch.clone()))
            .await
            .unwrap()
            .unwrap(),
        None,
        "a Welcome failing the topic check is never joined"
    );

    // Control: with the genuine check, the same invite's Welcome is joined.
    let genuine = JoinTicket {
        name: "Carol".into(),
        topic_check: Some(check),
        ..wrong
    };
    timeout(
        T,
        c.handle.join_space_with(ch.clone(), vec![a_addr], genuine),
    )
    .await
    .expect("join timeout")
    .expect("join ok");
    wait_for(&mut c_events, "C joined", |e| is_joined(e, &ch)).await;
}

/// A space's icon: A sets one from an ordinary PNG; B sees the new context and
/// fetches the picture on its own (no click), which is a 256 px square PNG whose
/// bytes hash to the reference. Something that is not an image is refused before
/// anything is committed, and clearing the icon reaches B too.
#[tokio::test]
async fn space_icon_reaches_a_member_and_is_fetched() {
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();
    found_and_join(&a, &b, &mut b_events, &ch).await;

    let err = timeout(
        T,
        a.handle
            .set_space_icon(ch.clone(), Some(raw_picture(b"not an image".to_vec()))),
    )
    .await
    .expect("bad icon timeout")
    .expect_err("not an image");
    assert!(matches!(err, RunnerError::Image(_)), "{err:?}");

    timeout(
        T,
        a.handle
            .set_space_icon(ch.clone(), Some(raw_picture(make_test_png(640, 400, 7)))),
    )
    .await
    .expect("set icon timeout")
    .expect("set icon ok");
    let icon = match wait_for(&mut b_events, "B sees the icon in the context", |e| {
        matches!(e, EngineEvent::SpaceContextChanged { space, context }
            if space == &ch && context.meta.icon.is_some())
    })
    .await
    {
        EngineEvent::SpaceContextChanged { context, .. } => {
            context.meta.icon.expect("icon present")
        }
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(icon.mime, "image/png");
    wait_for(
        &mut b_events,
        "B fetches the icon",
        |e| matches!(e, EngineEvent::FileAvailable { hash } if *hash == icon.hash),
    )
    .await;
    let bytes = timeout(T, b.handle.file_bytes(icon.hash))
        .await
        .expect("bytes timeout")
        .expect("bytes ok")
        .expect("B holds the icon");
    assert_eq!(blake3::hash(&bytes).as_bytes(), &icon.hash);
    assert_eq!(bytes.len() as u64, icon.size);
    let decoded = image::load_from_memory(&bytes).expect("a PNG");
    assert_eq!((decoded.width(), decoded.height()), (256, 256));

    // B has no Manage space: refused before anything is served or committed.
    let err = timeout(
        T,
        b.handle
            .set_space_icon(ch.clone(), Some(raw_picture(make_test_png(64, 64, 9)))),
    )
    .await
    .expect("b icon timeout")
    .expect_err("B may not change the icon");
    assert!(matches!(err, RunnerError::Engine(_)), "{err:?}");

    timeout(T, a.handle.set_space_icon(ch.clone(), None))
        .await
        .expect("clear timeout")
        .expect("clear ok");
    wait_for(&mut b_events, "B sees the icon cleared", |e| {
        matches!(e, EngineEvent::SpaceContextChanged { space, context }
            if space == &ch && context.meta.icon.is_none())
    })
    .await;

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

// =============================================================================
// Screen share goes only to watchers: a synthetic screen backend shares over the REAL
// capture -> encode -> SFrame -> attested QUIC -> ScreenFrame stack, and frames reach
// a call member only while it watches (the watching signal, protocol v27).
// =============================================================================

/// A [`harmony_runner::ScreenBackend`] whose capture is a small synthetic moving pattern.
struct SyntheticScreen;

impl harmony_runner::ScreenBackend for SyntheticScreen {
    fn capture(
        &self,
        _source: harmony_runner::ShareSourceId,
        _max_height: u32,
        _fps: u32,
    ) -> Result<Box<dyn harmony_runner::ScreenCapture + Send>, String> {
        harmony_screen::SyntheticScreenCapture::new(160, 120)
            .map(|c| Box::new(c) as Box<dyn harmony_runner::ScreenCapture + Send>)
            .map_err(|e| e.to_string())
    }
}

/// Spawn a peer with no audio backend and the synthetic screen backend.
async fn spawn_peer_with_screen(name: &str) -> Peer {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore_path = dir.path().join("keystore.json");
    let store_path = dir.path().join("store.redb");
    let keystore = Keystore::create(&keystore_path, name, PASSWORD).expect("create keystore");
    let id = keystore.identity();
    let device = keystore.device_id();
    let store = RedbStore::open(&store_path).expect("open store");
    let engine = Engine::new(
        keystore,
        store,
        engine_config(),
        fresh_relay_instance().expect("rng"),
    )
    .expect("engine::new");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        None,
        std::sync::Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("spawn transport");
    let (handle, join) = Runner::spawn_with_screen(
        engine,
        transport,
        runner_config(),
        None,
        Some(Arc::new(SyntheticScreen)),
    );
    Peer {
        handle,
        join,
        id,
        device,
        keystore_path,
        store_path,
        _dir: dir,
    }
}

/// Whether a screen frame from `sender` arrives on `rx` within `within`.
async fn screen_frame_within(rx: &mut MediaEvents, sender: &IdentityId, within: Duration) -> bool {
    timeout(within, async {
        loop {
            match rx.recv().await {
                Some(EngineEvent::ScreenFrame { sender: s, .. }) if &s == sender => return,
                Some(_) => continue,
                None => std::future::pending::<()>().await,
            }
        }
    })
    .await
    .is_ok()
}

/// A share reaches a call member only while it WATCHES: nothing before, frames within
/// moments of the watching beat (a keyframe is forced for the new watcher), the sharer
/// learns who watches, and nothing again once it stops watching.
#[tokio::test]
async fn screen_share_reaches_only_watchers() {
    init_tracing();
    let a = spawn_peer_with_screen("alice").await;
    let b = spawn_peer_with_screen("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();
    found_and_join(&a, &b, &mut b_events, &ch).await;
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, start_voice(&a.handle, &ch, room))
        .await
        .expect("a start")
        .expect("a start ok");
    timeout(T, start_voice(&b.handle, &ch, room))
        .await
        .expect("b start")
        .expect("b start ok");
    let mut b_media = b.handle.media_events().expect("b media");

    timeout(
        T,
        a.handle
            .start_screen_share(ch.clone(), harmony_runner::ShareSourceId::EntireScreen),
    )
    .await
    .expect("share")
    .expect("share ok");

    // In the call but not watching: no frame comes.
    assert!(
        !screen_frame_within(&mut b_media, &a.id, Duration::from_secs(2)).await,
        "a member who does not watch gets no screen frames"
    );

    // Watch: frames flow, and the sharer hears who watches.
    b.handle
        .set_watching(ch.clone(), vec![a.id.clone()])
        .await
        .expect("watch");
    assert!(
        screen_frame_within(&mut b_media, &a.id, T).await,
        "a watcher gets the share"
    );
    let b_id = b.id.clone();
    timeout(T, async {
        loop {
            match a_events.recv().await {
                Some(EngineEvent::ShareWatchers { space, watchers })
                    if space == ch && watchers == vec![b_id.clone()] =>
                {
                    return
                }
                Some(_) => continue,
                None => panic!("a's events closed"),
            }
        }
    })
    .await
    .expect("the sharer learns who watches");

    // Stop watching: after the frames already in flight, nothing more comes.
    b.handle
        .set_watching(ch.clone(), vec![])
        .await
        .expect("stop");
    // Drain whatever was already on its way for a second.
    let _ = timeout(Duration::from_millis(1_000), async {
        while b_media.recv().await.is_some() {}
    })
    .await;
    assert!(
        !screen_frame_within(&mut b_media, &a.id, Duration::from_secs(2)).await,
        "no frames after stopping"
    );
}

// =============================================================================
// DIRECT CONVERSATIONS (docs/direct-messages.md)
// =============================================================================

/// Two members of one space: A asks B for a conversation with a first message,
/// B accepts, and both then talk in it. Every frame rides the shared space (the
/// conversation has no overlay of its own), and the app's space list leaves the
/// conversation out.
#[tokio::test]
async fn a_direct_conversation_rides_the_shared_space() {
    use harmony_runner::DirectStatus;
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let ch = SpaceId::from_label("dm-carrier");
    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a.handle.local_peer_addr()]))
        .await
        .expect("join timeout")
        .expect("join ok");
    wait_for(&mut b_events, "B joined", |e| is_joined(e, &ch)).await;
    // Both sides see the add settle before A relies on B's leaf.
    timeout(T, b.handle.send_op(ch.clone(), post("here"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    wait_for(&mut a_events, "A heard B", |e| is_text(e, "here")).await;

    let dm = timeout(T, a.handle.start_direct(b.id.clone()))
        .await
        .expect("start timeout")
        .expect("start ok");
    timeout(T, a.handle.send_op(dm.clone(), post("hi bob"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    // B sees the request with A's first message as its preview.
    let b_id = b.id.clone();
    let a_id = a.id.clone();
    wait_for(&mut b_events, "B got the request", |e| {
        matches!(e, EngineEvent::DirectChanged(s)
            if s.conversation == dm && s.peer == a_id
                && matches!(&s.status, DirectStatus::RequestReceived { preview, .. }
                    if preview.iter().any(|m| line_text(m) == "hi bob")))
    })
    .await;
    timeout(T, b.handle.accept_direct(dm.clone()))
        .await
        .expect("accept timeout")
        .expect("accept ok");
    wait_for(&mut a_events, "A's conversation is active", |e| {
        matches!(e, EngineEvent::DirectChanged(s)
            if s.conversation == dm && s.peer == b_id && s.status == DirectStatus::Active)
    })
    .await;
    timeout(T, b.handle.send_op(dm.clone(), post("hi alice"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    let ev = wait_for(&mut a_events, "A got B's reply", |e| is_text(e, "hi alice")).await;
    assert!(matches!(&ev, EngineEvent::MessageReceived(m) if m.space == dm && m.author == b.id));

    // The conversation is listed apart from the spaces.
    let spaces = a.handle.spaces().await.expect("spaces");
    assert_eq!(spaces, vec![ch.clone()]);
    let listed = a.handle.direct_conversations().await.expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].conversation, dm);

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

// =============================================================================
// Deletion notices (logic review L10)
// =============================================================================

/// A member offline for longer than the others keep a deleted space still
/// learns that it was deleted. A and B apply the owner's deletion and forget the
/// space (their relay retention here is 1 s); C was offline the whole time, so
/// no member is left to serve the deleting commit. Each of them keeps the
/// owner-signed deletion notice and hands it to C when C asks, and C deletes the
/// space too instead of keeping it forever.
#[tokio::test]
async fn a_member_away_past_the_retention_still_learns_the_space_was_deleted() {
    init_tracing();
    let ch = space();
    let quick = EngineConfig {
        ttl_ms: 1_000,
        ..engine_config()
    };
    let a = spawn_peer_cfg("alice", quick.clone()).await;
    let b = spawn_peer_cfg("bob", quick).await;
    let c = spawn_peer("carol").await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let mut c_events = c.handle.events().expect("c events");
    let a_addr = a.handle.local_peer_addr();

    timeout(T, found(&a.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    timeout(T, join(&b.handle, &ch, vec![a_addr.clone()]))
        .await
        .expect("b join timeout")
        .expect("b join ok");
    wait_for(&mut b_events, "B joined", |e| is_joined(e, &ch)).await;
    timeout(T, join(&c.handle, &ch, vec![a_addr.clone()]))
        .await
        .expect("c join timeout")
        .expect("c join ok");
    wait_for(&mut c_events, "C joined", |e| is_joined(e, &ch)).await;
    // C has learned both of the others before it goes away.
    timeout(T, a.handle.send_op(ch.clone(), post("hello all"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    wait_for(&mut c_events, "C got A's post", |e| is_text(e, "hello all")).await;
    wait_for(&mut b_events, "B got A's post", |e| is_text(e, "hello all")).await;
    drop(c_events);
    let (_, c) = stop_peer(c).await;

    // The owner deletes the space; A and B apply it, then forget it.
    timeout(T, a.handle.delete_space(ch.clone()))
        .await
        .expect("delete timeout")
        .expect("delete ok");
    for (who, events) in [("A", &mut a_events), ("B", &mut b_events)] {
        wait_for(
            events,
            &format!("{who} saw the deletion"),
            |e| matches!(e, EngineEvent::SpaceDeleted { space, .. } if *space == ch),
        )
        .await;
        wait_for(
            events,
            &format!("{who} forgot the space"),
            |e| matches!(e, EngineEvent::SpaceLeft(s) if *s == ch),
        )
        .await;
    }

    // C comes back. Nobody holds the space any more, only the notice.
    let c = restart_peer(c).await;
    let mut c_events = c.handle.events().expect("c2 events");
    // As the app does at launch: rejoin with the peers it remembers.
    timeout(T, join(&c.handle, &ch, Vec::new()))
        .await
        .expect("c rejoin timeout")
        .expect("c rejoin ok");
    let ev = wait_for(
        &mut c_events,
        "C learned of the deletion",
        |e| matches!(e, EngineEvent::SpaceDeleted { space, .. } if *space == ch),
    )
    .await;
    assert!(
        matches!(&ev, EngineEvent::SpaceDeleted { deletion, .. } if deletion.by == a.id),
        "the deletion names the owner: {ev:?}"
    );
    wait_for(
        &mut c_events,
        "C forgot the space",
        |e| matches!(e, EngineEvent::SpaceLeft(s) if *s == ch),
    )
    .await;

    for peer in [a, b, c] {
        peer.handle.shutdown().await;
        timeout(T, peer.join).await.expect("ended").expect("clean");
    }
}

/// GUI test 2026-12-26: someone who quit the app during a call stayed "in the
/// call" in everyone's log (quitting logged no leave), so after a restart the
/// call list showed people who were long gone.
#[tokio::test]
async fn quitting_during_a_call_leaves_the_call() {
    use harmony_core_types::CallEvent;
    init_tracing();
    let a = spawn_peer("alice").await;
    let b = spawn_peer("bob").await;
    let mut b_events = b.handle.events().expect("b events");
    let ch = space();

    found_and_join(&a, &b, &mut b_events, &ch).await;
    let room = voice_channel(&a.handle, &ch).await;
    timeout(T, start_voice(&a.handle, &ch, room))
        .await
        .expect("a start")
        .expect("a start ok");
    wait_for(&mut b_events, "B sees A join the call", |e| {
        matches!(e, EngineEvent::MessageReceived(m)
            if m.content == Content::Call(CallEvent::Join(room)))
    })
    .await;

    a.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("a clean");
    wait_for(&mut b_events, "B sees A leave the call as A quits", |e| {
        matches!(e, EngineEvent::MessageReceived(m)
            if m.content == Content::Call(CallEvent::Leave(room)))
    })
    .await;

    b.handle.shutdown().await;
    timeout(T, b.join).await.expect("b ended").expect("b clean");
}

/// An invite made while another change to the space is still settling is only
/// QUEUED when its link is handed out. A joiner who pastes that link at once
/// must still be let in (and never told the invite is unknown), not refused
/// and left waiting for a retry a minute and a half later.
#[tokio::test]
async fn an_invite_made_while_another_change_settles_admits_at_once() {
    init_tracing();
    let ch = space();
    // A's commits settle for 3 s, so the first invite is still pending when
    // the second is made.
    let a = spawn_peer_cfg("alice", engine_config_settle(3_000)).await;
    let c = spawn_peer("carol").await;
    let b = spawn_peer("bob").await;
    let mut c_events = c.handle.events().expect("c events");
    let mut b_events = b.handle.events().expect("b events");
    found_and_join(&a, &c, &mut c_events, &ch).await;
    let a_addr = a.handle.local_peer_addr();

    // Two links in a row: the first one's commit is in flight, so the second
    // (the one B gets) is only queued when its link is handed out.
    timeout(
        T,
        a.handle.create_invite(ch.clone(), InviteOptions::default()),
    )
    .await
    .expect("invite timeout")
    .expect("first invite ok");
    let seed = timeout(
        T,
        a.handle.create_invite(ch.clone(), InviteOptions::default()),
    )
    .await
    .expect("invite timeout")
    .expect("invite ok");

    let ticket = JoinTicket {
        invite: Some(seed),
        name: "Bob".into(),
        note: String::new(),
        relay: None,
        topic_check: None,
        followed: false,
    };
    timeout(
        T,
        b.handle.join_space_with(ch.clone(), vec![a_addr], ticket),
    )
    .await
    .expect("join timeout")
    .expect("join ok");
    timeout(Duration::from_secs(30), async {
        loop {
            match b_events.recv().await {
                Some(ev) if is_joined(&ev, &ch) => break,
                Some(EngineEvent::JoinRefused { reason, .. }) => {
                    panic!("the inviter refused a link it just made: {reason:?}")
                }
                Some(_) => continue,
                None => panic!("stream closed"),
            }
        }
    })
    .await
    .expect("B admitted without waiting for a retry");
    shutdown_all(vec![a, b, c]).await;
}

/// The inviter quits while the invite it just handed out is still QUEUED behind
/// another commit: after the restart the invite still lands, and a joiner with
/// its link gets in (the link is not dead forever).
#[tokio::test]
async fn an_invite_queued_when_the_inviter_quits_still_works_after_a_restart() {
    init_tracing();
    let ch = space();
    let a = spawn_peer_cfg("alice", engine_config_settle(3_000)).await;
    let c = spawn_peer("carol").await;
    let b = spawn_peer("bob").await;
    let mut c_events = c.handle.events().expect("c events");
    let mut b_events = b.handle.events().expect("b events");
    found_and_join(&a, &c, &mut c_events, &ch).await;

    // The first invite's commit is in flight, so the second is only queued.
    timeout(
        T,
        a.handle.create_invite(ch.clone(), InviteOptions::default()),
    )
    .await
    .expect("invite timeout")
    .expect("first invite ok");
    let seed = timeout(
        T,
        a.handle.create_invite(ch.clone(), InviteOptions::default()),
    )
    .await
    .expect("invite timeout")
    .expect("invite ok");
    // Quit at once, before the queued edit could be committed.
    let a = restart_peer_cfg(a, engine_config_settle(3_000)).await;
    // As the app does at launch: rejoin the space's overlay.
    timeout(T, join(&a.handle, &ch, vec![c.handle.local_peer_addr()]))
        .await
        .expect("rejoin timeout")
        .expect("rejoin ok");
    let a_addr = a.handle.local_peer_addr();

    let ticket = JoinTicket {
        invite: Some(seed),
        name: "Bob".into(),
        note: String::new(),
        relay: None,
        topic_check: None,
        followed: false,
    };
    timeout(
        T,
        b.handle.join_space_with(ch.clone(), vec![a_addr], ticket),
    )
    .await
    .expect("join timeout")
    .expect("join ok");
    timeout(Duration::from_secs(40), async {
        loop {
            match b_events.recv().await {
                Some(ev) if is_joined(&ev, &ch) => break,
                Some(EngineEvent::JoinRefused { reason, .. }) => {
                    panic!("the restarted inviter lost the invite: {reason:?}")
                }
                Some(_) => continue,
                None => panic!("stream closed"),
            }
        }
    })
    .await
    .expect("B admitted after the inviter restarted");
    shutdown_all(vec![a, b, c]).await;
}

/// A picked picture with no crop (the centred square), as the app sends it.
fn raw_picture(bytes: Vec<u8>) -> RawImage {
    RawImage {
        bytes,
        mime_hint: None,
        crop: None,
    }
}

/// Link a phone to `laptop`'s account and have it join `ch` (as the app does
/// after linking). Returns the phone, its events, and the folder it lives in.
async fn link_phone(laptop: &Peer, ch: &SpaceId) -> (RunnerHandle, StateEvents, TempDir) {
    use harmony_runner::link::{open_link, NewDeviceLink};
    let phone_link = NewDeviceLink::start(NetMode::Local, "phone".into())
        .await
        .expect("start link");
    let code = phone_link.code();
    let phone_side = tokio::spawn(phone_link.connected());
    let request = timeout(T, open_link(NetMode::Local, &code))
        .await
        .expect("dial timeout")
        .expect("dial ok");
    let linking = phone_side.await.expect("join").expect("phone connected");
    let receiving = tokio::spawn(linking.receive());
    timeout(T, request.approve(&laptop.handle, Vec::new()))
        .await
        .expect("approve timeout")
        .expect("approve ok");
    let linked = receiving.await.expect("join").expect("received");
    let dir = tempfile::tempdir().expect("tempdir");
    let (keystore, state) = linked
        .finish(dir.path().join("keystore.json"), PASSWORD)
        .expect("finish keystore");
    let mut store = RedbStore::open(dir.path().join("store.redb")).expect("store");
    state.import_history(&mut store).expect("import");
    let engine = Engine::new(
        keystore,
        store,
        engine_config(),
        fresh_relay_instance().expect("rng"),
    )
    .expect("engine");
    let transport = IrohTransport::spawn(
        NetMode::Local,
        None,
        Arc::new(engine.keystore().attestation_signer().expect("signer")),
    )
    .await
    .expect("transport");
    let (phone, _phone_join) = Runner::spawn(engine, transport, runner_config());
    let mut phone_events = phone.events().expect("phone events");
    let followed = JoinTicket {
        followed: true,
        ..JoinTicket::default()
    };
    timeout(
        T,
        phone.join_space_with(ch.clone(), vec![state.bootstrap.clone()], followed),
    )
    .await
    .expect("join timeout")
    .expect("join ok");
    wait_for(&mut phone_events, "phone joined", |e| is_joined(e, ch)).await;
    (phone, phone_events, dir)
}

fn volume_entry(who: &IdentityId, permille: u16) -> harmony_core_types::PersonalEntry {
    harmony_core_types::PersonalEntry {
        key: harmony_core_types::PersonalKey::Volume(who.clone()),
        value: Some(harmony_core_types::PersonalValue::Volume(permille)),
    }
}

/// Wait up to `secs` for a settings report holding `want`.
async fn wait_setting(
    events: &mut StateEvents,
    secs: u64,
    want: &harmony_core_types::PersonalEntry,
) -> bool {
    timeout(Duration::from_secs(secs), async {
        loop {
            match events.recv().await {
                Some(EngineEvent::PersonalSettings { entries, .. }) if entries.contains(want) => {
                    return
                }
                Some(_) => continue,
                None => panic!("events closed"),
            }
        }
    })
    .await
    .is_ok()
}

/// Sync rule R17: a setting changed on one device reaches the person's other
/// device even when nothing else ever made the account's note to self (only a
/// space joined or left after linking used to start it, so a person who just
/// linked a phone had settings and read marks that never synced).
#[tokio::test]
async fn a_setting_reaches_the_linked_device_with_no_space_made_since_linking() {
    init_tracing();
    let laptop = spawn_peer("alice").await;
    let ch = space();
    timeout(T, found(&laptop.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    let (phone, mut phone_events, _dir) = link_phone(&laptop, &ch).await;
    let bob = IdentityId([0xB0; 32]);
    laptop
        .handle
        .set_personal(volume_entry(&bob, 800))
        .await
        .expect("set");
    assert!(
        wait_setting(&mut phone_events, 90, &volume_entry(&bob, 800)).await,
        "the phone never got the laptop's setting"
    );
    laptop.handle.shutdown().await;
    phone.shutdown().await;
}

/// Sync rule R17 and quitting: a setting changed right before the app quits
/// must not be undone at the next launch. A change waits up to
/// `SETTINGS_FLUSH_MS` before it is written into the note to self; quitting in
/// that wait lost it, and at the next launch the runner reported the OLDER
/// entry for that key, which the app applies over its own (newer) setting.
#[tokio::test]
async fn a_setting_changed_just_before_quitting_is_not_undone_at_the_next_launch() {
    init_tracing();
    let laptop = spawn_peer("alice").await;
    let ch = space();
    timeout(T, found(&laptop.handle, &ch))
        .await
        .expect("create timeout")
        .expect("create ok");
    let (phone, _phone_events, _dir) = link_phone(&laptop, &ch).await;
    // A space made after linking starts the note to self either way.
    timeout(T, found(&laptop.handle, &SpaceId::from_label("made later")))
        .await
        .expect("create timeout")
        .expect("create ok");
    let bob = IdentityId([0xB0; 32]);
    let mut laptop_events = laptop.handle.events().expect("laptop events");
    laptop
        .handle
        .set_personal(volume_entry(&bob, 800))
        .await
        .expect("set");
    assert!(
        wait_setting(&mut laptop_events, 90, &volume_entry(&bob, 800)).await,
        "the first setting was never written"
    );
    // Changed again, and the app quits at once.
    laptop
        .handle
        .set_personal(volume_entry(&bob, 300))
        .await
        .expect("set");
    let laptop = restart_peer(laptop).await;
    let mut laptop_events = laptop.handle.events().expect("laptop events");
    assert!(
        wait_setting(&mut laptop_events, 40, &volume_entry(&bob, 300)).await,
        "the setting made just before quitting was undone at the next launch"
    );
    laptop.handle.shutdown().await;
    phone.shutdown().await;
}

/// Two members make an invite at the same moment; one invite's commit loses
/// and goes back in the queue. If that member quits before its next tick
/// re-commits it, the invite must still land after the restart: the link
/// was already handed out. (Ticks are slow here, so a quit right after the
/// commits met usually falls in that window; with the fix the test passes
/// whichever way the timing goes.)
#[tokio::test]
async fn an_invite_whose_commit_lost_survives_a_quit_before_it_is_retried() {
    init_tracing();
    let ch = space();
    let a = spawn_peer("alice").await;
    let c = spawn_peer("carol").await;
    let b = spawn_peer("bob").await;
    let d = spawn_peer("dave").await;
    let mut c_events = c.handle.events().expect("c events");
    let mut b_events = b.handle.events().expect("b events");
    let mut d_events = d.handle.events().expect("d events");
    found_and_join(&a, &c, &mut c_events, &ch).await;

    // Own commits settle only by meeting their rival, and a requeued edit
    // is retried only at the next (slow) tick.
    let still = RunnerConfig {
        tick_interval: Duration::from_secs(5),
        ..runner_config()
    };
    let slow = engine_config_settle(3_600_000);
    let a = restart_peer_with(a, slow.clone(), still.clone()).await;
    let c = restart_peer_with(c, slow, still).await;
    let (a_addr, c_addr) = (a.handle.local_peer_addr(), c.handle.local_peer_addr());
    timeout(T, join(&a.handle, &ch, vec![c_addr.clone()]))
        .await
        .expect("rejoin timeout")
        .expect("rejoin ok");
    timeout(T, join(&c.handle, &ch, vec![a_addr.clone()]))
        .await
        .expect("rejoin timeout")
        .expect("rejoin ok");
    // The two are connected again before the invites (a post gets through).
    let mut c_events = c.handle.events().expect("c events");
    timeout(T, a.handle.send_op(ch.clone(), post("back"), None))
        .await
        .expect("send timeout")
        .expect("send ok");
    wait_for(&mut c_events, "C heard A after the restart", |e| {
        is_text(e, "back")
    })
    .await;

    let (seed_a, seed_c) = tokio::join!(
        a.handle.create_invite(ch.clone(), InviteOptions::default()),
        c.handle.create_invite(ch.clone(), InviteOptions::default()),
    );
    let (seed_a, seed_c) = (seed_a.expect("a invite"), seed_c.expect("c invite"));
    // Let the two commits meet: one wins on both sides, the other is requeued
    // (and, with no tick, not committed again).
    timeout(Duration::from_secs(60), async {
        loop {
            let ca = a.handle.space_context(ch.clone()).await.expect("a context");
            let cc = c.handle.space_context(ch.clone()).await.expect("c context");
            if ca.is_some() && ca == cc && ca.as_ref().is_some_and(|x| x.invites.len() == 1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the two invite commits met and one won");

    // Both quit and come back with ordinary timers.
    let a = restart_peer_cfg(a, engine_config_settle(500)).await;
    let c = restart_peer_cfg(c, engine_config_settle(500)).await;
    let (a_addr, c_addr) = (a.handle.local_peer_addr(), c.handle.local_peer_addr());
    timeout(T, join(&a.handle, &ch, vec![c_addr.clone()]))
        .await
        .expect("rejoin timeout")
        .expect("rejoin ok");
    timeout(T, join(&c.handle, &ch, vec![a_addr.clone()]))
        .await
        .expect("rejoin timeout")
        .expect("rejoin ok");

    for (joiner, events, seed, contact) in [
        (&b, &mut b_events, seed_a, a_addr),
        (&d, &mut d_events, seed_c, c_addr),
    ] {
        let ticket = JoinTicket {
            invite: Some(seed),
            name: "joiner".into(),
            note: String::new(),
            relay: None,
            topic_check: None,
            followed: false,
        };
        timeout(
            T,
            joiner
                .handle
                .join_space_with(ch.clone(), vec![contact], ticket),
        )
        .await
        .expect("join timeout")
        .expect("join ok");
        timeout(Duration::from_secs(120), async {
            loop {
                match events.recv().await {
                    Some(ev) if is_joined(&ev, &ch) => break,
                    Some(_) => continue,
                    None => panic!("stream closed"),
                }
            }
        })
        .await
        .expect("both invites still let their joiner in");
    }
    shutdown_all(vec![a, b, c, d]).await;
}
