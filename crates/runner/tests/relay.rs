// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! RELAY (depot) end-to-end tests (`docs/relay.md`): real runners, real iroh, real
//! redb, and ONE shared in-memory WebDAV stand-in as the space's relay. The crux:
//! two members who are never online at the same time still exchange messages.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use harmony_core_types::{
    Content, ContextEdit, DepotConfig, DepotMode, IdentityId, Post, SpaceId, MIN_DEPOT_MAX_MB,
};
use harmony_depot::{DepotBackend, MemoryBackend, NOTE_FILE};
use harmony_engine::{DepotStatus, Engine, EngineConfig, EngineEvent};
use harmony_identity::Keystore;
use harmony_runner::{
    fresh_relay_instance, DepotBackends, InviteOptions, JoinTicket, Runner, RunnerConfig,
    RunnerHandle, StateEvents,
};
use harmony_store::RedbStore;
use harmony_transport::{IrohTransport, NetMode};
use tempfile::TempDir;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const T: Duration = Duration::from_secs(30);
const PASSWORD: &str = "correct horse battery staple";

fn engine_config() -> EngineConfig {
    EngineConfig {
        settle_window_ms: 50,
        passive_settle_window_ms: 50,
        ttl_ms: 600_000,
        relay_enabled: true,
        ..EngineConfig::default()
    }
}

fn memory_backends(relay: &Arc<MemoryBackend>) -> DepotBackends {
    let relay = Arc::clone(relay);
    DepotBackends(Arc::new(move |_config: &DepotConfig| {
        Ok(Arc::clone(&relay) as Arc<dyn DepotBackend>)
    }))
}

fn runner_config_with(depot_backends: DepotBackends) -> RunnerConfig {
    RunnerConfig {
        tick_interval: Duration::from_millis(50),
        connectivity_timeout: Duration::from_secs(15),
        catch_up_attempts: 5,
        catch_up_interval: Duration::from_millis(300),
        send_ack_timeout: Duration::from_secs(2),
        presence_interval: Duration::from_secs(3600),
        command_buffer: 256,
        avatar_dir: None,
        depot_backends,
    }
}

struct Peer {
    handle: RunnerHandle,
    join: JoinHandle<()>,
    id: IdentityId,
    keystore_path: PathBuf,
    store_path: PathBuf,
    _dir: TempDir,
}

async fn spawn_peer(name: &str, relay: &Arc<MemoryBackend>) -> Peer {
    spawn_peer_with(name, memory_backends(relay)).await
}

async fn spawn_peer_with(name: &str, backends: DepotBackends) -> Peer {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore_path = dir.path().join("keystore.json");
    let store_path = dir.path().join("store.redb");
    let keystore = Keystore::create(&keystore_path, name, PASSWORD).expect("keystore");
    let id = keystore.identity();
    start_with(keystore, &store_path, backends)
        .await
        .into_peer(id, keystore_path, store_path, dir)
}

struct Started(RunnerHandle, JoinHandle<()>);

impl Started {
    fn into_peer(
        self,
        id: IdentityId,
        keystore_path: PathBuf,
        store_path: PathBuf,
        dir: TempDir,
    ) -> Peer {
        Peer {
            handle: self.0,
            join: self.1,
            id,
            keystore_path,
            store_path,
            _dir: dir,
        }
    }
}

async fn start_with(keystore: Keystore, store_path: &PathBuf, backends: DepotBackends) -> Started {
    let store = RedbStore::open(store_path).expect("store");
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
    let (handle, join) = Runner::spawn(engine, transport, runner_config_with(backends));
    Started(handle, join)
}

async fn stop(peer: &mut Option<Peer>) -> Peer {
    let peer = peer.take().expect("peer running");
    peer.handle.shutdown().await;
    timeout(T, peer.join)
        .await
        .expect("task ended")
        .expect("no panic");
    Peer {
        handle: peer.handle,
        join: tokio::spawn(async {}),
        ..peer
    }
}

async fn restart(peer: Peer, relay: &Arc<MemoryBackend>) -> Peer {
    restart_with(peer, memory_backends(relay)).await
}

async fn restart_with(peer: Peer, backends: DepotBackends) -> Peer {
    let keystore = Keystore::open(&peer.keystore_path)
        .expect("reopen keystore")
        .unlock_with_password(PASSWORD)
        .expect("unlock");
    start_with(keystore, &peer.store_path, backends)
        .await
        .into_peer(peer.id, peer.keystore_path, peer.store_path, peer._dir)
}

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
                None => panic!("event stream closed before {label}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {label}"))
}

fn is_text(ev: &EngineEvent, want: &str) -> bool {
    matches!(ev, EngineEvent::MessageReceived(m)
        if m.content.text_and_mentions().is_some_and(|(t, _)| t == want))
}

fn post(text: &str) -> Content {
    Content::Post(Post::text(text))
}

fn relay_config(mode: DepotMode) -> DepotConfig {
    DepotConfig {
        mode,
        ..DepotConfig::new("https://relay.test/harmony")
    }
}

/// A founds, B joins live, and A puts a relay on the space. Returns both peers
/// with their event streams.
async fn space_with_relay(
    relay: &Arc<MemoryBackend>,
    mode: DepotMode,
) -> (SpaceId, Peer, StateEvents, Peer, StateEvents) {
    let ch = SpaceId::from_label("relay");
    let a = spawn_peer("alice", relay).await;
    let b = spawn_peer("bob", relay).await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");

    a.handle
        .create_space_as(ch.clone(), "test")
        .await
        .expect("create");
    let seed = a
        .handle
        .create_invite(
            ch.clone(),
            InviteOptions {
                valid_for_ms: None,
                ..InviteOptions::default()
            },
        )
        .await
        .expect("invite");
    b.handle
        .join_space_with(
            ch.clone(),
            vec![a.handle.local_peer_addr()],
            JoinTicket {
                invite: Some(seed),
                name: "bob".into(),
                note: String::new(),
                relay: None,
                topic_check: None,
                followed: false,
            },
        )
        .await
        .expect("join");
    wait_for(
        &mut b_events,
        "B joined",
        |e| matches!(e, EngineEvent::SpaceJoined(c) if c == &ch),
    )
    .await;

    // The relay is tested, then saved (as the app does).
    timeout(T, a.handle.test_depot(ch.clone(), relay_config(mode)))
        .await
        .expect("test timeout")
        .expect("relay usable");
    a.handle
        .edit_space_context(ch.clone(), ContextEdit::SetDepot(Some(relay_config(mode))))
        .await
        .expect("set relay");
    for (events, who) in [(&mut a_events, "A"), (&mut b_events, "B")] {
        wait_for(events, &format!("{who} sees the relay working"), |e| {
            matches!(
                e,
                EngineEvent::DepotStatusChanged {
                    status: DepotStatus::Ok,
                    ..
                }
            )
        })
        .await;
    }
    (ch, a, a_events, b, b_events)
}

/// The headline: in Relay only mode, B is offline while A posts, then A goes
/// offline and B comes back. They are NEVER online together, yet B gets the post
/// from the relay alone; and B's reply reaches A the same way.
#[tokio::test]
async fn members_never_online_together_exchange_messages_through_the_relay() {
    let relay = Arc::new(MemoryBackend::with_real_clock());
    let (ch, a, mut a_events, b, b_events) = space_with_relay(&relay, DepotMode::DepotOnly).await;
    drop(b_events);
    let b_identity = b.id.clone();
    let mut a = Some(a);
    let mut b = Some(b);

    // B goes offline.
    let b_off = stop(&mut b).await;

    // A posts; the UPLOAD confirms it (nobody else is online).
    a.as_ref()
        .expect("a")
        .handle
        .send_op(ch.clone(), post("left at the relay"), None)
        .await
        .expect("send");
    wait_for(&mut a_events, "A's post reached the relay", |e| {
        matches!(e, EngineEvent::MessageSent { .. })
    })
    .await;
    // Only sealed files went to the relay: no plaintext anywhere.
    for path in relay.file_paths() {
        let bytes = relay.get(&path).await.expect("get").expect("present");
        if path != NOTE_FILE {
            assert!(
                !bytes
                    .windows(b"left at the relay".len())
                    .any(|w| w == b"left at the relay"),
                "plaintext in {path}"
            );
        }
    }

    // A goes offline; B comes back with nobody else online.
    let a_off = stop(&mut a).await;
    let b2 = restart(b_off, &relay).await;
    let mut b_events = b2.handle.events().expect("b2 events");
    wait_for(&mut b_events, "B got the post from the relay", |e| {
        is_text(e, "left at the relay")
    })
    .await;

    // B answers and goes offline; A comes back and reads it.
    b2.handle
        .send_op(ch.clone(), post("got it"), None)
        .await
        .expect("reply");
    wait_for(&mut b_events, "B's reply reached the relay", |e| {
        matches!(e, EngineEvent::MessageSent { .. })
    })
    .await;
    let mut b = Some(b2);
    let _ = stop(&mut b).await;
    let a2 = restart(a_off, &relay).await;
    let mut a_events = a2.handle.events().expect("a2 events");
    let ev = wait_for(&mut a_events, "A got the reply", |e| is_text(e, "got it")).await;
    if let EngineEvent::MessageReceived(m) = ev {
        assert_eq!(m.author, b_identity);
    }
    a2.handle.shutdown().await;
    timeout(T, a2.join).await.expect("a2 ended").expect("clean");
}

/// A relay whose listings stall once a message file has been uploaded (a slow
/// server): the upload itself has landed, so the send must be confirmed anyway.
struct StallsAfterUpload {
    inner: Arc<MemoryBackend>,
    armed: std::sync::atomic::AtomicBool,
    stalled: std::sync::atomic::AtomicBool,
}

impl DepotBackend for StallsAfterUpload {
    fn list<'a>(
        &'a self,
        dir: &'a str,
    ) -> harmony_depot::backend::BoxFuture<
        'a,
        Result<harmony_depot::DirListing, harmony_depot::BackendError>,
    > {
        Box::pin(async move {
            if self.stalled.load(std::sync::atomic::Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            self.inner.list(dir).await
        })
    }
    fn get<'a>(
        &'a self,
        path: &'a str,
    ) -> harmony_depot::backend::BoxFuture<'a, Result<Option<Vec<u8>>, harmony_depot::BackendError>>
    {
        self.inner.get(path)
    }
    fn put<'a>(
        &'a self,
        path: &'a str,
        bytes: Vec<u8>,
    ) -> harmony_depot::backend::BoxFuture<'a, Result<(), harmony_depot::BackendError>> {
        Box::pin(async move {
            let result = self.inner.put(path, bytes).await;
            if self.armed.load(std::sync::atomic::Ordering::SeqCst) && path.contains("/w/") {
                self.stalled
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            result
        })
    }
    fn mkcol<'a>(
        &'a self,
        dir: &'a str,
    ) -> harmony_depot::backend::BoxFuture<'a, Result<(), harmony_depot::BackendError>> {
        self.inner.mkcol(dir)
    }
    fn delete<'a>(
        &'a self,
        path: &'a str,
    ) -> harmony_depot::backend::BoxFuture<'a, Result<(), harmony_depot::BackendError>> {
        self.inner.delete(path)
    }
}

/// Alone in a space with a relay, a post is confirmed the moment its file lands
/// on the relay, not when the rest of that exchange (listing, fetching, the ack)
/// finishes: on a slow server that rest took long enough that the post read
/// "Waiting for a peer" well after it had been delivered.
#[tokio::test]
async fn a_lone_members_post_is_sent_once_its_upload_lands() {
    let memory = Arc::new(MemoryBackend::with_real_clock());
    let relay = Arc::new(StallsAfterUpload {
        inner: Arc::clone(&memory),
        armed: false.into(),
        stalled: false.into(),
    });
    let backends = {
        let relay = Arc::clone(&relay);
        DepotBackends(Arc::new(move |_config: &DepotConfig| {
            Ok(Arc::clone(&relay) as Arc<dyn DepotBackend>)
        }))
    };
    let ch = SpaceId::from_label("alone");
    let a = spawn_peer_with("alice", backends).await;
    let mut events = a.handle.events().expect("events");
    a.handle
        .create_space_as(ch.clone(), "solo")
        .await
        .expect("create");
    let config = relay_config(DepotMode::DepotAndPeers);
    timeout(T, a.handle.test_depot(ch.clone(), config.clone()))
        .await
        .expect("test timeout")
        .expect("relay usable");
    a.handle
        .edit_space_context(ch.clone(), ContextEdit::SetDepot(Some(config)))
        .await
        .expect("set relay");
    wait_for(&mut events, "the relay works", |e| {
        matches!(
            e,
            EngineEvent::DepotStatusChanged {
                status: DepotStatus::Ok,
                ..
            }
        )
    })
    .await;

    // From the next message file on, every listing hangs.
    relay.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    a.handle
        .send_op(ch.clone(), post("a note to self"), None)
        .await
        .expect("send");
    wait_for(
        &mut events,
        "the post is confirmed by its upload",
        |e| matches!(e, EngineEvent::MessageSent { space, .. } if space == &ch),
    )
    .await;
    assert!(
        relay.stalled.load(std::sync::atomic::Ordering::SeqCst),
        "the post went to the relay"
    );
    a.handle.shutdown().await;
}

/// A relay folder that holds someone else's files is never written to: the test
/// refuses it, and so does a link started from a context that names it anyway.
#[tokio::test]
async fn a_folder_with_other_files_is_refused() {
    let relay = Arc::new(MemoryBackend::with_real_clock());
    relay.plant("FreeTube/playlists.db", b"private");
    let ch = SpaceId::from_label("refused");
    let a = spawn_peer("alice", &relay).await;
    let mut a_events = a.handle.events().expect("events");
    a.handle
        .create_space_as(ch.clone(), "test")
        .await
        .expect("create");
    let err = a
        .handle
        .test_depot(ch.clone(), relay_config(DepotMode::DepotAndPeers))
        .await
        .expect_err("refused");
    assert!(err.to_string().contains("FreeTube"), "{err}");

    a.handle
        .edit_space_context(
            ch.clone(),
            ContextEdit::SetDepot(Some(relay_config(DepotMode::DepotAndPeers))),
        )
        .await
        .expect("saved anyway");
    wait_for(&mut a_events, "the link refuses the folder", |e| {
        matches!(e, EngineEvent::DepotStatusChanged { status: DepotStatus::Failing { error }, .. }
            if error.contains("other files"))
    })
    .await;
    assert_eq!(
        relay.file_paths(),
        vec!["FreeTube/playlists.db".to_string()]
    );
    // And a Nextcloud ACCOUNT address is refused outright.
    let err = a
        .handle
        .test_depot(
            ch.clone(),
            DepotConfig::new("https://cloud.example.com/remote.php/dav/files/alex/harmony"),
        )
        .await
        .expect_err("account url");
    assert!(err.to_string().contains("ACCOUNT"), "{err}");
    a.handle.shutdown().await;
    timeout(T, a.join).await.expect("ended").expect("clean");
}

/// With peers too, a relay that goes down costs nothing: messages still flow over
/// gossip, and the relay catches up once it is back.
#[tokio::test]
async fn with_peers_a_relay_outage_falls_back_to_gossip() {
    let relay = Arc::new(MemoryBackend::with_real_clock());
    let (ch, a, mut a_events, b, mut b_events) =
        space_with_relay(&relay, DepotMode::DepotAndPeers).await;
    relay.set_down(true);
    a.handle
        .send_op(ch.clone(), post("over gossip"), None)
        .await
        .expect("send");
    wait_for(&mut b_events, "B got it over gossip", |e| {
        is_text(e, "over gossip")
    })
    .await;
    wait_for(&mut a_events, "A sees the relay failing", |e| {
        matches!(
            e,
            EngineEvent::DepotStatusChanged {
                status: DepotStatus::Failing { .. },
                ..
            }
        )
    })
    .await;
    relay.set_down(false);
    wait_for(
        &mut a_events,
        "the queued upload lands once the relay is back",
        |e| matches!(e, EngineEvent::MessageSent { .. }),
    )
    .await;
    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("clean");
    timeout(T, b.join).await.expect("b ended").expect("clean");
}

/// A COMMIT travels through the relay too: while B is offline A renames the space
/// (a commit) and posts at the new epoch; with A offline, B applies the commit
/// from the relay (once its competitors' window has closed by the relay's clock)
/// and then decrypts the post.
#[tokio::test]
async fn a_commit_and_the_posts_after_it_arrive_in_order_through_the_relay() {
    // The relay's clock is the real one: A's rename is final once the folder's
    // commit window has closed on it (docs/sync-model.md D2), and has closed
    // long before B comes back.
    let relay = Arc::new(MemoryBackend::with_real_clock());
    let (ch, a, mut a_events, b, b_events) = space_with_relay(&relay, DepotMode::DepotOnly).await;
    drop(b_events);
    let mut a = Some(a);
    let mut b = Some(b);
    let b_off = stop(&mut b).await;

    let handle = &a.as_ref().expect("a").handle;
    let mut meta = handle
        .space_context(ch.clone())
        .await
        .expect("context")
        .expect("some")
        .meta;
    meta.name = "renamed".into();
    handle
        .edit_space_context(ch.clone(), ContextEdit::SetMeta(meta))
        .await
        .expect("rename");
    wait_for(&mut a_events, "A's rename committed", |e| {
        matches!(e, EngineEvent::SpaceContextChanged { context, .. } if context.meta.name == "renamed")
    })
    .await;
    handle
        .send_op(ch.clone(), post("after the rename"), None)
        .await
        .expect("send");
    wait_for(&mut a_events, "A's post reached the relay", |e| {
        matches!(e, EngineEvent::MessageSent { .. })
    })
    .await;
    let _ = stop(&mut a).await;

    // B comes back alone.
    let b2 = restart(b_off, &relay).await;
    let mut b_events = b2.handle.events().expect("b2 events");
    wait_for(&mut b_events, "B applied the rename from the relay", |e| {
        matches!(e, EngineEvent::SpaceContextChanged { context, .. } if context.meta.name == "renamed")
    })
    .await;
    wait_for(
        &mut b_events,
        "B decrypted the post at the new epoch",
        |e| is_text(e, "after the rename"),
    )
    .await;
    b2.handle.shutdown().await;
    timeout(T, b2.join).await.expect("b2 ended").expect("clean");
}

/// A folder pushed past its size cap (here a hostile 20 MB file in a run folder
/// of the space) stops uploads; that prunes at once, deleting what no Harmony
/// client writes, and the message then lands and is read.
#[tokio::test]
async fn a_full_relay_refuses_uploads_until_pruning_makes_room() {
    let relay = Arc::new(MemoryBackend::with_real_clock());
    let (ch, a, _a_events, b, mut b_events) = space_with_relay(&relay, DepotMode::DepotOnly).await;
    // A tighter cap than the default.
    a.handle
        .edit_space_context(
            ch.clone(),
            ContextEdit::SetDepot(Some(DepotConfig {
                max_mb: MIN_DEPOT_MAX_MB,
                ..relay_config(DepotMode::DepotOnly)
            })),
        )
        .await
        .expect("cap");
    a.handle
        .send_op(ch.clone(), post("first"), None)
        .await
        .expect("send");
    wait_for(&mut b_events, "B got the first post", |e| {
        is_text(e, "first")
    })
    .await;
    let writers = relay
        .file_paths()
        .into_iter()
        .find_map(|p| p.find("/w/").map(|i| p[..i + 3].to_string()))
        .expect("a run folder");
    let junk = format!("{writers}{}/0000000000000001.hd", "ab".repeat(16));
    relay.plant(&junk, &vec![0u8; 20 * 1024 * 1024]);
    // Let A list the folder (a poll every 5 s in Relay only mode).
    tokio::time::sleep(std::time::Duration::from_secs(11)).await;

    a.handle
        .send_op(ch.clone(), post("second"), None)
        .await
        .expect("send");
    // The upload is refused at the cap, which prunes at once (the first regular
    // prune is minutes away), and the retry in the same exchange lands.
    wait_for(&mut b_events, "B gets it once the relay has room", |e| {
        is_text(e, "second")
    })
    .await;
    assert!(
        !relay.file_paths().contains(&junk),
        "the oversized file was pruned"
    );
    a.handle.shutdown().await;
    b.handle.shutdown().await;
    timeout(T, a.join).await.expect("a ended").expect("clean");
    timeout(T, b.join).await.expect("b ended").expect("clean");
}

/// The join folders' files of one kind in the relay (`<join tag>/<kind>/<id>.hd`;
/// a space folder's frame files sit one level deeper, `<space>/w/<run>/<seq>.hd`).
fn join_files(relay: &MemoryBackend, kind: &str) -> Vec<String> {
    relay
        .file_paths()
        .into_iter()
        .filter(|p| {
            let parts: Vec<&str> = p.split('/').collect();
            parts.len() == 3 && parts[1] == kind
        })
        .collect()
}

fn join_requests(relay: &MemoryBackend) -> Vec<String> {
    join_files(relay, "r")
}

async fn wait_until(label: &str, mut done: impl FnMut() -> bool) {
    timeout(T, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {label}"));
}

/// The headline of relay joins (docs/relay.md §8): C holds an invite that carries
/// the relay link, and NOBODY is online when C asks. C's request waits in the
/// relay; A comes online later (C is gone by then) and admits C there; A leaves
/// again and C comes back to find its Welcome. C and A are never online together,
/// yet C joins, with the space's history, and can post.
#[tokio::test]
async fn a_newcomer_joins_through_the_relay_while_nobody_is_online() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let relay = Arc::new(MemoryBackend::with_real_clock());
    let (ch, a, mut a_events, b, b_events) =
        space_with_relay(&relay, DepotMode::DepotAndPeers).await;
    drop(b_events);
    a.handle
        .send_op(ch.clone(), post("before you came"), None)
        .await
        .expect("post");
    let seed = a
        .handle
        .create_invite(
            ch.clone(),
            InviteOptions {
                valid_for_ms: None,
                ..InviteOptions::default()
            },
        )
        .await
        .expect("invite");
    wait_for(&mut a_events, "the invite landed", |e| {
        // B's invite is the first.
        matches!(e, EngineEvent::SpaceContextChanged { space, context }
            if space == &ch && context.invites.len() == 2)
    })
    .await;
    let topic_check = a
        .handle
        .invite_check(ch.clone())
        .await
        .expect("invite check")
        .expect("A holds the topic key");
    let a_addr = a.handle.local_peer_addr();
    let mut a = Some(a);
    let mut b = Some(b);
    let a_off = stop(&mut a).await;
    let _b_off = stop(&mut b).await;

    // C asks while nobody is online: its request waits in the relay.
    let c = spawn_peer("carol", &relay).await;
    let c_id = c.id.clone();
    c.handle
        .join_space_with(
            ch.clone(),
            vec![a_addr],
            JoinTicket {
                invite: Some(seed),
                name: "carol".into(),
                note: "from the relay".into(),
                relay: Some(relay_config(DepotMode::DepotAndPeers).access()),
                topic_check: Some(topic_check),
                followed: false,
            },
        )
        .await
        .expect("join");
    wait_until("C's request in the relay", || {
        !join_requests(&relay).is_empty()
    })
    .await;
    // The request is sealed: neither the name nor the note is readable.
    for path in join_requests(&relay) {
        let bytes = relay.get(&path).await.expect("get").expect("present");
        assert!(!bytes.windows(14).any(|w| w == b"from the relay"));
    }
    let mut c = Some(c);
    let c_off = stop(&mut c).await;

    // A comes back alone and admits C from the relay.
    let a2 = restart(a_off, &relay).await;
    wait_until("A's welcome in the relay", || {
        !join_files(&relay, "w").is_empty()
    })
    .await;
    let mut a = Some(a2);
    let _a_off = stop(&mut a).await;

    // C comes back alone, finds its Welcome and joins.
    let c2 = restart(c_off, &relay).await;
    let mut c_events = c2.handle.events().expect("c events");
    wait_for(
        &mut c_events,
        "C joined through the relay",
        |e| matches!(e, EngineEvent::SpaceJoined(s) if s == &ch),
    )
    .await;
    let history = c2.handle.history(ch.clone()).await.expect("history");
    assert!(
        history.iter().any(|m| m
            .content
            .text_and_mentions()
            .is_some_and(|(t, _)| t == "before you came")),
        "the shared history came with the welcome"
    );
    // C's request is gone from the relay once it is in.
    wait_until("C's request withdrawn", || join_requests(&relay).is_empty()).await;
    c2.handle
        .send_op(ch.clone(), post("hello from carol"), None)
        .await
        .expect("C can post");
    wait_for(&mut c_events, "C's post reached the relay", |e| {
        matches!(e, EngineEvent::MessageSent { .. })
    })
    .await;
    assert!(c2
        .handle
        .members(ch.clone())
        .await
        .expect("members")
        .contains(&c_id));
    c2.handle.shutdown().await;
    timeout(T, c2.join).await.expect("c2 ended").expect("clean");
}

async fn wait_long(rx: &mut StateEvents, label: &str, pred: impl Fn(&EngineEvent) -> bool) {
    timeout(Duration::from_secs(120), async {
        loop {
            match rx.recv().await {
                Some(ev) if pred(&ev) => return,
                Some(_) => continue,
                None => panic!("event stream closed before {label}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {label}"));
}

/// An invite that needs approval, used through the relay while TWO members scan
/// it: the request shows as waiting for approval, a member approves, and exactly
/// one of the two admits (the claim), with C never reachable directly (its only
/// contact is gone).
#[tokio::test]
async fn an_approval_invite_through_the_relay_with_two_members_scanning() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let relay = Arc::new(MemoryBackend::with_real_clock());
    // The relay's clock runs (commits read from it apply once its commit window
    // has passed by the SERVER's clock).
    let clock = {
        let relay = Arc::clone(&relay);
        tokio::spawn(async move {
            let start = std::time::Instant::now();
            loop {
                let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                relay.set_now(1_000_000 + elapsed);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
    };
    let (ch, a, mut a_events, b, b_events) = space_with_relay(&relay, DepotMode::DepotOnly).await;
    let seed = a
        .handle
        .create_invite(
            ch.clone(),
            InviteOptions {
                valid_for_ms: None,
                approval: true,
                ..InviteOptions::default()
            },
        )
        .await
        .expect("invite");
    wait_for(&mut a_events, "the invite landed", |e| {
        matches!(e, EngineEvent::SpaceContextChanged { space, context }
            if space == &ch && context.invites.len() == 2)
    })
    .await;
    let topic_check = a
        .handle
        .invite_check(ch.clone())
        .await
        .expect("invite check")
        .expect("A holds the topic key");
    // C's only listed contact is gone, so only the relay can carry its request.
    let gone = spawn_peer("dave", &relay).await;
    let gone_addr = gone.handle.local_peer_addr();
    let mut gone = Some(gone);
    let _ = stop(&mut gone).await;

    let c = spawn_peer("carol", &relay).await;
    let mut c_events = c.handle.events().expect("c events");
    c.handle
        .join_space_with(
            ch.clone(),
            vec![gone_addr],
            JoinTicket {
                invite: Some(seed),
                name: "carol".into(),
                note: "let me in".into(),
                relay: Some(relay_config(DepotMode::DepotOnly).access()),
                topic_check: Some(topic_check),
                followed: false,
            },
        )
        .await
        .expect("join");
    wait_long(
        &mut c_events,
        "C told it waits for approval",
        |e| matches!(e, EngineEvent::JoinAwaitingApproval { space } if space == &ch),
    )
    .await;
    // A member logged the request for the others to see.
    let requested = |e: &EngineEvent| matches!(e, EngineEvent::MessageReceived(m) if matches!(m.content, Content::Admission(_)));
    wait_long(&mut a_events, "a request logged", requested).await;
    a.handle
        .edit_space_context(ch.clone(), ContextEdit::Approve(c.id.clone()))
        .await
        .expect("approve");
    wait_long(
        &mut c_events,
        "C joined after approval",
        |e| matches!(e, EngineEvent::SpaceJoined(s) if s == &ch),
    )
    .await;
    // Both members agree C is in (one add, applied by both).
    drop(b_events);
    for (peer, who) in [(&a, "A"), (&b, "B")] {
        timeout(Duration::from_secs(60), async {
            loop {
                let members = peer.handle.members(ch.clone()).await.expect("members");
                if members.contains(&c.id) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{who} never saw C as a member"));
    }
    // Exactly one Welcome was written.
    assert_eq!(join_files(&relay, "w").len(), 0, "C withdrew it once in");
    for peer in [a, b, c] {
        peer.handle.shutdown().await;
        timeout(T, peer.join).await.expect("ended").expect("clean");
    }
    clock.abort();
}

/// The relay-join headline against a REAL WebDAV server (ignored by default; CI has
/// none). Run with a dedicated, empty folder:
///
/// ```text
/// HARMONY_TEST_WEBDAV_URL=http://127.0.0.1:8899/relay/ HARMONY_TEST_WEBDAV_USER=anonymous \
/// HARMONY_TEST_WEBDAV_PASSWORD=... cargo test -p harmony-runner --test relay -- --ignored real_webdav
/// ```
///
/// A founds a space with that relay, B joins live; then everyone goes offline. C
/// asks to join through the relay, goes offline; A comes back alone and admits C;
/// A goes offline; C comes back alone and joins; C posts; B comes back alone and
/// reads it. Nobody but A and B in the first step is ever online together.
#[tokio::test]
#[ignore = "needs a real WebDAV server: set HARMONY_TEST_WEBDAV_URL"]
async fn real_webdav_a_newcomer_joins_while_nobody_is_online() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let url = std::env::var("HARMONY_TEST_WEBDAV_URL").expect("HARMONY_TEST_WEBDAV_URL");
    let config = DepotConfig {
        username: std::env::var("HARMONY_TEST_WEBDAV_USER").unwrap_or_default(),
        password: std::env::var("HARMONY_TEST_WEBDAV_PASSWORD").unwrap_or_default(),
        mode: DepotMode::DepotOnly,
        ..DepotConfig::new(url)
    };
    let backends = DepotBackends::default();
    let a = spawn_peer_with("alice", backends.clone()).await;
    let b = spawn_peer_with("bob", backends.clone()).await;
    let mut a_events = a.handle.events().expect("a events");
    let mut b_events = b.handle.events().expect("b events");
    let ch = a.handle.create_space("real relay").await.expect("create");
    let seed = a
        .handle
        .create_invite(
            ch.clone(),
            InviteOptions {
                valid_for_ms: None,
                ..InviteOptions::default()
            },
        )
        .await
        .expect("invite");
    b.handle
        .join_space_with(
            ch.clone(),
            vec![a.handle.local_peer_addr()],
            JoinTicket {
                invite: Some(seed),
                name: "bob".into(),
                note: String::new(),
                relay: None,
                topic_check: None,
                followed: false,
            },
        )
        .await
        .expect("join");
    wait_for(
        &mut b_events,
        "B joined",
        |e| matches!(e, EngineEvent::SpaceJoined(c) if c == &ch),
    )
    .await;
    timeout(T, a.handle.test_depot(ch.clone(), config.clone()))
        .await
        .expect("test timeout")
        .expect("relay usable");
    a.handle
        .edit_space_context(ch.clone(), ContextEdit::SetDepot(Some(config.clone())))
        .await
        .expect("set relay");
    for (events, who) in [(&mut a_events, "A"), (&mut b_events, "B")] {
        wait_for(events, &format!("{who} sees the relay working"), |e| {
            matches!(
                e,
                EngineEvent::DepotStatusChanged {
                    status: DepotStatus::Ok,
                    ..
                }
            )
        })
        .await;
    }
    a.handle
        .send_op(ch.clone(), post("before carol"), None)
        .await
        .expect("post");
    wait_for(&mut a_events, "A's post reached the relay", |e| {
        matches!(e, EngineEvent::MessageSent { .. })
    })
    .await;
    let seed = a
        .handle
        .create_invite(
            ch.clone(),
            InviteOptions {
                valid_for_ms: None,
                ..InviteOptions::default()
            },
        )
        .await
        .expect("invite");
    wait_for(&mut a_events, "the invite landed", |e| {
        matches!(e, EngineEvent::SpaceContextChanged { space, context }
            if space == &ch && context.invites.len() == 2)
    })
    .await;
    // Let B read the invite commit from the relay before everyone leaves.
    tokio::time::sleep(Duration::from_secs(25)).await;
    let topic_check = a
        .handle
        .invite_check(ch.clone())
        .await
        .expect("invite check")
        .expect("A holds the topic key");
    let a_addr = a.handle.local_peer_addr();
    drop(a_events);
    drop(b_events);
    let mut a = Some(a);
    let mut b = Some(b);
    let a_off = stop(&mut a).await;
    let b_off = stop(&mut b).await;

    let c = spawn_peer_with("carol", backends.clone()).await;
    c.handle
        .join_space_with(
            ch.clone(),
            vec![a_addr],
            JoinTicket {
                invite: Some(seed),
                name: "carol".into(),
                note: "via the real relay".into(),
                relay: Some(config.access()),
                topic_check: Some(topic_check),
                followed: false,
            },
        )
        .await
        .expect("join");
    tokio::time::sleep(Duration::from_secs(5)).await;
    let mut c = Some(c);
    let c_off = stop(&mut c).await;

    // A comes back alone, admits C, and goes again once the Welcome is out.
    let a2 = restart_with(a_off, backends.clone()).await;
    let a2_id = a2.id.clone();
    let mut members_seen = false;
    for _ in 0..120 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if a2.handle.members(ch.clone()).await.expect("members").len() >= 3 {
            members_seen = true;
            break;
        }
    }
    assert!(members_seen, "A admitted C from the relay");
    tokio::time::sleep(Duration::from_secs(5)).await;
    let mut a = Some(a2);
    let _ = stop(&mut a).await;

    // C comes back alone and joins from the relay.
    let c2 = restart_with(c_off, backends.clone()).await;
    let mut c_events = c2.handle.events().expect("c events");
    wait_for(
        &mut c_events,
        "C joined through the relay",
        |e| matches!(e, EngineEvent::SpaceJoined(s) if s == &ch),
    )
    .await;
    let history = c2.handle.history(ch.clone()).await.expect("history");
    assert!(history.iter().any(|m| m
        .content
        .text_and_mentions()
        .is_some_and(|(t, _)| t == "before carol")));
    assert!(c2
        .handle
        .members(ch.clone())
        .await
        .expect("members")
        .contains(&a2_id));
    c2.handle
        .send_op(ch.clone(), post("carol was here"), None)
        .await
        .expect("post");
    wait_for(&mut c_events, "C's post reached the relay", |e| {
        matches!(e, EngineEvent::MessageSent { .. })
    })
    .await;
    let mut c = Some(c2);
    let _ = stop(&mut c).await;

    // B comes back alone and reads C's post from the relay.
    let b2 = restart_with(b_off, backends).await;
    let mut b_events = b2.handle.events().expect("b events");
    timeout(Duration::from_secs(90), async {
        loop {
            match b_events.recv().await {
                Some(e) if is_text(&e, "carol was here") => break,
                Some(_) => continue,
                None => panic!("closed"),
            }
        }
    })
    .await
    .expect("B read C's post");
    b2.handle.shutdown().await;
    timeout(T, b2.join).await.expect("b2 ended").expect("clean");
}

/// A file of a few chunks whose bytes are not all alike.
fn test_file(seed: u8) -> Vec<u8> {
    (0..harmony_depot::MEDIA_CHUNK_BYTES + 4097)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// The relay's buffered-file paths (`<space>/m/…`).
fn media_files(relay: &MemoryBackend) -> Vec<String> {
    relay
        .file_paths()
        .into_iter()
        .filter(|p| p.split('/').nth(1) == Some("m"))
        .collect()
}

/// A sends a file while B is offline, then goes offline itself. B comes back
/// with nobody online and still gets the FILE, not just the post: from the
/// relay's file buffer, checked against the post's hash. Nothing in the buffer
/// is readable without the space's key.
#[tokio::test]
async fn an_offline_member_gets_a_file_from_the_relay() {
    let relay = Arc::new(MemoryBackend::with_real_clock());
    let (ch, a, mut a_events, b, b_events) = space_with_relay(&relay, DepotMode::DepotOnly).await;
    drop(b_events);
    let mut a = Some(a);
    let mut b = Some(b);
    let b_off = stop(&mut b).await;

    let bytes = test_file(7);
    let hash = *blake3::hash(&bytes).as_bytes();
    a.as_ref()
        .expect("a")
        .handle
        .send_file(
            ch.clone(),
            harmony_core_types::ChannelId::GENERAL,
            harmony_runner::RawFile {
                bytes: bytes.clone(),
                name: "photo.png".into(),
            },
            None,
        )
        .await
        .expect("send file");
    wait_for(&mut a_events, "A's post reached the relay", |e| {
        matches!(e, EngineEvent::MessageSent { .. })
    })
    .await;
    // Two chunks and the manifest.
    wait_until("the file is in the relay's buffer", || {
        media_files(&relay).len() == 3
    })
    .await;
    for path in media_files(&relay) {
        let stored = relay.get(&path).await.expect("get").expect("present");
        assert!(
            !stored.windows(64).any(|w| w == &bytes[..64]),
            "plaintext in {path}"
        );
    }

    // A goes offline; B comes back alone and gets the file.
    let _a_off = stop(&mut a).await;
    let b2 = restart(b_off, &relay).await;
    let mut b_events = b2.handle.events().expect("b2 events");
    wait_for(
        &mut b_events,
        "B got the file from the relay",
        |e| matches!(e, EngineEvent::FileAvailable { hash: h } if h == &hash),
    )
    .await;
    let back = b2
        .handle
        .read_blob_range(hash, 0, bytes.len() as u64)
        .await
        .expect("read")
        .expect("held");
    assert_eq!(back, bytes);
    b2.handle.shutdown().await;
    timeout(T, b2.join).await.expect("b2 ended").expect("clean");
}

/// Someone with the share link (a former member, say) damages a buffered file.
/// B never keeps the bad bytes: the download fails its check, the damaged file
/// is deleted from the relay, and the post itself still arrives.
#[tokio::test]
async fn a_damaged_buffered_file_is_refused_and_deleted() {
    let relay = Arc::new(MemoryBackend::with_real_clock());
    let (ch, a, mut a_events, b, b_events) = space_with_relay(&relay, DepotMode::DepotOnly).await;
    drop(b_events);
    let mut a = Some(a);
    let mut b = Some(b);
    let b_off = stop(&mut b).await;

    let bytes = test_file(9);
    let hash = *blake3::hash(&bytes).as_bytes();
    a.as_ref()
        .expect("a")
        .handle
        .send_file(
            ch.clone(),
            harmony_core_types::ChannelId::GENERAL,
            harmony_runner::RawFile {
                bytes,
                name: "clip.mp4".into(),
            },
            None,
        )
        .await
        .expect("send file");
    wait_for(&mut a_events, "A's post reached the relay", |e| {
        matches!(e, EngineEvent::MessageSent { .. })
    })
    .await;
    wait_until("the file is in the relay's buffer", || {
        media_files(&relay).len() == 3
    })
    .await;
    let _a_off = stop(&mut a).await;
    // Flip a byte in the second chunk.
    let chunk = media_files(&relay)
        .into_iter()
        .find(|p| p.ends_with("-00000001.hd"))
        .expect("second chunk");
    let mut damaged = relay.get(&chunk).await.expect("get").expect("present");
    if let Some(byte) = damaged.get_mut(100) {
        *byte ^= 0xff;
    }
    relay.plant(&chunk, &damaged);

    let b2 = restart(b_off, &relay).await;
    let mut b_events = b2.handle.events().expect("b2 events");
    wait_for(
        &mut b_events,
        "B got the post",
        |e| matches!(e, EngineEvent::MessageReceived(m) if !m.content.file_refs().is_empty()),
    )
    .await;
    wait_until("the damaged file is deleted", || {
        media_files(&relay).is_empty()
    })
    .await;
    assert!(!b2.handle.has_file(hash).await.expect("has_file"));
    b2.handle.shutdown().await;
    timeout(T, b2.join).await.expect("b2 ended").expect("clean");
}

/// Direct messages through a shared space's relay (docs/direct-messages.md):
/// A and B talk in a conversation, then are never online together. B still
/// gets A's message AND file, from the relay alone; the conversation's files
/// sit under its own key, so other members holding the link cannot read them.
#[tokio::test]
async fn a_direct_conversation_uses_the_shared_relay_while_nobody_is_online() {
    use harmony_runner::DirectStatus;
    let relay = Arc::new(MemoryBackend::with_real_clock());
    let (_ch, a, mut a_events, b, mut b_events) =
        space_with_relay(&relay, DepotMode::DepotOnly).await;
    let dm = a.handle.start_direct(b.id.clone()).await.expect("start");
    wait_for(&mut b_events, "B got the request", |e| {
        matches!(e, EngineEvent::DirectChanged(s)
            if s.conversation == dm && matches!(s.status, DirectStatus::RequestReceived { .. }))
    })
    .await;
    b.handle.accept_direct(dm.clone()).await.expect("accept");
    wait_for(&mut a_events, "A's conversation is active", |e| {
        matches!(e, EngineEvent::DirectChanged(s)
            if s.conversation == dm && s.status == DirectStatus::Active)
    })
    .await;
    drop(b_events);
    let mut a = Some(a);
    let mut b = Some(b);
    let b_off = stop(&mut b).await;

    let handle = &a.as_ref().expect("a").handle;
    handle
        .send_op(dm.clone(), post("for your eyes only"), None)
        .await
        .expect("send");
    let bytes = test_file(9);
    let hash = *blake3::hash(&bytes).as_bytes();
    handle
        .send_file(
            dm.clone(),
            harmony_core_types::ChannelId::GENERAL,
            harmony_runner::RawFile {
                bytes: bytes.clone(),
                name: "photo.png".into(),
            },
            None,
        )
        .await
        .expect("send file");
    // The conversation's own folder (not the space's) gets the file.
    wait_until("the file is in the relay", || {
        media_files(&relay).len() == 3
    })
    .await;
    let space_dirs: std::collections::BTreeSet<String> = relay
        .file_paths()
        .into_iter()
        .filter_map(|p| p.split('/').next().map(str::to_owned))
        .filter(|d| d != NOTE_FILE)
        .collect();
    assert_eq!(
        space_dirs.len(),
        2,
        "the space's folder and the conversation's"
    );
    // No writer run appears in both folders, so a lister cannot tie the
    // conversation's folder to a member of the space (security review of PR 64).
    let runs_in = |dir: &String| -> std::collections::BTreeSet<String> {
        relay
            .file_paths()
            .into_iter()
            .filter_map(|p| {
                let parts: Vec<&str> = p.split('/').collect();
                (parts.first() == Some(&dir.as_str()) && parts.get(1) == Some(&"w"))
                    .then(|| parts.get(2).map(|r| (*r).to_owned()))
                    .flatten()
            })
            .collect()
    };
    let dirs: Vec<&String> = space_dirs.iter().collect();
    let (first, second) = (runs_in(dirs[0]), runs_in(dirs[1]));
    assert!(
        !first.is_empty() && !second.is_empty(),
        "both folders have writers"
    );
    assert!(
        first.is_disjoint(&second),
        "a writer run shared between folders"
    );
    for path in relay.file_paths() {
        let stored = relay.get(&path).await.expect("get").expect("present");
        assert!(
            !stored
                .windows(b"for your eyes only".len())
                .any(|w| w == b"for your eyes only"),
            "plaintext in {path}"
        );
        assert!(
            !stored.windows(64).any(|w| w == &bytes[..64]),
            "plaintext in {path}"
        );
    }
    // Let the post's upload land before A leaves.
    wait_for(
        &mut a_events,
        "A's file post reached the relay",
        |e| matches!(e, EngineEvent::MessageSent { space, .. } if space == &dm),
    )
    .await;

    let _a_off = stop(&mut a).await;
    let b2 = restart(b_off, &relay).await;
    let mut b_events = b2.handle.events().expect("b2 events");
    wait_for(&mut b_events, "B got the message from the relay", |e| {
        is_text(e, "for your eyes only")
    })
    .await;
    wait_for(
        &mut b_events,
        "B got the file from the relay",
        |e| matches!(e, EngineEvent::FileAvailable { hash: h } if h == &hash),
    )
    .await;
    let back = b2
        .handle
        .read_blob_range(hash, 0, bytes.len() as u64)
        .await
        .expect("read")
        .expect("held");
    assert_eq!(back, bytes);
    b2.handle.shutdown().await;
    timeout(T, b2.join).await.expect("b2 ended").expect("clean");
}

/// A request sent while nobody else is online counts as sent once it is in the
/// shared space's relay folder, and the request's first message stays "sent"
/// after the conversation starts (GUI run of PR 65).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_through_the_relay_is_reported_sent() {
    use harmony_runner::DirectStatus;
    let relay = Arc::new(MemoryBackend::with_real_clock());
    let (_ch, a, mut a_events, b, _b_events) = space_with_relay(&relay, DepotMode::DepotOnly).await;
    let mut b = Some(b);
    let b_off = stop(&mut b).await;

    let dm = a
        .handle
        .start_direct(b_off.id.clone())
        .await
        .expect("start");
    a.handle
        .send_op(dm.clone(), post("are you there?"), None)
        .await
        .expect("send");
    wait_for(
        &mut a_events,
        "the request's message is sent",
        |e| match e {
            EngineEvent::MessageSent { space, .. } => space == &dm,
            EngineEvent::MessageSendFailed { space, reason, .. } if space == &dm => {
                panic!("reported failed: {reason}")
            }
            _ => false,
        },
    )
    .await;

    let b2 = restart(b_off, &relay).await;
    let mut b_events = b2.handle.events().expect("b2 events");
    wait_for(&mut b_events, "B got the request", |e| {
        matches!(e, EngineEvent::DirectChanged(s)
            if s.conversation == dm && matches!(s.status, DirectStatus::RequestReceived { .. }))
    })
    .await;
    b2.handle.accept_direct(dm.clone()).await.expect("accept");
    wait_for(&mut a_events, "A's conversation is active", |e| {
        matches!(e, EngineEvent::DirectChanged(s)
            if s.conversation == dm && s.status == DirectStatus::Active)
    })
    .await;
    // Nothing reports the first message failed afterwards.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while let Ok(Some(e)) = tokio::time::timeout_at(deadline, a_events.recv()).await {
        if let EngineEvent::MessageSendFailed { space, reason, .. } = &e {
            assert_ne!(space, &dm, "a message of the conversation failed: {reason}");
        }
    }
}
