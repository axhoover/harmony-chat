//! The iroh-backed `Transport` implementation: the endpoint, gossip overlay,
//! blob store, attested media carrier, and the per-space state behind them.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_lite::StreamExt;
use harmony_attestation::VerifiedBindings;
use harmony_core_types::{DeviceId, SpaceId};
use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::presets;
use iroh::protocol::Router;
use iroh::{Endpoint, RelayMode, SecretKey};
use iroh_blobs::api::proto::BlobStatus;
use iroh_blobs::api::remote::GetProgressItem;
use iroh_blobs::api::Store;
use iroh_blobs::store::fs::options::Options;
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::store::mem::MemStore;
use iroh_blobs::store::{GcConfig, ProtectCb, ProtectOutcome};
use iroh_blobs::{BlobsProtocol, Hash};
use iroh_gossip::api::{Event, GossipSender};
use iroh_gossip::net::Gossip;
#[cfg(not(target_os = "ios"))]
use iroh_mdns_address_lookup::MdnsAddressLookup;
use tokio::sync::{mpsc, watch};

use crate::config::{IncomingFrame, NetMode, PeerAddr, Transport};
use crate::error::TransportError;
use crate::protocols::{
    run_attestation, DirectFrame, DirectProtocol, DynSigner, MediaConn, MediaInbound,
    MediaProtocol, ProfileProtocol, ServedProfiles, MAX_CONCURRENT_MEDIA_HANDSHAKES,
    MEDIA_HANDSHAKE_TIMEOUT,
};
use crate::{
    lock, space_topic, TopicKey, BLOB_GC_INTERVAL, DIRECT_ACK, DIRECT_ALPN,
    GOSSIP_MAX_MESSAGE_BYTES, INBOUND_CAPACITY, MAX_MEDIA_FRAME_BYTES, MAX_PROFILE_BYTES,
    MEDIA_ALPN, MEDIA_MAX_INFLIGHT_STREAMS, PROFILE_ALPN,
};

/// Upper bound on [`IrohTransport::shutdown`]'s router step: every protocol
/// handler's shutdown (gossip sends each neighbour a `Disconnect`, the blob store
/// flushes its metadata) plus iroh's endpoint close inside it, which iroh documents
/// as ~3 s worst case on bad connectivity. Generous, because abandoning a
/// blob-store flush is worse than waiting for it.
const ROUTER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(8);

/// Upper bound on [`IrohTransport::shutdown`]'s final endpoint close (normally a
/// no-op: the router step already closed it).
const ENDPOINT_CLOSE_TIMEOUT: Duration = Duration::from_secs(3);

/// Per-space state we keep after joining its gossip topic.
struct SpaceState {
    /// Sender half of the gossip topic, used by [`Transport::broadcast`].
    sender: GossipSender,
    /// The topic's current direct gossip neighbours, kept by the draining task.
    /// Their addresses are what [`IrohTransport::space_neighbor_addrs`] offers as
    /// dial candidates (see there).
    neighbors: Arc<Mutex<Vec<iroh::EndpointId>>>,
    /// Flips to `true` once the topic has at least one neighbor. Lets callers
    /// await connectivity (see [`IrohTransport::wait_joined`]) instead of
    /// sleeping before a first broadcast.
    joined: watch::Receiver<bool>,
    /// Abort handle for the spawned task draining this topic's gossip stream. Held
    /// so a re-subscribe (reconnect) and [`IrohTransport::leave_space`] can stop
    /// the old task — dropping it together with `sender` releases BOTH halves of the
    /// gossip topic, unsubscribing it. Without this the draining task (which owns
    /// the receiver half) would outlive a removed entry.
    task: tokio::task::AbortHandle,
}

/// The content-addressed blob backing store. Durable on-disk ([`FsStore`]) in
/// production, so served files/avatars survive restart and persist for their
/// lifetime; in-memory ([`MemStore`]) for tests and loopback. Both `Deref` to the
/// same `iroh_blobs` [`Store`], so every blob op is written once against that.
enum BlobStore {
    Mem(MemStore),
    Fs(FsStore),
}

impl std::ops::Deref for BlobStore {
    type Target = Store;
    fn deref(&self) -> &Store {
        match self {
            BlobStore::Mem(store) => store,
            BlobStore::Fs(store) => store,
        }
    }
}

/// iroh-backed [`Transport`].
///
/// Holds the endpoint, the gossip handle, and a [`Router`] that accepts inbound
/// gossip connections. Each joined space runs a background task that drains
/// that topic's gossip stream into the shared inbound space.
pub struct IrohTransport {
    endpoint: Endpoint,
    gossip: Gossip,
    /// Kept alive so the accept loop keeps running (dropping it stops accepting
    /// inbound gossip / direct connections); also driven by [`Self::shutdown`]
    /// for a graceful teardown.
    router: Router,
    /// Manual address book: bootstrap peers are added here so gossip can resolve
    /// their endpoint ids to dialable addresses (no discovery service yet).
    lookup: MemoryLookup,
    inbound_tx: mpsc::Sender<IncomingFrame>,
    inbound_rx: Mutex<Option<mpsc::Receiver<IncomingFrame>>>,
    /// Receiver half of the direct-inbox space (see [`Self::subscribe_direct`]).
    /// Single-consumer, handed out once, exactly like [`Self::subscribe`].
    direct_rx: Mutex<Option<mpsc::Receiver<DirectFrame>>>,
    spaces: Mutex<HashMap<SpaceId, SpaceState>>,
    /// Content-addressed blob store (avatars + file attachments). Served over
    /// [`iroh_blobs::ALPN`] via the [`BlobsProtocol`] registered on [`Self::router`].
    blobs: BlobStore,
    /// The set of blob hashes the on-disk GC must KEEP — files referenced by a live
    /// message + avatars (the host recomputes it and calls [`Self::set_protected_blobs`]).
    /// The `FsStore` GC reaps every blob NOT in this set on each cycle, so an expired
    /// file's bytes are reclaimed once it drops out. Empty / unused for `MemStore`
    /// (no GC). Read by the GC protect-callback configured in [`Self::spawn_with_blobs`].
    protected_blobs: Arc<Mutex<HashSet<Hash>>>,
    /// Records we answer profile pulls with (see [`ProfileProtocol`]). Shared with
    /// the handler in the router.
    served_profiles: ServedProfiles,
    /// The injected attestation signer (the keystore-derived real signer), used by
    /// BOTH the [`MEDIA_ALPN`] accept handler and every [`Self::connect_media`] dial
    /// to prove our identity for a media connection.
    attestation_signer: DynSigner,
    /// Our own transport endpoint id, captured at bind. The handshake signs over
    /// it (the peer reconstructs the signed message from its `remote_id()`).
    local_endpoint_id: [u8; 32],
    /// Authenticated `EndpointId` ↔ `IdentityId` bindings produced by media
    /// handshakes. Shared with the [`MediaProtocol`] handler; the inbound rail
    /// resolves a frame's `sender` from it, the outbound teardown forgets from it.
    verified_bindings: Arc<Mutex<VerifiedBindings>>,
    /// Live attested OUTBOUND media connections, keyed by recipient identity (see
    /// [`Self::connect_media`] / [`Self::send_media_frame`]).
    media_connections: Mutex<HashMap<DeviceId, MediaConn>>,
    /// Receiver half of the media inbox (see [`Self::subscribe_media`]).
    /// Single-consumer, handed out once, exactly like [`Self::subscribe`].
    media_inbox_rx: Mutex<Option<mpsc::Receiver<MediaInbound>>>,
}

impl IrohTransport {
    /// Generate a fresh random endpoint (transport) secret key as raw bytes.
    ///
    /// The caller persists these and feeds them back to [`Self::spawn`] as
    /// `Some(..)` so the [`EndpointId`] stays STABLE across restarts (it is the
    /// deterministic Ed25519 public key of this secret). Kept here because this
    /// crate owns the key type; callers never construct an iroh `SecretKey`. This
    /// is the transport key, NOT the messaging identity (see crate docs).
    ///
    /// [`EndpointId`]: iroh::EndpointId
    pub fn generate_endpoint_secret() -> [u8; 32] {
        SecretKey::generate().to_bytes()
    }

    /// Build the endpoint + gossip and start accepting connections.
    ///
    /// `mode` selects the connectivity preset (see [`NetMode`]). `secret_key` is
    /// the iroh **endpoint** (transport) secret key as raw bytes; pass `None` for
    /// an ephemeral key. This is NOT the messaging identity key (see crate docs).
    ///
    /// - [`NetMode::Local`]: bind IPv4 loopback only, relays disabled, no
    ///   discovery — a zero-internet same-machine path that also keeps tests
    ///   offline.
    /// - [`NetMode::Internet`]: bind all interfaces (the iroh default), enable
    ///   the n0 public relays, and add mDNS + DNS/pkarr discovery on top of the
    ///   `presets::N0` defaults.
    ///
    /// In both modes a [`MemoryLookup`] is registered afterwards so the manual
    /// [`PeerAddr`] (connection-string) bootstrap path keeps working.
    ///
    /// Uses an IN-MEMORY blob store (served avatars/files do not survive restart).
    /// Production passes a directory via [`Self::spawn_with_blobs`] for a durable
    /// on-disk store.
    pub async fn spawn(
        mode: NetMode,
        secret_key: Option<[u8; 32]>,
        attestation_signer: DynSigner,
    ) -> Result<Self, TransportError> {
        Self::spawn_with_blobs(mode, secret_key, None, attestation_signer).await
    }

    /// Like [`Self::spawn`], but `blobs_dir` selects the blob store backing:
    /// `Some(dir)` uses a durable on-disk [`FsStore`] under `dir` (created if
    /// absent) so served file attachments and avatars persist across restart for
    /// their lifetime; `None` uses an in-memory store (tests / loopback).
    pub async fn spawn_with_blobs(
        mode: NetMode,
        secret_key: Option<[u8; 32]>,
        blobs_dir: Option<std::path::PathBuf>,
        attestation_signer: DynSigner,
    ) -> Result<Self, TransportError> {
        Self::spawn_with_blob_gc(
            mode,
            secret_key,
            blobs_dir,
            attestation_signer,
            BLOB_GC_INTERVAL,
        )
        .await
    }

    /// Like [`Self::spawn_with_blobs`], with the on-disk store's GC run every
    /// `gc_interval` instead of [`BLOB_GC_INTERVAL`]. Tests use a short one to
    /// show that a blob the host still needs is in the keep-set before any GC.
    pub async fn spawn_with_blob_gc(
        mode: NetMode,
        secret_key: Option<[u8; 32]>,
        blobs_dir: Option<std::path::PathBuf>,
        attestation_signer: DynSigner,
        gc_interval: Duration,
    ) -> Result<Self, TransportError> {
        let secret_key_provided = secret_key.is_some();
        let secret_key = match secret_key {
            Some(bytes) => SecretKey::from_bytes(&bytes),
            None => SecretKey::generate(),
        };

        let endpoint = bind_endpoint(mode, secret_key, Vec::new()).await?;

        // Register a manual address book on the endpoint and keep a handle so
        // join_channel can teach it about bootstrap peers later. This is the
        // connection-string fallback, present in BOTH modes alongside whatever
        // discovery the mode enabled.
        let lookup = MemoryLookup::new();
        endpoint
            .address_lookup()
            .map_err(|e| TransportError::Bind(Box::new(e)))?
            .add(lookup.clone());

        let gossip = Gossip::builder()
            .max_message_size(GOSSIP_MAX_MESSAGE_BYTES)
            .spawn(endpoint.clone());

        // The direct-delivery inbox: its protocol handler fans accepted blobs
        // into a single receiver, mirroring the gossip inbound space.
        let (direct_tx, direct_rx) = mpsc::channel(INBOUND_CAPACITY);

        // The media inbox + the authenticated-binding store, shared with the
        // long-lived MEDIA_ALPN handler. Our own endpoint id is captured here for
        // the handshake (we sign over it; the peer reconstructs from remote_id()).
        let (media_inbox_tx, media_inbox_rx) = mpsc::channel(INBOUND_CAPACITY);
        let verified_bindings: Arc<Mutex<VerifiedBindings>> =
            Arc::new(Mutex::new(VerifiedBindings::new()));
        let local_endpoint_id = *endpoint.id().as_bytes();

        // Content-addressed blob store + its protocol (avatars + files ride this),
        // and the profile-pull responder. Both register their own ALPN on the same
        // router, alongside gossip and the direct space. The store is durable
        // on-disk when a directory is given, else in-memory.
        // The GC keep-set. The on-disk store's GC protect-callback reads this each
        // run; the host keeps it current (referenced files + avatars). Unused by the
        // in-memory store (it has no GC).
        let protected_blobs: Arc<Mutex<HashSet<Hash>>> = Arc::new(Mutex::new(HashSet::new()));
        let blobs = match blobs_dir {
            Some(dir) => {
                std::fs::create_dir_all(&dir).map_err(|e| TransportError::Blob(e.to_string()))?;
                // GC protect-callback: snapshot the keep-set synchronously (no lock
                // across an await), then add those hashes to GC's live set.
                let keep = Arc::clone(&protected_blobs);
                let add_protected: ProtectCb = Arc::new(move |live: &mut HashSet<Hash>| {
                    let snapshot: Vec<Hash> = lock(&keep).iter().copied().collect();
                    Box::pin(async move {
                        live.extend(snapshot);
                        ProtectOutcome::Continue
                    })
                });
                let mut options = Options::new(&dir);
                options.gc = Some(GcConfig {
                    interval: gc_interval,
                    add_protected: Some(add_protected),
                });
                let store = FsStore::load_with_opts(dir.join("blobs.db"), options)
                    .await
                    .map_err(|e| TransportError::Blob(e.to_string()))?;
                BlobStore::Fs(store)
            }
            None => BlobStore::Mem(MemStore::new()),
        };
        let blobs_protocol = BlobsProtocol::new(&blobs, None);
        let served_profiles: ServedProfiles = Arc::new(Mutex::new(HashMap::new()));
        let router = Router::builder(endpoint.clone())
            .accept(iroh_gossip::ALPN, gossip.clone())
            .accept(DIRECT_ALPN, DirectProtocol { inbox: direct_tx })
            .accept(iroh_blobs::ALPN, blobs_protocol)
            .accept(
                PROFILE_ALPN,
                ProfileProtocol {
                    records: Arc::clone(&served_profiles),
                },
            )
            .accept(
                MEDIA_ALPN,
                MediaProtocol {
                    inbox: media_inbox_tx,
                    signer: Arc::clone(&attestation_signer),
                    bindings: Arc::clone(&verified_bindings),
                    local_endpoint_id,
                    handshake_slots: Arc::new(tokio::sync::Semaphore::new(
                        MAX_CONCURRENT_MEDIA_HANDSHAKES,
                    )),
                },
            )
            .spawn();

        let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_CAPACITY);

        // The local EndpointId at bind. This is the transport identity other peers
        // address us by; with an ephemeral secret key it CHANGES every launch, so a
        // restarted peer is undiscoverable under its old id (see the reconnect
        // diagnosis). Logging it makes that instability visible across restarts.
        tracing::debug!(
            endpoint_id = %endpoint.id(),
            ?mode,
            persisted_key = secret_key_provided,
            "transport endpoint bound"
        );

        Ok(Self {
            endpoint,
            gossip,
            router,
            lookup,
            inbound_tx,
            inbound_rx: Mutex::new(Some(inbound_rx)),
            direct_rx: Mutex::new(Some(direct_rx)),
            spaces: Mutex::new(HashMap::new()),
            blobs,
            protected_blobs,
            served_profiles,
            attestation_signer,
            local_endpoint_id,
            verified_bindings,
            media_connections: Mutex::new(HashMap::new()),
            media_inbox_rx: Mutex::new(Some(media_inbox_rx)),
        })
    }

    /// This endpoint's address, to hand to other peers out of band so they can
    /// bootstrap to us.
    ///
    /// Direct addresses come from the bound sockets, with any *unspecified*
    /// wildcard (`0.0.0.0` / `[::]`) dropped — in [`NetMode::Internet`] the
    /// sockets bind the wildcard, which is not dialable — and merged with the
    /// real addresses iroh has discovered for us (LAN / public IPs, populated as
    /// net-report runs). The home-relay url is included when one exists, so even
    /// before direct addresses are known the peer is reachable via relay.
    pub fn local_peer_addr(&self) -> PeerAddr {
        endpoint_peer_addr(&self.endpoint)
    }

    /// Where call peers should dial us for media (a `MediaReach` beat): our
    /// endpoint id and home-relay url only, when we have a relay (no IP address
    /// goes to members we never connect to; a connection that opens through the
    /// relay then finds a direct path itself), else our direct addresses (local
    /// mode, where there is no relay).
    pub fn media_reach_addr(&self) -> PeerAddr {
        let mut addr = endpoint_peer_addr(&self.endpoint);
        if addr.relay_url.is_some() {
            addr.direct_addrs.clear();
        }
        addr
    }

    /// Whether we hold an attested OUTBOUND media connection to `to` (one we can
    /// send its call media on).
    pub fn has_media_connection(&self, to: DeviceId) -> bool {
        lock(&self.media_connections).contains_key(&to)
    }

    /// Join a space's gossip topic, seeding the swarm with `bootstrap_peers`.
    ///
    /// `topic_key` selects the topic together with the name (see
    /// [`space_topic`]). Every member of a space must pass the same key, or
    /// they land on different topics and never see each other's frames.
    ///
    /// Returns as soon as the subscription is registered; it does NOT block on
    /// connectivity (the first peer of a space has no one to connect to). Use
    /// [`Self::wait_joined`] to await a neighbor before the first broadcast.
    pub async fn join_space(
        &self,
        space: &SpaceId,
        topic_key: &TopicKey,
        bootstrap_peers: &[PeerAddr],
    ) -> Result<(), TransportError> {
        let topic = space_topic(space, topic_key);

        // Teach our address book about each bootstrap peer, and collect their
        // endpoint ids to seed the gossip swarm.
        let mut bootstrap_ids = Vec::with_capacity(bootstrap_peers.len());
        for peer in bootstrap_peers {
            let addr = peer.to_endpoint_addr()?;
            bootstrap_ids.push(addr.id);
            self.lookup.add_endpoint_info(addr);
        }

        let topic = self
            .gossip
            .subscribe(topic, bootstrap_ids)
            .await
            .map_err(|e| TransportError::Gossip(Box::new(e)))?;
        let (sender, mut receiver) = topic.split();

        let (joined_tx, joined_rx) = watch::channel(false);
        let inbound_tx = self.inbound_tx.clone();
        let space_id = space.clone();
        let neighbors: Arc<Mutex<Vec<iroh::EndpointId>>> = Arc::default();
        let task_neighbors = Arc::clone(&neighbors);

        // Drain this topic's gossip stream into the shared inbound space,
        // tracking connectivity as we go.
        let task = tokio::spawn(async move {
            while let Some(event) = receiver.next().await {
                let event = match event {
                    Ok(event) => event,
                    // The topic was closed (transport shutting down); stop.
                    Err(_) => break,
                };

                // Reflect CURRENT connectivity (NOT latched): true with >=1 gossip
                // neighbor, false at 0. Drives both `wait_joined` and the live
                // per-space connection indicator (`connection_status`). Only emit
                // on an actual transition so watchers are not woken spuriously.
                if matches!(event, Event::NeighborUp(_) | Event::NeighborDown(_)) {
                    *lock(&task_neighbors) = receiver.neighbors().collect();
                }
                let connected = receiver.neighbors().next().is_some();
                if *joined_tx.borrow() != connected {
                    tracing::debug!(
                        space = ?space_id,
                        connected,
                        "gossip topic connectivity changed"
                    );
                    let _ = joined_tx.send(connected);
                }

                if let Event::Received(message) = event {
                    let frame = IncomingFrame {
                        space: space_id.clone(),
                        sender: *message.delivered_from.as_bytes(),
                        bytes: message.content.to_vec(),
                    };
                    // Consumer gone -> nothing more to do for this topic.
                    if inbound_tx.send(frame).await.is_err() {
                        break;
                    }
                }
            }
        });

        // Replace any prior subscription for this space (a reconnect re-subscribes
        // the same topic): abort the old draining task so it does not linger holding
        // a stale receiver, then install the new state. Dropping the old `sender`
        // (via `insert`) plus aborting the old task releases both halves of the old
        // topic.
        let mut spaces = lock(&self.spaces);
        if let Some(old) = spaces.insert(
            space.clone(),
            SpaceState {
                sender,
                neighbors,
                joined: joined_rx,
                task: task.abort_handle(),
            },
        ) {
            old.task.abort();
        }
        Ok(())
    }

    /// The addresses of `space`'s current direct gossip neighbours, as far as this
    /// endpoint knows them (from the live gossip connection). A member we never
    /// exchanged a direct message with is still usually a gossip neighbour, so the
    /// runner offers these as extra dial candidates for a media connection: with
    /// only the learned-peer book, two members who each joined through someone
    /// else had no address for each other and could not hear each other in a call
    /// (found with three instances). Self-asserted like every candidate; the media
    /// attestation decides who is on the other end.
    pub async fn space_neighbor_addrs(&self, space: &SpaceId) -> Vec<PeerAddr> {
        let ids = match lock(&self.spaces).get(space) {
            Some(state) => lock(&state.neighbors).clone(),
            None => return Vec::new(),
        };
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let mut direct_addrs = Vec::new();
            let mut relay_url = None;
            if let Some(info) = self.endpoint.remote_info(id).await {
                for addr in info.addrs() {
                    match addr.addr() {
                        iroh::TransportAddr::Ip(ip) => direct_addrs.push(*ip),
                        iroh::TransportAddr::Relay(url) if relay_url.is_none() => {
                            relay_url = Some(url.to_string());
                        }
                        _ => {}
                    }
                }
            }
            out.push(PeerAddr {
                endpoint_pubkey: *id.as_bytes(),
                direct_addrs,
                relay_url,
            });
        }
        out
    }

    /// Ask `space`'s gossip overlay to connect to `peers` that are not already
    /// direct neighbours (ourselves excluded), and return how many were asked.
    ///
    /// iroh-gossip only goes looking for peers when a topic has NO neighbour left,
    /// so after a network partition heals, two halves that each kept a neighbour
    /// stay apart for good (found with four instances, 2026-12-26). The runner calls
    /// this for remembered members it does not hear (`loop_state/overlay_redial.rs`).
    /// Self-asserted addresses, as everywhere: gossip frames are MLS ciphertext.
    pub async fn rejoin_space_peers(
        &self,
        space: &SpaceId,
        peers: &[PeerAddr],
    ) -> Result<usize, TransportError> {
        let (sender, neighbors) = match lock(&self.spaces).get(space) {
            Some(state) => (state.sender.clone(), lock(&state.neighbors).clone()),
            None => return Err(TransportError::NotJoined(space.clone())),
        };
        let me = self.endpoint.id();
        let mut ids = Vec::new();
        for peer in peers {
            let addr = peer.to_endpoint_addr()?;
            if addr.id == me || neighbors.contains(&addr.id) || ids.contains(&addr.id) {
                continue;
            }
            ids.push(addr.id);
            self.lookup.add_endpoint_info(addr);
        }
        if ids.is_empty() {
            return Ok(0);
        }
        let asked = ids.len();
        sender
            .join_peers(ids)
            .await
            .map_err(|e| TransportError::Gossip(Box::new(e)))?;
        Ok(asked)
    }

    /// Leave `space`'s overlay: stop draining its gossip stream and drop our
    /// ability to broadcast to it. Aborting the draining task drops the receiver
    /// half and removing the [`SpaceState`] drops the sender half, so the gossip
    /// topic is released (unsubscribed). Idempotent: leaving a space we never
    /// joined is a no-op. Local only — peers are not notified.
    pub async fn leave_space(&self, space: &SpaceId) {
        if let Some(state) = lock(&self.spaces).remove(space) {
            state.task.abort();
        }
    }

    /// Await until `space` has at least one neighbor (initial connectivity).
    ///
    /// Resolves immediately if already connected. Errors with
    /// [`TransportError::NotJoined`] if the space was never joined. Callers
    /// should wrap this in their own timeout.
    pub async fn wait_joined(&self, space: &SpaceId) -> Result<(), TransportError> {
        let mut joined = lock(&self.spaces)
            .get(space)
            .map(|state| state.joined.clone())
            .ok_or_else(|| TransportError::NotJoined(space.clone()))?;
        joined
            .wait_for(|connected| *connected)
            .await
            .map_err(|e| TransportError::Gossip(Box::new(e)))?;
        Ok(())
    }

    /// A [`watch::Receiver`] of `channel`'s LIVE connectivity (true with >=1 gossip
    /// neighbor, false at 0), for a per-space online/offline indicator. `None` if
    /// the space was never joined. The current value is readable immediately and
    /// `changed()` resolves on each transition.
    pub fn connection_status(&self, space: &SpaceId) -> Option<watch::Receiver<bool>> {
        lock(&self.spaces)
            .get(space)
            .map(|state| state.joined.clone())
    }

    /// Take the single aggregate stream of directly-addressed inbound blobs (see
    /// [`Self::send_direct`]).
    ///
    /// Single-consumer, exactly like [`Transport::subscribe`]: handed out once;
    /// a second call returns an already-closed receiver rather than panicking.
    pub fn subscribe_direct(&self) -> mpsc::Receiver<DirectFrame> {
        match lock(&self.direct_rx).take() {
            Some(receiver) => receiver,
            None => {
                let (_closed, receiver) = mpsc::channel(1);
                receiver
            }
        }
    }

    /// Deliver one opaque blob directly to a single addressed peer, out of band
    /// from any space overlay.
    ///
    /// Dials `to` over [`DIRECT_ALPN`] using the addresses carried in its
    /// [`PeerAddr`] (no dependency on the gossip address book — fully
    /// self-contained), writes `payload` on one bidirectional stream, and waits
    /// for the receiver's ack so the payload is known-delivered to its inbox
    /// before the connection is closed. The peer reads it from
    /// [`Self::subscribe_direct`].
    ///
    /// This is the runner's transport for [`harmony_core_types`]-opaque key
    /// material (KeyPackages / Welcomes). Transport never interprets `payload`.
    pub async fn send_direct(&self, to: &PeerAddr, payload: Vec<u8>) -> Result<(), TransportError> {
        let addr = to.to_endpoint_addr()?;
        // A direct dial to an explicit address is the reconnect/catch-up carrier.
        // It FAILS when `to` is a stale PeerAddr (a peer that restarted onto a new
        // ephemeral port / EndpointId), which is exactly the H1 failure mode — so
        // log the attempt and its outcome to localize reconnect breakage.
        tracing::debug!(endpoint = %addr.id, bytes = payload.len(), "direct dial: attempting");
        let connection = match self.endpoint.connect(addr, DIRECT_ALPN).await {
            Ok(connection) => connection,
            Err(e) => {
                tracing::debug!(error = %e, "direct dial: failed to connect");
                return Err(TransportError::Connect(Box::new(e)));
            }
        };
        let (mut send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|e| TransportError::Connect(Box::new(e)))?;
        send.write_all(&payload)
            .await
            .map_err(|e| TransportError::Connect(Box::new(e)))?;
        send.finish()
            .map_err(|e| TransportError::Connect(Box::new(e)))?;
        // Block on the ack so we don't tear the stream down before the receiver
        // has the bytes.
        let _ack = recv
            .read_to_end(DIRECT_ACK.len())
            .await
            .map_err(|e| TransportError::Connect(Box::new(e)))?;
        connection.close(0u32.into(), b"done");
        tracing::debug!("direct dial: delivered");
        Ok(())
    }

    // === Content-addressed blobs (avatars; the file-transfer primitive) ===

    /// Add `bytes` to the local blob store, returning the BLAKE3 hash (the content
    /// address). The blob is added WITHOUT a persistent tag; on the durable
    /// (`FsStore`) backend it is kept alive by the GC keep-set, which the host
    /// maintains to cover every blob still referenced by a live message or profile
    /// (see [`Self::set_protected_blobs`]) — so when its referencing message
    /// expires it is reclaimed automatically. (A `MemStore` has no GC and keeps it.)
    ///
    /// The returned hash is iroh's content hash, which IS the BLAKE3 of `bytes`, so
    /// it matches an [`AvatarRef::hash`] / [`FileRef::hash`] computed independently
    /// with `blake3`.
    ///
    /// [`AvatarRef::hash`]: harmony_core_types::AvatarRef::hash
    /// [`FileRef::hash`]: harmony_core_types::FileRef::hash
    pub async fn serve_blob(&self, bytes: Vec<u8>) -> Result<[u8; 32], TransportError> {
        // Import via a temp tag (protects during the add), then drop it: the blob
        // stays in the store, untagged, kept alive only by the GC keep-set.
        let tag = self
            .blobs
            .blobs()
            .add_bytes(bytes)
            .temp_tag()
            .await
            .map_err(|e| TransportError::Blob(e.to_string()))?;
        let hash = *tag.hash().as_bytes();
        drop(tag);
        Ok(hash)
    }

    /// Import a blob from a stream of byte chunks (the relay's file buffer,
    /// `docs/relay.md` §9) WITHOUT holding the whole file in memory, returning
    /// iroh's content hash (the BLAKE3 of the bytes). The caller compares it to
    /// the hash it expected: a blob that does not match is left untagged and
    /// unprotected, so the store's GC reclaims it. The import ends when the
    /// sender side of `chunks` is dropped.
    pub async fn import_blob_stream(
        &self,
        chunks: tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> Result<[u8; 32], TransportError> {
        let stream = futures_lite::stream::unfold(chunks, |mut chunks| async move {
            chunks
                .recv()
                .await
                .map(|chunk| (Ok::<_, std::io::Error>(bytes::Bytes::from(chunk)), chunks))
        });
        let tag = self
            .blobs
            .blobs()
            .add_stream(stream)
            .await
            .temp_tag()
            .await
            .map_err(|e| TransportError::Blob(e.to_string()))?;
        let hash = *tag.hash().as_bytes();
        drop(tag);
        Ok(hash)
    }

    /// Replace the GC keep-set: the blob hashes the durable store's garbage
    /// collector must PROTECT on its next run. Everything else is reclaimed. The
    /// host recomputes this (files referenced by a live message + avatars) and calls
    /// it whenever that set changes. A no-op in effect on the in-memory backend
    /// (which never runs GC), but always recorded.
    pub fn set_protected_blobs(&self, hashes: HashSet<[u8; 32]>) {
        let mut guard = lock(&self.protected_blobs);
        guard.clear();
        guard.extend(hashes.into_iter().map(Hash::from));
    }

    /// Add ONE hash to the GC keep-set (see [`Self::set_protected_blobs`]), leaving
    /// the rest as is. For a blob that just became referenced (a file we sent or
    /// fetched, a fetched avatar): cheaper than recomputing the whole set, which
    /// means decoding every stored message. The host's next full
    /// `set_protected_blobs` replaces the set, dropping it again once unreferenced.
    pub fn protect_blob(&self, hash: [u8; 32]) {
        lock(&self.protected_blobs).insert(Hash::from(hash));
    }

    /// Fetch the blob `hash` from a single `provider`, returning its bytes.
    ///
    /// `expected_len` is the length the caller already committed to (an
    /// [`AvatarRef::size`]); this is rejected up front if it exceeds the avatar cap,
    /// and the fetched bytes are rejected if their length differs. iroh-blobs
    /// bao-verifies the streamed content against `hash` as it arrives, so we never
    /// accept bytes that do not hash to what we asked for — bounding the buffered
    /// size to the hash's true preimage even before the length re-check. An unknown
    /// hash (the provider lacks it) surfaces as a typed [`TransportError::Blob`],
    /// never a panic. Fetched blobs are left UNtagged (collectable cache).
    ///
    /// [`AvatarRef::size`]: harmony_core_types::AvatarRef::size
    pub async fn fetch_blob(
        &self,
        provider: &PeerAddr,
        hash: [u8; 32],
        expected_len: u32,
    ) -> Result<Vec<u8>, TransportError> {
        if u64::from(expected_len) > u64::from(harmony_core_types::MAX_AVATAR_BYTES) {
            return Err(TransportError::BlobLength {
                expected: expected_len,
                got: 0,
            });
        }
        let addr = provider.to_endpoint_addr()?;
        let hash = Hash::from(hash);
        let connection = self
            .endpoint
            .connect(addr, iroh_blobs::ALPN)
            .await
            .map_err(|e| TransportError::Blob(e.to_string()))?;
        self.blobs
            .remote()
            .fetch(connection, hash)
            .await
            .map_err(|e| TransportError::Blob(e.to_string()))?;
        let bytes = self
            .blobs
            .blobs()
            .get_bytes(hash)
            .await
            .map_err(|e| TransportError::Blob(e.to_string()))?;
        if bytes.len() as u64 != u64::from(expected_len) {
            return Err(TransportError::BlobLength {
                expected: expected_len,
                got: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
            });
        }
        if Hash::new(&bytes) != hash {
            return Err(TransportError::BlobHash);
        }
        Ok(bytes.to_vec())
    }

    /// Fetch a FILE blob `hash` from `provider` INTO THE LOCAL BLOB STORE, without
    /// ever holding the whole file in memory (DEFERRED.md #24). Like
    /// [`Self::fetch_blob`] but capped at
    /// [`MAX_FILE_BYTES`](harmony_core_types::MAX_FILE_BYTES) (not the smaller avatar
    /// cap), for general attachments. On success the blob is held COMPLETELY in the
    /// local store; read it with [`Self::read_blob_range`]. Fetched blobs are left
    /// UNtagged (a collectable cache).
    ///
    /// `expected_len` is the [`FileRef`](harmony_core_types::FileRef)'s committed
    /// size. It is rejected up front if it exceeds the cap. iroh-blobs bao-verifies
    /// the stream against `hash` as it arrives (the hash also commits to the true
    /// size), so no unverified byte is ever stored; the fetch is ABORTED as soon as
    /// more than `expected_len` payload bytes have arrived (a sender whose `FileRef`
    /// understates the size cannot make us pull an unbounded blob), and the stored
    /// size is re-checked against `expected_len` at the end.
    ///
    /// `on_progress` is called with the CUMULATIVE number of payload bytes received
    /// in this request, as iroh-blobs reports them (bytes already held locally are not
    /// re-downloaded, so they are not counted). It is called from inside this future,
    /// so it must not block.
    pub async fn fetch_file(
        &self,
        provider: &PeerAddr,
        hash: [u8; 32],
        expected_len: u64,
        mut on_progress: impl FnMut(u64),
    ) -> Result<(), TransportError> {
        // Bound the commitment up front; BlobLength's fields are u32, and the cap is
        // well under u32::MAX, so the saturating conversion only matters past it.
        let report_len = u32::try_from(expected_len).unwrap_or(u32::MAX);
        if expected_len > harmony_core_types::MAX_FILE_BYTES {
            return Err(TransportError::BlobLength {
                expected: report_len,
                got: 0,
            });
        }
        let addr = provider.to_endpoint_addr()?;
        let hash = Hash::from(hash);
        let connection = self
            .endpoint
            .connect(addr, iroh_blobs::ALPN)
            .await
            .map_err(|e| TransportError::Blob(e.to_string()))?;
        let mut progress = self.blobs.remote().fetch(connection, hash).stream();
        loop {
            match progress.next().await {
                Some(GetProgressItem::Progress(received)) => {
                    if received > expected_len {
                        // Dropping the stream drops the request: stop pulling bytes
                        // the FileRef never committed to.
                        return Err(TransportError::BlobLength {
                            expected: report_len,
                            got: u32::try_from(received).unwrap_or(u32::MAX),
                        });
                    }
                    on_progress(received);
                }
                Some(GetProgressItem::Done(_)) => break,
                Some(GetProgressItem::Error(e)) => {
                    return Err(TransportError::Blob(e.to_string()));
                }
                None => {
                    return Err(TransportError::Blob(
                        "blob fetch ended without completing".to_string(),
                    ));
                }
            }
        }
        // The bao-verified blob is now in the store; confirm it is COMPLETE and of the
        // committed size (a metadata lookup, no bytes read).
        match self.blobs.blobs().status(hash).await {
            Ok(BlobStatus::Complete { size }) if size == expected_len => Ok(()),
            Ok(BlobStatus::Complete { size }) => Err(TransportError::BlobLength {
                expected: report_len,
                got: u32::try_from(size).unwrap_or(u32::MAX),
            }),
            Ok(_) => Err(TransportError::Blob(
                "blob fetch finished but the blob is incomplete".to_string(),
            )),
            Err(e) => Err(TransportError::Blob(e.to_string())),
        }
    }

    /// Read a blob's bytes from the LOCAL store (an avatar/file we serve or have
    /// fetched), or `None` if we do not hold it. Does not touch the network.
    ///
    /// Reads the WHOLE blob into memory — fine for avatars and small files; for a
    /// large file served over HTTP `Range` use [`Self::read_blob_range`] so a seek
    /// does not buffer the entire file.
    pub async fn read_blob(&self, hash: [u8; 32]) -> Option<Vec<u8>> {
        self.blobs
            .blobs()
            .get_bytes(Hash::from(hash))
            .await
            .ok()
            .map(|bytes| bytes.to_vec())
    }

    /// Whether we hold `hash` COMPLETELY in the local blob store. A metadata-only
    /// lookup: no blob bytes are read (unlike `read_blob(..).is_some()`), and a
    /// partially-synced blob or a store error reads as `false`. Does not touch the
    /// network.
    pub async fn has_blob(&self, hash: [u8; 32]) -> bool {
        matches!(
            self.blobs.blobs().status(Hash::from(hash)).await,
            Ok(BlobStatus::Complete { .. })
        )
    }

    /// Read JUST the byte range `[offset, offset + len)` of a LOCAL blob WITHOUT
    /// loading the whole blob into memory — the streaming read behind the
    /// `harmony-file` asset protocol (DEFERRED.md #24/#38).
    ///
    /// The range is clamped to the blob's size: an `offset` at or past EOF yields
    /// an empty `Vec`, and an over-long `len` is trimmed to the end of the blob.
    /// Returns `None` if we do not hold the blob COMPLETELY (absent, or only a
    /// partial sync); a read failure surfaces as a typed [`TransportError::Blob`],
    /// never a panic.
    ///
    /// Unlike [`Self::read_blob`] / `get_bytes` (which buffer the entire blob),
    /// this reads only the bao chunks covering the requested span off disk
    /// (`iroh_blobs` `export_ranges`, bao-verified as it goes), so a seeking
    /// `<video>` issuing many small `Range` requests never holds the whole file in
    /// RAM. The size + presence come from a metadata lookup (no blob bytes read).
    pub async fn read_blob_range(
        &self,
        hash: [u8; 32],
        offset: u64,
        len: u64,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let hash = Hash::from(hash);
        // Resolve size + presence from metadata only. Only a COMPLETE blob is
        // locally readable; absent or partially-synced → None (the caller 404s).
        let size = match self.blobs.blobs().status(hash).await {
            Ok(BlobStatus::Complete { size }) => size,
            Ok(_) => return Ok(None),
            Err(e) => return Err(TransportError::Blob(e.to_string())),
        };
        // Clamp [offset, offset + len) to the blob; nothing exists past EOF.
        if len == 0 || offset >= size {
            return Ok(Some(Vec::new()));
        }
        let end = offset.saturating_add(len).min(size);
        // `export_ranges` reads ONLY the chunks covering [offset, end) (rounded out
        // to the bao chunk boundary) and `concatenate` clips that back to the exact
        // requested span — a genuine ranged disk read, not whole-then-slice.
        let bytes = self
            .blobs
            .blobs()
            .export_ranges(hash, offset..end)
            .concatenate()
            .await
            .map_err(|e| TransportError::Blob(e.to_string()))?;
        Ok(Some(bytes))
    }

    // === Profile-record pull (out-of-space, by IdentityId) ===

    /// Make `record_bytes` (opaque postcard `ProfileRecord` bytes) the answer this
    /// endpoint serves for profile pulls of `identity`. Overwrites any previous
    /// record for that identity. NEVER pass avatar bytes here (CORE INVARIANT) —
    /// only the record, which references the avatar by hash.
    pub fn publish_profile_record(&self, identity: [u8; 32], record_bytes: Vec<u8>) {
        lock(&self.served_profiles).insert(identity, record_bytes);
    }

    /// Pull `identity`'s latest record directly from `provider` over
    /// [`PROFILE_ALPN`]. Returns the opaque record bytes, or `None` if the provider
    /// has no record for that identity. Transport does not parse the bytes; the
    /// response carries the RECORD ONLY, never avatar bytes.
    pub async fn fetch_profile(
        &self,
        provider: &PeerAddr,
        identity: [u8; 32],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let addr = provider.to_endpoint_addr()?;
        let connection = self
            .endpoint
            .connect(addr, PROFILE_ALPN)
            .await
            .map_err(|e| TransportError::Profile(e.to_string()))?;
        let (mut send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|e| TransportError::Profile(e.to_string()))?;
        send.write_all(&identity)
            .await
            .map_err(|e| TransportError::Profile(e.to_string()))?;
        send.finish()
            .map_err(|e| TransportError::Profile(e.to_string()))?;
        let response = recv
            .read_to_end(MAX_PROFILE_BYTES)
            .await
            .map_err(|e| TransportError::Profile(e.to_string()))?;
        connection.close(0u32.into(), b"done");
        match response.split_first() {
            Some((1, body)) => Ok(Some(body.to_vec())),
            _ => Ok(None),
        }
    }

    // === Real-time media carrier (MEDIA_ALPN) ===

    /// Dial `to` over [`MEDIA_ALPN`], run the MUTUAL attestation handshake, verify
    /// the attested DEVICE is `expected`, and cache the connection for sending.
    ///
    /// The dialed connection is ONE DIRECTION: we will SEND media frames over it;
    /// the peer receives. (For both directions each peer dials the other — see the
    /// crate docs.) The handshake binds the connection's authenticated `EndpointId`
    /// to a messaging `IdentityId`; on ANY attestation failure the connection is
    /// closed and nothing is recorded. If the attested identity is not `expected`
    /// (a wrong / stale / spoofed address), the connection is closed and
    /// [`TransportError::MediaIdentityMismatch`] is returned — never a media leak.
    pub async fn connect_media(
        &self,
        to: &PeerAddr,
        expected: DeviceId,
    ) -> Result<(), TransportError> {
        let addr = to.to_endpoint_addr()?;
        let connection = self
            .endpoint
            .connect(addr, MEDIA_ALPN)
            .await
            .map_err(|e| TransportError::Connect(Box::new(e)))?;
        let endpoint_id = *connection.remote_id().as_bytes();

        // Mutually attest BEFORE any frame moves. On failure: close, record nothing.
        // BOUNDED by `MEDIA_HANDSHAKE_TIMEOUT` so a stalled peer cannot park the dial
        // forever (the anti-DoS bound mirrors the accept side).
        let verified = match tokio::time::timeout(
            MEDIA_HANDSHAKE_TIMEOUT,
            run_attestation(
                &connection,
                true,
                self.local_endpoint_id,
                &self.attestation_signer,
                &self.verified_bindings,
            ),
        )
        .await
        {
            Ok(Ok(device)) => device,
            Ok(Err(error)) => {
                connection.close(0u32.into(), b"attestation failed");
                return Err(error);
            }
            Err(_elapsed) => {
                connection.close(0u32.into(), b"attestation timed out");
                return Err(TransportError::MediaAttestation(
                    "handshake timed out".to_string(),
                ));
            }
        };

        // The attested device MUST be the one we meant to call.
        if verified.device_id != expected {
            connection.close(0u32.into(), b"identity mismatch");
            lock(&self.verified_bindings).forget_endpoint(endpoint_id);
            return Err(TransportError::MediaIdentityMismatch);
        }

        // Cache the connection keyed by recipient device. Replacing an existing
        // one (a reconnect re-attests) closes the old.
        let replaced = lock(&self.media_connections).insert(
            expected,
            MediaConn {
                connection,
                endpoint_id,
                inflight: VecDeque::new(),
            },
        );
        if let Some(old) = replaced {
            old.connection.close(0u32.into(), b"reconnect");
        }
        Ok(())
    }

    /// Send one opaque (already-encrypted) media frame to `to` over its attested
    /// connection: open one unidirectional stream, write the WHOLE frame, finish.
    ///
    /// Fire-and-forget — we do NOT await remote delivery (real-time). The whole
    /// frame rides one stream, so there is no MTU fragmentation. In-flight streams
    /// are bounded per peer ([`MEDIA_MAX_INFLIGHT_STREAMS`]): when the cap is
    /// exceeded the OLDEST stream is reset (crude FIFO backpressure; that frame may
    /// be lost). Errors with [`TransportError::NoMediaConnection`] if `to` has no
    /// attested connection, or [`TransportError::MediaFrameTooLarge`] if the frame
    /// exceeds [`MAX_MEDIA_FRAME_BYTES`].
    pub async fn send_media_frame(
        &self,
        to: DeviceId,
        frame: Vec<u8>,
    ) -> Result<(), TransportError> {
        if frame.len() > MAX_MEDIA_FRAME_BYTES {
            return Err(TransportError::MediaFrameTooLarge);
        }
        // Resolve the cached connection, cloning the handle out so we never hold the
        // lock across an await.
        let connection = lock(&self.media_connections)
            .get(&to)
            .map(|conn| conn.connection.clone())
            .ok_or(TransportError::NoMediaConnection)?;

        let mut stream = connection
            .open_uni()
            .await
            .map_err(|e| TransportError::Connect(Box::new(e)))?;
        stream
            .write_all(&frame)
            .await
            .map_err(|e| TransportError::Connect(Box::new(e)))?;
        stream
            .finish()
            .map_err(|e| TransportError::Connect(Box::new(e)))?;

        // Retain this stream and trim the oldest beyond the cap (bounded in-flight).
        let mut conns = lock(&self.media_connections);
        if let Some(conn) = conns.get_mut(&to) {
            conn.inflight.push_back(stream);
            while conn.inflight.len() > MEDIA_MAX_INFLIGHT_STREAMS {
                if let Some(mut old) = conn.inflight.pop_front() {
                    let _ = old.reset(0u32.into());
                }
            }
        }
        Ok(())
    }

    /// Take the single aggregate stream of inbound media frames, each tagged with
    /// the AUTHENTICATED sender identity (see [`MediaInbound`]).
    ///
    /// Single-consumer, exactly like [`Transport::subscribe`]: handed out once; a
    /// second call returns an already-closed receiver rather than panicking.
    pub fn subscribe_media(&self) -> mpsc::Receiver<MediaInbound> {
        match lock(&self.media_inbox_rx).take() {
            Some(receiver) => receiver,
            None => {
                let (_closed, receiver) = mpsc::channel(1);
                receiver
            }
        }
    }

    /// Tear down the attested media connection to `to`: close it and forget its
    /// binding. The peer's accept loop ends cleanly when the connection closes.
    /// Subsequent [`Self::send_media_frame`] to `to` returns
    /// [`TransportError::NoMediaConnection`]. Idempotent.
    pub async fn disconnect_media(&self, to: DeviceId) {
        let removed = lock(&self.media_connections).remove(&to);
        if let Some(conn) = removed {
            conn.connection.close(0u32.into(), b"disconnect");
            lock(&self.verified_bindings).forget_endpoint(conn.endpoint_id);
        }
    }

    /// The current estimated round-trip time to `to` over its attested media
    /// connection, or `None` when we hold no such connection (we are not in a call
    /// with them, or it is not yet established). A PURE read of iroh's per-path RTT
    /// estimate — no I/O, no extra traffic, no handshake — so it is FREE while a call
    /// is up. Used by the runner to surface a call-scoped per-participant ping; it
    /// never affects media delivery.
    ///
    /// iroh connections are multipath, so we read the RTT of the path currently
    /// SELECTED for transmission (the one frames actually ride), falling back to any
    /// open path. Holds the `media_connections` lock only to snapshot the estimate,
    /// never across an await.
    pub fn media_rtt(&self, to: &DeviceId) -> Option<Duration> {
        let conns = lock(&self.media_connections);
        let conn = conns.get(to)?;
        let paths = conn.connection.paths();
        paths
            .iter()
            .find(|path| path.is_selected())
            .or_else(|| paths.iter().next())
            .map(|path| path.rtt())
    }

    /// Health of the attested media connection to `to` (round-trip time plus the
    /// sent/lost packet counters), or `None` without one. Free: read off the QUIC
    /// connection's own bookkeeping, no extra traffic. The runner diffs successive
    /// snapshots to tell a congested link (rising loss or queueing delay) from a
    /// clear one, which drives the screen-share bitrate.
    pub fn media_link_stats(&self, to: &DeviceId) -> Option<crate::MediaLinkStats> {
        let connection = lock(&self.media_connections).get(to)?.connection.clone();
        let rtt = {
            let paths = connection.paths();
            paths
                .iter()
                .find(|path| path.is_selected())
                .or_else(|| paths.iter().next())
                .map(|path| path.rtt())?
        };
        let stats = connection.stats();
        Some(crate::MediaLinkStats {
            rtt,
            sent_packets: stats.sent_packets,
            lost_packets: stats.lost_packets,
        })
    }

    /// Test-only: number of retained in-flight media send streams to `to` (the
    /// bounded-backpressure invariant). Reachable from the in-crate test module.
    #[cfg(test)]
    pub(crate) fn media_inflight_len(&self, to: &DeviceId) -> usize {
        lock(&self.media_connections)
            .get(to)
            .map(|conn| conn.inflight.len())
            .unwrap_or(0)
    }

    /// Gracefully tear the transport down: stop the accept loop and close the
    /// endpoint. Idempotent — safe to call more than once.
    ///
    /// BOUNDED: each step gets its own deadline ([`ROUTER_SHUTDOWN_TIMEOUT`], then
    /// [`ENDPOINT_CLOSE_TIMEOUT`]; 11 s in all), so a neighbour that never takes our
    /// gossip `Disconnect`, a slow store flush, or a close notification that is never
    /// acknowledged cannot hang the caller. Past a deadline we log which step stalled
    /// and move on; dropping the transport then aborts whatever is left (the router's
    /// task is abort-on-drop).
    pub async fn shutdown(&self) {
        match tokio::time::timeout(ROUTER_SHUTDOWN_TIMEOUT, self.router.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(error = %e, "router shutdown task failed"),
            Err(_) => tracing::warn!(
                timeout = ?ROUTER_SHUTDOWN_TIMEOUT,
                "router shutdown timed out; abandoning protocol handler shutdown"
            ),
        }
        if tokio::time::timeout(ENDPOINT_CLOSE_TIMEOUT, self.endpoint.close())
            .await
            .is_err()
        {
            tracing::warn!(
                timeout = ?ENDPOINT_CLOSE_TIMEOUT,
                "endpoint close timed out; dropping unacknowledged connections"
            );
        }
    }
}

impl Transport for IrohTransport {
    fn broadcast(
        &self,
        space: &SpaceId,
        frame: Vec<u8>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        // Resolve the sender synchronously so we never hold the lock across an
        // await, and so the returned future owns everything it needs (Send).
        let space = space.clone();
        let sender = lock(&self.spaces)
            .get(&space)
            .map(|state| state.sender.clone());
        async move {
            let sender = sender.ok_or(TransportError::NotJoined(space))?;
            sender
                .broadcast(Bytes::from(frame))
                .await
                .map_err(|e| TransportError::Gossip(Box::new(e)))?;
            Ok(())
        }
    }

    fn subscribe(&self) -> mpsc::Receiver<IncomingFrame> {
        match lock(&self.inbound_rx).take() {
            Some(receiver) => receiver,
            None => {
                // Already taken: return an immediately-closed receiver rather
                // than panicking. Single-consumer is documented on the trait.
                let (_closed, receiver) = mpsc::channel(1);
                receiver
            }
        }
    }
}

/// Build and bind an iroh endpoint for `mode` (see [`IrohTransport::spawn`] for
/// what each mode means). `alpns` is set on the endpoint directly; the main
/// transport passes none (its [`Router`] registers its protocols), the one-shot
/// device-link endpoint passes [`crate::LINK_ALPN`].
pub(crate) async fn bind_endpoint(
    mode: NetMode,
    secret_key: SecretKey,
    alpns: Vec<Vec<u8>>,
) -> Result<Endpoint, TransportError> {
    let endpoint = match mode {
        // Loopback only, relays off, no discovery. `clear_ip_transports`
        // drops the builder's default `0.0.0.0` + `[::]` unspecified sockets
        // so the ONLY bound socket is loopback — nothing touches the network.
        NetMode::Local => Endpoint::builder(presets::Minimal)
            .secret_key(secret_key)
            // Loopback mode talks only to other harmony peers, so it offers the
            // post-quantum hybrid group ALONE: every Local-mode connection (and
            // so every loopback test) proves the X25519MLKEM768 handshake works.
            .crypto_provider(crate::pq_tls::hybrid_only_crypto_provider())
            .alpns(alpns)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .map_err(|e| TransportError::Bind(Box::new(e)))?
            .bind()
            .await
            .map_err(|e| TransportError::Bind(Box::new(e)))?,
        // `presets::N0` already binds all interfaces, enables the n0 public
        // relays (`default_relay_mode`), and wires DNS/pkarr address lookup
        // for dial-by-EndpointId. We add mDNS so same-LAN peers also find
        // each other directly (not on iOS: see `with_local_discovery`).
        NetMode::Internet => with_local_discovery(
            Endpoint::builder(presets::N0)
                .secret_key(secret_key)
                // Post-quantum hybrid key exchange first (see `pq_tls`); classical
                // groups only as a fallback for non-harmony relay/pkarr servers.
                .crypto_provider(crate::pq_tls::crypto_provider())
                .alpns(alpns),
        )
        .bind()
        .await
        .map_err(|e| TransportError::Bind(Box::new(e)))?,
    };
    Ok(endpoint)
}

/// Adds mDNS address lookup, so peers on the same network find each other directly.
#[cfg(not(target_os = "ios"))]
fn with_local_discovery(builder: iroh::endpoint::Builder) -> iroh::endpoint::Builder {
    builder.address_lookup(MdnsAddressLookup::builder())
}

/// On iOS mDNS stays off: it sends raw multicast, which an iPhone app may do only with
/// Apple's restricted multicast entitlement. DNS/pkarr lookup and the relays still work.
#[cfg(target_os = "ios")]
fn with_local_discovery(builder: iroh::endpoint::Builder) -> iroh::endpoint::Builder {
    builder
}

/// This endpoint's dialable address (see [`IrohTransport::local_peer_addr`]).
pub(crate) fn endpoint_peer_addr(endpoint: &Endpoint) -> PeerAddr {
    let endpoint_addr = endpoint.addr();
    let mut direct_addrs: Vec<SocketAddr> = endpoint
        .bound_sockets()
        .into_iter()
        .filter(|socket| !socket.ip().is_unspecified())
        .collect();
    for addr in endpoint_addr.ip_addrs() {
        if !direct_addrs.contains(addr) {
            direct_addrs.push(*addr);
        }
    }
    let relay_url = endpoint_addr.relay_urls().next().map(|url| url.to_string());
    PeerAddr {
        endpoint_pubkey: *endpoint.id().as_bytes(),
        direct_addrs,
        relay_url,
    }
}
