//! Peer-to-peer transport over iroh.
//!
//! This crate moves **opaque frames** between peers. A frame is whatever
//! `harmony-crypto` hands us (already-encrypted MLS bytes); transport never
//! looks inside it, never sees plaintext, and never touches an OpenMLS type —
//! the same boundary discipline `harmony-crypto` keeps with OpenMLS. Everything
//! that crosses this crate's public surface is plain bytes plus addressing.
//!
//! # Model
//! - A channel maps to exactly one [`iroh_gossip`] topic. The 32-byte
//!   [`TopicId`] is derived deterministically from the [`ChannelId`] string (see
//!   [`channel_topic`]) so every peer that joins `"general"` lands on the same
//!   topic with no coordination.
//! - An iroh [`Endpoint`] provides QUIC connectivity; [`iroh_gossip`] runs a
//!   pub-sub broadcast tree on top of it. Subscribing to a topic yields a
//!   sender + a stream of inbound messages, which we fan into a single
//!   [`Transport::subscribe`] receiver tagged by channel.
//! - Alongside the broadcast overlay, a **direct, addressed** channel
//!   ([`IrohTransport::send_direct`] / [`IrohTransport::subscribe_direct`]) ships
//!   one opaque blob to one endpoint over its own ALPN. Broadcast cannot address a
//!   single peer (nor reach a non-member that is off the overlay), which
//!   out-of-band key exchange and rejoin catch-up both need; the higher layer
//!   carries those over this channel. Still opaque bytes plus addressing.
//!
//! # Two keys, kept separate (read this before touching identity)
//! The iroh endpoint keypair is a **transport-layer** key. It is NOT the
//! messaging identity (the MLS credential / harmony [`IdentityId`]). Trust comes
//! from MLS at the message layer, never from iroh's authenticated endpoint id.
//! We deliberately do not bind the two here: [`IrohTransport::spawn`] takes a
//! caller-provided endpoint secret key or makes an ephemeral one, and
//! [`IncomingFrame::sender`] is a transport id that a higher layer reconciles
//! against the real author inside the decrypted frame. Binding the endpoint key
//! to an identity is a later design decision; do not shortcut it.
//!
//! [`IdentityId`]: harmony_core_types::IdentityId
//!
//! # Connectivity modes ([`NetMode`])
//! [`IrohTransport::spawn`] takes a [`NetMode`] preset so the same code path
//! serves two very different situations without leaking any raw iroh type:
//! - [`NetMode::Local`] binds loopback only, with relays **disabled** and no
//!   discovery. Two instances on one machine (different data dirs) connect with
//!   zero internet — the same-machine smoke-test path. (Binding all interfaces
//!   here would make each instance advertise the shared public IP, and UDP to
//!   your own public IP hairpins and fails with `EADDRNOTAVAIL`; loopback avoids
//!   that entirely.)
//! - [`NetMode::Internet`] binds all interfaces, **enables** iroh's default
//!   public relays (so cross-NAT peers still reach each other when a direct path
//!   can't be punched), and turns on discovery: mDNS for same-LAN peers plus
//!   DNS/pkarr so dial-by-`EndpointId` works without copy-pasting addresses.
//!
//! In BOTH modes the manual [`PeerAddr`] bootstrap path (the connection string)
//! keeps working as a fallback: a [`MemoryLookup`] address book is always
//! registered alongside whatever discovery the mode enabled.
//!
//! # Still deferred (flagged with TODOs)
//! - No store-and-forward, no offline buffering, no engine wiring. This crate
//!   only ships frames between peers that are online together.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use futures_lite::StreamExt;
use harmony_core_types::ChannelId;
use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::{presets, Connection};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayMode, RelayUrl, SecretKey};
use iroh_blobs::api::Store;
use iroh_blobs::store::fs::options::Options;
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::store::mem::MemStore;
use iroh_blobs::store::{GcConfig, ProtectCb, ProtectOutcome};
use iroh_blobs::{BlobsProtocol, Hash};
use iroh_gossip::api::{Event, GossipSender};
use iroh_gossip::net::Gossip;
use iroh_gossip::proto::TopicId;
use iroh_mdns_address_lookup::MdnsAddressLookup;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{mpsc, watch};

/// Buffer for the aggregate inbound-frame channel handed out by
/// [`Transport::subscribe`]. Frames are dropped from gossip (not from us) if a
/// slow consumer lets this fill, so keep it generously sized.
const INBOUND_CAPACITY: usize = 1024;

/// Domain-separation prefix for [`channel_topic`]. Keeps channel topic ids from
/// ever colliding with other BLAKE3 uses in the workspace (e.g. message ids in
/// `core-types`). Bump the version suffix if the derivation ever changes.
const TOPIC_DOMAIN: &[u8] = b"harmony-channel-topic:v1\0";

/// ALPN for the **direct, addressed** point-to-point delivery channel (see
/// [`IrohTransport::send_direct`]).
///
/// Gossip ([`Transport::broadcast`]) reaches a channel's whole overlay; it
/// cannot address a single peer, and a peer that is not yet a channel member is
/// not even on the overlay. Out-of-band key exchange — a joiner publishing a
/// KeyPackage to an existing member, and that member returning a Welcome — needs
/// exactly that: one opaque blob delivered to one addressed endpoint. This is the
/// smallest real mechanism for it: a one-shot QUIC stream over its own ALPN,
/// disjoint from gossip's. Transport stays opaque — it never interprets the blob.
const DIRECT_ALPN: &[u8] = b"harmony/direct/0";

/// Upper bound on a single direct payload (a KeyPackage / Welcome is a few KB).
/// Caps `read_to_end` so a peer cannot make us buffer unboundedly.
const MAX_DIRECT_BYTES: usize = 1024 * 1024;

/// Single ack byte the receiver writes back so the sender knows its payload
/// reached the inbox before the connection is torn down (prevents truncation).
const DIRECT_ACK: &[u8] = &[1];

/// ALPN for the **profile pull**: a one-shot request/response that fetches one
/// peer's latest signed `ProfileRecord` by [`IdentityId`], out of band from any
/// channel. The request is 32 identity bytes; the response is opaque postcard
/// record bytes (transport never parses them) framed by a 1-byte present-marker.
///
/// This carries the RECORD ONLY — NEVER avatar bytes. Avatar bytes move solely
/// via [`IrohTransport::fetch_blob`] over [`iroh_blobs::ALPN`] (the CORE INVARIANT).
///
/// [`IdentityId`]: harmony_core_types::IdentityId
const PROFILE_ALPN: &[u8] = b"harmony/profile/0";

/// Upper bound on a profile request/response payload. A `ProfileRecord` is well
/// under a KiB; this is a generous cap that bounds `read_to_end`.
const MAX_PROFILE_BYTES: usize = 64 * 1024;

/// How often the on-disk blob store runs garbage collection. Each run reaps every
/// blob NOT in the protected keep-set (see [`IrohTransport::set_protected_blobs`]).
/// The first run is one interval after open, giving the host time to publish the
/// initial keep-set before anything could be swept.
const BLOB_GC_INTERVAL: Duration = Duration::from_secs(60);

/// An inbound, directly-addressed opaque blob, tagged with the transport-level
/// sender that delivered it over [`DIRECT_ALPN`].
///
/// As with [`IncomingFrame::sender`], `sender` is the raw iroh endpoint
/// public-key bytes — a transport id, NOT a messaging [`IdentityId`]. Do not
/// treat it as authentication; the payload (and any reply-to address inside it)
/// is what the higher layer routes on.
///
/// [`IdentityId`]: harmony_core_types::IdentityId
#[derive(Clone, Debug)]
pub struct DirectFrame {
    /// Raw iroh endpoint public-key bytes of the sender.
    pub sender: [u8; 32],
    /// The opaque payload, exactly as sent.
    pub payload: Vec<u8>,
}

/// [`ProtocolHandler`] for [`DIRECT_ALPN`]: accepts one bidirectional stream per
/// connection, reads the whole payload, fans it into the shared direct-inbox
/// channel, then acks so the sender can close cleanly.
#[derive(Debug, Clone)]
struct DirectProtocol {
    inbox: mpsc::Sender<DirectFrame>,
}

impl ProtocolHandler for DirectProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let sender = *connection.remote_id().as_bytes();
        let (mut send, mut recv) = connection
            .accept_bi()
            .await
            .map_err(AcceptError::from_err)?;
        let payload = recv
            .read_to_end(MAX_DIRECT_BYTES)
            .await
            .map_err(AcceptError::from_err)?;
        // Consumer gone -> drop the frame; nothing else to do.
        let _ = self.inbox.send(DirectFrame { sender, payload }).await;
        send.write_all(DIRECT_ACK)
            .await
            .map_err(AcceptError::from_err)?;
        send.finish().map_err(AcceptError::from_err)?;
        // Let the peer read the ack and close before we drop the connection.
        connection.closed().await;
        Ok(())
    }
}

/// Shared map of records we will answer profile pulls with: `IdentityId` bytes ->
/// opaque postcard `ProfileRecord` bytes. The higher layer (runner) populates it
/// via [`IrohTransport::publish_profile_record`]; the [`ProfileProtocol`] reads it.
type ServedProfiles = Arc<Mutex<HashMap<[u8; 32], Vec<u8>>>>;

/// [`ProtocolHandler`] for [`PROFILE_ALPN`]: reads a 32-byte identity request and
/// writes back that identity's latest record bytes (1-byte present-marker, then
/// the opaque postcard bytes) or a single `0` byte for "unknown". Transport never
/// parses the record — it serves opaque bytes only, and NEVER avatar bytes.
#[derive(Debug, Clone)]
struct ProfileProtocol {
    records: ServedProfiles,
}

impl ProtocolHandler for ProfileProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let (mut send, mut recv) = connection
            .accept_bi()
            .await
            .map_err(AcceptError::from_err)?;
        let request = recv.read_to_end(32).await.map_err(AcceptError::from_err)?;
        let mut response = Vec::new();
        if let Ok(identity) = <[u8; 32]>::try_from(request.as_slice()) {
            match lock(&self.records).get(&identity).cloned() {
                Some(bytes) => {
                    response.push(1);
                    response.extend_from_slice(&bytes);
                }
                None => response.push(0),
            }
        } else {
            // Malformed request length: answer "unknown" rather than erroring.
            response.push(0);
        }
        send.write_all(&response)
            .await
            .map_err(AcceptError::from_err)?;
        send.finish().map_err(AcceptError::from_err)?;
        connection.closed().await;
        Ok(())
    }
}

/// A library error wrapped behind one of [`TransportError`]'s typed categories.
///
/// We box the underlying iroh/gossip error as a `dyn Error` source rather than
/// re-exporting concrete iroh types: no raw iroh type crosses this crate's
/// public boundary, but the original message is still preserved in the error
/// chain for logs.
type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Errors surfaced at the transport boundary.
#[derive(Debug, Error)]
pub enum TransportError {
    /// The transport has not been started (or is no longer usable).
    #[error("transport not started")]
    NotStarted,
    /// Broadcast was attempted on a channel whose topic was never joined.
    #[error("gossip topic for channel {0:?} not joined")]
    NotJoined(ChannelId),
    /// Building or binding the iroh endpoint failed.
    #[error("failed to bind iroh endpoint")]
    Bind(#[source] BoxError),
    /// A peer address could not be turned into something dialable (bad endpoint
    /// public-key bytes or relay url).
    #[error("failed to set up peer connection")]
    Connect(#[source] BoxError),
    /// The gossip layer (subscribe / broadcast / receive) failed.
    #[error("gossip error")]
    Gossip(#[source] BoxError),
    /// A content-addressed blob operation (serve / fetch / read-back) failed. The
    /// underlying iroh-blobs error message is preserved as a string (its error
    /// types are not re-exported across this boundary).
    #[error("blob error: {0}")]
    Blob(String),
    /// A fetched blob's verified length did not match the expected length — a
    /// mismatched [`AvatarRef`] or an oversize/decompression abuse attempt. The
    /// bytes are rejected.
    ///
    /// [`AvatarRef`]: harmony_core_types::AvatarRef
    #[error("blob length mismatch: expected {expected} bytes, got {got}")]
    BlobLength { expected: u32, got: u32 },
    /// A fetched blob's BLAKE3 hash did not match the requested hash. Rejected.
    #[error("blob hash mismatch: content does not match the requested hash")]
    BlobHash,
    /// A direct profile-record pull failed (dial / stream / oversize response).
    #[error("profile request error: {0}")]
    Profile(String),
    /// An underlying I/O error.
    #[error("transport io error")]
    Io(#[from] std::io::Error),
}

/// Which connectivity preset [`IrohTransport::spawn`] binds with. See the
/// crate-level "Connectivity modes" docs for the full rationale.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum NetMode {
    /// Loopback-only bind, relays disabled, no discovery. Zero-internet
    /// same-machine smoke test: two instances on one host (different data dirs)
    /// connect over `127.0.0.1`.
    Local,
    /// Bind all interfaces, enable iroh's default public relays, and turn on
    /// discovery (mDNS on the LAN + DNS/pkarr for dial-by-`EndpointId`). The
    /// default — real peer-to-peer use across NATs.
    #[default]
    Internet,
}

impl NetMode {
    /// Name of the environment variable that selects the mode.
    pub const ENV_VAR: &'static str = "HARMONY_NET";

    /// Read the mode from the [`Self::ENV_VAR`] environment variable.
    ///
    /// `"local"` (any case) selects [`NetMode::Local`]; anything else — including
    /// an unset, empty, or unrecognized value — selects the default
    /// [`NetMode::Internet`]. Reading happens here (not in `app`) so the policy
    /// and its vocabulary live in one place.
    pub fn from_env() -> Self {
        match std::env::var(Self::ENV_VAR) {
            Ok(value) if value.trim().eq_ignore_ascii_case("local") => NetMode::Local,
            _ => NetMode::Internet,
        }
    }
}

/// Out-of-band addressing for a peer, so two peers can find each other before
/// any discovery service exists.
///
/// This is the iroh endpoint's address: its public-key bytes plus the direct
/// socket addresses (and optionally a relay url) it can be reached at. It is
/// serde-serializable so it can be copy-pasted / shared by any side channel.
///
/// Note `endpoint_pubkey` is the **transport** key, not a messaging identity —
/// see the crate-level docs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAddr {
    /// Raw iroh endpoint public-key bytes (the `EndpointId`).
    pub endpoint_pubkey: [u8; 32],
    /// Direct socket addresses the endpoint is bound to / reachable at.
    pub direct_addrs: Vec<SocketAddr>,
    /// Optional home-relay url. `None` while relays are disabled (this
    /// milestone); reserved for when relay-assisted connectivity lands.
    pub relay_url: Option<String>,
}

impl PeerAddr {
    /// Build a dialable iroh [`EndpointAddr`] from this address.
    fn to_endpoint_addr(&self) -> Result<EndpointAddr, TransportError> {
        let id = PublicKey::from_bytes(&self.endpoint_pubkey)
            .map_err(|e| TransportError::Connect(Box::new(e)))?;
        let mut addr = EndpointAddr::new(id);
        for socket_addr in &self.direct_addrs {
            addr = addr.with_ip_addr(*socket_addr);
        }
        if let Some(url) = &self.relay_url {
            let relay: RelayUrl = url
                .parse()
                .map_err(|e| TransportError::Connect(Box::new(e)))?;
            addr = addr.with_relay_url(relay);
        }
        Ok(addr)
    }
}

/// An inbound opaque frame, tagged with the channel it arrived on and the
/// transport-level sender.
///
/// `sender` is the raw iroh endpoint public-key bytes of the **delivering
/// neighbor** in the gossip mesh. In a direct (single-hop) swarm that is the
/// original broadcaster; across multiple hops it is whichever neighbor relayed
/// the message to us, NOT necessarily the author. This transport id is distinct
/// from the messaging [`IdentityId`]; the authoritative author lives inside the
/// (still-encrypted) `bytes` and is verified at the MLS layer. Do not treat
/// `sender` as authentication.
///
/// [`IdentityId`]: harmony_core_types::IdentityId
#[derive(Clone, Debug)]
pub struct IncomingFrame {
    /// Channel (gossip topic) the frame arrived on.
    pub channel: ChannelId,
    /// Raw iroh endpoint public-key bytes of the delivering neighbor.
    pub sender: [u8; 32],
    /// The opaque frame payload, exactly as broadcast.
    pub bytes: Vec<u8>,
}

/// Abstract transport. The real impl ([`IrohTransport`]) wraps iroh; a future
/// in-memory fake can implement this trait so `harmony-engine` is testable with
/// no network.
pub trait Transport {
    /// Broadcast an opaque (already-encrypted) frame to a channel's overlay.
    fn broadcast(
        &self,
        channel: &ChannelId,
        frame: Vec<u8>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Take the single aggregate stream of inbound frames across all joined
    /// channels.
    ///
    /// This is single-consumer: the receiver is handed out once. Calling it
    /// again returns an already-closed receiver (it never panics) — hold on to
    /// the first one.
    fn subscribe(&self) -> mpsc::Receiver<IncomingFrame>;
}

/// Per-channel state we keep after joining its gossip topic.
struct ChannelState {
    /// Sender half of the gossip topic, used by [`Transport::broadcast`].
    sender: GossipSender,
    /// Flips to `true` once the topic has at least one neighbor. Lets callers
    /// await connectivity (see [`IrohTransport::wait_joined`]) instead of
    /// sleeping before a first broadcast.
    joined: watch::Receiver<bool>,
    /// Abort handle for the spawned task draining this topic's gossip stream. Held
    /// so a re-subscribe (reconnect) and [`IrohTransport::leave_channel`] can stop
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
/// gossip connections. Each joined channel runs a background task that drains
/// that topic's gossip stream into the shared inbound channel.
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
    /// Receiver half of the direct-inbox channel (see [`Self::subscribe_direct`]).
    /// Single-consumer, handed out once, exactly like [`Self::subscribe`].
    direct_rx: Mutex<Option<mpsc::Receiver<DirectFrame>>>,
    channels: Mutex<HashMap<ChannelId, ChannelState>>,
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
    ) -> Result<Self, TransportError> {
        Self::spawn_with_blobs(mode, secret_key, None).await
    }

    /// Like [`Self::spawn`], but `blobs_dir` selects the blob store backing:
    /// `Some(dir)` uses a durable on-disk [`FsStore`] under `dir` (created if
    /// absent) so served file attachments and avatars persist across restart for
    /// their lifetime; `None` uses an in-memory store (tests / loopback).
    pub async fn spawn_with_blobs(
        mode: NetMode,
        secret_key: Option<[u8; 32]>,
        blobs_dir: Option<std::path::PathBuf>,
    ) -> Result<Self, TransportError> {
        let secret_key_provided = secret_key.is_some();
        let secret_key = match secret_key {
            Some(bytes) => SecretKey::from_bytes(&bytes),
            None => SecretKey::generate(),
        };

        let endpoint = match mode {
            // Loopback only, relays off, no discovery. `clear_ip_transports`
            // drops the builder's default `0.0.0.0` + `[::]` unspecified sockets
            // so the ONLY bound socket is loopback — nothing touches the network.
            NetMode::Local => Endpoint::builder(presets::Minimal)
                .secret_key(secret_key)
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
            // each other directly.
            NetMode::Internet => Endpoint::builder(presets::N0)
                .secret_key(secret_key)
                .address_lookup(MdnsAddressLookup::builder())
                .bind()
                .await
                .map_err(|e| TransportError::Bind(Box::new(e)))?,
        };

        // Register a manual address book on the endpoint and keep a handle so
        // join_channel can teach it about bootstrap peers later. This is the
        // connection-string fallback, present in BOTH modes alongside whatever
        // discovery the mode enabled.
        let lookup = MemoryLookup::new();
        endpoint
            .address_lookup()
            .map_err(|e| TransportError::Bind(Box::new(e)))?
            .add(lookup.clone());

        let gossip = Gossip::builder().spawn(endpoint.clone());

        // The direct-delivery inbox: its protocol handler fans accepted blobs
        // into a single receiver, mirroring the gossip inbound channel.
        let (direct_tx, direct_rx) = mpsc::channel(INBOUND_CAPACITY);

        // Content-addressed blob store + its protocol (avatars + files ride this),
        // and the profile-pull responder. Both register their own ALPN on the same
        // router, alongside gossip and the direct channel. The store is durable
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
                    interval: BLOB_GC_INTERVAL,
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
            channels: Mutex::new(HashMap::new()),
            blobs,
            protected_blobs,
            served_profiles,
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
        let endpoint_addr = self.endpoint.addr();
        let mut direct_addrs: Vec<SocketAddr> = self
            .endpoint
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
            endpoint_pubkey: *self.endpoint.id().as_bytes(),
            direct_addrs,
            relay_url,
        }
    }

    /// Join a channel's gossip topic, seeding the swarm with `bootstrap_peers`.
    ///
    /// Returns as soon as the subscription is registered; it does NOT block on
    /// connectivity (the first peer of a channel has no one to connect to). Use
    /// [`Self::wait_joined`] to await a neighbor before the first broadcast.
    pub async fn join_channel(
        &self,
        channel: &ChannelId,
        bootstrap_peers: &[PeerAddr],
    ) -> Result<(), TransportError> {
        let topic = channel_topic(channel);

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
        let channel_id = channel.clone();

        // Drain this topic's gossip stream into the shared inbound channel,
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
                // per-channel connection indicator (`connection_status`). Only emit
                // on an actual transition so watchers are not woken spuriously.
                let connected = receiver.neighbors().next().is_some();
                if *joined_tx.borrow() != connected {
                    tracing::debug!(
                        channel = ?channel_id,
                        connected,
                        "gossip topic connectivity changed"
                    );
                    let _ = joined_tx.send(connected);
                }

                if let Event::Received(message) = event {
                    let frame = IncomingFrame {
                        channel: channel_id.clone(),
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

        // Replace any prior subscription for this channel (a reconnect re-subscribes
        // the same topic): abort the old draining task so it does not linger holding
        // a stale receiver, then install the new state. Dropping the old `sender`
        // (via `insert`) plus aborting the old task releases both halves of the old
        // topic.
        let mut channels = lock(&self.channels);
        if let Some(old) = channels.insert(
            channel.clone(),
            ChannelState {
                sender,
                joined: joined_rx,
                task: task.abort_handle(),
            },
        ) {
            old.task.abort();
        }
        Ok(())
    }

    /// Leave `channel`'s overlay: stop draining its gossip stream and drop our
    /// ability to broadcast to it. Aborting the draining task drops the receiver
    /// half and removing the [`ChannelState`] drops the sender half, so the gossip
    /// topic is released (unsubscribed). Idempotent: leaving a channel we never
    /// joined is a no-op. Local only — peers are not notified.
    pub async fn leave_channel(&self, channel: &ChannelId) {
        if let Some(state) = lock(&self.channels).remove(channel) {
            state.task.abort();
        }
    }

    /// Await until `channel` has at least one neighbor (initial connectivity).
    ///
    /// Resolves immediately if already connected. Errors with
    /// [`TransportError::NotJoined`] if the channel was never joined. Callers
    /// should wrap this in their own timeout.
    pub async fn wait_joined(&self, channel: &ChannelId) -> Result<(), TransportError> {
        let mut joined = lock(&self.channels)
            .get(channel)
            .map(|state| state.joined.clone())
            .ok_or_else(|| TransportError::NotJoined(channel.clone()))?;
        joined
            .wait_for(|connected| *connected)
            .await
            .map_err(|e| TransportError::Gossip(Box::new(e)))?;
        Ok(())
    }

    /// A [`watch::Receiver`] of `channel`'s LIVE connectivity (true with >=1 gossip
    /// neighbor, false at 0), for a per-channel online/offline indicator. `None` if
    /// the channel was never joined. The current value is readable immediately and
    /// `changed()` resolves on each transition.
    pub fn connection_status(&self, channel: &ChannelId) -> Option<watch::Receiver<bool>> {
        lock(&self.channels)
            .get(channel)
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
    /// from any channel overlay.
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

    /// Fetch a FILE blob `hash` from `provider`. Like [`Self::fetch_blob`] but
    /// capped at [`MAX_FILE_BYTES`](harmony_core_types::MAX_FILE_BYTES) (not the
    /// smaller avatar cap), for general attachments. `expected_len` is the
    /// [`FileRef`](harmony_core_types::FileRef)'s committed size; it is rejected up
    /// front if it exceeds the cap, and the fetched bytes are rejected on a
    /// length-or-hash mismatch. iroh-blobs bao-verifies the stream against `hash` as
    /// it arrives, so we never buffer more than the hash's true preimage. Fetched
    /// blobs are left UNtagged (a collectable cache).
    pub async fn fetch_file(
        &self,
        provider: &PeerAddr,
        hash: [u8; 32],
        expected_len: u64,
    ) -> Result<Vec<u8>, TransportError> {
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
        if bytes.len() as u64 != expected_len {
            return Err(TransportError::BlobLength {
                expected: report_len,
                got: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
            });
        }
        if Hash::new(&bytes) != hash {
            return Err(TransportError::BlobHash);
        }
        Ok(bytes.to_vec())
    }

    /// Read a blob's bytes from the LOCAL store (an avatar/file we serve or have
    /// fetched), or `None` if we do not hold it. Does not touch the network.
    pub async fn read_blob(&self, hash: [u8; 32]) -> Option<Vec<u8>> {
        self.blobs
            .blobs()
            .get_bytes(Hash::from(hash))
            .await
            .ok()
            .map(|bytes| bytes.to_vec())
    }

    // === Profile-record pull (out-of-channel, by IdentityId) ===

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

    /// Gracefully tear the transport down: stop the accept loop and close the
    /// endpoint. Idempotent — safe to call more than once.
    pub async fn shutdown(&self) {
        let _ = self.router.shutdown().await;
        self.endpoint.close().await;
    }
}

impl Transport for IrohTransport {
    fn broadcast(
        &self,
        channel: &ChannelId,
        frame: Vec<u8>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        // Resolve the sender synchronously so we never hold the lock across an
        // await, and so the returned future owns everything it needs (Send).
        let channel = channel.clone();
        let sender = lock(&self.channels)
            .get(&channel)
            .map(|state| state.sender.clone());
        async move {
            let sender = sender.ok_or(TransportError::NotJoined(channel))?;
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

/// Derive the gossip [`TopicId`] for a channel.
///
/// `TopicId = BLAKE3(TOPIC_DOMAIN || channel_id_utf8)`. Deterministic and
/// keyless, so every peer that joins the same channel name computes the same
/// 32-byte topic without any coordination. The domain-separation prefix keeps
/// these bytes disjoint from other BLAKE3 uses in the workspace.
pub fn channel_topic(channel: &ChannelId) -> TopicId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(TOPIC_DOMAIN);
    hasher.update(channel.0.as_bytes());
    TopicId::from_bytes(*hasher.finalize().as_bytes())
}

/// Lock a mutex, recovering the guard if a previous holder panicked.
///
/// Our non-test code never panics while holding these locks, so poisoning
/// cannot actually happen; recovering the guard simply avoids an `unwrap`.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    /// Generous wall-clock budget for real-network handshakes in-process. Long
    /// enough not to be flaky in CI, short enough that a hang fails loudly.
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    fn channel(name: &str) -> ChannelId {
        ChannelId(name.to_string())
    }

    /// Two in-process endpoints, manually bootstrapped to each other, round-trip
    /// an opaque frame over channel "general".
    #[tokio::test]
    async fn two_endpoint_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let alice = IrohTransport::spawn(NetMode::Local, None).await?;
        let bob = IrohTransport::spawn(NetMode::Local, None).await?;

        let alice_addr = alice.local_peer_addr();
        let bob_addr = bob.local_peer_addr();

        let general = channel("general");

        // Each joins, seeding the other as bootstrap. join_channel is
        // non-blocking, so both subscriptions register before either connects.
        alice
            .join_channel(&general, std::slice::from_ref(&bob_addr))
            .await?;
        bob.join_channel(&general, std::slice::from_ref(&alice_addr))
            .await?;

        let mut bob_inbox = bob.subscribe();

        // Await connectivity on both sides before broadcasting (no sleeps).
        timeout(TEST_TIMEOUT, alice.wait_joined(&general)).await??;
        timeout(TEST_TIMEOUT, bob.wait_joined(&general)).await??;

        let payload = b"opaque-mls-ciphertext".to_vec();
        alice.broadcast(&general, payload.clone()).await?;

        let frame = timeout(TEST_TIMEOUT, bob_inbox.recv())
            .await?
            .ok_or("inbound channel closed before a frame arrived")?;

        assert_eq!(frame.channel, general, "frame tagged with wrong channel");
        assert_eq!(
            frame.bytes, payload,
            "frame bytes were not preserved exactly"
        );
        assert_eq!(
            frame.sender, alice_addr.endpoint_pubkey,
            "frame not tagged with the sender's endpoint key"
        );
        Ok(())
    }

    /// A directly-addressed blob reaches exactly the addressed peer's direct
    /// inbox, tagged with the sender's endpoint key, with no gossip topic joined
    /// at all.
    #[tokio::test]
    async fn direct_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let alice = IrohTransport::spawn(NetMode::Local, None).await?;
        let bob = IrohTransport::spawn(NetMode::Local, None).await?;

        let alice_addr = alice.local_peer_addr();
        let bob_addr = bob.local_peer_addr();

        let mut bob_direct = bob.subscribe_direct();

        let payload = b"opaque-key-package".to_vec();
        timeout(TEST_TIMEOUT, alice.send_direct(&bob_addr, payload.clone())).await??;

        let frame = timeout(TEST_TIMEOUT, bob_direct.recv())
            .await?
            .ok_or("direct inbox closed before a blob arrived")?;
        assert_eq!(frame.payload, payload, "direct payload not preserved");
        assert_eq!(
            frame.sender, alice_addr.endpoint_pubkey,
            "direct blob not tagged with the sender's endpoint key"
        );
        Ok(())
    }

    /// A frame broadcast on a channel B never joined must not reach B's
    /// receiver, which is scoped to "general".
    #[tokio::test]
    async fn channel_isolation() -> Result<(), Box<dyn std::error::Error>> {
        let alice = IrohTransport::spawn(NetMode::Local, None).await?;
        let bob = IrohTransport::spawn(NetMode::Local, None).await?;

        let alice_addr = alice.local_peer_addr();
        let bob_addr = bob.local_peer_addr();

        let general = channel("general");
        let random = channel("random");

        // Both share "general"; only Alice also joins "random".
        alice
            .join_channel(&general, std::slice::from_ref(&bob_addr))
            .await?;
        bob.join_channel(&general, std::slice::from_ref(&alice_addr))
            .await?;
        alice
            .join_channel(&random, std::slice::from_ref(&bob_addr))
            .await?;

        let mut bob_inbox = bob.subscribe();

        timeout(TEST_TIMEOUT, alice.wait_joined(&general)).await??;
        timeout(TEST_TIMEOUT, bob.wait_joined(&general)).await??;

        let leaked = b"should-stay-on-random".to_vec();
        let expected = b"belongs-on-general".to_vec();

        // Broadcast the isolated frame first, then a control frame on the shared
        // channel. Bob receives the control frame; the "random" frame must never
        // appear, because Bob is not subscribed to that topic at all.
        alice.broadcast(&random, leaked.clone()).await?;
        alice.broadcast(&general, expected.clone()).await?;

        loop {
            let frame = timeout(TEST_TIMEOUT, bob_inbox.recv())
                .await?
                .ok_or("inbound channel closed before the control frame arrived")?;
            assert_ne!(
                frame.bytes, leaked,
                "a frame from an unjoined channel leaked to the general receiver"
            );
            if frame.channel == general && frame.bytes == expected {
                break;
            }
        }
        Ok(())
    }

    /// Broadcasting on a never-joined channel surfaces NotJoined, never panics.
    #[tokio::test]
    async fn broadcast_without_join_is_not_joined() -> Result<(), Box<dyn std::error::Error>> {
        let alice = IrohTransport::spawn(NetMode::Local, None).await?;
        let general = channel("general");

        let err = alice
            .broadcast(&general, b"no-topic-here".to_vec())
            .await
            .expect_err("broadcast on an unjoined channel must fail");

        match err {
            TransportError::NotJoined(got) => assert_eq!(got, general),
            other => panic!("expected NotJoined, got {other:?}"),
        }
        Ok(())
    }

    /// REPRO (H1): the iroh endpoint key is the *transport identity*. When
    /// [`IrohTransport::spawn`] is given `None` (exactly what `harmony-app` passes
    /// — see `crates/app/src/main.rs`, `IrohTransport::spawn(net, None)`), each
    /// spawn calls `SecretKey::generate()`, so the `EndpointId` (= the Ed25519
    /// public key derived from that secret) is DIFFERENT every launch. That is why
    /// a restarted peer is undiscoverable to its old peers: they know its previous
    /// `EndpointId`, and the connection string it published is now stale. This test
    /// fails the moment that instability is removed, documenting the bug.
    #[tokio::test]
    async fn endpoint_id_is_ephemeral_when_secret_key_is_none(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Two independent launches with no persisted key — the app's current path.
        let first = IrohTransport::spawn(NetMode::Local, None).await?;
        let first_id = first.local_peer_addr().endpoint_pubkey;
        first.shutdown().await;

        let second = IrohTransport::spawn(NetMode::Local, None).await?;
        let second_id = second.local_peer_addr().endpoint_pubkey;
        second.shutdown().await;

        assert_ne!(
            first_id, second_id,
            "with secret_key=None the EndpointId is regenerated each launch — a \
             restarted peer is no longer addressable under its previous identity"
        );
        Ok(())
    }

    /// The fix shape (for the diagnosis, not yet wired into the app): persisting
    /// the endpoint secret and feeding it back as `Some(bytes)` yields a STABLE
    /// `EndpointId` across launches — so discovery / a published connection string
    /// keep resolving to the same peer after a restart. This proves the remedy is
    /// purely about key persistence, with no change to the transport surface.
    #[tokio::test]
    async fn endpoint_id_is_stable_when_secret_key_is_persisted(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let secret = [7u8; 32];

        let first = IrohTransport::spawn(NetMode::Local, Some(secret)).await?;
        let first_id = first.local_peer_addr().endpoint_pubkey;
        first.shutdown().await;

        let second = IrohTransport::spawn(NetMode::Local, Some(secret)).await?;
        let second_id = second.local_peer_addr().endpoint_pubkey;
        second.shutdown().await;

        assert_eq!(
            first_id, second_id,
            "the same persisted endpoint secret must yield the same EndpointId \
             across restarts (EndpointId is the deterministic Ed25519 public key)"
        );
        Ok(())
    }

    /// The per-channel connectivity watch reflects CURRENT neighbor presence: it
    /// goes `false -> true` when a neighbor appears and `true -> false` when the
    /// only neighbor leaves (it does NOT latch). This backs the live connection
    /// indicator.
    #[tokio::test]
    async fn connection_status_tracks_neighbor_up_and_down(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let alice = IrohTransport::spawn(NetMode::Local, None).await?;
        let bob = IrohTransport::spawn(NetMode::Local, None).await?;
        let alice_addr = alice.local_peer_addr();
        let bob_addr = bob.local_peer_addr();
        let general = channel("general");

        alice
            .join_channel(&general, std::slice::from_ref(&bob_addr))
            .await?;
        bob.join_channel(&general, std::slice::from_ref(&alice_addr))
            .await?;

        let mut status = alice
            .connection_status(&general)
            .ok_or("a joined channel exposes connection status")?;

        // Up: a neighbor appears.
        timeout(TEST_TIMEOUT, status.wait_for(|c| *c)).await??;

        // Down: Bob leaves; Alice's only neighbor goes away, so the watch resets to
        // false — proving the watch is current, not latched.
        bob.shutdown().await;
        drop(bob);
        timeout(TEST_TIMEOUT, status.wait_for(|c| !*c)).await??;

        Ok(())
    }

    /// serve_blob on one endpoint, fetch_blob from a second: the bytes come back
    /// byte-identical and their BLAKE3 equals the returned content hash.
    #[tokio::test]
    async fn serve_then_fetch_blob_round_trips() -> Result<(), Box<dyn std::error::Error>> {
        let alice = IrohTransport::spawn(NetMode::Local, None).await?;
        let bob = IrohTransport::spawn(NetMode::Local, None).await?;
        let alice_addr = alice.local_peer_addr();

        let payload = b"normalized-avatar-bytes".repeat(10);
        let hash = alice.serve_blob(payload.clone()).await?;
        assert_eq!(
            &hash,
            blake3::hash(&payload).as_bytes(),
            "serve_blob returns the BLAKE3 content hash"
        );

        let len = payload.len() as u32;
        let fetched = timeout(TEST_TIMEOUT, bob.fetch_blob(&alice_addr, hash, len)).await??;
        assert_eq!(fetched, payload, "fetched bytes are byte-identical");
        assert_eq!(
            blake3::hash(&fetched).as_bytes(),
            &hash,
            "fetched bytes hash to the requested hash"
        );
        Ok(())
    }

    /// serve_blob a file-sized payload on one endpoint, fetch_file from a second:
    /// the larger file cap is honoured and the bytes round-trip byte-identically.
    #[tokio::test]
    async fn serve_then_fetch_file_round_trips() -> Result<(), Box<dyn std::error::Error>> {
        let alice = IrohTransport::spawn(NetMode::Local, None).await?;
        let bob = IrohTransport::spawn(NetMode::Local, None).await?;
        let alice_addr = alice.local_peer_addr();

        // ~512 KiB — well over the avatar cap, well under the file cap.
        let payload = b"file-attachment-bytes".repeat(25_000);
        let hash = alice.serve_blob(payload.clone()).await?;

        let len = payload.len() as u64;
        let fetched = timeout(TEST_TIMEOUT, bob.fetch_file(&alice_addr, hash, len)).await??;
        assert_eq!(fetched, payload, "fetched file bytes are byte-identical");
        assert_eq!(blake3::hash(&fetched).as_bytes(), &hash);
        Ok(())
    }

    /// fetch_file rejects a commitment over the file cap up front, never streaming.
    #[tokio::test]
    async fn fetch_file_rejects_oversize_commitment() -> Result<(), Box<dyn std::error::Error>> {
        let bob = IrohTransport::spawn(NetMode::Local, None).await?;
        let alice = IrohTransport::spawn(NetMode::Local, None).await?;
        let result = bob
            .fetch_file(
                &alice.local_peer_addr(),
                [7u8; 32],
                harmony_core_types::MAX_FILE_BYTES + 1,
            )
            .await;
        assert!(matches!(result, Err(TransportError::BlobLength { .. })));
        Ok(())
    }

    /// fetch_blob of a hash no provider holds returns a typed error, never a hang
    /// or panic.
    #[tokio::test]
    async fn fetch_unknown_blob_is_typed_error() -> Result<(), Box<dyn std::error::Error>> {
        let alice = IrohTransport::spawn(NetMode::Local, None).await?;
        let bob = IrohTransport::spawn(NetMode::Local, None).await?;
        let alice_addr = alice.local_peer_addr();

        let result = timeout(TEST_TIMEOUT, bob.fetch_blob(&alice_addr, [9u8; 32], 16)).await?;
        assert!(
            matches!(result, Err(TransportError::Blob(_))),
            "unknown hash must be a typed Blob error, got {result:?}"
        );
        Ok(())
    }

    /// fetch_blob whose expected length disagrees with the served blob is rejected
    /// with [`TransportError::BlobLength`].
    #[tokio::test]
    async fn fetch_blob_rejects_wrong_expected_len() -> Result<(), Box<dyn std::error::Error>> {
        let alice = IrohTransport::spawn(NetMode::Local, None).await?;
        let bob = IrohTransport::spawn(NetMode::Local, None).await?;
        let alice_addr = alice.local_peer_addr();

        let payload = b"some-bytes".to_vec();
        let hash = alice.serve_blob(payload.clone()).await?;
        let wrong = payload.len() as u32 + 1;
        let result = timeout(TEST_TIMEOUT, bob.fetch_blob(&alice_addr, hash, wrong)).await?;
        assert!(
            matches!(result, Err(TransportError::BlobLength { .. })),
            "a length mismatch must be rejected, got {result:?}"
        );
        Ok(())
    }

    /// A profile pull returns the published record bytes for a known identity and
    /// `None` for an unknown one — and never carries avatar bytes.
    #[tokio::test]
    async fn profile_pull_round_trips_and_unknown_is_none() -> Result<(), Box<dyn std::error::Error>>
    {
        let alice = IrohTransport::spawn(NetMode::Local, None).await?;
        let bob = IrohTransport::spawn(NetMode::Local, None).await?;
        let alice_addr = alice.local_peer_addr();

        let id = [3u8; 32];
        let record = b"opaque-postcard-profile-record".to_vec();
        alice.publish_profile_record(id, record.clone());

        let got = timeout(TEST_TIMEOUT, bob.fetch_profile(&alice_addr, id)).await??;
        assert_eq!(got, Some(record), "published record is returned verbatim");

        let none = timeout(TEST_TIMEOUT, bob.fetch_profile(&alice_addr, [4u8; 32])).await??;
        assert_eq!(none, None, "an unknown identity yields None");
        Ok(())
    }

    /// The topic derivation is deterministic per channel name and distinct
    /// across names — no network needed.
    #[test]
    fn topic_derivation_is_deterministic_and_distinct() {
        let a1 = channel_topic(&channel("general"));
        let a2 = channel_topic(&channel("general"));
        let b = channel_topic(&channel("random"));
        assert_eq!(a1.as_bytes(), a2.as_bytes(), "same name -> same topic");
        assert_ne!(
            a1.as_bytes(),
            b.as_bytes(),
            "different name -> different topic"
        );
    }
}
