//! Connectivity presets, peer addressing, the inbound-frame type, and the
//! abstract `Transport` trait — transport's public configuration surface.

use std::future::Future;
use std::net::SocketAddr;

use harmony_core_types::ChannelId;
use iroh::{EndpointAddr, PublicKey, RelayUrl};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::error::TransportError;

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
    pub(crate) fn to_endpoint_addr(&self) -> Result<EndpointAddr, TransportError> {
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
