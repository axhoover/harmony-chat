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

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use harmony_core_types::ChannelId;
use iroh_gossip::proto::TopicId;

/// Buffer for the aggregate inbound-frame channel handed out by
/// [`Transport::subscribe`]. Frames are dropped from gossip (not from us) if a
/// slow consumer lets this fill, so keep it generously sized.
pub(crate) const INBOUND_CAPACITY: usize = 1024;

/// Domain-separation prefix for [`channel_topic`]. Keeps channel topic ids from
/// ever colliding with other BLAKE3 uses in the workspace (e.g. message ids in
/// `core-types`). Bump the version suffix if the derivation ever changes.
pub(crate) const TOPIC_DOMAIN: &[u8] = b"harmony-channel-topic:v1\0";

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
pub(crate) const DIRECT_ALPN: &[u8] = b"harmony/direct/0";

/// Upper bound on a single direct payload (a KeyPackage / Welcome is a few KB).
/// Caps `read_to_end` so a peer cannot make us buffer unboundedly.
pub(crate) const MAX_DIRECT_BYTES: usize = 1024 * 1024;

/// Single ack byte the receiver writes back so the sender knows its payload
/// reached the inbox before the connection is torn down (prevents truncation).
pub(crate) const DIRECT_ACK: &[u8] = &[1];

/// ALPN for the **profile pull**: a one-shot request/response that fetches one
/// peer's latest signed `ProfileRecord` by [`IdentityId`], out of band from any
/// channel. The request is 32 identity bytes; the response is opaque postcard
/// record bytes (transport never parses them) framed by a 1-byte present-marker.
///
/// This carries the RECORD ONLY — NEVER avatar bytes. Avatar bytes move solely
/// via [`IrohTransport::fetch_blob`] over [`iroh_blobs::ALPN`] (the CORE INVARIANT).
///
/// [`IdentityId`]: harmony_core_types::IdentityId
pub(crate) const PROFILE_ALPN: &[u8] = b"harmony/profile/0";

/// Upper bound on a profile request/response payload. A `ProfileRecord` is well
/// under a KiB; this is a generous cap that bounds `read_to_end`.
pub(crate) const MAX_PROFILE_BYTES: usize = 64 * 1024;

/// How often the on-disk blob store runs garbage collection. Each run reaps every
/// blob NOT in the protected keep-set (see [`IrohTransport::set_protected_blobs`]).
/// The first run is one interval after open, giving the host time to publish the
/// initial keep-set before anything could be swept.
pub(crate) const BLOB_GC_INTERVAL: Duration = Duration::from_secs(60);

/// ALPN for the **real-time media carrier** (see [`IrohTransport::connect_media`]).
///
/// Unlike [`DIRECT_ALPN`] (one-shot request/response) this is a LONG-LIVED,
/// mutually-ATTESTED per-peer connection that carries one unidirectional QUIC
/// stream PER MEDIA FRAME — the MoQ pattern iroh recommends for real-time media.
/// Each whole (already-SFrame-encrypted) frame is one stream, so there is no
/// MTU fragmentation: write the frame, finish, done. The connection's accept
/// handler ([`MediaProtocol`]) runs the attestation handshake first and then
/// receives frames for the connection's whole life, tagging each with the
/// AUTHENTICATED sender [`IdentityId`].
pub(crate) const MEDIA_ALPN: &[u8] = b"harmony/media/0";

/// Upper bound on a single media frame on the wire. Bounds the receive-side
/// `read_to_end` so a peer cannot make us buffer unboundedly, and is checked on
/// send so we never open a stream for an oversize frame. A frame is a whole
/// encoded (SFrame) media unit — a voice packet is tiny; a screen keyframe is the
/// large end — so this is sized generously above a keyframe. (The engine-side
/// `MediaConfig.max_datagram_payload` is set LARGE so `media-core` never fragments
/// — that wiring is the runner-assembly milestone, DEFERRED.md #55.)
pub(crate) const MAX_MEDIA_FRAME_BYTES: usize = 1024 * 1024;

/// Per-peer cap on retained in-flight media send streams (crude FIFO
/// backpressure). When a [`IrohTransport::send_media_frame`] would exceed this,
/// the OLDEST stream is reset rather than letting unsent streams grow unboundedly
/// — the reset frame may be lost, which is acceptable for real-time media (it is
/// what bounds memory when frames are produced faster than the link drains).
pub(crate) const MEDIA_MAX_INFLIGHT_STREAMS: usize = 64;

/// Upper bound on one attestation-handshake control message (a 32-byte challenge
/// or a ~97-byte postcard [`Attestation`]). Bounds the framed control-stream reads
/// so a peer cannot make us buffer unboundedly during setup.
pub(crate) const MAX_HANDSHAKE_MSG_BYTES: usize = 1024;

mod config;
mod error;
mod iroh;
mod protocols;

pub use config::{IncomingFrame, NetMode, PeerAddr, Transport};
pub use error::TransportError;
pub use iroh::IrohTransport;
pub use protocols::{DirectFrame, DynSigner, MediaInbound};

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
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
