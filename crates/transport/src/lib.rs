//! Peer-to-peer transport over iroh.
//!
//! This crate moves **opaque frames** between peers. A frame is whatever
//! `harmony-crypto` hands us (already-encrypted MLS bytes); transport never
//! looks inside it, never sees plaintext, and never touches an OpenMLS type —
//! the same boundary discipline `harmony-crypto` keeps with OpenMLS. Everything
//! that crosses this crate's public surface is plain bytes plus addressing.
//!
//! # Model
//! - A space maps to exactly one [`iroh_gossip`] topic. The 32-byte
//!   [`TopicId`] is derived (see [`space_topic`]) from the [`SpaceId`] string
//!   AND the space's random [`TopicKey`], which members learn only on admission
//!   (DEFERRED.md #105). So two unrelated spaces that share a name land on
//!   DIFFERENT topics, and a topic is unguessable from the name alone.
//! - An iroh [`Endpoint`] provides QUIC connectivity; [`iroh_gossip`] runs a
//!   pub-sub broadcast tree on top of it. Subscribing to a topic yields a
//!   sender + a stream of inbound messages, which we fan into a single
//!   [`Transport::subscribe`] receiver tagged by space.
//! - Alongside the broadcast overlay, a **direct, addressed** space
//!   ([`IrohTransport::send_direct`] / [`IrohTransport::subscribe_direct`]) ships
//!   one opaque blob to one endpoint over its own ALPN. Broadcast cannot address a
//!   single peer (nor reach a non-member that is off the overlay), which
//!   out-of-band key exchange and rejoin catch-up both need; the higher layer
//!   carries those over this space. Still opaque bytes plus addressing.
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

use harmony_core_types::SpaceId;
use iroh_gossip::proto::TopicId;

/// Buffer for the aggregate inbound-frame space handed out by
/// [`Transport::subscribe`]. Frames are dropped from gossip (not from us) if a
/// slow consumer lets this fill, so keep it generously sized.
pub(crate) const INBOUND_CAPACITY: usize = 1024;

/// Domain-separation prefix for [`space_topic`]. Keeps space topic ids from
/// ever colliding with other BLAKE3 uses in the workspace (e.g. message ids in
/// `core-types`). `v2` = the keyed derivation (DEFERRED.md #105); the keyless
/// `v1` name-only topic was removed outright (no backward compatibility).
pub(crate) const TOPIC_DOMAIN: &[u8] = b"harmony-space-topic:v3\0";

/// ALPN for the **direct, addressed** point-to-point delivery space (see
/// [`IrohTransport::send_direct`]).
///
/// Gossip ([`Transport::broadcast`]) reaches a space's whole overlay; it
/// cannot address a single peer, and a peer that is not yet a space member is
/// not even on the overlay. Out-of-band key exchange — a joiner publishing a
/// KeyPackage to an existing member, and that member returning a Welcome — needs
/// exactly that: one opaque blob delivered to one addressed endpoint. This is the
/// smallest real mechanism for it: a one-shot QUIC stream over its own ALPN,
/// disjoint from gossip's. Transport stays opaque — it never interprets the blob.
pub(crate) const DIRECT_ALPN: &[u8] = b"harmony/direct/0";

/// Upper bound on a single direct payload. Caps `read_to_end` so a peer cannot
/// make us buffer unboundedly; a larger payload is never delivered. The largest
/// payload is a Welcome, which carries the whole ratchet tree: with hybrid
/// Ed25519 + ML-DSA-44 leaves (~13 KB each: credential, keys, signature) it is
/// ~31 KB at 2 members, ~215 KB at 16 and ~834 KB at 64. 4 MiB keeps a Welcome
/// deliverable to ~300 members, past the gossip commit limit (DEFERRED.md #108).
/// A KeyPackage is ~16.5 KB; a catch-up batch is byte-bounded well under this
/// (the engine's `catch_up_direct_budget`).
pub const MAX_DIRECT_BYTES: usize = 4 * 1024 * 1024;

/// The per-message cap we configure on iroh-gossip
/// (`Gossip::builder().max_message_size`): 256 KiB, up from the library's 4 KiB
/// default. It counts the whole encoded protocol message, of which our payload is
/// one field, and every peer must use the same value (a receiver drops a larger
/// frame).
///
/// Why so large: MLS handshake frames ride gossip, and with the post-quantum
/// X-Wing ciphersuite every HPKE public key is 1 216 bytes and every HPKE
/// ciphertext 1 120 bytes (vs 32 / 32 with DHKEM-X25519). Measured on the pinned
/// OpenMLS: an add commit is ~5.5 KB in a 2-member space, ~26 KB at 16 members
/// and ~85 KB at 64, so the old 4 KiB cap would refuse every commit. 256 KiB
/// keeps add commits deliverable up to roughly 200 members (DEFERRED.md #108).
/// The read side only buffers what a frame actually carries, so a bigger cap
/// costs nothing for ordinary small chat frames.
pub const GOSSIP_MAX_MESSAGE_BYTES: usize = 256 * 1024;

/// The largest broadcast payload we rely on fitting [`GOSSIP_MAX_MESSAGE_BYTES`].
/// iroh-gossip spends some of that cap on its own framing (message id, enum tags,
/// length prefix, delivery scope) and rejects an encoding `>=` the cap; 128 bytes
/// below the cap leaves room for that framing (it measured 39 bytes against the
/// pinned `iroh-gossip =0.101.0`); `broadcast_of_the_max_payload_is_delivered`
/// checks this bound against the real library.
pub const MAX_GOSSIP_PAYLOAD_BYTES: usize = GOSSIP_MAX_MESSAGE_BYTES - 128;

/// Single ack byte the receiver writes back so the sender knows its payload
/// reached the inbox before the connection is torn down (prevents truncation).
pub(crate) const DIRECT_ACK: &[u8] = &[1];

/// ALPN for the **profile pull**: a one-shot request/response that fetches one
/// peer's latest signed `ProfileRecord` by [`IdentityId`], out of band from any
/// space. The request is 32 identity bytes; the response is opaque postcard
/// record bytes (transport never parses them) framed by a 1-byte present-marker.
///
/// This carries the RECORD ONLY — NEVER avatar bytes. Avatar bytes move solely
/// via [`IrohTransport::fetch_blob`] over [`iroh_blobs::ALPN`] (the CORE INVARIANT).
///
/// [`IdentityId`]: harmony_core_types::IdentityId
pub(crate) const PROFILE_ALPN: &[u8] = b"harmony/profile/0";

/// Upper bound on a profile request/response payload: a `ProfileRecord` (~4 KB
/// with its hybrid key and signature) plus the account record the answer carries
/// (at most `harmony_account::MAX_RECORD_BYTES`, 224 KiB), with margin. Bounds
/// `read_to_end`.
pub(crate) const MAX_PROFILE_BYTES: usize = 256 * 1024;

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
/// — that wiring is the runner-assembly milestone, DEFERRED.md.)
pub(crate) const MAX_MEDIA_FRAME_BYTES: usize = 1024 * 1024;

/// Per-peer cap on retained in-flight media send streams (crude FIFO
/// backpressure). When a [`IrohTransport::send_media_frame`] would exceed this,
/// the OLDEST stream is reset rather than letting unsent streams grow unboundedly
/// — the reset frame may be lost, which is acceptable for real-time media (it is
/// what bounds memory when frames are produced faster than the link drains).
pub(crate) const MEDIA_MAX_INFLIGHT_STREAMS: usize = 64;

/// A snapshot of one attested media connection's health, read for the sender's
/// adaptive screen-share quality ([`IrohTransport::media_link_stats`]). Counters are
/// cumulative for the connection's life; the caller diffs two snapshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaLinkStats {
    /// The selected path's current round-trip estimate.
    pub rtt: std::time::Duration,
    /// QUIC packets sent on the connection so far.
    pub sent_packets: u64,
    /// QUIC packets declared lost on the connection so far.
    pub lost_packets: u64,
}

/// Upper bound on one attestation-handshake control message (a 32-byte challenge
/// or a postcard [`Attestation`], which carries the sender's whole device
/// credential, so up to `harmony_attestation::MAX_ARTIFACT_BYTES`). Bounds the framed control-stream reads
/// so a peer cannot make us buffer unboundedly during setup.
pub(crate) const MAX_HANDSHAKE_MSG_BYTES: usize = harmony_attestation::MAX_ARTIFACT_BYTES;

mod config;
mod dns;
mod error;
mod iroh;
mod link;
mod pq_tls;
mod protocols;

pub use config::{IncomingFrame, NetMode, PeerAddr, Transport};
pub use dns::{lookup_domain, DOMAIN_LOOKUP_TIMEOUT};
pub use error::TransportError;
pub use iroh::IrohTransport;
pub use link::{
    dial as dial_link, LinkCode, LinkListener, LinkSession, LINK_ALPN, LINK_CODE_TTL,
    MAX_LINK_MESSAGE_BYTES,
};
pub use pq_tls::{crypto_provider as pq_crypto_provider, X25519MLKEM768};
pub use protocols::{DirectFrame, DynSigner, MediaInbound};

/// A space's 32-byte random **topic key** (DEFERRED.md #105).
///
/// Generated once by the space's founder (from the OS RNG) and handed to each
/// newcomer by its inviter alongside the MLS Welcome, over the QUIC-encrypted
/// direct space. It is mixed into [`space_topic`] so the gossip topic cannot
/// be derived from the space name alone.
///
/// It is an ACCESS capability for the gossip overlay, NOT a confidentiality key:
/// every frame on the topic is already MLS ciphertext, so a holder of the key (or
/// of the derived [`TopicId`], which gossip neighbours see) can join the overlay
/// and observe ciphertext sizes and timing, but can neither read nor forge
/// messages. `Debug` is redacted so the key never lands in a log by accident.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TopicKey(pub [u8; 32]);

impl std::fmt::Debug for TopicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TopicKey(<redacted>)")
    }
}

/// Derive the gossip [`TopicId`] for a space:
/// `TopicId = BLAKE3-keyed(key, TOPIC_DOMAIN || space_id)`.
///
/// Only peers that hold `key` compute this topic, so a stranger cannot reach the
/// overlay by knowing the space id (DEFERRED.md #105). The 32-byte id is still mixed
/// in, so one key reused under two spaces would still yield two topics.
pub fn space_topic(space: &SpaceId, key: &TopicKey) -> TopicId {
    let mut hasher = blake3::Hasher::new_keyed(&key.0);
    hasher.update(TOPIC_DOMAIN);
    hasher.update(&space.0);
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
