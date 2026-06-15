//! Peer-to-peer transport over iroh.
//!
//! Responsibilities:
//!   * an iroh `Endpoint`: dial peers by `EndpointId` (QUIC + hole-punching,
//!     relay-assisted fallback).
//!   * channel broadcast via `iroh-gossip` (a pub-sub overlay per channel
//!     topic).
//!   * blob transfer via `iroh-blobs` (BLAKE3 content-addressed) for files,
//!     images, custom emoji and avatars — roadmap features.
//!
//! The `Transport` trait exists so `harmony-engine` can be driven by an
//! in-memory fake in tests, with no real network. See CLAUDE.md.

use harmony_core_types::ChannelId;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("transport not started")]
    NotStarted,
    #[error("gossip topic for channel {0:?} not joined")]
    NotJoined(ChannelId),
}

/// Abstract transport. Real impl wraps iroh; test impl is in-memory.
pub trait Transport {
    /// Broadcast an opaque (already-encrypted) frame to a channel's overlay.
    fn broadcast(
        &self,
        channel: &ChannelId,
        frame: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<(), TransportError>> + Send;
}
