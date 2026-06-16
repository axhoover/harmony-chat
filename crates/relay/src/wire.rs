//! The catch-up WIRE VOCABULARY for store-and-forward, plus the framing that
//! lets a peer tell a relay control message apart from a live channel frame.
//!
//! # The vocabulary
//! Catch-up is PULL-based. A peer returning to a channel sends a
//! [`RelayMsg::CatchUpRequest`] carrying its high-water mark; every buffering
//! peer answers with a [`RelayMsg::CatchUpBatch`] of the frames it is missing.
//! Each [`BufferedFrame`] is an OPAQUE original frame (a live MLS handshake or
//! application frame, verbatim) tagged with the answering peer's per-channel
//! monotonic `seq`. The relay never decrypts these bytes — it only orders and
//! replays them; authentication happens downstream in `harmony-crypto` (a forged
//! frame is rejected there, never trusted here).
//!
//! # Framing (the tag)
//! These control messages ride the SAME opaque transport as live channel frames,
//! so a receiver must distinguish them. Every frame harmony puts on a channel
//! overlay carries a one-byte leading DISCRIMINANT:
//!
//! - [`TAG_LIVE`] (`0x00`) — bytes `1..` are a live, opaque MLS frame, fed
//!   straight to `harmony-crypto`.
//! - [`TAG_RELAY`] (`0x01`) — bytes `1..` are a [`postcard`]-encoded [`RelayMsg`].
//!
//! [`frame_live`] / [`frame_relay`] add the tag on send; [`decode_frame`]
//! strips and dispatches it on receive. The engine wires these around
//! `harmony-transport`'s opaque `broadcast` / `subscribe`; this module stays
//! network-agnostic (it never sees iroh) and so is unit-testable directly.

use harmony_core_types::ChannelId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Discriminant byte for a live, opaque channel frame (MLS bytes follow).
pub const TAG_LIVE: u8 = 0x00;
/// Discriminant byte for a [`postcard`]-encoded [`RelayMsg`] (relay control).
pub const TAG_RELAY: u8 = 0x01;

/// One buffered frame in a catch-up batch: an opaque original frame plus the
/// answering peer's per-channel sequence number.
///
/// `seq` is assigned by the BUFFERING peer in its local receive order (see
/// [`crate::Relay::observe`]); `bytes` is the original frame verbatim. The seq
/// preserves the buffering peer's exact receive order so commits and the
/// application frames encrypted to the epochs they open are replayed in the one
/// order that lets a catching-up peer decrypt (a commit before the frames at its
/// new epoch).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BufferedFrame {
    /// The buffering peer's per-channel monotonic sequence number.
    pub seq: u64,
    /// The original opaque frame (live MLS handshake or application bytes).
    pub bytes: Vec<u8>,
}

/// The store-and-forward catch-up protocol: a request for missing frames and the
/// batch that answers it. Per channel; never a global cursor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayMsg {
    /// "Send me everything on `channel` after `since`." `since` is the
    /// requester's high-water mark — the highest seq it has already applied.
    CatchUpRequest {
        /// Channel being caught up on (one at a time; marks are per channel).
        channel: ChannelId,
        /// Requester's high-water mark; frames with `seq <= since` are skipped.
        since: u64,
    },
    /// The buffering peer's reply: every frame with `seq > since`, to be applied
    /// in seq order. Empty if the answering peer has nothing newer (or has
    /// opted out of relaying — `relay_enabled == false`).
    CatchUpBatch {
        /// Channel the batch belongs to.
        channel: ChannelId,
        /// Missing frames; [`crate::Relay::apply_batch`] replays them in seq order.
        frames: Vec<BufferedFrame>,
    },
}

/// Errors framing or parsing a transport frame.
#[derive(Debug, Error)]
pub enum WireError {
    /// A [`RelayMsg`] could not be (de)serialized via [`postcard`].
    #[error("relay control message codec error: {0}")]
    Codec(String),
    /// The frame had no bytes, so it carried no discriminant tag.
    #[error("empty frame: missing the leading discriminant tag byte")]
    Empty,
    /// The leading byte was not a known discriminant.
    #[error("unknown frame discriminant tag {0:#04x}")]
    UnknownTag(u8),
}

/// A decoded inbound frame: either an opaque live channel frame or a relay
/// control message. Produced by [`decode_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InboundFrame {
    /// An opaque live MLS frame (the payload after the [`TAG_LIVE`] byte).
    Live(Vec<u8>),
    /// A decoded relay control message (the payload after the [`TAG_RELAY`] byte).
    Relay(RelayMsg),
}

/// Frame a live, opaque MLS frame for the wire: `TAG_LIVE ‖ mls_bytes`.
pub fn frame_live(mls_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + mls_bytes.len());
    out.push(TAG_LIVE);
    out.extend_from_slice(mls_bytes);
    out
}

/// Frame a relay control message for the wire: `TAG_RELAY ‖ postcard(msg)`.
pub fn frame_relay(msg: &RelayMsg) -> Result<Vec<u8>, WireError> {
    let body = postcard::to_allocvec(msg).map_err(|e| WireError::Codec(e.to_string()))?;
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(TAG_RELAY);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Strip the leading discriminant byte and dispatch a transport frame to either
/// a live MLS payload or a decoded [`RelayMsg`].
pub fn decode_frame(bytes: &[u8]) -> Result<InboundFrame, WireError> {
    let (tag, body) = bytes.split_first().ok_or(WireError::Empty)?;
    match *tag {
        TAG_LIVE => Ok(InboundFrame::Live(body.to_vec())),
        TAG_RELAY => {
            let msg = postcard::from_bytes(body).map_err(|e| WireError::Codec(e.to_string()))?;
            Ok(InboundFrame::Relay(msg))
        }
        other => Err(WireError::UnknownTag(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel() -> ChannelId {
        ChannelId("general".to_string())
    }

    #[test]
    fn live_frame_round_trips_and_is_tagged_live() {
        let mls = b"opaque-mls-ciphertext".to_vec();
        let framed = frame_live(&mls);
        assert_eq!(framed[0], TAG_LIVE);
        match decode_frame(&framed).expect("decode") {
            InboundFrame::Live(bytes) => assert_eq!(bytes, mls),
            other => panic!("expected Live, got {other:?}"),
        }
    }

    #[test]
    fn relay_msg_round_trips_and_is_tagged_relay() {
        let msg = RelayMsg::CatchUpRequest {
            channel: channel(),
            since: 7,
        };
        let framed = frame_relay(&msg).expect("frame");
        assert_eq!(framed[0], TAG_RELAY);
        match decode_frame(&framed).expect("decode") {
            InboundFrame::Relay(got) => assert_eq!(got, msg),
            other => panic!("expected Relay, got {other:?}"),
        }
    }

    #[test]
    fn empty_and_unknown_tags_are_typed_errors_not_panics() {
        assert!(matches!(decode_frame(&[]), Err(WireError::Empty)));
        assert!(matches!(
            decode_frame(&[0xFF, 1, 2, 3]),
            Err(WireError::UnknownTag(0xFF))
        ));
    }
}
