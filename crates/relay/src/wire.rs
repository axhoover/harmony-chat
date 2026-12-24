//! The catch-up WIRE VOCABULARY for store-and-forward, plus the framing that
//! lets a peer tell a relay control message apart from a live space frame.
//!
//! # The vocabulary
//! Catch-up is PULL-based. A peer returning to a space sends a
//! [`RelayMsg::CatchUpRequest`] carrying one cursor per responder
//! [`RelayInstance`] it has caught up from; every buffering peer answers with a
//! [`RelayMsg::CatchUpBatch`] of the frames it is missing. Each
//! [`BufferedFrame`] is an OPAQUE original frame (a live MLS handshake or
//! application frame, verbatim) tagged with the answering peer's per-space
//! monotonic `seq`. The relay never decrypts these bytes — it only orders and
//! replays them; authentication happens downstream in `harmony-crypto` (a forged
//! frame is rejected there, never trusted here).
//!
//! # Framing (the tag)
//! These control messages ride the SAME opaque transport as live space frames,
//! so a receiver must distinguish them. Every frame harmony puts on a space
//! overlay carries a one-byte leading DISCRIMINANT:
//!
//! - [`TAG_LIVE`] (`0x00`) — bytes `1..` are a live, opaque MLS frame, fed
//!   straight to `harmony-crypto`.
//! - [`TAG_RELAY`] (`0x01`) — bytes `1..` are a [`postcard`]-encoded [`RelayMsg`].
//! - [`TAG_SIGNAL`] (`0x02`) — bytes `1..` are an opaque signal-lane frame
//!   (ephemeral member state, `harmony-crypto`'s `open_signal`). Store-and-forward
//!   NEVER buffers one: signals are meaningless once stale.
//!
//! [`frame_live`] / [`frame_relay`] / [`frame_signal`] add the tag on send; [`decode_frame`]
//! strips and dispatches it on receive. The engine wires these around
//! `harmony-transport`'s opaque `broadcast` / `subscribe`; this module stays
//! network-agnostic (it never sees iroh) and so is unit-testable directly.

use harmony_core_types::SpaceId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Discriminant byte for a live, opaque space frame (MLS bytes follow).
pub const TAG_LIVE: u8 = 0x00;
/// Discriminant byte for a [`postcard`]-encoded [`RelayMsg`] (relay control).
pub const TAG_RELAY: u8 = 0x01;
/// Discriminant byte for an opaque signal-lane frame (never buffered).
pub const TAG_SIGNAL: u8 = 0x02;
/// A direct-message ENVELOPE carried through a space it does not belong to
/// (docs/direct-messages.md): opaque to the relay, buffered in its own lane.
pub const TAG_DIRECT: u8 = 0x03;

/// The identity of ONE run of ONE peer's relay buffer: 16 random bytes the host
/// mints from the OS CSPRNG each time it constructs a [`crate::Relay`].
///
/// A buffering peer numbers frames with its own per-space counter, in its own
/// receive order, and that counter restarts at 1 whenever the peer restarts
/// (buffers are memory-only). A sequence number is therefore meaningful ONLY
/// relative to the instance that assigned it, so every catch-up cursor is keyed
/// by instance (trust-model finding F1). A restarted peer is a NEW instance: a
/// requester holds no cursor for it and pulls its (fresh) buffer from the start,
/// instead of comparing against a stale high-water mark from a previous run or
/// a different peer and silently skipping frames.
///
/// The bytes are opaque and carry no meaning beyond equality. Uniqueness is all
/// that matters: two instances that collided would share a cursor (the F1 bug),
/// which 128 random bits make negligible.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RelayInstance(pub [u8; 16]);

/// One catch-up cursor: "of the frames `instance` numbered, I have applied
/// everything up to and including `seq`".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatchUpCursor {
    /// The responder run whose numbering `seq` refers to.
    pub instance: RelayInstance,
    /// The highest of that instance's seqs this node has applied.
    pub seq: u64,
}

/// One buffered frame in a catch-up batch: an opaque original frame plus the
/// answering peer's per-space sequence number.
///
/// `seq` is assigned by the BUFFERING peer in its local receive order (see
/// [`crate::Relay::observe`]); `bytes` is the original frame verbatim. The seq
/// preserves the buffering peer's exact receive order so commits and the
/// application frames encrypted to the epochs they open are replayed in the one
/// order that lets a catching-up peer decrypt (a commit before the frames at its
/// new epoch).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BufferedFrame {
    /// The buffering peer's per-space monotonic sequence number.
    pub seq: u64,
    /// A direct-message envelope (replayed through the direct handler), not an
    /// MLS frame of the space.
    pub direct: bool,
    /// The original opaque frame (live MLS handshake or application bytes).
    pub bytes: Vec<u8>,
}

/// The store-and-forward catch-up protocol: a request for missing frames and the
/// batch that answers it. Per space; never a global cursor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayMsg {
    /// "Send me everything on `space` that I have not applied." Carries the
    /// requester's cursor for every responder instance it has caught up from
    /// (at most [`crate::MAX_CATCH_UP_CURSORS`], most recently used first). A
    /// responder looks up ITS OWN instance; no entry means "send from your
    /// oldest buffered frame".
    CatchUpRequest {
        /// Space being caught up on (one at a time; cursors are per space).
        space: SpaceId,
        /// The requester's per-instance cursors.
        cursors: Vec<CatchUpCursor>,
    },
    /// One responder's answer: a contiguous window of its buffer, oldest first,
    /// bounded by the carrier's byte budget (see [`crate::Relay::handle_request`]).
    CatchUpBatch {
        /// Space the batch belongs to.
        space: SpaceId,
        /// The responder run that numbered `frames`.
        instance: RelayInstance,
        /// The highest seq `instance` has assigned on `space`. A requester
        /// whose cursor for `instance` is ABOVE this holds an impossible cursor
        /// (forged, or from a collided instance) and resets it to 0.
        head: u64,
        /// The window starts strictly after this seq: every frame has
        /// `seq > after`. It is the cursor the responder served from. A requester
        /// whose own cursor for `instance` is BELOW `after` would skip
        /// `(cursor, after]`, so it ignores the batch (it answered someone else's
        /// request).
        after: u64,
        /// The window, strictly ascending by `seq`.
        frames: Vec<BufferedFrame>,
        /// `true` when the responder holds frames past this window (it stopped at
        /// the byte budget or the frame cap); the requester asks again from its
        /// advanced cursor.
        more: bool,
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

/// A decoded inbound frame: either an opaque live space frame or a relay
/// control message. Produced by [`decode_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InboundFrame {
    /// An opaque live MLS frame (the payload after the [`TAG_LIVE`] byte).
    Live(Vec<u8>),
    /// A decoded relay control message (the payload after the [`TAG_RELAY`] byte).
    Relay(RelayMsg),
    /// An opaque signal-lane frame (the payload after the [`TAG_SIGNAL`] byte).
    Signal(Vec<u8>),
    /// A [`TAG_DIRECT`] envelope body.
    Direct(Vec<u8>),
}

/// Frame a live, opaque MLS frame for the wire: `TAG_LIVE ‖ mls_bytes`.
pub fn frame_live(mls_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + mls_bytes.len());
    out.push(TAG_LIVE);
    out.extend_from_slice(mls_bytes);
    out
}

/// Frame an opaque signal-lane frame for the wire: `TAG_SIGNAL ‖ bytes`.
pub fn frame_signal(signal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + signal.len());
    out.push(TAG_SIGNAL);
    out.extend_from_slice(signal);
    out
}

/// Frame a direct-message envelope for the wire: `TAG_DIRECT ‖ bytes`.
pub fn frame_direct(envelope: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + envelope.len());
    out.push(TAG_DIRECT);
    out.extend_from_slice(envelope);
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
        TAG_SIGNAL => Ok(InboundFrame::Signal(body.to_vec())),
        TAG_DIRECT => Ok(InboundFrame::Direct(body.to_vec())),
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

    fn space() -> SpaceId {
        SpaceId::from_label("general")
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
    fn signal_frame_round_trips_and_is_tagged_signal() {
        let framed = frame_signal(b"sealed");
        assert_eq!(framed[0], TAG_SIGNAL);
        assert_eq!(
            decode_frame(&framed).expect("decode"),
            InboundFrame::Signal(b"sealed".to_vec())
        );
    }

    #[test]
    fn direct_frame_round_trips_and_is_tagged_direct() {
        let framed = frame_direct(b"envelope");
        assert_eq!(framed[0], TAG_DIRECT);
        assert_eq!(
            decode_frame(&framed).expect("decode"),
            InboundFrame::Direct(b"envelope".to_vec())
        );
    }

    #[test]
    fn relay_msg_round_trips_and_is_tagged_relay() {
        let msg = RelayMsg::CatchUpRequest {
            space: space(),
            cursors: vec![CatchUpCursor {
                instance: RelayInstance([7; 16]),
                seq: 7,
            }],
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
