//! Store-and-forward outbox — MILESTONE TWO skeleton (not yet wired up).
//!
//! Every online peer acts as a *partial Delivery Service*: when A sends to a
//! channel but member B is offline, online peers buffer the (encrypted) frames
//! AND the ordered handshake / Commit stream, then replay them to B in causal
//! order when B returns. This is NOT "forward one blob": B may have missed
//! group-state changes and needs them IN ORDER to catch up.
//!
//! This module is intentionally minimal for now. Buffering, per-peer high-water
//! marks, garbage collection, timers, and the iroh wiring are all milestone two.
//! Milestone one is the commit-conflict resolver in [`crate::resolver`].

use harmony_core_types::{ChannelId, IdentityId};

/// A buffered frame awaiting delivery to peers that were offline.
pub struct PendingFrame {
    pub channel: ChannelId,
    pub logical: u64,
    pub frame: Vec<u8>,
}

/// Per-node outbox of frames to replay to returning peers.
#[derive(Default)]
pub struct Outbox {
    pending: Vec<PendingFrame>,
}

impl Outbox {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn buffer(&mut self, frame: PendingFrame) {
        self.pending.push(frame);
    }

    /// Frames a returning peer is missing, in causal order.
    /// TODO: track per-peer high-water marks instead of a caller-supplied
    /// `since`, and garbage-collect frames every peer has acknowledged.
    pub fn replay_for(&self, _peer: &IdentityId, since: u64) -> Vec<&PendingFrame> {
        let mut out: Vec<&PendingFrame> =
            self.pending.iter().filter(|f| f.logical > since).collect();
        out.sort_by_key(|f| f.logical);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(logical: u64) -> PendingFrame {
        PendingFrame {
            channel: ChannelId("general".into()),
            logical,
            frame: vec![logical as u8],
        }
    }

    #[test]
    fn replay_returns_missing_frames_in_order() {
        let mut o = Outbox::new();
        o.buffer(frame(3));
        o.buffer(frame(1));
        o.buffer(frame(2));
        let peer = IdentityId([0u8; 32]);
        let got: Vec<u64> = o.replay_for(&peer, 1).iter().map(|f| f.logical).collect();
        assert_eq!(got, vec![2, 3]); // > 1, ascending
    }
}
