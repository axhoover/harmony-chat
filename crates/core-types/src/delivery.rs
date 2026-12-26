//! Per-device op numbering and explicit acknowledgements (docs/sync-model.md,
//! D4 and D5).
//!
//! Every device numbers the logged ops it sends in a space, 1, 2, 3, ... (an
//! op's [`OpRanges`] position), so `(device, seq)` names the same op at every
//! holder and on every carrier (gossip, catch-up, the relay folder). A device
//! acknowledges what it HOLDS with an [`AckBeat`] on the signal lane: per
//! originating device, the ranges of sequence numbers it holds, and the epoch it
//! has reached. Holders prune their store-and-forward buffers by these acks
//! (never by what a device sent, F2b), an author learns which of its ops reached
//! everyone, and a device sees a gap in another device's numbering.

use serde::{Deserialize, Serialize};

use crate::{DeviceId, IdentityId};

/// Most disjoint ranges an [`OpRanges`] keeps. Past it the LOWEST range is
/// forgotten: the oldest ops are the ones every other mechanism (the TTL, the
/// author's resend) has had longest to settle.
pub const MAX_OP_RANGES: usize = 64;

/// Most devices one [`AckBeat`] may name. A larger beat came from a broken
/// sender and is dropped whole.
pub const MAX_ACK_DEVICES: usize = 1024;

/// A set of op sequence numbers, as sorted, disjoint, non-adjacent inclusive
/// ranges `(low, high)`. Sequence numbers start at 1.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpRanges(Vec<(u64, u64)>);

impl OpRanges {
    /// The empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every sequence number from 1 to `high` (empty for 0): what a device
    /// that sent `high` ops says of its own.
    pub fn up_to(high: u64) -> Self {
        if high == 0 {
            Self::default()
        } else {
            Self(vec![(1, high)])
        }
    }

    /// The ranges, ascending.
    pub fn ranges(&self) -> &[(u64, u64)] {
        &self.0
    }

    /// Whether the set holds `seq`.
    pub fn contains(&self, seq: u64) -> bool {
        // Ranges are sorted and disjoint: the candidate is the last range whose
        // low end is <= seq.
        let idx = self.0.partition_point(|&(low, _)| low <= seq);
        idx > 0 && self.0[idx - 1].1 >= seq
    }

    /// The highest sequence number held, if any.
    pub fn high(&self) -> Option<u64> {
        self.0.last().map(|&(_, high)| high)
    }

    /// Add `seq` (0 is not a sequence number and is ignored). Returns whether it
    /// was new.
    pub fn insert(&mut self, seq: u64) -> bool {
        if seq == 0 || self.contains(seq) {
            return false;
        }
        let idx = self.0.partition_point(|&(low, _)| low <= seq);
        let joins_left = idx > 0 && self.0[idx - 1].1.saturating_add(1) == seq;
        let joins_right = idx < self.0.len() && self.0[idx].0 == seq.saturating_add(1);
        match (joins_left, joins_right) {
            (true, true) => {
                let right = self.0.remove(idx);
                self.0[idx - 1].1 = right.1;
            }
            (true, false) => self.0[idx - 1].1 = seq,
            (false, true) => self.0[idx].0 = seq,
            (false, false) => self.0.insert(idx, (seq, seq)),
        }
        if self.0.len() > MAX_OP_RANGES {
            self.0.remove(0);
        }
        true
    }

    /// Whether the ranges are well formed: sorted, disjoint, non-adjacent, no
    /// zero, at most [`MAX_OP_RANGES`]. A received set that is not is dropped.
    pub fn is_valid(&self) -> bool {
        self.0.len() <= MAX_OP_RANGES
            && self.0.iter().all(|&(low, high)| low >= 1 && low <= high)
            && self.0.windows(2).all(|w| w[0].1.saturating_add(1) < w[1].0)
    }

    /// Append `(low, high)` above every range held, for a caller building the set
    /// from ranges that are already sorted, disjoint and non-adjacent.
    pub(crate) fn insert_range(&mut self, low: u64, high: u64) {
        if low >= 1
            && low <= high
            && self
                .0
                .last()
                .is_none_or(|&(_, h)| h.saturating_add(1) < low)
        {
            self.0.push((low, high));
        }
    }

    /// The sequence numbers below the highest one that the set lacks (the
    /// visible gaps), at most `limit` of them, lowest first.
    pub fn missing(&self, limit: usize) -> Vec<u64> {
        let mut out = Vec::new();
        let mut next = 1u64;
        for &(low, high) in &self.0 {
            while next < low && out.len() < limit {
                out.push(next);
                next += 1;
            }
            next = high.saturating_add(1);
        }
        out
    }
}

/// What one originating device's ops the acknowledging device holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOps {
    /// The originating device.
    pub device: DeviceId,
    /// The sequence numbers of its ops held. For the acknowledging device's
    /// own entry this is every op it has sent, so readers learn its head.
    pub held: OpRanges,
}

/// A device's explicit acknowledgement on a space: what it holds. Rides the
/// signal lane (never logged, never buffered); repeated on a heartbeat, so a
/// lost beat costs only time. `sent_ms` is a reorder tiebreak only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckBeat {
    /// The sender's wall-clock millis when it built the beat.
    pub sent_ms: u64,
    /// The epoch the sender has reached: it holds every commit before it.
    pub epoch: u64,
    /// Per originating device, the ops the sender holds (its own included).
    pub held: Vec<HeldOps>,
}

impl AckBeat {
    /// Whether the beat is within its caps and every range set is well formed.
    pub fn is_valid(&self) -> bool {
        self.held.len() <= MAX_ACK_DEVICES && self.held.iter().all(|h| h.held.is_valid())
    }
}

/// Most ops one [`RepairAsk`] may ask for.
pub const MAX_REPAIR_OPS: u64 = 16;

/// Most bytes of one [`RepairOp`]'s encoded op (it rides one signal, whose
/// body is capped at 4 KiB; a logged op's content is at most 3 KiB).
pub const MAX_REPAIR_WIRE_BYTES: usize = 3_584;

/// A request for ops a device missed, sent to ONE member whose acknowledgement
/// says it holds them (repair from any member's copy, docs/sync-model.md D4
/// and rule R16). Asks for `device`'s ops `from..below`; the requester already
/// holds op `below`, whose link authenticates the answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairAsk {
    /// The sender's wall-clock millis (a reorder tiebreak only).
    pub sent_ms: u64,
    /// The member asked to answer; everyone else ignores the ask.
    pub holder: DeviceId,
    /// The device whose ops are asked for.
    pub device: DeviceId,
    /// The lowest sequence number asked for.
    pub from: u64,
    /// One past the highest asked for: an op the requester holds.
    pub below: u64,
}

impl RepairAsk {
    /// Whether the ask names a non-empty range of at most [`MAX_REPAIR_OPS`].
    pub fn is_valid(&self) -> bool {
        self.from >= 1 && self.from < self.below && self.below - self.from <= MAX_REPAIR_OPS
    }
}

/// One op served from a member's copy in answer to a [`RepairAsk`]. Anyone who
/// misses it may take it, but only if it checks against an op they hold from
/// the same device: that op's link (`prev`, carried under MLS by its author)
/// must equal the chain value of this one, so a member serving it can neither
/// invent nor change an op.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairOp {
    /// The device that numbered the op.
    pub device: DeviceId,
    /// Its sequence number.
    pub seq: u64,
    /// The op's own link to the device's previous op (its chain value), as
    /// the op carried it.
    pub prev: Option<[u8; 32]>,
    /// The op's author account (part of the op's id).
    pub author: IdentityId,
    /// The op as it travels (the engine's wire encoding).
    pub wire: Vec<u8>,
}

impl RepairOp {
    /// Whether the op is numbered and within its size cap.
    pub fn is_valid(&self) -> bool {
        self.seq >= 1 && self.wire.len() <= MAX_REPAIR_WIRE_BYTES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(seqs: &[u64]) -> OpRanges {
        let mut r = OpRanges::new();
        for s in seqs {
            r.insert(*s);
        }
        r
    }

    #[test]
    fn inserting_merges_neighbouring_ranges() {
        let r = set(&[1, 2, 3, 7, 5, 6]);
        assert_eq!(r.ranges(), &[(1, 3), (5, 7)]);
        let r = set(&[1, 2, 3, 7, 5, 6, 4]);
        assert_eq!(r.ranges(), &[(1, 7)]);
        assert!(r.is_valid());
        let mut r = set(&[4]);
        assert!(!r.insert(4));
        assert!(!r.insert(0));
        assert_eq!(r.ranges(), &[(4, 4)]);
    }

    #[test]
    fn contains_and_missing_agree_with_a_plain_set() {
        let seqs = [9u64, 2, 3, 15, 4, 11, 12, 1, 20];
        let r = set(&seqs);
        for s in 0..25 {
            assert_eq!(r.contains(s), seqs.contains(&s), "seq {s}");
        }
        assert_eq!(r.missing(100), vec![5, 6, 7, 8, 10, 13, 14, 16, 17, 18, 19]);
        assert_eq!(r.missing(2), vec![5, 6]);
        assert_eq!(r.high(), Some(20));
        assert!(r.is_valid());
    }

    #[test]
    fn the_range_count_is_bounded_by_forgetting_the_oldest() {
        let mut r = OpRanges::new();
        for s in 0..(MAX_OP_RANGES as u64 + 5) {
            r.insert(s * 2 + 1);
        }
        assert_eq!(r.ranges().len(), MAX_OP_RANGES);
        assert!(!r.contains(1));
        assert!(r.contains((MAX_OP_RANGES as u64 + 4) * 2 + 1));
        assert!(r.is_valid());
    }

    #[test]
    fn malformed_ranges_are_invalid() {
        assert!(!OpRanges(vec![(0, 1)]).is_valid());
        assert!(!OpRanges(vec![(3, 2)]).is_valid());
        assert!(!OpRanges(vec![(1, 2), (3, 4)]).is_valid(), "adjacent");
        assert!(!OpRanges(vec![(1, 5), (4, 8)]).is_valid(), "overlapping");
        assert!(OpRanges(vec![(1, 2), (4, 4)]).is_valid());
    }
}
