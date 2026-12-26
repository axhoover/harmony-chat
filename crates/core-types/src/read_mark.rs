//! What a person has read in one channel (docs/sync-model.md rule R17).
//!
//! A read mark names the ops read by their AUTHOR DEVICE'S NUMBER (sync rule
//! R2), not by Lamport time: an op an author wrote offline carries a low Lamport
//! time, yet it is unread when it arrives (logic review L2). Numbers are the same
//! on every device, so a mark made on one of a person's devices means the same on
//! the others, and marks merge by UNION (what any of the person's devices read is
//! read). An op whose number is unknown (a newcomer bundle, a direct conversation)
//! or whose author device the mark does not name falls back to the Lamport rule.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{DeviceId, OpRanges, MAX_OP_RANGES};

/// The most author devices one [`ReadMark`] names (keeps a mark within one
/// logged op). Past it, the devices with the lowest numbers read are dropped and
/// their ops fall back to the Lamport rule.
pub const MAX_READ_MARK_DEVICES: usize = 64;

/// The most ranges per device in a [`ReadMark`]: past it, the lowest gap is
/// filled (counted read), never a range dropped (which would make read ops
/// unread again).
pub const MAX_READ_MARK_RANGES: usize = 8;

/// What has been read in one channel of a space.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadMark {
    /// An op of a device this mark does not name, or with no known number, is
    /// read when its Lamport time is at most this.
    pub logical: u64,
    /// Per author device, the numbers of its ops read.
    pub devices: BTreeMap<DeviceId, OpRanges>,
}

impl ReadMark {
    /// Whether an op with Lamport time `logical` and number `number` (its author
    /// device and sequence number, when known) is read.
    pub fn covers(&self, number: Option<(DeviceId, u64)>, logical: u64) -> bool {
        match number.and_then(|(device, seq)| self.devices.get(&device).map(|r| (r, seq))) {
            Some((ranges, seq)) => ranges.contains(seq),
            None => logical <= self.logical,
        }
    }

    /// Add everything `other` says is read. Returns whether anything changed.
    pub fn merge(&mut self, other: &ReadMark) -> bool {
        let mut changed = false;
        if other.logical > self.logical {
            self.logical = other.logical;
            changed = true;
        }
        for (device, ranges) in &other.devices {
            changed |= self.add_ranges(*device, ranges);
        }
        changed | self.trim()
    }

    /// Add every op in `held` (what a device holds, per author device) and every
    /// unnumbered op up to `logical`: what "I have seen this channel now" means.
    /// Returns whether anything changed.
    pub fn absorb(&mut self, held: &BTreeMap<DeviceId, OpRanges>, logical: u64) -> bool {
        self.merge(&ReadMark {
            logical,
            devices: held.clone(),
        })
    }

    /// Whether the mark is within its caps and every range set is well formed.
    pub fn is_valid(&self) -> bool {
        self.devices.len() <= MAX_READ_MARK_DEVICES
            && self
                .devices
                .values()
                .all(|r| r.is_valid() && r.ranges().len() <= MAX_READ_MARK_RANGES)
    }

    fn add_ranges(&mut self, device: DeviceId, add: &OpRanges) -> bool {
        let mine = self.devices.entry(device).or_default();
        let merged = union(mine.ranges(), add.ranges());
        if merged == mine.ranges() {
            return false;
        }
        *mine = from_ranges(merged);
        true
    }

    /// Bring the mark back within its caps. Returns whether it changed.
    fn trim(&mut self) -> bool {
        let mut changed = false;
        for ranges in self.devices.values_mut() {
            if ranges.ranges().len() > MAX_READ_MARK_RANGES {
                let mut r = ranges.ranges().to_vec();
                // Fill the lowest gaps: older ops are the likeliest read.
                while r.len() > MAX_READ_MARK_RANGES {
                    let high = r[1].1;
                    r.remove(1);
                    r[0].1 = high;
                }
                *ranges = from_ranges(r);
                changed = true;
            }
        }
        if self.devices.len() > MAX_READ_MARK_DEVICES {
            let mut by_count: Vec<(u64, DeviceId)> = self
                .devices
                .iter()
                .map(|(d, r)| (r.ranges().iter().map(|(l, h)| h - l + 1).sum(), *d))
                .collect();
            by_count.sort();
            let drop = self.devices.len() - MAX_READ_MARK_DEVICES;
            for (_, device) in by_count.into_iter().take(drop) {
                self.devices.remove(&device);
            }
            changed = true;
        }
        changed
    }
}

/// The union of two sorted, disjoint range lists, coalesced.
fn union(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut all: Vec<(u64, u64)> = a.iter().chain(b.iter()).copied().collect();
    all.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(all.len());
    for (low, high) in all {
        match out.last_mut() {
            Some(last) if low <= last.1.saturating_add(1) => last.1 = last.1.max(high),
            _ => out.push((low, high)),
        }
    }
    out
}

/// An [`OpRanges`] from well-formed ranges, holding at most [`MAX_OP_RANGES`]
/// (the lowest gaps filled past it).
fn from_ranges(mut ranges: Vec<(u64, u64)>) -> OpRanges {
    while ranges.len() > MAX_OP_RANGES {
        let high = ranges[1].1;
        ranges.remove(1);
        ranges[0].1 = high;
    }
    let mut out = OpRanges::new();
    for (low, high) in ranges {
        out.insert_range(low, high);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn dev(n: u8) -> DeviceId {
        DeviceId([n; 16])
    }

    fn held(pairs: &[(u8, u64)]) -> BTreeMap<DeviceId, OpRanges> {
        pairs
            .iter()
            .map(|&(d, high)| (dev(d), OpRanges::up_to(high)))
            .collect()
    }

    /// L2: an op written offline has a low Lamport time but a NEW number for
    /// its device, so it is unread when it lands.
    #[test]
    fn a_late_op_with_a_low_lamport_time_is_unread() {
        let mut mark = ReadMark::default();
        mark.absorb(&held(&[(1, 5), (2, 20)]), 100);
        assert!(mark.covers(Some((dev(1), 5)), 50));
        assert!(
            !mark.covers(Some((dev(1), 6)), 3),
            "device 1's 6th op is new"
        );
        // A device the mark does not name, or no number: the Lamport rule.
        assert!(mark.covers(Some((dev(3), 1)), 100));
        assert!(!mark.covers(None, 101));
    }

    #[test]
    fn marks_merge_by_union_in_any_order() {
        let mut a = ReadMark::default();
        a.absorb(&held(&[(1, 5)]), 10);
        let mut b = ReadMark::default();
        b.absorb(&held(&[(1, 3), (2, 4)]), 20);
        let mut ab = a.clone();
        ab.merge(&b);
        let mut ba = b.clone();
        ba.merge(&a);
        assert_eq!(ab, ba);
        assert!(ab.covers(Some((dev(1), 5)), 0));
        assert!(ab.covers(Some((dev(2), 4)), 0));
        assert_eq!(ab.logical, 20);
        assert!(!ab.clone().merge(&a), "merging again changes nothing");
    }

    #[test]
    fn past_the_range_cap_the_lowest_gaps_count_as_read() {
        let mut mark = ReadMark::default();
        let mut r = OpRanges::new();
        for s in 0..(MAX_READ_MARK_RANGES as u64 + 3) {
            r.insert(s * 3 + 1);
        }
        let top = (MAX_READ_MARK_RANGES as u64 + 2) * 3 + 1;
        mark.absorb(&BTreeMap::from([(dev(1), r)]), 0);
        assert!(mark.is_valid());
        assert!(mark.covers(Some((dev(1), 1)), 0), "never forgets a read op");
        assert!(mark.covers(Some((dev(1), top)), 0));
        assert!(
            mark.covers(Some((dev(1), 2)), 0),
            "the lowest gap is filled"
        );
        assert!(!mark.covers(Some((dev(1), top - 1)), 0), "a high gap stays");
    }

    #[test]
    fn past_the_device_cap_the_least_read_devices_fall_back_to_lamport() {
        let mut mark = ReadMark::default();
        let many: Vec<(u8, u64)> = (0..(MAX_READ_MARK_DEVICES as u8 + 2))
            .map(|d| (d, u64::from(d) + 1))
            .collect();
        mark.absorb(&held(&many), 7);
        assert!(mark.is_valid());
        assert_eq!(mark.devices.len(), MAX_READ_MARK_DEVICES);
        assert!(!mark.devices.contains_key(&dev(0)));
        assert!(mark.covers(Some((dev(0), 1)), 7));
    }
}
