//! What this person has read, per channel (docs/sync-model.md rule R17).
//!
//! A channel's [`ReadMark`] names the ops read by their author device's NUMBER
//! (rule R2), so an op its author wrote offline, with a low Lamport time, is
//! still unread when it lands (logic review L2). Viewing a channel adds every
//! numbered op we hold and every op up to our space clock ([`Engine::mark_read`]);
//! a mark another device of the person wrote is merged by union
//! ([`Engine::merge_read_mark`]); [`Engine::unread_lines`] lists what is left.
//! Marks are durable (`MembershipSlot::ReadMarks`) and forgotten on leaving.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use harmony_core_types::{OpRanges, ReadMark};

/// The most of a device's held, unread op numbers [`Engine::unread_lines`]
/// looks at per channel and device (newest first): a reader that far behind on
/// one device sees a large count either way.
const MAX_UNREAD_SCAN_PER_DEVICE: u64 = 4_096;

impl<S: EngineStore> Engine<S> {
    fn read_marks_mut(
        &mut self,
        space: &SpaceId,
    ) -> Result<&mut BTreeMap<ChannelId, ReadMark>, EngineError> {
        if !self.read_marks.contains_key(space) {
            let marks = match self
                .store
                .load_membership(MembershipSlot::ReadMarks, space)?
            {
                Some(bytes) => decode_body(&bytes)?,
                None => BTreeMap::new(),
            };
            self.read_marks.insert(space.clone(), marks);
        }
        self.read_marks
            .get_mut(space)
            .ok_or(EngineError::Inconsistent("read marks just loaded"))
    }

    fn save_read_marks(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        if let Some(marks) = self.read_marks.get(space) {
            let bytes = postcard_body(marks)?;
            self.store
                .save_membership(MembershipSlot::ReadMarks, space, &bytes)?;
        }
        Ok(())
    }

    /// What has been read in `channel` of `space` (empty: nothing).
    pub fn read_mark(
        &mut self,
        space: &SpaceId,
        channel: &ChannelId,
    ) -> Result<ReadMark, EngineError> {
        Ok(self
            .read_marks_mut(space)?
            .get(channel)
            .cloned()
            .unwrap_or_default())
    }

    /// The person has seen `channel` of `space` now: every numbered op we hold
    /// and every op up to the space's clock is read. Returns the new mark when it
    /// changed (for the person's other devices), else `None`.
    pub fn mark_read(
        &mut self,
        space: &SpaceId,
        channel: &ChannelId,
    ) -> Result<Option<ReadMark>, EngineError> {
        let mut held: BTreeMap<DeviceId, OpRanges> = self
            .delivery_mut(space)?
            .inn
            .held
            .iter()
            .map(|(device, ranges)| (*device, ranges.clone()))
            .collect();
        // Name every device seated now, even one we hold nothing of yet: its
        // next op is unread whatever Lamport time it carries (L2).
        let me = self.device_id();
        for device in self.roster_devices(space) {
            if device != me {
                held.entry(device).or_default();
            }
        }
        let logical = self.clocks.get(space).map_or(0, |c| c.current());
        let marks = self.read_marks_mut(space)?;
        let mark = marks.entry(*channel).or_default();
        if !mark.absorb(&held, logical) {
            return Ok(None);
        }
        let mark = mark.clone();
        self.save_read_marks(space)?;
        Ok(Some(mark))
    }

    /// Add what another device of the person read in `channel` of `space`.
    /// Returns whether the mark changed.
    pub fn merge_read_mark(
        &mut self,
        space: &SpaceId,
        channel: &ChannelId,
        other: &ReadMark,
    ) -> Result<bool, EngineError> {
        if !other.is_valid() {
            return Ok(false);
        }
        let marks = self.read_marks_mut(space)?;
        if !marks.entry(*channel).or_default().merge(other) {
            return Ok(false);
        }
        self.save_read_marks(space)?;
        Ok(true)
    }

    /// Start `channel`'s mark at Lamport time `logical` when it has none (a
    /// read position kept before marks named ops by number). Returns whether it
    /// was set.
    pub fn seed_read_mark(
        &mut self,
        space: &SpaceId,
        channel: &ChannelId,
        logical: u64,
    ) -> Result<bool, EngineError> {
        let marks = self.read_marks_mut(space)?;
        if marks.contains_key(channel) || logical == 0 {
            return Ok(false);
        }
        marks.insert(
            *channel,
            ReadMark {
                logical,
                devices: BTreeMap::new(),
            },
        );
        self.save_read_marks(space)?;
        Ok(true)
    }

    /// Up to `limit` of `channel`'s feed lines in `space` that are unread (not
    /// ours, not covered by the channel's mark), oldest first: what its unread
    /// and mention badges count.
    pub fn unread_lines(
        &mut self,
        space: &SpaceId,
        channel: &ChannelId,
        limit: usize,
    ) -> Result<Vec<Message>, EngineError> {
        let mark = self.read_mark(space, channel)?;
        let held: Vec<(DeviceId, OpRanges)> = self
            .delivery_mut(space)?
            .inn
            .held
            .iter()
            .map(|(device, ranges)| (*device, ranges.clone()))
            .collect();
        let me = self.me.clone();
        let mut seen: BTreeSet<MessageId> = BTreeSet::new();
        let mut out: Vec<Message> = Vec::new();
        let mut keep = |message: Message, out: &mut Vec<Message>| {
            if message.author != me
                && harmony_store::feed_channel(&message.content) == Some(*channel)
                && seen.insert(message.id.clone())
            {
                out.push(message);
            }
        };
        // Numbered ops of devices the mark names: held but not read.
        for (device, ranges) in &held {
            let Some(read) = mark.devices.get(device) else {
                continue;
            };
            let mut looked = 0u64;
            'ranges: for &(low, high) in ranges.ranges().iter().rev() {
                let mut seq = high;
                while seq >= low {
                    if looked >= MAX_UNREAD_SCAN_PER_DEVICE {
                        break 'ranges;
                    }
                    looked += 1;
                    if !read.contains(seq) {
                        if let Some(link) = self.op_link(space, device, seq)? {
                            if let Some(message) = self.store.get(space, &link.id)? {
                                keep(message, &mut out);
                            }
                        }
                    }
                    seq -= 1;
                }
            }
        }
        // Everything else: by Lamport time, as before marks named numbers.
        for message in self
            .store
            .channel_lines_after(space, channel, mark.logical, limit)?
        {
            let number = self.store.load_op_number(space, &message.id)?;
            if !mark.covers(number, message.time.logical) {
                keep(message, &mut out);
            }
        }
        out.sort_by(|a, b| (a.time.logical, &a.id).cmp(&(b.time.logical, &b.id)));
        let skip = out.len().saturating_sub(limit);
        Ok(out.split_off(skip))
    }

    /// Forget `space`'s read marks on leaving it.
    pub(super) fn forget_read_marks(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        self.read_marks.remove(space);
        self.store
            .delete_membership(MembershipSlot::ReadMarks, space)?;
        Ok(())
    }
}
