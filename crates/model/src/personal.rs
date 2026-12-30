//! A person's own entries (`Content::Personal`), shared by all their devices
//! through their note to self (docs/sync-model.md, R12).
//!
//! Per key, the entry with the greatest [`PersonalOrderKey`] wins: the author's
//! wall clock first, then the [`OrderKey`](crate::OrderKey) (Alex, 2026-12-30: the newest change
//! wins). Only the person's own devices write these, one after another in real
//! time, while a device that was away (a phone reopened) holds a stale Lamport
//! clock until it catches up, so ordering by Lamport time alone let an older
//! change from a sibling beat its newer one (sync model L22). Causality still
//! holds: the engine stamps an entry just after every entry for the same key it
//! holds (`Engine::send_op`, like a hybrid logical clock), so a change made after
//! seeing another always wins over it, even if that one was dated far in the
//! future by a wrong clock. Only entries the account itself wrote count (the
//! engine accepts them only in that account's own note to self; the fold checks
//! the author again).
//!
//! Read marks (R17) are the exception: every entry counts, merged by union
//! ([`ReadMark::merge`]), so what any of the person's devices read is read
//! whatever order the marks arrive in.

use std::collections::BTreeMap;

use harmony_core_types::{
    ChannelId, Content, IdentityId, Message, PersonalEntry, PersonalKey, PersonalValue, ReadMark,
    SpaceFollow, SpaceId,
};

use crate::ordered_valid;

/// The order of a person's own entries: (the author's wall clock, logical, id).
/// Total and the same on every device, so the fold stays order-independent.
pub type PersonalOrderKey = (u64, u64, [u8; 32]);

/// The [`PersonalOrderKey`] of `op`.
pub fn personal_order_key(op: &Message) -> PersonalOrderKey {
    (op.time.wall_clock_ms, op.time.logical, op.id.0)
}

/// The winning entry per key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersonalState {
    /// Per key: the winning entry's order key and value (`None` = cleared).
    pub entries: BTreeMap<PersonalKey, (PersonalOrderKey, Option<PersonalValue>)>,
    /// Per channel of a space, the union of every read mark written.
    pub read_marks: BTreeMap<(SpaceId, ChannelId), ReadMark>,
}

impl PersonalState {
    /// What the person's devices should do about `space`, if anything was said.
    pub fn space(&self, space: &SpaceId) -> Option<&SpaceFollow> {
        match self.entries.get(&PersonalKey::Space(space.clone()))? {
            (_, Some(PersonalValue::Space(follow))) => Some(follow),
            _ => None,
        }
    }

    /// Every space the person's devices should be in.
    pub fn joined_spaces(&self) -> Vec<(SpaceId, &SpaceFollow)> {
        self.entries
            .iter()
            .filter_map(|(key, (_, value))| match (key, value) {
                (PersonalKey::Space(space), Some(PersonalValue::Space(f))) if f.joined => {
                    Some((space.clone(), f))
                }
                _ => None,
            })
            .collect()
    }

    /// The person's settings (verified people, volumes, notify levels, private
    /// channels left; R17), each key's winning entry, cleared ones included.
    pub fn settings(&self) -> Vec<PersonalEntry> {
        self.entries
            .iter()
            .filter(|(key, _)| is_setting(key))
            .map(|(key, (_, value))| PersonalEntry {
                key: key.clone(),
                value: value.clone(),
            })
            .collect()
    }

    /// Every space the person left (their devices leave it too).
    pub fn left_spaces(&self) -> Vec<SpaceId> {
        self.entries
            .iter()
            .filter_map(|(key, (_, value))| match (key, value) {
                (PersonalKey::Space(space), Some(PersonalValue::Space(f))) if !f.joined => {
                    Some(space.clone())
                }
                _ => None,
            })
            .collect()
    }
}

/// Whether `key` is one of the person's settings (newest-wins, applied by the app).
pub fn is_setting(key: &PersonalKey) -> bool {
    match key {
        PersonalKey::Verified(_)
        | PersonalKey::Volume(_)
        | PersonalKey::Notify(_)
        | PersonalKey::PrivateLeft(_) => true,
        PersonalKey::Space(_) | PersonalKey::ReadMark { .. } => false,
    }
}

/// Fold `owner`'s personal entries in `ops` (their note to self's log).
pub fn fold_personal(ops: &[Message], owner: &IdentityId) -> PersonalState {
    let mut state = PersonalState::default();
    for op in ordered_valid(ops) {
        let Content::Personal(entry) = &op.content else {
            continue;
        };
        if op.author != *owner {
            continue;
        }
        if let (PersonalKey::ReadMark { space, channel }, Some(PersonalValue::ReadMark(mark))) =
            (&entry.key, &entry.value)
        {
            state
                .read_marks
                .entry((space.clone(), *channel))
                .or_default()
                .merge(mark);
            continue;
        }
        let key = personal_order_key(op);
        match state.entries.get(&entry.key) {
            Some((held, _)) if *held >= key => {}
            _ => {
                state
                    .entries
                    .insert(entry.key.clone(), (key, entry.value.clone()));
            }
        }
    }
    state
}
