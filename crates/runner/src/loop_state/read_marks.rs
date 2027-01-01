//! What the person has read follows them to every device of their account
//! (sync rule R17, docs/sync-model.md).
//!
//! The engine keeps each channel's [`ReadMark`] (ops named by their author
//! device's number). When the person sees a channel here, the changed mark waits
//! in [`ReadMarkState::pending`] and is written into the account's note to self
//! as a [`PersonalKey::ReadMark`] entry at most every [`READ_MARK_FLUSH_MS`] per
//! channel, with a lifetime of [`READ_MARK_LIFETIME_MS`] (a later mark of a
//! device holds everything its earlier ones did, so old entries may go).
//! Level-triggered the other way: every run of the person's entries
//! ([`harmony_model::fold_personal`] unions every mark written) merges each mark
//! into the engine's, and a mark that changed is announced to the app
//! ([`EngineEvent::ReadMarkChanged`]) so it counts that channel's badges again.
//! A device alone in its account writes nothing.

use super::*;
use harmony_core_types::{PersonalEntry, PersonalKey, PersonalValue, ReadMark};

/// How long a changed mark waits before it is written, so reading along in a
/// busy channel costs one entry per this interval, not one per message.
pub(crate) const READ_MARK_FLUSH_MS: u64 = 10_000;

/// How long a written mark entry lives in the note to self.
pub(crate) const READ_MARK_LIFETIME_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

/// What this service remembers between runs. In memory: a restart loses only
/// marks not yet written, and the engine's own marks are durable.
#[derive(Debug, Default)]
pub(crate) struct ReadMarkState {
    /// Marks to write into the note to self, per channel.
    pub(crate) pending: BTreeMap<(SpaceId, ChannelId), ReadMark>,
    /// When the waiting marks may be written.
    pub(crate) flush_at: u64,
}

impl LoopState {
    /// The person has seen `channel` of `space` here.
    pub(crate) fn on_mark_read<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        channel: ChannelId,
    ) {
        match engine.mark_read(&space, &channel) {
            Ok(Some(mark)) => {
                // A conversation's mark travels too (its ops carry no number, so
                // it reads by Lamport time, which every device of the person
                // means the same by; Alex 2026-12-29: a DM read on the Mac stayed
                // unread on the phone). Only the note to self's own mark stays:
                // nothing in it is ever unread.
                if Self::notes_to_self(engine)
                    .iter()
                    .any(|(id, _)| id == &space)
                {
                    return;
                }
                if self.read_marks.pending.is_empty() {
                    self.read_marks.flush_at = now_ms().saturating_add(READ_MARK_FLUSH_MS);
                }
                self.read_marks.pending.insert((space, channel), mark);
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, ?space, "could not mark a channel read"),
        }
    }

    /// Write the waiting marks when due, then merge the person's marks from the
    /// note to self into this device's (when the linked-spaces run folded them).
    pub(crate) async fn pump_read_marks<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = now_ms();
        if !self.read_marks.pending.is_empty() && now >= self.read_marks.flush_at {
            self.flush_read_marks(engine, now).await;
        }
    }

    /// Merge every mark the person's devices wrote (folded in `state`) into
    /// this device's, and announce each channel whose mark changed.
    pub(crate) fn merge_read_marks<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        state: &harmony_model::PersonalState,
    ) {
        let mut changed = Vec::new();
        for ((space, channel), mark) in &state.read_marks {
            if engine.epoch(space).is_none() {
                continue;
            }
            match engine.merge_read_mark(space, channel, mark) {
                Ok(true) => changed.push(EngineEvent::ReadMarkChanged {
                    space: space.clone(),
                    channel: *channel,
                }),
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, ?space, "could not merge a read mark"),
            }
        }
        if !changed.is_empty() {
            self.drain_events(changed);
        }
    }

    pub(crate) async fn flush_read_marks<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        now: u64,
    ) {
        let notes = Self::notes_to_self(engine);
        // A device alone in its account has nobody to tell.
        if notes.is_empty() && engine.keystore().account().live_devices().len() < 2 {
            self.read_marks.pending.clear();
            return;
        }
        let Some(target) = notes
            .iter()
            .find(|(_, active)| *active)
            .map(|(id, _)| id.clone())
        else {
            // None yet: start it (nothing else may ever need one), and try again later.
            self.start_note_to_self(engine).await;
            self.read_marks.flush_at = now.saturating_add(READ_MARK_FLUSH_MS);
            return;
        };
        let pending = std::mem::take(&mut self.read_marks.pending);
        for ((space, channel), mark) in pending {
            let entry = PersonalEntry {
                key: PersonalKey::ReadMark {
                    space: space.clone(),
                    channel,
                },
                value: Some(PersonalValue::ReadMark(mark.clone())),
            };
            match engine.send_op(
                &target,
                Content::Personal(entry),
                Some(READ_MARK_LIFETIME_MS),
                now,
            ) {
                Ok(step) => self.drain(step).await,
                Err(e) => {
                    tracing::warn!(error = %e, ?space, "could not record a read mark");
                    self.read_marks.pending.insert((space, channel), mark);
                    self.read_marks.flush_at = now.saturating_add(READ_MARK_FLUSH_MS);
                }
            }
        }
    }
}
