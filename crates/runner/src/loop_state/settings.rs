//! The person's settings follow them to every device of their account (sync
//! rule R17, docs/sync-model.md): verified people, call volumes, notify levels
//! and private channels left or declined.
//!
//! The app owns the settings; this service only carries them. A change made
//! here ([`crate::RunnerHandle::set_personal`]) waits in
//! [`SettingsState::pending`] (the newest per key) and is written into the
//! account's note to self as a [`Content::Personal`] entry at most every
//! [`SETTINGS_FLUSH_MS`]. Level-triggered the other way: every run of the
//! person's entries reports each key's winning entry to the app
//! ([`EngineEvent::PersonalSettings`]) when the list changed, leaving out keys
//! this device is still writing so a slow write is never undone by an older
//! entry. A device alone in its account writes nothing; once it has a sibling
//! and a note to self the report says `synced`, and the app writes every
//! setting the list lacks.

use super::*;
use harmony_core_types::{PersonalEntry, PersonalKey, PersonalValue};

/// How long a changed setting waits before it is written, so dragging a volume
/// slider costs one entry, not one per step.
pub(crate) const SETTINGS_FLUSH_MS: u64 = 10_000;

/// What this service remembers between runs (in memory: a restart loses only
/// settings not yet written, and the app re-sends what the list lacks).
#[derive(Debug, Default)]
pub(crate) struct SettingsState {
    /// Settings to write into the note to self, newest per key.
    pub(crate) pending: BTreeMap<PersonalKey, Option<PersonalValue>>,
    /// When the waiting settings may be written.
    pub(crate) flush_at: u64,
    /// What the app was last told, so a run that changes nothing says nothing.
    pub(crate) reported: Option<(bool, Vec<PersonalEntry>)>,
}

impl LoopState {
    /// One of the person's settings changed on this device.
    pub(crate) fn on_set_personal(&mut self, entry: PersonalEntry) {
        if !harmony_model::is_setting(&entry.key) {
            tracing::warn!(key = ?entry.key, "not a setting; ignored");
            return;
        }
        if self.settings.pending.is_empty() {
            self.settings.flush_at = now_ms().saturating_add(SETTINGS_FLUSH_MS);
        }
        self.settings.pending.insert(entry.key, entry.value);
    }

    /// Write the waiting settings when due.
    pub(crate) async fn pump_settings<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = now_ms();
        if !self.settings.pending.is_empty() && now >= self.settings.flush_at {
            self.flush_settings(engine, now).await;
        }
    }

    /// Whether this account can share settings: another live device and a
    /// note to self in use.
    fn settings_synced<S: RunnerStore>(engine: &Engine<S>) -> bool {
        engine.keystore().account().live_devices().len() >= 2
            && Self::notes_to_self(engine)
                .iter()
                .any(|(_, active)| *active)
    }

    /// Tell the app the person's settings (folded in `state`) if they changed.
    pub(crate) fn report_settings<S: RunnerStore>(
        &mut self,
        engine: &Engine<S>,
        state: &harmony_model::PersonalState,
    ) {
        let synced = Self::settings_synced(engine);
        let entries: Vec<PersonalEntry> = state
            .settings()
            .into_iter()
            .filter(|entry| !self.settings.pending.contains_key(&entry.key))
            .collect();
        let report = (synced, entries);
        if self.settings.reported.as_ref() == Some(&report) {
            return;
        }
        let (synced, entries) = report.clone();
        self.settings.reported = Some(report);
        self.drain_events(vec![EngineEvent::PersonalSettings { entries, synced }]);
    }

    pub(crate) async fn flush_settings<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        now: u64,
    ) {
        let notes = Self::notes_to_self(engine);
        if notes.is_empty() && engine.keystore().account().live_devices().len() < 2 {
            // Nobody to tell; the app writes them again once there is.
            self.settings.pending.clear();
            return;
        }
        let Some(target) = notes
            .iter()
            .find(|(_, active)| *active)
            .map(|(id, _)| id.clone())
        else {
            // None yet: start it (nothing else may ever need one), and try again later.
            self.start_note_to_self(engine).await;
            self.settings.flush_at = now.saturating_add(SETTINGS_FLUSH_MS);
            return;
        };
        let pending = std::mem::take(&mut self.settings.pending);
        for (key, value) in pending {
            let entry = PersonalEntry {
                key: key.clone(),
                value: value.clone(),
            };
            match engine.send_op(&target, Content::Personal(entry), None, now) {
                Ok(step) => self.drain(step).await,
                Err(e) => {
                    tracing::warn!(error = %e, ?key, "could not record a setting");
                    // A refused entry (an invalid value) would fail again.
                    if !matches!(e, harmony_engine::EngineError::InvalidContent(_)) {
                        self.settings.pending.insert(key, value);
                        self.settings.flush_at = now.saturating_add(SETTINGS_FLUSH_MS);
                    }
                }
            }
        }
    }
}
