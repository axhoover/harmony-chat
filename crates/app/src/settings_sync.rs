//! The person's settings follow them to every device of their account (sync rule
//! R17, docs/sync-model.md): people marked verified, call volumes, notify levels
//! and private channels left or declined.
//!
//! The runner carries them through the account's note to self; this module turns
//! them into [`Settings`] and back. A change made here is written as a
//! [`PersonalEntry`] (`publish_*`); the runner reports each key's newest entry
//! ([`EngineEvent::PersonalSettings`](harmony_engine::EngineEvent)), which
//! [`apply`] writes into the settings, and when the account can share them the
//! settings the list lacks are written once ([`missing`]).
//!
//! A verified mark names the root key it was made under ([`PersonalValue::Verified`]):
//! a device shows it only while its own view of that account has the same root,
//! so a rotation (how a thief with the recovery phrase takes an account over)
//! ends the mark on every device without anyone writing. A fork does not change
//! the root sequence, so the device that sees one writes the mark off for all.

use dioxus::prelude::*;
use harmony_core_types::{IdentityId, NotifyChoice, PersonalEntry, PersonalKey, PersonalValue};

use crate::profile::{identity_from_hex, identity_hex};
use crate::settings::{NotifyLevel, Settings};
use crate::settings_ui::update_settings;
use crate::state::Ui;

/// The entries the runner last reported, kept so a later change to an account's
/// root (or meeting it) can apply its verified mark again.
pub(crate) fn remember(mut ui: Ui, entries: &[PersonalEntry]) {
    ui.personal_settings.set(entries.to_vec());
}

/// Write one setting for the person's other devices (no-op without a session).
fn publish(ui: Ui, entry: PersonalEntry) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    dioxus::core::spawn_forever(async move {
        if let Err(e) = session.handle.set_personal(entry).await {
            tracing::warn!("could not share a setting: {e}");
        }
    });
}

/// The person marked `identity` verified (under its current root) or not.
pub(crate) fn publish_verified(mut ui: Ui, identity: IdentityId, verified: bool) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    // The remembered entry is older than this choice: never apply it again.
    ui.personal_settings
        .write()
        .retain(|e| e.key != PersonalKey::Verified(identity.clone()));
    dioxus::core::spawn_forever(async move {
        let value = if verified {
            match session.handle.account_root_seq(identity.clone()).await {
                Ok(Some(seq)) => Some(seq),
                // An account we hold no log for cannot be bound to a root.
                _ => return,
            }
        } else {
            None
        };
        let entry = PersonalEntry {
            key: PersonalKey::Verified(identity),
            value: Some(PersonalValue::Verified(value)),
        };
        if let Err(e) = session.handle.set_personal(entry).await {
            tracing::warn!("could not share a verified mark: {e}");
        }
    });
}

/// The person set `identity`'s call volume to `gain` (1.0 = unchanged).
pub(crate) fn publish_volume(ui: Ui, identity: IdentityId, gain: f32) {
    publish(ui, volume_entry(identity, gain));
}

/// The person set their default notify level (`space: None`) or a space's
/// override (`level: None` = follow the default).
pub(crate) fn publish_notify(ui: Ui, space: Option<&str>, level: Option<NotifyLevel>) {
    let space = match space {
        Some(hex) => match harmony_core_types::SpaceId::from_hex(hex) {
            Some(id) => Some(id),
            None => return,
        },
        None => None,
    };
    publish(
        ui,
        PersonalEntry {
            key: PersonalKey::Notify(space),
            value: level.map(|l| PersonalValue::Notify(choice(l))),
        },
    );
}

/// The person left or declined the private channel `space`.
pub(crate) fn publish_private_left(ui: Ui, space: &harmony_core_types::SpaceId) {
    publish(
        ui,
        PersonalEntry {
            key: PersonalKey::PrivateLeft(space.clone()),
            value: Some(PersonalValue::PrivateLeft(true)),
        },
    );
}

/// The runner reported the person's settings: apply them, and when they can be
/// shared, write the ones this device has that the list lacks.
pub(crate) async fn on_report(
    ui: Ui,
    handle: &harmony_runner::RunnerHandle,
    entries: Vec<PersonalEntry>,
    synced: bool,
) {
    remember(ui, &entries);
    let seqs = root_seqs(handle, &entries).await;
    let current = ui.settings.peek().clone();
    let mut next = current.clone();
    apply(&mut next, &entries, |id| seqs.get(id).copied().flatten());
    if next != current {
        update_settings(ui, |s| *s = next.clone());
        push_volumes(ui, &current, &next);
    }
    if !synced {
        return;
    }
    let (entries_out, verified) = missing(&next, &entries);
    for entry in entries_out {
        if let Err(e) = handle.set_personal(entry).await {
            tracing::warn!("could not share a setting: {e}");
        }
    }
    for identity in verified {
        publish_verified(ui, identity, true);
    }
}

/// Apply the remembered verified mark of `identity` again (its root changed, or
/// this device just met it).
pub(crate) async fn reapply_verified(
    ui: Ui,
    handle: &harmony_runner::RunnerHandle,
    identity: &IdentityId,
) {
    let entries: Vec<PersonalEntry> = ui
        .personal_settings
        .peek()
        .iter()
        .filter(|e| e.key == PersonalKey::Verified(identity.clone()))
        .cloned()
        .collect();
    if entries.is_empty() {
        return;
    }
    let seq = handle
        .account_root_seq(identity.clone())
        .await
        .ok()
        .flatten();
    let current = ui.settings.peek().clone();
    let mut next = current.clone();
    apply(&mut next, &entries, |_| seq);
    if next != current {
        update_settings(ui, |s| *s = next.clone());
    }
}

/// The root sequence of every account a verified mark in `entries` names.
async fn root_seqs(
    handle: &harmony_runner::RunnerHandle,
    entries: &[PersonalEntry],
) -> std::collections::BTreeMap<IdentityId, Option<u32>> {
    let mut seqs = std::collections::BTreeMap::new();
    for entry in entries {
        if let PersonalKey::Verified(identity) = &entry.key {
            let seq = handle
                .account_root_seq(identity.clone())
                .await
                .ok()
                .flatten();
            seqs.insert(identity.clone(), seq);
        }
    }
    seqs
}

/// Hand the runner every volume that changed, so a call in progress follows.
fn push_volumes(ui: Ui, before: &Settings, after: &Settings) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    let mut changed = Vec::new();
    for hex in before.volumes.keys().chain(after.volumes.keys()) {
        if before.volumes.get(hex) != after.volumes.get(hex) {
            if let Some(id) = identity_from_hex(hex) {
                changed.push((id, after.volumes.get(hex).copied().unwrap_or(1.0)));
            }
        }
    }
    if changed.is_empty() {
        return;
    }
    dioxus::core::spawn_forever(async move {
        for (id, gain) in changed {
            let _ = session.handle.set_volume(id, gain).await;
        }
    });
}

fn choice(level: NotifyLevel) -> NotifyChoice {
    match level {
        NotifyLevel::All => NotifyChoice::All,
        NotifyLevel::Mentions => NotifyChoice::Mentions,
        NotifyLevel::Nothing => NotifyChoice::Nothing,
    }
}

fn level(choice: NotifyChoice) -> NotifyLevel {
    match choice {
        NotifyChoice::All => NotifyLevel::All,
        NotifyChoice::Mentions => NotifyLevel::Mentions,
        NotifyChoice::Nothing => NotifyLevel::Nothing,
    }
}

fn volume_entry(identity: IdentityId, gain: f32) -> PersonalEntry {
    let permille = if gain.is_nan() || gain <= 0.0 {
        0
    } else {
        (gain * 1000.0)
            .round()
            .min(f32::from(harmony_core_types::MAX_PERSONAL_VOLUME_PERMILLE)) as u16
    };
    PersonalEntry {
        key: PersonalKey::Volume(identity),
        // Unity is the default: clear the entry rather than store it.
        value: (permille != 1000).then_some(PersonalValue::Volume(permille)),
    }
}

/// Write `entries` (each key's newest entry) into `settings`. `root_seq` is this
/// device's view of an account's root sequence (`None`: never met). PURE.
pub(crate) fn apply(
    settings: &mut Settings,
    entries: &[PersonalEntry],
    root_seq: impl Fn(&IdentityId) -> Option<u32>,
) {
    for entry in entries {
        match (&entry.key, &entry.value) {
            (PersonalKey::Verified(identity), value) => {
                let hex = identity_hex(identity);
                match (value, root_seq(identity)) {
                    // Not met yet: decided when this device meets the account.
                    (Some(PersonalValue::Verified(Some(_))), None) => {}
                    (Some(PersonalValue::Verified(Some(k))), Some(seq)) if *k == seq => {
                        settings.verified.insert(hex);
                    }
                    _ => {
                        settings.verified.remove(&hex);
                    }
                }
            }
            (PersonalKey::Volume(identity), value) => {
                let hex = identity_hex(identity);
                match value {
                    Some(PersonalValue::Volume(permille)) => {
                        settings.volumes.insert(hex, f32::from(*permille) / 1000.0);
                    }
                    _ => {
                        settings.volumes.remove(&hex);
                    }
                }
            }
            (PersonalKey::Notify(None), Some(PersonalValue::Notify(c))) => {
                settings.notify_level = level(*c);
            }
            (PersonalKey::Notify(Some(space)), value) => {
                let hex = space.to_hex();
                match value {
                    Some(PersonalValue::Notify(c)) => {
                        settings.space_notify.insert(hex, level(*c));
                    }
                    _ => {
                        settings.space_notify.remove(&hex);
                    }
                }
            }
            (PersonalKey::PrivateLeft(space), Some(PersonalValue::PrivateLeft(true))) => {
                settings.private_left.insert(space.to_hex());
            }
            _ => {}
        }
    }
}

/// The settings in `settings` that `entries` says nothing about, to be written
/// for the person's other devices: entries ready to send, and the accounts
/// marked verified (their entry needs the account's root sequence). PURE.
pub(crate) fn missing(
    settings: &Settings,
    entries: &[PersonalEntry],
) -> (Vec<PersonalEntry>, Vec<IdentityId>) {
    let has = |key: &PersonalKey| entries.iter().any(|e| &e.key == key);
    let mut out = Vec::new();
    let mut verified = Vec::new();
    for hex in &settings.verified {
        if let Some(id) = identity_from_hex(hex) {
            if !has(&PersonalKey::Verified(id.clone())) {
                verified.push(id);
            }
        }
    }
    for (hex, gain) in &settings.volumes {
        if let Some(id) = identity_from_hex(hex) {
            let entry = volume_entry(id, *gain);
            if !has(&entry.key) && entry.value.is_some() {
                out.push(entry);
            }
        }
    }
    if !has(&PersonalKey::Notify(None)) {
        out.push(PersonalEntry {
            key: PersonalKey::Notify(None),
            value: Some(PersonalValue::Notify(choice(settings.notify_level))),
        });
    }
    for (hex, l) in &settings.space_notify {
        if let Some(space) = harmony_core_types::SpaceId::from_hex(hex) {
            let key = PersonalKey::Notify(Some(space));
            if !has(&key) {
                out.push(PersonalEntry {
                    key,
                    value: Some(PersonalValue::Notify(choice(*l))),
                });
            }
        }
    }
    for hex in &settings.private_left {
        if let Some(space) = harmony_core_types::SpaceId::from_hex(hex) {
            let key = PersonalKey::PrivateLeft(space);
            if !has(&key) {
                out.push(PersonalEntry {
                    key,
                    value: Some(PersonalValue::PrivateLeft(true)),
                });
            }
        }
    }
    (out, verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_core_types::SpaceId;

    fn who(b: u8) -> IdentityId {
        IdentityId([b; 32])
    }

    fn verified(id: u8, value: Option<u32>) -> PersonalEntry {
        PersonalEntry {
            key: PersonalKey::Verified(who(id)),
            value: Some(PersonalValue::Verified(value)),
        }
    }

    /// A mark made under root 1 shows on a device that knows root 1, not on one
    /// that saw a rotation to root 2 (the account may have changed hands).
    #[test]
    fn a_verified_mark_from_another_device_holds_only_under_the_same_root() {
        let mut s = Settings::default();
        apply(&mut s, &[verified(1, Some(1))], |_| Some(1));
        assert!(s.verified.contains(&identity_hex(&who(1))));
        apply(&mut s, &[verified(1, Some(1))], |_| Some(2));
        assert!(
            !s.verified.contains(&identity_hex(&who(1))),
            "rotated since"
        );
        // An account this device has not met yet: left as it is, for later.
        let mut fresh = Settings::default();
        apply(&mut fresh, &[verified(1, Some(1))], |_| None);
        assert!(fresh.verified.is_empty());
        // Unmarked on another device: unmarked here.
        let mut s = Settings::default();
        s.verified.insert(identity_hex(&who(1)));
        apply(&mut s, &[verified(1, None)], |_| Some(1));
        assert!(s.verified.is_empty());
    }

    #[test]
    fn volumes_notify_levels_and_left_channels_apply_and_round_trip() {
        let mut here = Settings::default();
        here.volumes.insert(identity_hex(&who(2)), 0.0);
        here.volumes.insert(identity_hex(&who(3)), 1.5);
        here.notify_level = NotifyLevel::Mentions;
        let space = SpaceId([9; 32]);
        here.space_notify
            .insert(space.to_hex(), NotifyLevel::Nothing);
        here.private_left.insert(SpaceId([8; 32]).to_hex());
        here.verified.insert(identity_hex(&who(4)));
        let (entries, to_verify) = missing(&here, &[]);
        assert_eq!(to_verify, vec![who(4)]);
        let mut there = Settings::default();
        apply(&mut there, &entries, |_| Some(0));
        assert_eq!(there.volumes, here.volumes);
        assert_eq!(there.notify_level, NotifyLevel::Mentions);
        assert_eq!(there.space_notify, here.space_notify);
        assert_eq!(there.private_left, here.private_left);
        // Nothing is missing once every entry is known.
        let (again, _) = missing(&here, &entries);
        assert!(again.is_empty(), "{again:?}");
        // A cleared override and a volume back to unity are removed.
        let cleared = [
            PersonalEntry {
                key: PersonalKey::Notify(Some(space)),
                value: None,
            },
            volume_entry(who(3), 1.0),
        ];
        apply(&mut there, &cleared, |_| Some(0));
        assert!(there.space_notify.is_empty());
        assert!(!there.volumes.contains_key(&identity_hex(&who(3))));
    }

    #[test]
    fn a_volume_entry_stays_within_its_limit() {
        let loud = volume_entry(who(1), 9.0);
        assert_eq!(
            loud.value,
            Some(PersonalValue::Volume(
                harmony_core_types::MAX_PERSONAL_VOLUME_PERMILLE
            ))
        );
        assert_eq!(
            volume_entry(who(1), f32::NAN).value,
            Some(PersonalValue::Volume(0))
        );
        assert_eq!(volume_entry(who(1), 1.0).value, None);
    }
}
