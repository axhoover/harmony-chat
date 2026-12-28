//! Our profile is the ACCOUNT's, shared by every device of it (sync rule R19,
//! docs/sync-model.md): the newest signed record wins everywhere. The editable
//! name, about line and colour live in each device's local [`Settings`], so
//! this module keeps those settings in step with the account's record.
//!
//! The bug it closes: every launch pushed the device's own settings as a NEW
//! profile version, so a linked phone that started after the laptop replaced
//! the account's about line and colour with its defaults for everyone (and the
//! two devices flipped the profile back and forth on every launch). Now a
//! launch takes the account's record when there is one, a record from another
//! of our devices updates the settings, and only an edit made here signs a new
//! version.

use dioxus::prelude::*;
use harmony_core_types::{IdentityId, ProfileRecord};
use harmony_runner::RunnerHandle;

use crate::settings::Settings;
use crate::settings_ui::update_settings;
use crate::state::Ui;

/// The settings with the account's profile `record` taken in, or `None` when
/// they already match it. `username` is the account's name: a display name
/// equal to it is kept as "no chosen name" (the settings' empty default). Pure.
pub(crate) fn adopt(
    settings: &Settings,
    username: &str,
    record: &ProfileRecord,
) -> Option<Settings> {
    let display_name = if record.display_name == username {
        String::new()
    } else {
        record.display_name.clone()
    };
    let shown_now = crate::local_display_name(settings, username);
    if shown_now == record.display_name
        && settings.status == record.status
        && settings.message_color == record.color
    {
        return None;
    }
    let mut next = settings.clone();
    if shown_now != record.display_name {
        next.display_name = display_name;
    }
    next.status = record.status.clone();
    next.message_color = record.color.clone();
    Some(next)
}

/// Take the account's current profile into the settings, if it has one.
/// Returns whether there was a record (a launch with none pushes the settings
/// to create it).
pub(crate) async fn follow(ui: Ui, handle: &RunnerHandle, me: &IdentityId, username: &str) -> bool {
    let Ok(Some(record)) = handle.profile(me.clone()).await else {
        return false;
    };
    let current = ui.settings.peek().clone();
    if let Some(next) = adopt(&current, username, &record) {
        update_settings(ui, |s| *s = next);
    }
    true
}

/// Whether a launch with no profile record should create one from the local
/// settings: only on an account's ONLY device. A device linked to an account
/// waits for the record its siblings made (it comes with the account's spaces),
/// since a first version signed here from defaults could tie with theirs and win.
pub(crate) async fn should_create(handle: &RunnerHandle) -> bool {
    handle
        .devices()
        .await
        .map_or(true, |own| own.devices.len() <= 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_core_types::{SignatureKey, SIGNATURE_KEY_LEN};

    fn record(name: &str, status: &str, color: &str) -> ProfileRecord {
        ProfileRecord {
            identity: IdentityId([1; 32]),
            device_key: SignatureKey::from_array(&[0; SIGNATURE_KEY_LEN]),
            version: 3,
            display_name: name.into(),
            color: color.into(),
            status: status.into(),
            updated_ms: 0,
            avatar: None,
            signature: Vec::new(),
        }
    }

    /// The phone's defaults must not stand: the laptop's about line and colour
    /// (the account's record) are what the phone's settings show.
    #[test]
    fn a_device_takes_the_accounts_profile_into_its_settings() {
        let phone = Settings::default();
        let next = adopt(
            &phone,
            "alex",
            &record("Alex H", "on the laptop", "#aa3300"),
        )
        .expect("the settings change");
        assert_eq!(next.display_name, "Alex H");
        assert_eq!(next.status, "on the laptop");
        assert_eq!(next.message_color, "#aa3300");
        assert!(
            adopt(&next, "alex", &record("Alex H", "on the laptop", "#aa3300")).is_none(),
            "settings that match the record are left alone"
        );
    }

    /// A record named after the account itself keeps "no chosen name".
    #[test]
    fn the_account_name_stays_the_default_name() {
        let phone = Settings::default();
        let next = adopt(&phone, "alex", &record("alex", "", "#aa3300")).expect("colour changes");
        assert_eq!(next.display_name, "");
        let mut chosen = phone.clone();
        chosen.display_name = "alex".into();
        chosen.message_color = "#aa3300".into();
        assert!(
            adopt(&chosen, "alex", &record("alex", "", "#aa3300")).is_none(),
            "a name typed equal to the account name already matches"
        );
    }
}
