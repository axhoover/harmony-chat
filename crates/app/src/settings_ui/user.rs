//! Your settings dialog, and its Account sections (profile, devices, privacy).
//! The App sections live in [`super::app`].

use dioxus::prelude::*;
use harmony_core_types::STATUS_CUSTOM_MAX_SCALARS;
use harmony_runner::RawImage;

use super::app::{
    AccessibilitySection, AdvancedSection, AppearanceSection, KeybindsSection,
    NotificationsSection, UpdatesSection, VoiceSection,
};
use super::index::{Section, USER_SECTIONS};
use super::{ctl, update_settings, Block, Frame, Row, Search, SectionBlock};
use crate::state::Ui;
use crate::{account, file_asset, local_display_name, profile, settings};

/// Your settings: a searchable dialog over the dimmed app (scrim click, ✕ or Esc
/// closes it). Shown while `Ui::show_settings` is set.
#[component]
pub(crate) fn UserSettings() -> Element {
    let ui = use_context::<Ui>();
    let query = use_signal(String::new);
    use_context_provider(|| Search { query });
    if ui.session.read().is_none() {
        return rsx! {};
    }
    rsx! {
        Frame {
            title: "Settings".to_string(),
            sections: USER_SECTIONS,
            on_close: move |_| ui.show_settings.clone().set(false),
            ProfileSection {}
            DevicesSettings {}
            PrivacySection {}
            AppearanceSection {}
            AccessibilitySection {}
            VoiceSection {}
            NotificationsSection {}
            KeybindsSection {}
            AdvancedSection {}
            UpdatesSection {}
        }
    }
}

/// Send our profile (name, colour, about line) to the runner, which signs and
/// broadcasts it. `None` keeps the avatar. Fired on a field's COMMIT, not per
/// keystroke, so the profile is not re-announced on every character.
async fn push_profile(ui: Ui, mut error: Signal<String>, avatar: Option<RawImage>) {
    let current = ui.settings.peek().clone();
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    let name = local_display_name(&current, &session.username);
    match session
        .handle
        .set_own_profile(name, current.status, current.message_color, avatar)
        .await
    {
        Ok(()) => error.set(String::new()),
        Err(e) => error.set(format!("{e}")),
    }
}

/// Send our availability (Active / Away / Do not disturb + custom message) to the
/// runner, which beats it to every space at once.
fn push_status(ui: Ui, mut error: Signal<String>) {
    let current = ui.settings.peek().clone();
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    spawn(async move {
        match session
            .handle
            .set_status(current.status_state, current.status_custom.clone())
            .await
        {
            Ok(()) => error.set(String::new()),
            Err(e) => error.set(format!("{e}")),
        }
    });
}

#[component]
fn ProfileSection() -> Element {
    let ui = use_context::<Ui>();
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    let settings = ui.settings.read().clone();
    // A picked picture waiting in the crop step: the bytes to send and its preview.
    let mut cropping = use_signal(|| None::<(Vec<u8>, crate::picture_crop::CropSource)>);
    let mut avatar_busy = use_signal(|| false);
    // The runner's typed validation errors, shown inline (the GUI never re-implements
    // the caps).
    let mut profile_error = use_signal(String::new);
    let status_error = use_signal(String::new);
    let own_avatar = ui
        .profiles
        .read()
        .get(&session.me)
        .and_then(|p| p.avatar.clone());

    let choose_avatar = move |_| {
        spawn(async move {
            let Some(file) = crate::file_dialog::AsyncFileDialog::new()
                .add_filter("Images", crate::picture_crop::PICTURE_EXTENSIONS)
                .set_title("Choose a profile picture")
                .pick_file()
                .await
            else {
                return; // cancelled
            };
            let bytes = file.read().await;
            avatar_busy.set(true);
            profile_error.set(String::new());
            match crate::picture_crop::prepare(bytes).await {
                Ok(ready) => cropping.set(Some(ready)),
                Err(text) => profile_error.set(text),
            }
            avatar_busy.set(false);
        });
    };
    // Save the framed picture. It must reach the runner even if Settings closes
    // meanwhile, so the call is detached; only the report back is ours.
    let mut save_avatar = move |raw: RawImage| {
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        let current = ui.settings.peek().clone();
        let name = local_display_name(&current, &session.username);
        avatar_busy.set(true);
        profile_error.set(String::new());
        let done = crate::picture_crop::run_detached(async move {
            session
                .handle
                .set_own_profile(name, current.status, current.message_color, Some(raw))
                .await
        });
        spawn(async move {
            if let Ok(Err(e)) = done.await {
                tracing::warn!("profile picture not saved: {e}");
                profile_error.set(crate::picture_crop::picture_error_text(&e.to_string()));
            }
            avatar_busy.set(false);
        });
    };

    let display = local_display_name(&settings, &session.username);
    rsx! {
        SectionBlock { section: Section::Profile,
            Row { id: "profile-name",
                input {
                    id: ctl("profile-name"),
                    r#type: "text",
                    placeholder: "{session.username}",
                    value: "{settings.display_name}",
                    autocomplete: "off",
                    spellcheck: false,
                    oninput: move |e| {
                        update_settings(ui, |s| s.display_name = e.value());
                    },
                    onchange: move |_| {
                        spawn(push_profile(ui, profile_error, None));
                    },
                }
            }
            Row { id: "profile-color",
                div { class: "connstr",
                    div { class: "swatch", style: "background:{settings.message_color}" }
                    input {
                        id: ctl("profile-color"),
                        r#type: "color",
                        value: "{settings.message_color}",
                        oninput: move |e| {
                            update_settings(ui, |s| s.message_color = e.value());
                        },
                        onchange: move |_| {
                            spawn(push_profile(ui, profile_error, None));
                        },
                    }
                }
            }
            Row { id: "profile-about",
                input {
                    id: ctl("profile-about"),
                    r#type: "text",
                    placeholder: "Say something about yourself (optional)",
                    value: "{settings.status}",
                    autocomplete: "off",
                    spellcheck: false,
                    oninput: move |e| {
                        update_settings(ui, |s| s.status = e.value());
                    },
                    onchange: move |_| {
                        spawn(push_profile(ui, profile_error, None));
                    },
                }
            }
            Row { id: "profile-availability",
                div { class: "status-picker",
                    select {
                        id: ctl("profile-availability"),
                        class: "status-state-select",
                        onchange: move |e| {
                            update_settings(ui, |s| {
                                s.status_state = settings::status_state_from_select(&e.value())
                            });
                            push_status(ui, status_error);
                        },
                        for state in settings::STATUS_STATES.iter().copied() {
                            option {
                                value: "{settings::status_state_select_value(state)}",
                                selected: state == settings.status_state,
                                "{settings::status_state_label(state)}"
                            }
                        }
                    }
                    input {
                        class: "status-custom-input",
                        r#type: "text",
                        "aria-label": "Custom status message",
                        placeholder: "Custom message (optional)",
                        value: "{settings.status_custom}",
                        maxlength: "{STATUS_CUSTOM_MAX_SCALARS}",
                        autocomplete: "off",
                        spellcheck: false,
                        oninput: move |e| {
                            update_settings(ui, |s| s.status_custom = e.value());
                        },
                        onchange: move |_| push_status(ui, status_error),
                    }
                }
            }
            if !status_error.read().is_empty() {
                div { class: "modal-error", role: "alert", "{status_error}" }
            }
            Row { id: "profile-avatar",
                div { class: "avatar-picker",
                    match own_avatar {
                        Some(image) => {
                            let uri = file_asset::avatar_src(&image);
                            rsx! { img { class: "avatar-preview avatar-img", src: "{uri}", alt: "Your profile picture" } }
                        }
                        None => {
                            let initial = profile::avatar_initial(&display, &session.me);
                            let color = settings.message_color.clone();
                            rsx! { div { class: "avatar-preview", style: "background:{color}", "aria-hidden": "true", "{initial}" } }
                        }
                    }
                    div { class: "avatar-picker-actions",
                        button {
                            id: ctl("profile-avatar"),
                            class: "btn-ghost",
                            disabled: avatar_busy(),
                            onclick: choose_avatar,
                            "Choose image…"
                        }
                        if avatar_busy() {
                            span { class: "settings-hint", role: "status", "Saving…" }
                        }
                    }
                }
            }
            if let Some((bytes, source)) = cropping() {
                crate::picture_crop::PictureCropper {
                    source,
                    title: "Frame your profile picture".to_string(),
                    round: true,
                    on_save: move |crop| {
                        cropping.set(None);
                        save_avatar(RawImage {
                            bytes: bytes.clone(),
                            mime_hint: None,
                            crop: Some(crop),
                        });
                    },
                    on_cancel: move |_| cropping.set(None),
                }
            }
            if !profile_error.read().is_empty() {
                div { class: "modal-error", role: "alert", "{profile_error}" }
            }
        }
    }
}

#[component]
fn DevicesSettings() -> Element {
    rsx! {
        SectionBlock { section: Section::Devices,
            Block { id: "devices-list", account::DevicesSection {} }
            Block { id: "devices-signout", account::SignOutRow {} }
        }
    }
}

/// An identity's hex in groups of four, so it can be read aloud and compared.
pub(crate) fn grouped_hex(hex: &str) -> String {
    hex.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

#[component]
fn PrivacySection() -> Element {
    let ui = use_context::<Ui>();
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    let settings = ui.settings.read().clone();
    let account_hex = profile::identity_hex(&session.me);
    let mut copied = use_signal(|| false);
    let spaces = ui.spaces.read().clone();
    let mut blocked: Vec<harmony_core_types::IdentityId> =
        crate::direct::blocked_now(ui).into_iter().collect();
    blocked.sort();
    rsx! {
        SectionBlock { section: Section::Privacy,
            Row { id: "privacy-typing",
                input {
                    id: ctl("privacy-typing"),
                    r#type: "checkbox",
                    checked: settings.show_typing,
                    onchange: move |e| {
                        update_settings(ui, |s| s.show_typing = e.checked());
                    },
                }
            }
            Row { id: "privacy-lifetime",
                select {
                    id: ctl("privacy-lifetime"),
                    onchange: move |e| {
                        update_settings(ui, |s| {
                            s.message_lifetime_ms = settings::lifetime_from_key(&e.value())
                        });
                    },
                    for (key , label , _) in settings::MESSAGE_LIFETIME_PRESETS.iter().copied() {
                        option {
                            value: "{key}",
                            selected: settings::lifetime_key(settings.message_lifetime_ms) == key,
                            "{label}"
                        }
                    }
                }
            }
            Block { id: "privacy-dm-requests",
                if spaces.is_empty() {
                    p { class: "settings-hint", "Join a space first." }
                } else {
                    ul { class: "dm-settings-list",
                        for space in spaces {
                            {
                                let key = space.to_hex();
                                let allowed = !settings.dm_closed_spaces.contains(&key);
                                let name = crate::space_label(ui, &space);
                                let control = format!("{}-{key}", ctl("privacy-dm-requests"));
                                rsx! {
                                    li { key: "{key}",
                                        input {
                                            id: "{control}",
                                            r#type: "checkbox",
                                            checked: allowed,
                                            onchange: move |e| crate::direct::set_requests_from(ui, &space, e.checked()),
                                        }
                                        label { r#for: "{control}", "{name}" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Block { id: "privacy-blocked",
                if blocked.is_empty() {
                    p { class: "settings-hint", "You haven't blocked anyone." }
                } else {
                    ul { class: "dm-settings-list",
                        for who in blocked {
                            {
                                let key = profile::identity_hex(&who);
                                let name = crate::roles_ui::display_name(ui, &who);
                                rsx! {
                                    li { key: "{key}",
                                        span { class: "dm-settings-name", "{name}" }
                                        button {
                                            class: "btn-ghost",
                                            "aria-label": "Unblock {name}",
                                            onclick: move |_| crate::direct::unblock(ui, who.clone()),
                                            "Unblock"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Block { id: "privacy-account",
                div { class: "connstr",
                    code { id: ctl("privacy-account"), class: "account-id mono", "{grouped_hex(&account_hex)}" }
                    button {
                        class: "btn-ghost",
                        onclick: move |_| {
                            copied.set(true);
                            crate::copy_to_clipboard(account_hex.clone());
                        },
                        "Copy"
                    }
                    if copied() {
                        span { class: "copied", role: "status", "copied" }
                    }
                }
            }
            Block { id: "privacy-encryption",
                p { class: "settings-hint",
                    "Messages, files and calls are end-to-end encrypted: only the devices of the people in a space hold its keys. Spaces use MLS (RFC 9420) with a hybrid post-quantum key exchange (ML-KEM-768 with X25519), and keys change whenever someone joins or leaves. Peers relay only ciphertext."
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouped_hex_splits_into_fours() {
        assert_eq!(grouped_hex("0123456789ab"), "0123 4567 89ab");
        assert_eq!(grouped_hex("01234"), "0123 4");
        assert_eq!(grouped_hex(""), "");
    }
}
