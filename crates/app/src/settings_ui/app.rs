//! The App sections of your settings dialog: appearance, accessibility, voice and
//! video, notifications, keyboard shortcuts, advanced, and updates.

use dioxus::prelude::*;
use harmony_media_cpal::{input_devices, output_devices};

use super::index::Section;
use super::{ctl, update_settings, Block, Row, SectionBlock};
use crate::helpers::{
    persist_settings, push_voice_processing, toggle_self_test, update_device_selection,
};
use crate::settings::{
    self, Announce, CallIndicatorStyle, Contrast, Density, Motion, NoiseLevel, NotifyLevel,
    Settings, Theme, LETTER_SPACING_RANGE, LINE_HEIGHT_RANGE, TEXT_SCALE_RANGE, WORD_SPACING_RANGE,
};
use crate::state::Ui;
use crate::updates::UpdateState;
use crate::{connstr, notify, paths, DEFAULT_CSS_TEXT};

/// Change the settings while a slider moves, WITHOUT writing the file; the slider's
/// `onchange` (release) persists once via [`persist_settings`].
fn live_settings(mut ui: Ui, change: impl FnOnce(&mut Settings)) {
    let mut next = ui.settings.peek().clone();
    change(&mut next);
    ui.settings.set(next);
}

/// Parse a slider's value, ignoring junk.
fn slider(value: &str) -> Option<f32> {
    value.parse::<f32>().ok().filter(|v| v.is_finite())
}

// === Appearance ===

#[component]
pub(crate) fn AppearanceSection() -> Element {
    let ui = use_context::<Ui>();
    let settings = ui.settings.read().clone();
    let has_custom_css = !ui.custom_css.read().is_empty();
    // One line about the last custom-CSS action ("Imported 1234 bytes").
    let mut css_note = use_signal(String::new);

    let import_css = move |_| {
        let mut custom_css = ui.custom_css;
        spawn(async move {
            let Some(file) = crate::file_dialog::AsyncFileDialog::new()
                .add_filter("CSS", &["css"])
                .set_title("Import a custom stylesheet")
                .pick_file()
                .await
            else {
                return;
            };
            let text = String::from_utf8_lossy(&file.read().await).into_owned();
            let Some(path) = paths::custom_css_path() else {
                css_note.set("No data folder available".to_string());
                return;
            };
            if let Err(e) = settings::save_custom_css(&path, &text) {
                css_note.set(format!("Could not save: {e}"));
                return;
            }
            let len = text.len();
            custom_css.set(text);
            // Importing turns it on (otherwise nothing visible happens).
            update_settings(ui, |s| s.custom_css_enabled = true);
            css_note.set(format!("Imported {len} bytes"));
        });
    };
    let clear_css = move |_| {
        let mut custom_css = ui.custom_css;
        if let Some(path) = paths::custom_css_path() {
            if let Err(e) = settings::clear_custom_css(&path) {
                css_note.set(format!("Could not clear: {e}"));
                return;
            }
        }
        custom_css.set(String::new());
        update_settings(ui, |s| s.custom_css_enabled = false);
        css_note.set("Cleared".to_string());
    };
    // Save a stylesheet to a chosen file: the bundled theme or the current custom one.
    let download_css = move |default: bool| {
        let (suggested, contents) = if default {
            ("harmony-default-theme.css", DEFAULT_CSS_TEXT.to_string())
        } else {
            ("harmony-custom.css", ui.custom_css.peek().clone())
        };
        spawn(async move {
            let Some(file) = crate::file_dialog::AsyncFileDialog::new()
                .add_filter("CSS", &["css"])
                .set_file_name(suggested)
                .set_title("Save stylesheet")
                .save_file()
                .await
            else {
                return;
            };
            match file.write(contents.as_bytes()).await {
                Ok(()) => css_note.set(format!("Saved {}", file.file_name())),
                Err(e) => css_note.set(format!("Could not save: {e}")),
            }
        });
    };

    rsx! {
        SectionBlock { section: Section::Appearance,
            Row { id: "appearance-theme",
                select {
                    id: ctl("appearance-theme"),
                    onchange: move |e| {
                        update_settings(ui, |s| s.theme = Theme::from_select(&e.value()));
                    },
                    for (theme , label) in [
                        (Theme::System, "Follow system"),
                        (Theme::Dark, "Dark"),
                        (Theme::Light, "Light"),
                    ] {
                        option {
                            value: "{theme.select_value()}",
                            selected: settings.theme == theme,
                            "{label}"
                        }
                    }
                }
            }
            Row { id: "appearance-density",
                select {
                    id: ctl("appearance-density"),
                    onchange: move |e| {
                        update_settings(ui, |s| s.density = Density::from_select(&e.value()));
                    },
                    for (density , value , label) in Density::OPTIONS {
                        option { value: "{value}", selected: settings.density == density, "{label}" }
                    }
                }
            }
            Row { id: "appearance-name-colors",
                input {
                    id: ctl("appearance-name-colors"),
                    r#type: "checkbox",
                    checked: settings.name_colors,
                    onchange: move |e| {
                        update_settings(ui, |s| s.name_colors = e.checked());
                    },
                }
            }
            Row { id: "appearance-call-indicator",
                select {
                    id: ctl("appearance-call-indicator"),
                    onchange: move |e| {
                        update_settings(ui, |s| {
                            s.call_indicator = CallIndicatorStyle::from_select(&e.value())
                        });
                    },
                    for (style , label) in [
                        (CallIndicatorStyle::IconOnly, "Icon only"),
                        (CallIndicatorStyle::IconCount, "Icon and participant count"),
                        (CallIndicatorStyle::None, "No indicator"),
                    ] {
                        option {
                            value: "{style.select_value()}",
                            selected: settings.call_indicator == style,
                            "{label}"
                        }
                    }
                }
            }
            Block { id: "appearance-css",
                div { class: "settings-row",
                    label { r#for: ctl("appearance-css"), "Use my stylesheet" }
                    input {
                        id: ctl("appearance-css"),
                        r#type: "checkbox",
                        checked: settings.custom_css_enabled,
                        disabled: !has_custom_css,
                        onchange: move |e| {
                            update_settings(ui, |s| s.custom_css_enabled = e.checked());
                        },
                    }
                }
                div { class: "css-actions",
                    button { class: "btn-ghost", onclick: import_css, "Import CSS file…" }
                    button { class: "btn-ghost", onclick: move |_| download_css(true), "Download default theme" }
                    if has_custom_css {
                        button { class: "btn-ghost", onclick: move |_| download_css(false), "Download current" }
                        button { class: "btn-ghost", onclick: clear_css, "Clear" }
                    }
                }
                if !css_note.read().is_empty() {
                    div { class: "settings-hint", role: "status", "{css_note}" }
                }
            }
        }
    }
}

// === Accessibility ===

/// A labelled range slider bound to one `f32` preference. Moves update live; the
/// release writes the settings file once.
#[component]
fn PrefSlider(
    id: &'static str,
    value: f32,
    range: (f32, f32),
    step: f32,
    /// How the current value reads, e.g. "125%".
    shown: String,
    set: Callback<f32>,
) -> Element {
    let ui = use_context::<Ui>();
    rsx! {
        div { class: "pref-slider",
            input {
                id: ctl(id),
                r#type: "range",
                min: "{range.0}",
                max: "{range.1}",
                step: "{step}",
                value: "{value}",
                "aria-valuetext": "{shown}",
                oninput: move |e| {
                    if let Some(v) = slider(&e.value()) {
                        set.call(v);
                    }
                },
                onchange: move |_| persist_settings(ui),
            }
            span { class: "pref-slider-value", "aria-hidden": "true", "{shown}" }
        }
    }
}

#[component]
pub(crate) fn AccessibilitySection() -> Element {
    let ui = use_context::<Ui>();
    let s = ui.settings.read().clone();
    let percent = |v: f32| format!("{:.0}%", v * 100.0);
    rsx! {
        SectionBlock { section: Section::Accessibility,
            Row { id: "a11y-text-size",
                PrefSlider {
                    id: "a11y-text-size",
                    value: settings::clamp_pref(s.text_scale, TEXT_SCALE_RANGE, 1.0),
                    range: TEXT_SCALE_RANGE,
                    step: 0.05,
                    shown: percent(s.text_scale),
                    set: move |v| live_settings(ui, |s| s.text_scale = v),
                }
            }
            Row { id: "a11y-motion",
                select {
                    id: ctl("a11y-motion"),
                    onchange: move |e| {
                        update_settings(ui, |s| s.motion = Motion::from_select(&e.value()));
                    },
                    for (m , value , label) in Motion::OPTIONS.iter().copied() {
                        option { value: "{value}", selected: s.motion == m, "{label}" }
                    }
                }
            }
            Row { id: "a11y-contrast",
                select {
                    id: ctl("a11y-contrast"),
                    onchange: move |e| {
                        update_settings(ui, |s| s.contrast = Contrast::from_select(&e.value()));
                    },
                    for (c , value , label) in Contrast::OPTIONS.iter().copied() {
                        option { value: "{value}", selected: s.contrast == c, "{label}" }
                    }
                }
            }
            Row { id: "a11y-underline",
                input {
                    id: ctl("a11y-underline"),
                    r#type: "checkbox",
                    checked: s.underline_links,
                    onchange: move |e| {
                        update_settings(ui, |s| s.underline_links = e.checked());
                    },
                }
            }
            Row { id: "a11y-line-height",
                PrefSlider {
                    id: "a11y-line-height",
                    value: settings::clamp_pref(s.line_height, LINE_HEIGHT_RANGE, settings::DEFAULT_LINE_HEIGHT),
                    range: LINE_HEIGHT_RANGE,
                    step: 0.1,
                    shown: format!("{:.1}", s.line_height),
                    set: move |v| live_settings(ui, |s| s.line_height = v),
                }
            }
            Row { id: "a11y-letter-spacing",
                PrefSlider {
                    id: "a11y-letter-spacing",
                    value: settings::clamp_pref(s.letter_spacing_em, LETTER_SPACING_RANGE, 0.0),
                    range: LETTER_SPACING_RANGE,
                    step: 0.01,
                    shown: format!("{:.2} em", s.letter_spacing_em),
                    set: move |v| live_settings(ui, |s| s.letter_spacing_em = v),
                }
            }
            Row { id: "a11y-word-spacing",
                PrefSlider {
                    id: "a11y-word-spacing",
                    value: settings::clamp_pref(s.word_spacing_em, WORD_SPACING_RANGE, 0.0),
                    range: WORD_SPACING_RANGE,
                    step: 0.05,
                    shown: format!("{:.2} em", s.word_spacing_em),
                    set: move |v| live_settings(ui, |s| s.word_spacing_em = v),
                }
            }
            Row { id: "a11y-announce",
                select {
                    id: ctl("a11y-announce"),
                    onchange: move |e| {
                        update_settings(ui, |s| s.announce = Announce::from_select(&e.value()));
                    },
                    for (a , value , label) in Announce::OPTIONS.iter().copied() {
                        option { value: "{value}", selected: s.announce == a, "{label}" }
                    }
                }
            }
        }
    }
}

// === Voice & video ===

/// Push the screen-share quality to the runner (applies to the next share).
fn push_screen_quality(ui: Ui) {
    let s = ui.settings.peek().clone();
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    spawn(async move {
        let quality = harmony_runner::ScreenQuality {
            max_height: s.screen_max_height,
            fps: s.screen_fps,
        };
        if let Err(e) = session.handle.set_screen_quality(quality).await {
            tracing::warn!("set_screen_quality failed: {e}");
        }
    });
}

#[component]
pub(crate) fn VoiceSection() -> Element {
    let ui = use_context::<Ui>();
    let s = ui.settings.read().clone();
    let self_test_on = *ui.self_test.read();
    // Enumerate audio devices ONCE per open, not on every re-render (a keystroke in
    // the search box must not re-probe the OS device list).
    let device_lists = use_signal(|| (input_devices(), output_devices()));
    let (inputs, outputs) = device_lists.read().clone();
    let input_value = s.input_device.clone().unwrap_or_default();
    let output_value = s.output_device.clone().unwrap_or_default();
    // Choose a device: update the shared selection the backend reads at call start,
    // and persist it.
    let choose = move |input: bool, value: String| {
        let selected = (!value.is_empty()).then_some(value);
        if let Some(session) = ui.session.peek().clone() {
            update_device_selection(&session.devices, input, selected.clone());
        }
        update_settings(ui, |s| {
            if input {
                s.input_device = selected;
            } else {
                s.output_device = selected;
            }
        });
    };
    rsx! {
        SectionBlock { section: Section::Voice,
            Row { id: "voice-self-test",
                button {
                    id: ctl("voice-self-test"),
                    class: if self_test_on { "btn-ghost active" } else { "btn-ghost" },
                    "aria-pressed": if self_test_on { "true" } else { "false" },
                    onclick: move |_| toggle_self_test(ui),
                    if self_test_on { "Stop self-test" } else { "Start self-test" }
                }
            }
            Row { id: "voice-input",
                select {
                    id: ctl("voice-input"),
                    onchange: move |e| choose(true, e.value()),
                    option { value: "", selected: input_value.is_empty(), "System default" }
                    for name in inputs {
                        option { value: "{name}", selected: name == input_value, "{name}" }
                    }
                }
            }
            Row { id: "voice-output",
                select {
                    id: ctl("voice-output"),
                    onchange: move |e| choose(false, e.value()),
                    option { value: "", selected: output_value.is_empty(), "System default" }
                    for name in outputs {
                        option { value: "{name}", selected: name == output_value, "{name}" }
                    }
                }
            }
            Row { id: "voice-echo",
                input {
                    id: ctl("voice-echo"),
                    r#type: "checkbox",
                    checked: s.echo_cancellation,
                    onchange: move |e| {
                        let next = update_settings(ui, |s| s.echo_cancellation = e.checked());
                        push_voice_processing(ui, next.voice_processing());
                    },
                }
            }
            Row { id: "voice-noise",
                select {
                    id: ctl("voice-noise"),
                    value: "{s.noise_suppression.select_value()}",
                    onchange: move |e| {
                        let next = update_settings(ui, |s| {
                            s.noise_suppression = NoiseLevel::from_select(&e.value())
                        });
                        push_voice_processing(ui, next.voice_processing());
                    },
                    for (level , value , label) in NoiseLevel::OPTIONS {
                        option { value: "{value}", selected: level == s.noise_suppression, "{label}" }
                    }
                }
            }
            Row { id: "voice-gain",
                input {
                    id: ctl("voice-gain"),
                    r#type: "checkbox",
                    checked: s.auto_gain,
                    onchange: move |e| {
                        let next = update_settings(ui, |s| s.auto_gain = e.checked());
                        push_voice_processing(ui, next.voice_processing());
                    },
                }
            }
            Row { id: "video-resolution",
                select {
                    id: ctl("video-resolution"),
                    onchange: move |e| {
                        let Ok(h) = e.value().parse::<u32>() else { return };
                        update_settings(ui, |s| s.screen_max_height = h);
                        push_screen_quality(ui);
                    },
                    for (value , label) in settings::SCREEN_HEIGHT_OPTIONS.iter().copied() {
                        option { value: "{value}", selected: value == s.screen_max_height, "{label}" }
                    }
                }
            }
            Row { id: "video-fps",
                select {
                    id: ctl("video-fps"),
                    onchange: move |e| {
                        let Ok(f) = e.value().parse::<u32>() else { return };
                        update_settings(ui, |s| s.screen_fps = f);
                        push_screen_quality(ui);
                    },
                    for (value , label) in settings::SCREEN_FPS_OPTIONS.iter().copied() {
                        option { value: "{value}", selected: value == s.screen_fps, "{label}" }
                    }
                }
            }
            Row { id: "video-auto-watch",
                input {
                    id: ctl("video-auto-watch"),
                    r#type: "checkbox",
                    checked: s.auto_watch_shares,
                    onchange: move |e| {
                        update_settings(ui, |s| s.auto_watch_shares = e.checked());
                        crate::watching::refresh_all(ui);
                    },
                }
            }
        }
    }
}

// === Notifications ===

/// The `<select>` value for "use my default" in a per-space override menu.
pub(crate) const DEFAULT_LEVEL_VALUE: &str = "default";

/// Set or clear `space`'s notify override from a per-space menu value.
pub(crate) fn set_space_level(ui: Ui, space: &str, value: &str) {
    let space = space.to_string();
    let level = (value != DEFAULT_LEVEL_VALUE).then(|| NotifyLevel::from_select(value));
    crate::settings_sync::publish_notify(ui, Some(&space), level);
    update_settings(ui, |s| match level {
        Some(level) => {
            s.space_notify.insert(space, level);
        }
        None => {
            s.space_notify.remove(&space);
        }
    });
}

/// A per-space notify menu: "Default (…)" then each level.
#[component]
pub(crate) fn SpaceLevelSelect(space: String, name: String, id: String) -> Element {
    let ui = use_context::<Ui>();
    let s = ui.settings.read();
    let current = s.space_notify.get(&space).copied();
    let default_label = s.notify_level.label();
    let target = space.clone();
    rsx! {
        select {
            id: "{id}",
            "aria-label": "Notifications for {name}",
            onchange: move |e| set_space_level(ui, &target, &e.value()),
            option {
                value: DEFAULT_LEVEL_VALUE,
                selected: current.is_none(),
                "Default ({default_label})"
            }
            for (level , value , label) in NotifyLevel::OPTIONS.iter().copied() {
                option { value: "{value}", selected: current == Some(level), "{label}" }
            }
        }
    }
}

#[component]
pub(crate) fn NotificationsSection() -> Element {
    let ui = use_context::<Ui>();
    let s = ui.settings.read().clone();
    let spaces = ui.spaces.read().clone();
    rsx! {
        SectionBlock { section: Section::Notifications,
            Row { id: "notify-desktop",
                input {
                    id: ctl("notify-desktop"),
                    r#type: "checkbox",
                    checked: s.desktop_notifications,
                    onchange: move |e| {
                        update_settings(ui, |s| s.desktop_notifications = e.checked());
                    },
                }
            }
            Row { id: "notify-level",
                select {
                    id: ctl("notify-level"),
                    onchange: move |e| {
                        let level = NotifyLevel::from_select(&e.value());
                        update_settings(ui, |s| s.notify_level = level);
                        crate::settings_sync::publish_notify(ui, None, Some(level));
                    },
                    for (level , value , label) in NotifyLevel::OPTIONS.iter().copied() {
                        option { value: "{value}", selected: s.notify_level == level, "{label}" }
                    }
                }
            }
            Row { id: "notify-sound",
                input {
                    id: ctl("notify-sound"),
                    r#type: "checkbox",
                    checked: s.notification_sound,
                    onchange: move |e| {
                        update_settings(ui, |s| s.notification_sound = e.checked());
                    },
                }
            }
            Row { id: "notify-preview",
                input {
                    id: ctl("notify-preview"),
                    r#type: "checkbox",
                    checked: s.notification_preview,
                    onchange: move |e| {
                        update_settings(ui, |s| s.notification_preview = e.checked());
                    },
                }
            }
            Row { id: "notify-focused",
                input {
                    id: ctl("notify-focused"),
                    r#type: "checkbox",
                    checked: s.notify_when_focused,
                    onchange: move |e| {
                        update_settings(ui, |s| s.notify_when_focused = e.checked());
                    },
                }
            }
            Row { id: "notify-test",
                button {
                    id: ctl("notify-test"),
                    class: "btn-ghost",
                    onclick: move |_| {
                        let s = ui.settings.peek().clone();
                        if s.notification_sound {
                            notify::play_sound();
                        }
                        if s.desktop_notifications {
                            notify::show_os_notification(
                                "Harmony".to_string(),
                                "Notifications are working.".to_string(),
                            );
                        }
                    },
                    "Send a test notification"
                }
            }
            Block { id: "notify-spaces",
                if spaces.is_empty() {
                    p { class: "settings-hint", "Join a space to set its notifications here." }
                }
                for (i , space) in spaces.iter().enumerate() {
                    div { key: "{space.to_hex()}", class: "settings-row",
                        label { r#for: "space-level-{i}", "{crate::helpers::space_label(ui, space)}" }
                        SpaceLevelSelect {
                            space: space.to_hex(),
                            name: crate::helpers::space_label(ui, space),
                            id: format!("space-level-{i}"),
                        }
                    }
                }
            }
        }
    }
}

// === Keyboard shortcuts ===

/// The modifier key name on this platform.
fn primary_modifier() -> &'static str {
    if cfg!(target_os = "macos") {
        "⌘"
    } else {
        "Ctrl"
    }
}

/// Every shortcut the app handles, as `(keys, what it does)`. Kept beside the
/// handlers' behaviour in main.rs; update both together.
pub(crate) fn shortcuts() -> Vec<(String, &'static str)> {
    let m = primary_modifier();
    vec![
        (format!("{m} ,"), "Open settings"),
        (
            "Esc".to_string(),
            "Close a dialog, cancel a reply or an edit, clear the settings search",
        ),
        ("Enter".to_string(), "Send the message"),
        ("Shift Enter".to_string(), "New line in the message"),
        (
            "↑ (empty message box)".to_string(),
            "Edit your last message",
        ),
        ("@".to_string(), "Mention someone"),
        (":".to_string(), "Insert an emoji by name"),
        ("↑ ↓, then Enter or Tab".to_string(), "Choose a suggestion"),
        ("Double-click a shared screen".to_string(), "Full screen"),
        ("F2".to_string(), "Report a bug"),
    ]
}

#[component]
pub(crate) fn KeybindsSection() -> Element {
    rsx! {
        SectionBlock { section: Section::Keybinds,
            Block { id: "keys-list",
                table { class: "shortcut-table",
                    tbody {
                        for (keys , action) in shortcuts() {
                            tr { key: "{keys}",
                                td { kbd { "{keys}" } }
                                td { "{action}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

// === Advanced ===

#[component]
pub(crate) fn AdvancedSection() -> Element {
    let ui = use_context::<Ui>();
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    let s = ui.settings.read().clone();
    let conn = connstr::encode(&session.local_addr).unwrap_or_default();
    let mut copied = use_signal(|| false);
    let mut backup_note = use_signal(String::new);
    // Reset asks for a second click instead of a dialog.
    let mut confirm_reset = use_signal(|| false);
    let ttl_days = s.ttl_ms as f64 / 86_400_000.0;
    let data_dir = paths::data_dir();
    let data_label = data_dir
        .as_ref()
        .map_or_else(|| "Unavailable".to_string(), |p| p.display().to_string());
    let log_file = data_dir.as_deref().map(crate::logfile::log_path);
    let log_label = log_file
        .as_ref()
        .map_or_else(|| "Unavailable".to_string(), |p| p.display().to_string());
    let log_dir = log_file.and_then(|p| p.parent().map(std::path::Path::to_path_buf));
    rsx! {
        SectionBlock { section: Section::Advanced,
            Block { id: "advanced-connection",
                div { class: "connstr",
                    input {
                        id: ctl("advanced-connection"),
                        r#type: "text",
                        readonly: true,
                        "aria-label": "Your connection string",
                        value: "{conn}",
                    }
                    button {
                        class: "btn-ghost",
                        onclick: move |_| {
                            copied.set(true);
                            crate::copy_to_clipboard(conn.clone());
                        },
                        "Copy"
                    }
                    if copied() {
                        span { class: "copied", role: "status", "copied" }
                    }
                }
            }
            Row { id: "advanced-ttl",
                input {
                    id: ctl("advanced-ttl"),
                    r#type: "number",
                    min: "0",
                    step: "0.5",
                    value: "{ttl_days}",
                    onchange: move |e| {
                        let Ok(days) = e.value().parse::<f64>() else { return };
                        if !days.is_finite() || days < 0.0 {
                            return;
                        }
                        let ms = (days * 86_400_000.0) as u64;
                        update_settings(ui, |s| s.ttl_ms = ms);
                        if let Some(session) = ui.session.peek().clone() {
                            spawn(async move {
                                if let Err(e) = session.handle.set_ttl_ms(ms).await {
                                    tracing::warn!("set_ttl_ms failed: {e}");
                                }
                            });
                        }
                    },
                }
            }
            Block { id: "advanced-backup",
                div { class: "css-actions",
                    button {
                        id: ctl("advanced-backup"),
                        class: "btn-ghost",
                        onclick: move |_| {
                            let snapshot = ui.settings.peek().for_export();
                            spawn(async move {
                                let Ok(bytes) = serde_json::to_vec_pretty(&snapshot) else {
                                    return;
                                };
                                let Some(file) = crate::file_dialog::AsyncFileDialog::new()
                                    .add_filter("Harmony settings", &["json"])
                                    .set_file_name("harmony-settings.json")
                                    .set_title("Export settings")
                                    .save_file()
                                    .await
                                else {
                                    return;
                                };
                                match file.write(&bytes).await {
                                    Ok(()) => backup_note.set(format!("Exported to {}", file.file_name())),
                                    Err(e) => backup_note.set(format!("Could not export: {e}")),
                                }
                            });
                        },
                        "Export…"
                    }
                    button {
                        class: "btn-ghost",
                        onclick: move |_| {
                            spawn(async move {
                                let Some(file) = crate::file_dialog::AsyncFileDialog::new()
                                    .add_filter("Harmony settings", &["json"])
                                    .set_title("Import settings")
                                    .pick_file()
                                    .await
                                else {
                                    return;
                                };
                                match settings::parse_import(&file.read().await) {
                                    Ok(incoming) => {
                                        let current = ui.settings.peek().clone();
                                        update_settings(ui, |s| *s = current.replaced_by(incoming));
                                        super::push_all_to_runner(ui).await;
                                        backup_note.set(format!("Imported {}", file.file_name()));
                                    }
                                    Err(e) => backup_note.set(format!("Could not import: {e}")),
                                }
                            });
                        },
                        "Import…"
                    }
                    button {
                        class: if confirm_reset() { "btn-danger" } else { "btn-ghost" },
                        onclick: move |_| {
                            if !confirm_reset() {
                                confirm_reset.set(true);
                                return;
                            }
                            confirm_reset.set(false);
                            let current = ui.settings.peek().clone();
                            update_settings(ui, |s| *s = current.replaced_by(Settings::default()));
                            spawn(async move {
                                super::push_all_to_runner(ui).await;
                                backup_note.set("All settings are back to their defaults.".to_string());
                            });
                        },
                        if confirm_reset() { "Click again to reset" } else { "Reset to defaults…" }
                    }
                }
                if !backup_note.read().is_empty() {
                    div { class: "settings-hint", role: "status", "{backup_note}" }
                }
            }
            Block { id: "advanced-data",
                div { class: "connstr",
                    code { class: "mono data-path", "{data_label}" }
                    if let Some(dir) = data_dir {
                        button {
                            id: ctl("advanced-data"),
                            class: "btn-ghost",
                            onclick: move |_| {
                                if let Err(e) = open::that(&dir) {
                                    tracing::warn!("could not open the data folder: {e}");
                                }
                            },
                            "Open folder"
                        }
                    }
                }
            }
            Block { id: "advanced-log",
                div { class: "connstr",
                    code { class: "mono data-path", "{log_label}" }
                    if let Some(dir) = log_dir {
                        button {
                            id: ctl("advanced-log"),
                            class: "btn-ghost",
                            onclick: move |_| {
                                if let Err(e) = open::that(&dir) {
                                    tracing::warn!("could not open the log folder: {e}");
                                }
                            },
                            "Open folder"
                        }
                    }
                }
            }
            Row { id: "advanced-network-log",
                input {
                    id: ctl("advanced-network-log"),
                    r#type: "checkbox",
                    checked: s.detailed_network_log,
                    "aria-describedby": "hint-advanced-network-log",
                    onchange: move |e| {
                        update_settings(ui, |s| s.detailed_network_log = e.checked());
                    },
                }
            }
            Row { id: "advanced-bug",
                button {
                    id: ctl("advanced-bug"),
                    class: "btn-ghost",
                    onclick: move |_| crate::open_bug_report(),
                    "Report a bug…"
                }
            }
        }
    }
}

// === Updates & about ===

#[component]
pub(crate) fn UpdatesSection() -> Element {
    let ui = use_context::<Ui>();
    let s = ui.settings.read().clone();
    let state = ui.update.read().clone();
    let status = ui.update_status.read().clone();
    let checking = *ui.update_checking.read();
    let version = env!("CARGO_PKG_VERSION");
    let protocol = harmony_engine::PROTOCOL_VERSION;
    let status_line = if status.is_empty() {
        "Harmony checks for a new release when it starts and every 6 hours.".to_string()
    } else {
        status
    };
    rsx! {
        SectionBlock { section: Section::Updates,
            Row { id: "updates-version",
                span { id: ctl("updates-version"), class: "mono", "Harmony {version} · protocol {protocol}" }
            }
            Row { id: "updates-auto",
                input {
                    id: ctl("updates-auto"),
                    r#type: "checkbox",
                    checked: s.auto_update,
                    onchange: move |e| {
                        update_settings(ui, |s| s.auto_update = e.checked());
                    },
                }
            }
            Block { id: "updates-check",
                div { class: "settings-row",
                    span { class: "settings-hint", role: "status", "{status_line}" }
                    match state {
                        UpdateState::Ready(ready) => rsx! {
                            button {
                                id: ctl("updates-check"),
                                class: "btn-accent",
                                onclick: move |_| {
                                    let ready = ready.clone();
                                    // The install restarts the app; nothing may cancel it.
                                    dioxus::core::spawn_forever(crate::install_update(ui, ready));
                                },
                                "Restart to update"
                            }
                        },
                        UpdateState::Installing { .. } => rsx! {
                            button { id: ctl("updates-check"), class: "btn-ghost", disabled: true, "Installing…" }
                        },
                        UpdateState::Available { url, .. } => rsx! {
                            button {
                                id: ctl("updates-check"),
                                class: "btn-accent",
                                onclick: move |_| {
                                    if let Err(e) = open::that(&url) {
                                        tracing::warn!("could not open the release page: {e}");
                                    }
                                },
                                "Open the release page"
                            }
                        },
                        UpdateState::None => rsx! {
                            button {
                                id: ctl("updates-check"),
                                class: "btn-ghost",
                                disabled: checking,
                                onclick: move |_| {
                                    spawn(crate::run_update_check(ui));
                                },
                                if checking { "Checking…" } else { "Check for updates" }
                            }
                        },
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliders_parse_numbers_and_reject_junk() {
        assert_eq!(slider("1.25"), Some(1.25));
        assert_eq!(slider("NaN"), None);
        assert_eq!(slider("inf"), None);
        assert_eq!(slider(""), None);
    }

    #[test]
    fn shortcuts_are_listed_once_each() {
        let list = shortcuts();
        let mut keys: Vec<_> = list.iter().map(|(k, _)| k.clone()).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), list.len());
        assert!(list.iter().any(|(_, a)| *a == "Open settings"));
    }
}
