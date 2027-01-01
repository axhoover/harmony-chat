//! The settings dialogs: YOUR settings (the gear, ⌘, / Ctrl+,) and a SPACE's settings
//! (the space's right-click menu). Both share one frame: a searchable, grouped section
//! nav on the left and every section stacked in one scrolling pane on the right
//! (click a section to jump, or scroll and the nav follows).
//!
//! Layout of the module:
//! - [`index`]: the pure search index (every section and row, with label, hint and
//!   keywords) and the matcher. Each row's text lives there, not in the rsx.
//! - [`user`]: the dialog for your own settings and its Account sections.
//! - [`app`]: the App sections of that dialog (appearance, accessibility, voice and
//!   video, notifications, shortcuts, advanced, updates).
//! - [`space`]: the space dialog and its sections.
//!
//! The GUI renders and routes only: protocol work goes through the runner handle,
//! and every preference change goes through [`update_settings`], which persists it.

pub(crate) mod app;
pub(crate) mod index;
pub(crate) mod relay;
pub(crate) mod space;
pub(crate) mod user;

use dioxus::prelude::*;

use crate::helpers::persist_settings;
use crate::icons::{Icon, IconName};
use crate::settings::Settings;
use crate::state::Ui;
use index::{Group, Section};

pub(crate) use space::SpaceSettings;
pub(crate) use user::UserSettings;

/// The open dialog's search query, shared with every row through context so a row
/// can hide itself when it does not match.
#[derive(Clone, Copy)]
pub(crate) struct Search {
    pub(crate) query: Signal<String>,
}

impl Search {
    fn terms(self) -> Vec<String> {
        index::terms(&self.query.read())
    }
}

/// Change the settings with `change`, then persist them. Returns the new value so a
/// caller can push the part the runner needs.
pub(crate) fn update_settings(mut ui: Ui, change: impl FnOnce(&mut Settings)) -> Settings {
    let mut next = ui.settings.peek().clone();
    change(&mut next);
    ui.settings.set(next.clone());
    persist_settings(ui);
    // The log level follows the setting at once, whichever way it changed (the
    // switch, an import, a reset). A no-op when it did not change.
    crate::logfile::set_detailed(next.detailed_network_log);
    next
}

/// Push every preference the runner holds (profile, availability, voice processing,
/// screen-share quality, offline buffer) and the audio device choice, after the
/// settings were replaced wholesale (an import or a reset). Errors are logged.
pub(crate) async fn push_all_to_runner(ui: Ui) {
    let s = ui.settings.peek().clone();
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    crate::helpers::update_device_selection(&session.devices, true, s.input_device.clone());
    crate::helpers::update_device_selection(&session.devices, false, s.output_device.clone());
    let h = &session.handle;
    let name = crate::local_display_name(&s, &session.username);
    if let Err(e) = h
        .set_own_profile(name, s.status.clone(), s.message_color.clone(), None)
        .await
    {
        tracing::warn!("set_own_profile failed: {e}");
    }
    if let Err(e) = h.set_status(s.status_state, s.status_custom.clone()).await {
        tracing::warn!("set_status failed: {e}");
    }
    if let Err(e) = h.set_voice_processing(s.voice_processing()).await {
        tracing::warn!("set_voice_processing failed: {e}");
    }
    let quality = harmony_runner::ScreenQuality {
        max_height: s.screen_max_height,
        fps: s.screen_fps,
    };
    if let Err(e) = h.set_screen_quality(quality).await {
        tracing::warn!("set_screen_quality failed: {e}");
    }
    if let Err(e) = h.set_ttl_ms(s.ttl_ms).await {
        tracing::warn!("set_ttl_ms failed: {e}");
    }
}

/// The DOM id of the control for row `id` (the row's `<label for>` points at it).
pub(crate) fn ctl(id: &str) -> String {
    format!("ctl-{id}")
}

/// One setting: its label and hint (from the [`index`]) beside its control. Hidden
/// while the dialog's search does not match it. Give the control `id: ctl(id)`.
#[component]
pub(crate) fn Row(id: &'static str, children: Element) -> Element {
    let search = use_context::<Search>();
    if !index::row_visible(id, &search.terms()) {
        return rsx! {};
    }
    let (label, hint) = index::entry(id).map_or((id, ""), |e| (e.label, e.hint));
    rsx! {
        div { class: "settings-row", id: "set-{id}",
            div { class: "settings-row-text",
                label { r#for: "ctl-{id}", "{label}" }
                if !hint.is_empty() {
                    div { class: "settings-hint", id: "hint-{id}", "{hint}" }
                }
            }
            div { class: "settings-row-control", {children} }
        }
    }
}

/// A full-width setting (a list or a group of buttons): its label as a small heading,
/// its hint, then the content below. Hidden while the search does not match it.
#[component]
pub(crate) fn Block(id: &'static str, children: Element) -> Element {
    let search = use_context::<Search>();
    if !index::row_visible(id, &search.terms()) {
        return rsx! {};
    }
    let (label, hint) = index::entry(id).map_or((id, ""), |e| (e.label, e.hint));
    // A block named like its section (the only block in it) needs no second title.
    let titled = index::entry(id).is_none_or(|e| e.label != e.section.label());
    rsx! {
        div { class: "settings-block", id: "set-{id}",
            if titled {
                h4 { class: "settings-block-title", "{label}" }
            }
            if !hint.is_empty() {
                div { class: "settings-hint", "{hint}" }
            }
            div { class: "settings-block-body", {children} }
        }
    }
}

/// One section: an anchor for the nav, its heading and introduction, then its rows.
/// Hidden while no row in it matches the search.
#[component]
pub(crate) fn SectionBlock(section: Section, children: Element) -> Element {
    let search = use_context::<Search>();
    if !index::section_visible(section, &search.terms()) {
        return rsx! {};
    }
    let key = section.key();
    let intro = section.intro();
    rsx! {
        section {
            id: "settings-{key}",
            class: "settings-anchor",
            "aria-labelledby": "heading-{key}",
            div { class: "settings-section",
                h3 { id: "heading-{key}", "{section.label()}" }
                if !intro.is_empty() {
                    p { class: "settings-hint settings-intro", "{intro}" }
                }
                {children}
            }
        }
    }
}

/// The frame both dialogs share: a scrim, the titled modal, the search box and
/// grouped nav, and the scrolling content (`children`, the sections). The caller
/// provides the [`Search`] context before building its sections.
#[component]
pub(crate) fn Frame(
    title: String,
    sections: &'static [Section],
    on_close: EventHandler<()>,
    children: Element,
) -> Element {
    let search = use_context::<Search>();
    let mut query = search.query;
    let terms = search.terms();
    let searching = !terms.is_empty();
    let mut active = use_signal(|| sections.first().copied());
    let matches = index::match_count(sections, &terms);
    // The highlighted section: the one in view, or the first shown when a search hid
    // it.
    let current = active
        .read()
        .filter(|s| index::section_visible(*s, &terms))
        .or_else(|| {
            sections
                .iter()
                .copied()
                .find(|s| index::section_visible(*s, &terms))
        });

    // Focus the search box when the dialog opens, so typing searches at once.
    use_effect(move || {
        spawn(async move {
            let _ = document::eval(
                "requestAnimationFrame(() => document.getElementById('settings-search')?.focus());",
            )
            .await;
        });
    });

    // Scroll-spy: report the section in view so the nav highlight follows free
    // scrolling, not only clicks. Defensive: a missing pane just no-ops.
    use_future(move || async move {
        let mut eval = document::eval(
            "let tries = 0; \
             const install = () => { \
               const c = document.querySelector('.settings-content'); \
               if (!c) { if (tries++ < 60) requestAnimationFrame(install); return; } \
               const report = () => { \
                 const top = c.getBoundingClientRect().top; \
                 const secs = c.querySelectorAll('.settings-anchor'); \
                 let active = null; \
                 for (const s of secs) { \
                   if (s.getBoundingClientRect().bottom > top + 80) { active = s.id; break; } \
                 } \
                 if (!active && secs.length) active = secs[secs.length - 1].id; \
                 if (active) dioxus.send(active); \
               }; \
               c.addEventListener('scroll', report); \
               report(); \
             }; \
             requestAnimationFrame(install);",
        );
        while let Ok(id) = eval.recv::<String>().await {
            if let Some(next) = Section::from_anchor(&id) {
                if *active.peek() != Some(next) {
                    active.set(Some(next));
                }
            }
        }
    });

    // The nav, grouped under headings, listing only sections with a match.
    let mut groups: Vec<(Group, Vec<Section>)> = Vec::new();
    for section in sections.iter().copied() {
        if !index::section_visible(section, &terms) {
            continue;
        }
        match groups.last_mut() {
            Some((group, items)) if *group == section.group() => items.push(section),
            _ => groups.push((section.group(), vec![section])),
        }
    }

    rsx! {
        div {
            class: "modal-scrim",
            onclick: move |_| on_close.call(()),
            div {
                class: "modal settings-modal",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": "settings-title",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if e.key() == Key::Escape {
                        e.stop_propagation();
                        if query.peek().is_empty() {
                            on_close.call(());
                        } else {
                            // First Escape clears the search, the second closes.
                            query.set(String::new());
                        }
                    }
                },
                div { class: "settings-modal-head",
                    h2 { id: "settings-title", "{title}" }
                    button {
                        class: "settings-close",
                        title: "Close settings (Esc)",
                        "aria-label": "Close settings",
                        onclick: move |_| on_close.call(()),
                        Icon { name: IconName::X, size: 18 }
                    }
                }
                div { class: "settings-modal-body",
                    nav { class: "settings-nav", "aria-label": "Settings sections",
                        div { class: "settings-search",
                            input {
                                id: "settings-search",
                                r#type: "search",
                                placeholder: "Search settings",
                                "aria-label": "Search settings",
                                "aria-controls": "settings-content",
                                autocomplete: "off",
                                spellcheck: false,
                                value: "{query}",
                                oninput: move |e| {
                                    query.set(e.value());
                                    spawn(async move {
                                        let _ = document::eval(
                                            "document.getElementById('settings-content')?.scrollTo(0, 0);",
                                        )
                                        .await;
                                    });
                                },
                            }
                            if searching {
                                div { class: "settings-search-count", role: "status",
                                    if matches == 1 { "1 setting" } else { "{matches} settings" }
                                }
                            }
                        }
                        for (group , items) in groups {
                            div { key: "{group.label()}", class: "settings-nav-group",
                                div { class: "settings-nav-heading", "{group.label()}" }
                                for item in items {
                                    button {
                                        key: "{item.key()}",
                                        class: if current == Some(item) { "settings-nav-item active" } else { "settings-nav-item" },
                                        "aria-current": if current == Some(item) { "true" } else { "false" },
                                        onclick: move |_| {
                                            active.set(Some(item));
                                            let anchor = item.key();
                                            spawn(async move {
                                                let js = format!(
                                                    "document.getElementById('settings-{anchor}')\
                                                     ?.scrollIntoView({{behavior:'smooth',block:'start'}});"
                                                );
                                                let _ = document::eval(&js).await;
                                            });
                                        },
                                        "{item.label()}"
                                    }
                                }
                            }
                        }
                    }
                    div { id: "settings-content", class: "settings-content",
                        if searching && matches == 0 {
                            div { class: "settings-empty",
                                p { "No settings match “{query}”." }
                                button {
                                    class: "btn-ghost",
                                    onclick: move |_| query.set(String::new()),
                                    "Clear search"
                                }
                            }
                        }
                        {children}
                    }
                }
            }
        }
    }
}
