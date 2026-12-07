//! The left side of the window (redesign R5, R10): a narrow rail of space icons,
//! and beside it a pane with the open space's header, its channels, the active
//! call (wherever you are) and your own name and status.
//!
//! Positions stay put when you switch space: the channel list does not move under
//! the pointer, and every space's unread and mention state stays visible at once.

use dioxus::prelude::*;

use harmony_core_types::{PresenceState, SpaceId};

use crate::helpers::*;
use crate::profile;
use crate::settings::CallIndicatorStyle;
use crate::state::*;

/// Up to two letters standing for a space on its icon: the first letters of its
/// first two words, else its first two characters. PURE.
pub(crate) fn space_initials(name: &str) -> String {
    let words: Vec<&str> = name
        .split(|c: char| c.is_whitespace() || c == '-' || c == '_')
        .filter(|w| !w.is_empty())
        .collect();
    let letters: String = match words.as_slice() {
        [] => String::new(),
        [one] => one.chars().take(2).collect(),
        [first, second, ..] => first
            .chars()
            .take(1)
            .chain(second.chars().take(1))
            .collect(),
    };
    let mut out = String::new();
    for (i, c) in letters.chars().enumerate() {
        if i == 0 {
            out.extend(c.to_uppercase());
        } else {
            out.extend(c.to_lowercase());
        }
    }
    if out.is_empty() {
        "?".to_string()
    } else {
        out
    }
}

/// A stable background colour for a space's icon, from its name. Lightness is low
/// enough for white initials to stay above 4.5:1 at any hue. PURE.
pub(crate) fn space_color(name: &str) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for b in name.bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("hsl({} 55% 34%)", hash % 360)
}

/// The space icon rail.
#[component]
pub(crate) fn SpaceRail() -> Element {
    let ui = use_context::<Ui>();
    let spaces = ui.spaces.read().clone();
    let joining = ui.joining.read().clone();
    let selected = ui.selected.read().clone();
    let unread = ui.unread.read().clone();
    let mentions = ui.mentions.read().clone();
    let calls = ui.call_participants.read().clone();
    let call_style = ui.settings.read().call_indicator;
    let models = ui.models.read();
    let chosen = ui.selected_channel.read();
    let home_class = if selected.is_none() {
        "space-icon home selected"
    } else {
        "space-icon home"
    };

    rsx! {
        nav { class: "space-rail", aria_label: "Spaces",
            button {
                class: "{home_class}",
                title: "Home",
                aria_label: "Home",
                onclick: move |_| ui.selected.clone().set(None),
                span { aria_hidden: "true", "⌂" }
            }
            div { class: "space-rail-sep" }
            div { class: "space-rail-list",
                // Joins still waiting for a member to admit us (DEFERRED.md #8): a
                // dimmed icon that opens Home, where the wait is explained and can
                // be cancelled.
                for space in joining.iter() {
                    button {
                        key: "joining-{space.0}",
                        class: "space-icon joining",
                        style: "--space-color: {space_color(&space.0)}",
                        title: "Joining {space.0}: waiting for a member to come online",
                        aria_label: "Joining {space.0}, waiting for a member to come online",
                        onclick: move |_| ui.selected.clone().set(None),
                        span { aria_hidden: "true", "{space_initials(&space.0)}" }
                        span { class: "space-icon-wait", aria_hidden: "true", "…" }
                    }
                }
                for space in spaces.iter() {
                    {
                        let is_selected = selected.as_ref() == Some(space);
                        let model = models.get(space);
                        let in_view = is_selected.then(|| channel_in_view(&chosen, &models, space));
                        let unread_count = space_badge(unread.get(space), model, in_view);
                        let mention_count = space_badge(mentions.get(space), model, in_view);
                        let call_count = calls.get(space).map_or(0, |s| s.len());
                        let in_call = call_count > 0;
                        // The person's call-indicator preference decides whether the
                        // marker shows, and whether it carries the count.
                        let call_marker = crate::call_chip_text(call_style, call_count)
                            .map(|_| match call_style {
                                CallIndicatorStyle::IconCount => call_count.to_string(),
                                _ => String::new(),
                            });
                        let dragging = ui.drag_space.read().as_ref() == Some(space);
                        let mut class = String::from("space-icon");
                        if is_selected {
                            class.push_str(" selected");
                        }
                        if unread_count > 0 {
                            class.push_str(" unread");
                        }
                        if dragging {
                            class.push_str(" dragging");
                        }
                        let mut label = space.0.clone();
                        if mention_count > 0 {
                            label.push_str(&format!(", {mention_count} mentions"));
                        } else if unread_count > 0 {
                            label.push_str(", unread messages");
                        }
                        if in_call {
                            label.push_str(", call in progress");
                        }
                        let this = space.clone();
                        let menu_space = space.clone();
                        let drag_src = space.clone();
                        let drop_target = space.clone();
                        let initials = space_initials(&space.0);
                        let color = space_color(&space.0);
                        rsx! {
                            button {
                                key: "space-{space.0}",
                                class: "{class}",
                                style: "--space-color: {color}",
                                title: "{space.0}",
                                aria_label: "{label}",
                                aria_current: if is_selected { "page" } else { "false" },
                                draggable: true,
                                onclick: move |_| select_space(ui, this.clone()),
                                oncontextmenu: move |e| {
                                    e.prevent_default();
                                    let p = e.client_coordinates();
                                    ui.space_menu.clone().set(Some(SpaceMenu {
                                        space: menu_space.clone(),
                                        x: p.x,
                                        y: p.y,
                                    }));
                                },
                                ondragstart: move |_| ui.drag_space.clone().set(Some(drag_src.clone())),
                                ondragover: move |e| e.prevent_default(),
                                ondrop: move |e| {
                                    e.prevent_default();
                                    if let Some(src) = ui.drag_space.peek().clone() {
                                        reorder_spaces(ui, &src, &drop_target);
                                    }
                                    ui.drag_space.clone().set(None);
                                },
                                ondragend: move |_| ui.drag_space.clone().set(None),
                                span { class: "space-icon-initials", aria_hidden: "true", "{initials}" }
                                if mention_count > 0 {
                                    span { class: "space-icon-badge", aria_hidden: "true",
                                        if mention_count > 99 { "99+" } else { "{mention_count}" }
                                    }
                                }
                                if let Some(text) = call_marker {
                                    span { class: "space-icon-call", aria_hidden: "true", "{text}" }
                                }
                            }
                        }
                    }
                }
                button {
                    class: "space-icon add",
                    title: "Create or join a space",
                    aria_label: "Create or join a space",
                    onclick: move |_| ui.modal.clone().set(Modal::AddSpace),
                    span { aria_hidden: "true", "+" }
                }
            }
        }
    }
}

/// The pane beside the rail: the open space's header and channels, the call panel,
/// and the user panel.
#[component]
pub(crate) fn SidePane() -> Element {
    let ui = use_context::<Ui>();
    let selected = ui.selected.read().clone();
    rsx! {
        div { class: "side-pane",
            match selected {
                Some(space) => rsx! {
                    SpaceHeader { space: space.clone() }
                    div { class: "side-pane-scroll",
                        crate::ChannelRows { key: "channels-{space.0}", space: space.clone() }
                    }
                },
                None => rsx! {
                    div { class: "space-header static",
                        span { class: "space-header-name", "Home" }
                    }
                    div { class: "side-pane-scroll",
                        p { class: "side-pane-hint",
                            if ui.spaces.read().is_empty() {
                                "Your spaces will appear on the left."
                            } else {
                                "Choose a space on the left."
                            }
                        }
                    }
                },
            }
            CallPanel {}
            UserPanel {}
        }
    }
}

/// The open space's name, how many members are online, and its menu.
#[component]
fn SpaceHeader(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let inputs = crate::status_inputs(ui, &space);
    let members = inputs.others + 1;
    let online = inputs.others_online + 1;
    let menu_space = space.clone();
    rsx! {
        button {
            class: "space-header",
            title: "Space menu",
            aria_haspopup: "menu",
            onclick: move |e| {
                let p = e.client_coordinates();
                ui.space_menu.clone().set(Some(SpaceMenu {
                    space: menu_space.clone(),
                    x: p.x,
                    y: p.y.max(48.0),
                }));
            },
            span { class: "space-header-text",
                span { class: "space-header-name", "{space.0}" }
                span { class: "space-header-sub",
                    if members == 1 {
                        "Only you · end-to-end encrypted"
                    } else {
                        "{online} of {members} online · end-to-end encrypted"
                    }
                }
            }
            span { class: "space-header-caret", aria_hidden: "true", "▾" }
        }
    }
}

/// The active call, shown wherever you are in the app (R10): leaving the call's
/// space must not hide the microphone's mute button.
#[component]
fn CallPanel() -> Element {
    let ui = use_context::<Ui>();
    let Some(space) = ui.calls.read().iter().next().cloned() else {
        return rsx! {};
    };
    let people = ui
        .call_participants
        .read()
        .get(&space)
        .map_or(0, |s| s.len());
    let open_space = space.clone();
    let here = ui.selected.read().as_ref() == Some(&space);
    rsx! {
        section { class: "call-panel", aria_label: "Voice call",
            div { class: "call-panel-head",
                span { class: "call-panel-dot", aria_hidden: "true" }
                div { class: "call-panel-text",
                    strong { "In a call" }
                    if here {
                        span { "{space.0} · {people} here" }
                    } else {
                        button {
                            class: "call-panel-open",
                            title: "Go to the call",
                            onclick: move |_| select_space(ui, open_space.clone()),
                            "{space.0} · {people} here"
                        }
                    }
                }
            }
            div { class: "call-panel-controls",
                crate::CallControls { space }
            }
        }
    }
}

/// Your own avatar, name and status, with Settings beside it.
#[component]
fn UserPanel() -> Element {
    let ui = use_context::<Ui>();
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    let settings = ui.settings.read();
    let name = crate::local_display_name(&settings, &session.username);
    let color = settings.message_color.clone();
    let custom = settings.status_custom.clone();
    let state = settings.status_state;
    drop(settings);
    let avatar = ui
        .profiles
        .read()
        .get(&session.me)
        .and_then(|p| p.avatar.clone());
    let initial = profile::avatar_initial(&name, &session.me);
    let (dot_class, state_label) = member_dot(Some(true), Some(state));
    let line = if custom.is_empty() {
        match state {
            PresenceState::Active => "Online".to_string(),
            PresenceState::Away => "Away".to_string(),
            PresenceState::Dnd => "Do not disturb".to_string(),
        }
    } else {
        custom
    };
    let me = session.me.clone();
    rsx! {
        div { class: "user-panel",
            button {
                class: "user-panel-me",
                title: "Your profile",
                onclick: move |_| open_profile_card(ui, me.clone()),
                span { class: "user-panel-avatar",
                    crate::AvatarCircle { color, initial, avatar }
                    span { class: "{dot_class}", title: "{state_label}" }
                }
                span { class: "user-panel-text",
                    span { class: "user-panel-name", "{name}" }
                    span { class: "user-panel-status", "{line}" }
                }
            }
            button {
                class: "user-panel-settings",
                title: "Settings",
                aria_label: "Settings",
                onclick: move |_| ui.show_settings.clone().set(true),
                span { aria_hidden: "true", "⚙" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initials_take_two_words_or_two_letters() {
        assert_eq!(space_initials("friends"), "Fr");
        assert_eq!(space_initials("book club"), "Bc");
        assert_eq!(space_initials("rust-lang dev team"), "Rl");
        assert_eq!(space_initials("x"), "X");
        assert_eq!(space_initials("  "), "?");
        assert_eq!(space_initials("émile"), "Ém");
    }

    #[test]
    fn space_color_is_stable_and_distinct() {
        assert_eq!(space_color("friends"), space_color("friends"));
        assert_ne!(space_color("friends"), space_color("family"));
        assert!(space_color("x").starts_with("hsl("));
    }
}
