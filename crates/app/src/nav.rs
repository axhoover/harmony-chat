//! The left side of the window (redesign R5, R10): a narrow rail of space icons,
//! and beside it a pane with the open space's header, its channels, the active
//! call (wherever you are) and your own name and status.
//!
//! Positions stay put when you switch space: the channel list does not move under
//! the pointer, and every space's unread and mention state stays visible at once.

use dioxus::prelude::*;

use std::collections::HashSet;

use harmony_core_types::{FileRef, PresenceState, SpaceId};

use crate::helpers::*;
use crate::icons::{Icon, IconName};
use crate::profile;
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

/// The `src` of a space's picture (`SpaceMeta::icon`), once this device holds its
/// bytes; `None` shows the initials instead (no icon, an invalid one, or still
/// fetching). PURE.
pub(crate) fn space_icon_src(icon: Option<&FileRef>, held: &HashSet<[u8; 32]>) -> Option<String> {
    let icon = icon?;
    if harmony_core_types::validate_space_icon(icon).is_err() || !held.contains(&icon.hash) {
        return None;
    }
    Some(crate::file_asset::file_src(
        &icon.hash, &icon.mime, icon.size,
    ))
}

/// [`space_icon_src`] for `space`, from the app's state.
pub(crate) fn space_icon_for(ui: Ui, space: &SpaceId) -> Option<String> {
    let contexts = ui.contexts.read();
    let icon = contexts.get(space).and_then(|c| c.meta.icon.as_ref());
    space_icon_src(icon, &ui.files_held.read())
}

/// A space's picture, or its initials on its colour when it has none (yet).
/// Decorative: whatever holds it carries the space's name.
#[component]
pub(crate) fn SpaceAvatar(space: SpaceId, class: String) -> Element {
    let ui = use_context::<Ui>();
    let name = space_label(ui, &space);
    match space_icon_for(ui, &space) {
        Some(src) => rsx! {
            img { class: "{class} space-avatar-img", src: "{src}", alt: "", draggable: false, "aria-hidden": "true" }
        },
        None => {
            let color = space_color(&space.to_hex());
            rsx! {
                span { class: "{class}", style: "background: {color}", "aria-hidden": "true",
                    "{space_initials(&name)}"
                }
            }
        }
    }
}

/// The joined spaces the rail lists, in its order: every space but a private
/// channel listed under its parent (`family`: child → parent). Ctrl/Cmd+2..9 count
/// along this list. Pure.
pub(crate) fn rail_spaces(
    all: &[SpaceId],
    family: &std::collections::HashMap<SpaceId, SpaceId>,
) -> Vec<SpaceId> {
    all.iter()
        .filter(|s| !family.contains_key(*s))
        .cloned()
        .collect()
}

/// The `aria-keyshortcuts` value of the rail entry that Ctrl/Cmd+`digit` opens.
pub(crate) fn number_shortcut(digit: usize) -> String {
    format!("Control+{digit} Meta+{digit}")
}

/// The space icon rail.
#[component]
pub(crate) fn SpaceRail() -> Element {
    let ui = use_context::<Ui>();
    // A private channel is listed under its parent space, not in the rail.
    let family = crate::private_channels::family_now(ui);
    let all_spaces = ui.spaces.read().clone();
    let spaces = rail_spaces(&all_spaces, &family);
    let joining: Vec<SpaceId> = ui
        .joining
        .read()
        .iter()
        .filter(|s| !family.contains_key(*s))
        .cloned()
        .collect();
    let selected = ui.selected.read().clone();
    // The rail highlights the parent while one of its private channels is open.
    let selected_top = selected
        .as_ref()
        .map(|s| family.get(s).unwrap_or(s).clone());
    let unread = ui.unread.read().clone();
    let mentions = ui.mentions.read().clone();
    let calls = ui.call_participants.read().clone();
    let connections = ui.connections.read().clone();
    let settings = ui.settings.read().clone();
    let call_style = settings.call_indicator;
    let models = ui.models.read();
    let chosen = ui.selected_channel.read();
    // The top of the rail is Direct messages (the Home slot): selected on Home and
    // in any conversation; its badge counts unread messages and open requests.
    let directs = ui.directs.read();
    let in_dm = selected.is_none() || selected.as_ref().is_some_and(|s| directs.contains_key(s));
    let dm_badge = crate::direct::rail_badge(&directs, &unread);
    drop(directs);
    let home_class = match (in_dm, dm_badge > 0) {
        (true, _) => "space-icon home selected",
        (false, true) => "space-icon home unread",
        (false, false) => "space-icon home",
    };
    let home_label = if dm_badge > 0 {
        format!("Direct messages, {dm_badge} unread")
    } else {
        "Direct messages".to_string()
    };

    rsx! {
        nav { class: "space-rail", aria_label: "Spaces",
            button {
                class: "{home_class}",
                title: "Direct messages",
                aria_label: "{home_label}",
                aria_current: if in_dm { "page" } else { "false" },
                "aria-keyshortcuts": "{number_shortcut(1)}",
                onclick: move |_| ui.selected.clone().set(None),
                Icon { name: IconName::MessageSquare, size: 22 }
                if dm_badge > 0 && !in_dm {
                    span { class: "space-icon-badge", aria_hidden: "true",
                        if dm_badge > 99 { "99+" } else { "{dm_badge}" }
                    }
                }
            }
            div { class: "space-rail-sep" }
            div { class: "space-rail-list",
                // Joins still waiting for a member to admit us (DEFERRED.md #8): a
                // dimmed icon that opens Home, where the wait is explained and can
                // be cancelled.
                for space in joining.iter() {
                    {
                        let name = crate::space_label(ui, space);
                        let key = space.to_hex();
                        let status = ui
                            .join_status
                            .read()
                            .get(space)
                            .cloned()
                            .unwrap_or_else(|| "waiting for a member to come online".to_string());
                        rsx! {
                            button {
                                key: "joining-{key}",
                                class: "space-icon joining",
                                style: "--space-color: {space_color(&key)}",
                                title: "Joining {name}: {status}",
                                aria_label: "Joining {name}, {status}",
                                onclick: move |_| ui.selected.clone().set(None),
                                span { aria_hidden: "true", "{space_initials(&name)}" }
                                span { class: "space-icon-wait", aria_hidden: "true", "…" }
                            }
                        }
                    }
                }
                for (position, space) in spaces.iter().enumerate() {
                    {
                        let is_selected = selected_top.as_ref() == Some(space);
                        // Ctrl/Cmd+2..9 open the first eight spaces (1 is Direct messages).
                        let shortcuts = if position < 8 {
                            format!("Alt+ArrowUp Alt+ArrowDown {}", number_shortcut(position + 2))
                        } else {
                            "Alt+ArrowUp Alt+ArrowDown".to_string()
                        };
                        let model = models.get(space);
                        // The channel in view reads as zero, but only while this
                        // space itself (not one of its private channels) is open.
                        let in_view = (selected.as_ref() == Some(space))
                            .then(|| channel_in_view(&chosen, &models, space));
                        // Its private channels' counts show on its icon (the one
                        // that is open reads as zero).
                        let (child_unread, child_mentions) = all_spaces
                            .iter()
                            .filter(|c| family.get(*c) == Some(space) && selected.as_ref() != Some(*c))
                            .fold((0u32, 0u32), |(u, m), c| {
                                let (show_u, show_m) =
                                    settings.notify_level_for(&c.to_hex()).badges();
                                let model = models.get(c);
                                let add_u = if show_u { space_badge(unread.get(c), model, None) } else { 0 };
                                let add_m = if show_m { space_badge(mentions.get(c), model, None) } else { 0 };
                                (u.saturating_add(add_u), m.saturating_add(add_m))
                            });
                        // The space's notify level hides badges (Settings → Notifications):
                        // `@mentions` keeps only the mention badge, a muted space shows none.
                        let (show_unread, show_mentions) =
                            settings.notify_level_for(&space.to_hex()).badges();
                        let unread_count = if show_unread {
                            space_badge(unread.get(space), model, in_view)
                        } else {
                            0
                        }
                        .saturating_add(child_unread);
                        let mention_count = if show_mentions {
                            space_badge(mentions.get(space), model, in_view)
                        } else {
                            0
                        }
                        .saturating_add(child_mentions);
                        let muted = !show_unread && !show_mentions;
                        let call_count = calls.get(space).map_or(0, |s| s.len());
                        // The person's call-indicator preference decides whether the
                        // marker shows, and whether it carries the count.
                        let call_marker = crate::call_chip_text(call_style, call_count);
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
                        if muted {
                            class.push_str(" muted");
                        }
                        // The icon shows no connection dot (R1 keeps status to one chip
                        // in the top bar), but a screen reader still hears it when the
                        // space is not connected.
                        let connection = match connections.get(space).copied() {
                            Some(true) => "",
                            other => crate::conn_indicator(other).1,
                        };
                        let name = crate::space_label(ui, space);
                        let key = space.to_hex();
                        let label = crate::a11y::space_label(
                            &name,
                            connection,
                            call_count,
                            mention_count,
                            unread_count,
                        );
                        let this = space.clone();
                        let key_space = space.clone();
                        let menu_space = space.clone();
                        let drag_src = space.clone();
                        let drop_target = space.clone();
                        let initials = space_initials(&name);
                        let color = space_color(&key);
                        let picture = space_icon_for(ui, space);
                        if picture.is_some() {
                            class.push_str(" has-picture");
                        }
                        rsx! {
                            button {
                                key: "space-{key}",
                                class: "{class}",
                                style: "--space-color: {color}",
                                title: "{name}",
                                aria_label: "{label}",
                                aria_current: if is_selected { "page" } else { "false" },
                                "aria-haspopup": "menu",
                                "aria-keyshortcuts": "{shortcuts}",
                                // Drag to reorder; Alt+Up / Alt+Down does the same from the
                                // keyboard (WCAG 2.5.7: dragging has a keyboard path).
                                draggable: true,
                                onclick: move |_| select_space(ui, this.clone()),
                                onkeydown: move |e| {
                                    // Shift+F10 / the Menu key: the keyboard right-click.
                                    if crate::a11y::is_context_menu_key(&e) {
                                        e.prevent_default();
                                        let space = key_space.clone();
                                        spawn(async move {
                                            let (x, y) = crate::focused_anchor().await;
                                            ui.space_menu.clone().set(Some(SpaceMenu { space, x, y }));
                                        });
                                        return;
                                    }
                                    if e.modifiers().alt() {
                                        let up = match e.key() {
                                            Key::ArrowUp => Some(true),
                                            Key::ArrowDown => Some(false),
                                            _ => None,
                                        };
                                        if let Some(up) = up {
                                            e.prevent_default();
                                            move_space(ui, &key_space, up);
                                        }
                                    }
                                },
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
                                match picture {
                                    Some(src) => rsx! {
                                        img { class: "space-icon-img", src: "{src}", alt: "", draggable: false, aria_hidden: "true" }
                                    },
                                    None => rsx! {
                                        span { class: "space-icon-initials", aria_hidden: "true", "{initials}" }
                                    },
                                }
                                if mention_count > 0 {
                                    span { class: "space-icon-badge", aria_hidden: "true",
                                        if mention_count > 99 { "99+" } else { "{mention_count}" }
                                    }
                                }
                                if let Some(text) = call_marker {
                                    span { class: "space-icon-call", aria_hidden: "true",
                                        Icon { name: IconName::Volume, size: 10 }
                                        if !text.is_empty() { "{text}" }
                                    }
                                }
                            }
                        }
                    }
                }
                button {
                    class: "space-icon add",
                    title: "Discover spaces",
                    aria_label: "Discover spaces",
                    onclick: move |_| ui.modal.clone().set(Modal::Discover),
                    Icon { name: IconName::Compass, size: 22 }
                }
                button {
                    class: "space-icon add",
                    title: "Create or join a space",
                    aria_label: "Create or join a space",
                    onclick: move |_| ui.modal.clone().set(Modal::AddSpace),
                    Icon { name: IconName::Plus, size: 22 }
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
    // An open private channel shows its parent's pane (it is a row in it).
    let family = crate::private_channels::family_now(ui);
    // A direct conversation shows the conversation list, like Home.
    let selected = ui
        .selected
        .read()
        .as_ref()
        .filter(|s| !ui.directs.read().contains_key(*s))
        .map(|s| family.get(s).unwrap_or(s).clone());
    rsx! {
        div { class: "side-pane",
            match selected {
                Some(space) => rsx! {
                    SpaceHeader { space: space.clone() }
                    div { class: "side-pane-scroll",
                        crate::ChannelRows { key: "channels-{space.to_hex()}", space: space.clone() }
                    }
                },
                None => rsx! {
                    div { class: "space-header static",
                        span { class: "space-header-name", "Home" }
                    }
                    div { class: "side-pane-scroll",
                        crate::direct::DirectList {}
                        if ui.spaces.read().is_empty() {
                            p { class: "side-pane-hint", "Your spaces will appear on the left." }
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
    let name = crate::space_label(ui, &space);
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
                span { class: "space-header-name", "{name}" }
                span { class: "space-header-sub",
                    if members == 1 {
                        "Only you · end-to-end encrypted"
                    } else {
                        "{online} of {members} online · end-to-end encrypted"
                    }
                }
            }
            span { class: "space-header-caret", aria_hidden: "true", Icon { name: IconName::ChevronDown, size: 16 } }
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
    let room = ui.call_rooms.read().get(&space).copied();
    let people = room.map_or(0, |room| call_room_members(ui, &space, &room).len());
    let room_name = {
        let models = ui.models.read();
        room.and_then(|room| {
            models
                .get(&space)
                .and_then(|m| m.channels.get(&room))
                .map(|c| c.name.clone())
        })
        .unwrap_or_else(|| harmony_core_types::ChannelId::GENERAL_NAME.to_string())
    };
    let open_space = space.clone();
    let here = crate::stage::on_stage(ui);
    let name = crate::space_label(ui, &space);
    rsx! {
        section { class: "call-panel", aria_label: "Voice call",
            div { class: "call-panel-head",
                span { class: "call-panel-dot", aria_hidden: "true" }
                div { class: "call-panel-text",
                    strong { "In a call" }
                    if here {
                        span { "{name} / {room_name} · {people} here" }
                    } else {
                        button {
                            class: "call-panel-open",
                            title: "Go to the call",
                            onclick: move |_| match room {
                                Some(room) => select_channel(ui, open_space.clone(), room),
                                None => select_space(ui, open_space.clone()),
                            },
                            "{name} / {room_name} · {people} here"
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

/// The active call on a PHONE (and any window too narrow to show the channel list):
/// a strip under the top bar with where the call is, Mute and Leave, so nobody has to
/// open the drawer to hang up. CSS shows it only where the side pane, which holds the
/// [`CallPanel`], is a drawer. Tapping the call's name goes to its voice channel.
#[component]
pub(crate) fn CallStrip() -> Element {
    let ui = use_context::<Ui>();
    let Some(space) = ui.calls.read().iter().next().cloned() else {
        return rsx! {};
    };
    let room = ui.call_rooms.read().get(&space).copied();
    let people = room.map_or(0, |room| call_room_members(ui, &space, &room).len());
    let room_name = {
        let models = ui.models.read();
        room.and_then(|room| {
            models
                .get(&space)
                .and_then(|m| m.channels.get(&room))
                .map(|c| c.name.clone())
        })
        .unwrap_or_else(|| harmony_core_types::ChannelId::GENERAL_NAME.to_string())
    };
    let open_space = space.clone();
    let here = room.is_some_and(|room| {
        ui.selected.read().as_ref() == Some(&space)
            && crate::helpers::channel_in_view(
                &ui.selected_channel.read(),
                &ui.models.read(),
                &space,
            ) == room
    });
    let who = if people == 1 {
        "just you".to_string()
    } else {
        format!("{people} here")
    };
    let label = format!("In a call in {room_name}, {who}. Go to the call");
    rsx! {
        section { class: "call-strip", aria_label: "Voice call",
            button {
                class: "call-strip-open",
                "aria-label": "{label}",
                "aria-current": if here { "page" } else { "false" },
                onclick: move |_| {
                    if let Some(room) = room {
                        select_channel(ui, open_space.clone(), room);
                    } else {
                        select_space(ui, open_space.clone());
                    }
                },
                span { class: "call-panel-dot", aria_hidden: "true" }
                Icon { name: IconName::Volume, size: 16 }
                span { class: "call-strip-room", "{room_name}" }
                span { class: "call-strip-count", "{who}" }
            }
            div { class: "call-strip-controls",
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
    let muted = *ui.muted.read();
    let deafened = *ui.deafened.read();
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
                class: if muted { "user-panel-tool active" } else { "user-panel-tool" },
                title: if muted { "Unmute (Ctrl/Cmd+Shift+M)" } else { "Mute (Ctrl/Cmd+Shift+M)" },
                // A toggle: a stable name plus its pressed state.
                "aria-label": "Mute microphone",
                "aria-pressed": if muted { "true" } else { "false" },
                "aria-keyshortcuts": "Control+Shift+M Meta+Shift+M",
                onclick: move |_| toggle_mute(ui),
                Icon { name: if muted { IconName::MicOff } else { IconName::Mic }, size: 18 }
            }
            button {
                class: if deafened { "user-panel-tool active" } else { "user-panel-tool" },
                title: if deafened { "Undeafen (Ctrl/Cmd+Shift+D)" } else { "Deafen (Ctrl/Cmd+Shift+D)" },
                "aria-label": "Deafen",
                "aria-pressed": if deafened { "true" } else { "false" },
                "aria-keyshortcuts": "Control+Shift+D Meta+Shift+D",
                onclick: move |_| toggle_deafen(ui),
                Icon { name: if deafened { IconName::HeadphonesOff } else { IconName::Headphones }, size: 18 }
            }
            button {
                class: "user-panel-settings user-panel-tool",
                title: "Settings",
                aria_label: "Settings",
                onclick: move |_| ui.show_settings.clone().set(true),
                Icon { name: IconName::Settings, size: 18 }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rail_and_its_number_keys_skip_private_channels() {
        let a = SpaceId::from_label("a");
        let child = SpaceId::from_label("child");
        let b = SpaceId::from_label("b");
        let family = std::collections::HashMap::from([(child.clone(), a.clone())]);
        let rail = rail_spaces(&[a.clone(), child, b.clone()], &family);
        // Ctrl/Cmd+2 is the first entry, Ctrl/Cmd+3 the second.
        assert_eq!(rail, vec![a, b]);
        assert_eq!(number_shortcut(2), "Control+2 Meta+2");
    }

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
    fn a_space_picture_shows_only_once_held_and_valid() {
        let icon = FileRef {
            hash: [3; 32],
            size: 2_000,
            name: "space-icon.png".into(),
            mime: "image/png".into(),
        };
        let mut held = HashSet::new();
        assert_eq!(space_icon_src(None, &held), None);
        assert_eq!(space_icon_src(Some(&icon), &held), None, "not fetched yet");
        held.insert(icon.hash);
        let src = space_icon_src(Some(&icon), &held).expect("held");
        assert_eq!(
            src,
            crate::file_asset::file_src(&icon.hash, "image/png", 2_000)
        );
        let svg = FileRef {
            mime: "image/svg+xml".into(),
            ..icon
        };
        assert_eq!(
            space_icon_src(Some(&svg), &held),
            None,
            "never an invalid icon"
        );
    }

    #[test]
    fn space_color_is_stable_and_distinct() {
        assert_eq!(space_color("friends"), space_color("friends"));
        assert_ne!(space_color("friends"), space_color("family"));
        assert!(space_color("x").starts_with("hsl("));
    }
}
