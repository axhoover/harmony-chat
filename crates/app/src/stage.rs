//! The call STAGE (Discord-style watching, Alex 2026-12-29): how a call and its screen
//! shares are shown.
//!
//! - Viewing the voice channel whose call we are in, the stage takes the main area: a
//!   share in FOCUS (sized to its own shape, letterboxed, never stretched) over a strip of
//!   the other participants, or a GRID of everyone. The channel's chat is a panel beside
//!   it, closed by default (`Settings::stage_chat_open`).
//! - Anywhere else in the app, the share we would focus keeps playing in a floating MINI
//!   PLAYER that snaps to a corner of the window.
//! - Full screen lifts the focused share over the whole window (and the OS window to full
//!   screen); its controls fade while the mouse is still.
//!
//! All of these are ONE component ([`CallStage`]) at one place in the tree with one
//! keyed tile per participant, and only CSS classes change between them. That matters:
//! each share's `<video>` holds a MediaSource the JS manager fills
//! ([`crate::screen::SCREEN_MANAGER_JS`]); a re-created element would show nothing until
//! the sharer's next keyframe (up to ~2 s). Display-only and local: nothing here reaches
//! the wire, the engine or the runner beyond the calls the old call view already made.

use dioxus::prelude::*;
use harmony_core_types::{ChannelId, Content, IdentityId, Message, SpaceId};

use crate::helpers::{
    call_room_members, channel_in_view, end_call, exit_fullscreen, format_rtt, select_channel,
    stop_screen_share, toggle_deafen, toggle_fullscreen_share, toggle_mute,
};
use crate::icons::{Icon, IconName};
use crate::settings::{PipCorner, DEFAULT_VOLUME_PERCENT};
use crate::state::{Ui, UserMenu};
use crate::{a11y, layout, profile, screen, settings, watching};

/// How long the full-screen controls stay up after the mouse last moved.
const FULLSCREEN_CONTROLS_MS: u64 = 2500;

/// The call we are in and its voice channel, if any (subscribes the caller). The app is
/// in one call at a time.
pub(crate) fn call_room(ui: Ui) -> Option<(SpaceId, ChannelId)> {
    let space = ui.calls.read().iter().next().cloned()?;
    let room = ui.call_rooms.read().get(&space).copied()?;
    Some((space, room))
}

/// Whether the person is looking at the voice channel of the call they are in: then the
/// stage takes the main area (subscribes the caller).
pub(crate) fn on_stage(ui: Ui) -> bool {
    let Some((space, room)) = call_room(ui) else {
        return false;
    };
    ui.selected.read().as_ref() == Some(&space)
        && channel_in_view(&ui.selected_channel.read(), &ui.models.read(), &space) == room
}

/// What the stage shows. PURE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StageLayout {
    /// One share big, the others in a strip.
    Focus(IdentityId),
    /// Everyone in equal tiles.
    Grid,
}

/// The share to focus: the one the person picked while it is still shown, else the first
/// shown share of someone else (our own preview only when picked). `shown` lists the
/// shares whose picture we have, in participant order. PURE.
pub(crate) fn focus_target(
    shown: &[IdentityId],
    picked: Option<&IdentityId>,
    me: &IdentityId,
) -> Option<IdentityId> {
    picked
        .filter(|p| shown.contains(p))
        .cloned()
        .or_else(|| shown.iter().find(|s| *s != me).cloned())
}

/// The stage's layout: full screen always focuses its share; otherwise focus whenever
/// there is a share to focus, unless the person switched to the grid. PURE.
pub(crate) fn stage_layout(
    fullscreen: Option<&IdentityId>,
    grid_chosen: bool,
    target: Option<IdentityId>,
) -> StageLayout {
    if let Some(id) = fullscreen {
        return StageLayout::Focus(id.clone());
    }
    match target {
        Some(id) if !grid_chosen => StageLayout::Focus(id),
        _ => StageLayout::Grid,
    }
}

/// Columns and rows for `n` grid tiles: as square as possible, wider than tall. PURE.
pub(crate) fn grid_shape(n: usize) -> (usize, usize) {
    let n = n.max(1);
    let mut cols = 1;
    while cols * cols < n {
        cols += 1;
    }
    (cols, n.div_ceil(cols))
}

/// The window corner nearest to `(x, y)` in a `width` x `height` window. PURE.
pub(crate) fn nearest_corner(x: f64, y: f64, width: f64, height: f64) -> PipCorner {
    match (x < width / 2.0, y < height / 2.0) {
        (true, true) => PipCorner::TopLeft,
        (false, true) => PipCorner::TopRight,
        (true, false) => PipCorner::BottomLeft,
        (false, false) => PipCorner::BottomRight,
    }
}

/// The CSS class of a mini-player corner.
fn corner_class(corner: PipCorner) -> &'static str {
    match corner {
        PipCorner::TopLeft => "pip-tl",
        PipCorner::TopRight => "pip-tr",
        PipCorner::BottomLeft => "pip-bl",
        PipCorner::BottomRight => "pip-br",
    }
}

/// How many posts by others in `channel` are newer than `seen` (a Lamport time): the
/// closed chat's badge. PURE.
pub(crate) fn unseen_posts(
    list: &[Message],
    channel: &ChannelId,
    seen: u64,
    me: &IdentityId,
) -> usize {
    list.iter()
        .filter(|m| m.time.logical > seen && &m.author != me)
        .filter(|m| matches!(&m.content, Content::Post(p) if &p.channel == channel))
        .count()
}

/// The newest Lamport time among `channel`'s posts. PURE.
fn newest_post(list: &[Message], channel: &ChannelId) -> u64 {
    list.iter()
        .filter(|m| matches!(&m.content, Content::Post(p) if &p.channel == channel))
        .map(|m| m.time.logical)
        .max()
        .unwrap_or(0)
}

/// The call, wherever the person is in the app: the stage, the mini player, or (with no
/// share to show away from the stage) nothing visible, its videos kept warm.
#[component]
pub(crate) fn CallStage() -> Element {
    let mut ui = use_context::<Ui>();
    // The full-screen controls: shown after the mouse moves, hidden after a pause.
    let mut controls_shown = use_signal(|| true);
    let mut controls_gen = use_signal(|| 0u64);
    // A mini-player drag in progress: where the pointer is.
    let mut pip_drag = use_signal(|| None::<(f64, f64)>);
    // Entering full screen shows the controls, then fades them like a mouse move would.
    use_effect(move || {
        if ui.fullscreen_share.read().is_none() {
            return;
        }
        controls_shown.set(true);
        let gen = *controls_gen.peek() + 1;
        controls_gen.set(gen);
        spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(FULLSCREEN_CONTROLS_MS)).await;
            if *controls_gen.peek() == gen {
                controls_shown.set(false);
            }
        });
    });
    let stage_here = on_stage(ui);
    let chat_open = ui.settings.read().stage_chat_open;

    // The closed chat's badge counts posts since the chat was last open here.
    use_effect(move || {
        let here = on_stage(ui);
        let open = ui.settings.read().stage_chat_open;
        let room = call_room(ui);
        let mut seen = ui.stage_chat_seen;
        // Back on the stage: a closed mini player may show again next time.
        if here && ui.pip_closed.peek().is_some() {
            ui.pip_closed.clone().set(None);
        }
        match room {
            Some((space, room)) if here && !open => {
                let stale = seen
                    .peek()
                    .as_ref()
                    .is_none_or(|(s, c, _)| *s != space || *c != room);
                if stale {
                    let newest = ui
                        .messages
                        .peek()
                        .get(&space)
                        .map_or(0, |list| newest_post(list, &room));
                    seen.set(Some((space, room, newest)));
                }
            }
            _ => {
                if seen.peek().is_some() {
                    seen.set(None);
                }
            }
        }
    });

    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    let Some((space, room)) = call_room(ui) else {
        return rsx! {};
    };
    let participants: Vec<IdentityId> = call_room_members(ui, &space, &room).into_iter().collect();
    if participants.is_empty() {
        return rsx! {};
    }
    let me = session.me.clone();
    let sharers = ui
        .screen_sharers
        .read()
        .get(&space)
        .cloned()
        .unwrap_or_default();
    // The shares whose picture we have, in participant order.
    let shown: Vec<IdentityId> = participants
        .iter()
        .filter(|p| sharers.contains(*p))
        .cloned()
        .collect();
    let picked = ui
        .focused_share
        .read()
        .clone()
        .filter(|(s, _)| s == &space)
        .map(|(_, id)| id);
    let fullscreen = ui
        .fullscreen_share
        .read()
        .clone()
        .filter(|id| shown.contains(id));
    let target = focus_target(&shown, picked.as_ref(), &me);
    let pip_closed = ui.pip_closed.read().clone();
    let pip_target = if stage_here || fullscreen.is_some() {
        None
    } else {
        target.clone().filter(|t| pip_closed.as_ref() != Some(t))
    };
    let layout = if stage_here || fullscreen.is_some() {
        stage_layout(fullscreen.as_ref(), *ui.stage_grid.read(), target.clone())
    } else {
        StageLayout::Grid
    };
    let focused: Option<IdentityId> = match (&layout, &pip_target) {
        (_, Some(t)) => Some(t.clone()),
        (StageLayout::Focus(id), _) if stage_here || fullscreen.is_some() => Some(id.clone()),
        _ => None,
    };
    let strip_hidden = *ui.stage_strip_hidden.read();
    let others = participants.len().saturating_sub(1);
    let corner = ui.settings.read().pip_corner;

    let mut class = String::from("call-stage");
    if fullscreen.is_some() {
        class.push_str(" fullscreen focus");
        if !controls_shown() {
            class.push_str(" idle");
        }
    } else if stage_here {
        class.push_str(match layout {
            StageLayout::Focus(_) => " stage focus",
            StageLayout::Grid => " stage grid",
        });
        if strip_hidden || others == 0 {
            class.push_str(" strip-hidden");
        }
    } else if pip_target.is_some() {
        class.push_str(" pip ");
        class.push_str(corner_class(corner));
        if pip_drag.read().is_some() {
            class.push_str(" dragging");
        }
    } else {
        class.push_str(" parked");
    }
    let (cols, rows) = grid_shape(participants.len());
    let pip_style = match *pip_drag.read() {
        Some((x, y)) => format!(
            "left: {}px; top: {}px; right: auto; bottom: auto",
            x - 180.0,
            y - 16.0
        ),
        None => String::new(),
    };

    // Data for the tiles.
    let profiles = ui.profiles.read().clone();
    let speaking = ui.speaking.read().get(&space).cloned().unwrap_or_default();
    let settings_now = ui.settings.read().clone();
    let my_name = crate::local_display_name(&settings_now, &session.username);
    let pings = ui.rtt.read().clone();
    let announced = ui
        .announced_sharers
        .read()
        .get(&space)
        .cloned()
        .unwrap_or_default();
    let watched = ui.watching.read().get(&space).cloned().unwrap_or_default();
    let my_watchers = ui.share_watchers.read().get(&space).map_or(0, Vec::len);
    let name_of = |id: &IdentityId| -> (String, String) {
        if id == &me {
            (my_name.clone(), settings_now.message_color.clone())
        } else if let Some(p) = profiles.get(id) {
            (p.display_name.clone(), p.color.clone())
        } else {
            (profile::short_label(id), profile::color_for_identity(id))
        }
    };
    let pip_name = pip_target
        .as_ref()
        .map(|t| name_of(t).0)
        .unwrap_or_default();
    let room_name = {
        let models = ui.models.read();
        models
            .get(&space)
            .and_then(|m| m.channels.get(&room))
            .map(|c| c.name.clone())
            .unwrap_or_default()
    };
    // The closed chat's badge.
    let unseen = if stage_here && !chat_open {
        ui.stage_chat_seen
            .read()
            .as_ref()
            .filter(|(s, c, _)| *s == space && *c == room)
            .map_or(0, |(_, _, seen)| {
                ui.messages
                    .read()
                    .get(&space)
                    .map_or(0, |list| unseen_posts(list, &room, *seen, &me))
            })
    } else {
        0
    };
    let muted = *ui.muted.read();
    let deafened = *ui.deafened.read();
    let sharing_mine = ui.sharing.read().contains(&space);
    let is_focus_layout = matches!(layout, StageLayout::Focus(_));
    let fs_target = fullscreen.clone().or_else(|| focused.clone());

    let back_space = space.clone();
    let share_space = space.clone();
    let end_space = space.clone();
    let grid_style = format!("--cols: {cols}; --rows: {rows}");
    let stage_label = if room_name.is_empty() {
        "Voice call".to_string()
    } else {
        format!("Voice call in {room_name}")
    };

    rsx! {
        section {
            class: "{class}",
            style: "{pip_style}",
            id: "call-stage",
            tabindex: "-1",
            "aria-label": "{stage_label}",
            onkeydown: move |e| {
                if e.key() == Key::Escape && ui.fullscreen_share.peek().is_some() {
                    e.prevent_default();
                    exit_fullscreen(ui);
                }
            },
            onmousemove: move |_| {
                if ui.fullscreen_share.peek().is_none() {
                    return;
                }
                if !*controls_shown.peek() {
                    controls_shown.set(true);
                }
                let gen = *controls_gen.peek() + 1;
                controls_gen.set(gen);
                spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(FULLSCREEN_CONTROLS_MS)).await;
                    if *controls_gen.peek() == gen {
                        controls_shown.set(false);
                    }
                });
            },
            // The mini player's bar: drag it to another corner, go back to the call,
            // full screen, or close it.
            if pip_target.is_some() {
                div { class: "pip-bar",
                    div {
                        class: "pip-grip",
                        "aria-hidden": "true",
                        title: "Drag to another corner",
                        onmousedown: move |e| {
                            e.prevent_default();
                            let p = e.client_coordinates();
                            pip_drag.set(Some((p.x, p.y)));
                        },
                        span { class: "tile-live", "LIVE" }
                        span { class: "pip-name", "{pip_name} · {room_name}" }
                    }
                    button {
                        class: "stage-icon-btn",
                        title: "Back to the call",
                        "aria-label": "Back to the call",
                        onclick: move |_| select_channel(ui, back_space.clone(), room),
                        Icon { name: IconName::PictureInPicture, size: 16 }
                    }
                    if let Some(t) = pip_target.clone() {
                        button {
                            class: "stage-icon-btn",
                            title: "Full screen",
                            "aria-label": "Show {pip_name}'s screen full screen",
                            onclick: move |_| enter_fullscreen(ui, t.clone()),
                            Icon { name: IconName::Fullscreen, size: 16 }
                        }
                    }
                    if let Some(t) = pip_target.clone() {
                        button {
                            class: "stage-icon-btn",
                            title: "Close the mini player",
                            "aria-label": "Close the mini player",
                            onclick: move |_| ui.pip_closed.set(Some(t.clone())),
                            Icon { name: IconName::X, size: 16 }
                        }
                    }
                }
            }
            div { class: "stage-body",
                div { class: "stage-tiles", style: "{grid_style}",
                    for identity in participants.iter() {
                        {
                            let is_self = identity == &me;
                            let (name, color) = name_of(identity);
                            let initial = profile::avatar_initial(&name, identity);
                            let avatar = profiles.get(identity).and_then(|p| p.avatar.clone());
                            let percent = settings_now
                                .volumes
                                .get(&profile::identity_hex(identity))
                                .map_or(DEFAULT_VOLUME_PERCENT, |g| settings::gain_to_percent(*g));
                            let ping = if is_self { None } else { pings.get(identity).copied() };
                            rsx! {
                                StageTile {
                                    key: "{identity.0:?}",
                                    space: space.clone(),
                                    identity: identity.clone(),
                                    name,
                                    color,
                                    initial,
                                    avatar,
                                    is_self,
                                    speaking: speaking.contains(identity),
                                    volume_percent: percent,
                                    sharing: sharers.contains(identity),
                                    focused: focused.as_ref() == Some(identity),
                                    ping,
                                    announced: !is_self && announced.contains(identity),
                                    watching: watched.contains(identity),
                                    watchers: if is_self { my_watchers } else { 0 },
                                }
                            }
                        }
                    }
                }
            }
            // Hide or show the strip of other participants under a focused share.
            if stage_here && fullscreen.is_none() && is_focus_layout && others > 0 {
                button {
                    class: "stage-strip-toggle",
                    title: if strip_hidden { "Show participants" } else { "Hide participants" },
                    "aria-label": if strip_hidden { "Show participants" } else { "Hide participants" },
                    "aria-expanded": if strip_hidden { "false" } else { "true" },
                    onclick: move |_| {
                        let hidden = *ui.stage_strip_hidden.peek();
                        ui.stage_strip_hidden.set(!hidden);
                    },
                    Icon { name: if strip_hidden { IconName::ChevronRight } else { IconName::ChevronDown }, size: 16 }
                }
            }
            if stage_here || fullscreen.is_some() {
                div { class: "stage-controls", role: "toolbar", "aria-label": "Call controls",
                    div { class: "stage-controls-side",
                        if fullscreen.is_none() {
                            button {
                                class: if is_focus_layout { "stage-icon-btn pressed" } else { "stage-icon-btn" },
                                title: "Focus layout",
                                "aria-label": "Focus layout",
                                "aria-pressed": if is_focus_layout { "true" } else { "false" },
                                disabled: target.is_none(),
                                onclick: move |_| ui.stage_grid.set(false),
                                Icon { name: IconName::LayoutFocus, size: 20 }
                            }
                            button {
                                class: if is_focus_layout { "stage-icon-btn" } else { "stage-icon-btn pressed" },
                                title: "Grid layout",
                                "aria-label": "Grid layout",
                                "aria-pressed": if is_focus_layout { "false" } else { "true" },
                                onclick: move |_| ui.stage_grid.set(true),
                                Icon { name: IconName::LayoutGrid, size: 20 }
                            }
                        }
                    }
                    button {
                        class: if muted { "stage-btn alert" } else { "stage-btn" },
                        title: if muted { "Unmute microphone" } else { "Mute microphone" },
                        "aria-label": "Mute microphone",
                        "aria-pressed": if muted { "true" } else { "false" },
                        onclick: move |_| toggle_mute(ui),
                        Icon { name: if muted { IconName::MicOff } else { IconName::Mic }, size: 20 }
                    }
                    button {
                        class: if deafened { "stage-btn alert" } else { "stage-btn" },
                        title: if deafened { "Undeafen" } else { "Deafen" },
                        "aria-label": "Deafen",
                        "aria-pressed": if deafened { "true" } else { "false" },
                        onclick: move |_| toggle_deafen(ui),
                        Icon { name: if deafened { IconName::HeadphonesOff } else { IconName::Headphones }, size: 20 }
                    }
                    if screen::SCREEN_SHARE_SUPPORTED {
                        button {
                            class: if sharing_mine { "stage-btn on" } else { "stage-btn" },
                            title: if sharing_mine { "Stop sharing your screen" } else { "Share your screen" },
                            "aria-label": if sharing_mine { "Stop sharing your screen" } else { "Share your screen" },
                            onclick: move |_| {
                                let space = share_space.clone();
                                if sharing_mine {
                                    spawn(async move { stop_screen_share(ui, &space).await });
                                } else {
                                    ui.share_picker.set(Some(space));
                                }
                            },
                            Icon { name: if sharing_mine { IconName::MonitorOff } else { IconName::Monitor }, size: 20 }
                        }
                    }
                    button {
                        class: "stage-btn leave",
                        title: "Leave the voice call",
                        "aria-label": "Leave the voice call",
                        onclick: move |_| {
                            let space = end_space.clone();
                            exit_fullscreen(ui);
                            spawn(async move { end_call(ui, &space).await });
                        },
                        Icon { name: IconName::PhoneOff, size: 20 }
                    }
                    div { class: "stage-controls-side end",
                        if fullscreen.is_none() {
                            button {
                                class: if chat_open { "stage-icon-btn pressed" } else { "stage-icon-btn" },
                                title: if chat_open { "Hide chat" } else { "Show chat" },
                                "aria-label": if unseen > 0 { format!("Show chat, {unseen} new") } else { "Show chat".to_string() },
                                "aria-pressed": if chat_open { "true" } else { "false" },
                                onclick: move |_| toggle_stage_chat(ui),
                                Icon { name: IconName::MessageSquare, size: 20 }
                                if unseen > 0 {
                                    span { class: "stage-badge", "aria-hidden": "true",
                                        if unseen > 99 { "99+" } else { "{unseen}" }
                                    }
                                }
                            }
                        }
                        if let Some(t) = fs_target.clone() {
                            button {
                                class: "stage-icon-btn",
                                title: if fullscreen.is_some() { "Leave full screen (Esc)" } else { "Full screen" },
                                "aria-label": if fullscreen.is_some() { "Leave full screen" } else { "Full screen" },
                                onclick: move |_| {
                                    if ui.fullscreen_share.peek().is_some() {
                                        exit_fullscreen(ui);
                                    } else {
                                        enter_fullscreen(ui, t.clone());
                                    }
                                },
                                Icon { name: if fullscreen.is_some() { IconName::FullscreenExit } else { IconName::Fullscreen }, size: 20 }
                            }
                        }
                    }
                }
            }
        }
        // While the mini player is dragged: a full-window layer that follows the
        // pointer, then snaps the player to the nearest corner.
        if pip_drag.read().is_some() {
            div {
                class: "pane-drag-layer pip-drag-layer",
                "aria-hidden": "true",
                onmousemove: move |e| {
                    if e.held_buttons().is_empty() {
                        drop_pip(ui, pip_drag);
                        return;
                    }
                    let p = e.client_coordinates();
                    pip_drag.set(Some((p.x, p.y)));
                },
                onmouseup: move |_| drop_pip(ui, pip_drag),
            }
        }
    }
}

/// Finish a mini-player drag: snap it to the corner nearest the pointer and remember it.
fn drop_pip(ui: Ui, mut drag: Signal<Option<(f64, f64)>>) {
    let Some((x, y)) = drag.take() else {
        return;
    };
    let window = dioxus::desktop::window();
    let size = window.inner_size().to_logical::<f64>(window.scale_factor());
    let corner = nearest_corner(x, y, size.width, size.height);
    let mut settings = ui.settings;
    if settings.peek().pip_corner != corner {
        settings.write().pip_corner = corner;
        crate::helpers::persist_settings(ui);
    }
}

/// Open or close the chat beside the stage.
fn toggle_stage_chat(ui: Ui) {
    let open = ui.settings.peek().stage_chat_open;
    let width = ui.settings.peek().stage_chat_width;
    let next = if open {
        layout::PaneState::Compact
    } else {
        layout::PaneState::Width(width)
    };
    layout::save(ui, layout::PaneSide::StageChat, next);
}

/// Show `sharer`'s screen full screen and move keyboard focus onto the stage, so Escape
/// reaches it.
fn enter_fullscreen(ui: Ui, sharer: IdentityId) {
    if ui.fullscreen_share.peek().as_ref() != Some(&sharer) {
        toggle_fullscreen_share(ui, sharer);
    }
    a11y::focus_id("call-stage");
}

/// One participant on the stage: their share (a `<video>` the JS manager fills) or
/// their avatar, their name, and (for others) a menu with their volume. Clicking a
/// share focuses it; double-clicking it goes full screen; clicking anyone else opens
/// their volume menu.
#[component]
fn StageTile(
    space: SpaceId,
    identity: IdentityId,
    name: String,
    color: String,
    initial: char,
    avatar: Option<harmony_runner::AvatarImage>,
    is_self: bool,
    speaking: bool,
    volume_percent: u32,
    /// Their share's picture is arriving (a `<video>` instead of the avatar).
    sharing: bool,
    /// The big tile: the focused share, or the mini player's.
    focused: bool,
    ping: Option<u32>,
    /// They say they share, watched or not.
    announced: bool,
    /// We watch their share.
    watching: bool,
    /// On our own tile while we share: how many watch it.
    watchers: usize,
) -> Element {
    let ui = use_context::<Ui>();
    let muted_local = volume_percent == 0;
    let screen_hex = profile::identity_hex(&identity);
    let mut class = String::from("tile");
    if speaking {
        class.push_str(" speaking");
    }
    if sharing {
        class.push_str(" has-video");
    }
    if focused {
        class.push_str(" focused");
    }
    if is_self {
        class.push_str(" self");
    }
    let volume_state = if muted_local && !is_self {
        Some("muted for you".to_string())
    } else if volume_percent != DEFAULT_VOLUME_PERCENT && !is_self {
        Some(format!("volume {volume_percent}%"))
    } else {
        None
    };
    let label = a11y::participant_label(
        &name,
        is_self,
        speaking,
        sharing || announced,
        volume_state.as_deref(),
        ping.map(format_rtt).as_deref(),
    );
    let click_id = identity.clone();
    let ctx_id = identity.clone();
    let menu_id = identity.clone();
    let focus_space = space.clone();
    let focus_id = identity.clone();
    let fs_id = identity.clone();
    let fs_button_id = identity.clone();
    let watch_space = space.clone();
    let watch_id = identity.clone();
    let unwatch_space = space.clone();
    let unwatch_id = identity.clone();
    let video_label = if is_self {
        "Preview of your screen share".to_string()
    } else {
        format!("{name}'s screen")
    };
    let display_name = if is_self {
        if sharing && watchers > 0 {
            format!("{name} (you) · {watchers} watching")
        } else {
            format!("{name} (you)")
        }
    } else {
        name.clone()
    };
    rsx! {
        div {
            class: "{class}",
            role: "group",
            "aria-label": "{label}",
            title: if is_self { "" } else { "Click to adjust volume or mute" },
            onclick: move |e| {
                if is_self {
                    return;
                }
                let p = e.client_coordinates();
                ui.user_menu.clone().set(Some(UserMenu { identity: click_id.clone(), x: p.x, y: p.y }));
            },
            oncontextmenu: move |e| {
                if is_self {
                    return;
                }
                e.prevent_default();
                let p = e.client_coordinates();
                ui.user_menu.clone().set(Some(UserMenu { identity: ctx_id.clone(), x: p.x, y: p.y }));
            },
            div { class: "tile-media",
                if sharing {
                    // The JS Media Source manager attaches to this element by id. A click
                    // focuses the share (never the volume menu); a double-click goes full
                    // screen.
                    video {
                        class: "tile-video participant-screen",
                        id: "harmony-screen-{screen_hex}",
                        "aria-label": "{video_label}",
                        autoplay: true,
                        muted: true,
                        playsinline: true,
                        title: "Double-click for full screen",
                        onclick: move |e| {
                            e.stop_propagation();
                            ui.focused_share.clone().set(Some((focus_space.clone(), focus_id.clone())));
                            ui.stage_grid.clone().set(false);
                        },
                        ondoubleclick: move |e| {
                            e.stop_propagation();
                            if ui.fullscreen_share.peek().as_ref() == Some(&fs_id) {
                                exit_fullscreen(ui);
                            } else {
                                enter_fullscreen(ui, fs_id.clone());
                            }
                        },
                    }
                } else {
                    crate::AvatarCircle { color: color.clone(), initial, avatar }
                    if announced && !watching {
                        // Sharing, not watched: nothing of it reaches us until we ask.
                        button {
                            class: "tile-watch-btn",
                            title: "Watch {name}'s screen",
                            "aria-label": "Watch {name}'s screen",
                            onclick: move |e| {
                                e.stop_propagation();
                                watching::choose(ui, &watch_space, &watch_id, true);
                            },
                            Icon { name: IconName::Monitor, size: 16 }
                            span { class: "tile-watch-text", "Watch" }
                        }
                    } else if announced {
                        span { class: "tile-pending", "Loading screen…" }
                    }
                }
            }
            div { class: "tile-label",
                if muted_local && !is_self {
                    span { class: "tile-muted", title: "Muted for you", "aria-hidden": "true",
                        Icon { name: IconName::VolumeOff, size: 14 }
                    }
                }
                span { class: "tile-name", style: "{a11y::name_style(&color)}", "{display_name}" }
                if sharing || announced {
                    span { class: "tile-live", "aria-hidden": "true", "LIVE" }
                }
                if let Some(rtt_ms) = ping {
                    span { class: "tile-rtt mono", "aria-hidden": "true", "{format_rtt(rtt_ms)}" }
                }
            }
            if sharing {
                div { class: "tile-actions",
                    if !is_self {
                        button {
                            class: "tile-action",
                            title: "Stop watching",
                            "aria-label": "Stop watching {name}'s screen",
                            onclick: move |e| {
                                e.stop_propagation();
                                watching::choose(ui, &unwatch_space, &unwatch_id, false);
                            },
                            Icon { name: IconName::MonitorOff, size: 16 }
                        }
                    }
                    button {
                        class: "tile-action",
                        title: "Full screen",
                        "aria-label": "Show {name}'s screen full screen",
                        onclick: move |e| {
                            e.stop_propagation();
                            if ui.fullscreen_share.peek().as_ref() == Some(&fs_button_id) {
                                exit_fullscreen(ui);
                            } else {
                                enter_fullscreen(ui, fs_button_id.clone());
                            }
                        },
                        Icon { name: IconName::Fullscreen, size: 16 }
                    }
                }
            }
            if !is_self {
                // Keyboard / screen-reader path to the volume-and-mute menu.
                button {
                    class: "tile-menu-btn",
                    title: "Volume and mute",
                    "aria-label": "Volume and mute for {name}",
                    "aria-haspopup": "menu",
                    onclick: move |e| {
                        e.stop_propagation();
                        crate::open_user_menu_at_focus(ui, menu_id.clone());
                    },
                    Icon { name: IconName::More, size: 16 }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_core_types::{Post, SendTime};

    fn id(n: u8) -> IdentityId {
        IdentityId([n; 32])
    }

    #[test]
    fn the_focus_goes_to_the_picked_share_else_someone_elses() {
        let me = id(1);
        let shown = vec![id(1), id(2), id(3)];
        // Nothing picked: the first share that is not our own preview.
        assert_eq!(focus_target(&shown, None, &me), Some(id(2)));
        // A pick wins while it is shown, our own preview included.
        assert_eq!(focus_target(&shown, Some(&id(3)), &me), Some(id(3)));
        assert_eq!(focus_target(&shown, Some(&id(1)), &me), Some(id(1)));
        // A pick that stopped sharing falls back.
        assert_eq!(focus_target(&shown, Some(&id(9)), &me), Some(id(2)));
        // Only our own share: nothing is focused unless picked.
        assert_eq!(focus_target(&[id(1)], None, &me), None);
        assert_eq!(focus_target(&[], None, &me), None);
    }

    #[test]
    fn a_share_takes_the_stage_unless_the_grid_was_chosen() {
        assert_eq!(
            stage_layout(None, false, Some(id(2))),
            StageLayout::Focus(id(2))
        );
        assert_eq!(stage_layout(None, true, Some(id(2))), StageLayout::Grid);
        assert_eq!(stage_layout(None, false, None), StageLayout::Grid);
        // Full screen always shows its share, whatever the layout.
        assert_eq!(
            stage_layout(Some(&id(3)), true, Some(id(2))),
            StageLayout::Focus(id(3))
        );
    }

    #[test]
    fn grid_shapes_stay_close_to_square() {
        assert_eq!(grid_shape(0), (1, 1));
        assert_eq!(grid_shape(1), (1, 1));
        assert_eq!(grid_shape(2), (2, 1));
        assert_eq!(grid_shape(3), (2, 2));
        assert_eq!(grid_shape(4), (2, 2));
        assert_eq!(grid_shape(5), (3, 2));
        assert_eq!(grid_shape(9), (3, 3));
        assert_eq!(grid_shape(10), (4, 3));
        for n in 1..60 {
            let (c, r) = grid_shape(n);
            assert!(c * r >= n && c >= r && c * (r - 1) < n, "{n}: {c}x{r}");
        }
    }

    #[test]
    fn the_mini_player_snaps_to_the_nearest_corner() {
        assert_eq!(
            nearest_corner(10.0, 10.0, 1000.0, 800.0),
            PipCorner::TopLeft
        );
        assert_eq!(
            nearest_corner(990.0, 10.0, 1000.0, 800.0),
            PipCorner::TopRight
        );
        assert_eq!(
            nearest_corner(10.0, 790.0, 1000.0, 800.0),
            PipCorner::BottomLeft
        );
        assert_eq!(
            nearest_corner(990.0, 790.0, 1000.0, 800.0),
            PipCorner::BottomRight
        );
    }

    #[test]
    fn the_closed_chat_counts_only_new_posts_by_others_in_its_channel() {
        let room = ChannelId([7; 32]);
        let me = id(1);
        let post = |author: IdentityId, logical: u64, channel: ChannelId| Message {
            id: harmony_core_types::MessageId([logical as u8; 32]),
            space: SpaceId([0; 32]),
            author,
            time: SendTime {
                logical,
                wall_clock_ms: 0,
            },
            content: Content::Post(Post {
                text: "hi".to_string(),
                channel,
                ..Post::default()
            }),
            lifetime_ms: None,
        };
        let list = vec![
            post(id(2), 5, room),                // seen already
            post(id(2), 11, room),               // new
            post(me.clone(), 12, room),          // ours
            post(id(3), 13, ChannelId::GENERAL), // another channel
            post(id(3), 14, room),               // new
        ];
        assert_eq!(unseen_posts(&list, &room, 10, &me), 2);
        assert_eq!(newest_post(&list, &room), 14);
        assert_eq!(unseen_posts(&list, &room, 14, &me), 0);
    }
}
