//! Resizable, foldable side lists: the channel list (left of the feed) and the
//! members list (right of it). Each has a drag handle on its inner edge; dragging it
//! past the narrowest width folds the list to a compact column (icons for channels,
//! avatars for members), and dragging a compact list out unfolds it. The top bar has
//! a button for each that toggles the compact form, and the handle works from the
//! keyboard (a focusable `separator`: Left / Right resize, Enter folds).
//!
//! Everything here is local and display-only: the widths and folds are app settings.

use dioxus::prelude::*;

use crate::helpers::persist_settings;
use crate::settings::{clamp_pane_width, PANE_COMPACT_WIDTH, PANE_MAX_WIDTH, PANE_MIN_WIDTH};
use crate::state::Ui;

/// Which side list.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PaneSide {
    /// The channel list, left of the feed: dragging RIGHT widens it.
    Channels,
    /// The members list, right of the feed: dragging LEFT widens it.
    Members,
    /// The chat beside a call's stage (where the members list is otherwise): dragging
    /// LEFT widens it, and folding it closes it.
    StageChat,
}

/// What a side list shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PaneState {
    /// Folded to the compact column.
    Compact,
    /// Full, at this width in px.
    Width(u32),
}

impl PaneState {
    /// The column width, in px.
    pub(crate) fn px(self) -> u32 {
        match self {
            PaneState::Compact => PANE_COMPACT_WIDTH,
            PaneState::Width(w) => clamp_pane_width(w),
        }
    }
}

/// A drag in progress: which list, where the pointer started, and the width then.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) struct PaneDrag {
    pub(crate) side: PaneSide,
    pub(crate) start_x: f64,
    pub(crate) start_width: u32,
    /// What the list shows at the pointer's current position.
    pub(crate) now: PaneState,
}

/// Step of one arrow-key press on a handle, in px.
const KEY_STEP: u32 = 16;

/// The state a list reaches when its handle is dragged from `start_x` to `x`.
/// Below the narrowest full width the list folds once the pointer is nearer the
/// compact width than the narrowest full one, so it snaps instead of squashing.
pub(crate) fn dragged(side: PaneSide, start_width: u32, start_x: f64, x: f64) -> PaneState {
    let delta = x - start_x;
    let delta = match side {
        PaneSide::Channels => delta,
        PaneSide::Members | PaneSide::StageChat => -delta,
    };
    let width = (f64::from(start_width) + delta).round();
    let fold_below = f64::from(PANE_MIN_WIDTH + PANE_COMPACT_WIDTH) / 2.0;
    if width < fold_below {
        PaneState::Compact
    } else if width >= f64::from(PANE_MAX_WIDTH) {
        PaneState::Width(PANE_MAX_WIDTH)
    } else {
        // In range by the two checks above, so the cast neither wraps nor saturates.
        PaneState::Width(clamp_pane_width(width as u32))
    }
}

/// The state after one arrow-key press: `wider` grows the list (and unfolds it).
pub(crate) fn stepped(state: PaneState, last_width: u32, wider: bool) -> PaneState {
    match (state, wider) {
        (PaneState::Compact, true) => PaneState::Width(clamp_pane_width(last_width)),
        (PaneState::Compact, false) => PaneState::Compact,
        (PaneState::Width(w), true) => PaneState::Width(clamp_pane_width(w + KEY_STEP)),
        (PaneState::Width(w), false) if w <= PANE_MIN_WIDTH => PaneState::Compact,
        (PaneState::Width(w), false) => PaneState::Width(clamp_pane_width(w - KEY_STEP)),
    }
}

/// A list's saved state.
pub(crate) fn saved(ui: Ui, side: PaneSide) -> PaneState {
    let s = ui.settings.read();
    let (compact, width) = match side {
        PaneSide::Channels => (s.channel_pane_compact, s.channel_pane_width),
        PaneSide::Members => (s.members_pane_compact, s.members_pane_width),
        PaneSide::StageChat => (!s.stage_chat_open, s.stage_chat_width),
    };
    if compact {
        PaneState::Compact
    } else {
        PaneState::Width(clamp_pane_width(width))
    }
}

/// Save a list's state (a fold keeps the last full width, to unfold back to it).
pub(crate) fn save(ui: Ui, side: PaneSide, state: PaneState) {
    if side == PaneSide::StageChat {
        save_stage_chat(ui, state);
        return;
    }
    {
        let mut settings = ui.settings;
        let mut guard = settings.write();
        let s = &mut *guard;
        let (compact, width) = match side {
            PaneSide::Channels => (&mut s.channel_pane_compact, &mut s.channel_pane_width),
            PaneSide::Members | PaneSide::StageChat => {
                (&mut s.members_pane_compact, &mut s.members_pane_width)
            }
        };
        match state {
            PaneState::Compact => *compact = true,
            PaneState::Width(w) => {
                *compact = false;
                *width = clamp_pane_width(w);
            }
        }
    }
    persist_settings(ui);
}

/// Save the stage chat's state: folded means closed, a width means open at it.
fn save_stage_chat(ui: Ui, state: PaneState) {
    {
        let mut settings = ui.settings;
        let mut s = settings.write();
        match state {
            PaneState::Compact => s.stage_chat_open = false,
            PaneState::Width(w) => {
                s.stage_chat_open = true;
                s.stage_chat_width = clamp_pane_width(w);
            }
        }
    }
    persist_settings(ui);
}

/// Fold a list, or unfold it to its last full width.
pub(crate) fn toggle_compact(ui: Ui, side: PaneSide) {
    let next = match saved(ui, side) {
        PaneState::Compact => {
            let s = ui.settings.peek();
            PaneState::Width(match side {
                PaneSide::Channels => s.channel_pane_width,
                PaneSide::Members => s.members_pane_width,
                PaneSide::StageChat => s.stage_chat_width,
            })
        }
        PaneState::Width(_) => PaneState::Compact,
    };
    save(ui, side, next);
}

/// What a list shows right now: the live drag if one is under way, else its saved
/// state.
pub(crate) fn current(ui: Ui, drag: Option<PaneDrag>, side: PaneSide) -> PaneState {
    match drag {
        Some(d) if d.side == side => d.now,
        _ => saved(ui, side),
    }
}

/// The drag handle on a list's inner edge, plus (while dragging) a full-window layer
/// that follows the pointer so the drag survives crossing the feed or a video.
#[component]
pub(crate) fn PaneHandle(side: PaneSide, drag: Signal<Option<PaneDrag>>) -> Element {
    let ui = use_context::<Ui>();
    let state = current(ui, *drag.read(), side);
    let (class, label) = match side {
        PaneSide::Channels => (
            "pane-handle pane-handle-channels",
            "Resize the channel list",
        ),
        PaneSide::Members => ("pane-handle pane-handle-members", "Resize the member list"),
        PaneSide::StageChat => ("pane-handle pane-handle-members", "Resize the chat"),
    };
    let dragging = drag.read().is_some_and(|d| d.side == side);
    let last_width = {
        let s = ui.settings.read();
        match side {
            PaneSide::Channels => s.channel_pane_width,
            PaneSide::Members => s.members_pane_width,
            PaneSide::StageChat => s.stage_chat_width,
        }
    };
    let now_px = state.px();
    rsx! {
        div {
            class: if dragging { "{class} dragging" } else { "{class}" },
            role: "separator",
            tabindex: "0",
            title: "Drag to resize, double-click to fold",
            "aria-label": "{label}",
            "aria-orientation": "vertical",
            "aria-valuemin": "{PANE_COMPACT_WIDTH}",
            "aria-valuemax": "{PANE_MAX_WIDTH}",
            "aria-valuenow": "{now_px}",
            "aria-keyshortcuts": "ArrowLeft ArrowRight Enter",
            onmousedown: move |e| {
                e.prevent_default();
                let x = e.client_coordinates().x;
                drag.set(Some(PaneDrag {
                    side,
                    start_x: x,
                    start_width: now_px,
                    now: state,
                }));
            },
            ondoubleclick: move |_| toggle_compact(ui, side),
            onkeydown: move |e| {
                let wider = match (e.key(), side) {
                    (Key::ArrowRight, PaneSide::Channels)
                    | (Key::ArrowLeft, PaneSide::Members | PaneSide::StageChat) => Some(true),
                    (Key::ArrowLeft, PaneSide::Channels)
                    | (Key::ArrowRight, PaneSide::Members | PaneSide::StageChat) => Some(false),
                    _ => None,
                };
                if let Some(wider) = wider {
                    e.prevent_default();
                    save(ui, side, stepped(saved(ui, side), last_width, wider));
                } else if e.key() == Key::Enter || e.key() == Key::Character(" ".into()) {
                    e.prevent_default();
                    toggle_compact(ui, side);
                }
            },
        }
        if dragging {
            div {
                class: "pane-drag-layer",
                "aria-hidden": "true",
                onmousemove: move |e| {
                    let Some(d) = *drag.peek() else { return };
                    if e.held_buttons().is_empty() {
                        // The button came up outside the window: finish here.
                        drag.set(None);
                        save(ui, d.side, d.now);
                        return;
                    }
                    let now = dragged(d.side, d.start_width, d.start_x, e.client_coordinates().x);
                    if now != d.now {
                        drag.set(Some(PaneDrag { now, ..d }));
                    }
                },
                onmouseup: move |_| {
                    if let Some(d) = drag.take() {
                        save(ui, d.side, d.now);
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dragging_moves_the_inner_edge() {
        assert_eq!(
            dragged(PaneSide::Channels, 240, 300.0, 340.0),
            PaneState::Width(280)
        );
        // The members list grows as its edge moves LEFT.
        assert_eq!(
            dragged(PaneSide::Members, 240, 900.0, 860.0),
            PaneState::Width(280)
        );
        assert_eq!(
            dragged(PaneSide::Members, 240, 900.0, 940.0),
            PaneState::Width(200)
        );
    }

    #[test]
    fn dragging_clamps_and_folds() {
        assert_eq!(
            dragged(PaneSide::Channels, 240, 300.0, 1300.0),
            PaneState::Width(PANE_MAX_WIDTH)
        );
        // Just under the narrowest full width: held at it.
        assert_eq!(
            dragged(PaneSide::Channels, 240, 300.0, 230.0),
            PaneState::Width(PANE_MIN_WIDTH)
        );
        // Nearer the compact width: folds.
        assert_eq!(
            dragged(PaneSide::Channels, 240, 300.0, 150.0),
            PaneState::Compact
        );
        // A folded list unfolds once dragged out far enough.
        assert_eq!(
            dragged(PaneSide::Channels, PANE_COMPACT_WIDTH, 100.0, 105.0),
            PaneState::Compact
        );
        assert_eq!(
            dragged(PaneSide::Channels, PANE_COMPACT_WIDTH, 100.0, 200.0),
            PaneState::Width(PANE_MIN_WIDTH)
        );
        // Far outside the window to the left: still just folded, no underflow.
        assert_eq!(
            dragged(PaneSide::Channels, 240, 300.0, -1.0e9),
            PaneState::Compact
        );
    }

    #[test]
    fn arrow_keys_step_and_fold() {
        assert_eq!(
            stepped(PaneState::Width(240), 240, true),
            PaneState::Width(256)
        );
        assert_eq!(
            stepped(PaneState::Width(240), 240, false),
            PaneState::Width(224)
        );
        assert_eq!(
            stepped(PaneState::Width(PANE_MIN_WIDTH), 240, false),
            PaneState::Compact
        );
        assert_eq!(stepped(PaneState::Compact, 300, false), PaneState::Compact);
        assert_eq!(
            stepped(PaneState::Compact, 300, true),
            PaneState::Width(300)
        );
        assert_eq!(
            stepped(PaneState::Width(PANE_MAX_WIDTH), 240, true),
            PaneState::Width(PANE_MAX_WIDTH)
        );
    }

    #[test]
    fn the_stage_chat_drags_like_the_members_list_and_folds_closed() {
        assert_eq!(
            dragged(PaneSide::StageChat, 340, 900.0, 860.0),
            PaneState::Width(380)
        );
        // Dragged nearly shut: closed (folded), not squashed.
        assert_eq!(
            dragged(PaneSide::StageChat, 340, 900.0, 1150.0),
            PaneState::Compact
        );
    }

    #[test]
    fn a_saved_width_out_of_range_is_clamped() {
        assert_eq!(PaneState::Width(5).px(), PANE_MIN_WIDTH);
        assert_eq!(PaneState::Width(5000).px(), PANE_MAX_WIDTH);
        assert_eq!(PaneState::Compact.px(), PANE_COMPACT_WIDTH);
    }
}
