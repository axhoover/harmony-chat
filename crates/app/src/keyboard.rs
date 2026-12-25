//! App-wide keyboard navigation (WCAG 2.1.1 Keyboard, 2.4.1 Bypass Blocks, 2.1.4
//! Character Key Shortcuts).
//!
//! One document-level `keydown` listener ([`GLOBAL_KEYS_JS`]) handles two kinds of key:
//!
//! - **DOM-only moves** it performs itself, because they are about focus and nothing
//!   else: F6 / Shift+F6 cycle the regions, arrow keys move between messages in the
//!   message list, single-letter message actions click the focused line's own buttons,
//!   and Escape from the message list returns to the composer.
//! - **App actions** it posts back to Rust by name (see [`Action`]): settings, the
//!   shortcut sheet, the quick switcher, channel and space stepping, Ctrl/Cmd+1 for
//!   Direct messages and Ctrl/Cmd+2..9 for the spaces in rail order, mute, leave call,
//!   zoom.
//!
//! Single-letter keys act ONLY while focus is on a message line, never while typing,
//! so they cannot fire by accident (2.1.4).

use dioxus::prelude::*;
use harmony_core_types::{ChannelId, SpaceId};

use crate::helpers::{channel_in_view_now, end_call, select_channel, select_space, toggle_mute};
use crate::state::Ui;

/// An app action requested from the keyboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Settings,
    BugReport,
    Shortcuts,
    QuickSwitcher,
    ChannelPrev,
    ChannelNext,
    UnreadPrev,
    UnreadNext,
    SpacePrev,
    SpaceNext,
    /// Ctrl/Cmd+1: Direct messages (the Home slot at the top of the rail).
    Home,
    /// Ctrl/Cmd+2..9: the rail's joined space at this 0-based position.
    SpaceAt(usize),
    Mute,
    Deafen,
    LeaveCall,
    ZoomIn,
    ZoomOut,
    ZoomReset,
}

impl Action {
    /// Parse the name the JS listener posts. Unknown names are ignored.
    pub(crate) fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "settings" => Self::Settings,
            "bug" => Self::BugReport,
            "shortcuts" => Self::Shortcuts,
            "switcher" => Self::QuickSwitcher,
            "channel-prev" => Self::ChannelPrev,
            "channel-next" => Self::ChannelNext,
            "unread-prev" => Self::UnreadPrev,
            "unread-next" => Self::UnreadNext,
            "space-prev" => Self::SpacePrev,
            "space-next" => Self::SpaceNext,
            "home" => Self::Home,
            "mute" => Self::Mute,
            "deafen" => Self::Deafen,
            "leave-call" => Self::LeaveCall,
            "zoom-in" => Self::ZoomIn,
            "zoom-out" => Self::ZoomOut,
            "zoom-reset" => Self::ZoomReset,
            other => {
                // "space-1" ..= "space-8", counted from 1 like the keys after Home.
                let n: usize = other.strip_prefix("space-")?.parse().ok()?;
                if !(1..=8).contains(&n) {
                    return None;
                }
                Self::SpaceAt(n - 1)
            }
        })
    }
}

/// The global listener. Installed once; posts action names with `dioxus.send`.
pub(crate) const GLOBAL_KEYS_JS: &str = r#"
(() => {
  if (window.__harmonyKeys) return; window.__harmonyKeys = true;
  const send = (name) => dioxus.send(name);
  const overlayOpen = () => !!document.querySelector('[aria-modal="true"], [role="menu"], #user-menu, #react-picker, #mention-inbox, #quick-switcher, #shortcut-sheet');
  const typing = (el) => el && (el.tagName === 'TEXTAREA' || (el.tagName === 'INPUT' && !['checkbox','radio','range','button'].includes(el.type)) || el.isContentEditable);
  const regions = () => [
    // Both rail layouts: the classic `.rail .rail-item` and the redesign's `.space-rail .space-icon`.
    document.querySelector('.rail .rail-item.selected, .space-rail .space-icon.selected') || document.querySelector('.rail .rail-item, .space-rail .space-icon') || document.querySelector('.rail button, .space-rail button'),
    document.getElementById('message-feed'),
    document.getElementById('composer-input'),
    document.querySelector('.members .member-row') || document.querySelector('.member-row'),
  ].filter(Boolean);
  const lines = () => [...document.querySelectorAll('#message-feed .msg-line')];
  const focusLine = (el) => { if (el) { el.focus(); el.scrollIntoView({ block: 'nearest' }); } };
  window.addEventListener('keydown', (e) => {
    const mod = e.metaKey || e.ctrlKey;
    const t = document.activeElement;
    // --- App actions (work from anywhere) ---
    if (mod && !e.shiftKey && !e.altKey && e.key === ',') { e.preventDefault(); send('settings'); return; }
    if (e.key === 'F2') { e.preventDefault(); send('bug'); return; }
    if (mod && !e.altKey && (e.key === '/' || e.key === '?')) { e.preventDefault(); send('shortcuts'); return; }
    if (mod && !e.shiftKey && !e.altKey && (e.key === 'k' || e.key === 'K')) { e.preventDefault(); send('switcher'); return; }
    if (mod && e.shiftKey && !e.altKey && (e.key === 'm' || e.key === 'M')) { e.preventDefault(); send('mute'); return; }
    if (mod && e.shiftKey && !e.altKey && (e.key === 'd' || e.key === 'D')) { e.preventDefault(); send('deafen'); return; }
    if (mod && e.shiftKey && !e.altKey && (e.key === 'e' || e.key === 'E')) { e.preventDefault(); send('leave-call'); return; }
    if (mod && !e.altKey && (e.key === '=' || e.key === '+')) { e.preventDefault(); send('zoom-in'); return; }
    if (mod && !e.altKey && e.key === '-') { e.preventDefault(); send('zoom-out'); return; }
    if (mod && !e.altKey && e.key === '0') { e.preventDefault(); send('zoom-reset'); return; }
    // Ctrl/Cmd+1 opens Direct messages, 2..9 the spaces in rail order. By physical key
    // (e.code), so it also works where the digits need Shift (AZERTY).
    if (mod && !e.altKey && !overlayOpen()) {
      const digit = /^Digit([1-9])$/.exec(e.code || '');
      if (digit) {
        e.preventDefault();
        const n = Number(digit[1]);
        send(n === 1 ? 'home' : 'space-' + (n - 1)); return;
      }
    }
    if (e.altKey && mod && (e.key === 'ArrowUp' || e.key === 'ArrowDown')) {
      e.preventDefault(); send(e.key === 'ArrowUp' ? 'space-prev' : 'space-next'); return;
    }
    // Alt+Up/Down on a space button reorders it (handled there); elsewhere it steps channels.
    if (e.altKey && !mod && (e.key === 'ArrowUp' || e.key === 'ArrowDown') && !(t && t.classList && (t.classList.contains('rail-item') || t.classList.contains('space-icon')))) {
      e.preventDefault();
      const dir = e.key === 'ArrowUp' ? 'prev' : 'next';
      send((e.shiftKey ? 'unread-' : 'channel-') + dir); return;
    }
    if (overlayOpen()) return;
    // --- Region cycling (2.4.1) ---
    if (e.key === 'F6') {
      const list = regions(); if (!list.length) return;
      e.preventDefault();
      let i = list.findIndex((r) => r === t || r.contains(t) || (t && t.closest && r === t.closest('.rail-item, .space-icon, .member-row')));
      if (i < 0) { const owner = (el) => list.findIndex((r) => r.parentElement && el && r.parentElement.contains(el)); i = owner(t); }
      i = e.shiftKey ? (i <= 0 ? list.length - 1 : i - 1) : (i + 1) % list.length;
      list[i].focus(); return;
    }
    // --- The message list ---
    const feed = document.getElementById('message-feed');
    if (!feed || !t || !feed.contains(t) || typing(t)) return;
    const onLine = t.classList && t.classList.contains('msg-line');
    const all = lines();
    if (['ArrowUp','ArrowDown','Home','End','PageUp','PageDown'].includes(e.key) && (onLine || t === feed)) {
      if (!all.length) return;
      e.preventDefault();
      let i = onLine ? all.indexOf(t) : all.length;
      if (e.key === 'ArrowUp') i = Math.max(0, i - 1);
      else if (e.key === 'ArrowDown') i = Math.min(all.length - 1, onLine ? i + 1 : all.length - 1);
      else if (e.key === 'Home') i = 0;
      else if (e.key === 'End') i = all.length - 1;
      else if (e.key === 'PageUp') i = Math.max(0, i - 10);
      else i = Math.min(all.length - 1, i + 10);
      focusLine(all[i]); return;
    }
    if (onLine && !mod && !e.altKey) {
      const click = (sel) => { const b = t.querySelector(sel); if (b) { e.preventDefault(); b.click(); } };
      if (e.key === 'r' || e.key === 'R') return click('.reply-btn');
      if (e.key === 'e' || e.key === 'E') return click('.edit-btn');
      if (e.key === '+' || e.key === '=') return click('.react-btn');
      if (e.key === 'Delete' || e.key === 'Backspace') return click('.delete-btn');
    }
    // The keyboard right-click opens the message menu, under the line's first words.
    if (onLine && (e.key === 'ContextMenu' || (e.key === 'F10' && e.shiftKey))) {
      e.preventDefault();
      const r = t.getBoundingClientRect();
      t.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: r.left + 56, clientY: r.top + 20 }));
      return;
    }
    if (e.key === 'Escape') {
      const c = document.getElementById('composer-input'); if (c) { e.preventDefault(); c.focus(); }
    }
  });
})()
"#;

/// The item after (or before) `current` in `list`, wrapping around. With no current
/// item, the first (forward) or last (backward). Pure.
pub(crate) fn step<T: PartialEq + Clone>(
    list: &[T],
    current: Option<&T>,
    forward: bool,
) -> Option<T> {
    if list.is_empty() {
        return None;
    }
    let n = list.len();
    let at = current.and_then(|c| list.iter().position(|x| x == c));
    let next = match (at, forward) {
        (None, true) => 0,
        (None, false) => n - 1,
        (Some(i), true) => (i + 1) % n,
        (Some(i), false) => (i + n - 1) % n,
    };
    list.get(next).cloned()
}

/// The next item in `list` after `current` (or before it, backward), wrapping, that
/// satisfies `wanted`; never `current` itself. Pure.
pub(crate) fn step_where<T: PartialEq + Clone>(
    list: &[T],
    current: Option<&T>,
    forward: bool,
    wanted: impl Fn(&T) -> bool,
) -> Option<T> {
    let n = list.len();
    let start = current.and_then(|c| list.iter().position(|x| x == c));
    for k in 1..=n {
        let i = match (start, forward) {
            (Some(s), true) => (s + k) % n,
            (Some(s), false) => (s + n * 2 - k) % n,
            (None, true) => k - 1,
            (None, false) => n - k,
        };
        let item = &list[i];
        if Some(item) != current && wanted(item) {
            return Some(item.clone());
        }
    }
    None
}

/// The zoom factors Ctrl/Cmd +/- step through (WCAG 1.4.4 asks for 200%).
pub(crate) const ZOOM_STEPS: &[f64] = &[0.5, 0.67, 0.75, 0.8, 0.9, 1.0, 1.1, 1.25, 1.5, 1.75, 2.0];

/// The next zoom step up or down from `current`. Pure.
pub(crate) fn zoom_step(current: f64, up: bool) -> f64 {
    if up {
        ZOOM_STEPS
            .iter()
            .copied()
            .find(|z| *z > current + 1e-6)
            .unwrap_or(2.0)
    } else {
        ZOOM_STEPS
            .iter()
            .rev()
            .copied()
            .find(|z| *z < current - 1e-6)
            .unwrap_or(0.5)
    }
}

/// Run one keyboard action.
pub(crate) fn run(ui: Ui, action: Action) {
    let in_session = ui.session.peek().is_some();
    match action {
        Action::Settings => {
            if in_session {
                ui.show_settings.clone().set(true);
            }
        }
        Action::BugReport => crate::open_bug_report(),
        Action::Shortcuts => {
            let mut open = ui.shortcut_sheet;
            let now = *open.peek();
            open.set(!now);
        }
        Action::QuickSwitcher => {
            if in_session {
                let mut open = ui.quick_switcher;
                let now = *open.peek();
                open.set(!now);
            }
        }
        Action::ChannelPrev | Action::ChannelNext => {
            step_channel(ui, action == Action::ChannelNext, false)
        }
        Action::UnreadPrev | Action::UnreadNext => {
            step_channel(ui, action == Action::UnreadNext, true)
        }
        Action::SpacePrev | Action::SpaceNext => {
            // Step along what the rail shows: a private channel listed under its
            // parent is not a stop, and while one is open we step from its parent.
            let family = crate::private_channels::family_now(ui);
            let spaces = crate::nav::rail_spaces(&ui.spaces.peek(), &family);
            let current = ui
                .selected
                .peek()
                .clone()
                .map(|s| family.get(&s).cloned().unwrap_or(s));
            if let Some(space) = step(&spaces, current.as_ref(), action == Action::SpaceNext) {
                crate::a11y::announce(
                    ui,
                    crate::a11y::Announcement::polite(format!(
                        "Space {}",
                        crate::helpers::space_label(ui, &space)
                    )),
                );
                select_space(ui, space);
            }
        }
        Action::Home => {
            if in_session {
                ui.show_settings.clone().set(false);
                ui.selected.clone().set(None);
                crate::a11y::announce(ui, crate::a11y::Announcement::polite("Direct messages"));
            }
        }
        Action::SpaceAt(position) => {
            let family = crate::private_channels::family_now(ui);
            let spaces = crate::nav::rail_spaces(&ui.spaces.peek(), &family);
            if let Some(space) = spaces.get(position).cloned() {
                crate::a11y::announce(
                    ui,
                    crate::a11y::Announcement::polite(format!(
                        "Space {}",
                        crate::helpers::space_label(ui, &space)
                    )),
                );
                select_space(ui, space);
            }
        }
        Action::Mute => {
            let in_call = ui
                .selected
                .peek()
                .as_ref()
                .is_some_and(|s| ui.calls.peek().contains(s))
                || !ui.calls.peek().is_empty();
            if in_call {
                toggle_mute(ui);
                let muted = *ui.muted.peek();
                crate::a11y::announce(
                    ui,
                    crate::a11y::Announcement::polite(if muted {
                        "Microphone muted"
                    } else {
                        "Microphone on"
                    }),
                );
            }
        }
        Action::Deafen => {
            crate::helpers::toggle_deafen(ui);
            let deafened = *ui.deafened.peek();
            crate::a11y::announce(
                ui,
                crate::a11y::Announcement::polite(if deafened { "Deafened" } else { "Undeafened" }),
            );
        }
        Action::LeaveCall => {
            let call: Option<SpaceId> = ui.calls.peek().iter().next().cloned();
            if let Some(space) = call {
                spawn(async move {
                    end_call(ui, &space).await;
                    crate::a11y::announce(ui, crate::a11y::Announcement::polite("Left the call"));
                });
            }
        }
        Action::ZoomIn | Action::ZoomOut | Action::ZoomReset => {
            let mut zoom = ui.zoom;
            let next = match action {
                Action::ZoomIn => zoom_step(*zoom.peek(), true),
                Action::ZoomOut => zoom_step(*zoom.peek(), false),
                _ => 1.0,
            };
            zoom.set(next);
            let window = dioxus::desktop::window();
            if let Err(e) = window.webview.zoom(next) {
                tracing::warn!("zoom failed: {e}");
            }
            let percent = (next * 100.0).round();
            crate::a11y::announce(
                ui,
                crate::a11y::Announcement::polite(format!("Zoom {percent}%")),
            );
        }
    }
}

/// Open the previous / next channel of the selected space (optionally only ones with
/// unread messages), and say which.
fn step_channel(ui: Ui, forward: bool, unread_only: bool) {
    let Some(space) = ui.selected.peek().clone() else {
        return;
    };
    let channels: Vec<(ChannelId, String)> = ui
        .models
        .peek()
        .get(&space)
        .map(|m| m.channels.iter().map(|c| (c.id, c.name.clone())).collect())
        .unwrap_or_default();
    let ids: Vec<ChannelId> = channels.iter().map(|(id, _)| *id).collect();
    let current = channel_in_view_now(ui, &space);
    let unread = ui.unread.peek().get(&space).cloned().unwrap_or_default();
    let target = if unread_only {
        step_where(&ids, Some(&current), forward, |id| {
            unread.get(id).copied().unwrap_or(0) > 0
        })
    } else {
        step(&ids, Some(&current), forward)
    };
    match target {
        Some(id) => {
            let name = channels
                .iter()
                .find(|(c, _)| *c == id)
                .map_or_else(String::new, |(_, n)| n.clone());
            crate::a11y::announce(ui, crate::a11y::Announcement::polite(format!("#{name}")));
            select_channel(ui, space, id);
        }
        None if unread_only => {
            crate::a11y::announce(
                ui,
                crate::a11y::Announcement::polite("No other unread channels"),
            );
        }
        None => {}
    }
}

/// The shortcut list shown by Ctrl/Cmd+/ (and kept in step with [`GLOBAL_KEYS_JS`]).
pub(crate) const SHORTCUTS: &[(&str, &str)] = &[
    (
        "F6 / Shift+F6",
        "Move between spaces, messages, composer and members",
    ),
    ("Ctrl/Cmd+K", "Jump to a space or channel"),
    ("Alt+Up / Alt+Down", "Previous / next channel"),
    ("Alt+Shift+Up / Down", "Previous / next unread channel"),
    ("Ctrl/Cmd+1", "Direct messages"),
    (
        "Ctrl/Cmd+2 to 9",
        "The first, second, ... eighth space in the list",
    ),
    ("Ctrl/Cmd+Alt+Up / Down", "Previous / next space"),
    (
        "Alt+Up / Down on a space",
        "Move that space up or down the list",
    ),
    (
        "Up / Down in messages",
        "Previous / next message (Home, End, Page Up, Page Down too)",
    ),
    ("R, E, +, Delete on a message", "Reply, edit, react, delete"),
    (
        "Shift+F10 or Menu key on a message",
        "All of a message's actions, as on a right-click",
    ),
    ("Shift+F10 or Menu key", "Open a space's or member's menu"),
    (
        "Escape",
        "Close the open menu or dialog; from messages, back to the composer",
    ),
    ("Up in an empty composer", "Edit your last message"),
    (
        "Ctrl/Cmd+Shift+M",
        "Mute or unmute your microphone in a call",
    ),
    ("Ctrl/Cmd+Shift+D", "Deafen or undeafen (no call audio)"),
    ("Ctrl/Cmd+Shift+E", "Leave the call"),
    ("Ctrl/Cmd + / - / 0", "Zoom in, out, reset"),
    ("Ctrl/Cmd+,", "Settings"),
    ("Ctrl/Cmd+/", "This list"),
    ("F2", "Report a bug"),
];

/// The keyboard shortcut sheet (Ctrl/Cmd+/).
#[component]
pub(crate) fn ShortcutSheet() -> Element {
    let ui = use_context::<Ui>();
    let close = move |_| ui.shortcut_sheet.clone().set(false);
    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal shortcut-sheet",
                id: "shortcut-sheet",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": "shortcut-sheet-title",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if crate::a11y::is_escape(&e) {
                        ui.shortcut_sheet.clone().set(false);
                    }
                },
                crate::a11y::FocusScope { id: "shortcut-sheet", kind: crate::a11y::ScopeKind::Dialog }
                h3 { id: "shortcut-sheet-title", "Keyboard shortcuts" }
                table { class: "shortcut-table",
                    thead {
                        tr {
                            th { scope: "col", "Keys" }
                            th { scope: "col", "Action" }
                        }
                    }
                    tbody {
                        for (keys, what) in SHORTCUTS.iter() {
                            tr { key: "{keys}",
                                td { kbd { "{keys}" } }
                                td { "{what}" }
                            }
                        }
                    }
                }
                div { class: "modal-actions",
                    button { class: "btn-ghost", onclick: close, "Close" }
                }
            }
        }
    }
}

/// One quick-switcher entry.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SwitchTarget {
    pub(crate) space: SpaceId,
    pub(crate) channel: ChannelId,
    pub(crate) label: String,
    pub(crate) unread: u32,
}

/// Filter switcher entries by a case-insensitive substring; unread ones first, then
/// in list order. Pure.
pub(crate) fn filter_targets(all: &[SwitchTarget], query: &str, cap: usize) -> Vec<SwitchTarget> {
    let q = query.trim().trim_start_matches('#').to_lowercase();
    let mut hits: Vec<SwitchTarget> = all
        .iter()
        .filter(|t| q.is_empty() || t.label.to_lowercase().contains(&q))
        .cloned()
        .collect();
    hits.sort_by_key(|t| t.unread == 0);
    hits.truncate(cap);
    hits
}

/// The quick switcher (Ctrl/Cmd+K): type to filter every channel of every space,
/// Up/Down to choose, Enter to open.
#[component]
pub(crate) fn QuickSwitcher() -> Element {
    let ui = use_context::<Ui>();
    let mut query = use_signal(String::new);
    let mut selected = use_signal(|| 0usize);
    let all: Vec<SwitchTarget> = {
        let models = ui.models.read();
        let unread = ui.unread.read();
        ui.spaces
            .read()
            .iter()
            .flat_map(|space| {
                let per = unread.get(space).cloned().unwrap_or_default();
                models
                    .get(space)
                    .map(|m| {
                        m.channels
                            .iter()
                            .map(|c| SwitchTarget {
                                space: space.clone(),
                                channel: c.id,
                                label: format!(
                                    "#{} in {}",
                                    c.name,
                                    crate::helpers::space_label(ui, space)
                                ),
                                unread: per.get(&c.id).copied().unwrap_or(0),
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            })
            .collect()
    };
    let hits = filter_targets(&all, &query.read(), 12);
    let count = hits.len();
    let chosen = (*selected.read()).min(count.saturating_sub(1));
    let open_hits = hits.clone();
    let close = move |_| ui.quick_switcher.clone().set(false);
    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal quick-switcher",
                id: "quick-switcher",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": "quick-switcher-title",
                onclick: move |e| e.stop_propagation(),
                crate::a11y::FocusScope { id: "quick-switcher", kind: crate::a11y::ScopeKind::Dialog }
                h3 { id: "quick-switcher-title", "Jump to a channel" }
                input {
                    r#type: "text",
                    "aria-label": "Channel or space name",
                    placeholder: "Type a channel or space name",
                    autofocus: true,
                    autocomplete: "off",
                    spellcheck: false,
                    "aria-autocomplete": "list",
                    "aria-controls": "quick-switcher-list",
                    "aria-activedescendant": if count > 0 { format!("qs-{chosen}") } else { String::new() },
                    value: "{query}",
                    oninput: move |e| {
                        query.set(e.value());
                        selected.set(0);
                    },
                    onkeydown: move |e| match e.key() {
                        Key::ArrowDown => {
                            e.prevent_default();
                            if count > 0 {
                                selected.set((chosen + 1) % count);
                            }
                        }
                        Key::ArrowUp => {
                            e.prevent_default();
                            if count > 0 {
                                selected.set((chosen + count - 1) % count);
                            }
                        }
                        Key::Enter => {
                            if let Some(t) = open_hits.get(chosen) {
                                ui.quick_switcher.clone().set(false);
                                select_channel(ui, t.space.clone(), t.channel);
                                crate::a11y::focus_id(crate::COMPOSER_INPUT_ID);
                            }
                        }
                        Key::Escape => ui.quick_switcher.clone().set(false),
                        _ => {}
                    },
                }
                ul { class: "quick-switcher-list", id: "quick-switcher-list", role: "listbox", "aria-label": "Channels",
                    for (i, t) in hits.iter().enumerate() {
                        {
                            let target = t.clone();
                            rsx! {
                                li {
                                    key: "{t.space.to_hex()}-{t.label}",
                                    id: "qs-{i}",
                                    role: "option",
                                    "aria-selected": if i == chosen { "true" } else { "false" },
                                    class: if i == chosen { "quick-switcher-item active" } else { "quick-switcher-item" },
                                    onmousedown: move |e| {
                                        e.prevent_default();
                                        ui.quick_switcher.clone().set(false);
                                        select_channel(ui, target.space.clone(), target.channel);
                                        crate::a11y::focus_id(crate::COMPOSER_INPUT_ID);
                                    },
                                    span { "{t.label}" }
                                    if t.unread > 0 {
                                        span { class: "rail-unread", "{t.unread}" }
                                        span { class: "sr-only", ", {t.unread} unread" }
                                    }
                                }
                            }
                        }
                    }
                }
                if count == 0 {
                    p { class: "settings-hint", role: "status", "No channel matches." }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_wraps_both_ways_and_starts_at_an_end() {
        let v = [1, 2, 3];
        assert_eq!(step(&v, Some(&3), true), Some(1));
        assert_eq!(step(&v, Some(&1), false), Some(3));
        assert_eq!(step(&v, Some(&2), true), Some(3));
        assert_eq!(step(&v, None, true), Some(1));
        assert_eq!(step(&v, None, false), Some(3));
        assert_eq!(step::<i32>(&[], None, true), None);
    }

    #[test]
    fn step_where_skips_unwanted_and_never_returns_current() {
        let v = [1, 2, 3, 4];
        assert_eq!(step_where(&v, Some(&1), true, |x| x % 2 == 1), Some(3));
        assert_eq!(step_where(&v, Some(&3), true, |x| x % 2 == 1), Some(1));
        assert_eq!(step_where(&v, Some(&3), false, |x| x % 2 == 1), Some(1));
        assert_eq!(step_where(&v, Some(&1), true, |x| *x == 1), None);
        assert_eq!(step_where(&v, None, false, |x| *x < 3), Some(2));
    }

    #[test]
    fn zoom_steps_reach_200_percent_and_clamp() {
        assert_eq!(zoom_step(1.0, true), 1.1);
        assert_eq!(zoom_step(1.0, false), 0.9);
        assert_eq!(zoom_step(2.0, true), 2.0);
        assert_eq!(zoom_step(0.5, false), 0.5);
        let mut z = 1.0;
        for _ in 0..20 {
            z = zoom_step(z, true);
        }
        assert_eq!(z, 2.0);
    }

    #[test]
    fn every_action_name_parses_and_is_sent_by_the_listener() {
        let fixed = [
            "settings",
            "bug",
            "shortcuts",
            "switcher",
            "space-prev",
            "space-next",
            "home",
            "mute",
            "deafen",
            "leave-call",
            "zoom-in",
            "zoom-out",
            "zoom-reset",
        ];
        for name in fixed {
            assert!(Action::parse(name).is_some(), "{name}");
            assert!(
                GLOBAL_KEYS_JS.contains(&format!("'{name}'")),
                "{name} is sent"
            );
        }
        // Channel stepping is sent as a prefix + direction.
        for name in ["channel-prev", "channel-next", "unread-prev", "unread-next"] {
            assert!(Action::parse(name).is_some(), "{name}");
        }
        assert!(GLOBAL_KEYS_JS.contains("'unread-' : 'channel-'"));
        assert_eq!(Action::parse("nope"), None);
        // Ctrl/Cmd+2..9 are sent as "space-1" ..= "space-8".
        assert!(GLOBAL_KEYS_JS.contains("'space-' + (n - 1)"));
        assert_eq!(Action::parse("space-1"), Some(Action::SpaceAt(0)));
        assert_eq!(Action::parse("space-8"), Some(Action::SpaceAt(7)));
        for bad in ["space-0", "space-9", "space-", "space-x", "space--1"] {
            assert_eq!(Action::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn switcher_filters_case_insensitively_and_puts_unread_first() {
        let t = |label: &str, unread| SwitchTarget {
            space: SpaceId::from_label("s"),
            channel: ChannelId::GENERAL,
            label: label.into(),
            unread,
        };
        let all = vec![
            t("#general in team", 0),
            t("#design in team", 2),
            t("#dev in home", 0),
        ];
        let hits = filter_targets(&all, "#DE", 10);
        assert_eq!(
            hits.iter().map(|h| h.label.as_str()).collect::<Vec<_>>(),
            ["#design in team", "#dev in home"]
        );
        let hits = filter_targets(&all, "", 2);
        assert_eq!(hits[0].label, "#design in team");
        assert_eq!(hits.len(), 2);
    }
}
