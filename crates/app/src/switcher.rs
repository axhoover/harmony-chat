//! The quick switcher and channel shortcuts (redesign R6).
//!
//! Ctrl+K (⌘K on macOS) opens a search over every channel of every space, the
//! spaces themselves, the people you know, and a few commands. Alt+↑/↓ steps
//! through channels in rail order and Alt+Shift+↑/↓ through the unread ones. Heavy
//! users move around by search more than by pointing (Slack's 2020 redesign notes),
//! and shortcuts cost newcomers nothing (NN/g, "UI accelerators").

use dioxus::prelude::*;

use harmony_core_types::{ChannelId, IdentityId, SpaceId};

use crate::helpers::*;
use crate::profile;
use crate::state::*;

/// What choosing an entry does.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Target {
    Channel(SpaceId, ChannelId),
    Space(SpaceId),
    Person(IdentityId),
    Settings,
    AddSpace,
}

/// One row of the switcher.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Entry {
    pub(crate) target: Target,
    /// What the row reads as, and what the query matches.
    pub(crate) label: String,
    /// A second, muted part: the space a channel is in, "command", ...
    pub(crate) detail: String,
    /// Unread messages (channels only); unread rows rank first.
    pub(crate) unread: u32,
}

impl Entry {
    fn sigil(&self) -> &'static str {
        match self.target {
            Target::Channel(..) => "#",
            Target::Space(_) => "◆",
            Target::Person(_) => "@",
            Target::Settings | Target::AddSpace => "›",
        }
    }
}

/// How well `label` matches `query` (both compared case-insensitively): 3 for a
/// prefix, 2 for the start of a later word, 1 for any substring, `None` for no
/// match. An empty query matches everything at 0. PURE.
pub(crate) fn match_score(query: &str, label: &str) -> Option<u8> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Some(0);
    }
    let l = label.to_lowercase();
    if l.starts_with(&q) {
        return Some(3);
    }
    let word_start = l
        .match_indices(&q)
        .any(|(i, _)| l[..i].ends_with(|c: char| !c.is_alphanumeric()));
    if word_start {
        return Some(2);
    }
    l.contains(&q).then_some(1)
}

/// The entries matching `query`, best first: by match quality, then unread before
/// read, then the order given (rail order). Capped at `limit`. PURE.
pub(crate) fn rank(query: &str, entries: &[Entry], limit: usize) -> Vec<usize> {
    let mut scored: Vec<(u8, bool, usize)> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, e)| match_score(query, &e.label).map(|s| (s, e.unread > 0, i)))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
    scored.into_iter().take(limit).map(|(_, _, i)| i).collect()
}

/// Every listed channel of every space, in rail order, with its unread count.
pub(crate) fn channels_in_order(ui: Ui) -> Vec<(SpaceId, ChannelId, String, u32)> {
    let spaces = ui.spaces.peek().clone();
    let models = ui.models.peek();
    let unread = ui.unread.peek();
    let mut out = Vec::new();
    for space in spaces {
        let Some(model) = models.get(&space) else {
            out.push((
                space,
                ChannelId::GENERAL,
                ChannelId::GENERAL_NAME.to_string(),
                0,
            ));
            continue;
        };
        for channel in model.channels.iter() {
            let n = unread
                .get(&space)
                .and_then(|m| m.get(&channel.id))
                .copied()
                .unwrap_or(0);
            out.push((space.clone(), channel.id, channel.name.clone(), n));
        }
    }
    out
}

/// The index `dir` steps away from `current` in a list of `len` (wrapping), among
/// the indices `eligible` allows; `None` when nothing else is eligible. With no
/// current position, a step forward starts at the first eligible index. PURE.
pub(crate) fn step(
    len: usize,
    current: Option<usize>,
    forward: bool,
    eligible: impl Fn(usize) -> bool,
) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let start = current.unwrap_or(if forward { len - 1 } else { 0 });
    (1..=len)
        .map(|k| {
            if forward {
                (start + k) % len
            } else {
                (start + len - k % len) % len
            }
        })
        .find(|&i| Some(i) != current && eligible(i))
}

/// Alt+↑/↓ (and with Shift, unread only): open the previous or next channel.
pub(crate) fn step_channel(ui: Ui, forward: bool, unread_only: bool) {
    let list = channels_in_order(ui);
    let current = ui.selected.peek().clone().and_then(|space| {
        let channel = channel_in_view_now(ui, &space);
        list.iter()
            .position(|(s, c, _, _)| *s == space && *c == channel)
    });
    let next = step(list.len(), current, forward, |i| {
        !unread_only || list.get(i).is_some_and(|e| e.3 > 0)
    });
    if let Some((space, channel, _, _)) = next.and_then(|i| list.get(i)).cloned() {
        select_channel(ui, space, channel);
    }
}

fn entries(ui: Ui) -> Vec<Entry> {
    let mut out: Vec<Entry> = channels_in_order(ui)
        .into_iter()
        .map(|(space, channel, name, unread)| Entry {
            detail: space.0.clone(),
            target: Target::Channel(space, channel),
            label: name,
            unread,
        })
        .collect();
    for space in ui.spaces.peek().iter() {
        out.push(Entry {
            target: Target::Space(space.clone()),
            label: space.0.clone(),
            detail: "space".to_string(),
            unread: 0,
        });
    }
    let me = ui.session.peek().as_ref().map(|s| s.me.clone());
    let mut people: Vec<(String, IdentityId)> = ui
        .profiles
        .peek()
        .iter()
        .filter(|(id, _)| Some(*id) != me.as_ref())
        .map(|(id, p)| (p.display_name.clone(), id.clone()))
        .collect();
    people.sort();
    for (name, id) in people {
        out.push(Entry {
            detail: profile::short_label(&id),
            target: Target::Person(id),
            label: name,
            unread: 0,
        });
    }
    out.push(Entry {
        target: Target::Settings,
        label: "Open Settings".to_string(),
        detail: "command".to_string(),
        unread: 0,
    });
    out.push(Entry {
        target: Target::AddSpace,
        label: "Create or join a space".to_string(),
        detail: "command".to_string(),
        unread: 0,
    });
    out
}

fn choose(mut ui: Ui, target: Target) {
    ui.switcher.set(false);
    match target {
        Target::Channel(space, channel) => select_channel(ui, space, channel),
        Target::Space(space) => select_space(ui, space),
        Target::Person(id) => open_profile_card(ui, id),
        Target::Settings => ui.show_settings.set(true),
        Target::AddSpace => ui.modal.set(Modal::AddSpace),
    }
}

/// How many rows the switcher lists at most.
const SWITCHER_ROWS: usize = 9;

/// The quick switcher dialog.
#[component]
pub(crate) fn Switcher() -> Element {
    let ui = use_context::<Ui>();
    let mut query = use_signal(String::new);
    let mut active = use_signal(|| 0usize);
    let all = use_hook(|| entries(ui));
    let shown = rank(&query.read(), &all, SWITCHER_ROWS);
    let pick = shown.get(*active.read()).and_then(|i| all.get(*i)).cloned();
    let count = shown.len();
    rsx! {
        div {
            class: "modal-scrim switcher-scrim",
            onclick: move |_| ui.switcher.clone().set(false),
            div {
                class: "switcher",
                role: "dialog",
                aria_label: "Quick switcher",
                onclick: move |e| e.stop_propagation(),
                input {
                    class: "switcher-input",
                    r#type: "text",
                    autofocus: true,
                    placeholder: "Jump to a channel, space or person",
                    aria_label: "Jump to",
                    aria_controls: "switcher-list",
                    value: "{query}",
                    oninput: move |e| {
                        query.set(e.value());
                        active.set(0);
                    },
                    onkeydown: move |e| match e.key() {
                        Key::ArrowDown => {
                            e.prevent_default();
                            if count > 0 {
                                let next = (*active.peek() + 1) % count;
                                active.set(next);
                            }
                        }
                        Key::ArrowUp => {
                            e.prevent_default();
                            if count > 0 {
                                let next = (*active.peek() + count - 1) % count;
                                active.set(next);
                            }
                        }
                        Key::Enter => {
                            if let Some(entry) = pick.clone() {
                                choose(ui, entry.target);
                            }
                        }
                        Key::Escape => ui.switcher.clone().set(false),
                        _ => {}
                    },
                }
                ul { id: "switcher-list", class: "switcher-list", role: "listbox",
                    for (row, index) in shown.iter().enumerate() {
                        if let Some(entry) = all.get(*index).cloned() {
                            li {
                                key: "{row}-{entry.label}-{entry.detail}",
                                role: "option",
                                aria_selected: "{row == *active.read()}",
                                class: if row == *active.read() { "switcher-row active" } else { "switcher-row" },
                                onmouseenter: move |_| active.set(row),
                                onclick: {
                                    let target = entry.target.clone();
                                    move |_| choose(ui, target.clone())
                                },
                                span { class: "switcher-sigil", aria_hidden: "true", "{entry.sigil()}" }
                                span { class: "switcher-label", "{entry.label}" }
                                span { class: "switcher-detail", "{entry.detail}" }
                                if entry.unread > 0 {
                                    span { class: "rail-unread", "{entry.unread}" }
                                }
                            }
                        }
                    }
                    if shown.is_empty() {
                        li { class: "switcher-empty", "Nothing matches “{query}”." }
                    }
                }
                p { class: "switcher-hint",
                    "↑ ↓ to move, Enter to open, Esc to close. Alt+↑ ↓ moves between channels; add Shift for unread ones."
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(label: &str, unread: u32) -> Entry {
        Entry {
            target: Target::Settings,
            label: label.to_string(),
            detail: String::new(),
            unread,
        }
    }

    #[test]
    fn match_prefers_prefix_then_word_start_then_substring() {
        assert_eq!(match_score("gen", "general"), Some(3));
        assert_eq!(match_score("GEN", "general"), Some(3));
        assert_eq!(match_score("trip", "weekend-trip"), Some(2));
        assert_eq!(match_score("end", "weekend-trip"), Some(1));
        assert_eq!(match_score("xyz", "general"), None);
        assert_eq!(match_score("  ", "general"), Some(0));
    }

    #[test]
    fn rank_orders_by_quality_then_unread_then_position() {
        let list = vec![
            entry("weekly", 0),       // 0: prefix
            entry("weekend-trip", 4), // 1: prefix, unread
            entry("the-week", 0),     // 2: word start
            entry("biweekly", 9),     // 3: substring, unread
            entry("music", 0),        // 4: no match
        ];
        assert_eq!(rank("week", &list, 10), vec![1, 0, 2, 3]);
        assert_eq!(rank("week", &list, 2), vec![1, 0]);
        // An empty query lists unread first, then rail order.
        assert_eq!(rank("", &list, 10), vec![1, 3, 0, 2, 4]);
    }

    #[test]
    fn step_wraps_and_skips_ineligible() {
        assert_eq!(step(0, None, true, |_| true), None);
        assert_eq!(step(3, Some(2), true, |_| true), Some(0));
        assert_eq!(step(3, Some(0), false, |_| true), Some(2));
        assert_eq!(step(4, Some(0), true, |i| i == 3), Some(3));
        assert_eq!(step(4, Some(1), true, |i| i == 1), None, "only itself");
        assert_eq!(step(3, None, true, |_| true), Some(0));
        assert_eq!(step(3, None, false, |_| true), Some(2));
    }
}
