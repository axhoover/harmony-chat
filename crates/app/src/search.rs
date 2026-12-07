//! Message search (redesign R14, first step). It searches what the app holds in
//! memory (`Ui.messages`): since lazy history that is the newest
//! `HISTORY_PAGE_LINES` of each channel plus any older pages opened, not the
//! whole log. No store index and no schema change. It matches the CURRENT text of a
//! post (after its author's edits), skips deleted posts and posts in deleted
//! channels, and is case-insensitive. Searching the full
//! history needs a store-side query or full-text index (future work).

use std::collections::HashMap;

use dioxus::prelude::*;
use harmony_core_types::{ChannelId, IdentityId, Message, MessageId, SpaceId};
use harmony_model::SpaceModel;

use crate::helpers::*;
use crate::profile;
use crate::state::Ui;

/// The most results listed.
const MAX_HITS: usize = 50;
/// Characters of context kept before and after a match.
const BEFORE_CHARS: usize = 30;
const AFTER_CHARS: usize = 90;

/// One matching post.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Hit {
    pub(crate) space: SpaceId,
    pub(crate) channel: ChannelId,
    pub(crate) id: MessageId,
    pub(crate) author: IdentityId,
    pub(crate) wall_ms: u64,
    logical: u64,
    /// The snippet around the first match, split so the match can be highlighted.
    pub(crate) before: String,
    pub(crate) matched: String,
    pub(crate) after: String,
}

/// The byte range of the first case-insensitive match of `needle` in `hay`.
/// Compares char by char (each side lowercased), so byte offsets always fall on
/// `hay`'s own char boundaries, whatever the case mapping does to lengths.
pub(crate) fn find_ci(hay: &str, needle: &str) -> Option<(usize, usize)> {
    let needle: Vec<char> = needle.chars().flat_map(char::to_lowercase).collect();
    if needle.is_empty() {
        return None;
    }
    for (start, _) in hay.char_indices() {
        let mut want = needle.iter();
        let mut end = start;
        let mut next = want.next();
        for (offset, c) in hay[start..].char_indices() {
            let Some(_) = next else { break };
            let mut matched = true;
            for lower in c.to_lowercase() {
                match next {
                    Some(w) if *w == lower => next = want.next(),
                    _ => {
                        matched = false;
                        break;
                    }
                }
            }
            if !matched {
                break;
            }
            end = start + offset + c.len_utf8();
        }
        if next.is_none() {
            return Some((start, end));
        }
    }
    None
}

/// Cut `text` around the byte range `start..end` into (before, match, after), with
/// at most [`BEFORE_CHARS`] / [`AFTER_CHARS`] of context and an ellipsis where cut.
/// Newlines become spaces so a snippet stays on one line.
fn snippet(text: &str, start: usize, end: usize) -> (String, String, String) {
    let flat = |s: &str| s.replace(['\n', '\r'], " ");
    let head = &text[..start];
    let tail = &text[end..];
    let head_chars = head.chars().count();
    let before: String = if head_chars > BEFORE_CHARS {
        let skip = head_chars - BEFORE_CHARS;
        format!("…{}", head.chars().skip(skip).collect::<String>())
    } else {
        head.to_string()
    };
    let after: String = if tail.chars().count() > AFTER_CHARS {
        format!("{}…", tail.chars().take(AFTER_CHARS).collect::<String>())
    } else {
        tail.to_string()
    };
    (flat(&before), flat(&text[start..end]), flat(&after))
}

/// Every post matching `query`, newest first, at most [`MAX_HITS`]. `scope` limits
/// the search to one space. A blank query finds nothing.
pub(crate) fn search(
    messages: &HashMap<SpaceId, Vec<Message>>,
    models: &HashMap<SpaceId, SpaceModel>,
    query: &str,
    scope: Option<&SpaceId>,
) -> Vec<Hit> {
    let query = query.trim();
    if query.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for (space, list) in messages {
        if scope.is_some_and(|s| s != space) {
            continue;
        }
        let Some(model) = models.get(space) else {
            continue;
        };
        for m in list {
            let Some(channel) = post_channel(m) else {
                continue;
            };
            if !model.channels.contains(&channel) || model.revisions.is_deleted(&m.id) {
                continue;
            }
            let Some((text, _)) = model.revisions.current_text(m) else {
                continue;
            };
            let Some((start, end)) = find_ci(text, query) else {
                continue;
            };
            let (before, matched, after) = snippet(text, start, end);
            hits.push(Hit {
                space: space.clone(),
                channel,
                id: m.id.clone(),
                author: m.author.clone(),
                wall_ms: m.time.wall_clock_ms,
                logical: m.time.logical,
                before,
                matched,
                after,
            });
        }
    }
    hits.sort_by(|a, b| b.logical.cmp(&a.logical).then_with(|| b.id.0.cmp(&a.id.0)));
    hits.truncate(MAX_HITS);
    hits
}

/// The search panel, opened from the top bar.
#[component]
pub(crate) fn SearchPanel() -> Element {
    let ui = use_context::<Ui>();
    let mut query = use_signal(String::new);
    let mut all_spaces = use_signal(|| false);
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    let selected = ui.selected.read().clone();
    let scope = if *all_spaces.read() {
        None
    } else {
        selected.clone()
    };
    let hits = {
        let messages = ui.messages.read();
        let models = ui.models.read();
        search(&messages, &models, &query.read(), scope.as_ref())
    };
    let settings = ui.settings.read().clone();
    let my_name = crate::local_display_name(&settings, &session.username);
    let profiles = ui.profiles.read().clone();
    let me = session.me.clone();
    let name_of = move |id: &IdentityId| -> String {
        if id == &me {
            my_name.clone()
        } else if let Some(p) = profiles.get(id) {
            p.display_name.clone()
        } else {
            profile::short_label(id)
        }
    };
    let models = ui.models.read();
    let channel_name = |space: &SpaceId, channel: &ChannelId| -> String {
        models
            .get(space)
            .and_then(|m| m.channels.get(channel))
            .map_or_else(|| ChannelId::GENERAL_NAME.to_string(), |c| c.name.clone())
    };
    let close = move |_| ui.search.clone().set(false);
    let has_query = !query.read().trim().is_empty();
    let scope_label = match &selected {
        Some(space) => format!("In {}", space.0),
        None => "This space".to_string(),
    };

    rsx! {
        div { class: "context-menu-scrim", onclick: close,
            div {
                id: "search-panel",
                class: "mention-inbox search-panel",
                role: "dialog",
                aria_label: "Search messages",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if e.key() == Key::Escape {
                        ui.search.clone().set(false);
                    }
                },
                div { class: "search-head",
                    input {
                        class: "search-input",
                        r#type: "search",
                        autofocus: true,
                        placeholder: "Search messages",
                        aria_label: "Search messages",
                        value: "{query}",
                        oninput: move |e| query.set(e.value()),
                    }
                    div { class: "inbox-tabs", role: "radiogroup", aria_label: "Where to search",
                        button {
                            class: if !*all_spaces.read() { "inbox-tab active" } else { "inbox-tab" },
                            role: "radio",
                            aria_checked: "{!*all_spaces.read()}",
                            disabled: selected.is_none(),
                            onclick: move |_| all_spaces.set(false),
                            "{scope_label}"
                        }
                        button {
                            class: if *all_spaces.read() || selected.is_none() { "inbox-tab active" } else { "inbox-tab" },
                            role: "radio",
                            aria_checked: "{*all_spaces.read() || selected.is_none()}",
                            onclick: move |_| all_spaces.set(true),
                            "All spaces"
                        }
                    }
                }
                div { class: "mention-inbox-list", role: "list",
                    if has_query && hits.is_empty() {
                        div { class: "mention-inbox-empty", "No messages match “{query}”." }
                    }
                    if !has_query {
                        div { class: "mention-inbox-empty",
                            "Searches the recent messages loaded on this device (the newest few hundred per channel, plus any older ones you have opened), including edits. Nothing is sent anywhere."
                        }
                    }
                    for hit in hits.iter() {
                        {
                            let space = hit.space.clone();
                            let channel = hit.channel;
                            let id = hit.id.clone();
                            let place = channel_name(&hit.space, &hit.channel);
                            let when = crate::fmt_day_time(hit.wall_ms);
                            rsx! {
                                button {
                                    key: "{hit.id.0:?}",
                                    class: "mention-row search-hit",
                                    role: "listitem",
                                    onclick: move |_| {
                                        ui.search.clone().set(false);
                                        crate::open_message(ui, space.clone(), channel, id.clone());
                                    },
                                    div { class: "mention-row-meta",
                                        span { class: "mention-row-channel", "{hit.space.0} · # {place}" }
                                        span { class: "mention-row-author", "{name_of(&hit.author)}" }
                                        span { class: "search-hit-time", "{when}" }
                                    }
                                    div { class: "mention-row-snippet",
                                        "{hit.before}"
                                        mark { "{hit.matched}" }
                                        "{hit.after}"
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_core_types::{Content, Post, SendTime};

    fn post(logical: u64, id: u8, text: &str) -> Message {
        Message {
            id: MessageId([id; 32]),
            author: IdentityId([2; 32]),
            space: SpaceId("s".into()),
            time: SendTime {
                logical,
                wall_clock_ms: logical * 1_000,
            },
            lifetime_ms: None,
            content: Content::Post(Post::text(text)),
        }
    }

    #[test]
    fn find_is_case_insensitive_and_unicode_safe() {
        assert_eq!(find_ci("Hello World", "world"), Some((6, 11)));
        assert_eq!(find_ci("ÉCOLE", "école"), Some((0, 6)));
        assert_eq!(find_ci("straße", "SSE"), None);
        assert_eq!(find_ci("abc", ""), None);
        assert_eq!(find_ci("ab", "abc"), None);
        // A match after a multi-byte char starts on a char boundary.
        let hay = "ü und";
        let (s, e) = find_ci(hay, "UND").unwrap_or((0, 0));
        assert_eq!(&hay[s..e], "und");
    }

    #[test]
    fn snippet_trims_context_and_flattens_lines() {
        let text = format!("{}needle\nrest", "x".repeat(50));
        let (s, e) = find_ci(&text, "needle").unwrap_or((0, 0));
        let (before, matched, after) = snippet(&text, s, e);
        assert!(before.starts_with('…'));
        assert_eq!(before.chars().count(), BEFORE_CHARS + 1);
        assert_eq!(matched, "needle");
        assert_eq!(after, " rest");
    }

    #[test]
    fn search_finds_current_text_newest_first_and_respects_scope() {
        let list = vec![
            post(1, 1, "pizza tonight?"),
            post(2, 2, "no thanks"),
            post(3, 3, "PIZZA is great"),
        ];
        let mut messages = HashMap::new();
        let mut models = HashMap::new();
        models.insert(SpaceId("s".into()), SpaceModel::build(&list));
        messages.insert(SpaceId("s".into()), list);
        let hits = search(&messages, &models, " pizza ", None);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].id, MessageId([3; 32]));
        assert_eq!(hits[0].matched, "PIZZA");
        assert!(search(&messages, &models, "pizza", Some(&SpaceId("other".into()))).is_empty());
        assert!(search(&messages, &models, "   ", None).is_empty());
    }
}
