//! The inbox (redesign R9): one panel behind the top bar's `@` button with two tabs,
//! **Unread** (every channel with something new, newest first, with a short preview
//! and a Mark read button) and **Mentions** (the @-mentions list from #89).
//! [`collect_unread`] takes an `include` filter; the panel passes the space's
//! notification level (`Settings::notify_level_for`), so a muted space is left out
//! and an `@mentions` space lists only channels that mention us.
//!
//! The collection rules are pure functions over the loaded messages and the
//! engine's badge counts, tested below; the component only renders them.

use std::collections::HashMap;

use dioxus::prelude::*;
use harmony_core_types::{ChannelId, IdentityId, Message, SpaceId};

use crate::helpers::*;
use crate::icons::{Icon, IconName};
use crate::profile;
use crate::state::*;

/// How many of a channel's newest unread lines the Unread tab previews.
const PREVIEW_LINES: usize = 3;

/// One channel with unread lines, for the Unread tab.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct UnreadEntry {
    pub(crate) space: SpaceId,
    pub(crate) channel: ChannelId,
    /// Unread lines by others (the rail's count).
    pub(crate) count: u32,
    /// Unread @-mentions of us among them.
    pub(crate) mentions: u32,
    /// The logical clock of the newest unread line, for ordering.
    pub(crate) newest: u64,
    /// Up to [`PREVIEW_LINES`] newest unread lines, oldest first: author and snippet.
    pub(crate) preview: Vec<(IdentityId, String)>,
}

/// Every channel with unread lines by others, as the Unread tab lists them.
///
/// WHICH channels are unread, and how many lines and mentions, come from the
/// badges (`unread`, `mentions`): the engine counts those from its read mark
/// (rule R17), so a channel read on another of the person's devices, or a late
/// post with a low Lamport time, is listed exactly when its badge says so (Alex
/// 2026-12-29: the Inbox kept its own per-device watermark and disagreed). The
/// loaded `messages` only give the preview: the newest lines by others in the
/// channel, as many as it has unread, up to [`PREVIEW_LINES`].
///
/// `include(space, mentions)` decides whether a channel with that many unread
/// mentions of us is listed (a muted space returns false). `listed` says whether a
/// channel still exists (a deleted channel's lines are never shown). Channels that
/// mention us come first, then by newest previewed line, then by space and channel
/// for a stable order.
pub(crate) fn collect_unread(
    messages: &HashMap<SpaceId, Vec<Message>>,
    unread: &HashMap<SpaceId, HashMap<ChannelId, u32>>,
    mentions: &HashMap<SpaceId, HashMap<ChannelId, u32>>,
    me: &IdentityId,
    include: impl Fn(&SpaceId, u32) -> bool,
    listed: impl Fn(&SpaceId, &ChannelId) -> bool,
    snippet_of: impl Fn(&Message) -> String,
) -> Vec<UnreadEntry> {
    let badge = |map: &HashMap<SpaceId, HashMap<ChannelId, u32>>, s: &SpaceId, c: &ChannelId| {
        map.get(s).and_then(|m| m.get(c)).copied().unwrap_or(0)
    };
    // Every channel with a badge: unread lines, or (thread replies) only mentions.
    let mut channels: Vec<(SpaceId, ChannelId)> = unread
        .iter()
        .chain(mentions.iter())
        .flat_map(|(s, per)| {
            per.iter()
                .filter(|(_, n)| **n > 0)
                .map(move |(c, _)| (s.clone(), *c))
        })
        .collect();
    channels.sort_by_key(|(space, channel)| (space.0, channel.0));
    channels.dedup();
    let mut out: Vec<UnreadEntry> = Vec::new();
    for (space, channel) in channels {
        let count = badge(unread, &space, &channel);
        let mention_count = badge(mentions, &space, &channel);
        if !listed(&space, &channel) || !include(&space, mention_count) {
            continue;
        }
        let mut lines: Vec<&Message> = messages
            .get(&space)
            .map(|list| {
                list.iter()
                    .filter(|m| &m.author != me && post_channel(m) == Some(channel))
                    .collect()
            })
            .unwrap_or_default();
        lines.sort_by(|a, b| {
            a.time
                .logical
                .cmp(&b.time.logical)
                .then_with(|| a.id.0.cmp(&b.id.0))
        });
        let shown = (count.max(mention_count) as usize).min(PREVIEW_LINES);
        let skip = lines.len().saturating_sub(shown);
        let preview_lines = &lines[skip..];
        out.push(UnreadEntry {
            space: space.clone(),
            channel,
            count,
            mentions: mention_count,
            newest: preview_lines
                .iter()
                .map(|m| m.time.logical)
                .max()
                .unwrap_or(0),
            preview: preview_lines
                .iter()
                .map(|m| (m.author.clone(), snippet_of(m)))
                .collect(),
        });
    }
    out.sort_by(|a, b| {
        (b.mentions > 0)
            .cmp(&(a.mentions > 0))
            .then_with(|| b.newest.cmp(&a.newest))
            .then_with(|| a.space.0.cmp(&b.space.0))
            .then_with(|| a.channel.0.cmp(&b.channel.0))
    });
    out
}

/// Mark one channel read without opening it: clear its badges and advance its
/// watermark to the newest line loaded for it.
pub(crate) fn mark_channel_read(mut ui: Ui, space: &SpaceId, channel: ChannelId) {
    for mut map in [ui.unread, ui.mentions] {
        let mut map = map.write();
        if let Some(per_channel) = map.get_mut(space) {
            per_channel.remove(&channel);
            if per_channel.is_empty() {
                map.remove(space);
            }
        }
    }
    let high = ui
        .messages
        .peek()
        .get(space)
        .map(|msgs| {
            msgs.iter()
                .filter(|m| post_channel(m) == Some(channel))
                .map(|m| m.time.logical)
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    if high > 0 {
        mark_read(ui, space, &channel, high);
    }
    // Keep the "new" divider of a channel that is not in view from pointing at
    // lines that are now read.
    if ui
        .new_since
        .peek()
        .as_ref()
        .is_some_and(|(s, c, _)| s == space && *c == channel)
    {
        ui.new_since.set(None);
    }
}

/// Which inbox tab is open.
#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Unread,
    Mentions,
}

/// The inbox panel.
#[component]
pub(crate) fn Inbox() -> Element {
    let ui = use_context::<Ui>();
    // Focus moves in, arrows move between rows, focus returns to the bell on close.
    crate::a11y::use_focus_scope("mention-inbox", crate::a11y::ScopeKind::Menu);
    let mut tab = use_signal(|| Tab::Unread);
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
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
    // Direct conversations show as the person, not as a "#general" of a space.
    let directs = ui.directs.read().clone();
    let requests = crate::direct::waiting_requests(&directs);
    let place = |space: &SpaceId, channel: &ChannelId| -> Place {
        match directs.get(space) {
            Some(d) => Place::Direct(crate::direct::title(ui, d)),
            None => Place::Channel {
                name: channel_name_of(ui, space, channel),
                space: crate::space_label(ui, space),
            },
        }
    };
    let messages = ui.messages.read();
    let models = ui.models.read();
    let unread = collect_unread(
        &messages,
        &ui.unread.read(),
        &ui.mentions.read(),
        &session.me,
        // A space's notify level (Settings → Notifications) filters the Unread tab
        // the way it filters the rail: `@mentions` lists only channels that mention
        // us, a muted space is left out.
        |space, mentions| {
            settings
                .notify_level_for(&space.to_hex())
                .notifies(mentions > 0)
        },
        |space, channel| {
            models
                .get(space)
                .is_none_or(|m| m.channels.contains(channel))
        },
        |m| crate::content_snippet(&m.content),
    );
    let mentions: Vec<MentionEntry> = collect_mentions(
        &messages,
        &ui.mentions.read(),
        &session.me,
        MENTION_INBOX_CAP,
        crate::content_snippet,
    );
    let current = *tab.read();
    let unread_tab_class = if current == Tab::Unread {
        "inbox-tab active"
    } else {
        "inbox-tab"
    };
    let mention_tab_class = if current == Tab::Mentions {
        "inbox-tab active"
    } else {
        "inbox-tab"
    };
    let unread_mentions = mentions.iter().filter(|e| e.unread).count();
    let all_read: Vec<(SpaceId, ChannelId)> = unread
        .iter()
        .map(|e| (e.space.clone(), e.channel))
        .collect();

    rsx! {
        div {
            class: "context-menu-scrim",
            onclick: move |_| ui.mention_inbox.clone().set(false),
            div {
                id: "mention-inbox",
                class: "mention-inbox inbox",
                role: "dialog",
                aria_label: "Inbox",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if e.key() == Key::Escape {
                        ui.mention_inbox.clone().set(false);
                    }
                },
                div { class: "inbox-head",
                    div { class: "inbox-tabs", role: "tablist",
                        button {
                            class: "{unread_tab_class}",
                            role: "tab",
                            aria_selected: "{current == Tab::Unread}",
                            onclick: move |_| tab.set(Tab::Unread),
                            "Unread"
                            if !unread.is_empty() || !requests.is_empty() {
                                span { class: "inbox-tab-count", "{unread.len() + requests.len()}" }
                            }
                        }
                        button {
                            class: "{mention_tab_class}",
                            role: "tab",
                            aria_selected: "{current == Tab::Mentions}",
                            onclick: move |_| tab.set(Tab::Mentions),
                            "Mentions"
                            if unread_mentions > 0 {
                                span { class: "inbox-tab-count", "{unread_mentions}" }
                            }
                        }
                    }
                    if current == Tab::Unread && !unread.is_empty() {
                        button {
                            class: "btn-ghost inbox-mark-all",
                            onclick: move |_| {
                                for (space, channel) in all_read.iter() {
                                    mark_channel_read(ui, space, *channel);
                                }
                            },
                            "Mark all read"
                        }
                    }
                }
                if current == Tab::Unread {
                    if unread.is_empty() && requests.is_empty() {
                        div { class: "mention-inbox-empty", "You're all caught up." }
                    }
                    // Message requests wait for an answer: first, like the iPhone
                    // design's "Needs you" group.
                    if !requests.is_empty() {
                        div { class: "mention-inbox-list inbox-requests", role: "group", aria_label: "Needs you",
                            for request in requests.iter() {
                                {
                                    let who = crate::direct::title(ui, request);
                                    let via = match &request.status {
                                        harmony_runner::DirectStatus::RequestReceived { via, .. } => {
                                            crate::space_label(ui, via)
                                        }
                                        _ => String::new(),
                                    };
                                    let first = match &request.status {
                                        harmony_runner::DirectStatus::RequestReceived { preview, .. } => preview
                                            .iter()
                                            .map(crate::direct::preview_text)
                                            .find(|t| !t.is_empty())
                                            .unwrap_or_default(),
                                        _ => String::new(),
                                    };
                                    let open = request.conversation.clone();
                                    rsx! {
                                        div { key: "{request.conversation.to_hex()}", class: "inbox-unread",
                                            div { class: "inbox-unread-head",
                                                button {
                                                    class: "inbox-unread-open",
                                                    title: "Open the request from {who}",
                                                    onclick: move |_| {
                                                        ui.mention_inbox.clone().set(false);
                                                        select_space(ui, open.clone());
                                                    },
                                                    Icon { name: IconName::MessageSquare, size: 14 }
                                                    span { class: "inbox-unread-where", "{who}" }
                                                    span { class: "inbox-unread-space", "wants to message you" }
                                                    if !via.is_empty() {
                                                        span { class: "inbox-unread-count", "in {via}" }
                                                    }
                                                }
                                            }
                                            if !first.is_empty() {
                                                ul { class: "inbox-unread-preview",
                                                    li { span { class: "inbox-unread-snippet", "{first}" } }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "mention-inbox-list",
                        for entry in unread.iter() {
                            {
                                let open_space = entry.space.clone();
                                let open_channel = entry.channel;
                                let read_space = entry.space.clone();
                                let read_channel = entry.channel;
                                let here = place(&entry.space, &entry.channel);
                                let count_label = if entry.count == 1 {
                                    "1 new".to_string()
                                } else {
                                    format!("{} new", entry.count)
                                };
                                rsx! {
                                    div {
                                        key: "{entry.space.to_hex()}-{entry.channel.0:?}",
                                        class: "inbox-unread",
                                        div { class: "inbox-unread-head",
                                            button {
                                                class: "inbox-unread-open",
                                                title: "Open {here.title()}",
                                                onclick: move |_| {
                                                    ui.mention_inbox.clone().set(false);
                                                    select_channel(ui, open_space.clone(), open_channel);
                                                },
                                                match &here {
                                                    Place::Direct(who) => rsx! {
                                                        Icon { name: IconName::MessageSquare, size: 14 }
                                                        span { class: "inbox-unread-where", "{who}" }
                                                    },
                                                    Place::Channel { name, space } => rsx! {
                                                        span { class: "inbox-unread-where", "# {name}" }
                                                        span { class: "inbox-unread-space", "{space}" }
                                                    },
                                                }
                                                span { class: "inbox-unread-count", "{count_label}" }
                                                if entry.mentions > 0 {
                                                    span { class: "rail-mention", "@{entry.mentions}" }
                                                }
                                            }
                                            button {
                                                class: "btn-ghost inbox-unread-read",
                                                aria_label: "Mark {here.title()} read",
                                                onclick: move |_| mark_channel_read(ui, &read_space, read_channel),
                                                "Mark read"
                                            }
                                        }
                                        ul { class: "inbox-unread-preview",
                                            for (i, (author, snippet)) in entry.preview.iter().enumerate() {
                                                li { key: "{i}",
                                                    span { class: "inbox-unread-author", "{name_of(author)}" }
                                                    span { class: "inbox-unread-snippet", "{snippet}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    if mentions.is_empty() {
                        div { class: "mention-inbox-empty", "No mentions yet." }
                    }
                    div { class: "mention-inbox-list",
                        for entry in mentions.iter() {
                            {
                                let jump_space = entry.space.clone();
                                let jump_channel = entry.channel;
                                let jump_id = entry.message_id.clone();
                                let here = place(&entry.space, &entry.channel);
                                let row_class = if entry.unread {
                                    "mention-row unread"
                                } else {
                                    "mention-row"
                                };
                                rsx! {
                                    button {
                                        key: "{entry.message_id.0:?}",
                                        class: "{row_class}",
                                        title: "Jump to message",
                                        onclick: move |_| {
                                            // Close, then open the channel scrolled to it.
                                            ui.mention_inbox.clone().set(false);
                                            crate::open_message(ui, jump_space.clone(), jump_channel, jump_id.clone());
                                        },
                                        div { class: "mention-row-meta",
                                            span { class: "mention-row-channel", "{here.short()}" }
                                            span { class: "mention-row-author", "{name_of(&entry.author)}" }
                                            if entry.unread {
                                                span { class: "mention-row-dot", title: "Unread" }
                                            }
                                        }
                                        div { class: "mention-row-snippet", "{entry.snippet}" }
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

/// Where an inbox row points: a channel of a space, or a direct conversation.
#[derive(Clone, Debug, PartialEq)]
enum Place {
    Channel {
        name: String,
        space: String,
    },
    /// The person (or "Note to self").
    Direct(String),
}

impl Place {
    /// For "Open …" and "Mark … read".
    fn title(&self) -> String {
        match self {
            Place::Channel { name, space } => format!("#{name} in {space}"),
            Place::Direct(who) => format!("your conversation with {who}"),
        }
    }

    /// The mention row's one-line place.
    fn short(&self) -> String {
        match self {
            Place::Channel { name, space } => format!("{space} · # {name}"),
            Place::Direct(who) => format!("Direct message · {who}"),
        }
    }
}

/// A channel's name as the inbox shows it.
fn channel_name_of(ui: Ui, space: &SpaceId, channel: &ChannelId) -> String {
    ui.models
        .peek()
        .get(space)
        .and_then(|m| m.channels.get(channel))
        .map_or_else(|| "deleted channel".to_string(), |c| c.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_core_types::{Content, MessageId, Post, SendTime};

    const ME: [u8; 32] = [1; 32];
    const OTHER: [u8; 32] = [2; 32];

    fn post(
        logical: u64,
        id: u8,
        author: [u8; 32],
        channel: ChannelId,
        mention_me: bool,
    ) -> Message {
        let mut p = Post::text(format!("line {logical}")).in_channel(channel);
        if mention_me {
            p = p.with_mentions(vec![IdentityId(ME)]);
        }
        Message {
            id: MessageId([id; 32]),
            author: IdentityId(author),
            space: SpaceId::from_label("s"),
            time: SendTime {
                logical,
                wall_clock_ms: logical * 1_000,
            },
            lifetime_ms: None,
            content: Content::Post(p),
        }
    }

    type Badges = HashMap<SpaceId, HashMap<ChannelId, u32>>;

    /// The badge maps for `entries` of (space label, channel, unread, mentions).
    fn badges(entries: &[(&str, ChannelId, u32, u32)]) -> (Badges, Badges) {
        let (mut unread, mut mentions) = (HashMap::new(), HashMap::new());
        for (label, channel, u, m) in entries {
            let space = SpaceId::from_label(label);
            let put = |map: &mut Badges, n: u32| {
                if n > 0 {
                    map.entry(space.clone()).or_default().insert(*channel, n);
                }
            };
            put(&mut unread, *u);
            put(&mut mentions, *m);
        }
        (unread, mentions)
    }

    /// Alex 2026-12-29: a channel read on another device (its badge is 0 here)
    /// stayed in the Inbox, judged by this device's own watermark.
    #[test]
    fn a_channel_read_on_another_device_is_not_listed() {
        let mut messages = HashMap::new();
        messages.insert(
            SpaceId::from_label("a"),
            vec![post(5, 1, OTHER, ChannelId::GENERAL, true)],
        );
        let got = collect_unread(
            &messages,
            &HashMap::new(),
            &HashMap::new(),
            &IdentityId(ME),
            |_, _| true,
            |_, _| true,
            |_| String::new(),
        );
        assert!(got.is_empty(), "{got:?}");
    }

    #[test]
    fn unread_lists_badged_channels_mentions_first() {
        let general = ChannelId::GENERAL;
        let other = ChannelId([9; 32]);
        let mut messages = HashMap::new();
        messages.insert(
            SpaceId::from_label("a"),
            vec![
                post(1, 1, OTHER, general, false), // read
                post(3, 2, OTHER, general, false),
                post(4, 3, ME, general, false), // ours
                post(5, 4, OTHER, general, false),
                post(2, 5, OTHER, other, true), // a mention, older
            ],
        );
        let (unread, mentions) = badges(&[("a", general, 2, 0), ("a", other, 1, 1)]);
        let got = collect_unread(
            &messages,
            &unread,
            &mentions,
            &IdentityId(ME),
            |_, _| true,
            |_, _| true,
            |m| format!("{}", m.time.logical),
        );
        assert_eq!(got.len(), 2);
        // The channel with a mention comes first although its line is older.
        assert_eq!(got[0].channel, other);
        assert_eq!(got[0].mentions, 1);
        assert_eq!(got[1].channel, general);
        assert_eq!(got[1].count, 2);
        assert_eq!(got[1].newest, 5);
        let preview: Vec<&str> = got[1].preview.iter().map(|(_, s)| s.as_str()).collect();
        assert_eq!(preview, vec!["3", "5"], "as many lines as are unread");
    }

    #[test]
    fn unread_respects_the_filter_and_deleted_channels() {
        let general = ChannelId::GENERAL;
        let gone = ChannelId([7; 32]);
        let pinged = ChannelId([8; 32]);
        let (unread, mentions) = badges(&[
            ("quiet", general, 1, 0),
            ("pings", general, 1, 0),
            ("pings", pinged, 1, 1),
            ("all", gone, 1, 0),
        ]);
        let got = collect_unread(
            &HashMap::new(),
            &unread,
            &mentions,
            &IdentityId(ME),
            // As a mute / mentions-only level would decide.
            |space, mentions| {
                if *space == SpaceId::from_label("quiet") {
                    false
                } else if *space == SpaceId::from_label("pings") {
                    mentions > 0
                } else {
                    true
                }
            },
            |_, channel| *channel != gone,
            |_| String::new(),
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].space, SpaceId::from_label("pings"));
        assert_eq!(got[0].channel, pinged);
    }

    /// The count is the badge's, however far back the loaded page reaches (lazy
    /// history); the preview keeps the newest lines in order.
    #[test]
    fn the_count_is_the_badge_and_the_preview_the_newest_lines() {
        let mut messages = HashMap::new();
        let list = (1..=6)
            .map(|i| post(i, i as u8, OTHER, ChannelId::GENERAL, false))
            .collect();
        messages.insert(SpaceId::from_label("a"), list);
        let (unread, mentions) = badges(&[("a", ChannelId::GENERAL, 450, 0)]);
        let got = collect_unread(
            &messages,
            &unread,
            &mentions,
            &IdentityId(ME),
            |_, _| true,
            |_, _| true,
            |m| m.time.logical.to_string(),
        );
        let preview: Vec<&str> = got[0].preview.iter().map(|(_, s)| s.as_str()).collect();
        assert_eq!(preview, vec!["4", "5", "6"]);
        assert_eq!(got[0].count, 450);
    }
}
