//! Pins, polls and threads in the GUI (Discord-port bundle 2). Everything here is
//! PRESENTATION over the folds `harmony-model` keeps (`SpaceModel::{pins, polls,
//! threads}`); sends go through the one `send_op` entry point like every other op.
//!
//! - A line's extras ([`LineExtras`]): a "pinned" tag, a poll card with live
//!   counts and voting, and a "N replies" chip that opens the thread.
//! - [`LineTools`]: the 📌 pin/unpin and 🧵 thread hover buttons on a line.
//! - [`ThreadPanel`]: the right-hand panel showing a thread's root, its replies
//!   and a composer that posts into the thread (it replaces the members column
//!   while open).
//! - [`PinsPanel`]: the channel's pinned posts, newest pin first, from the 📌
//!   top-bar button.
//! - [`PollModal`]: the "create a poll" dialog behind the composer's 📊 button.
//! - [`HistorySharing`]: the space's "share history with new members" switch
//!   (a block that Space settings can mount; for now in its own dialog).
//! - [`ChannelEditModal`]: a channel's topic, category and position (bundle 4).
//! - [`SearchBox`] / [`SearchPanel`]: local message search over the selected space
//!   (`harmony_model::search`), with `from:` / `in:` / `has:` / `is:` filters.

use std::collections::HashMap;

use dioxus::prelude::*;
use harmony_core_types::{
    validate_category_name, validate_channel_topic, validate_poll, ChannelChange, ChannelId,
    Content, IdentityId, Message, MessageId, PinChange, PinOp, PolicyChange, Post, SpaceId, Vote,
    MAX_POLL_OPTIONS, MAX_POLL_OPTION_CHARS, MIN_POLL_OPTIONS,
};
use harmony_model::SpaceModel;
use harmony_runner::ProfileView;

use crate::helpers::{channel_in_view_now, select_channel, show_notice};
use crate::icons::{Icon, IconName};
use crate::state::{ChannelAction, ChannelPrompt, Ui};
use crate::{fmt_time, jump_to_message, local_display_name, msg_anchor, profile};

/// Which community panel is open, if any. One signal on [`Ui`] holds it.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct Panels {
    /// The open thread: its space and root post.
    pub(crate) thread: Option<(SpaceId, MessageId)>,
    /// The pinned-posts popover is open.
    pub(crate) pins: bool,
    /// The create-a-poll dialog is open for this space.
    pub(crate) poll: Option<SpaceId>,
    /// The search box's text; the results panel shows while it is non-empty and
    /// `search_open` is set.
    pub(crate) search: String,
    /// The search results panel is open.
    pub(crate) search_open: bool,
    /// The channel-settings dialog (topic, category, position) is open for this
    /// channel.
    pub(crate) channel_edit: Option<(SpaceId, ChannelId)>,
    /// The "history for new members" dialog is open for this space.
    pub(crate) history: Option<SpaceId>,
}

/// What a feed line shows beyond its body. Derived per render from the model.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct LineExtras {
    /// The post is pinned in its channel.
    pub(crate) pinned: bool,
    /// The post may start (or already roots) a thread: a top-level post.
    pub(crate) threadable: bool,
    /// The thread rooted here, when it has live replies.
    pub(crate) thread: Option<ThreadChip>,
    /// The poll this post asks, when it is one.
    pub(crate) poll: Option<PollCard>,
}

/// The "N replies" chip under a thread root.
#[derive(Clone, PartialEq)]
pub(crate) struct ThreadChip {
    pub(crate) replies: usize,
    /// Who replied last.
    pub(crate) last_by: String,
}

/// A poll as the local user sees it.
#[derive(Clone, PartialEq)]
pub(crate) struct PollCard {
    pub(crate) options: Vec<String>,
    pub(crate) counts: Vec<usize>,
    pub(crate) multi: bool,
    /// The local user's current choices.
    pub(crate) mine: Vec<u8>,
    pub(crate) voters: usize,
}

/// The extras of `message` from `model`, naming people with `name_of`. PURE.
pub(crate) fn line_extras(
    model: &SpaceModel,
    message: &Message,
    me: &IdentityId,
    name_of: impl Fn(&IdentityId) -> String,
) -> LineExtras {
    let Some(post) = message.content.post() else {
        return LineExtras::default();
    };
    let poll = post.poll.as_ref().map(|spec| {
        let tally = model.polls.get(&message.id);
        PollCard {
            options: spec.options.clone(),
            counts: tally.map_or_else(|| vec![0; spec.options.len()], |t| t.counts.clone()),
            multi: spec.multi,
            mine: tally.map_or_else(Vec::new, |t| t.choices_of(me).to_vec()),
            voters: tally.map_or(0, |t| t.voters()),
        }
    });
    LineExtras {
        pinned: model.pins.contains_key(&message.id),
        threadable: post.thread.is_none(),
        thread: model.threads.get(&message.id).map(|t| ThreadChip {
            replies: t.replies,
            last_by: name_of(&t.last.1),
        }),
        poll,
    }
}

/// The choices a click on option `index` leaves: a single-choice poll moves the vote
/// there (or withdraws it when it was already there); a multi-choice poll toggles that
/// option. Always sorted and unique, as `Vote` requires. PURE.
pub(crate) fn toggle_choice(mine: &[u8], index: u8, multi: bool) -> Vec<u8> {
    if !multi {
        return if mine == [index] {
            Vec::new()
        } else {
            vec![index]
        };
    }
    let mut next: Vec<u8> = mine.iter().copied().filter(|c| *c != index).collect();
    if next.len() == mine.len() {
        next.push(index);
        next.sort_unstable();
    }
    next
}

/// A percentage of `count` in `total`, rounded, 0 when nobody voted. PURE.
pub(crate) fn percent(count: usize, total: usize) -> usize {
    (count * 100 + total / 2).checked_div(total).unwrap_or(0)
}

/// Send one op from a click; a refusal becomes a notice, never a panic.
fn send(ui: Ui, space: SpaceId, content: Content, failed: &'static str) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    spawn(async move {
        if let Err(e) = session.handle.send_op(space, content, None).await {
            tracing::warn!("{failed}: {e}");
            show_notice(ui, format!("{failed}: {e}"));
        }
    });
}

/// The 📌 and 🧵 hover buttons of a line. `own` shifts them left of ✎ / 🗑. The
/// pin button shows only when `can_pin` (pinning needs Manage messages).
#[component]
pub(crate) fn LineTools(
    space: SpaceId,
    id: MessageId,
    pinned: bool,
    threadable: bool,
    can_pin: bool,
) -> Element {
    let ui = use_context::<Ui>();
    let pin_space = space.clone();
    let pin_id = id.clone();
    let thread_space = space;
    let thread_id = id;
    rsx! {
            if threadable {
                button {
                    class: "msg-tool line-tool",
                    title: "Open thread",
                    "aria-label": "Open thread",
                    onclick: move |_| {
                        let mut panels = ui.community;
                        panels.write().thread = Some((thread_space.clone(), thread_id.clone()));
                    },
                    Icon { name: IconName::MessageSquare, size: 18 }
                }
            }
            if can_pin {
                button {
                    class: if pinned { "msg-tool line-tool on" } else { "msg-tool line-tool" },
                    title: if pinned { "Unpin" } else { "Pin to this channel" },
                    "aria-label": if pinned { "Unpin" } else { "Pin to this channel" },
                    onclick: move |_| {
                        let op = if pinned { PinOp::Remove } else { PinOp::Add };
                        let change = PinChange { target: pin_id.clone(), op };
                        send(ui, pin_space.clone(), Content::Pin(change), "Couldn't change the pin");
                    },
                    Icon { name: IconName::Pin, size: 18 }
                }
            }
    }
}

/// The extras under a line's body: pinned tag, poll card, thread chip.
#[component]
pub(crate) fn LineExtrasView(space: SpaceId, id: MessageId, extras: LineExtras) -> Element {
    let ui = use_context::<Ui>();
    let chip_space = space.clone();
    let chip_id = id.clone();
    rsx! {
        if let Some(poll) = extras.poll {
            PollView { space, id, poll }
        }
        if let Some(chip) = extras.thread {
            button {
                class: "thread-chip",
                title: "Open thread",
                onclick: move |_| {
                    let mut panels = ui.community;
                    panels.write().thread = Some((chip_space.clone(), chip_id.clone()));
                },
                span { class: "thread-chip-count",
                    if chip.replies == 1 { "1 reply" } else { "{chip.replies} replies" }
                }
                span { class: "thread-chip-last", "last by {chip.last_by}" }
            }
        }
        if extras.pinned {
            span { class: "msg-pinned", title: "Pinned to this channel",
                Icon { name: IconName::Pin, size: 12 }
                "pinned"
            }
        }
    }
}

/// A poll card: one bar per option, the local user's picks highlighted. Clicking an
/// option votes (see [`toggle_choice`]).
#[component]
fn PollView(space: SpaceId, id: MessageId, poll: PollCard) -> Element {
    let ui = use_context::<Ui>();
    // Bars scale against the number of voters (a multi-choice poll can exceed 100%
    // summed over options, but each bar stays within its own voter share).
    let total = poll.voters;
    let hint = if poll.multi {
        "Choose any"
    } else {
        "Choose one"
    };
    let voters = match total {
        1 => "1 vote".to_string(),
        n => format!("{n} votes"),
    };
    rsx! {
        div { class: "poll-row",
            div { class: "poll-card", role: "group", "aria-label": "Poll",
                div { class: "poll-hint", "{hint}" }
                for (index, option) in poll.options.iter().enumerate() {
                    {
                        let count = poll.counts.get(index).copied().unwrap_or(0);
                        let pct = percent(count, total);
                        let index = u8::try_from(index).unwrap_or(u8::MAX);
                        let chosen = poll.mine.contains(&index);
                        let next = toggle_choice(&poll.mine, index, poll.multi);
                        let vote_space = space.clone();
                        let vote_id = id.clone();
                        rsx! {
                            button {
                                key: "{index}",
                                class: if chosen { "poll-option chosen" } else { "poll-option" },
                                "aria-pressed": "{chosen}",
                                onclick: move |_| {
                                    let vote = Vote { poll: vote_id.clone(), choices: next.clone() };
                                    send(ui, vote_space.clone(), Content::Vote(vote), "Couldn't vote");
                                },
                                span { class: "poll-bar", style: "width:{pct}%" }
                                span { class: "poll-mark", if chosen { "✓" } else { "" } }
                                span { class: "poll-label", "{option}" }
                                span { class: "poll-count", "{count} · {pct}%" }
                            }
                        }
                    }
                }
                div { class: "poll-foot", "{voters}" }
            }
        }
    }
}

/// A display name for `id`: ours, a known profile's, else the short fallback.
fn name_for(
    id: &IdentityId,
    me: &IdentityId,
    my_name: &str,
    profiles: &HashMap<IdentityId, ProfileView>,
) -> String {
    if id == me {
        my_name.to_string()
    } else if let Some(p) = profiles.get(id) {
        p.display_name.clone()
    } else {
        profile::short_label(id)
    }
}

/// One rendered post in a side panel: author, time and current text.
#[derive(Clone, PartialEq)]
struct PanelPost {
    id: MessageId,
    author: String,
    time: String,
    text: String,
}

fn panel_post(
    model: &SpaceModel,
    message: &Message,
    name_of: &impl Fn(&IdentityId) -> String,
) -> Option<PanelPost> {
    if model.revisions.is_deleted(&message.id) {
        return None;
    }
    let post = message.content.post()?;
    let text = match model.revisions.current_text(message) {
        Some((text, _)) if !text.is_empty() => text.to_string(),
        _ => post
            .attachments
            .first()
            .map(|f| f.name.clone())
            .unwrap_or_default(),
    };
    Some(PanelPost {
        id: message.id.clone(),
        author: name_of(&message.author),
        time: fmt_time(message.time.wall_clock_ms),
        text,
    })
}

/// The open thread: its root, its live replies (oldest first) and a composer.
#[component]
pub(crate) fn ThreadPanel() -> Element {
    let ui = use_context::<Ui>();
    let mut draft = use_signal(String::new);
    let Some((space, root)) = ui.community.read().thread.clone() else {
        return rsx! {};
    };
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    let settings = ui.settings.read();
    let my_name = local_display_name(&settings, &session.username);
    drop(settings);
    let profiles = ui.profiles.read();
    let name_of = |id: &IdentityId| name_for(id, &session.me, &my_name, &profiles);
    let messages = ui.messages.read();
    let models = ui.models.read();
    let empty = SpaceModel::default();
    let model = models.get(&space).unwrap_or(&empty);
    let list: &[Message] = messages.get(&space).map_or(&[], Vec::as_slice);
    let root_msg = list.iter().find(|m| m.id == root);
    let root_view = root_msg.and_then(|m| panel_post(model, m, &name_of));
    let channel = root_msg
        .and_then(|m| m.content.post())
        .map_or(ChannelId::GENERAL, |p| p.channel);
    let replies: Vec<PanelPost> = list
        .iter()
        .filter(|m| {
            m.content
                .post()
                .is_some_and(|p| p.thread.as_ref() == Some(&root) && p.channel == channel)
                && harmony_model::is_valid(m)
        })
        .filter_map(|m| panel_post(model, m, &name_of))
        .collect();
    drop((messages, models, profiles));

    let close = move |_| {
        let mut panels = ui.community;
        panels.write().thread = None;
    };
    let submit_space = space.clone();
    let submit_root = root.clone();
    let submit = move || {
        let text = draft.peek().trim().to_string();
        if text.is_empty() {
            return;
        }
        draft.set(String::new());
        let lifetime = ui.settings.peek().message_lifetime_ms;
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        let post = Post::text(text)
            .in_channel(channel)
            .in_thread(submit_root.clone());
        let space = submit_space.clone();
        spawn(async move {
            if let Err(e) = session
                .handle
                .send_op(space, Content::Post(post), lifetime)
                .await
            {
                tracing::warn!("thread reply failed: {e}");
                show_notice(ui, format!("Couldn't reply in the thread: {e}"));
            }
        });
    };
    let mut submit_key = submit.clone();
    let mut submit_click = submit;
    let count = replies.len();
    rsx! {
        aside { class: "thread-panel", "aria-label": "Thread",
            div { class: "thread-head",
                span { class: "thread-title",
                    Icon { name: IconName::MessageSquare, size: 18 }
                    "Thread"
                }
                button { class: "thread-close", title: "Close thread", "aria-label": "Close thread", onclick: close,
                    Icon { name: IconName::X, size: 18 }
                }
            }
            div { class: "thread-scroll",
                match root_view {
                    Some(p) => {
                        let anchor = msg_anchor(&p.id);
                        rsx! {
                            div { class: "thread-root",
                                div { class: "thread-meta",
                                    span { class: "thread-author", "{p.author}" }
                                    span { class: "thread-time", "{p.time}" }
                                }
                                div { class: "thread-text", "{p.text}" }
                                button {
                                    class: "thread-jump",
                                    onclick: move |_| jump_to_message(anchor.clone()),
                                    "Jump to message"
                                }
                            }
                        }
                    }
                    None => rsx! {
                        div { class: "thread-root deleted", "‹message deleted or not loaded›" }
                    },
                }
                div { class: "thread-divider",
                    if count == 1 { "1 reply" } else { "{count} replies" }
                }
                for reply in replies {
                    div { key: "{reply.id.0:?}", class: "thread-reply",
                        div { class: "thread-meta",
                            span { class: "thread-author", "{reply.author}" }
                            span { class: "thread-time", "{reply.time}" }
                        }
                        div { class: "thread-text", "{reply.text}" }
                    }
                }
            }
            div { class: "thread-composer",
                textarea {
                    class: "thread-input",
                    placeholder: "Reply in thread",
                    "aria-label": "Reply in thread",
                    rows: "2",
                    value: "{draft}",
                    // Opening a thread is to write in it: take the focus (Discord does).
                    onmounted: move |e| async move {
                        let _ = e.set_focus(true).await;
                    },
                    oninput: move |e| draft.set(e.value()),
                    onkeydown: move |e| {
                        if e.key() == Key::Enter && !e.modifiers().shift() {
                            e.prevent_default();
                            submit_key();
                        }
                    },
                }
                button { class: "btn-accent thread-send", onclick: move |_| submit_click(), "Send" }
            }
        }
    }
}

/// The selected channel's pinned posts, newest pin first.
#[component]
pub(crate) fn PinsPanel() -> Element {
    let ui = use_context::<Ui>();
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    let Some(space) = ui.selected.read().clone() else {
        return rsx! {};
    };
    let channel = channel_in_view_now(ui, &space);
    let can_pin =
        crate::roles_ui::allowed(ui, &space, harmony_core_types::Permissions::MANAGE_MESSAGES);
    let settings = ui.settings.read();
    let my_name = local_display_name(&settings, &session.username);
    drop(settings);
    let profiles = ui.profiles.read();
    let name_of = |id: &IdentityId| name_for(id, &session.me, &my_name, &profiles);
    let messages = ui.messages.read();
    let models = ui.models.read();
    let empty = SpaceModel::default();
    let model = models.get(&space).unwrap_or(&empty);
    let list: &[Message] = messages.get(&space).map_or(&[], Vec::as_slice);
    let mut pinned: Vec<(harmony_model::OrderKey, PanelPost, String)> = model
        .pins
        .iter()
        .filter_map(|(id, pin)| {
            let message = list.iter().find(|m| &m.id == id)?;
            if message.content.post()?.channel != channel {
                return None;
            }
            let view = panel_post(model, message, &name_of)?;
            Some((pin.order, view, name_of(&pin.by)))
        })
        .collect();
    drop((messages, models, profiles));
    pinned.sort_by_key(|p| std::cmp::Reverse(p.0));
    rsx! {
        div {
            class: "context-menu-scrim",
            onclick: move |_| {
                let mut panels = ui.community;
                panels.write().pins = false;
            },
        }
        div { class: "pins-panel", role: "dialog", "aria-label": "Pinned messages",
            div { class: "mention-inbox-head",
                Icon { name: IconName::Pin, size: 16 }
                "Pinned messages"
            }
            if pinned.is_empty() {
                div { class: "mention-inbox-empty",
                    "Nothing is pinned in this channel yet. Members who can manage messages pin one by hovering it and pressing the pin button."
                }
            }
            div { class: "mention-inbox-list",
                for (_, post, by) in pinned {
                    {
                        let anchor = msg_anchor(&post.id);
                        let unpin_space = space.clone();
                        let unpin_id = post.id.clone();
                        rsx! {
                            div { key: "{post.id.0:?}", class: "pin-row",
                                button {
                                    class: "pin-row-main",
                                    title: "Jump to message",
                                    onclick: move |_| {
                                        let mut panels = ui.community;
                                        panels.write().pins = false;
                                        jump_to_message(anchor.clone());
                                    },
                                    div { class: "thread-meta",
                                        span { class: "thread-author", "{post.author}" }
                                        span { class: "thread-time", "{post.time} · pinned by {by}" }
                                    }
                                    div { class: "pin-row-text", "{post.text}" }
                                }
                                if can_pin {
                                    button {
                                        class: "pin-row-unpin",
                                        title: "Unpin",
                                        "aria-label": "Unpin",
                                        onclick: move |_| {
                                            let change = PinChange {
                                                target: unpin_id.clone(),
                                                op: PinOp::Remove,
                                            };
                                            send(ui, unpin_space.clone(), Content::Pin(change), "Couldn't unpin");
                                        },
                                        Icon { name: IconName::X, size: 16 }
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

/// The create-a-poll dialog: a question, 2 to 10 options, one or many choices.
#[component]
pub(crate) fn PollModal(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let mut question = use_signal(String::new);
    let mut options = use_signal(|| vec![String::new(), String::new()]);
    let mut multi = use_signal(|| false);
    let mut error = use_signal(String::new);
    let close = move |_| {
        let mut panels = ui.community;
        panels.write().poll = None;
    };
    let submit_space = space.clone();
    let submit = move |_| {
        let text = question.peek().trim().to_string();
        let opts: Vec<String> = options
            .peek()
            .iter()
            .map(|o| o.trim().to_string())
            .filter(|o| !o.is_empty())
            .collect();
        let post = Post::text(text)
            .in_channel(channel_in_view_now(ui, &submit_space))
            .with_poll(opts, *multi.peek());
        if let Some(spec) = post.poll.as_ref() {
            if let Err(e) = validate_poll(&post.text, spec) {
                error.set(format!("{e}"));
                return;
            }
        }
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        let lifetime = ui.settings.peek().message_lifetime_ms;
        let space = submit_space.clone();
        spawn(async move {
            match session
                .handle
                .send_op(space, Content::Post(post), lifetime)
                .await
            {
                Ok(_) => {
                    let mut panels = ui.community;
                    panels.write().poll = None;
                }
                Err(e) => error.set(format!("{e}")),
            }
        });
    };
    let count = options.read().len();
    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal poll-modal",
                role: "dialog",
                "aria-label": "Create a poll",
                onclick: move |e| e.stop_propagation(),
                h3 { "Create a poll" }
                input {
                    r#type: "text",
                    placeholder: "Question",
                    "aria-label": "Question",
                    value: "{question}",
                    autofocus: true,
                    oninput: move |e| question.set(e.value()),
                }
                for index in 0..count {
                    div { key: "{index}", class: "poll-modal-row",
                        input {
                            r#type: "text",
                            placeholder: "Option {index + 1}",
                            "aria-label": "Option {index + 1}",
                            maxlength: "{MAX_POLL_OPTION_CHARS}",
                            value: "{options.read().get(index).cloned().unwrap_or_default()}",
                            oninput: move |e| {
                                if let Some(slot) = options.write().get_mut(index) {
                                    *slot = e.value();
                                }
                            },
                        }
                        if count > MIN_POLL_OPTIONS {
                            button {
                                class: "btn-ghost poll-modal-remove",
                                title: "Remove option",
                                "aria-label": "Remove option {index + 1}",
                                onclick: move |_| {
                                    let mut opts = options.write();
                                    if index < opts.len() {
                                        opts.remove(index);
                                    }
                                },
                                Icon { name: IconName::X, size: 16 }
                            }
                        }
                    }
                }
                if count < MAX_POLL_OPTIONS {
                    button {
                        class: "btn-ghost",
                        onclick: move |_| options.write().push(String::new()),
                        Icon { name: IconName::Plus, size: 16 }
                        "Add option"
                    }
                }
                label { class: "poll-modal-multi",
                    input {
                        r#type: "checkbox",
                        checked: "{multi}",
                        onchange: move |e| multi.set(e.checked()),
                    }
                    "Allow more than one choice"
                }
                if !error.read().is_empty() {
                    div { class: "modal-error", "{error}" }
                }
                div { class: "modal-actions",
                    button { class: "btn-ghost", onclick: close, "Cancel" }
                    button { class: "btn-accent", onclick: submit, "Post poll" }
                }
            }
        }
    }
}

/// The space's "share recent history with new members" switch. On by default; a
/// member who may manage the space may switch it off, and it then stays off (see
/// `harmony_model::SpacePolicy`). Space settings can mount this block as is.
#[component]
pub(crate) fn HistorySharing(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let mut confirming = use_signal(|| false);
    let policy = ui
        .models
        .read()
        .get(&space)
        .map(|m| m.policy.clone())
        .unwrap_or_default();
    let stopped_by = policy.history_stopped_by.as_ref().map(|id| {
        let session = ui.session.peek().clone();
        let settings = ui.settings.peek();
        match session {
            Some(s) => name_for(
                id,
                &s.me,
                &local_display_name(&settings, &s.username),
                &ui.profiles.peek(),
            ),
            None => profile::short_label(id),
        }
    });
    let stop_space = space.clone();
    let may_change =
        crate::roles_ui::allowed(ui, &space, harmony_core_types::Permissions::MANAGE_SPACE);
    rsx! {
        div { class: "history-sharing",
            div { class: "history-sharing-state",
                if policy.share_history {
                    "On: a new member sees the newest {crate::NEWCOMER_HISTORY_LABEL} messages and every pin, shared by the member who lets them in."
                } else {
                    "Off: new members see channels and emoji but no earlier messages."
                }
            }
            if let Some(who) = stopped_by {
                div { class: "settings-hint", "Switched off by {who}." }
            }
            if policy.share_history && !may_change {
                div { class: "settings-hint",
                    "Members who can manage the space can switch this off."
                }
            }
            if policy.share_history && may_change {
                div { class: "settings-hint",
                    "Once switched off, it stays off for everyone."
                }
                if *confirming.read() {
                    div { class: "modal-actions",
                        button { class: "btn-ghost", onclick: move |_| confirming.set(false), "Keep sharing" }
                        button {
                            class: "btn-accent danger",
                            onclick: move |_| {
                                confirming.set(false);
                                send(
                                    ui,
                                    stop_space.clone(),
                                    Content::Policy(PolicyChange::ShareHistory(false)),
                                    "Couldn't change the setting",
                                );
                            },
                            "Stop sharing history"
                        }
                    }
                } else {
                    button {
                        class: "btn-ghost",
                        onclick: move |_| confirming.set(true),
                        "Stop sharing history with new members…"
                    }
                }
            }
        }
    }
}

/// [`HistorySharing`] in its own dialog, from the space's right-click menu.
#[component]
pub(crate) fn HistorySharingModal(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let close = move |_| {
        let mut panels = ui.community;
        panels.write().history = None;
    };
    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal",
                role: "dialog",
                "aria-label": "History for new members",
                onclick: move |e| e.stop_propagation(),
                h3 { "History for new members" }
                HistorySharing { space }
                div { class: "modal-actions",
                    button { class: "btn-ghost", onclick: close, "Close" }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_choice_moves_or_withdraws_the_vote() {
        assert_eq!(toggle_choice(&[], 1, false), vec![1]);
        assert_eq!(toggle_choice(&[1], 2, false), vec![2]);
        assert_eq!(toggle_choice(&[1], 1, false), Vec::<u8>::new());
    }

    #[test]
    fn multi_choice_toggles_and_stays_sorted() {
        assert_eq!(toggle_choice(&[], 3, true), vec![3]);
        assert_eq!(toggle_choice(&[3], 0, true), vec![0, 3]);
        assert_eq!(toggle_choice(&[0, 3], 3, true), vec![0]);
        assert_eq!(toggle_choice(&[0, 2, 5], 4, true), vec![0, 2, 4, 5]);
    }

    #[test]
    fn a_search_jump_widens_the_feed_to_reach_an_old_post() {
        use harmony_core_types::SendTime;
        let post = |n: u8| Message {
            id: MessageId([n; 32]),
            space: SpaceId::from_label("s"),
            author: IdentityId([1; 32]),
            time: SendTime {
                logical: u64::from(n),
                wall_clock_ms: 0,
            },
            content: Content::Post(Post::text("x")),
            lifetime_ms: None,
        };
        let list: Vec<Message> = (0..=250).map(|n| post(n as u8)).collect();
        let general = ChannelId::GENERAL;
        // 201 lines from #50 to the end, plus 5 of context.
        assert_eq!(window_to_reach(&list, &general, &MessageId([50; 32])), 206);
        // A recent post needs no more than the default window.
        assert_eq!(
            window_to_reach(&list, &general, &MessageId([249; 32])),
            crate::FEED_WINDOW_MESSAGES
        );
    }

    #[test]
    fn moving_a_channel_jumps_just_past_its_neighbour() {
        use harmony_core_types::SendTime;
        let make = |tag: u8, logical: u64, change: ChannelChange| Message {
            id: MessageId([tag; 32]),
            space: SpaceId::from_label("s"),
            author: IdentityId([1; 32]),
            time: SendTime {
                logical,
                wall_clock_ms: 0,
            },
            content: Content::Channel(change),
            lifetime_ms: None,
        };
        let create = |tag: u8| {
            make(
                tag,
                u64::from(tag),
                ChannelChange::Create {
                    name: format!("c{tag}"),
                },
            )
        };
        let ch = |tag: u8| ChannelId([tag; 32]);
        let ops = vec![
            create(1),
            create(2),
            create(3),
            make(
                9,
                9,
                ChannelChange::Arrange {
                    target: ch(3),
                    category: "Games".to_string(),
                    rank: 0,
                },
            ),
        ];
        let list = harmony_model::fold_channels(&ops);
        // c1, c2 uncategorized (rank 0 each), c3 alone in Games.
        assert_eq!(rank_to_move(&list, &ch(2), true), Some(-1));
        assert_eq!(rank_to_move(&list, &ch(1), true), None);
        assert_eq!(rank_to_move(&list, &ch(1), false), Some(1));
        assert_eq!(rank_to_move(&list, &ch(3), true), None);
        assert_eq!(rank_to_move(&list, &ChannelId::GENERAL, true), None);
    }

    #[test]
    fn percent_rounds_and_handles_no_votes() {
        assert_eq!(percent(0, 0), 0);
        assert_eq!(percent(1, 3), 33);
        assert_eq!(percent(2, 3), 67);
        assert_eq!(percent(3, 3), 100);
    }
}

/// The most results the search panel lists.
const SEARCH_LIMIT: usize = 50;

/// How many feed lines must show so that `target` is inside the window: the
/// channel's lines from `target` to the end, plus a little context above. PURE.
pub(crate) fn window_to_reach(list: &[Message], channel: &ChannelId, target: &MessageId) -> usize {
    let Some(at) = list.iter().position(|m| &m.id == target) else {
        return crate::FEED_WINDOW_MESSAGES;
    };
    let after = list[at..]
        .iter()
        .filter(|m| crate::shows_in_channel(m, channel))
        .count();
    after.saturating_add(5).max(crate::FEED_WINDOW_MESSAGES)
}

/// Open `channel`, widen the feed so `target` is rendered, and scroll to it.
fn jump_to_result(ui: Ui, space: SpaceId, channel: ChannelId, target: MessageId) {
    select_channel(ui, space.clone(), channel);
    let window = {
        let messages = ui.messages.peek();
        let list: &[Message] = messages.get(&space).map_or(&[], Vec::as_slice);
        window_to_reach(list, &channel, &target)
    };
    let mut feed_window = ui.feed_window;
    feed_window.set(window);
    let anchor = msg_anchor(&target);
    spawn(async move {
        // The feed of another channel needs a moment to mount.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        jump_to_message(anchor);
    });
}

/// The top-bar search box. Typing opens the results panel; Esc clears it.
#[component]
pub(crate) fn SearchBox() -> Element {
    let ui = use_context::<Ui>();
    let text = ui.community.read().search.clone();
    rsx! {
        input {
            id: SEARCH_INPUT_ID,
            class: "topbar-search",
            r#type: "search",
            placeholder: "Search",
            "aria-label": "Search messages in this space",
            title: "Search this space. Filters: from:name in:channel has:file|image|link|poll is:pinned is:thread @me",
            value: "{text}",
            autocomplete: "off",
            spellcheck: false,
            oninput: move |e| {
                let mut panels = ui.community;
                let mut p = panels.write();
                p.search = e.value();
                p.search_open = !p.search.trim().is_empty();
            },
            onfocus: move |_| {
                let mut panels = ui.community;
                let open = !panels.peek().search.trim().is_empty();
                panels.write().search_open = open;
            },
            onkeydown: move |e| {
                if e.key() == Key::Escape {
                    let mut panels = ui.community;
                    let mut p = panels.write();
                    p.search.clear();
                    p.search_open = false;
                }
            },
        }
    }
}

/// The top bar's search field, focused when a phone opens search.
pub(crate) const SEARCH_INPUT_ID: &str = "topbar-search";

/// One search hit, ready to render.
#[derive(Clone, PartialEq)]
struct SearchHit {
    post: PanelPost,
    channel: ChannelId,
    channel_name: String,
    /// The thread root, when the hit is a thread reply (opens the thread).
    thread: Option<MessageId>,
}

/// The results of the search box's query over the selected space, newest first.
#[component]
pub(crate) fn SearchPanel() -> Element {
    let ui = use_context::<Ui>();
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    let Some(space) = ui.selected.read().clone() else {
        return rsx! {};
    };
    let raw = ui.community.read().search.clone();
    let settings = ui.settings.read();
    let my_name = local_display_name(&settings, &session.username);
    drop(settings);
    let profiles = ui.profiles.read();
    let name_of = |id: &IdentityId| name_for(id, &session.me, &my_name, &profiles);
    let mut people: Vec<(IdentityId, String)> = profiles
        .iter()
        .map(|(id, p)| (id.clone(), p.display_name.clone()))
        .collect();
    people.push((session.me.clone(), my_name.clone()));
    let messages = ui.messages.read();
    let models = ui.models.read();
    let empty = SpaceModel::default();
    let model = models.get(&space).unwrap_or(&empty);
    let list: &[Message] = messages.get(&space).map_or(&[], Vec::as_slice);
    let query = harmony_model::SearchQuery::resolve(
        harmony_model::parse_query(&raw),
        model,
        &people,
        session.me.clone(),
    );
    let hits: Vec<SearchHit> = harmony_model::search(list, model, &query, SEARCH_LIMIT)
        .into_iter()
        .filter_map(|m| {
            let post = m.content.post()?;
            Some(SearchHit {
                channel: post.channel,
                channel_name: model
                    .channels
                    .get(&post.channel)
                    .map_or_else(String::new, |c| c.name.clone()),
                thread: post.thread.clone(),
                post: panel_post(model, m, &name_of)?,
            })
        })
        .collect();
    drop((messages, models, profiles));
    let count = hits.len();
    let head = match count {
        0 => "No results".to_string(),
        1 => "1 result".to_string(),
        n if n >= SEARCH_LIMIT => format!("Newest {n} results"),
        n => format!("{n} results"),
    };
    rsx! {
        div {
            class: "context-menu-scrim",
            onclick: move |_| {
                let mut panels = ui.community;
                panels.write().search_open = false;
            },
        }
        div { class: "pins-panel search-panel", role: "dialog", "aria-label": "Search results",
            div { class: "mention-inbox-head",
                Icon { name: IconName::Search, size: 16 }
                "{head}"
            }
            if count == 0 {
                div { class: "mention-inbox-empty",
                    "Try fewer words, or a filter: from:name, in:channel, has:file, has:image, has:link, has:poll, is:pinned, is:thread, @me."
                }
            }
            div { class: "mention-inbox-list", "aria-live": "polite",
                for hit in hits {
                    {
                        let space = space.clone();
                        let id = hit.post.id.clone();
                        let channel = hit.channel;
                        let thread = hit.thread.clone();
                        rsx! {
                            button {
                                key: "{hit.post.id.0:?}",
                                class: "pin-row pin-row-main search-row",
                                title: if thread.is_some() { "Open thread" } else { "Jump to message" },
                                onclick: move |_| {
                                    let mut panels = ui.community;
                                    panels.write().search_open = false;
                                    match thread.clone() {
                                        Some(root) => {
                                            select_channel(ui, space.clone(), channel);
                                            panels.write().thread = Some((space.clone(), root));
                                        }
                                        None => jump_to_result(ui, space.clone(), channel, id.clone()),
                                    }
                                },
                                div { class: "thread-meta",
                                    span { class: "thread-author", "{hit.post.author}" }
                                    span { class: "thread-time",
                                        "# {hit.channel_name} · {hit.post.time}"
                                        if hit.thread.is_some() { " · in a thread" }
                                    }
                                }
                                div { class: "pin-row-text", "{hit.post.text}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The rank that moves `target` one place up (`up`) or down within its category in
/// `list`, or `None` when it is already at that end. Only `target`'s own rank
/// changes (each channel's arrangement is single-writer), so it jumps just past its
/// neighbour. PURE.
pub(crate) fn rank_to_move(
    list: &harmony_model::ChannelList,
    target: &ChannelId,
    up: bool,
) -> Option<i32> {
    let me = list.get(target)?;
    let group: Vec<&harmony_model::ChannelView> = list
        .iter()
        .filter(|c| !c.id.is_general() && c.category == me.category)
        .collect();
    let at = group.iter().position(|c| c.id == *target)?;
    if up {
        let prev = group.get(at.checked_sub(1)?)?;
        Some(prev.rank.saturating_sub(1))
    } else {
        let next = group.get(at + 1)?;
        Some(next.rank.saturating_add(1))
    }
}

/// A channel's settings: its topic (any member for `#general`, else its creator),
/// and for a channel of our own its category and position.
#[component]
pub(crate) fn ChannelEditModal(space: SpaceId, channel: ChannelId) -> Element {
    let ui = use_context::<Ui>();
    let (current, categories) = {
        let models = ui.models.read();
        let Some(model) = models.get(&space) else {
            return rsx! {};
        };
        let Some(view) = model.channels.get(&channel) else {
            return rsx! {};
        };
        let mut categories: Vec<String> = model
            .channels
            .iter()
            .map(|c| c.category.clone())
            .filter(|c| !c.is_empty())
            .collect();
        categories.dedup();
        (view.clone(), categories)
    };
    let mut topic = use_signal(|| current.topic.clone());
    let mut category = use_signal(|| current.category.clone());
    let mut error = use_signal(String::new);
    let general = channel.is_general();
    let close = move |_| {
        let mut panels = ui.community;
        panels.write().channel_edit = None;
    };
    let send_change = move |space: SpaceId, change: ChannelChange| {
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        spawn(async move {
            if let Err(e) = session
                .handle
                .send_op(space, Content::Channel(change), None)
                .await
            {
                error.set(format!("{e}"));
            }
        });
    };
    let save_space = space.clone();
    let save_current = current.clone();
    let save = move |_| {
        let new_topic = match validate_channel_topic(&topic.peek()) {
            Ok(t) => t,
            Err(e) => {
                error.set(format!("{e}"));
                return;
            }
        };
        let new_category = match validate_category_name(&category.peek()) {
            Ok(c) => c,
            Err(e) => {
                error.set(format!("{e}"));
                return;
            }
        };
        if new_topic != save_current.topic {
            send_change(
                save_space.clone(),
                ChannelChange::Topic {
                    target: channel,
                    topic: new_topic,
                },
            );
        }
        if !general && new_category != save_current.category {
            send_change(
                save_space.clone(),
                ChannelChange::Arrange {
                    target: channel,
                    category: new_category,
                    rank: save_current.rank,
                },
            );
        }
        let mut panels = ui.community;
        panels.write().channel_edit = None;
    };
    let rename_space = space.clone();
    let mover = move |up: bool| {
        let rank = {
            let models = ui.models.peek();
            models
                .get(&space)
                .and_then(|m| rank_to_move(&m.channels, &channel, up))
        };
        let Some(rank) = rank else {
            return;
        };
        let category = category.peek().clone();
        let category = validate_category_name(&category).unwrap_or_default();
        send_change(
            space.clone(),
            ChannelChange::Arrange {
                target: channel,
                category,
                rank,
            },
        );
    };
    let move_up = mover.clone();
    let move_down = mover;
    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal channel-edit",
                role: "dialog",
                "aria-label": "Channel settings",
                onclick: move |e| e.stop_propagation(),
                h3 { "# {current.name}" }
                label { class: "modal-label", r#for: "channel-topic", "Topic" }
                input {
                    id: "channel-topic",
                    r#type: "text",
                    placeholder: "What this channel is for",
                    maxlength: "{harmony_core_types::MAX_CHANNEL_TOPIC_CHARS}",
                    value: "{topic}",
                    oninput: move |e| topic.set(e.value()),
                }
                if !general {
                    label { class: "modal-label", r#for: "channel-category", "Category" }
                    input {
                        id: "channel-category",
                        r#type: "text",
                        list: "channel-categories",
                        placeholder: "None",
                        maxlength: "{harmony_core_types::MAX_CHANNEL_NAME_CHARS}",
                        value: "{category}",
                        oninput: move |e| category.set(e.value()),
                    }
                    datalist { id: "channel-categories",
                        for name in categories {
                            option { key: "{name}", value: "{name}" }
                        }
                    }
                    div { class: "channel-edit-move",
                        span { class: "settings-hint", "Position in its category" }
                        button { class: "btn-ghost", onclick: move |_| move_up(true),
                            Icon { name: IconName::ArrowUp, size: 16 }
                            "Move up"
                        }
                        button { class: "btn-ghost", onclick: move |_| move_down(false),
                            Icon { name: IconName::ArrowDown, size: 16 }
                            "Move down"
                        }
                    }
                    // Rename and delete live here (one gear per row in the channel
                    // list, not three tools).
                    div { class: "channel-edit-move",
                        button {
                            class: "btn-ghost",
                            onclick: {
                                let space = rename_space.clone();
                                let name = current.name.clone();
                                move |_| {
                                    ui.community.clone().write().channel_edit = None;
                                    ui.channel_prompt.clone().set(Some(ChannelPrompt {
                                        space: space.clone(),
                                        action: ChannelAction::Rename(channel, name.clone()),
                                    }));
                                }
                            },
                            Icon { name: IconName::Pencil, size: 16 }
                            "Rename…"
                        }
                        button {
                            class: "btn-ghost danger",
                            onclick: {
                                let space = rename_space.clone();
                                let name = current.name.clone();
                                move |_| {
                                    ui.community.clone().write().channel_edit = None;
                                    ui.channel_prompt.clone().set(Some(ChannelPrompt {
                                        space: space.clone(),
                                        action: ChannelAction::Delete(channel, name.clone()),
                                    }));
                                }
                            },
                            Icon { name: IconName::Trash, size: 16 }
                            "Delete channel…"
                        }
                    }
                } else {
                    div { class: "settings-hint", "#general is always listed first. Any member can set its topic." }
                }
                if !error.read().is_empty() {
                    div { class: "modal-error", "{error}" }
                }
                div { class: "modal-actions",
                    button { class: "btn-ghost", onclick: close, "Cancel" }
                    button { class: "btn-accent", onclick: save, "Save" }
                }
            }
        }
    }
}
