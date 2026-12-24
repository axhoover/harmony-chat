//! Direct messages in the desktop app (docs/direct-messages.md; the interface
//! design "Direct messages in Harmony").
//!
//! A conversation is a space of its own (an MLS group whose context names its two
//! accounts), so its history, model, unread counts and composer reuse the space
//! machinery unchanged: opening one sets `ui.selected` to the conversation id with
//! `#general` as its only channel. What differs lives here:
//!
//! - the list beside the rail (the Home slot): Note to self first, then message
//!   requests, then conversations, newest first;
//! - the conversation's header line, the request bar that replaces the composer
//!   for a received request, and the profile column that replaces the members list;
//! - the New message dialog, which lists only people you share a space with (the
//!   core refuses anyone else, `EngineError::NoSharedSpace`);
//! - blocking, which is LOCAL: a set in `Settings.blocked` that the runner gets as
//!   its `DirectPolicy` at every start (their requests and conversations are dropped
//!   unseen), that folds their posts in spaces, and that mutes them in calls.
//!
//! A conversation is NEVER in `ui.spaces` (the rail). Everything that could list a
//! space asks [`is_direct`] first.

use std::collections::{BTreeSet, HashMap, HashSet};

use dioxus::prelude::*;
use harmony_core_types::{ChannelId, Content, IdentityId, Message, SpaceId};
use harmony_engine::EngineError;
use harmony_runner::{DirectPolicy, DirectStatus, DirectSummary, RunnerError};

use crate::helpers::*;
use crate::icons::{Icon, IconName};
use crate::settings::Settings;
use crate::settings_ui::update_settings;
use crate::state::*;
use crate::{a11y, profile, verify};

/// How many messages ride a request before the other person accepts
/// (`harmony_engine` `MAX_REQUEST_ITEMS`).
pub(crate) const REQUEST_MESSAGES: usize = 5;

// ============================================================================
// Pure rules (unit-tested)
// ============================================================================

/// What a conversation is, for where it sits in the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RowKind {
    /// The note to self (our own account): pinned first.
    Note,
    /// Someone asked to message us and we have not answered.
    Request,
    /// Everything else: accepted, or a request we sent.
    Conversation,
}

pub(crate) fn row_kind(summary: &DirectSummary, me: &IdentityId) -> RowKind {
    if &summary.peer == me {
        RowKind::Note
    } else if matches!(summary.status, DirectStatus::RequestReceived { .. }) {
        RowKind::Request
    } else {
        RowKind::Conversation
    }
}

/// Whether a conversation is paused: the two people share no space right now, so
/// new messages wait on this device (Alex, 2026-12-24). A note to self never is.
pub(crate) fn is_paused(summary: &DirectSummary, me: &IdentityId) -> bool {
    &summary.peer != me && summary.routes.is_empty()
}

/// The sentence under a conversation's header, or `None` when all is normal. PURE.
pub(crate) fn state_line(summary: &DirectSummary, me: &IdentityId, name: &str) -> Option<String> {
    if &summary.peer == me {
        return None;
    }
    let paused = is_paused(summary, me);
    match &summary.status {
        DirectStatus::RequestReceived { .. } => None,
        DirectStatus::RequestSent { expired: true, .. } => Some(format!(
            "{name} didn't accept your request in 30 days, so it is no longer sent."
        )),
        DirectStatus::RequestSent { .. } if paused => Some(format!(
            "Request waiting: you and {name} share no space right now. It goes out when you do."
        )),
        DirectStatus::RequestSent { .. } => Some(format!(
            "Request sent. {name} sees your messages once they accept."
        )),
        DirectStatus::Joining => Some(
            "Adding this device to the conversation. It finishes once another of your devices is online."
                .to_string(),
        ),
        DirectStatus::Active if paused => Some(format!(
            "Paused: you and {name} share no space right now. New messages wait on this device until you do."
        )),
        DirectStatus::Active => None,
    }
}

/// The short word under a row's name in the list, or `None` to show the newest
/// message instead. PURE.
pub(crate) fn row_hint(summary: &DirectSummary, me: &IdentityId) -> Option<&'static str> {
    if &summary.peer == me {
        return None;
    }
    let paused = is_paused(summary, me);
    match &summary.status {
        DirectStatus::RequestReceived { .. } => Some("Wants to message you"),
        DirectStatus::RequestSent { expired: true, .. } => Some("Not accepted"),
        DirectStatus::RequestSent { .. } => Some("Request sent"),
        DirectStatus::Joining => Some("Setting up…"),
        DirectStatus::Active if paused => Some("Paused"),
        DirectStatus::Active => None,
    }
}

/// How many more messages may ride our request before the other person accepts
/// (`None`: not a request we sent). `ours` counts our posts in the log. PURE.
pub(crate) fn request_room(summary: &DirectSummary, ours: usize) -> Option<usize> {
    match summary.status {
        DirectStatus::RequestSent { .. } => Some(REQUEST_MESSAGES.saturating_sub(ours)),
        _ => None,
    }
}

/// The spaces (in rail order) whose roster holds `peer`. PURE.
pub(crate) fn shared_spaces(
    members: &HashMap<SpaceId, Vec<IdentityId>>,
    spaces: &[SpaceId],
    peer: &IdentityId,
) -> Vec<SpaceId> {
    spaces
        .iter()
        .filter(|s| members.get(*s).is_some_and(|roster| roster.contains(peer)))
        .cloned()
        .collect()
}

/// Someone the New message dialog offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub(crate) identity: IdentityId,
    pub(crate) name: String,
    /// The spaces you share, in rail order (it tells two people of the same name apart).
    pub(crate) shared: Vec<SpaceId>,
}

/// Everyone we share a space with, except ourselves and people we blocked, whose
/// name contains `query` (any case), sorted by name. PURE.
pub(crate) fn candidates(
    members: &HashMap<SpaceId, Vec<IdentityId>>,
    spaces: &[SpaceId],
    me: &IdentityId,
    blocked: &HashSet<IdentityId>,
    name_of: impl Fn(&IdentityId) -> String,
    query: &str,
) -> Vec<Candidate> {
    let query = query.trim().to_lowercase();
    let mut seen: BTreeSet<IdentityId> = BTreeSet::new();
    for space in spaces {
        if let Some(roster) = members.get(space) {
            seen.extend(roster.iter().cloned());
        }
    }
    let mut out: Vec<Candidate> = seen
        .into_iter()
        .filter(|id| id != me && !blocked.contains(id))
        .map(|identity| Candidate {
            name: name_of(&identity),
            shared: shared_spaces(members, spaces, &identity),
            identity,
        })
        .filter(|c| query.is_empty() || c.name.to_lowercase().contains(&query))
        .collect();
    out.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.identity.cmp(&b.identity))
    });
    out
}

/// The runner's policy from the saved settings (unparseable entries are skipped). PURE.
pub(crate) fn policy_from(settings: &Settings) -> DirectPolicy {
    DirectPolicy {
        blocked: settings
            .blocked
            .iter()
            .filter_map(|hex| profile::identity_from_hex(hex))
            .collect(),
        closed_spaces: settings
            .dm_closed_spaces
            .iter()
            .filter_map(|hex| SpaceId::from_hex(hex))
            .collect(),
    }
}

/// The badge on the rail's Direct messages button: unread messages in every
/// conversation plus requests waiting for an answer. PURE.
pub(crate) fn rail_badge(
    directs: &HashMap<SpaceId, DirectSummary>,
    unread: &HashMap<SpaceId, HashMap<ChannelId, u32>>,
) -> u32 {
    directs.values().fold(0u32, |sum, d| {
        let n = if matches!(d.status, DirectStatus::RequestReceived { .. }) {
            1
        } else {
            unread.get(&d.conversation).map_or(0, |per| {
                per.values().fold(0u32, |a, b| a.saturating_add(*b))
            })
        };
        sum.saturating_add(n)
    })
}

/// The requests waiting for our answer, newest first (the inbox's "Needs you"). PURE.
pub(crate) fn waiting_requests(directs: &HashMap<SpaceId, DirectSummary>) -> Vec<DirectSummary> {
    let mut list: Vec<DirectSummary> = directs
        .values()
        .filter(|d| matches!(d.status, DirectStatus::RequestReceived { .. }))
        .cloned()
        .collect();
    let received = |d: &DirectSummary| match d.status {
        DirectStatus::RequestReceived { received_ms, .. } => received_ms,
        _ => d.created_ms,
    };
    list.sort_by(|a, b| {
        received(b)
            .cmp(&received(a))
            .then_with(|| a.conversation.cmp(&b.conversation))
    });
    list
}

/// The list's order: note to self, then requests, then conversations; inside a
/// group the newest activity first. `activity` is the newest message's wall clock
/// (else when this device learned of the conversation). PURE.
pub(crate) fn ordered(mut rows: Vec<(SpaceId, RowKind, u64)>) -> Vec<(SpaceId, RowKind, u64)> {
    let rank = |k: RowKind| match k {
        RowKind::Note => 0,
        RowKind::Request => 1,
        RowKind::Conversation => 2,
    };
    rows.sort_by(|a, b| {
        rank(a.1)
            .cmp(&rank(b.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
    });
    rows
}

/// The text of a message for a one-line preview (a request's first messages, the
/// list's newest line). PURE.
pub(crate) fn preview_text(message: &Message) -> String {
    match &message.content {
        Content::Post(post) if !post.text.trim().is_empty() => {
            post.text.split_whitespace().collect::<Vec<_>>().join(" ")
        }
        Content::Post(post) if !post.attachments.is_empty() => "Sent a file".to_string(),
        _ => String::new(),
    }
}

// ============================================================================
// Reading the app's state
// ============================================================================

/// Whether `space` is a direct conversation (known from the runner's list, or
/// from its context). Untracked: safe in event handlers.
pub(crate) fn is_direct(ui: Ui, space: &SpaceId) -> bool {
    ui.directs.peek().contains_key(space)
        || ui
            .contexts
            .peek()
            .get(space)
            .is_some_and(|c| c.direct.is_some())
}

/// The conversation's summary (tracked: re-renders when it changes).
pub(crate) fn summary(ui: Ui, space: &SpaceId) -> Option<DirectSummary> {
    ui.directs.read().get(space).cloned()
}

/// The conversation's title: the other person's name, or "Note to self".
pub(crate) fn title(ui: Ui, summary: &DirectSummary) -> String {
    let me = ui.session.read().as_ref().map(|s| s.me.clone());
    if me.as_ref() == Some(&summary.peer) {
        "Note to self".to_string()
    } else {
        crate::roles_ui::display_name(ui, &summary.peer)
    }
}

/// A person's colour and avatar (the profile, else the identity-derived look).
fn look(ui: Ui, identity: &IdentityId) -> (String, Option<harmony_runner::AvatarImage>) {
    match ui.profiles.read().get(identity) {
        Some(p) => (p.color.clone(), p.avatar.clone()),
        None => (profile::color_for_identity(identity), None),
    }
}

fn blocked_set(settings: &Settings) -> HashSet<IdentityId> {
    settings
        .blocked
        .iter()
        .filter_map(|hex| profile::identity_from_hex(hex))
        .collect()
}

/// Whether we blocked `identity` (tracked).
pub(crate) fn is_blocked(ui: Ui, identity: &IdentityId) -> bool {
    ui.settings
        .read()
        .blocked
        .contains(&profile::identity_hex(identity))
}

/// Whether we may message `identity`: a space we share (by the rosters we hold), or
/// a conversation we already have with them (tracked).
pub(crate) fn can_message(ui: Ui, identity: &IdentityId) -> bool {
    if ui.directs.read().values().any(|d| &d.peer == identity) {
        return true;
    }
    !shared_spaces(&ui.members.read(), &ui.spaces.read(), identity).is_empty()
}

/// Everyone we blocked (tracked).
pub(crate) fn blocked_now(ui: Ui) -> HashSet<IdentityId> {
    blocked_set(&ui.settings.read())
}

// ============================================================================
// Actions
// ============================================================================

/// Hand the saved policy to the runner (at start, and after every change).
pub(crate) async fn push_policy(ui: Ui) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    let policy = policy_from(&ui.settings.peek());
    if let Err(e) = session.handle.set_direct_policy(policy).await {
        tracing::warn!("set_direct_policy failed: {e}");
    }
}

/// At start: set the policy, then load every conversation's summary and newest
/// page of history.
pub(crate) async fn load_all(mut ui: Ui, session: &Session) {
    push_policy(ui).await;
    let Ok(list) = session.handle.direct_conversations().await else {
        return;
    };
    for summary in list {
        let conversation = summary.conversation.clone();
        ui.directs.write().insert(conversation.clone(), summary);
        ui.spaces.write().retain(|s| s != &conversation);
        if let Ok(Some(context)) = session.handle.space_context(conversation.clone()).await {
            ui.contexts.write().insert(conversation.clone(), context);
        }
        load_space_window(ui, &session.handle, &conversation, &session.me).await;
    }
}

/// Once a conversation's outbox is empty, its "Waiting for a shared space" marks
/// are stale: the held messages went out (the core sends them with no per-message
/// outcome, so no `MessageSent` clears them).
fn clear_waiting(mut ui: Ui, summary: &DirectSummary) {
    if summary.waiting > 0 {
        return;
    }
    let ids: Vec<harmony_core_types::MessageId> = {
        let statuses = ui.send_status.peek();
        ui.messages
            .peek()
            .get(&summary.conversation)
            .map(|list| {
                list.iter()
                    .filter(|m| matches!(statuses.get(&m.id), Some(SendStatus::Waiting)))
                    .map(|m| m.id.clone())
                    .collect()
            })
            .unwrap_or_default()
    };
    if !ids.is_empty() {
        let mut statuses = ui.send_status.write();
        for id in ids {
            statuses.remove(&id);
        }
    }
}

/// Re-read every summary: which shared spaces carry a conversation changes when
/// someone joins or leaves a space, which no `DirectChanged` reports.
pub(crate) async fn refresh_routes(mut ui: Ui, session: &Session) {
    if ui.directs.peek().is_empty() {
        return;
    }
    let Ok(list) = session.handle.direct_conversations().await else {
        return;
    };
    let changed: Vec<DirectSummary> = {
        let known = ui.directs.peek();
        list.into_iter()
            .filter(|s| known.get(&s.conversation).is_some_and(|k| k != s))
            .collect()
    };
    if changed.is_empty() {
        return;
    }
    for summary in &changed {
        clear_waiting(ui, summary);
    }
    let mut directs = ui.directs.write();
    for summary in changed {
        directs.insert(summary.conversation.clone(), summary);
    }
}

/// A conversation's summary changed (or a new one appeared).
pub(crate) async fn on_changed(mut ui: Ui, session: &Session, summary: DirectSummary) {
    let conversation = summary.conversation.clone();
    let fresh = !ui.directs.peek().contains_key(&conversation);
    let was_request = ui
        .directs
        .peek()
        .get(&conversation)
        .is_some_and(|d| matches!(d.status, DirectStatus::RequestReceived { .. }));
    let is_request = matches!(summary.status, DirectStatus::RequestReceived { .. });
    let peer = summary.peer.clone();
    let accepted_now = was_request && !is_request;
    clear_waiting(ui, &summary);
    ui.directs.write().insert(conversation.clone(), summary);
    // A conversation is never a space in the rail (its `SpaceJoined` may have come first).
    ui.spaces.write().retain(|s| s != &conversation);
    if fresh || accepted_now {
        if let Ok(Some(context)) = session.handle.space_context(conversation.clone()).await {
            ui.contexts.write().insert(conversation.clone(), context);
        }
        load_space_window(ui, &session.handle, &conversation, &session.me).await;
    }
    if fresh && peer != session.me && !ui.profiles.peek().contains_key(&peer) {
        if let Ok(opened) = session.handle.open_peer_profile(peer.clone()).await {
            if let Some(view) = opened.view {
                ui.profiles
                    .write()
                    .insert(peer.clone(), verify::displayable(view));
            }
        }
    }
    if fresh && is_request && peer != session.me {
        let name = crate::roles_ui::display_name(ui, &peer);
        a11y::announce(
            ui,
            a11y::Announcement::polite(format!("{name} wants to message you")),
        );
    }
}

/// A conversation is gone (deleted here, blocked, or removed by the runner).
pub(crate) fn on_removed(mut ui: Ui, conversation: &SpaceId) {
    ui.directs.write().remove(conversation);
    drop_space_messages(ui, conversation);
    ui.contexts.write().remove(conversation);
    ui.unread.write().remove(conversation);
    ui.mentions.write().remove(conversation);
    ui.members.write().remove(conversation);
    ui.typing.write().remove(conversation);
    forget_read_markers(ui, conversation);
    if ui.selected.peek().as_ref() == Some(conversation) {
        ui.selected.set(None);
    }
}

/// Open the conversation with `peer` (ourselves: the note to self), starting it if
/// there is none. Runs detached: closing the dialog that asked must not cancel it.
pub(crate) fn open_with(mut ui: Ui, peer: IdentityId) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    ui.profile_card.set(None);
    ui.user_menu.set(None);
    if *ui.modal.peek() == Modal::NewMessage {
        ui.modal.set(Modal::None);
    }
    dioxus::core::spawn_forever(async move {
        match session.handle.start_direct(peer.clone()).await {
            Ok(conversation) => {
                if !ui.directs.peek().contains_key(&conversation) {
                    if let Ok(list) = session.handle.direct_conversations().await {
                        if let Some(summary) =
                            list.into_iter().find(|s| s.conversation == conversation)
                        {
                            on_changed(ui, &session, summary).await;
                        }
                    }
                }
                select_space(ui, conversation);
                a11y::focus_id(crate::COMPOSER_INPUT_ID);
            }
            Err(RunnerError::Engine(EngineError::NoSharedSpace(_))) => {
                let name = crate::roles_ui::display_name(ui, &peer);
                show_notice(
                    ui,
                    format!("You and {name} share no space, so you can't message them."),
                );
            }
            Err(e) => show_notice(ui, format!("Couldn't open the conversation: {e}")),
        }
    });
}

/// Accept a request: the conversation opens for both people.
pub(crate) fn accept(ui: Ui, conversation: SpaceId) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    dioxus::core::spawn_forever(async move {
        if let Err(e) = session.handle.accept_direct(conversation).await {
            show_notice(ui, format!("Couldn't accept the request: {e}"));
        }
    });
}

/// Delete a conversation or a request from this device. Nobody is told.
pub(crate) fn delete(ui: Ui, conversation: SpaceId) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    dioxus::core::spawn_forever(async move {
        match session.handle.remove_direct(conversation.clone()).await {
            Ok(()) => on_removed(ui, &conversation),
            Err(e) => show_notice(ui, format!("Couldn't delete the conversation: {e}")),
        }
    });
}

/// Block `peer`: save it, hand the runner the new policy, delete any conversation
/// or request with them, and silence them in a call. Nobody is told.
pub(crate) fn block(ui: Ui, peer: IdentityId) {
    let hex = profile::identity_hex(&peer);
    update_settings(ui, |s| {
        s.blocked.insert(hex);
    });
    let conversations: Vec<SpaceId> = ui
        .directs
        .peek()
        .values()
        .filter(|d| d.peer == peer)
        .map(|d| d.conversation.clone())
        .collect();
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    let name = crate::roles_ui::display_name(ui, &peer);
    dioxus::core::spawn_forever(async move {
        push_policy(ui).await;
        for conversation in conversations {
            match session.handle.remove_direct(conversation.clone()).await {
                Ok(()) => on_removed(ui, &conversation),
                Err(e) => tracing::warn!("remove_direct on block failed: {e}"),
            }
        }
        // Silent in any call now; `start_call` keeps it so for later calls.
        let _ = session.handle.set_volume(peer, 0.0).await;
        show_notice(ui, format!("You blocked {name}."));
    });
}

/// Unblock `peer`: they can send a request again, and their call volume returns.
pub(crate) fn unblock(ui: Ui, peer: IdentityId) {
    let hex = profile::identity_hex(&peer);
    let next = update_settings(ui, |s| {
        s.blocked.remove(&hex);
    });
    let gain = next.volumes.get(&hex).copied().unwrap_or(1.0);
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    dioxus::core::spawn_forever(async move {
        push_policy(ui).await;
        let _ = session.handle.set_volume(peer, gain).await;
    });
}

/// Allow or refuse message requests from the members of `space`.
pub(crate) fn set_requests_from(ui: Ui, space: &SpaceId, allowed: bool) {
    let hex = space.to_hex();
    update_settings(ui, |s| {
        if allowed {
            s.dm_closed_spaces.remove(&hex);
        } else {
            s.dm_closed_spaces.insert(hex);
        }
    });
    spawn(async move { push_policy(ui).await });
}

/// Load every space's roster (the New message dialog lists people from all of them;
/// the members sidebar only loads the open space's).
async fn load_rosters(ui: Ui) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    let spaces = ui.spaces.peek().clone();
    for space in spaces {
        refresh_members(ui, &session.handle, &space).await;
    }
}

// ============================================================================
// Components
// ============================================================================

/// The side pane's list (the Home slot, R5): Note to self, requests, conversations.
#[component]
pub(crate) fn DirectList() -> Element {
    let ui = use_context::<Ui>();
    let Some(me) = ui.session.read().as_ref().map(|s| s.me.clone()) else {
        return rsx! {};
    };
    let directs = ui.directs.read().clone();
    let messages = ui.messages.read();
    let selected = ui.selected.read().clone();
    let unread = ui.unread.read().clone();
    let has_note = directs.values().any(|d| d.peer == me);
    let rows = ordered(
        directs
            .values()
            .map(|d| {
                let newest = messages
                    .get(&d.conversation)
                    .and_then(|list| list.last())
                    .map_or(d.created_ms, |m| m.time.wall_clock_ms);
                (d.conversation.clone(), row_kind(d, &me), newest)
            })
            .collect(),
    );
    // Each row: (conversation, kind, title, sub-line, unread).
    let mut items: Vec<(SpaceId, RowKind, String, String, u32, IdentityId)> = Vec::new();
    for (conversation, kind, _) in &rows {
        let Some(d) = directs.get(conversation) else {
            continue;
        };
        let title = if kind == &RowKind::Note {
            "Note to self".to_string()
        } else {
            crate::roles_ui::display_name(ui, &d.peer)
        };
        let sub = match row_hint(d, &me) {
            Some(hint) => hint.to_string(),
            None => messages
                .get(conversation)
                .and_then(|list| list.iter().rev().map(preview_text).find(|t| !t.is_empty()))
                .unwrap_or_default(),
        };
        let count = unread.get(conversation).map_or(0, |per| {
            per.values().fold(0u32, |a, b| a.saturating_add(*b))
        });
        items.push((
            conversation.clone(),
            *kind,
            title,
            sub,
            count,
            d.peer.clone(),
        ));
    }
    drop(messages);
    let note_me = me.clone();
    rsx! {
        div { class: "rail-channels dm-list",
            div { class: "rail-channels-head",
                h3 { class: "rail-heading", id: "dm-list-heading", "Direct messages" }
                button {
                    class: "rail-channel-add",
                    title: "New message",
                    aria_label: "New message",
                    onclick: move |_| ui.modal.clone().set(Modal::NewMessage),
                    Icon { name: IconName::Pencil, size: 15 }
                }
            }
            ul { class: "rail-channel-list", "aria-labelledby": "dm-list-heading",
                // The note to self is always offered, even before its first message.
                if !has_note {
                    li { class: "rail-channel dm-row",
                        button {
                            class: "rail-channel-open",
                            onclick: move |_| open_with(ui, note_me.clone()),
                            span { class: "dm-avatar dm-note", aria_hidden: "true", Icon { name: IconName::Pencil, size: 14 } }
                            span { class: "dm-text",
                                span { class: "rail-name", "Note to self" }
                                span { class: "dm-sub", "For you and your devices" }
                            }
                        }
                    }
                }
                for (conversation, kind, title, sub, count, peer) in items {
                    {
                        let is_open = selected.as_ref() == Some(&conversation);
                        let mut class = String::from("rail-channel dm-row");
                        if is_open {
                            class.push_str(" selected");
                        }
                        if count > 0 || kind == RowKind::Request {
                            class.push_str(" unread");
                        }
                        let key = conversation.to_hex();
                        let open = conversation.clone();
                        let (color, avatar) = look(ui, &peer);
                        let initial = profile::avatar_initial(&title, &peer);
                        let mut label = title.clone();
                        if !sub.is_empty() {
                            label.push_str(&format!(", {sub}"));
                        }
                        if count > 0 {
                            label.push_str(&format!(", {count} unread"));
                        }
                        rsx! {
                            li { key: "{key}", class: "{class}",
                                button {
                                    class: "rail-channel-open",
                                    "aria-label": "{label}",
                                    "aria-current": if is_open { "page" } else { "false" },
                                    onclick: move |_| select_space(ui, open.clone()),
                                    match (kind, avatar) {
                                        (RowKind::Note, _) => rsx! {
                                            span { class: "dm-avatar dm-note", aria_hidden: "true", Icon { name: IconName::Pencil, size: 14 } }
                                        },
                                        (_, Some(image)) => {
                                            let uri = crate::file_asset::avatar_src(&image);
                                            rsx! { img { class: "dm-avatar", src: "{uri}", alt: "", aria_hidden: "true" } }
                                        }
                                        (_, None) => rsx! {
                                            span { class: "dm-avatar", style: "background:{color}", aria_hidden: "true", "{initial}" }
                                        },
                                    }
                                    span { class: "dm-text",
                                        span { class: "rail-name", title: "{title}", "{title}" }
                                        if !sub.is_empty() {
                                            span { class: "dm-sub", "{sub}" }
                                        }
                                    }
                                    if count > 0 {
                                        span { class: "rail-mention", aria_hidden: "true",
                                            if count > 99 { "99+" } else { "{count}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if directs.values().all(|d| d.peer == me) {
                p { class: "side-pane-hint",
                    "Message anyone you share a space with. Messages wait on your device until one of theirs is online."
                }
            }
        }
    }
}

/// The top bar's title for a conversation: the person, and the one line that says
/// what is not normal (a request, a pause).
#[component]
pub(crate) fn DirectTitle(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let Some(summary) = summary(ui, &space) else {
        return rsx! {};
    };
    let Some(me) = ui.session.read().as_ref().map(|s| s.me.clone()) else {
        return rsx! {};
    };
    let name = title(ui, &summary);
    let note = summary.peer == me;
    let line = state_line(&summary, &me, &name);
    // The chip says it in a word; the sentence is its tooltip and accessible name.
    let chip = row_hint(&summary, &me).unwrap_or_default();
    let verified = !note && verify::is_verified(ui, &summary.peer);
    let warn = is_paused(&summary, &me)
        || matches!(
            summary.status,
            DirectStatus::RequestSent { expired: true, .. }
        );
    let peer = summary.peer.clone();
    rsx! {
        h1 { class: "topbar-title",
            // The name opens the person: the profile drawer on a phone or a narrow
            // window (the iPhone design's Person sheet), their card on a wide one.
            button {
                class: "topbar-channel topbar-person",
                title: if note { "About your notes" } else { "About this conversation" },
                onclick: move |_| open_person(ui, peer.clone()),
                Icon { name: if note { IconName::Pencil } else { IconName::MessageSquare }, size: 20 }
                span { class: "topbar-name", "{name}" }
                if verified {
                    verify::VerifiedBadge { class: "topbar-verified", label: "Verified".to_string() }
                }
            }
        }
        if let Some(line) = line {
            span {
                class: if warn { "status-chip warn dm-state" } else { "status-chip neutral dm-state" },
                role: "status",
                title: "{line}",
                aria_label: "{line}",
                span { class: "status-chip-dot", aria_hidden: "true" }
                "{chip}"
            }
        }
        div { class: "topbar-spacer" }
    }
}

/// The width below which the conversation's profile is a drawer (main.css's
/// `max-width: 1099px` block, where the member list becomes one).
const PROFILE_DRAWER_QUERY: &str = "(max-width: 1099px)";

/// Show who a conversation is with: the profile drawer where the profile column is
/// one (a phone, a narrow window), else their profile card. The note to self has no
/// card, so it always uses the column.
pub(crate) fn open_person(mut ui: Ui, peer: IdentityId) {
    let note = ui.session.peek().as_ref().is_some_and(|s| s.me == peer);
    spawn(async move {
        let js = format!("return window.matchMedia('{PROFILE_DRAWER_QUERY}').matches;");
        let narrow = document::eval(&js)
            .await
            .ok()
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if narrow {
            ui.nav_drawer.set(false);
            ui.members_drawer.set(true);
        } else if !note {
            open_profile_card(ui, peer);
        } else if ui.settings.peek().members_pane_compact {
            crate::layout::toggle_compact(ui, crate::layout::PaneSide::Members);
        }
    });
}

/// Replaces the composer while a request we received waits for an answer: who is
/// asking, through which space, the first messages (text only), and Accept /
/// Delete / Block.
#[component]
pub(crate) fn RequestBar(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let mut confirm_block = use_signal(|| false);
    let Some(summary) = summary(ui, &space) else {
        return rsx! {};
    };
    let DirectStatus::RequestReceived { via, preview, .. } = &summary.status else {
        return rsx! {};
    };
    let name = title(ui, &summary);
    let via_name = space_label(ui, via);
    let lines: Vec<String> = preview
        .iter()
        .map(preview_text)
        .filter(|t| !t.is_empty())
        .collect();
    let (accept_id, delete_id, peer) = (space.clone(), space.clone(), summary.peer.clone());
    rsx! {
        section { class: "dm-request", "aria-labelledby": "dm-request-title",
            h2 { class: "dm-request-title", id: "dm-request-title", "{name} wants to message you" }
            p { class: "dm-request-text",
                "You both are in {via_name}. They won't know you've seen this unless you accept."
            }
            if !lines.is_empty() {
                ul { class: "dm-request-preview", "aria-label": "Their first messages",
                    for (i, line) in lines.iter().enumerate() {
                        li { key: "{i}", "{line}" }
                    }
                }
            }
            if confirm_block() {
                div { class: "dm-confirm", role: "alertdialog", "aria-labelledby": "dm-block-q",
                    p { id: "dm-block-q",
                        "Block {name}? Their request is deleted, they can't send you another, and their posts in your spaces are hidden. They are not told."
                    }
                    div { class: "modal-actions",
                        button { class: "btn-ghost", onclick: move |_| confirm_block.set(false), "Cancel" }
                        button {
                            class: "btn-danger",
                            onclick: move |_| block(ui, peer.clone()),
                            "Block"
                        }
                    }
                }
            } else {
                div { class: "dm-request-actions",
                    button { class: "btn-accent", onclick: move |_| accept(ui, accept_id.clone()), "Accept" }
                    button { class: "btn-ghost", onclick: move |_| delete(ui, delete_id.clone()), "Delete" }
                    button { class: "btn-ghost danger-text", onclick: move |_| confirm_block.set(true), "Block" }
                }
            }
        }
    }
}

/// The note under the composer while our request waits: how many more messages
/// ride it. Renders nothing otherwise.
#[component]
pub(crate) fn RequestNote(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let Some(summary) = summary(ui, &space) else {
        return rsx! {};
    };
    let Some(me) = ui.session.read().as_ref().map(|s| s.me.clone()) else {
        return rsx! {};
    };
    let ours = ui.messages.read().get(&space).map_or(0, |list| {
        list.iter()
            .filter(|m| m.author == me && matches!(m.content, Content::Post(_)))
            .count()
    });
    let Some(room) = request_room(&summary, ours) else {
        return rsx! {};
    };
    let name = title(ui, &summary);
    let text = match room {
        0 => format!("That's {REQUEST_MESSAGES} messages. You can send more once {name} accepts."),
        1 => format!("You can send 1 more message before {name} accepts."),
        n => format!("You can send {n} more messages before {name} accepts."),
    };
    rsx! {
        p { class: "dm-request-note", role: "status", "{text}" }
    }
}

/// The right-hand column of a conversation: who it is with, the spaces you share,
/// and Block / Delete.
#[component]
pub(crate) fn DirectProfile(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let mut confirm = use_signal(|| None::<bool>); // Some(true) = block, Some(false) = delete
    let Some(summary) = summary(ui, &space) else {
        return rsx! { aside { class: "members" } };
    };
    let Some(me) = ui.session.read().as_ref().map(|s| s.me.clone()) else {
        return rsx! {};
    };
    let note = summary.peer == me;
    let name = title(ui, &summary);
    let person = crate::roles_ui::display_name(ui, &summary.peer);
    let (color, avatar) = look(ui, &summary.peer);
    let initial = profile::avatar_initial(&person, &summary.peer);
    let status = ui
        .profiles
        .read()
        .get(&summary.peer)
        .map(|p| p.status.clone())
        .unwrap_or_default();
    let shared = shared_spaces(&ui.members.read(), &ui.spaces.read(), &summary.peer);
    let routes: HashSet<SpaceId> = summary.routes.iter().cloned().collect();
    let blocked = is_blocked(ui, &summary.peer);
    let (card_id, block_id, unblock_id, delete_id) = (
        summary.peer.clone(),
        summary.peer.clone(),
        summary.peer.clone(),
        space.clone(),
    );
    rsx! {
        aside { class: "members dm-profile", "aria-label": "About this conversation",
            div { class: "dm-profile-head",
                button {
                    class: "dm-profile-avatar",
                    title: "View profile",
                    "aria-label": "View {person}'s profile",
                    onclick: move |_| open_profile_card(ui, card_id.clone()),
                    match avatar {
                        Some(image) => {
                            let uri = crate::file_asset::avatar_src(&image);
                            rsx! { img { class: "card-avatar avatar-img", src: "{uri}", alt: "" } }
                        }
                        None => rsx! {
                            span { class: "card-avatar", style: "background:{color}", "{initial}" }
                        },
                    }
                }
                div { class: "profile-card-name", style: "{a11y::name_style(&color)}", "{name}" }
                if !status.is_empty() && !note {
                    div { class: "profile-card-status", "{status}" }
                }
            }
            if note {
                p { class: "dm-profile-text",
                    "Notes, links and files for yourself. Every device linked to your account sees them; nobody else can."
                }
            } else {
                h3 { class: "rail-heading", "Spaces you share" }
                if shared.is_empty() {
                    p { class: "dm-profile-text",
                        "None right now. Messages wait on this device until you share a space again."
                    }
                } else {
                    ul { class: "dm-shared",
                        for s in shared {
                            {
                                let label = space_label(ui, &s);
                                let carries = routes.contains(&s);
                                let key = s.to_hex();
                                let open = s.clone();
                                rsx! {
                                    li { key: "{key}",
                                        button {
                                            class: "dm-shared-row",
                                            title: if carries { "Carries this conversation" } else { "" },
                                            onclick: move |_| select_space(ui, open.clone()),
                                            crate::nav::SpaceAvatar { space: s.clone(), class: "dm-shared-icon".to_string() }
                                            span { "{label}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            match confirm() {
                Some(is_block) => {
                    let question = if is_block {
                        format!("Block {person}? This conversation is deleted from this device, they can't message you again, and their posts in your spaces are hidden. They are not told.")
                    } else {
                        "Delete this conversation from this device? The other person keeps their copy.".to_string()
                    };
                    let (block_peer, delete_conv) = (block_id.clone(), delete_id.clone());
                    rsx! {
                        div { class: "dm-confirm", role: "alertdialog", "aria-labelledby": "dm-confirm-q",
                            p { id: "dm-confirm-q", "{question}" }
                            div { class: "modal-actions",
                                button { class: "btn-ghost", onclick: move |_| confirm.set(None), "Cancel" }
                                button {
                                    class: "btn-danger",
                                    onclick: move |_| {
                                        confirm.set(None);
                                        if is_block {
                                            block(ui, block_peer.clone());
                                        } else {
                                            delete(ui, delete_conv.clone());
                                        }
                                    },
                                    if is_block { "Block" } else { "Delete" }
                                }
                            }
                        }
                    }
                }
                None => rsx! {
                    div { class: "dm-profile-actions",
                        if !note {
                            if blocked {
                                button { class: "btn-ghost", onclick: move |_| unblock(ui, unblock_id.clone()), "Unblock" }
                            } else {
                                button { class: "btn-ghost danger-text", onclick: move |_| confirm.set(Some(true)), "Block" }
                            }
                        }
                        button { class: "btn-ghost", onclick: move |_| confirm.set(Some(false)), "Delete conversation" }
                    }
                },
            }
        }
    }
}

/// The New message dialog: everyone you share a space with, searchable, each with
/// the spaces you share (so two people of the same name can be told apart).
#[component]
pub(crate) fn NewMessageModal() -> Element {
    let ui = use_context::<Ui>();
    let mut query = use_signal(String::new);
    // Rosters of every space (the sidebar only loads the open space's).
    use_future(move || async move { load_rosters(ui).await });
    let Some(me) = ui.session.read().as_ref().map(|s| s.me.clone()) else {
        return rsx! {};
    };
    let spaces = ui.spaces.read().clone();
    let blocked = blocked_now(ui);
    let list = candidates(
        &ui.members.read(),
        &spaces,
        &me,
        &blocked,
        |id| crate::roles_ui::display_name(ui, id),
        &query.read(),
    );
    let close = move |_| ui.modal.clone().set(Modal::None);
    let note_me = me.clone();
    let show_note = {
        let q = query.read().trim().to_lowercase();
        q.is_empty() || "note to self".contains(&q)
    };
    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal dm-new",
                id: "dm-new-dialog",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": "dm-new-title",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if a11y::is_escape(&e) {
                        ui.modal.clone().set(Modal::None);
                    }
                },
                a11y::FocusScope { id: "dm-new-dialog", kind: a11y::ScopeKind::Dialog }
                h3 { id: "dm-new-title", "New message" }
                p { class: "settings-hint", "You can message people you share a space with." }
                input {
                    class: "dm-new-search",
                    r#type: "search",
                    placeholder: "Find a person",
                    "aria-label": "Find a person",
                    value: "{query}",
                    oninput: move |e| query.set(e.value()),
                }
                ul { class: "dm-new-list", "aria-label": "People",
                    if show_note {
                        li {
                            button {
                                class: "member-row",
                                onclick: move |_| open_with(ui, note_me.clone()),
                                span { class: "dm-avatar dm-note", aria_hidden: "true", Icon { name: IconName::Pencil, size: 14 } }
                                span { class: "dm-text",
                                    span { class: "member-name", "Note to self" }
                                    span { class: "dm-sub", "For you and your devices" }
                                }
                            }
                        }
                    }
                    for c in list {
                        {
                            let (color, avatar) = look(ui, &c.identity);
                            let initial = profile::avatar_initial(&c.name, &c.identity);
                            let shared = c
                                .shared
                                .iter()
                                .map(|s| space_label(ui, s))
                                .collect::<Vec<_>>()
                                .join(", ");
                            let key = profile::identity_hex(&c.identity);
                            let who = c.identity.clone();
                            rsx! {
                                li { key: "{key}",
                                    button {
                                        class: "member-row",
                                        "aria-label": "{c.name}, in {shared}",
                                        onclick: move |_| open_with(ui, who.clone()),
                                        match avatar {
                                            Some(image) => {
                                                let uri = crate::file_asset::avatar_src(&image);
                                                rsx! { img { class: "dm-avatar", src: "{uri}", alt: "" } }
                                            }
                                            None => rsx! {
                                                span { class: "dm-avatar", style: "background:{color}", aria_hidden: "true", "{initial}" }
                                            },
                                        }
                                        span { class: "dm-text",
                                            span { class: "member-name", style: "{a11y::name_style(&color)}", "{c.name}" }
                                            span { class: "dm-sub", "{shared}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if spaces.is_empty() {
                    p { class: "settings-hint", "Join a space first: you can message the people in it." }
                }
                div { class: "modal-actions",
                    button { class: "btn-ghost", onclick: close, "Close" }
                }
            }
        }
    }
}

/// Posts by people we blocked, folded into one line per group (display only).
#[component]
pub(crate) fn BlockedGroup(count: usize, reveal: EventHandler<()>) -> Element {
    let text = if count == 1 {
        "1 message from someone you blocked".to_string()
    } else {
        format!("{count} messages from someone you blocked")
    };
    rsx! {
        div { class: "msg-system dm-blocked",
            span { class: "msg-system-text", "{text}" }
            button { class: "msg-action ghost", onclick: move |_| reveal.call(()), "Show" }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_core_types::{MessageId, Post, SendTime};

    fn id(n: u8) -> IdentityId {
        IdentityId([n; 32])
    }

    fn sp(n: u8) -> SpaceId {
        SpaceId([n; 32])
    }

    fn summary(peer: u8, status: DirectStatus, routes: Vec<SpaceId>) -> DirectSummary {
        DirectSummary {
            conversation: sp(100 + peer),
            peer: id(peer),
            status,
            routes,
            waiting: 0,
            created_ms: 0,
        }
    }

    fn active() -> DirectStatus {
        DirectStatus::Active
    }

    #[test]
    fn the_note_to_self_is_never_paused_and_says_nothing() {
        let note = summary(1, active(), vec![]);
        assert!(!is_paused(&note, &id(1)));
        assert_eq!(state_line(&note, &id(1), "Me"), None);
        assert_eq!(row_hint(&note, &id(1)), None);
        assert_eq!(row_kind(&note, &id(1)), RowKind::Note);
    }

    #[test]
    fn no_shared_space_pauses_a_conversation() {
        let me = id(1);
        let paused = summary(2, active(), vec![]);
        assert!(is_paused(&paused, &me));
        assert_eq!(row_hint(&paused, &me), Some("Paused"));
        assert!(state_line(&paused, &me, "Sam")
            .is_some_and(|l| l.starts_with("Paused") && l.contains("Sam")));
        let carried = summary(2, active(), vec![sp(7)]);
        assert!(!is_paused(&carried, &me));
        assert_eq!(state_line(&carried, &me, "Sam"), None);
        assert_eq!(row_hint(&carried, &me), None);
    }

    #[test]
    fn requests_read_by_direction_and_age() {
        let me = id(1);
        let sent = summary(
            2,
            DirectStatus::RequestSent {
                sent_ms: 5,
                expired: false,
            },
            vec![sp(7)],
        );
        assert_eq!(row_hint(&sent, &me), Some("Request sent"));
        assert_eq!(row_kind(&sent, &me), RowKind::Conversation);
        let expired = summary(
            2,
            DirectStatus::RequestSent {
                sent_ms: 5,
                expired: true,
            },
            vec![sp(7)],
        );
        assert_eq!(row_hint(&expired, &me), Some("Not accepted"));
        let got = summary(
            3,
            DirectStatus::RequestReceived {
                via: sp(7),
                received_ms: 1,
                preview: vec![],
            },
            vec![sp(7)],
        );
        assert_eq!(row_kind(&got, &me), RowKind::Request);
        assert_eq!(row_hint(&got, &me), Some("Wants to message you"));
        assert_eq!(state_line(&got, &me, "Kim"), None);
    }

    #[test]
    fn a_request_holds_five_messages() {
        let sent = summary(
            2,
            DirectStatus::RequestSent {
                sent_ms: 0,
                expired: false,
            },
            vec![],
        );
        assert_eq!(request_room(&sent, 0), Some(5));
        assert_eq!(request_room(&sent, 4), Some(1));
        assert_eq!(request_room(&sent, 9), Some(0));
        assert_eq!(request_room(&summary(2, active(), vec![]), 0), None);
    }

    #[test]
    fn candidates_are_people_in_shared_spaces_minus_me_and_blocked() {
        let members = HashMap::from([
            (sp(1), vec![id(1), id(2), id(3)]),
            (sp(2), vec![id(1), id(3), id(4)]),
            (sp(3), vec![id(5)]),
        ]);
        let spaces = vec![sp(1), sp(2)];
        let blocked = HashSet::from([id(4)]);
        let names = |i: &IdentityId| match i.0[0] {
            2 => "bea".to_string(),
            3 => "Al".to_string(),
            _ => "zed".to_string(),
        };
        let list = candidates(&members, &spaces, &id(1), &blocked, names, "");
        let ids: Vec<IdentityId> = list.iter().map(|c| c.identity.clone()).collect();
        // Sorted by name, any case; 5 is in a space we are not listed in.
        assert_eq!(ids, vec![id(3), id(2)]);
        assert_eq!(list[0].shared, vec![sp(1), sp(2)]);
        assert_eq!(list[1].shared, vec![sp(1)]);
        let found = candidates(&members, &spaces, &id(1), &blocked, names, " BE ");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].identity, id(2));
    }

    #[test]
    fn the_list_puts_the_note_then_requests_then_newest() {
        let rows = vec![
            (sp(1), RowKind::Conversation, 10),
            (sp(2), RowKind::Request, 1),
            (sp(3), RowKind::Conversation, 30),
            (sp(4), RowKind::Note, 0),
        ];
        let order: Vec<SpaceId> = ordered(rows).into_iter().map(|r| r.0).collect();
        assert_eq!(order, vec![sp(4), sp(2), sp(3), sp(1)]);
    }

    #[test]
    fn the_rail_badge_counts_unread_and_open_requests() {
        let a = summary(2, active(), vec![sp(7)]);
        let b = summary(
            3,
            DirectStatus::RequestReceived {
                via: sp(7),
                received_ms: 1,
                preview: vec![],
            },
            vec![sp(7)],
        );
        let directs = HashMap::from([
            (a.conversation.clone(), a.clone()),
            (b.conversation.clone(), b.clone()),
        ]);
        let unread = HashMap::from([
            (
                a.conversation.clone(),
                HashMap::from([(ChannelId::GENERAL, 4)]),
            ),
            (sp(9), HashMap::from([(ChannelId::GENERAL, 50)])),
        ]);
        assert_eq!(rail_badge(&directs, &unread), 5);
    }

    #[test]
    fn waiting_requests_lists_only_requests_to_us_newest_first() {
        let request = |peer: u8, at: u64| {
            summary(
                peer,
                DirectStatus::RequestReceived {
                    via: sp(7),
                    received_ms: at,
                    preview: vec![],
                },
                vec![sp(7)],
            )
        };
        let older = request(2, 10);
        let newer = request(3, 20);
        let sent = summary(
            4,
            DirectStatus::RequestSent {
                sent_ms: 5,
                expired: false,
            },
            vec![sp(7)],
        );
        let open = summary(5, active(), vec![sp(7)]);
        let directs: HashMap<SpaceId, DirectSummary> = [older.clone(), newer.clone(), sent, open]
            .into_iter()
            .map(|d| (d.conversation.clone(), d))
            .collect();
        let order: Vec<SpaceId> = waiting_requests(&directs)
            .into_iter()
            .map(|d| d.conversation)
            .collect();
        assert_eq!(order, vec![newer.conversation, older.conversation]);
    }

    #[test]
    fn the_policy_reads_the_saved_sets() {
        let settings = Settings {
            blocked: BTreeSet::from([profile::identity_hex(&id(9)), "nonsense".to_string()]),
            dm_closed_spaces: BTreeSet::from([sp(3).to_hex()]),
            ..Settings::default()
        };
        let policy = policy_from(&settings);
        assert_eq!(policy.blocked, BTreeSet::from([id(9)]));
        assert_eq!(policy.closed_spaces, BTreeSet::from([sp(3)]));
    }

    #[test]
    fn a_preview_is_one_line_of_text() {
        let message = Message {
            id: MessageId([1; 32]),
            space: sp(1),
            author: id(2),
            time: SendTime {
                logical: 1,
                wall_clock_ms: 1,
            },
            content: Content::Post(Post {
                text: "hi\n  there".to_string(),
                ..Post::default()
            }),
            lifetime_ms: None,
        };
        assert_eq!(preview_text(&message), "hi there");
    }
}
