//! Pure-ish view helpers the components call: space-list bookkeeping, the
//! display fold, notices, and the small `Ui`-mutating actions. No `rsx!` here —
//! these are functions over the shared state in `crate::state`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Mutex;

use dioxus::prelude::*;

use harmony_core_types::{
    ChannelId, Content, IdentityId, Message, MessageId, PresenceState, SpaceId,
};
use harmony_media_cpal::DeviceSelection;
use harmony_runner::RunnerHandle;

use crate::state::*;
use crate::{paths, profile, settings};

/// Add `space` to the rail if it is not already there.
pub(crate) fn ensure_space_listed(mut ui: Ui, space: &SpaceId) {
    // A direct conversation is a space too, but never one in the rail.
    if crate::direct::is_direct(ui, space) {
        return;
    }
    if !ui.spaces.peek().contains(space) {
        ui.spaces.write().push(space.clone());
    }
}

/// Select `space` for viewing: switch to it, open the channel last viewed there
/// (else `#general`), mark that channel read, and leave Settings. The single place a
/// space becomes the active view.
pub(crate) fn select_space(mut ui: Ui, space: SpaceId) {
    let channel = channel_in_view_now(ui, &space);
    // A freshly opened space renders only its newest page again.
    ui.feed_window.set(crate::FEED_WINDOW_MESSAGES);
    ui.selected.set(Some(space.clone()));
    ui.show_settings.set(false);
    // Narrow windows and the iPhone: opening a conversation is like picking a
    // channel, so the drawer it was picked from closes. (Switching to a SPACE keeps
    // the drawer open, so a channel can be picked there next.)
    if crate::direct::is_direct(ui, &space) {
        ui.nav_drawer.set(false);
        ui.members_drawer.set(false);
    }
    view_channel(ui, &space, channel);
}

/// Open `channel` of `space` (selecting the space too) and mark it read.
pub(crate) fn select_channel(mut ui: Ui, space: SpaceId, channel: ChannelId) {
    let switching =
        ui.selected.peek().as_ref() != Some(&space) || channel_in_view_now(ui, &space) != channel;
    if switching {
        // A reply or edit draft belongs to the channel it was started in.
        ui.replying_to.set(None);
        ui.editing.set(None);
    }
    ui.selected_channel.write().insert(space.clone(), channel);
    ui.feed_window.set(crate::FEED_WINDOW_MESSAGES);
    if ui.selected.peek().as_ref() != Some(&space) {
        ui.selected.set(Some(space.clone()));
    }
    ui.show_settings.set(false);
    view_channel(ui, &space, channel);
}

/// The channel shown for `space`: the one last opened there while it is still
/// listed, else `#general` (it was deleted, or never chosen). PURE.
pub(crate) fn channel_in_view(
    chosen: &HashMap<SpaceId, ChannelId>,
    models: &HashMap<SpaceId, harmony_model::SpaceModel>,
    space: &SpaceId,
) -> ChannelId {
    chosen
        .get(space)
        .copied()
        .filter(|channel| {
            models
                .get(space)
                .is_some_and(|model| model.channels.contains(channel))
        })
        .unwrap_or(ChannelId::GENERAL)
}

/// [`channel_in_view`] over the live state, without subscribing the caller.
pub(crate) fn channel_in_view_now(ui: Ui, space: &SpaceId) -> ChannelId {
    channel_in_view(&ui.selected_channel.peek(), &ui.models.peek(), space)
}

/// Whether `channel` is a VOICE channel of `space`: the only kind the app offers
/// (and shows) a call in. Subscribes the caller.
pub(crate) fn is_voice_channel(ui: Ui, space: &SpaceId, channel: &ChannelId) -> bool {
    ui.models
        .read()
        .get(space)
        .is_some_and(|model| model.channels.is_voice(channel))
}

/// The name every new space's first voice channel gets.
pub(crate) const DEFAULT_VOICE_CHANNEL: &str = "General";

/// Give a space we just founded its first voice channel, so a call can start
/// without anyone creating one. Best-effort: a failure only means the founder
/// creates it by hand.
pub(crate) async fn add_default_voice_channel(session: &Session, space: &SpaceId) {
    let create = Content::Channel(harmony_core_types::ChannelChange::CreateVoice {
        name: DEFAULT_VOICE_CHANNEL.to_string(),
    });
    if let Err(e) = session.handle.send_op(space.clone(), create, None).await {
        tracing::warn!(?space, "could not create the first voice channel: {e}");
    }
}

/// The name of the channel in view in `space` (subscribes the caller, for a render).
pub(crate) fn channel_name_in_view(ui: Ui, space: &SpaceId) -> String {
    let models = ui.models.read();
    let channel = channel_in_view(&ui.selected_channel.read(), &models, space);
    models
        .get(space)
        .and_then(|model| model.channels.get(&channel))
        .map_or_else(|| ChannelId::GENERAL_NAME.to_string(), |c| c.name.clone())
}

/// The channel a message belongs to: a post's own channel. Other ops (edits,
/// deletes, reactions, emoji, calls, channel changes) are not lines of a channel.
pub(crate) fn post_channel(message: &Message) -> Option<ChannelId> {
    message.content.post().map(|post| post.channel)
}

/// The `Settings.last_read` key for one channel of a space.
pub(crate) fn read_key(space: &SpaceId, channel: &ChannelId) -> String {
    let hex: String = channel.0.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}#{hex}", space.to_hex())
}

/// What to call `space` in the interface: its context's name, else the name its
/// invite suggested while we join, else a short form of its id.
pub(crate) fn space_label(ui: Ui, space: &SpaceId) -> String {
    // A direct conversation is named after the other person.
    if let Some(summary) = ui.directs.read().get(space).cloned() {
        return crate::direct::title(ui, &summary);
    }
    if let Some(context) = ui.contexts.read().get(space) {
        return context.meta.name.clone();
    }
    if let Some(name) = ui.join_names.read().get(space) {
        return name.clone();
    }
    format!("space {}", space.short())
}

/// The persisted last-read watermark of `channel` in `space` (0 = nothing read).
pub(crate) fn read_marker(
    last_read: &BTreeMap<String, u64>,
    space: &SpaceId,
    channel: &ChannelId,
) -> u64 {
    last_read
        .get(&read_key(space, channel))
        .copied()
        .unwrap_or(0)
}

/// Mark `channel` of `space` read: clear its unread and mention badges and advance
/// its durable watermark to the newest logical clock loaded for the space.
pub(crate) fn view_channel(mut ui: Ui, space: &SpaceId, channel: ChannelId) {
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
        .map(|msgs| msgs.iter().map(|m| m.time.logical).max().unwrap_or(0))
        .unwrap_or(0);
    // Remember where the reader left off, for the feed's "new" divider (R3), unless
    // this is the channel already in view (a re-open must not move the divider).
    let marker = read_marker(&ui.settings.peek().last_read, space, &channel);
    let already = ui
        .new_since
        .peek()
        .as_ref()
        .is_some_and(|(s, c, _)| s == space && *c == channel);
    if !already {
        let next = new_divider_marker(marker, high).map(|m| (space.clone(), channel, m));
        ui.new_since.set(next);
    }
    mark_read(ui, space, &channel, high);
}

/// The watermark the "new" divider should sit above when a channel opens with read
/// marker `marker` and newest loaded clock `high`: `None` when nothing is new, or
/// when the channel was never read at all (a fresh join would put the divider above
/// the whole history). PURE.
pub(crate) fn new_divider_marker(marker: u64, high: u64) -> Option<u64> {
    (marker > 0 && high > marker).then_some(marker)
}

/// The sum of a space's per-channel counts over the channels it still lists,
/// leaving out `skip` (the channel in view, which reads as zero). PURE.
pub(crate) fn space_badge(
    counts: Option<&HashMap<ChannelId, u32>>,
    model: Option<&harmony_model::SpaceModel>,
    skip: Option<ChannelId>,
) -> u32 {
    let Some(counts) = counts else {
        return 0;
    };
    counts
        .iter()
        .filter(|(channel, _)| Some(**channel) != skip)
        .filter(|(channel, _)| model.is_none_or(|m| m.channels.contains(channel)))
        .map(|(_, n)| *n)
        .fold(0u32, u32::saturating_add)
}

/// One row in the aggregated mentions inbox: a single @-mention-of-me, with enough to
/// render the row and to JUMP to it (select the space + scroll to `#msg-<hex>`).
#[derive(Clone, PartialEq)]
pub(crate) struct MentionEntry {
    pub(crate) space: SpaceId,
    /// The channel the mention was posted in (to jump to it).
    pub(crate) channel: ChannelId,
    pub(crate) message_id: MessageId,
    pub(crate) author: IdentityId,
    /// A one-line preview of the message (built by the caller's `snippet_of`).
    pub(crate) snippet: String,
    /// The message's Lamport logical clock (the newest-first sort key).
    pub(crate) logical: u64,
    /// True while the mention is UNREAD — its logical clock is above its space's
    /// last-read watermark (so viewing the space clears the highlight, like the badge).
    pub(crate) unread: bool,
}

/// Max rows the mentions inbox holds (bounded so a long history never blows it up).
pub(crate) const MENTION_INBOX_CAP: usize = 50;

/// Collect recent @-mentions-of-`me` across ALL spaces into one flat, newest-first
/// list for the mentions inbox. A message qualifies when it mentions `me`
/// ([`harmony_model::mentions`]) and is NOT authored by `me`. A row is `unread` when
/// it is among its channel's newest mentions that the channel's mention BADGE
/// counts (`badges`, which the engine counts from its read mark, rule R17): so a
/// mention read on another of the person's devices is not highlighted here (Alex
/// 2026-12-29), and viewing a channel clears its highlights. Sorted newest-first by
/// `(logical, MessageId)` — a deterministic tie-break so the order is stable — and
/// capped at `cap`. PURE; `snippet_of` renders a one-line content preview.
pub(crate) fn collect_mentions(
    messages: &HashMap<SpaceId, Vec<Message>>,
    badges: &HashMap<SpaceId, HashMap<ChannelId, u32>>,
    me: &IdentityId,
    cap: usize,
    snippet_of: impl Fn(&Content) -> String,
) -> Vec<MentionEntry> {
    let mut out: Vec<MentionEntry> = Vec::new();
    for (space, list) in messages {
        for m in list {
            let Some(channel) = post_channel(m) else {
                continue;
            };
            if &m.author != me && harmony_model::mentions(m, me) {
                out.push(MentionEntry {
                    space: space.clone(),
                    channel,
                    message_id: m.id.clone(),
                    author: m.author.clone(),
                    snippet: snippet_of(&m.content),
                    logical: m.time.logical,
                    unread: false,
                });
            }
        }
    }
    // Newest first by logical clock; ties broken on the content-addressed id so the
    // order is identical on every render (and across peers).
    out.sort_by(|a, b| {
        b.logical
            .cmp(&a.logical)
            .then_with(|| b.message_id.0.cmp(&a.message_id.0))
    });
    // Each channel's newest `badge` mentions are the unread ones.
    let mut left: HashMap<(SpaceId, ChannelId), u32> = HashMap::new();
    for entry in &mut out {
        let n = left
            .entry((entry.space.clone(), entry.channel))
            .or_insert_with(|| {
                badges
                    .get(&entry.space)
                    .and_then(|per| per.get(&entry.channel))
                    .copied()
                    .unwrap_or(0)
            });
        if *n > 0 {
            entry.unread = true;
            *n -= 1;
        }
    }
    out.truncate(cap);
    out
}

/// The members-sidebar dot CSS class + tooltip for a member's combined automatic
/// presence (`online`) and manual status (`state`). Automatic reachability decides
/// FIRST: an OFFLINE member shows the plain offline dot and `unknown` (we have never
/// heard a beat) the faint unknown dot — in BOTH cases the manual `state` is IGNORED
/// (they are gone, so the overlay is meaningless). Only an ONLINE member's dot is
/// COLOURED by their manual `state`: Active = green (the plain online dot), Away =
/// amber, Dnd = red. A `None` state for an online member (a peer too old to advertise
/// one, or who never set one) is treated as `Active`. Pure + total; the offline-wins
/// and online-colours rules are unit-tested.
pub(crate) fn member_dot(
    online: Option<bool>,
    state: Option<PresenceState>,
) -> (&'static str, &'static str) {
    match online {
        Some(true) => match state.unwrap_or(PresenceState::Active) {
            PresenceState::Active => ("member-presence online", "online"),
            PresenceState::Away => ("member-presence away", "away"),
            PresenceState::Dnd => ("member-presence dnd", "do not disturb"),
        },
        Some(false) => ("member-presence offline", "offline"),
        None => ("member-presence unknown", "unknown"),
    }
}

/// Advance the durable last-read watermark for `channel` of `space` to `logical`
/// (FORWARD-only) and persist Settings. The mark-as-read primitive shared by
/// [`view_channel`] and the "message arrived in the channel I am viewing" path. A
/// no-op (no write) when the watermark would not move, so re-opening a channel with
/// no new messages does not churn the file. A save error is logged by
/// [`persist_settings`], never fatal.
pub(crate) fn mark_read(mut ui: Ui, space: &SpaceId, channel: &ChannelId, logical: u64) {
    // The engine's read mark (rule R17) names ops by number, so it moves even
    // when the Lamport watermark does not (a late post from an offline author).
    if let Some(session) = ui.session.peek().as_ref() {
        let handle = session.handle.clone();
        let (space, channel) = (space.clone(), *channel);
        dioxus::core::spawn_forever(async move {
            if let Err(e) = handle.mark_read(space, channel).await {
                tracing::warn!("could not mark a channel read: {e}");
            }
        });
    }
    let mut next = ui.settings.peek().clone();
    let entry = next.last_read.entry(read_key(space, channel)).or_insert(0);
    if logical <= *entry {
        return;
    }
    *entry = logical;
    ui.settings.set(next);
    persist_settings(ui);
}

/// How many of a channel's newest feed lines the app loads when it opens a space,
/// and again per "Show older messages" once the loaded ones are all shown. Larger
/// than [`crate::FEED_WINDOW_MESSAGES`] so the first widening needs no store read.
pub(crate) const HISTORY_PAGE_LINES: usize = 300;

/// The most lines past a channel's watermark read to seed its badges at startup.
/// A badge counts at most this many (a reader this far behind sees a large number
/// either way), so a huge backlog never costs a full read.
pub(crate) const BADGE_SCAN_LINES: usize = 10_000;

/// Load what the app shows of `space` (startup repopulation and `SpaceJoined`):
/// its space-wide ops (channel list, custom emoji, calls) and the newest
/// [`HISTORY_PAGE_LINES`] lines of every listed channel with the ops that target
/// them, NOT the whole history; then seed every channel's badges from its lines
/// past the watermark and mark held the files already on disk. Best-effort: a
/// failed read leaves that part empty, as a failed history load did.
pub(crate) async fn load_space_window(
    mut ui: Ui,
    handle: &RunnerHandle,
    space: &SpaceId,
    me: &IdentityId,
) {
    let Ok(meta) = handle.space_meta(space.clone()).await else {
        return;
    };
    let channels = harmony_model::fold_channels(&meta);
    let last_read = ui.settings.peek().last_read.clone();
    let mut loaded = meta;
    let mut more = Vec::new();
    let mut counts = Vec::new();
    let mut quoted: Vec<Message> = Vec::new();
    for channel in channels.iter() {
        if let Ok(page) = handle
            .history_page(space.clone(), channel.id, None, HISTORY_PAGE_LINES)
            .await
        {
            if page.more {
                more.push(channel.id);
            }
            quoted.extend(page.reply_targets);
            loaded.extend(page.messages);
        }
        // A read position kept before read marks named ops by number starts the
        // channel's mark (once; the runner ignores it when a mark exists).
        let marker = read_marker(&last_read, space, &channel.id);
        let _ = handle
            .seed_read_mark(space.clone(), channel.id, marker)
            .await;
        if let Ok(lines) = handle
            .unread_lines(space.clone(), channel.id, BADGE_SCAN_LINES)
            .await
        {
            counts.push((channel.id, badge_counts(&lines, &channel.id, me)));
        }
    }
    let mut seen = HashSet::new();
    loaded.retain(|m| seen.insert(m.id.clone()));
    let loaded = sort_for_display(loaded);
    seed_badges(ui, space, &counts);
    seed_files_held(ui, handle, &loaded).await;
    {
        let mut flags = ui.history_more.write();
        flags.retain(|(s, _)| s != space);
        flags.extend(more.into_iter().map(|channel| (space.clone(), channel)));
    }
    ui.reply_targets.write().insert(
        space.clone(),
        quoted.into_iter().map(|m| (m.id.clone(), m)).collect(),
    );
    set_space_history(ui, space, loaded);
}

/// The `(unread, mentions)` badge counts of `channel` over `lines` (its unread
/// feed lines, as the engine lists them by read mark, rule R17). PURE.
pub(crate) fn badge_counts(lines: &[Message], channel: &ChannelId, me: &IdentityId) -> (u32, u32) {
    (
        harmony_model::unread_in_channel(lines, channel, 0, me),
        harmony_model::mentions_in_channel(lines, channel, 0, me),
    )
}

/// Count `channel`'s badges again from the engine's unread lines (its read mark
/// changed on another of the person's devices). The channel in view keeps none.
pub(crate) async fn recount_channel(
    ui: Ui,
    handle: &RunnerHandle,
    space: &SpaceId,
    channel: ChannelId,
    me: &IdentityId,
) {
    let viewing =
        ui.selected.peek().as_ref() == Some(space) && channel_in_view_now(ui, space) == channel;
    let (u, m) = if viewing {
        (0, 0)
    } else {
        match handle
            .unread_lines(space.clone(), channel, BADGE_SCAN_LINES)
            .await
        {
            Ok(lines) => badge_counts(&lines, &channel, me),
            Err(_) => return,
        }
    };
    for (mut signal, count) in [(ui.unread, u), (ui.mentions, m)] {
        let mut map = signal.write();
        if count > 0 {
            map.entry(space.clone()).or_default().insert(channel, count);
        } else if let Some(per_channel) = map.get_mut(space) {
            per_channel.remove(&channel);
            if per_channel.is_empty() {
                map.remove(space);
            }
        }
    }
}

/// How long a channel's badges wait before they are counted again after a
/// message lands, so a catch-up burst costs one count, not one per message.
const BADGE_RECOUNT_DELAY_MS: u64 = 250;

/// Count `channel`'s badges in `space` again from the engine soon (a message
/// from someone else landed there while it is not in view). The engine's read
/// mark decides (rule R17), so the live badge always equals the one a restart
/// shows: a copy of a message we hold, or one another of our devices read, adds
/// nothing.
pub(crate) fn schedule_badge_recount(
    mut ui: Ui,
    session: &Session,
    space: &SpaceId,
    channel: ChannelId,
) {
    let first = {
        let mut due = ui.badge_recounts.write();
        let first = due.is_empty();
        due.insert((space.clone(), channel));
        first
    };
    if !first {
        return;
    }
    let handle = session.handle.clone();
    let me = session.me.clone();
    dioxus::core::spawn_forever(async move {
        tokio::time::sleep(std::time::Duration::from_millis(BADGE_RECOUNT_DELAY_MS)).await;
        let due = std::mem::take(&mut *ui.badge_recounts.write());
        for (space, channel) in due {
            recount_channel(ui, &handle, &space, channel, &me).await;
        }
    });
}

/// Load the next page of `channel`'s feed in `space` (the lines older than every
/// one already loaded, with the ops that target them) into the message list and
/// model. Returns how many lines it added. Called by "Show older messages" once
/// the loaded lines are all shown.
pub(crate) async fn load_older_page(
    mut ui: Ui,
    handle: &RunnerHandle,
    space: &SpaceId,
    channel: ChannelId,
) -> usize {
    // The oldest loaded line of the channel in the STORE's (logical, id) order.
    let cursor = ui.messages.peek().get(space).and_then(|list| {
        list.iter()
            .filter(|m| harmony_store::feed_channel(&m.content) == Some(channel))
            .map(|m| (m.time.logical, m.id.clone()))
            .min()
    });
    let Ok(page) = handle
        .history_page(space.clone(), channel, cursor, HISTORY_PAGE_LINES)
        .await
    else {
        return 0;
    };
    if !page.more {
        ui.history_more.write().remove(&(space.clone(), channel));
    }
    let lines = page
        .messages
        .iter()
        .filter(|m| harmony_store::feed_channel(&m.content) == Some(channel))
        .count();
    seed_files_held(ui, handle, &page.messages).await;
    ui.reply_targets
        .write()
        .entry(space.clone())
        .or_default()
        .extend(page.reply_targets.into_iter().map(|m| (m.id.clone(), m)));
    for message in page.messages {
        add_space_message(ui, space, message);
    }
    lines
}

/// Set the unread and mention badges of `space` from per-channel `(unread,
/// mentions)` counts. The BACKFILL path (startup repopulation + `SpaceJoined`):
/// unlike a live post it does NOT increment, it recomputes, so badges survive a
/// restart.
pub(crate) fn seed_badges(ui: Ui, space: &SpaceId, counts: &[(ChannelId, (u32, u32))]) {
    let mut unread = HashMap::new();
    let mut mentions = HashMap::new();
    for (channel, (u, m)) in counts {
        if *u > 0 {
            unread.insert(*channel, *u);
        }
        if *m > 0 {
            mentions.insert(*channel, *m);
        }
    }
    for (mut signal, counts) in [(ui.unread, unread), (ui.mentions, mentions)] {
        let mut map = signal.write();
        if counts.is_empty() {
            map.remove(space);
        } else {
            map.insert(space.clone(), counts);
        }
    }
}

/// Forget the persisted read watermarks of every channel of `space` (we left it).
pub(crate) fn forget_read_markers(mut ui: Ui, space: &SpaceId) {
    let prefix = format!("{}#", space.to_hex());
    let mut next = ui.settings.peek().clone();
    let before = next.last_read.len();
    // Exactly `<space hex>#<64 hex>`.
    next.last_read
        .retain(|key, _| !(key.starts_with(&prefix) && key.len() == prefix.len() + 64));
    if next.last_read.len() != before {
        ui.settings.set(next);
        persist_settings(ui);
    }
}

// === A space's message list and its folded model change together ===

/// Replace `space`'s loaded history (already in display order) and rebuild its
/// model from it once.
pub(crate) fn set_space_history(mut ui: Ui, space: &SpaceId, history: Vec<Message>) {
    let model = harmony_model::SpaceModel::build(&history);
    ui.models.write().insert(space.clone(), model);
    ui.messages.write().insert(space.clone(), history);
    refresh_call_participants(ui, space, None);
}

/// Add one message to `space` (a duplicate id is ignored) and fold it into the
/// space's model, touching only what it changes.
pub(crate) fn add_space_message(mut ui: Ui, space: &SpaceId, message: Message) {
    ui.models
        .write()
        .entry(space.clone())
        .or_default()
        .apply(&message);
    insert_message(
        ui.messages.write().entry(space.clone()).or_default(),
        message,
    );
}

/// Remove one message from `space` (expired, discarded, or erased after a
/// delete) and take it back out of the space's model.
pub(crate) fn remove_space_message(mut ui: Ui, space: &SpaceId, message: &MessageId) {
    if let Some(model) = ui.models.write().get_mut(space) {
        model.erase(message);
    }
    if let Some(list) = ui.messages.write().get_mut(space) {
        list.retain(|m| &m.id != message);
    }
}

/// Forget `space`'s messages and model (we left it).
pub(crate) fn drop_space_messages(mut ui: Ui, space: &SpaceId) {
    ui.history_more.write().retain(|(s, _)| s != space);
    ui.reply_targets.write().remove(space);
    ui.models.write().remove(space);
    ui.messages.write().remove(space);
}

/// Who is in which call of a space, as shown: the space model's rooms (folded from
/// the logged call ops in `(logical, id)` order, so every device and every restart
/// agrees) without members known to be offline (one who crashed out of a call
/// logged no leave), plus THIS device's own call. Our account counts in a room the log puts
/// it in only when this device is not in a call itself: another device of ours may
/// hold that call (a newer join there took it over). Pure.
pub(crate) fn live_call_rooms(
    rooms: &BTreeMap<IdentityId, ChannelId>,
    me: &IdentityId,
    my_room: Option<ChannelId>,
    online: impl Fn(&IdentityId) -> bool,
) -> BTreeMap<IdentityId, ChannelId> {
    let mut live: BTreeMap<IdentityId, ChannelId> = rooms
        .iter()
        .filter(|(who, _)| *who != me && online(who))
        .map(|(who, room)| (who.clone(), *room))
        .collect();
    match my_room {
        Some(room) => {
            live.insert(me.clone(), room);
        }
        None => {
            if let Some(room) = rooms.get(me) {
                live.insert(me.clone(), *room);
            }
        }
    }
    live
}

/// Recompute `space`'s call participants ([`live_call_rooms`]) from its model, the
/// presence we know and our own call. Returns `author`'s room before and after, so
/// a caller can say who came and went. Before this, the app folded call ops in
/// ARRIVAL order and dropped people on presence, so two devices (or one device
/// after a restart) showed different people in a call (GUI test 2026-12-26).
pub(crate) fn refresh_call_participants(
    mut ui: Ui,
    space: &SpaceId,
    author: Option<&IdentityId>,
) -> (Option<ChannelId>, Option<ChannelId>) {
    let Some(me) = ui.session.peek().as_ref().map(|s| s.me.clone()) else {
        return (None, None);
    };
    let rooms = ui
        .models
        .peek()
        .get(space)
        .map(|model| model.calls.rooms.clone())
        .unwrap_or_default();
    let my_room = ui.call_rooms.peek().get(space).copied();
    let live = {
        let presence = ui.presence.peek();
        let known = presence.get(space);
        live_call_rooms(&rooms, &me, my_room, |who| {
            // Unknown (just started, no beat yet) counts: only someone we KNOW
            // is offline is left out.
            known.and_then(|m| m.get(who)).copied().unwrap_or(true)
        })
    };
    let mut map = ui.call_participants.write();
    let before = author.and_then(|a| map.get(space).and_then(|r| r.get(a)).copied());
    let after = author.and_then(|a| live.get(a).copied());
    if live.is_empty() {
        map.remove(space);
    } else {
        map.insert(space.clone(), live);
    }
    (before, after)
}

/// Who is in the call of `channel` in `space`, sorted (subscribes the caller).
pub(crate) fn call_room_members(
    ui: Ui,
    space: &SpaceId,
    channel: &ChannelId,
) -> BTreeSet<IdentityId> {
    ui.call_participants
        .read()
        .get(space)
        .map(|rooms| {
            rooms
                .iter()
                .filter(|(_, room)| *room == channel)
                .map(|(who, _)| who.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// Reorder the rail by moving `src` to `target`'s position, then persist the new
/// order. A no-op if `src == target` or `src` is not in the rail.
pub(crate) fn reorder_spaces(mut ui: Ui, src: &SpaceId, target: &SpaceId) {
    if src == target {
        return;
    }
    let mut list = ui.spaces.peek().clone();
    let Some(from) = list.iter().position(|c| c == src) else {
        return;
    };
    list.remove(from);
    // Drop `src` just before `target` (or at the end if `target` vanished).
    let at = list.iter().position(|c| c == target).unwrap_or(list.len());
    list.insert(at, src.clone());
    ui.spaces.set(list);
    persist_space_order(ui);
}

/// Move `src` one place up or down the rail (the keyboard twin of drag-to-reorder),
/// persist the order, announce the new position, and keep focus on the moved space.
pub(crate) fn move_space(mut ui: Ui, src: &SpaceId, up: bool) {
    let list = ui.spaces.peek().clone();
    let Some(next) = step_space(&list, src, up) else {
        return;
    };
    let position = next.iter().position(|s| s == src).map_or(0, |i| i + 1);
    let total = next.len();
    ui.spaces.set(next);
    persist_space_order(ui);
    crate::a11y::announce(
        ui,
        crate::a11y::Announcement::polite(format!(
            "{} moved to position {position} of {total}",
            space_label(ui, src)
        )),
    );
}

/// The rail order with `src` swapped one step up or down. `None` when it is already
/// at that end, or not in the list. Pure.
pub(crate) fn step_space(list: &[SpaceId], src: &SpaceId, up: bool) -> Option<Vec<SpaceId>> {
    let from = list.iter().position(|s| s == src)?;
    let to = if up {
        from.checked_sub(1)?
    } else {
        let to = from + 1;
        if to >= list.len() {
            return None;
        }
        to
    };
    let mut next = list.to_vec();
    next.swap(from, to);
    Some(next)
}

/// Persist the current rail order (space ids as hex, in order) to settings.json so it
/// is restored on the next launch. A no-op if the order is unchanged.
pub(crate) fn persist_space_order(mut ui: Ui) {
    let order: Vec<String> = ui.spaces.peek().iter().map(SpaceId::to_hex).collect();
    let mut next = ui.settings.peek().clone();
    if next.space_order == order {
        return;
    }
    next.space_order = order;
    ui.settings.set(next.clone());
    if let Some(path) = paths::settings_path() {
        if let Err(e) = settings::save(&path, &next) {
            tracing::warn!("could not save channel order: {e}");
        }
    }
}

/// Apply the saved space order to a freshly-loaded space list. Stable: spaces
/// named in `order` come first (in that order); any others keep their original
/// (discovery) order, after the listed ones.
pub(crate) fn apply_space_order(mut spaces: Vec<SpaceId>, order: &[String]) -> Vec<SpaceId> {
    spaces.sort_by_key(|c| {
        order
            .iter()
            .position(|hex| hex == &c.to_hex())
            .unwrap_or(usize::MAX)
    });
    spaces
}

/// Pull the current epoch for `space` and store it (best effort).
pub(crate) async fn refresh_epoch(mut ui: Ui, handle: &RunnerHandle, space: &SpaceId) {
    if let Ok(Some(epoch)) = handle.epoch(space.clone()).await {
        ui.epochs.write().insert(space.clone(), epoch);
    }
}

/// Refresh the cached roster for `space` from the runner (best effort). Drives
/// the members sidebar; called on space select and on any membership change.
pub(crate) async fn refresh_members(mut ui: Ui, handle: &RunnerHandle, space: &SpaceId) {
    if let Ok(roster) = handle.members(space.clone()).await {
        ui.members.write().insert(space.clone(), roster);
    }
}

/// Show a transient notice toast and auto-dismiss it after a few seconds (it is
/// also closeable). A later notice replaces this one; the timer only clears the
/// message it set, so it never wipes a newer toast early.
pub(crate) fn show_notice(mut ui: Ui, message: String) {
    ui.notice.set(Some(message.clone()));
    // The toast is visual only; screen readers hear it through the live region.
    crate::a11y::announce(ui, crate::a11y::Announcement::polite(message.clone()));
    spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
        if ui.notice.peek().as_deref() == Some(message.as_str()) {
            ui.notice.set(None);
        }
    });
}

/// Record whether the local store holds the file `hash` completely (a metadata lookup;
/// no bytes are read, DEFERRED.md #24). When it does, mark it held and clear any
/// in-flight/failed state so the attachment renders in place.
pub(crate) async fn refresh_file_held(mut ui: Ui, handle: &RunnerHandle, hash: [u8; 32]) {
    if let Ok(true) = handle.has_file(hash).await {
        ui.files_held.write().insert(hash);
        ui.file_state.write().remove(&hash);
    }
}

/// The file hashes a message makes us want locally: a post's attachments, the image
/// of a custom emoji added to the space's set, or the image of a custom-emoji
/// reaction (#90). Pure.
pub(crate) fn wanted_file_hashes(message: &Message) -> Vec<[u8; 32]> {
    message
        .content
        .file_refs()
        .into_iter()
        .map(|file| file.hash)
        .collect()
}

/// Mark held every file `list` wants (see [`wanted_file_hashes`]) that the local store
/// already holds, so attachments and custom emoji from earlier runs render without a
/// click. Metadata lookups only; no bytes are read.
pub(crate) async fn seed_files_held(ui: Ui, handle: &RunnerHandle, list: &[Message]) {
    let mut seen = HashSet::new();
    for hash in list.iter().flat_map(wanted_file_hashes) {
        if seen.insert(hash) && !ui.files_held.peek().contains(&hash) {
            refresh_file_held(ui, handle, hash).await;
        }
    }
}

/// Whole-number percent of a download, clamped to `0..=100`. An unknown total (`0`)
/// reads as 0%. Pure; drives the attachment progress bar (DEFERRED.md #24).
pub(crate) fn progress_percent(received: u64, total: u64) -> u8 {
    if total == 0 {
        return 0;
    }
    let pct = u128::from(received.min(total)) * 100 / u128::from(total);
    u8::try_from(pct).unwrap_or(100)
}

/// Seed the per-member presence snapshot for `space` from the runner (best
/// effort). Live changes thereafter arrive via `EngineEvent::PresenceChanged`.
pub(crate) async fn refresh_presence(mut ui: Ui, handle: &RunnerHandle, space: &SpaceId) {
    if let Ok(snapshot) = handle.presence(space.clone()).await {
        let map = snapshot.into_iter().collect();
        ui.presence.write().insert(space.clone(), map);
    }
}

/// Rebuild the display-only [`ProfileView`] for `identity` from the runner and fold
/// it into the map (best effort). The view includes any locally-held avatar bytes.
pub(crate) async fn refresh_profile_view(mut ui: Ui, handle: &RunnerHandle, identity: &IdentityId) {
    if let Ok(Some(view)) = handle.profile_view(identity.clone()).await {
        ui.profiles
            .write()
            .insert(identity.clone(), crate::verify::displayable(view));
    }
}

/// If the open profile card is for `identity`, clear its in-flight refresh state
/// (a fresh profile/avatar update arrived).
pub(crate) fn clear_card_fetching(mut ui: Ui, identity: &IdentityId) {
    if let Some(card) = ui.profile_card.write().as_mut() {
        if &card.identity == identity {
            card.fetching = false;
            card.refresh_failed = false;
        }
    }
}

// ============================================================================
// Voice call controls — the GUI only drives the handle.
// ============================================================================

/// Start (or join) the voice call of `channel` in `space`: ask the runner to start
/// it (dial + attest the other members), then mark it in-call locally and ensure we
/// begin unmuted. We are in one call per space: a call in another channel of
/// `space` is ended first. A failure surfaces as a toast; no protocol logic lives
/// here.
pub(crate) async fn start_call(mut ui: Ui, space: &SpaceId, channel: ChannelId) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    // Calls live in voice channels only.
    let voice = ui
        .models
        .peek()
        .get(space)
        .is_some_and(|model| model.channels.is_voice(&channel));
    if !voice {
        show_notice(ui, "Calls happen in voice channels.".to_string());
        return;
    }
    let current = ui.call_rooms.peek().get(space).copied();
    match current {
        Some(room) if room == channel => return,
        // Moving rooms: clear the old call's local markers (speaking, shares).
        Some(_) => end_call(ui, space).await,
        None => {}
    }
    // One call at a time, as on Discord: joining here leaves a call in another space
    // (both would want the one microphone and speaker).
    let elsewhere: Vec<SpaceId> = ui
        .calls
        .peek()
        .iter()
        .filter(|other| *other != space)
        .cloned()
        .collect();
    for other in elsewhere {
        end_call(ui, &other).await;
    }
    ask_for_microphone(ui).await;
    // A call shares the one audio device with the self-test monitor; stop it first so it
    // cannot echo into the call (defends the case of starting a call without first closing
    // Settings — the normal close path is already covered by Shell's auto-stop effect).
    if *ui.self_test.peek() {
        ui.self_test.set(false);
        let _ = session.handle.stop_self_test().await;
    }
    match session.handle.start_call(space.clone(), channel).await {
        Ok(()) => {
            ui.calls.write().insert(space.clone());
            ui.call_rooms.write().insert(space.clone(), channel);
            refresh_call_participants(ui, space, None);
            // Start watching the shares already running there (if auto-watch is on).
            crate::watching::refresh(ui, space);
            // A fresh call begins unmuted (keep the flag and the UI mirror in step).
            session.muted.store(false, Ordering::Relaxed);
            ui.muted.set(false);
            // Seed this machine's saved per-user volumes into the runner's mixer so the
            // balance the user set in a prior call applies from the first frame. Purely
            // local; absent/unity entries are simply not stored, so this is a no-op for
            // a user who never adjusted anyone.
            let volumes = ui.settings.peek().volumes.clone();
            for (hex, gain) in volumes {
                if let Some(identity) = profile::identity_from_hex(&hex) {
                    let _ = session.handle.set_volume(identity, gain).await;
                }
            }
            // People we blocked stay silent (direct.rs); unblocking restores the above.
            let blocked = ui.settings.peek().blocked.clone();
            for hex in blocked {
                if let Some(identity) = profile::identity_from_hex(&hex) {
                    let _ = session.handle.set_volume(identity, 0.0).await;
                }
            }
        }
        Err(e) => show_notice(ui, format!("Couldn't start the call: {e}")),
    }
}

/// iPhone: show the system's microphone prompt the first time someone joins a call,
/// and wait for the answer, so the call opens a microphone it may use. If the person
/// said no, join anyway (they can listen) and say how to allow it. Off iOS the
/// microphone needs no permission here and this returns at once.
async fn ask_for_microphone(ui: Ui) {
    use harmony_media_cpal::{microphone_access, request_microphone_access, MicrophoneAccess};
    if microphone_access() == MicrophoneAccess::Undetermined {
        let (tx, rx) = tokio::sync::oneshot::channel();
        request_microphone_access(move |granted| {
            let _ = tx.send(granted);
        });
        let _ = rx.await;
    }
    if microphone_access() == MicrophoneAccess::Denied {
        show_notice(
            ui,
            "Harmony may not use the microphone, so nobody will hear you. You can allow it in the iPhone's Settings, under Apps, Harmony."
                .to_string(),
        );
    }
}

/// End the voice call on `space`: tear it down in the runner and clear the local
/// in-call + speaking + screen-share markers. Idempotent.
pub(crate) async fn end_call(ui: Ui, space: &SpaceId) {
    if let Some(session) = ui.session.peek().clone() {
        let _ = session.handle.end_call(space.clone()).await;
    }
    clear_call_ui(ui, space);
}

/// Forget this device's call on `space` in the UI (the runner has already ended it,
/// or is told to by [`end_call`]).
pub(crate) fn clear_call_ui(mut ui: Ui, space: &SpaceId) {
    ui.calls.write().remove(space);
    ui.call_rooms.write().remove(space);
    refresh_call_participants(ui, space, None);
    ui.speaking.write().remove(space);
    // Per-participant pings are call-scoped; drop them so no stale ping lingers. Keyed
    // by identity, so clear the whole map (a call is single-instance in practice).
    ui.rtt.write().clear();
    // The runner stops any screen share on end_call; clear the local markers too.
    ui.sharing.write().remove(space);
    ui.share_watchers.write().remove(space);
    // Out of the call we watch nothing there (the runner already told the sharers).
    crate::watching::refresh(ui, space);
    ui.watch_choice.write().retain(|(s, _), _| s != space);
    ui.screen_sharers.write().remove(space);
    ui.screen_last_seen.write().remove(space);
    if ui.focused_share.peek().as_ref().map(|(c, _)| c) == Some(space) {
        ui.focused_share.set(None);
    }
}

/// Start sharing `source` (a screen or one window, chosen in the share picker) on `space`:
/// ask the runner to begin (capture → H.264 → fMP4 on [`harmony_runner::CALL_SCREEN_TRACK`]).
/// The first capture triggers the macOS screen-recording permission prompt. Mirrors
/// `ui.sharing`.
pub(crate) async fn start_screen_share(
    mut ui: Ui,
    space: &SpaceId,
    source: harmony_runner::ShareSourceId,
) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    match session
        .handle
        .start_screen_share(space.clone(), source)
        .await
    {
        Ok(()) => {
            ui.sharing.write().insert(space.clone());
        }
        Err(e) => show_notice(ui, format!("Couldn't share screen: {e}")),
    }
}

/// Toggle a sharer's `<video>` between fullscreen and normal (milestone screen-share). We
/// drive fullscreen ourselves — a full-window CSS overlay (so the same `<video>` element /
/// its MediaSource is reused) plus the OS window going fullscreen — because WKWebView blocks
/// the JS Fullscreen API. Entering the same one again, or any [`exit_fullscreen`], leaves it.
pub(crate) fn toggle_fullscreen_share(mut ui: Ui, identity: IdentityId) {
    let already = ui.fullscreen_share.peek().as_ref() == Some(&identity);
    if already {
        exit_fullscreen(ui);
    } else {
        ui.fullscreen_share.set(Some(identity));
        dioxus::desktop::window().set_fullscreen(true);
    }
}

/// Leave fullscreen screen-share view: clear the overlay marker and un-fullscreen the window.
pub(crate) fn exit_fullscreen(mut ui: Ui) {
    if ui.fullscreen_share.peek().is_some() {
        ui.fullscreen_share.set(None);
        dioxus::desktop::window().set_fullscreen(false);
    }
}

/// Stop sharing our screen on `space`. Idempotent; clears the local marker + any expand.
pub(crate) async fn stop_screen_share(mut ui: Ui, space: &SpaceId) {
    if let Some(session) = ui.session.peek().clone() {
        let _ = session.handle.stop_screen_share(space.clone()).await;
    }
    ui.sharing.write().remove(space);
    if ui.focused_share.peek().as_ref().map(|(c, _)| c) == Some(space) {
        ui.focused_share.set(None);
    }
}

/// Push new voice-processing settings (echo cancellation, noise suppression, auto gain)
/// to the runner, which applies them to live calls and the self-test at once. Detached
/// (`spawn_forever`) so closing Settings mid-flight cannot cancel it.
pub(crate) fn push_voice_processing(ui: Ui, settings: harmony_runner::VoiceProcessing) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    dioxus::core::spawn_forever(async move {
        if let Err(e) = session.handle.set_voice_processing(settings).await {
            tracing::warn!("set_voice_processing failed: {e}");
        }
    });
}

/// Apply a participant's LOCAL playback volume from a slider `percent` (0..=200) to the
/// live mixer + the in-memory settings signal, WITHOUT writing the file. Used on a slider
/// drag (`oninput`) for instant audio + label feedback; pair with [`persist_settings`] on
/// commit (`onchange`) so the file is written once per adjustment, not once per pixel. A
/// purely local listening preference — it never touches capture, the wire, or any peer.
/// Unity (100%) is the implicit default, so it is stored as a REMOVAL to keep the map small.
pub(crate) fn apply_participant_volume(mut ui: Ui, identity: IdentityId, percent: u32) {
    let gain = settings::percent_to_gain(percent);
    let hex = profile::identity_hex(&identity);
    let mut next = ui.settings.peek().clone();
    if percent == settings::DEFAULT_VOLUME_PERCENT {
        next.volumes.remove(&hex);
    } else {
        next.volumes.insert(hex, gain);
    }
    ui.settings.set(next);
    crate::settings_sync::publish_volume(ui, identity.clone(), gain);
    // Apply to the live mixer (the runner owns the authoritative gain state).
    if let Some(session) = ui.session.peek().clone() {
        spawn(async move {
            if let Err(e) = session.handle.set_volume(identity, gain).await {
                tracing::warn!("set_volume failed: {e}");
            }
        });
    }
}

/// Write the current settings (including the volumes map) to disk. Called on a slider
/// COMMIT (`onchange`) and after a single-click mute toggle — so a drag writes the file
/// once, not on every `oninput`.
pub(crate) fn persist_settings(ui: Ui) {
    let snapshot = ui.settings.peek().clone();
    if let Some(path) = paths::settings_path() {
        if let Err(e) = settings::save(&path, &snapshot) {
            tracing::warn!("could not save settings: {e}");
        }
    }
}

/// Set a participant's LOCAL playback volume AND persist it immediately — the one-shot
/// path for a click (e.g. the menu's Mute/Unmute toggle), as opposed to a drag.
pub(crate) fn set_participant_volume(ui: Ui, identity: IdentityId, percent: u32) {
    apply_participant_volume(ui, identity, percent);
    persist_settings(ui);
}

/// Toggle the microphone mute flag. Flips the shared atomic the cpal backend reads
/// (no runner round-trip) and the UI mirror that re-renders the button.
pub(crate) fn toggle_mute(mut ui: Ui) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    if *ui.deafened.peek() {
        // Unmuting while deafened also undeafens (Discord's rule): you cannot talk
        // into a call you cannot hear.
        set_deafened(ui, false);
        session.muted.store(false, Ordering::Relaxed);
        ui.muted.set(false);
        return;
    }
    let next = !session.muted.load(Ordering::Relaxed);
    session.muted.store(next, Ordering::Relaxed);
    ui.muted.set(next);
}

/// Toggle deafen: stop playing all call audio and mute the mic; undeafening plays
/// audio again and puts the mic back as it was before.
pub(crate) fn toggle_deafen(ui: Ui) {
    let next = !*ui.deafened.peek();
    set_deafened(ui, next);
}

fn set_deafened(mut ui: Ui, deafened: bool) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    if deafened {
        let was_muted = session.muted.load(Ordering::Relaxed);
        ui.muted_before_deafen.set(was_muted);
        session.muted.store(true, Ordering::Relaxed);
        ui.muted.set(true);
    } else {
        let restore = *ui.muted_before_deafen.peek();
        session.muted.store(restore, Ordering::Relaxed);
        ui.muted.set(restore);
    }
    ui.deafened.set(deafened);
    let handle = session.handle.clone();
    dioxus::core::spawn_forever(async move {
        if let Err(e) = handle.set_deafened(deafened).await {
            tracing::warn!("deafen toggle failed: {e}");
        }
    });
}

/// Toggle the local audio self-test ("hear myself"): start/stop the runner's local
/// mic->codec->speaker monitor (NO network) and mirror the on/off state for the UI.
pub(crate) fn toggle_self_test(mut ui: Ui) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    let next = !*ui.self_test.peek();
    ui.self_test.set(next);
    spawn(async move {
        let result = if next {
            session.handle.start_self_test().await
        } else {
            session.handle.stop_self_test().await
        };
        if let Err(e) = result {
            tracing::warn!("self-test toggle failed: {e}");
        }
    });
}

/// Update the shared input/output device selection (read by the cpal backend at the
/// next call start). Recovers a poisoned lock rather than panicking.
pub(crate) fn update_device_selection(
    devices: &Mutex<DeviceSelection>,
    input: bool,
    value: Option<String>,
) {
    let mut guard = match devices.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if input {
        guard.input = value;
    } else {
        guard.output = value;
    }
}

/// Open the click-to-view profile card for `identity`: show it IMMEDIATELY (the
/// card renders from the cached `profiles` map), then ask the runner to refresh —
/// it returns the cached view plus whether a provider was resolvable, so the card
/// only shows a spinner when a fetch is actually in flight. All protocol work
/// (resolving a peer, pulling the record/avatar) stays in the runner.
pub(crate) fn open_profile_card(mut ui: Ui, identity: IdentityId) {
    ui.profile_card.set(Some(ProfileCard {
        identity: identity.clone(),
        fetching: false,
        refresh_failed: false,
    }));
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    spawn(async move {
        match session.handle.open_peer_profile(identity.clone()).await {
            Ok(opened) => {
                if let Some(view) = opened.view {
                    ui.profiles
                        .write()
                        .insert(identity.clone(), crate::verify::displayable(view));
                }
                // Reflect whether a refresh is actually in flight (spinner) — but
                // only if the card is still on this identity.
                if let Some(card) = ui.profile_card.write().as_mut() {
                    if card.identity == identity {
                        card.fetching = opened.refreshing;
                    }
                }
                // Bounded fallback: a refresh that pulls an unchanged record emits
                // no ProfileUpdated/AvatarUpdated, so events alone could leave the
                // spinner up forever. Clear it after a grace window if still set —
                // a real update (success/failure) clears it sooner. This is pure UI
                // polish; no protocol decision rides on it.
                if opened.refreshing {
                    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
                    if let Some(card) = ui.profile_card.write().as_mut() {
                        if card.identity == identity {
                            card.fetching = false;
                        }
                    }
                }
            }
            Err(e) => tracing::warn!("open_peer_profile failed: {e}"),
        }
    });
}

/// The DISPLAY order key: wall-clock time first (so the visible HH:MM timestamps
/// read top-to-bottom in order), then the Lamport logical clock, then the
/// content-addressed id — the last two are deterministic tie-breaks so every peer
/// renders concurrent / same-millisecond messages in the identical order.
///
/// This is a display-only choice: the protocol/store keep the causal (logical)
/// order for catch-up determinism, but a freshly-joined peer that sends before it
/// has observed others' high logical clocks would otherwise sort its message
/// *above* older ones. `wall_clock_ms` is carried in every message, so this order
/// is the same on every client.
pub(crate) fn display_key(message: &Message) -> (u64, u64, [u8; 32]) {
    (
        message.time.wall_clock_ms,
        message.time.logical,
        message.id.0,
    )
}

/// Insert `message` into `list` keeping it in [`display_key`] order. De-duplicates
/// by id so a message present in both history and the live stream appears once.
pub(crate) fn insert_message(list: &mut Vec<Message>, message: Message) {
    if list.iter().any(|m| m.id == message.id) {
        return;
    }
    let key = display_key(&message);
    let pos = list.partition_point(|m| display_key(m) < key);
    list.insert(pos, message);
}

/// Re-sort a history slice (loaded from the store in logical order) into the
/// display order, so live inserts and loaded history use one consistent order.
pub(crate) fn sort_for_display(mut history: Vec<Message>) -> Vec<Message> {
    history.sort_by_key(display_key);
    history
}

/// Upper bound (ms) on the call-ping label. A pathological RTT estimate is clamped to
/// `"9999+ ms"` so it cannot blow out the participant tile's width.
pub(crate) const RTT_DISPLAY_CAP_MS: u32 = 9999;

/// Format a per-participant call ping (`EngineEvent::PeerRtt`'s `rtt_ms`) for display:
/// e.g. `"45 ms"`. Anything above [`RTT_DISPLAY_CAP_MS`] is clamped to `"9999+ ms"`.
/// Pure — unit-tested; the [`Participant`](crate::Participant) tile renders it small
/// and muted next to the name.
pub(crate) fn format_rtt(rtt_ms: u32) -> String {
    if rtt_ms > RTT_DISPLAY_CAP_MS {
        format!("{RTT_DISPLAY_CAP_MS}+ ms")
    } else {
        format!("{rtt_ms} ms")
    }
}

/// The GitHub "new issue" repo base for bug reports.
pub(crate) const BUG_REPORT_BASE: &str = "https://github.com/axhoover/harmony-chat/issues/new";

/// Build the pre-filled GitHub-issue URL the bug-report button / F2 opens (#bug-report).
/// A `bug`-labelled new issue with a short template plus auto-filled, NON-sensitive debug
/// info (build version, protocol version, OS/arch — never keys or message content). Pure +
/// unit-tested; the caller passes `env!("CARGO_PKG_VERSION")`, [`harmony_engine::
/// PROTOCOL_VERSION`], and `std::env::consts::{OS,ARCH}`. The query is form-url-encoded so
/// newlines/spaces/markdown survive into GitHub's issue composer.
pub(crate) fn build_bug_report_url(version: &str, protocol: u32, os: &str, arch: &str) -> String {
    let body = format!(
        "**Describe the bug**\n\n\n\
         **Steps to reproduce**\n1. \n\n\
         **Expected behavior**\n\n\n\
         ---\n\
         _Auto-filled (please keep):_\n\
         - harmony version: {version}\n\
         - protocol version: {protocol}\n\
         - OS: {os} {arch}\n"
    );
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("labels", "bug")
        .append_pair("title", "Bug report: ")
        .append_pair("body", &body)
        .finish();
    format!("{BUG_REPORT_BASE}?{query}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_divider_only_when_something_was_read_before_and_more_arrived() {
        assert_eq!(new_divider_marker(0, 10), None, "never read: no divider");
        assert_eq!(new_divider_marker(10, 10), None, "nothing new");
        assert_eq!(new_divider_marker(12, 10), None, "marker ahead of history");
        assert_eq!(new_divider_marker(7, 10), Some(7));
    }
    use harmony_core_types::{MessageId, Post, SendTime};

    const ME: [u8; 32] = [9; 32];
    const OTHER: [u8; 32] = [1; 32];

    /// #24: download percent is clamped to 0..=100, rounds down, and reads an unknown
    /// total as 0% (never a division by zero).
    #[test]
    fn progress_percent_is_clamped_and_total() {
        assert_eq!(progress_percent(0, 0), 0);
        assert_eq!(progress_percent(5, 0), 0);
        assert_eq!(progress_percent(0, 1_000), 0);
        assert_eq!(progress_percent(999, 1_000), 99);
        assert_eq!(progress_percent(1_000, 1_000), 100);
        assert_eq!(progress_percent(5_000, 1_000), 100, "over-report clamps");
        assert_eq!(progress_percent(u64::MAX, u64::MAX), 100, "no overflow");
        assert_eq!(progress_percent(u64::MAX / 2, u64::MAX), 49);
    }

    fn message(logical: u64, id: u8, author: [u8; 32], content: Content) -> Message {
        Message {
            id: MessageId([id; 32]),
            space: SpaceId::from_label("general"),
            author: IdentityId(author),
            time: SendTime {
                logical,
                wall_clock_ms: logical * 1_000,
            },
            content,
            lifetime_ms: None,
        }
    }

    fn text(logical: u64, id: u8, author: [u8; 32]) -> Message {
        message(logical, id, author, Content::Post(Post::text("hi")))
    }

    #[test]
    fn member_dot_offline_wins_over_manual_state() {
        // Offline / unknown: the manual state is ignored entirely (they are gone).
        for state in [None, Some(PresenceState::Away), Some(PresenceState::Dnd)] {
            let (class, title) = member_dot(Some(false), state);
            assert_eq!(class, "member-presence offline");
            assert_eq!(title, "offline");
            let (class, title) = member_dot(None, state);
            assert_eq!(class, "member-presence unknown");
            assert_eq!(title, "unknown");
        }
    }

    #[test]
    fn member_dot_online_colours_by_manual_state() {
        // Online: the dot colour follows the manual state; absent/Active is the plain
        // online dot, Away is amber, Dnd is red.
        assert_eq!(
            member_dot(Some(true), None),
            ("member-presence online", "online")
        );
        assert_eq!(
            member_dot(Some(true), Some(PresenceState::Active)),
            ("member-presence online", "online")
        );
        assert_eq!(
            member_dot(Some(true), Some(PresenceState::Away)),
            ("member-presence away", "away")
        );
        assert_eq!(
            member_dot(Some(true), Some(PresenceState::Dnd)),
            ("member-presence dnd", "do not disturb")
        );
    }

    #[test]
    fn format_rtt_labels_and_clamps() {
        assert_eq!(format_rtt(0), "0 ms");
        assert_eq!(format_rtt(45), "45 ms");
        assert_eq!(format_rtt(RTT_DISPLAY_CAP_MS), "9999 ms");
        assert_eq!(format_rtt(RTT_DISPLAY_CAP_MS + 1), "9999+ ms");
        assert_eq!(format_rtt(u32::MAX), "9999+ ms");
    }

    fn mention_of(logical: u64, id: u8, author: [u8; 32], mentions: &[[u8; 32]]) -> Message {
        message(
            logical,
            id,
            author,
            Content::Post(
                Post::text("hey").with_mentions(mentions.iter().map(|m| IdentityId(*m)).collect()),
            ),
        )
    }

    #[test]
    fn collect_mentions_cross_space_newest_first_capped_unread() {
        let me = IdentityId(ME);
        let mut messages: HashMap<SpaceId, Vec<Message>> = HashMap::new();
        messages.insert(
            SpaceId::from_label("general"),
            vec![
                mention_of(1, 1, OTHER, &[ME]), // read (the badge counts one)
                mention_of(5, 2, OTHER, &[ME]), // unread (the newest)
                text(3, 3, OTHER),              // not a mention
                mention_of(4, 4, ME, &[OTHER]), // our own -> excluded
            ],
        );
        messages.insert(
            SpaceId::from_label("random"),
            vec![mention_of(9, 5, OTHER, &[ME])], // unread
        );
        // The engine's mention badges: one unread in #general of each space.
        let last_read: HashMap<SpaceId, HashMap<ChannelId, u32>> = HashMap::from([
            (
                SpaceId::from_label("general"),
                HashMap::from([(ChannelId::GENERAL, 1)]),
            ),
            (
                SpaceId::from_label("random"),
                HashMap::from([(ChannelId::GENERAL, 1)]),
            ),
        ]);

        let got = collect_mentions(&messages, &last_read, &me, MENTION_INBOX_CAP, |_| {
            "snip".to_string()
        });
        // Three mentions of me, sorted newest-first by logical clock (9, 5, 1).
        let ids: Vec<u8> = got.iter().map(|e| e.message_id.0[0]).collect();
        assert_eq!(ids, vec![5, 2, 1]);
        // Space comes from the map key, the snippet from the closure.
        assert_eq!(got[0].space, SpaceId::from_label("random"));
        assert_eq!(got[0].snippet, "snip");
        // Unread flags: each channel's newest mentions its badge counts.
        assert!(got[0].unread);
        assert!(got[1].unread);
        assert!(!got[2].unread, "older than the badge's one");

        // The cap bounds the result, keeping the newest.
        let capped = collect_mentions(&messages, &last_read, &me, 2, |_| "x".to_string());
        assert_eq!(capped.len(), 2);
        assert_eq!(
            capped.iter().map(|e| e.message_id.0[0]).collect::<Vec<_>>(),
            vec![5, 2]
        );

        // No mentions of me anywhere -> empty.
        let mut others: HashMap<SpaceId, Vec<Message>> = HashMap::new();
        others.insert(
            SpaceId::from_label("x"),
            vec![text(1, 1, OTHER), mention_of(2, 2, OTHER, &[OTHER])],
        );
        assert!(collect_mentions(&others, &last_read, &me, 50, |_| "_".to_string()).is_empty());
    }

    #[test]
    fn mentions_in_another_channel_use_that_channels_badge() {
        let me = IdentityId(ME);
        let space = SpaceId::from_label("s");
        let design = ChannelId([7; 32]);
        let mut in_design = mention_of(3, 1, OTHER, &[ME]);
        if let Content::Post(post) = &mut in_design.content {
            post.channel = design;
        }
        let messages = HashMap::from([(space.clone(), vec![in_design])]);
        // A badge on #general does not mark the #design mention unread...
        let mut badges = HashMap::from([(space.clone(), HashMap::from([(ChannelId::GENERAL, 4)]))]);
        let got = collect_mentions(&messages, &badges, &me, 50, |_| String::new());
        assert_eq!(got[0].channel, design);
        assert!(!got[0].unread, "read (on any device): no badge on #design");
        // ...#design's own badge does.
        badges.insert(space.clone(), HashMap::from([(design, 1)]));
        let got = collect_mentions(&messages, &badges, &me, 50, |_| String::new());
        assert!(got[0].unread);
    }

    #[test]
    fn channel_in_view_falls_back_to_general_once_unlisted() {
        let space = SpaceId::from_label("s");
        let gone = ChannelId([9; 32]);
        let chosen = HashMap::from([(space.clone(), gone)]);
        let models = HashMap::from([(space.clone(), harmony_model::SpaceModel::default())]);
        assert_eq!(
            channel_in_view(&chosen, &models, &space),
            ChannelId::GENERAL
        );
        assert_eq!(
            channel_in_view(&HashMap::new(), &models, &space),
            ChannelId::GENERAL
        );
    }

    #[test]
    fn space_badge_sums_listed_channels_but_the_one_in_view() {
        let model = harmony_model::SpaceModel::default(); // lists only #general
        let gone = ChannelId([9; 32]);
        let counts = HashMap::from([(ChannelId::GENERAL, 2), (gone, 5)]);
        assert_eq!(space_badge(Some(&counts), Some(&model), None), 2);
        assert_eq!(
            space_badge(Some(&counts), Some(&model), Some(ChannelId::GENERAL)),
            0
        );
        assert_eq!(space_badge(None, Some(&model), None), 0);
    }

    #[test]
    fn bug_report_url_is_prefilled_and_encoded() {
        let url = build_bug_report_url("1.2.3", 3, "macos", "aarch64");
        // Points at the repo's new-issue endpoint, labelled `bug`.
        assert!(url.starts_with(BUG_REPORT_BASE), "base: {url}");
        assert!(url.contains("labels=bug"), "label: {url}");
        // The auto-filled debug info rides the form-encoded body (spaces -> `+`).
        assert!(url.contains("harmony+version%3A+1.2.3"), "version: {url}");
        assert!(url.contains("protocol+version%3A+3"), "protocol: {url}");
        assert!(url.contains("macos+aarch64"), "os/arch: {url}");
        // A title is present and there are no raw spaces/newlines in the query.
        assert!(url.contains("title=Bug+report"), "title: {url}");
        assert!(
            !url[BUG_REPORT_BASE.len()..].contains(' '),
            "no raw spaces: {url}"
        );
        assert!(!url.contains('\n'), "no raw newlines: {url}");
    }

    #[test]
    fn step_space_swaps_with_a_neighbour_and_stops_at_the_ends() {
        let (a, b, c) = (
            SpaceId::from_label("a"),
            SpaceId::from_label("b"),
            SpaceId::from_label("c"),
        );
        let list = vec![a.clone(), b.clone(), c.clone()];
        assert_eq!(
            step_space(&list, &b, true),
            Some(vec![b.clone(), a.clone(), c.clone()])
        );
        assert_eq!(step_space(&list, &b, false), Some(vec![a, c, b]));
        assert_eq!(step_space(&list, &list[0], true), None);
        assert_eq!(step_space(&list, &list[2], false), None);
        assert_eq!(step_space(&list, &SpaceId::from_label("x"), true), None);
    }

    /// GUI test 2026-12-26: who is in a call came from call ops in arrival order and
    /// presence evictions, so devices disagreed and a restart showed nobody. It now
    /// comes from the log's fold, less people who are offline, plus our own call.
    #[test]
    fn the_call_list_shows_the_log_less_offline_people_plus_our_own_call() {
        let me = IdentityId(ME);
        let bob = IdentityId(OTHER);
        let carol = IdentityId([2; 32]);
        let room = ChannelId([7; 32]);
        let lobby = ChannelId([8; 32]);
        let rooms: BTreeMap<IdentityId, ChannelId> = [(bob.clone(), room), (carol.clone(), room)]
            .into_iter()
            .collect();

        // Carol crashed out of the call (no leave logged) and is offline: not shown.
        let live = live_call_rooms(&rooms, &me, None, |who| who == &bob);
        assert_eq!(live.keys().collect::<Vec<_>>(), vec![&bob]);

        // We are in the call on this device: we show, whatever the log says yet.
        let live = live_call_rooms(&rooms, &me, Some(room), |who| who == &bob);
        assert_eq!(
            live.get(&me),
            Some(&room),
            "our own call showed 0 people here"
        );

        // Another device of ours holds a call (the log says so, this device is in
        // none): we show in that room.
        let mut with_me = rooms.clone();
        with_me.insert(me.clone(), lobby);
        let live = live_call_rooms(&with_me, &me, None, |_| false);
        assert_eq!(live.get(&me), Some(&lobby));
        assert_eq!(live.len(), 1, "offline people are left out");

        // This device's call wins over an older entry of ours in the log.
        let live = live_call_rooms(&with_me, &me, Some(room), |_| true);
        assert_eq!(live.get(&me), Some(&room));
    }
}
