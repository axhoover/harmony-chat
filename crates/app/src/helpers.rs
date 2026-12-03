//! Pure-ish view helpers the components call: channel-list bookkeeping, the
//! display fold, notices, and the small `Ui`-mutating actions. No `rsx!` here —
//! these are functions over the shared state in `crate::state`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Mutex;

use dioxus::prelude::*;

use harmony_core_types::{
    CallEvent, ChannelId, Content, IdentityId, Message, MessageId, PresenceState,
};
use harmony_media_cpal::DeviceSelection;
use harmony_runner::RunnerHandle;

use crate::state::*;
use crate::{paths, profile, settings};

/// Add `channel` to the rail if it is not already there.
pub(crate) fn ensure_channel_listed(mut ui: Ui, channel: &ChannelId) {
    if !ui.channels.peek().contains(channel) {
        ui.channels.write().push(channel.clone());
    }
}

/// Select `channel` for viewing: switch to it, clear its unread count, advance the
/// durable last-read watermark, and leave Settings. The single place a channel becomes
/// the active view, so opening a channel always marks it read — both in-session (the
/// `ui.unread` badge) and durably (`Settings.last_read`, so it stays read across a
/// restart).
pub(crate) fn select_channel(mut ui: Ui, channel: ChannelId) {
    ui.unread.write().remove(&channel);
    // The mention badge clears on view too (it is recomputed from the same watermark,
    // which `mark_read` below advances).
    ui.mentions.write().remove(&channel);
    // Advance the persisted watermark to the highest logical clock we have loaded for
    // this channel (0 if empty). Opening a channel IS the mark-as-read event, so unread
    // is recomputed from here — at 0 — after a restart.
    let high = ui
        .messages
        .peek()
        .get(&channel)
        .map(|msgs| msgs.iter().map(|m| m.time.logical).max().unwrap_or(0))
        .unwrap_or(0);
    mark_read(ui, &channel, high);
    ui.selected.set(Some(channel));
    ui.show_settings.set(false);
}

/// Count the UNREAD chat messages in `messages` given a per-channel last-read
/// watermark: a message counts when its content is CHAT (`Text` / `File` / `Mention` /
/// `Reply` — NOT a `Call` signal, `Reaction`, or `Unknown` placeholder), it is NOT our
/// own, and its Lamport LOGICAL clock is strictly ABOVE `last_read_logical` (a tie at
/// `==` is already read). Pure + deterministic — the backfill path uses it to recompute
/// unread from the persisted marker on startup, so a badge survives a restart.
pub(crate) fn unread_after(messages: &[Message], last_read_logical: u64, me: &IdentityId) -> u32 {
    messages
        .iter()
        .filter(|m| {
            &m.author != me
                && m.time.logical > last_read_logical
                && matches!(
                    m.content,
                    Content::Text(_)
                        | Content::File(_)
                        | Content::Mention { .. }
                        | Content::Reply { .. }
                )
        })
        .count() as u32
}

/// Whether `msg` @-mentions `me`: its content is a [`Content::Mention`] or
/// [`Content::Reply`] whose CAPTURED `mentions` list contains `me`. The SINGLE source
/// of truth for "mentions me", shared by the feed's per-line highlight
/// (`build_feed`), the per-channel mention badge ([`mentions_after`]), and the inbox
/// ([`collect_mentions`]), so they never diverge. This is the EXPLICIT @-mention list
/// only — a reply that targets MY message but does not @-mention me is NOT a mention
/// (see DEFERRED.md #89 scope). Pure + total.
pub(crate) fn message_mentions(msg: &Message, me: &IdentityId) -> bool {
    match &msg.content {
        Content::Mention { mentions, .. } | Content::Reply { mentions, .. } => {
            mentions.iter().any(|id| id == me)
        }
        _ => false,
    }
}

/// Count messages in `messages` that @-mention `me` ([`message_mentions`]), are NOT
/// authored by `me`, and whose Lamport LOGICAL clock is strictly ABOVE
/// `last_read_logical`. Mirrors [`unread_after`] but counts only mentions-of-me, so a
/// per-channel mention badge CLEARS exactly when the channel is viewed (the shared #74
/// last-read watermark advances). Pure + deterministic — recomputed from the persisted
/// marker on startup, so the badge survives a restart.
pub(crate) fn mentions_after(messages: &[Message], last_read_logical: u64, me: &IdentityId) -> u32 {
    messages
        .iter()
        .filter(|m| {
            &m.author != me && m.time.logical > last_read_logical && message_mentions(m, me)
        })
        .count() as u32
}

/// One row in the aggregated mentions inbox: a single @-mention-of-me, with enough to
/// render the row and to JUMP to it (select the channel + scroll to `#msg-<hex>`).
#[derive(Clone, PartialEq)]
pub(crate) struct MentionEntry {
    pub(crate) channel: ChannelId,
    pub(crate) message_id: MessageId,
    pub(crate) author: IdentityId,
    /// A one-line preview of the message (built by the caller's `snippet_of`).
    pub(crate) snippet: String,
    /// The message's Lamport logical clock (the newest-first sort key).
    pub(crate) logical: u64,
    /// True while the mention is UNREAD — its logical clock is above its channel's
    /// last-read watermark (so viewing the channel clears the highlight, like the badge).
    pub(crate) unread: bool,
}

/// Max rows the mentions inbox holds (bounded so a long history never blows it up).
pub(crate) const MENTION_INBOX_CAP: usize = 50;

/// Collect recent @-mentions-of-`me` across ALL channels into one flat, newest-first
/// list for the mentions inbox. A message qualifies when it [`message_mentions`] `me`
/// and is NOT authored by `me`. Each row's `unread` flag is true when its logical clock
/// is ABOVE that channel's last-read watermark in `last_read` (the #74 marker), so
/// viewing a channel clears its inbox highlights too. Sorted newest-first by
/// `(logical, MessageId)` — a deterministic tie-break so the order is stable — and
/// capped at `cap`. PURE; `snippet_of` renders a one-line content preview.
pub(crate) fn collect_mentions(
    messages: &HashMap<ChannelId, Vec<Message>>,
    last_read: &BTreeMap<String, u64>,
    me: &IdentityId,
    cap: usize,
    snippet_of: impl Fn(&Content) -> String,
) -> Vec<MentionEntry> {
    let mut out: Vec<MentionEntry> = Vec::new();
    for (channel, list) in messages {
        let marker = last_read.get(&channel.0).copied().unwrap_or(0);
        for m in list {
            if &m.author != me && message_mentions(m, me) {
                out.push(MentionEntry {
                    channel: channel.clone(),
                    message_id: m.id.clone(),
                    author: m.author.clone(),
                    snippet: snippet_of(&m.content),
                    logical: m.time.logical,
                    unread: m.time.logical > marker,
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

/// Advance the durable last-read watermark for `channel` to `logical` (FORWARD-only)
/// and persist Settings. The mark-as-read primitive shared by [`select_channel`] and
/// the "message arrived in the channel I am viewing" path. A no-op (no write) when the
/// watermark would not move, so re-opening a channel with no new messages does not
/// churn the file. Persisting on each advance is fine at chat scale; a save error is
/// logged by [`persist_settings`], never fatal.
pub(crate) fn mark_read(mut ui: Ui, channel: &ChannelId, logical: u64) {
    let mut next = ui.settings.peek().clone();
    let entry = next.last_read.entry(channel.0.clone()).or_insert(0);
    if logical <= *entry {
        return;
    }
    *entry = logical;
    ui.settings.set(next);
    persist_settings(ui);
}

/// Seed the rail unread badge for `channel` from a freshly-loaded `history` and the
/// persisted last-read marker. The BACKFILL path (startup repopulation + `ChannelJoined`):
/// unlike a live frame it does NOT increment — it recomputes the count from the durable
/// watermark via [`unread_after`]. Writes the count when non-zero, else clears any stale
/// entry (e.g. a re-join after the channel was read elsewhere).
pub(crate) fn seed_unread(mut ui: Ui, channel: &ChannelId, history: &[Message], me: &IdentityId) {
    let marker = ui
        .settings
        .peek()
        .last_read
        .get(&channel.0)
        .copied()
        .unwrap_or(0);
    let count = unread_after(history, marker, me);
    let mut map = ui.unread.write();
    if count > 0 {
        map.insert(channel.clone(), count);
    } else {
        map.remove(channel);
    }
}

/// Seed the rail MENTION badge for `channel` from a freshly-loaded `history` and the
/// persisted last-read marker — the mention analogue of [`seed_unread`] (the BACKFILL
/// path: startup repopulation + `ChannelJoined`). Recomputes the count from the durable
/// watermark via [`mentions_after`] (never increments), so a mention badge survives a
/// restart. Writes when non-zero, else clears any stale entry.
pub(crate) fn seed_mentions(mut ui: Ui, channel: &ChannelId, history: &[Message], me: &IdentityId) {
    let marker = ui
        .settings
        .peek()
        .last_read
        .get(&channel.0)
        .copied()
        .unwrap_or(0);
    let count = mentions_after(history, marker, me);
    let mut map = ui.mentions.write();
    if count > 0 {
        map.insert(channel.clone(), count);
    } else {
        map.remove(channel);
    }
}

/// Fold a propagated [`CallEvent`] into the per-channel call-participant set: `Join`
/// adds the author, `Leave` removes them; an empty set drops the key (no active call).
/// This is how every peer learns who is in a channel's call from the message rail.
pub(crate) fn fold_call_event(
    mut ui: Ui,
    channel: &ChannelId,
    author: &IdentityId,
    kind: CallEvent,
) {
    let mut map = ui.call_participants.write();
    match kind {
        CallEvent::Join => {
            map.entry(channel.clone())
                .or_default()
                .insert(author.clone());
        }
        CallEvent::Leave => {
            if let Some(set) = map.get_mut(channel) {
                set.remove(author);
                if set.is_empty() {
                    map.remove(channel);
                }
            }
        }
    }
}

/// Reorder the rail by moving `src` to `target`'s position, then persist the new
/// order. A no-op if `src == target` or `src` is not in the rail.
pub(crate) fn reorder_channels(mut ui: Ui, src: &ChannelId, target: &ChannelId) {
    if src == target {
        return;
    }
    let mut list = ui.channels.peek().clone();
    let Some(from) = list.iter().position(|c| c == src) else {
        return;
    };
    list.remove(from);
    // Drop `src` just before `target` (or at the end if `target` vanished).
    let at = list.iter().position(|c| c == target).unwrap_or(list.len());
    list.insert(at, src.clone());
    ui.channels.set(list);
    persist_channel_order(ui);
}

/// Persist the current rail order (channel names, in order) to settings.json so it
/// is restored on the next launch. A no-op if the order is unchanged.
pub(crate) fn persist_channel_order(mut ui: Ui) {
    let order: Vec<String> = ui.channels.peek().iter().map(|c| c.0.clone()).collect();
    let mut next = ui.settings.peek().clone();
    if next.channel_order == order {
        return;
    }
    next.channel_order = order;
    ui.settings.set(next.clone());
    if let Some(path) = paths::settings_path() {
        if let Err(e) = settings::save(&path, &next) {
            tracing::warn!("could not save channel order: {e}");
        }
    }
}

/// Apply the saved channel order to a freshly-loaded channel list. Stable: channels
/// named in `order` come first (in that order); any others keep their original
/// (discovery) order, after the listed ones.
pub(crate) fn apply_channel_order(
    mut channels: Vec<ChannelId>,
    order: &[String],
) -> Vec<ChannelId> {
    channels.sort_by_key(|c| {
        order
            .iter()
            .position(|name| name == &c.0)
            .unwrap_or(usize::MAX)
    });
    channels
}

/// Pull the current epoch for `channel` and store it (best effort).
pub(crate) async fn refresh_epoch(mut ui: Ui, handle: &RunnerHandle, channel: &ChannelId) {
    if let Ok(Some(epoch)) = handle.epoch(channel.clone()).await {
        ui.epochs.write().insert(channel.clone(), epoch);
    }
}

/// Refresh the cached roster for `channel` from the runner (best effort). Drives
/// the members sidebar; called on channel select and on any membership change.
pub(crate) async fn refresh_members(mut ui: Ui, handle: &RunnerHandle, channel: &ChannelId) {
    if let Ok(roster) = handle.members(channel.clone()).await {
        ui.members.write().insert(channel.clone(), roster);
    }
}

/// Load a file's bytes from the runner into the UI's `file_bytes` map (best
/// effort) so the attachment renders, and clear any in-flight fetch flag. `None`
/// (not held locally) leaves the placeholder/download affordance in place.
/// Show a transient notice toast and auto-dismiss it after a few seconds (it is
/// also closeable). A later notice replaces this one; the timer only clears the
/// message it set, so it never wipes a newer toast early.
pub(crate) fn show_notice(mut ui: Ui, message: String) {
    ui.notice.set(Some(message.clone()));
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

/// The file hash a message makes us want locally, if any: a file attachment, the
/// image of a custom emoji added to the channel's set, or the image of a custom-emoji
/// reaction (#90). Pure.
pub(crate) fn wanted_file_hash(message: &Message) -> Option<[u8; 32]> {
    match &message.content {
        Content::File(file) => Some(file.hash),
        Content::Emoji(change) => Some(change.image.hash),
        Content::Reaction(reaction) => reaction.emoji.custom().map(|(_, image)| image.hash),
        _ => None,
    }
}

/// Mark held every file `list` wants (see [`wanted_file_hash`]) that the local store
/// already holds, so attachments and custom emoji from earlier runs render without a
/// click. Metadata lookups only; no bytes are read.
pub(crate) async fn seed_files_held(ui: Ui, handle: &RunnerHandle, list: &[Message]) {
    let mut seen = HashSet::new();
    for hash in list.iter().filter_map(wanted_file_hash) {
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

/// Seed the per-member presence snapshot for `channel` from the runner (best
/// effort). Live changes thereafter arrive via `EngineEvent::PresenceChanged`.
pub(crate) async fn refresh_presence(mut ui: Ui, handle: &RunnerHandle, channel: &ChannelId) {
    if let Ok(snapshot) = handle.presence(channel.clone()).await {
        let map = snapshot.into_iter().collect();
        ui.presence.write().insert(channel.clone(), map);
    }
}

/// Rebuild the display-only [`ProfileView`] for `identity` from the runner and fold
/// it into the map (best effort). The view includes any locally-held avatar bytes.
pub(crate) async fn refresh_profile_view(mut ui: Ui, handle: &RunnerHandle, identity: &IdentityId) {
    if let Ok(Some(view)) = handle.profile_view(identity.clone()).await {
        ui.profiles.write().insert(identity.clone(), view);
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

/// Start a voice call on `channel`: ask the runner to start it (dial + attest the
/// other members), then mark it in-call locally and ensure we begin unmuted. A
/// failure surfaces as a toast; no protocol logic lives here.
pub(crate) async fn start_call(mut ui: Ui, channel: &ChannelId) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    // A call shares the one audio device with the self-test monitor; stop it first so it
    // cannot echo into the call (defends the case of starting a call without first closing
    // Settings — the normal close path is already covered by Shell's auto-stop effect).
    if *ui.self_test.peek() {
        ui.self_test.set(false);
        let _ = session.handle.stop_self_test().await;
    }
    match session.handle.start_call(channel.clone()).await {
        Ok(()) => {
            ui.calls.write().insert(channel.clone());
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
        }
        Err(e) => show_notice(ui, format!("Couldn't start the call: {e}")),
    }
}

/// End the voice call on `channel`: tear it down in the runner and clear the local
/// in-call + speaking + screen-share markers. Idempotent.
pub(crate) async fn end_call(mut ui: Ui, channel: &ChannelId) {
    if let Some(session) = ui.session.peek().clone() {
        let _ = session.handle.end_call(channel.clone()).await;
    }
    ui.calls.write().remove(channel);
    ui.speaking.write().remove(channel);
    // Per-participant pings are call-scoped; drop them so no stale ping lingers. Keyed
    // by identity, so clear the whole map (a call is single-instance in practice).
    ui.rtt.write().clear();
    // The runner stops any screen share on end_call; clear the local markers too.
    ui.sharing.write().remove(channel);
    ui.screen_sharers.write().remove(channel);
    ui.screen_last_seen.write().remove(channel);
    if ui.focused_share.peek().as_ref().map(|(c, _)| c) == Some(channel) {
        ui.focused_share.set(None);
    }
}

/// Start sharing our ENTIRE SCREEN on `channel` (milestone screen-share): ask the runner to
/// begin (capture → all-intra H.264 → fMP4 on [`harmony_runner::CALL_SCREEN_TRACK`]). First
/// capture triggers the macOS screen-recording permission prompt. Mirrors `ui.sharing`.
/// (Per-window selection via the system `SCContentSharingPicker` is deferred — DEFERRED.md.)
pub(crate) async fn start_screen_share(mut ui: Ui, channel: &ChannelId) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    match session.handle.start_screen_share(channel.clone()).await {
        Ok(()) => {
            ui.sharing.write().insert(channel.clone());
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

/// Stop sharing our screen on `channel`. Idempotent; clears the local marker + any expand.
pub(crate) async fn stop_screen_share(mut ui: Ui, channel: &ChannelId) {
    if let Some(session) = ui.session.peek().clone() {
        let _ = session.handle.stop_screen_share(channel.clone()).await;
    }
    ui.sharing.write().remove(channel);
    if ui.focused_share.peek().as_ref().map(|(c, _)| c) == Some(channel) {
        ui.focused_share.set(None);
    }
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
    let next = !session.muted.load(Ordering::Relaxed);
    session.muted.store(next, Ordering::Relaxed);
    ui.muted.set(next);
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
                    ui.profiles.write().insert(identity.clone(), view);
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

/// Parse the leading `major.minor.patch` numeric core of a version-ish string into a
/// comparable triple. Tolerates a leading `v`/`V`, ignores any `-prerelease`/`+build`
/// suffix (compares only the numeric core), and treats a missing component as `0`
/// (`"0.2"` → `[0, 2, 0]`). Returns `None` for an empty string or any non-numeric
/// component, so a garbage value never compares as a real version. Pure helper behind
/// [`remote_is_newer`].
fn parse_version_core(raw: &str) -> Option<[u64; 3]> {
    let trimmed = raw.trim();
    // Tolerate a leading `v` / `V` (GitHub tags are usually `vX.Y.Z`).
    let without_v = trimmed.strip_prefix(['v', 'V']).unwrap_or(trimmed);
    // Compare only the numeric core: drop any `-prerelease` / `+build` suffix.
    let core = without_v.split(['-', '+']).next().unwrap_or("");
    if core.is_empty() {
        return None;
    }
    let mut out = [0u64; 3];
    // Only the first three dotted components matter; extras are ignored.
    for (slot, part) in out.iter_mut().zip(core.split('.')) {
        *slot = part.parse::<u64>().ok()?;
    }
    Some(out)
}

/// Whether a remote GitHub Release `tag` names a build NEWER than the running one
/// (#94 v0). Both sides are reduced to their leading `major.minor.patch` integers via
/// [`parse_version_core`] (so `v0.2.0`, `0.2`, and `0.2.0-rc1` all normalise sanely),
/// then compared numerically; returns `true` ONLY when the remote is strictly greater.
/// A malformed/empty remote (or an unparseable local) yields `false` so the update
/// banner never nags on garbage. Pure + unit-tested; the live fetch passes the running
/// `env!("CARGO_PKG_VERSION")` as `local`.
pub(crate) fn remote_is_newer(local: &str, remote_tag: &str) -> bool {
    let (Some(remote), Some(local)) = (parse_version_core(remote_tag), parse_version_core(local))
    else {
        return false;
    };
    remote > local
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
    use harmony_core_types::{EmojiRef, FileRef, MessageId, Reaction, ReactionOp, SendTime};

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
            channel: ChannelId("general".to_string()),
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
        message(logical, id, author, Content::Text("hi".to_string()))
    }

    #[test]
    fn unread_after_empty_history_is_zero() {
        assert_eq!(unread_after(&[], 0, &IdentityId(ME)), 0);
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

    #[test]
    fn unread_after_counts_only_others_chat_above_marker() {
        let me = IdentityId(ME);
        let history = vec![
            text(1, 1, OTHER), // <= marker (2) -> read
            text(2, 2, OTHER), // == marker -> read (ties are read)
            text(3, 3, OTHER), // > marker -> UNREAD
            text(4, 4, ME),    // our own -> never unread
            text(5, 5, OTHER), // > marker -> UNREAD
        ];
        // Marker at logical 2: messages 1 and 2 are read, our own 4 never counts,
        // leaving 3 and 5.
        assert_eq!(unread_after(&history, 2, &me), 2);
        // Marker at/above the max -> nothing unread.
        assert_eq!(unread_after(&history, 5, &me), 0);
        assert_eq!(unread_after(&history, 99, &me), 0);
        // Marker at 0 -> every other-authored chat above 0 (all four but our own #4).
        assert_eq!(unread_after(&history, 0, &me), 4);
    }

    #[test]
    fn unread_after_chat_kinds_count_noise_does_not() {
        let me = IdentityId(ME);
        let file = FileRef {
            hash: [7; 32],
            size: 1,
            name: "a.txt".to_string(),
            mime: "text/plain".to_string(),
        };
        let history = vec![
            text(1, 1, OTHER), // Text -> counts
            message(
                2,
                2,
                OTHER,
                Content::Mention {
                    text: "@me hi".to_string(),
                    mentions: vec![me.clone()],
                },
            ), // Mention -> counts
            message(3, 3, OTHER, Content::File(file)), // File -> counts
            message(4, 4, OTHER, Content::Call(CallEvent::Join)), // Call -> excluded
            message(
                5,
                5,
                OTHER,
                Content::Reaction(Reaction {
                    target: MessageId([1; 32]),
                    emoji: EmojiRef::Unicode("👍".to_string()),
                    op: ReactionOp::Add,
                }),
            ), // Reaction -> excluded
            message(
                6,
                6,
                OTHER,
                Content::Unknown {
                    kind: 42,
                    raw: vec![1, 2, 3],
                },
            ), // Unknown placeholder -> excluded
        ];
        // Only the three chat kinds (Text/Mention/File) from another author count.
        assert_eq!(unread_after(&history, 0, &me), 3);
    }

    fn mention_of(logical: u64, id: u8, author: [u8; 32], mentions: &[[u8; 32]]) -> Message {
        message(
            logical,
            id,
            author,
            Content::Mention {
                text: "hey".to_string(),
                mentions: mentions.iter().map(|m| IdentityId(*m)).collect(),
            },
        )
    }

    fn reply_of(logical: u64, id: u8, author: [u8; 32], mentions: &[[u8; 32]]) -> Message {
        message(
            logical,
            id,
            author,
            Content::Reply {
                reply_to: MessageId([0; 32]),
                text: "re".to_string(),
                mentions: mentions.iter().map(|m| IdentityId(*m)).collect(),
            },
        )
    }

    #[test]
    fn message_mentions_matches_explicit_list_only() {
        let me = IdentityId(ME);
        // A Mention / Reply whose captured list contains me -> true; otherwise false.
        assert!(message_mentions(&mention_of(1, 1, OTHER, &[ME]), &me));
        assert!(!message_mentions(&mention_of(1, 1, OTHER, &[OTHER]), &me));
        assert!(message_mentions(&reply_of(1, 1, OTHER, &[ME]), &me));
        assert!(!message_mentions(&reply_of(1, 1, OTHER, &[OTHER]), &me));
        // Plain chat is never a mention (the @-list, not the reply target, decides).
        assert!(!message_mentions(&text(1, 1, OTHER), &me));
    }

    #[test]
    fn mentions_after_counts_only_others_mentions_above_marker() {
        let me = IdentityId(ME);
        let history = vec![
            mention_of(1, 1, OTHER, &[ME]),    // <= marker (2) -> read
            mention_of(2, 2, OTHER, &[ME]),    // == marker -> read (ties are read)
            mention_of(3, 3, OTHER, &[ME]),    // > marker -> UNREAD mention
            mention_of(4, 4, ME, &[OTHER]),    // our OWN mention -> never counts
            text(5, 5, OTHER),                 // plain text -> not a mention
            mention_of(6, 6, OTHER, &[OTHER]), // mentions someone else, not me
        ];
        // Marker at 2: only #3 is an unread mention of me.
        assert_eq!(mentions_after(&history, 2, &me), 1);
        // Marker at 0: #1/#2/#3 (others' mentions of me); our own #4 and the not-me
        // #6 never count, and the plain text #5 is not a mention.
        assert_eq!(mentions_after(&history, 0, &me), 3);
        // Marker at/above the max -> nothing.
        assert_eq!(mentions_after(&history, 6, &me), 0);
        // Empty history -> 0.
        assert_eq!(mentions_after(&[], 0, &me), 0);
    }

    #[test]
    fn collect_mentions_cross_channel_newest_first_capped_unread() {
        let me = IdentityId(ME);
        let mut messages: HashMap<ChannelId, Vec<Message>> = HashMap::new();
        messages.insert(
            ChannelId("general".to_string()),
            vec![
                mention_of(1, 1, OTHER, &[ME]), // read (marker 2)
                mention_of(5, 2, OTHER, &[ME]), // unread (5 > 2)
                text(3, 3, OTHER),              // not a mention
                mention_of(4, 4, ME, &[OTHER]), // our own -> excluded
            ],
        );
        messages.insert(
            ChannelId("random".to_string()),
            vec![mention_of(9, 5, OTHER, &[ME])], // unread (no marker -> 0)
        );
        let mut last_read: BTreeMap<String, u64> = BTreeMap::new();
        last_read.insert("general".to_string(), 2);

        let got = collect_mentions(&messages, &last_read, &me, MENTION_INBOX_CAP, |_| {
            "snip".to_string()
        });
        // Three mentions of me, sorted newest-first by logical clock (9, 5, 1).
        let ids: Vec<u8> = got.iter().map(|e| e.message_id.0[0]).collect();
        assert_eq!(ids, vec![5, 2, 1]);
        // Channel comes from the map key, the snippet from the closure.
        assert_eq!(got[0].channel.0, "random");
        assert_eq!(got[0].snippet, "snip");
        // Unread flags vs each channel's marker.
        assert!(got[0].unread); // random logical 9 > 0
        assert!(got[1].unread); // general logical 5 > 2
        assert!(!got[2].unread); // general logical 1 <= 2 (already read)

        // The cap bounds the result, keeping the newest.
        let capped = collect_mentions(&messages, &last_read, &me, 2, |_| "x".to_string());
        assert_eq!(capped.len(), 2);
        assert_eq!(
            capped.iter().map(|e| e.message_id.0[0]).collect::<Vec<_>>(),
            vec![5, 2]
        );

        // No mentions of me anywhere -> empty.
        let mut others: HashMap<ChannelId, Vec<Message>> = HashMap::new();
        others.insert(
            ChannelId("x".to_string()),
            vec![text(1, 1, OTHER), mention_of(2, 2, OTHER, &[OTHER])],
        );
        assert!(collect_mentions(&others, &last_read, &me, 50, |_| "_".to_string()).is_empty());
    }

    #[test]
    fn remote_is_newer_detects_a_higher_release() {
        // A strictly-greater remote core, at each position.
        assert!(remote_is_newer("0.1.0", "0.2.0"));
        assert!(remote_is_newer("1.2.3", "1.2.4"));
        assert!(remote_is_newer("1.2.3", "2.0.0"));
        assert!(remote_is_newer("0.9.9", "1.0.0"));
    }

    #[test]
    fn remote_is_newer_false_when_equal_or_older() {
        // Equal -> not newer (no nag when you're current).
        assert!(!remote_is_newer("1.2.3", "1.2.3"));
        // Older remote -> not newer.
        assert!(!remote_is_newer("1.2.3", "1.2.2"));
        assert!(!remote_is_newer("2.0.0", "1.9.9"));
    }

    #[test]
    fn remote_is_newer_tolerates_v_prefix() {
        // A leading `v`/`V` (GitHub's usual tag shape) is stripped before comparing.
        assert!(remote_is_newer("0.1.0", "v0.2.0"));
        assert!(remote_is_newer("v0.1.0", "v0.2.0"));
        assert!(!remote_is_newer("v0.2.0", "V0.2.0"));
    }

    #[test]
    fn remote_is_newer_handles_differing_component_counts() {
        // A missing component counts as 0, so `0.2` == `0.2.0` (not newer).
        assert!(!remote_is_newer("0.2.0", "0.2"));
        assert!(!remote_is_newer("0.2", "0.2.0"));
        // But `0.2` is still older than `0.2.1`.
        assert!(remote_is_newer("0.2", "0.2.1"));
        // Extra components beyond patch are ignored.
        assert!(!remote_is_newer("0.2.0", "0.2.0.9"));
    }

    #[test]
    fn remote_is_newer_ignores_prerelease_and_build_suffix() {
        // Only the numeric core is compared; a `-rc`/`+build` suffix is dropped.
        assert!(remote_is_newer("0.1.0", "0.2.0-rc1"));
        assert!(!remote_is_newer("0.2.0", "0.2.0-rc1"));
        assert!(!remote_is_newer("0.2.0", "0.2.0+build.7"));
    }

    #[test]
    fn remote_is_newer_false_on_malformed_or_empty_remote() {
        // Garbage / empty remote never nags.
        assert!(!remote_is_newer("0.1.0", ""));
        assert!(!remote_is_newer("0.1.0", "   "));
        assert!(!remote_is_newer("0.1.0", "v"));
        assert!(!remote_is_newer("0.1.0", "latest"));
        assert!(!remote_is_newer("0.1.0", "abc.def"));
        assert!(!remote_is_newer("0.1.0", "1.x.0"));
        // A malformed LOCAL is likewise treated conservatively (no banner).
        assert!(!remote_is_newer("not-a-version", "9.9.9"));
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
}
