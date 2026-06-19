//! Pure-ish view helpers the components call: channel-list bookkeeping, the
//! display fold, notices, and the small `Ui`-mutating actions. No `rsx!` here —
//! these are functions over the shared state in `crate::state`.

use std::sync::atomic::Ordering;
use std::sync::Mutex;

use dioxus::prelude::*;

use harmony_core_types::{CallEvent, ChannelId, IdentityId, Message};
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

/// Select `channel` for viewing: switch to it, clear its unread count, and leave
/// Settings. The single place a channel becomes the active view, so opening a
/// channel always marks it read.
pub(crate) fn select_channel(mut ui: Ui, channel: ChannelId) {
    ui.unread.write().remove(&channel);
    ui.selected.set(Some(channel));
    ui.show_settings.set(false);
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

pub(crate) async fn load_file_bytes(mut ui: Ui, handle: &RunnerHandle, hash: [u8; 32]) {
    if let Ok(Some(bytes)) = handle.file_bytes(hash).await {
        ui.file_bytes.write().insert(hash, bytes);
    }
    // Clear any in-flight/failed state now that we (may) hold the bytes.
    ui.file_state.write().remove(&hash);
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
