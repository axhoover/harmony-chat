//! The shared GUI state types: the live `Session` and the `Ui` signal bundle the
//! components read and write via `use_context`, plus the small modal/card/status
//! enums. One canonical home so every component sees the same context types.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use dioxus::prelude::*;

use harmony_core_types::{ChannelId, IdentityId, Message, MessageId, PresenceState, SpaceId};
use harmony_media_cpal::DeviceSelection;
use harmony_runner::{ProfileView, RunnerHandle};
use harmony_transport::PeerAddr;

use crate::settings::Settings;

/// A live, unlocked session: the handle the UI drives, plus a little local
/// display context. `RunnerHandle` keeps the runner task alive as long as it
/// lives (every handle dropping closes the command space and stops the loop).
#[derive(Clone)]
pub(crate) struct Session {
    pub(crate) handle: RunnerHandle,
    pub(crate) me: IdentityId,
    pub(crate) username: String,
    pub(crate) local_addr: PeerAddr,
    /// The shared mute flag wired into the injected [`CpalBackend`] (raised = mic
    /// gated). The Mute button flips this atomic directly — no runner round-trip.
    pub(crate) muted: Arc<AtomicBool>,
    /// The shared input/output device selection wired into the [`CpalBackend`]. The
    /// Settings device dropdowns update it (and persist); the backend reads it at each
    /// call start, so a change applies to the NEXT call (mid-call hot-swap is deferred).
    pub(crate) devices: Arc<Mutex<DeviceSelection>>,
}

/// An account-level alert (identity v2).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AccountAlert {
    /// Another of our devices revoked THIS one: it can no longer act as us.
    SignedOut,
    /// Two different rotations of our account were seen (recovered twice).
    Forked,
}

/// Which modal overlay (if any) is open.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Modal {
    None,
    AddSpace,
    /// The Discover dialog: spaces shared in your spaces (`discover.rs`).
    Discover,
    /// The New message dialog: pick someone you share a space with (`direct.rs`).
    NewMessage,
}

/// An open right-click context menu on a space in the rail: which space and
/// where (viewport client coords) to anchor the menu.
#[derive(Clone, PartialEq)]
pub(crate) struct SpaceMenu {
    pub(crate) space: SpaceId,
    pub(crate) x: f64,
    pub(crate) y: f64,
}

/// Who is typing in a space: each typist's channel and when their window ends.
pub(crate) type Typists = HashMap<IdentityId, (ChannelId, u64)>;

/// What the open channel dialog does (create, rename or delete a channel of a space).
#[derive(Clone, PartialEq)]
pub(crate) enum ChannelAction {
    Create,
    /// Create a voice channel (the only kind that holds a call).
    CreateVoice,
    /// Rename the channel; the dialog starts from its current name.
    Rename(ChannelId, String),
    /// Delete the channel (named, for the confirmation).
    Delete(ChannelId, String),
}

/// The open channel dialog: which space it acts in and what it does.
#[derive(Clone, PartialEq)]
pub(crate) struct ChannelPrompt {
    pub(crate) space: SpaceId,
    pub(crate) action: ChannelAction,
}

/// An open context menu on a person (a call participant tile or a members-sidebar
/// row): whose menu and where (viewport client coords) to anchor it. The menu hosts
/// the Discord-style per-user controls — view profile, a local mute toggle, and a
/// roomy playback-volume slider (all LOCAL; volume never propagates).
#[derive(Clone, PartialEq)]
pub(crate) struct UserMenu {
    pub(crate) identity: IdentityId,
    pub(crate) x: f64,
    pub(crate) y: f64,
}

/// The open emoji REACT picker popover (M3 reactions): which message is being
/// reacted to (and on which space) and where to anchor the popover (viewport
/// client coords). `None` = closed. One global picker — a scrim closes it —
/// mirroring [`SpaceMenu`] / [`UserMenu`].
#[derive(Clone, PartialEq)]
pub(crate) struct ReactPicker {
    pub(crate) space: SpaceId,
    pub(crate) target: MessageId,
    pub(crate) x: f64,
    pub(crate) y: f64,
}

/// The generated invite link being shown for sharing (space name + the
/// `harmony://join/…` link to copy).
#[derive(Clone, PartialEq)]
pub(crate) struct InvitePrompt {
    pub(crate) space: SpaceId,
    /// The link just made, or `None` while choosing a new invite's options.
    pub(crate) link: Option<String>,
}

/// A channel's unsent message-box text and the members its `@Name`s were picked
/// as (the ids a send notifies).
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ChannelDraft {
    pub(crate) text: String,
    pub(crate) mentions: Vec<(String, IdentityId)>,
}

/// The message the composer is currently REPLYING to (a quoted-reply draft). Holds the
/// target id plus a CACHED author name + one-line snippet so the composer banner renders
/// without re-resolving the feed, and the `space` it belongs to so a space switch
/// drops a stale draft. `None` = not replying. Cleared on send, on ✕, on Esc, or when
/// the composer's space no longer matches.
#[derive(Clone, PartialEq)]
pub(crate) struct ReplyTarget {
    pub(crate) space: SpaceId,
    pub(crate) id: MessageId,
    pub(crate) author: String,
    pub(crate) snippet: String,
}

/// The message being edited in place (the ✎ affordance or Up-arrow in an empty
/// composer): which message, and the edit box's current text.
#[derive(Clone, PartialEq)]
pub(crate) struct EditDraft {
    pub(crate) space: SpaceId,
    pub(crate) id: MessageId,
    pub(crate) text: String,
}

/// The open click-to-view peer profile card. The card RENDERS from the live
/// `profiles` map (so it updates in place as `ProfileUpdated` / `AvatarUpdated`
/// arrive); this just holds whose card it is and the transient refresh state.
#[derive(Clone, PartialEq)]
pub(crate) struct ProfileCard {
    pub(crate) identity: IdentityId,
    /// A refresh is in flight (a provider was resolvable) — show a spinner on the
    /// avatar region until a profile/avatar update or a refresh-failure clears it.
    pub(crate) fetching: bool,
    /// The last refresh could not be fulfilled (offline / unknown peer). Shows a
    /// subtle "couldn't refresh" affordance; the cached view is still rendered.
    pub(crate) refresh_failed: bool,
}

/// A member's last-known MANUAL status overlay (Active/Away/Dnd + custom message),
/// learned from `EngineEvent::StatusChanged`. A PRESENTATION overlay shown only while
/// the member is online (see [`crate::helpers::member_dot`]); distinct from the profile
/// bio. Retained across an offline blip (the combine logic hides it while offline) and
/// dropped only when the member leaves / the space is left.
#[derive(Clone, PartialEq)]
pub(crate) struct StatusView {
    pub(crate) state: PresenceState,
    pub(crate) custom: String,
}

/// A LOCAL, ephemeral feed notice about a member's account (redesign R7): a rotated
/// root, signed-out devices, a fork, a departed member still holding the relay link.
/// Presence changes get NO line (Alex, 2026-12-24). Not a message and never propagated — it lives only in this client's session. `identity` is resolved to
/// the current display name at render time (rename-safe); `wall_clock_ms` positions it
/// in the feed timeline.
#[derive(Clone, PartialEq)]
pub(crate) struct FeedNotice {
    pub(crate) wall_clock_ms: u64,
    pub(crate) identity: IdentityId,
    /// What happened.
    pub(crate) kind: NoticeKind,
}

/// The kind of a local feed notice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NoticeKind {
    /// The member's account root key was rotated (a recovery, or a planned rotation).
    KeyChanged,
    /// The account root of a member we had VERIFIED was rotated, so the mark was
    /// dropped (R11): a thief holding their recovery phrase could have done it.
    VerifiedKeyChanged,
    /// The member signed out (revoked) this many of their devices.
    DevicesRemoved(usize),
    /// Two incompatible histories of the member's account were seen: someone else
    /// may hold their recovery phrase.
    AccountForked,
    /// The member left or was removed from a space that has a relay: they still
    /// hold its share link (shown to members who can change the relay).
    RelayLinkHeld,
}

impl NoticeKind {
    /// The feed text for a member named `name`.
    pub(crate) fn text(self, name: &str) -> String {
        match self {
            NoticeKind::KeyChanged => {
                format!("{name}'s account key changed. Their earlier messages are still theirs.")
            }
            NoticeKind::VerifiedKeyChanged => format!(
                "{name}'s account key changed, so they are no longer marked verified. Ask them whether they made this change, then verify them again."
            ),
            NoticeKind::DevicesRemoved(1) => format!("{name} signed out one of their devices"),
            NoticeKind::DevicesRemoved(n) => format!("{name} signed out {n} of their devices"),
            NoticeKind::AccountForked => format!(
                "Warning: two different versions of {name}'s account exist. Someone else may have their recovery phrase. Verify them again in person."
            ),
            NoticeKind::RelayLinkHeld => format!(
                "{name} is no longer in this space but still has the relay's share link. They cannot read messages, but they can still see the folder and change or delete its files. To shut them out, make a new share link for the same folder in Nextcloud, delete the old link, and paste the new one in Space settings → Relay."
            ),
        }
    }

    /// Whether the line should stand out (a possible compromise).
    pub(crate) fn is_warning(self) -> bool {
        matches!(
            self,
            NoticeKind::AccountForked | NoticeKind::VerifiedKeyChanged
        )
    }
}

/// UI delivery state for one of OUR OWN messages. Absent from the map = settled
/// (a peer's message, or an own send the runner confirmed reached a live overlay).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SendStatus {
    /// Broadcast, awaiting confirmation it reached a live overlay — rendered greyed.
    Sending,
    /// Could not reach any connected peer (e.g. severed after reconnect). Rendered
    /// with a "failed" affordance plus Resend / Delete actions.
    Failed,
    /// A direct message held on this device because the two people share no space
    /// right now (`EngineEvent::DirectWaiting`); it goes out once they do.
    Waiting,
    /// Another device in the space acknowledged holding it
    /// (`EngineEvent::MessageDelivered`, docs/sync-model.md D5). Overrides an
    /// earlier `Failed`: the message got out after all (F5).
    Received,
}

/// Fetch state of a file attachment whose bytes we do not yet hold locally.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileFetchState {
    /// A fetch is in flight: `received` of `total` bytes so far (from the runner's
    /// throttled `FileProgress`; both 0 until the first report).
    Fetching { received: u64, total: u64 },
    /// The last fetch failed (sender likely offline) — offer a retry.
    Failed,
}

/// All app state, as `Copy` signal handles, shared through context.
#[derive(Clone, Copy)]
pub(crate) struct Ui {
    pub(crate) settings: Signal<Settings>,
    /// The user's custom stylesheet text (display-only; layered over the bundled
    /// theme when `settings.custom_css_enabled`). Empty = none. Persisted separately
    /// at [`paths::custom_css_path`], loaded once on start.
    pub(crate) custom_css: Signal<String>,
    pub(crate) session: Signal<Option<Session>>,
    pub(crate) selected: Signal<Option<SpaceId>>,
    /// The channel last opened in each space. Absent, or a channel no longer listed
    /// (deleted), reads as `#general`; see [`crate::helpers::channel_in_view`].
    pub(crate) selected_channel: Signal<HashMap<SpaceId, ChannelId>>,
    pub(crate) spaces: Signal<Vec<SpaceId>>,
    /// Spaces we asked to join whose Welcome has not arrived yet (DEFERRED.md
    /// #8). The runner keeps asking the invite's contacts; the rail lists these
    /// as "waiting" with a cancel button. Cleared on `SpaceJoined` /
    /// `SpaceLeft`.
    pub(crate) joining: Signal<Vec<SpaceId>>,
    /// Each space's context (name, description, invites, approvals; DEFERRED.md
    /// #117), from `SpaceContextChanged` and seeded at startup.
    pub(crate) contexts: Signal<HashMap<SpaceId, harmony_core_types::SpaceContext>>,
    /// Every direct conversation and message request, by conversation id
    /// (`direct.rs`). A conversation is a space of its own, so its messages, model
    /// and unread counts live in the per-space maps, but it is NEVER in `spaces`.
    pub(crate) directs: Signal<HashMap<SpaceId, harmony_runner::DirectSummary>>,
    /// Each space's relay health (`EngineEvent::DepotStatusChanged`, docs/relay.md).
    pub(crate) depot_status: Signal<HashMap<SpaceId, harmony_engine::DepotStatus>>,
    /// The name an invite link suggested for a space we are still joining (shown
    /// until its context arrives with the Welcome).
    pub(crate) join_names: Signal<HashMap<SpaceId, String>>,
    /// Why a pending join is stuck, per space: refused, or waiting for approval.
    pub(crate) join_status: Signal<HashMap<SpaceId, String>>,
    pub(crate) messages: Signal<HashMap<SpaceId, Vec<Message>>>,
    /// Per-space folded view of `messages` (edits, deletes, reactions, the custom-emoji
    /// set, call lines), kept current ONE op at a time so a render never re-folds the
    /// whole history. Changed only together with `messages`, through
    /// `set_space_history` / `add_space_message` / `remove_space_message` /
    /// `drop_space_messages`.
    pub(crate) models: Signal<HashMap<SpaceId, harmony_model::SpaceModel>>,
    pub(crate) epochs: Signal<HashMap<SpaceId, u64>>,
    /// Known peer profiles, keyed by identity. Drives author name/colour in the
    /// feed; a missing entry falls back to the deterministic identity-derived look.
    pub(crate) profiles: Signal<HashMap<IdentityId, ProfileView>>,
    /// Per-space MLS roster (every active member's identity, including our own).
    /// Drives the right-hand members sidebar; refreshed on select + membership
    /// changes. Each id is paired with `profiles` for its display look.
    pub(crate) members: Signal<HashMap<SpaceId, Vec<IdentityId>>>,
    /// Per-space, per-member online presence (true = a fresh heartbeat seen).
    /// Drives the presence dots in the members sidebar; seeded on select and
    /// updated live from `EngineEvent::PresenceChanged`. Absent = unknown.
    pub(crate) presence: Signal<HashMap<SpaceId, HashMap<IdentityId, bool>>>,
    /// Per-space, per-member MANUAL status overlay (Active/Away/Dnd + custom message),
    /// updated live from `EngineEvent::StatusChanged`. Combined with `presence` to colour
    /// the members-sidebar dot and show the custom line — but ONLY while the member is
    /// online (offline wins; see [`crate::helpers::member_dot`]). RETAINED across an
    /// offline blip; dropped when the member leaves / the space is left. Absent = no
    /// manual override (a peer too old to advertise one, or who never set one) -> Active.
    pub(crate) member_status: Signal<HashMap<SpaceId, HashMap<IdentityId, StatusView>>>,
    /// Per-space LOCAL feed notices (account events, redesign R7), interleaved into the feed by
    /// `wall_clock_ms`. Ephemeral + session-only (never logged, never propagated);
    /// cleared for a space on `SpaceLeft`.
    pub(crate) feed_notices: Signal<HashMap<SpaceId, Vec<FeedNotice>>>,
    /// Content hashes of the file attachments held COMPLETELY in the local blob store.
    /// Only the fact is kept here, never the bytes (DEFERRED.md #24): images and videos
    /// stream from the store over the `harmony-file` protocol and other files are saved
    /// by streaming to disk. Set when a `FileAvailable` arrives or when a received
    /// file is already on disk. Absent = not held yet (show a placeholder / download).
    pub(crate) files_held: Signal<HashSet<[u8; 32]>>,
    /// Per-file-hash fetch state (in flight with progress / failed) for files we do
    /// NOT yet hold. Drives the placeholder: a progress bar while fetching, a "couldn't
    /// download · try again" affordance on failure. Absent (and not held) = offer a
    /// plain Download. Cleared once the file is held (`files_held`).
    pub(crate) file_state: Signal<HashMap<[u8; 32], FileFetchState>>,
    /// A transient notice toast (e.g. "file too large"), or `None`. Auto-dismisses
    /// after a few seconds and is closeable. See [`show_notice`].
    pub(crate) notice: Signal<Option<String>>,
    /// Send status for OUR OWN messages, keyed by id. Absent = settled/normal.
    pub(crate) send_status: Signal<HashMap<MessageId, SendStatus>>,
    /// Ids THIS device just sent ([`EngineEvent::SentFromHere`]), consumed by the
    /// echo's `MessageReceived`: only these get a "sending…" state. A post from
    /// another device of our account has our author but is not ours to track.
    pub(crate) sent_here: Signal<HashSet<MessageId>>,
    /// Channels whose badges are counted again from the engine shortly
    /// ([`crate::helpers::schedule_badge_recount`]): a burst of arrivals costs
    /// one count per channel.
    pub(crate) badge_recounts: Signal<HashSet<(SpaceId, ChannelId)>>,
    /// Live per-space connectivity (true = ≥1 connected peer). Drives the
    /// online/offline indicator. Absent = unknown/connecting.
    pub(crate) connections: Signal<HashMap<SpaceId, bool>>,
    /// Spaces whose MLS epoch is IN FLUX (a membership commit / self-update
    /// propagating, or we are behind and catching up), from the engine's flip-only
    /// [`EngineEvent::SyncStateChanged`]. Drives the composer's non-blocking "Syncing…"
    /// indicator; sends during this window still work (deferred + flushed engine-side,
    /// shown via the existing "sending…" path). Cleared for a space on `SpaceLeft`.
    pub(crate) syncing: Signal<HashSet<SpaceId>>,
    /// The subset of [`Self::syncing`] whose only cause is OUR OWN pending change
    /// (a setting, role or member change waiting out the settle window), from
    /// `SyncStateChanged::own_change`. Worded "Applying your change…", not
    /// "Catching up…".
    pub(crate) applying: Signal<HashSet<SpaceId>>,
    /// Spaces where a peer advertised a wire-protocol version NEWER than ours, from
    /// the engine's flip-only [`harmony_engine::EngineEvent::PeerVersionAhead`]
    /// (Compat-M3, #93). Drives a non-blocking, dismissible "a peer is on a newer
    /// version — update" banner. Cleared for a space on `SpaceLeft`, or when the
    /// user dismisses the banner. No warning fires today (every peer is the same
    /// version); it lights up once a future build bumps `PROTOCOL_VERSION` in a mixed
    /// deployment.
    pub(crate) version_ahead: Signal<HashSet<SpaceId>>,
    /// What the app knows about a newer release (#94): nothing, a release to install by
    /// hand, a verified download waiting for a restart, or an install in progress. Drives
    /// the top update banner and Settings → Updates. NOT persisted: the check runs again
    /// on every launch (a download from an earlier launch is found and reused). DISTINCT
    /// from [`Self::version_ahead`], which warns about a newer PEER (a wire-protocol
    /// skew); this is about a newer BUILD existing upstream.
    pub(crate) update: Signal<crate::updates::UpdateState>,
    /// One line about the last update check, shown in Settings → Updates.
    pub(crate) update_status: Signal<String>,
    /// Whether an update check is running (disables "Check for updates").
    pub(crate) update_checking: Signal<bool>,
    /// The version whose banner the person dismissed this session, if any.
    pub(crate) update_dismissed: Signal<Option<String>>,
    pub(crate) show_settings: Signal<bool>,
    /// The space whose settings dialog is open, if any (the space's right-click menu
    /// → Space settings…).
    pub(crate) space_settings: Signal<Option<SpaceId>>,
    pub(crate) modal: Signal<Modal>,
    /// The open click-to-view peer profile card, if any.
    pub(crate) profile_card: Signal<Option<ProfileCard>>,
    /// The open right-click space context menu, if any.
    pub(crate) space_menu: Signal<Option<SpaceMenu>>,
    /// The open per-user context menu (call participant / member row), if any.
    pub(crate) user_menu: Signal<Option<UserMenu>>,
    /// A generated invite link being shown for sharing, if any.
    pub(crate) invite: Signal<Option<InvitePrompt>>,
    /// The space whose Roles dialog is open.
    pub(crate) roles_modal: Signal<Option<SpaceId>>,
    /// The open private-channel dialog (create one, or invite people to one).
    pub(crate) private_prompt: Signal<Option<crate::private_channels::PrivatePrompt>>,
    /// Private channels this run already asked to join (so one invitation is
    /// acted on once, whatever happens to the join).
    pub(crate) private_asked: Signal<std::collections::HashSet<SpaceId>>,
    /// The person's settings as their devices last agreed on them (rule R17),
    /// kept to apply a verified mark again when an account's root changes.
    pub(crate) personal_settings: Signal<Vec<harmony_core_types::PersonalEntry>>,
    /// An invite link the next join dialog opens with (set by an invite embed
    /// or the Discover dialog, taken by `AddSpaceModal`).
    pub(crate) join_prefill: Signal<String>,
    /// What each looked-up domain's `_harmony` TXT records say, by normalized
    /// domain: `None` while the lookup runs, `Some(Err)` when it failed
    /// (`discover::check_domain`). Kept for the session.
    /// When each domain was last looked up (`discover::DOMAIN_CACHE_TTL`).
    pub(crate) domain_checked: Signal<HashMap<String, std::time::Instant>>,
    pub(crate) domains:
        Signal<HashMap<String, Option<Result<harmony_core_types::DomainRecords, String>>>>,
    /// The open emoji REACT picker popover (M3 reactions), if any.
    pub(crate) react_picker: Signal<Option<ReactPicker>>,
    /// The open right-click menu on a message (`msg_menu`).
    pub(crate) msg_menu: Signal<Option<crate::msg_menu::MsgMenu>>,
    /// The message the composer is currently replying to (a quoted-reply draft), if
    /// any. Set by the ↩ hover affordance on a message; rendered as a banner above the
    /// composer textarea; cleared on send / ✕ / Esc / space switch.
    pub(crate) replying_to: Signal<Option<ReplyTarget>>,
    /// Unsent message-box text per (space, channel), so switching channels keeps
    /// what was being written (Discord-style). Session-only.
    pub(crate) drafts: Signal<HashMap<(SpaceId, ChannelId), ChannelDraft>>,
    /// Files staged to go out with the next message, per (space, channel): the
    /// upload tray (`upload_tray`). Session-only.
    pub(crate) uploads: Signal<HashMap<(SpaceId, ChannelId), Vec<crate::upload_tray::StagedFile>>>,
    /// Staged photos or videos that could not be fully cleaned, oldest first, each
    /// waiting for "Attach anyway" or "Don't attach".
    pub(crate) unclean_uploads: Signal<Vec<crate::upload_tray::UncleanUpload>>,
    /// The picture open in the full-size image viewer (clicked in a message).
    pub(crate) image_viewer: Signal<Option<harmony_core_types::FileRef>>,
    /// The open thread panel, pinned-messages popover and poll dialog.
    pub(crate) community: Signal<crate::community::Panels>,
    /// The message being edited in place, if any. Cleared on save, Esc, or a
    /// space switch.
    pub(crate) editing: Signal<Option<EditDraft>>,
    /// The own message awaiting a delete-for-everyone confirmation, if any (an
    /// inline confirm on its line).
    pub(crate) delete_confirm: Signal<Option<MessageId>>,
    /// Per space, who is typing, in which channel, and until when (wall-clock ms;
    /// see `typing.rs`).
    pub(crate) typing: Signal<HashMap<SpaceId, Typists>>,
    /// The open create / rename / delete channel dialog, if any.
    pub(crate) channel_prompt: Signal<Option<ChannelPrompt>>,
    /// A space awaiting a leave confirmation, if any (the confirm modal is open).
    pub(crate) leave_confirm: Signal<Option<SpaceId>>,
    /// The space currently being dragged in the rail to reorder, if any.
    pub(crate) drag_space: Signal<Option<SpaceId>>,
    /// Spaces with an ACTIVE local voice call (we pressed Call). Drives the
    /// Call/End toggle + "in call" indicator in the space header.
    pub(crate) calls: Signal<HashSet<SpaceId>>,
    /// Per-channel UNREAD count, by space: posts above the channel's last-read
    /// watermark. Seeded from the persisted watermark on startup/join, incremented
    /// live in the event pump, cleared when the channel is viewed (see
    /// [`crate::helpers::view_channel`]). A space's rail badge is the sum over its
    /// listed channels.
    pub(crate) unread: Signal<HashMap<SpaceId, HashMap<ChannelId, u32>>>,
    /// Per-channel UNREAD-MENTION count (#89), by space: posts that @-mention us above
    /// the channel's last-read watermark. A distinct, accent rail badge from `unread`.
    /// Recomputed from the persisted #74 marker on startup/join (so it survives a
    /// restart — see [`seed_mentions`]) and incremented live in the event pump;
    /// cleared when the space is viewed ([`select_space`] advances the marker).
    pub(crate) mentions: Signal<HashMap<SpaceId, HashMap<ChannelId, u32>>>,
    /// Whether the aggregated "your mentions" inbox panel is open (#89). A single
    /// global popover listing recent @-mentions across all spaces; a row click
    /// jumps to the message. Toggled by the header bell control.
    pub(crate) mention_inbox: Signal<bool>,
    /// The space-info popover under the top bar (R1) is open.
    pub(crate) status_popover: Signal<bool>,
    /// Narrow windows (R13): the channel list (and, narrower still, the space rail)
    /// is a drawer over the feed; this says whether it is open.
    pub(crate) nav_drawer: Signal<bool>,
    /// Narrow windows (R13): the members list is a drawer from the right.
    pub(crate) members_drawer: Signal<bool>,
    /// Per space, who is currently in a voice call and in WHICH channel's call (its
    /// room), folded from the propagated [`CallEvent`] stream (a join inserts, a
    /// leave of that room removes). A non-empty map means a call is live; its size
    /// is the space's participant count. Drives the rail's active-call indicator
    /// (style per [`CallIndicatorStyle`]) and the per-channel call markers.
    pub(crate) call_participants: Signal<HashMap<SpaceId, BTreeMap<IdentityId, ChannelId>>>,
    /// The channel whose call WE are in, per space we are in a call in (`calls`).
    pub(crate) call_rooms: Signal<HashMap<SpaceId, ChannelId>>,
    /// Per-space set of identities currently SPEAKING in the call, updated live from
    /// `EngineEvent::SpeakingChanged` (debounced runner-side VAD). Drives the call
    /// view's per-participant speaking ring. Cleared for a space on end_call / leave.
    /// A purely local signal — speaking is computed by this client, never propagated.
    pub(crate) speaking: Signal<HashMap<SpaceId, HashSet<IdentityId>>>,
    /// Per-call-participant estimated PING in milliseconds, updated live from the
    /// periodic `EngineEvent::PeerRtt` (read off iroh's media-connection RTT). Keyed by
    /// identity (a call is single-instance in practice); an entry exists only while we
    /// hold that peer's media connection, so it is CALL-SCOPED. Drives the small ping
    /// label on each call tile. A purely local signal — RTT is observed by this client,
    /// never propagated; cleared on end_call / leave.
    pub(crate) rtt: Signal<HashMap<IdentityId, u32>>,
    /// UI mirror of the session's mute flag, so the Mute button re-renders on toggle.
    /// The authoritative flag is `Session::muted` (read by the cpal backend).
    pub(crate) muted: Signal<bool>,
    /// Deafened: no call audio plays (`RunnerHandle::set_deafened`) and the mic is
    /// muted too, as in Discord. Kept across calls for the session.
    pub(crate) deafened: Signal<bool>,
    /// Whether the mic was already muted when we deafened, so undeafening puts it back.
    pub(crate) muted_before_deafen: Signal<bool>,
    /// Whether the local audio self-test ("hear myself") is running.
    pub(crate) self_test: Signal<bool>,
    /// Spaces WE are currently SCREEN-sharing on (milestone screen-share). Drives the
    /// Share/Stop toggle in the call controls. A local marker mirroring
    /// `RunnerHandle::start_screen_share`/`stop_screen_share` (and cleared when the runner
    /// ends a share itself, `EngineEvent::ScreenShareEnded`).
    pub(crate) sharing: Signal<HashSet<SpaceId>>,
    /// The space whose screen-share PICKER is open (DEFERRED.md #86a), or `None`. Set by
    /// the Share button; the picker clears it on Cancel or once a source is chosen.
    pub(crate) share_picker: Signal<Option<SpaceId>>,
    /// Per-space SET of identities currently screen-sharing (rendering a `<video>` tile).
    /// READ by the call stage ([`crate::stage`]); written ONLY when the set changes (a sharer added on its first
    /// frame, removed by the idle prune / roster removal). Kept separate from the per-frame
    /// timestamps below so an inbound frame (~12/s) does NOT re-render the call view.
    pub(crate) screen_sharers: Signal<HashMap<SpaceId, HashSet<IdentityId>>>,
    /// Per-space, per-sender LAST-FRAME wall-clock ms — refreshed on every `ScreenFrame`
    /// and read only by the idle-prune task (via `peek`). NOTHING renders from this, so the
    /// per-frame write triggers no re-render (which would otherwise churn the `<video>`).
    pub(crate) screen_last_seen: Signal<HashMap<SpaceId, HashMap<IdentityId, u64>>>,
    /// Per space, the members whose member-state beat says they share their screen
    /// (from `EngineEvent::ScreenShareChanged`), whether or not we watch: a share we do
    /// not watch shows a Watch button instead of video.
    pub(crate) announced_sharers: Signal<HashMap<SpaceId, HashSet<IdentityId>>>,
    /// Per space, whose shares we WATCH (derived by [`crate::watching::refresh`] and told
    /// to the runner; a sharer sends its screen only to its watchers).
    pub(crate) watching: Signal<HashMap<SpaceId, HashSet<IdentityId>>>,
    /// The person's Watch (`true`) / Stop watching (`false`) pick per (space, sharer),
    /// overriding `Settings::auto_watch_shares` for that share; forgotten when it ends.
    pub(crate) watch_choice: Signal<HashMap<(SpaceId, IdentityId), bool>>,
    /// Per space, who watches OUR share (from `EngineEvent::ShareWatchers`).
    pub(crate) share_watchers: Signal<HashMap<SpaceId, Vec<IdentityId>>>,
    /// The (space, sharer) the person put in FOCUS on the call stage ([`crate::stage`]) by
    /// clicking its tile: that share fills the stage with the other participants in a
    /// strip below. `None` = the stage picks the first share it can show. Cleared on
    /// end-call / leave / the sharer stopping.
    pub(crate) focused_share: Signal<Option<(SpaceId, IdentityId)>>,
    /// The sharer whose share is shown FULL SCREEN: the whole call stage covers the
    /// window AND the OS window goes fullscreen (we drive fullscreen ourselves; WKWebView
    /// blocks the JS Fullscreen API). Cleared by Exit full screen / Esc / the sharer stopping.
    pub(crate) fullscreen_share: Signal<Option<IdentityId>>,
    /// The call stage shows the GRID even while a share could be focused (the person
    /// pressed the grid layout). Session-only.
    pub(crate) stage_grid: Signal<bool>,
    /// The strip of other participants under a focused share is hidden. Session-only.
    pub(crate) stage_strip_hidden: Signal<bool>,
    /// The share whose mini player the person closed (it stays closed until another
    /// share is in focus or they go back to the call).
    pub(crate) pip_closed: Signal<Option<IdentityId>>,
    /// Where the chat beside the stage was last read: (space, voice channel, newest post
    /// time then). The closed chat's badge counts posts since. `None` while it is open.
    pub(crate) stage_chat_seen: Signal<Option<(SpaceId, ChannelId, u64)>>,
    /// How many of the selected space's newest messages the feed renders (the
    /// feed window). Starts at [`crate::FEED_WINDOW_MESSAGES`], grows a page per
    /// "Show older messages", and resets when a space is selected.
    pub(crate) feed_window: Signal<usize>,
    /// Where the "new since you were last here" divider goes (R3): the channel's
    /// read watermark as it stood just BEFORE the channel was last opened, kept while
    /// that channel stays in view. `None` = no divider (nothing was unread).
    pub(crate) new_since: Signal<Option<(SpaceId, ChannelId, u64)>>,
    /// The `(space, channel)` feeds whose store holds lines OLDER than any we have
    /// loaded (the app loads one page per channel, then a page per "Show older
    /// messages" once the loaded ones are all shown). Absent = nothing older.
    pub(crate) history_more: Signal<HashSet<(SpaceId, ChannelId)>>,
    /// Per space, the posts quoted by loaded replies that are not loaded as lines
    /// themselves (above the loaded pages, or in another channel), so a reply's
    /// quote resolves without loading its target into the feed.
    pub(crate) reply_targets: Signal<HashMap<SpaceId, HashMap<MessageId, Message>>>,
    /// An account alert to show (signed out / forked), if any.
    pub(crate) account_alert: Signal<Option<AccountAlert>>,
    /// Bumped whenever our account's device set may have changed, so the
    /// Settings device list re-reads it.
    pub(crate) devices_rev: Signal<u64>,
    /// Screen-reader announcements waiting for the next flush (see [`crate::a11y`]).
    pub(crate) announcements: Signal<Vec<crate::a11y::Announcement>>,
    /// The keyboard shortcut sheet (Ctrl/Cmd+/) is open.
    pub(crate) shortcut_sheet: Signal<bool>,
    /// The quick switcher (Ctrl/Cmd+K) is open.
    pub(crate) quick_switcher: Signal<bool>,
    /// The webview zoom factor (Ctrl/Cmd +/-/0), 1.0 = 100%. Session-only.
    pub(crate) zoom: Signal<f64>,
}
