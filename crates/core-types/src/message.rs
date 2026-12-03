//! Messages, their content, and the MLS application-frame payload.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{hex_short, FileRef, ProfileRecord};

/// The maximum postcard-encoded size, in bytes, of a [`Content`] we will broadcast
/// INLINE on the message plane. Kept CONSERVATIVELY under the ~4 KiB iroh-gossip
/// per-message frame cap (DEFERRED.md #7) to leave headroom for MLS framing, the
/// `AppEnvelope` wrapper, and relay framing overhead. A message whose content
/// exceeds this is sent as a `.txt` file attachment on the proven blob rail instead
/// (the bytes move out of band like any file) — handled app-side, with the engine
/// hard-guarding via `EngineError::MessageTooLarge` so an oversize frame can never
/// reach the capped overlay.
pub const MAX_MESSAGE_CONTENT_BYTES: usize = 3072;

/// A logical send time. We do NOT trust wall-clock ordering across peers:
/// `logical` (a Lamport timestamp from `harmony-ordering`) is the authority,
/// `wall_clock_ms` is for display only.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SendTime {
    pub logical: u64,
    pub wall_clock_ms: u64,
}

/// Application-level message content, before encryption.
///
/// `Call` rides the SAME ordered, encrypted message rail as chat so call presence
/// propagates (online + store-and-forward) without a separate plane: each peer folds
/// the [`CallEvent`] stream to derive who is in a channel's call and to render the
/// grey "started a call" / "Call ended" status lines.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Content {
    Text(String),
    /// A file attachment: only this METADATA ([`FileRef`]) travels on the wire (and
    /// is logged); the bytes move out of band via an explicit, on-demand blob fetch
    /// keyed by [`FileRef::hash`] — exactly like an avatar.
    File(FileRef),
    /// A voice-call presence signal (the author joined or left the channel's call).
    Call(CallEvent),
    /// A chat message that @-mentions one or more members. `text` is the display
    /// string the author typed (it contains the `@DisplayName` runs); `mentions`
    /// is the EXACT set of [`IdentityId`]s the author selected from the composer
    /// autocomplete, captured at compose time (no fuzzy name-matching). Receivers
    /// flag "you were mentioned" by membership in `mentions`; the visual highlight
    /// is resolved at display time (id -> current name), so a rename after send may
    /// drop the HIGHLIGHT but never the NOTIFICATION.
    Mention {
        text: String,
        mentions: Vec<crate::IdentityId>,
    },
    /// A reaction to another message (the local user added or removed an emoji on a
    /// target). Rides the SAME `AppPayload::Chat` rail as any chat message, so it
    /// inherits authentication (author == MLS sender), local echo, ordering, and
    /// store-and-forward — the engine never folds or interprets it. Each
    /// `(target, emoji, reactor)` key is SINGLE-WRITER (only the reactor ever mutates
    /// its own entry), so the app folds the ordered stream (Add inserts the reactor,
    /// Remove removes; the last op per key wins) with NO conflict resolution. See
    /// [`Reaction`].
    Reaction(Reaction),
    /// A placeholder for a framed content kind this build does NOT understand —
    /// produced ONLY LOCALLY when DECODING an unsupported `KIND_CHAT_EXT` wire message
    /// (Compat-M2 cross-version framing; DEFERRED.md #93), so a future message TYPE
    /// renders as a visible "unsupported message" line instead of vanishing. `kind` is
    /// the unknown framed `content_kind`; `raw` is its undecoded postcard body, kept so
    /// the placeholder persists in causal order (it is storable like any `Content`).
    ///
    /// NEVER constructed on the send path and NEVER written to the wire: `harmony-engine`
    /// refuses to encode it. A peer reconstructs it from the framed wire form's stable
    /// header (id/author/time/lifetime survive intact), so it keeps its real identity and
    /// the author==MLS-sender binding.
    Unknown {
        kind: u32,
        raw: Vec<u8>,
    },
    /// A reply that quotes another message (Signal/Discord-style). `reply_to` is the
    /// [`MessageId`] of the target; `text` is the reply body the author typed (it may
    /// contain `@DisplayName` runs) and `mentions` is the EXACT set of [`IdentityId`]s
    /// the author selected from the composer autocomplete (captured at compose time,
    /// exactly like [`Content::Mention`]). The display quotes the target above the body
    /// (clickable to JUMP to it) and shows `‹message deleted›` when the target is gone.
    ///
    /// As the FIRST top-level variant added since the Compat-M2 framed path shipped, a
    /// Reply rides the FRAMED `KIND_CHAT_EXT` wire path (`CONTENT_KIND_REPLY`), NOT the
    /// legacy `KIND_CHAT` — so a pre-Reply peer renders it as a [`Content::Unknown`]
    /// placeholder instead of dropping the frame. See `harmony-engine`'s
    /// `decode_framed_content` and DEFERRED.md #93.
    Reply {
        reply_to: MessageId,
        text: String,
        mentions: Vec<crate::IdentityId>,
    },
    /// A change to the channel's shared custom-emoji set (DEFERRED.md #90): see
    /// [`EmojiChange`]. Logged and store-and-forwarded like any chat message, folded
    /// app-side; never shown as a feed line. A NEW top-level variant, so it rides the
    /// FRAMED `KIND_CHAT_EXT` path (`CONTENT_KIND_EMOJI`).
    Emoji(EmojiChange),
    /// The author replaces the text of one of their OWN earlier messages (`target`)
    /// with `text` (+ the @-mentions captured for it). Logged and store-and-forwarded
    /// like any chat message, folded APP-SIDE: the newest edit (by the author's
    /// Lamport clock) of a target wins, and an edit only applies when its author is
    /// the target's author (author == MLS sender, so nobody can edit someone else's
    /// message). Never shown as its own feed line. A NEW top-level variant, so it
    /// rides the FRAMED `KIND_CHAT_EXT` path (`CONTENT_KIND_EDIT`).
    Edit {
        target: MessageId,
        text: String,
        mentions: Vec<crate::IdentityId>,
    },
    /// The author deletes one of their OWN earlier messages (`target`) for everyone.
    /// Logged and store-and-forwarded so a peer that receives the target later still
    /// hides it; the engine also erases the target (and its edits) from the local log
    /// when the delete's author is the target's author. Never shown as a feed line.
    /// Rides the FRAMED `KIND_CHAT_EXT` path (`CONTENT_KIND_DELETE`).
    Delete {
        target: MessageId,
    },
}

impl Content {
    /// Whether this content is a chat message a person reads as a feed line: text,
    /// a file, a mention or a reply. Call signals, reactions, custom-emoji changes,
    /// edits, deletes and unknown placeholders are not.
    pub fn is_chat_line(&self) -> bool {
        matches!(
            self,
            Content::Text(_) | Content::File(_) | Content::Mention { .. } | Content::Reply { .. }
        )
    }

    /// Whether the author may EDIT this content with a [`Content::Edit`]: text, a
    /// mention or a reply (a file's metadata is not editable).
    pub fn is_editable(&self) -> bool {
        matches!(
            self,
            Content::Text(_) | Content::Mention { .. } | Content::Reply { .. }
        )
    }

    /// The `(text, mentions)` a person reads in this content, for the editable kinds;
    /// `None` otherwise.
    pub fn text_and_mentions(&self) -> Option<(&str, &[crate::IdentityId])> {
        match self {
            Content::Text(text) => Some((text, &[])),
            Content::Mention { text, mentions } | Content::Reply { text, mentions, .. } => {
                Some((text, mentions))
            }
            _ => None,
        }
    }
}

// NOTE: the `Content` variant ORDER is FROZEN: each postcard variant index is part
// of the content-addressed [`MessageId`] and of stored rows, so `Text`=0 / `File`=1
// / `Call`=2 / `Mention`=3 / `Reaction`=4 / `Unknown`=5 / `Reply`=6 / `Emoji`=7 /
// `Edit`=8 / `Delete`=9 can never be renumbered. Append new variants only.

/// The abstract emoji a reaction keys off. APPEND-ONLY: the variant order rides the
/// wire (postcard encodes the variant index inside [`Reaction`]), so never
/// reorder/renumber — `Unicode`=0 / `Custom`=1.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EmojiRef {
    /// A standard Unicode emoji, stored as its FULL glyph (e.g. "👍"). The glyph is
    /// the aggregation key, so the same emoji always folds together.
    Unicode(String),
    /// A custom (uploaded) emoji (DEFERRED.md #90): its `:name:` and a
    /// content-addressed [`FileRef`](crate::FileRef) to the small image. The ref is
    /// SELF-DESCRIBING, so a reaction renders even for a peer that never saw the
    /// emoji's [`EmojiChange`] (the image is fetched on demand like any file). The
    /// whole `(name, image)` pair is the aggregation key, so two different images that
    /// share a name fold as different emoji. Validate with [`validate_custom_emoji`].
    Custom { name: String, image: crate::FileRef },
}

impl EmojiRef {
    /// The display glyph if this is a Unicode emoji; `None` for a custom emoji, which
    /// renders from its image instead (see [`Self::custom`]).
    pub fn unicode(&self) -> Option<&str> {
        match self {
            EmojiRef::Unicode(glyph) => Some(glyph),
            EmojiRef::Custom { .. } => None,
        }
    }

    /// The `(name, image)` of a custom emoji; `None` for a Unicode emoji.
    pub fn custom(&self) -> Option<(&str, &crate::FileRef)> {
        match self {
            EmojiRef::Unicode(_) => None,
            EmojiRef::Custom { name, image } => Some((name, image)),
        }
    }
}

/// Shortest custom-emoji name, in characters.
pub const CUSTOM_EMOJI_NAME_MIN: usize = 2;
/// Longest custom-emoji name, in characters.
pub const CUSTOM_EMOJI_NAME_MAX: usize = 32;
/// Largest custom-emoji image, in bytes (256 KiB). Emoji render at chip size, so a
/// small cap keeps every auto-fetch cheap.
pub const MAX_CUSTOM_EMOJI_BYTES: u64 = 256 * 1024;
/// The image types a custom emoji may use (rendered by the webview's `<img>`).
pub const CUSTOM_EMOJI_MIMES: &[&str] = &["image/png", "image/gif", "image/webp", "image/jpeg"];

/// Why a custom emoji failed validation. Pure and panic-free.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum CustomEmojiError {
    #[error("emoji names are 2 to 32 characters")]
    NameLength,
    #[error("emoji names use only a-z, 0-9 and _")]
    NameChars,
    #[error("emoji images must be PNG, GIF, WebP or JPEG")]
    NotAnImage,
    #[error("emoji images must be at most 256 KiB")]
    TooLarge,
    #[error("emoji image is empty")]
    Empty,
}

/// Validate a custom emoji's `name` and `image`: a name of
/// [`CUSTOM_EMOJI_NAME_MIN`]..=[`CUSTOM_EMOJI_NAME_MAX`] characters from `[a-z0-9_]`
/// (so `:name:` is an unambiguous token in text), and an image of a
/// [`CUSTOM_EMOJI_MIMES`] type no larger than [`MAX_CUSTOM_EMOJI_BYTES`]. Both the
/// sender and every receiver run it: an invalid emoji is never sent, fetched or shown.
/// Pure; the first violation wins.
pub fn validate_custom_emoji(name: &str, image: &crate::FileRef) -> Result<(), CustomEmojiError> {
    let len = name.chars().count();
    if !(CUSTOM_EMOJI_NAME_MIN..=CUSTOM_EMOJI_NAME_MAX).contains(&len) {
        return Err(CustomEmojiError::NameLength);
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(CustomEmojiError::NameChars);
    }
    if !CUSTOM_EMOJI_MIMES.contains(&image.mime.as_str()) {
        return Err(CustomEmojiError::NotAnImage);
    }
    if image.size == 0 {
        return Err(CustomEmojiError::Empty);
    }
    if image.size > MAX_CUSTOM_EMOJI_BYTES {
        return Err(CustomEmojiError::TooLarge);
    }
    Ok(())
}

/// Adds a custom emoji to, or removes it from, a channel's shared emoji set
/// (DEFERRED.md #90), carried as a logged [`Content::Emoji`]. The set is FOLDED
/// APP-SIDE from the ordered log, like reactions: an `Add` claims `name` for `image`
/// if the name is free (the first claim in log order wins, so every peer converges);
/// a `Remove` frees it only when sent by the member whose `Add` holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmojiChange {
    /// The `:name:` (validated by [`validate_custom_emoji`]).
    pub name: String,
    /// The image, by content hash (fetched on demand, never carried inline).
    pub image: crate::FileRef,
    /// Add to or remove from the channel's set.
    pub op: ReactionOp,
}

/// Whether a [`Reaction`] ADDS or REMOVES the reactor's emoji on the target. Each
/// `(target, emoji, reactor)` key is single-writer, so a peer folds the ordered
/// reaction stream by applying ops in order — the last op per key wins.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum ReactionOp {
    /// The reactor added this emoji to the target.
    Add,
    /// The reactor removed their earlier reaction (a toggle off).
    Remove,
}

/// A reaction op carried in a [`Content::Reaction`] message: the reactor (the
/// [`Message`] author) `op`s `emoji` on `target`. The reactor is authenticated by the
/// same author==MLS-sender binding as any chat message, so a peer cannot forge
/// someone else's reaction.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reaction {
    /// The message being reacted to. A reaction whose target is missing or is not a
    /// chat message folds onto nothing and renders nothing.
    pub target: MessageId,
    /// The emoji, keyed by its abstract [`EmojiRef`].
    pub emoji: EmojiRef,
    /// Add or remove (toggle).
    pub op: ReactionOp,
}

/// A voice-call presence transition, carried in a [`Content::Call`] message. The
/// author is the [`Message`] author, so "X started a call" needs no extra field.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum CallEvent {
    /// The author joined (or opened) the channel's call.
    Join,
    /// The author left the channel's call.
    Leave,
}

/// A message as it lives in the local log, after decryption.
///
/// `lifetime_ms` is the author-chosen auto-deletion window (disappearing
/// messages): `None` means keep forever, `Some(ms)` means every peer deletes this
/// message once `ms` have elapsed since [`SendTime::wall_clock_ms`]. It is NOT part
/// of the content-addressed [`MessageId`] (which hashes only author/channel/logical
/// /content), so a message's identity does not depend on its lifetime; only its
/// author can send it (author == MLS sender), so no one else can re-stamp it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Message {
    pub id: MessageId,
    pub channel: crate::ChannelId,
    pub author: crate::IdentityId,
    pub time: SendTime,
    pub content: Content,
    /// Auto-deletion window in ms since [`SendTime::wall_clock_ms`]; `None` = keep
    /// forever. MUST stay the LAST field so its postcard encoding only appends to
    /// the pre-lifetime layout (see the store's legacy-decode migration).
    pub lifetime_ms: Option<u64>,
}

impl Message {
    /// The wall-clock ms at which this message auto-deletes, or `None` if it is
    /// kept forever. Saturating so a huge lifetime never overflows.
    pub fn expires_at(&self) -> Option<u64> {
        self.lifetime_ms
            .map(|ms| self.time.wall_clock_ms.saturating_add(ms))
    }

    /// Whether this message's auto-deletion window has elapsed by `now_ms`. A
    /// `None` (forever) lifetime never expires. Expiry is evaluated against each
    /// peer's own clock using the author's stamp + lifetime; clock skew shifts it
    /// by the skew, negligible at the hour/day/year granularity this feature uses.
    pub fn is_expired(&self, now_ms: u64) -> bool {
        matches!(self.expires_at(), Some(at) if now_ms >= at)
    }
}

/// Content-addressed message id (e.g. BLAKE3 of the canonical encoding).
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MessageId(pub [u8; 32]);

impl core::fmt::Debug for MessageId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MessageId({})", hex_short(&self.0))
    }
}

/// What an MLS *application* frame carries, once decrypted.
///
/// An app frame carries one `AppPayload`, of which chat is the first variant and
/// self-verifying signed records (a [`ProfileRecord`]) plus ephemeral presence are
/// the rest. The encrypted-and-framed wire form is owned by `harmony-engine` (which
/// versions it with a leading format byte so new variants can be added without
/// breaking old peers); this type is just the in-memory shape that gets
/// (de)serialized. Only chat is logged; a [`ProfileRecord`] updates the profile
/// cache and presence drives the online indicator.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AppPayload {
    /// A chat message (the existing path): logged and surfaced to the UI.
    Chat(Message),
    /// A self-verifying profile announcement (last-writer-wins, signed by the
    /// announcing identity). Updates the profile cache; never logged as chat.
    Profile(ProfileRecord),
    /// An ephemeral presence heartbeat (see [`PresenceBeat`]). Drives the
    /// per-member online/offline indicator. NEVER logged and NEVER buffered for
    /// store-and-forward — presence is meaningless once stale.
    Presence(PresenceBeat),
    /// An ephemeral wire-protocol-version advertisement (see [`VersionBeat`]).
    /// Rides the app rail like [`Self::Presence`] — authenticated to its sender,
    /// confidential to the channel, NEVER logged and NEVER buffered for
    /// store-and-forward. Drives the cross-version "a peer is on a newer build"
    /// warning (Compat-M3, DEFERRED.md #93); a peer too old to know this payload's
    /// wire kind simply skips it (the whole point of the skippable envelope).
    Version(VersionBeat),
    /// An ephemeral manual-status advertisement (see [`StatusBeat`]): a member's
    /// chosen [`PresenceState`] + optional custom message. Rides the app rail like
    /// [`Self::Presence`] on its OWN skippable wire kind — authenticated to its
    /// sender, confidential to the channel, NEVER logged and NEVER buffered for
    /// store-and-forward. A peer too old to know this payload's wire kind skips it
    /// (the plain online dot still works), so it stays cross-version safe.
    Status(StatusBeat),
    /// An ephemeral screen-share start/stop signal (see [`ScreenShareBeat`]). Rides
    /// the app rail like [`Self::Status`] on its OWN wire kind — authenticated to its
    /// sender, confidential to the channel, NEVER logged and NEVER buffered for
    /// store-and-forward. Lets a viewer drop a sharer's tile the moment they stop,
    /// instead of after the idle timeout (DEFERRED.md #85a).
    ScreenShare(ScreenShareBeat),
    /// A member's ACCOUNT RECORD (identity v2: account log, device certificates and
    /// revocations), so the channel learns that member's rotations and revoked
    /// devices. Self-authenticating (every statement in it is signed by an account
    /// root), so it is safe to relay; like [`Self::Profile`] it is broadcast live and
    /// buffered for catch-up, and the receiver persists the merged result.
    Account(AccountAnnounce),
    /// An ephemeral "I am typing" beat (see [`TypingBeat`]). Rides the app rail like
    /// [`Self::Presence`] on its OWN skippable wire kind: authenticated to its sender,
    /// NEVER logged and NEVER buffered for store-and-forward.
    Typing(TypingBeat),
}

/// An ephemeral "I am typing in this channel" beat. The sender repeats it at most
/// every few seconds while its composer holds a draft; a receiver shows the sender
/// as typing for a short window after the newest beat, and stops as soon as a
/// message from them arrives. Like [`PresenceBeat`] it is authenticated to its sender
/// (MLS app rail), NEVER logged and NEVER relayed for catch-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypingBeat {
    /// The sender's wall-clock millis when it emitted the beat (diagnostic only; the
    /// receiver times the indicator with its own clock).
    pub sent_ms: u64,
}

/// An ephemeral presence heartbeat one member broadcasts on a channel: "I am
/// online" (sent periodically) or "I am going offline" (a best-effort goodbye on
/// a clean quit/logout). It rides the MLS app rail like chat, so it is
/// authenticated to its sender (no separate identity↔transport mapping needed)
/// and confidential to the channel membership — but, unlike chat, it is NEVER
/// written to the message log and NEVER observed by the store-and-forward relay.
///
/// Liveness is also inferred from ABSENCE: a member whose last beat is older than
/// the receiver's freshness window is treated as offline even without a goodbye.
///
/// NOTE (cost): because this rides the MLS application ratchet, every beat consumes
/// one of the sender's application generations. A peer offline long enough to miss
/// very many of a chatty sender's beats may exceed OpenMLS's forward-ratchet window
/// when later catching up that sender's chat (see DEFERRED.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceBeat {
    /// Whether the sender is online. `false` is the best-effort goodbye.
    pub online: bool,
    /// The sender's wall-clock millis when it emitted the beat. A presence-ONLY
    /// ordering tiebreak (so a late-arriving older beat cannot override a newer
    /// state); never a message-ordering authority.
    pub sent_ms: u64,
}

/// An ephemeral wire-protocol-version advertisement one member broadcasts on a
/// channel: "the build I am running speaks wire generation N". Like
/// [`PresenceBeat`], it rides the MLS app rail (authenticated to its sender,
/// confidential to the channel membership), is NEVER written to the message log,
/// and is NEVER observed by the store-and-forward relay — a version advertisement
/// is meaningless once stale and must never replay to a catching-up peer.
///
/// It exists purely so peers can DETECT skew: a receiver that sees a `protocol`
/// HIGHER than its own engine's `PROTOCOL_VERSION` knows a peer is on a newer wire
/// it may not fully understand, and warns its user to update (Compat-M3,
/// DEFERRED.md #93). Carrying it as its OWN skippable app-payload kind (rather than
/// a field on [`PresenceBeat`]) is what keeps it cross-version safe: a peer too old
/// to know the kind skips the whole frame instead of failing to decode presence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionBeat {
    /// The sender's wire-protocol generation (the engine's `PROTOCOL_VERSION`).
    /// Monotonic: a value greater than the receiver's own means the sender is on a
    /// newer wire format.
    pub protocol: u32,
}

/// Upper bound on a custom presence status, in Unicode scalar values. Short by
/// design — it renders as a compact line under a member's name, distinct from (and
/// much shorter than) the profile `status` bio ([`STATUS_MAX_SCALARS`](crate::STATUS_MAX_SCALARS)).
pub const STATUS_CUSTOM_MAX_SCALARS: usize = 80;
/// Upper bound on a custom presence status in UTF-8 bytes (bounds wire/app-frame size;
/// the scalar cap is the real product limit).
pub const STATUS_CUSTOM_MAX_BYTES: usize = 320;

/// A member's manual PRESENCE STATE: a PRESENTATION overlay on the automatic
/// online/offline reachability the heartbeat ([`PresenceBeat`]) decides. Shown only
/// while the member is online; [`Active`](Self::Active) is the default (no override).
///
/// DISTINCT from the profile `status` bio (a long-lived self-description on
/// [`ProfileRecord`]): this is an ephemeral, per-session availability hint carried on
/// the SAME app rail as presence, never logged or relayed.
///
/// APPEND-ONLY: the variant order rides the wire (postcard encodes the variant index
/// inside [`StatusBeat`]), so never reorder/renumber — `Active`=0 / `Away`=1 / `Dnd`=2.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub enum PresenceState {
    /// Available — the default, equivalent to no manual override.
    #[default]
    Active,
    /// Away / idle.
    Away,
    /// Do not disturb.
    Dnd,
}

/// An ephemeral manual-status beat one member broadcasts on a channel: their chosen
/// [`PresenceState`] plus an optional free-text `custom` message. Rides the MLS app
/// rail like [`PresenceBeat`] — authenticated to its sender, confidential to the
/// channel membership — but, like presence, is NEVER written to the message log and
/// NEVER observed by the store-and-forward relay (a stale status must never replay to
/// a catching-up peer). It rides its OWN skippable app-payload kind so a peer too old
/// to know it simply skips the frame (the plain online dot still works).
///
/// `sent_ms` is the sender's wall-clock stamp, a presence-ONLY reorder tiebreak (so a
/// late-arriving older-stamped beat cannot override a newer state); never a
/// message-ordering authority. `custom` is capped at [`STATUS_CUSTOM_MAX_SCALARS`]
/// scalars / [`STATUS_CUSTOM_MAX_BYTES`] bytes and must be control-char-free; the
/// sender validates with [`validate_status_custom`] before broadcasting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusBeat {
    /// The sender's chosen manual state (presentation overlay on online/offline).
    pub state: PresenceState,
    /// An optional free-text status message (empty = none). Capped/validated.
    pub custom: String,
    /// The sender's wall-clock millis when it emitted the beat (reorder tiebreak only).
    pub sent_ms: u64,
}

/// An ephemeral screen-share transition one member broadcasts on a channel: "I
/// started sharing my screen" (`sharing = true`) or "I stopped" (`sharing = false`).
/// Sent ONCE per transition by the sharer's runner, never periodically. Rides the MLS
/// app rail like [`StatusBeat`] (authenticated to its sender, confidential to the
/// channel) and, like it, is NEVER written to the message log and NEVER observed by
/// the store-and-forward relay: a stale share state must never replay to a
/// catching-up peer.
///
/// The video itself still rides the media plane; this beat only carries the
/// transition, so a viewer can clear the tile the moment the sharer stops instead of
/// waiting for the idle timeout. Delivery is best-effort: if the beat is lost the
/// viewer falls back to that timeout.
///
/// `sent_ms` is the sender's wall-clock stamp, a reorder tiebreak only (so a
/// late-arriving "started" cannot undo a newer "stopped"); never a message-ordering
/// authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenShareBeat {
    /// Whether the sender is now sharing its screen on this channel.
    pub sharing: bool,
    /// The sender's wall-clock millis when it emitted the beat (reorder tiebreak only).
    pub sent_ms: u64,
}

/// The opaque bytes of a postcard-encoded `harmony_account::AccountRecord`.
///
/// Opaque here so `core-types` stays free of the account crate's signature
/// dependencies; the engine decodes and verifies it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountAnnounce {
    /// `AccountRecord::to_bytes()`.
    pub record: Vec<u8>,
}

/// Why a custom presence status failed validation. Pure and panic-free; no path here
/// ever constructs an over-cap or control-bearing status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum StatusError {
    #[error("custom status exceeds the scalar cap")]
    TooLong,
    #[error("custom status exceeds the byte cap")]
    TooManyBytes,
    #[error("custom status contains a control character")]
    ControlChar,
}

/// Validate a custom presence status against its caps (scalars + bytes) and reject
/// interior control characters (so it always renders as one clean line). Empty is
/// valid (no custom message). Pure; the first violation wins. See
/// [`STATUS_CUSTOM_MAX_SCALARS`] / [`STATUS_CUSTOM_MAX_BYTES`].
pub fn validate_status_custom(custom: &str) -> Result<(), StatusError> {
    if custom.chars().count() > STATUS_CUSTOM_MAX_SCALARS {
        return Err(StatusError::TooLong);
    }
    if custom.len() > STATUS_CUSTOM_MAX_BYTES {
        return Err(StatusError::TooManyBytes);
    }
    if custom.chars().any(char::is_control) {
        return Err(StatusError::ControlChar);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IdentityId;

    /// The FROZEN `Content` postcard discriminants ride the wire + the content-addressed
    /// id, so they must never move. Postcard encodes an enum variant as a leading varint
    /// tag; assert each current variant's tag, with `Reply` pinned at 6.
    #[test]
    fn content_variant_tags_are_frozen() {
        let cases: [(Content, u8); 7] = [
            (Content::Text(String::new()), 0),
            (
                Content::File(FileRef {
                    hash: [0u8; 32],
                    size: 0,
                    name: String::new(),
                    mime: String::new(),
                }),
                1,
            ),
            (Content::Call(CallEvent::Join), 2),
            (
                Content::Mention {
                    text: String::new(),
                    mentions: Vec::new(),
                },
                3,
            ),
            (
                Content::Reaction(Reaction {
                    target: MessageId([0u8; 32]),
                    emoji: EmojiRef::Unicode("👍".to_string()),
                    op: ReactionOp::Add,
                }),
                4,
            ),
            (
                Content::Unknown {
                    kind: 0,
                    raw: Vec::new(),
                },
                5,
            ),
            (
                Content::Reply {
                    reply_to: MessageId([0u8; 32]),
                    text: String::new(),
                    mentions: Vec::new(),
                },
                6,
            ),
        ];
        for (content, tag) in cases {
            let bytes = postcard::to_allocvec(&content).expect("encode");
            assert_eq!(bytes[0], tag, "variant tag must stay frozen: {content:?}");
        }
    }

    /// A `Content::Reply` round-trips through postcard intact (reply_to / text /
    /// mentions all survive).
    #[test]
    fn reply_round_trips() {
        let reply = Content::Reply {
            reply_to: MessageId([9u8; 32]),
            text: "agreed, @bob".to_string(),
            mentions: vec![IdentityId([4u8; 32])],
        };
        let bytes = postcard::to_allocvec(&reply).expect("encode");
        let back: Content = postcard::from_bytes(&bytes).expect("decode");
        match back {
            Content::Reply {
                reply_to,
                text,
                mentions,
            } => {
                assert_eq!(reply_to, MessageId([9u8; 32]));
                assert_eq!(text, "agreed, @bob");
                assert_eq!(mentions, vec![IdentityId([4u8; 32])]);
            }
            other => panic!("expected Reply, got {other:?}"),
        }
    }

    /// [`PresenceState`] round-trips and its variant indices are pinned (they ride the
    /// wire inside a [`StatusBeat`]): `Active`=0 / `Away`=1 / `Dnd`=2.
    #[test]
    fn presence_state_round_trips_and_tags_are_frozen() {
        for (state, tag) in [
            (PresenceState::Active, 0u8),
            (PresenceState::Away, 1),
            (PresenceState::Dnd, 2),
        ] {
            let bytes = postcard::to_allocvec(&state).expect("encode");
            assert_eq!(bytes[0], tag, "variant tag must stay frozen: {state:?}");
            let back: PresenceState = postcard::from_bytes(&bytes).expect("decode");
            assert_eq!(back, state);
        }
        assert_eq!(PresenceState::default(), PresenceState::Active);
    }

    /// A [`StatusBeat`] round-trips through postcard intact (state / custom / sent_ms).
    #[test]
    fn status_beat_round_trips() {
        let beat = StatusBeat {
            state: PresenceState::Dnd,
            custom: "heads-down 🛠".to_string(),
            sent_ms: 99,
        };
        let bytes = postcard::to_allocvec(&beat).expect("encode");
        let back: StatusBeat = postcard::from_bytes(&bytes).expect("decode");
        assert_eq!(back, beat);
    }

    /// #90: custom-emoji validation accepts the documented names/types/sizes and
    /// rejects each violation with its typed reason.
    #[test]
    fn custom_emoji_validation() {
        let image = |mime: &str, size: u64| crate::FileRef {
            hash: [1; 32],
            size,
            name: "e.png".to_string(),
            mime: mime.to_string(),
        };
        let png = image("image/png", 1_000);
        assert_eq!(validate_custom_emoji("ok_2", &png), Ok(()));
        assert_eq!(
            validate_custom_emoji(&"a".repeat(CUSTOM_EMOJI_NAME_MAX), &png),
            Ok(())
        );
        assert_eq!(
            validate_custom_emoji("a", &png),
            Err(CustomEmojiError::NameLength)
        );
        assert_eq!(
            validate_custom_emoji(&"a".repeat(CUSTOM_EMOJI_NAME_MAX + 1), &png),
            Err(CustomEmojiError::NameLength)
        );
        for bad in ["Caps", "has-dash", "has space", "émoji", "a:b"] {
            assert_eq!(
                validate_custom_emoji(bad, &png),
                Err(CustomEmojiError::NameChars),
                "{bad}"
            );
        }
        assert_eq!(
            validate_custom_emoji("svg", &image("image/svg+xml", 10)),
            Err(CustomEmojiError::NotAnImage)
        );
        assert_eq!(
            validate_custom_emoji("empty", &image("image/png", 0)),
            Err(CustomEmojiError::Empty)
        );
        assert_eq!(
            validate_custom_emoji("max", &image("image/gif", MAX_CUSTOM_EMOJI_BYTES)),
            Ok(())
        );
        assert_eq!(
            validate_custom_emoji("big", &image("image/gif", MAX_CUSTOM_EMOJI_BYTES + 1)),
            Err(CustomEmojiError::TooLarge)
        );
    }

    /// An [`AppPayload::Status`] round-trips through postcard intact.
    #[test]
    fn app_payload_status_round_trips() {
        let payload = AppPayload::Status(StatusBeat {
            state: PresenceState::Away,
            custom: "brb".to_string(),
            sent_ms: 7,
        });
        let bytes = postcard::to_allocvec(&payload).expect("encode");
        let back: AppPayload = postcard::from_bytes(&bytes).expect("decode");
        match back {
            AppPayload::Status(b) => {
                assert_eq!(b.state, PresenceState::Away);
                assert_eq!(b.custom, "brb");
                assert_eq!(b.sent_ms, 7);
            }
            other => panic!("expected Status, got {other:?}"),
        }
    }

    /// An [`AppPayload::ScreenShare`] round-trips through postcard intact.
    #[test]
    fn app_payload_screen_share_round_trips() {
        let beat = ScreenShareBeat {
            sharing: false,
            sent_ms: 42,
        };
        let bytes = postcard::to_allocvec(&AppPayload::ScreenShare(beat)).expect("encode");
        let back: AppPayload = postcard::from_bytes(&bytes).expect("decode");
        match back {
            AppPayload::ScreenShare(b) => assert_eq!(b, beat),
            other => panic!("expected ScreenShare, got {other:?}"),
        }
    }

    /// Custom-status validation: empty and in-cap pass; over-scalar and
    /// control-bearing inputs fail with their typed reason. (The byte cap is a
    /// defensive 4× the scalar cap, mirroring the profile bio, so the scalar check
    /// always binds first for in-spec UTF-8 — the byte arm is belt-and-suspenders.)
    #[test]
    fn validate_status_custom_enforces_caps_and_control_chars() {
        assert!(validate_status_custom("").is_ok());
        assert!(validate_status_custom("just chilling 🛠").is_ok());
        let max_scalars = "a".repeat(STATUS_CUSTOM_MAX_SCALARS);
        assert!(validate_status_custom(&max_scalars).is_ok());
        let over_scalars = "a".repeat(STATUS_CUSTOM_MAX_SCALARS + 1);
        assert_eq!(
            validate_status_custom(&over_scalars),
            Err(StatusError::TooLong)
        );
        assert_eq!(
            validate_status_custom("line\nbreak"),
            Err(StatusError::ControlChar)
        );
        // The byte cap is set so a full scalar-cap string of 4-byte glyphs sits right
        // at it (never above), so a valid scalar count is always within the byte cap.
        assert_eq!(STATUS_CUSTOM_MAX_BYTES, STATUS_CUSTOM_MAX_SCALARS * 4);
    }
}
