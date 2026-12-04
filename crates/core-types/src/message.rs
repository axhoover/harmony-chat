//! Messages, their content, and the MLS application-frame payload.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{hex_short, ProfileRecord};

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

/// The most files one [`Post`] may attach.
pub const MAX_POST_ATTACHMENTS: usize = 10;
/// The most members one [`Post`] or [`Content::Edit`] may @-mention.
pub const MAX_MENTIONS: usize = 64;
/// The longest Unicode emoji glyph a reaction may carry, in bytes (a long ZWJ
/// sequence such as a family with skin tones is about 40).
pub const MAX_EMOJI_GLYPH_BYTES: usize = 64;

/// Logged, replicated channel content (an "op"), before encryption.
///
/// Every variant rides the same ordered, encrypted, store-and-forwarded rail and is
/// authored by the MLS-authenticated sender. A person reads only [`Content::Post`]
/// as a feed line; the others fold onto posts or onto channel state in
/// `harmony-model` (edits, deletes, reactions, the custom-emoji set, call presence).
///
/// The variant order is a STORAGE detail (the store logs `postcard(Message)` behind
/// a schema version), not a wire contract: on the wire each variant is a numbered
/// `content_kind` from `harmony-engine`'s append-only registry, and the message id
/// hashes those wire bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Content {
    /// A chat message: text, @-mentions, an optional reply target and attachments.
    Post(Post),
    /// The author replaces the text of one of their OWN earlier posts (`target`)
    /// with `text` (+ the @-mentions captured for it). Folded in `harmony-model`: an
    /// edit applies only when its author is the target's author, and the edit with
    /// the greatest `(logical, id)` wins.
    Edit {
        target: MessageId,
        text: String,
        mentions: Vec<crate::IdentityId>,
    },
    /// The author deletes one of their OWN earlier posts (`target`) for everyone.
    /// Logged so a peer that receives the target later still hides it; the engine
    /// also erases the target (and its edits) from the local log when the delete's
    /// author is the target's author.
    Delete { target: MessageId },
    /// A reaction to a post: see [`Reaction`].
    Reaction(Reaction),
    /// A change to the channel's shared custom-emoji set (DEFERRED.md #90): see
    /// [`EmojiChange`].
    Emoji(EmojiChange),
    /// A voice-call presence transition (the author joined or left the call).
    Call(CallEvent),
    /// A placeholder for a wire content kind this build does NOT understand (or a
    /// body that does not decode canonically), produced ONLY on decode, so a future
    /// op kind renders as a visible "unsupported message" line instead of vanishing.
    /// `kind` is the wire `content_kind`; `raw` is the exact wire body, kept so the
    /// placeholder persists in causal order and hashes to the sender's id.
    ///
    /// NEVER constructed on the send path and NEVER written to the wire:
    /// `harmony-engine` refuses to encode it.
    Unknown { kind: u32, raw: Vec<u8> },
}

/// A chat message (Discord-style): text with optional @-mentions, an optional
/// quoted reply target, and optional file attachments.
///
/// `mentions` is the EXACT set of identities the author picked from the composer
/// autocomplete (no fuzzy name matching): receivers flag "you were mentioned" by
/// membership, and the highlight is resolved at display time (id to current name),
/// so a rename after send may drop the highlight but never the notification. Only
/// each attachment's [`FileRef`](crate::FileRef) travels; bytes move by on-demand
/// blob fetch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Post {
    pub text: String,
    pub mentions: Vec<crate::IdentityId>,
    pub reply_to: Option<MessageId>,
    pub attachments: Vec<crate::FileRef>,
}

impl Post {
    /// A plain text post.
    pub fn text(text: impl Into<String>) -> Self {
        Post {
            text: text.into(),
            ..Post::default()
        }
    }

    /// A post carrying one file and no text.
    pub fn file(file: crate::FileRef) -> Self {
        Post {
            attachments: vec![file],
            ..Post::default()
        }
    }

    /// This post with `mentions` captured for its text.
    pub fn with_mentions(mut self, mentions: Vec<crate::IdentityId>) -> Self {
        self.mentions = mentions;
        self
    }

    /// This post as a reply quoting `target`.
    pub fn replying_to(mut self, target: MessageId) -> Self {
        self.reply_to = Some(target);
        self
    }
}

/// Why a [`Content`] failed validation ([`Content::validate`]).
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ContentError {
    #[error("a message needs text or an attachment")]
    EmptyPost,
    #[error("a message can attach at most {MAX_POST_ATTACHMENTS} files")]
    TooManyAttachments,
    #[error("a message can mention at most {MAX_MENTIONS} members")]
    TooManyMentions,
    #[error("invalid attachment: {0}")]
    File(#[from] crate::FileError),
    #[error("invalid custom emoji: {0}")]
    CustomEmoji(#[from] CustomEmojiError),
    #[error("a reaction needs one emoji of at most {MAX_EMOJI_GLYPH_BYTES} bytes")]
    BadEmoji,
}

impl Content {
    /// The per-kind validation table. The engine runs it before sending (so an
    /// invalid op is never ticked, echoed or broadcast) and `harmony-model` runs it
    /// on every op it folds (so a misbehaving peer's invalid op changes nothing).
    /// Pure and total. A [`Content::Unknown`] placeholder is valid here: it is inert
    /// and the engine refuses to SEND it separately.
    pub fn validate(&self) -> Result<(), ContentError> {
        match self {
            Content::Post(post) => {
                if post.text.is_empty() && post.attachments.is_empty() {
                    return Err(ContentError::EmptyPost);
                }
                if post.attachments.len() > MAX_POST_ATTACHMENTS {
                    return Err(ContentError::TooManyAttachments);
                }
                if post.mentions.len() > MAX_MENTIONS {
                    return Err(ContentError::TooManyMentions);
                }
                for file in &post.attachments {
                    file.validate()?;
                }
                Ok(())
            }
            Content::Edit { mentions, .. } => {
                if mentions.len() > MAX_MENTIONS {
                    return Err(ContentError::TooManyMentions);
                }
                Ok(())
            }
            Content::Reaction(reaction) => match &reaction.emoji {
                EmojiRef::Unicode(glyph) => {
                    if glyph.is_empty() || glyph.len() > MAX_EMOJI_GLYPH_BYTES {
                        return Err(ContentError::BadEmoji);
                    }
                    Ok(())
                }
                EmojiRef::Custom { name, image } => Ok(validate_custom_emoji(name, image)?),
            },
            Content::Emoji(change) => Ok(validate_custom_emoji(&change.name, &change.image)?),
            Content::Delete { .. } | Content::Call(_) | Content::Unknown { .. } => Ok(()),
        }
    }

    /// The post, if this content is one (the only kind a person reads as a line).
    pub fn post(&self) -> Option<&Post> {
        match self {
            Content::Post(post) => Some(post),
            _ => None,
        }
    }

    /// Whether this content is a chat line a person reads: a [`Content::Post`].
    pub fn is_chat_line(&self) -> bool {
        matches!(self, Content::Post(_))
    }

    /// Whether the author may EDIT this content with a [`Content::Edit`]: a post
    /// with text (an attachment-only post has no text to edit).
    pub fn is_editable(&self) -> bool {
        matches!(self, Content::Post(post) if !post.text.is_empty())
    }

    /// The `(text, mentions)` a person reads in this content: a post's; `None`
    /// otherwise.
    pub fn text_and_mentions(&self) -> Option<(&str, &[crate::IdentityId])> {
        self.post()
            .map(|post| (post.text.as_str(), post.mentions.as_slice()))
    }

    /// The op this content revises or reacts to (an edit's, delete's or reaction's
    /// target), which the store indexes so the target's dependants are found without
    /// a scan. A reply's quoted post is not a target: deleting it leaves the reply.
    pub fn target(&self) -> Option<&MessageId> {
        match self {
            Content::Edit { target, .. } | Content::Delete { target } => Some(target),
            Content::Reaction(reaction) => Some(&reaction.target),
            _ => None,
        }
    }

    /// The blobs this content references: a post's attachments, a custom emoji's
    /// image (as a set change or a reaction). Used for blob GC and auto-fetch.
    pub fn file_refs(&self) -> Vec<&crate::FileRef> {
        match self {
            Content::Post(post) => post.attachments.iter().collect(),
            Content::Emoji(change) => vec![&change.image],
            Content::Reaction(reaction) => reaction
                .emoji
                .custom()
                .map(|(_, image)| vec![image])
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }
}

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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub id: MessageId,
    pub channel: crate::ChannelId,
    pub author: crate::IdentityId,
    pub time: SendTime,
    pub content: Content,
    /// Auto-deletion window in ms since [`SendTime::wall_clock_ms`]; `None` = keep
    /// forever.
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
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MessageId(pub [u8; 32]);

impl core::fmt::Debug for MessageId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MessageId({})", hex_short(&self.0))
    }
}

/// What an MLS *application* frame carries, once decrypted: the LOGGED and
/// RECORD traffic of a channel. The encrypted-and-framed wire form is owned by
/// `harmony-engine`; this is just the in-memory shape. Ephemeral member state rides
/// the separate signal lane instead (see [`Signal`]).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AppPayload {
    /// A chat message: logged and surfaced to the UI.
    Chat(Message),
    /// A self-verifying profile announcement (last-writer-wins, signed by the
    /// announcing identity). Updates the profile cache; never logged as chat.
    Profile(ProfileRecord),
    /// A member's ACCOUNT RECORD (identity v2: account log, device certificates and
    /// revocations), so the channel learns that member's rotations and revoked
    /// devices. Self-authenticating (every statement in it is signed by an account
    /// root), so it is safe to relay; like [`Self::Profile`] it is broadcast live and
    /// buffered for catch-up, and the receiver persists the merged result.
    Account(AccountAnnounce),
}

/// Ephemeral member state, carried on the per-epoch SIGNAL LANE rather than the
/// MLS application ratchet: confidential to the channel, signed by the sending
/// device, NEVER logged and NEVER buffered for store-and-forward (meaningless once
/// stale). Sending one costs no ratchet step and no group-state write.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Signal {
    /// A presence heartbeat or goodbye (see [`PresenceBeat`]).
    Presence(PresenceBeat),
    /// The sender's wire-protocol generation (see [`VersionBeat`]).
    Version(VersionBeat),
    /// The sender's manual availability and custom message (see [`StatusBeat`]).
    Status(StatusBeat),
    /// The sender started or stopped sharing its screen (see [`ScreenShareBeat`]).
    ScreenShare(ScreenShareBeat),
    /// The sender is typing (see [`TypingBeat`]).
    Typing(TypingBeat),
}

/// An ephemeral "I am typing in this channel" beat. The sender repeats it at most
/// every few seconds while its composer holds a draft; a receiver shows the sender
/// as typing for a short window after the newest beat, and stops as soon as a
/// message from them arrives. A [`Signal`]: authenticated to its sender, NEVER logged
/// and NEVER relayed for catch-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypingBeat {
    /// The sender's wall-clock millis when it emitted the beat (diagnostic only; the
    /// receiver times the indicator with its own clock).
    pub sent_ms: u64,
}

/// An ephemeral presence heartbeat one member broadcasts on a channel: "I am
/// online" (sent periodically) or "I am going offline" (a best-effort goodbye on
/// a clean quit/logout). A [`Signal`]: authenticated to its sending device and
/// confidential to the channel membership, but NEVER written to the message log and
/// NEVER observed by the store-and-forward relay.
///
/// Liveness is also inferred from ABSENCE: a member whose last beat is older than
/// the receiver's freshness window is treated as offline even without a goodbye.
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
/// channel: "the build I am running speaks wire generation N". A [`Signal`], like
/// [`PresenceBeat`]: never logged, never replayed to a catching-up peer.
///
/// It exists purely so peers can DETECT skew: a receiver that sees a `protocol`
/// HIGHER than its own engine's `PROTOCOL_VERSION` knows a peer is on a newer wire
/// it may not fully understand, and warns its user to update (Compat-M3,
/// DEFERRED.md #93).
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
/// the signal lane like presence, never logged or relayed.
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
/// Sent ONCE per transition by the sharer's runner, never periodically. A [`Signal`]
/// like [`StatusBeat`] (authenticated to its sender, confidential to the channel) and,
/// like it, is NEVER written to the message log and NEVER observed by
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

    /// A [`Signal::Status`] round-trips through postcard intact.
    #[test]
    fn signal_status_round_trips() {
        let payload = Signal::Status(StatusBeat {
            state: PresenceState::Away,
            custom: "brb".to_string(),
            sent_ms: 7,
        });
        let bytes = postcard::to_allocvec(&payload).expect("encode");
        let back: Signal = postcard::from_bytes(&bytes).expect("decode");
        match back {
            Signal::Status(b) => {
                assert_eq!(b.state, PresenceState::Away);
                assert_eq!(b.custom, "brb");
                assert_eq!(b.sent_ms, 7);
            }
            other => panic!("expected Status, got {other:?}"),
        }
    }

    /// A [`Signal::ScreenShare`] round-trips through postcard intact.
    #[test]
    fn signal_screen_share_round_trips() {
        let beat = ScreenShareBeat {
            sharing: false,
            sent_ms: 42,
        };
        let bytes = postcard::to_allocvec(&Signal::ScreenShare(beat)).expect("encode");
        let back: Signal = postcard::from_bytes(&bytes).expect("decode");
        match back {
            Signal::ScreenShare(b) => assert_eq!(b, beat),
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
