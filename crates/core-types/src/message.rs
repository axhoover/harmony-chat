//! Messages, their content, and the MLS application-frame payload.

use serde::{Deserialize, Serialize};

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
}

// NOTE: the `Content` variant ORDER is FROZEN: each postcard variant index is part
// of the content-addressed [`MessageId`] and of stored rows, so `Text`=0 / `File`=1
// / `Call`=2 / `Mention`=3 / `Reaction`=4 / `Unknown`=5 / `Reply`=6 can never be
// renumbered. Append new variants only.

/// An abstract reference to an emoji in a [`Reaction`]. The glyph itself is the
/// canonical aggregation key, so reactions key off `EmojiRef`, not a raw `String`.
///
/// APPEND-ONLY enum: a future custom-emoji milestone will append a
/// `Custom { name: String, blob: FileRef }` variant (a content-addressed
/// [`FileRef`](crate::FileRef) to the uploaded image), so everything already keys off
/// `EmojiRef` and that variant slots in WITHOUT a redesign. Only [`EmojiRef::Unicode`]
/// is built now; do NOT reorder existing variants (the postcard index rides the wire).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EmojiRef {
    /// A standard Unicode emoji, stored as its FULL glyph (e.g. "👍"). The glyph is
    /// the aggregation key, so the same emoji always folds together.
    Unicode(String),
}

impl EmojiRef {
    /// The display glyph if this is a Unicode emoji. A future `Custom` variant would
    /// resolve via its blob instead, so callers go through this accessor rather than
    /// matching the variant directly (keeping them forward-compatible).
    pub fn unicode(&self) -> Option<&str> {
        match self {
            EmojiRef::Unicode(glyph) => Some(glyph),
        }
    }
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
}
