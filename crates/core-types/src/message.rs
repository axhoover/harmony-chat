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

/// The longest post TEXT (UTF-8 bytes) the app sends inline: the content cap less
/// room for the rest of the post (its 32-byte channel id, the variant tags and length
/// varints, and a couple of mentions). Longer text goes out as a `message.txt`
/// attachment instead. The engine still checks the whole encoded content against
/// [`MAX_MESSAGE_CONTENT_BYTES`].
pub const MAX_POST_TEXT_BYTES: usize = MAX_MESSAGE_CONTENT_BYTES - 128;

/// A logical send time. We do NOT trust wall-clock ordering across peers:
/// `logical` (a Lamport timestamp from `harmony-ordering`) is the authority, and
/// `wall_clock_ms` is for display and lifetimes, with two exceptions where only
/// one account's ops are ordered and its devices act one after another in real
/// time: call ops (`harmony_model::CallOrderKey`) and a person's own entries
/// (`harmony_model::PersonalOrderKey`), ordered by wall clock first.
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

/// Logged, replicated space content (an "op"), before encryption.
///
/// Every variant rides the same ordered, encrypted, store-and-forwarded rail and is
/// authored by the MLS-authenticated sender. A person reads only [`Content::Post`]
/// as a feed line; the others fold onto posts or onto space state in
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
    /// A change to the space's shared custom-emoji set (DEFERRED.md #90): see
    /// [`EmojiChange`].
    Emoji(EmojiChange),
    /// A voice-call presence transition (the author joined or left the call).
    Call(CallEvent),
    /// A change to the space's channel list: see [`ChannelChange`].
    Channel(ChannelChange),
    /// Pin or unpin a post: see [`PinChange`].
    Pin(PinChange),
    /// A vote in a poll: see [`Vote`].
    Vote(Vote),
    /// A change to a space-wide policy: see [`PolicyChange`].
    Policy(PolicyChange),
    /// The author's ACCOUNT left the space (DEFERRED.md #35). Sent by the device
    /// that leaves, just before it purges its local state. Every member shows it as a
    /// "left the space" line; the engine marks every leaf of the author's account
    /// as departing so ONE designated member commits their removal, and the author's
    /// other devices leave too. Carries no body: the author is the MLS sender.
    Leave,
    /// A request to join the space, or a member's answer to one: see
    /// [`AdmissionOp`].
    Admission(AdmissionOp),
    /// A member with the manage-messages permission removes SOMEONE ELSE'S post
    /// (`target`, written by `author`) for everyone. The engine only stores one
    /// whose sender held the permission AND outranked `author` in the epoch it was
    /// sent ([`crate::RoleTable::may_moderate`]), and it counts only against a
    /// target whose real author IS `author` (as a `Delete` counts only against its
    /// own author's post), so a logged `Moderate` is judged the same in either
    /// arrival order.
    Moderate {
        target: MessageId,
        author: crate::IdentityId,
    },
    /// A placeholder for a wire content kind this build does NOT understand (or a
    /// body that does not decode canonically), produced ONLY on decode, so a future
    /// op kind renders as a visible "unsupported message" line instead of vanishing.
    /// `kind` is the wire `content_kind`; `raw` is the exact wire body, kept so the
    /// placeholder persists in causal order and hashes to the sender's id.
    ///
    /// NEVER constructed on the send path and NEVER written to the wire:
    /// `harmony-engine` refuses to encode it.
    Unknown { kind: u32, raw: Vec<u8> },
    /// One of the person's OWN entries, kept in their note to self so every device
    /// of the account sees it (docs/sync-model.md, R12): per key, the newest entry
    /// wins by `harmony_model::PersonalOrderKey`, the author's wall clock first
    /// (`harmony_model::fold_personal`; read marks merge by union). Only ever sent in,
    /// and only ever accepted from, the author's own note to self; travels in that
    /// note's newcomer bundle and nowhere else. LAST: the variant order is the
    /// stored encoding, and existing rows keep their indexes.
    Personal(PersonalEntry),
}

/// One entry of a person's own state, shared by all their devices through their
/// note to self. `value: None` clears the key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalEntry {
    pub key: PersonalKey,
    pub value: Option<PersonalValue>,
}

/// What a [`PersonalEntry`] is about: an APPEND-ONLY enum of key families (never
/// reorder; later families such as read marks or verified people take the next
/// variant).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PersonalKey {
    /// Whether the person's devices should be in this space.
    Space(crate::SpaceId),
    /// What the person has read in one channel of a space (R17). Unlike other
    /// keys, every entry counts: marks merge by union, never newest-wins.
    ReadMark {
        space: crate::SpaceId,
        channel: crate::ChannelId,
    },
    /// Whether the person marked this account verified (R11), with
    /// [`PersonalValue::Verified`].
    Verified(crate::IdentityId),
    /// How loud this account plays in the person's calls, with
    /// [`PersonalValue::Volume`]; cleared = unchanged.
    Volume(crate::IdentityId),
    /// The person's notify level: the default (`None`) or a space's override,
    /// with [`PersonalValue::Notify`]; a cleared override follows the default.
    Notify(Option<crate::SpaceId>),
    /// A private channel the person left or declined, so no device offers its
    /// invitation again, with [`PersonalValue::PrivateLeft`].
    PrivateLeft(crate::SpaceId),
}

/// How much of a space notifies the person (the app's notify level).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotifyChoice {
    All,
    Mentions,
    Nothing,
}

/// The loudest per-account call volume a [`PersonalValue::Volume`] may carry, in
/// thousandths (2.0x).
pub const MAX_PERSONAL_VOLUME_PERMILLE: u16 = 2_000;

/// The value of a [`PersonalEntry`]; its variant matches the key's family
/// ([`PersonalEntry::is_consistent`]). APPEND-ONLY like [`PersonalKey`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PersonalValue {
    /// For [`PersonalKey::Space`].
    Space(SpaceFollow),
    /// For [`PersonalKey::ReadMark`].
    ReadMark(crate::ReadMark),
    /// For [`PersonalKey::Verified`]: `Some(head)` = verified while the hash of
    /// the account log's latest event was `head` (a device whose view of the
    /// account has another head does not show it, so a rotation, or a fork that
    /// moves it to another branch, ends the mark everywhere); `None` = not verified.
    Verified(Option<[u8; 32]>),
    /// For [`PersonalKey::Volume`]: the gain in thousandths (0 = muted, 1000 =
    /// unchanged, at most [`MAX_PERSONAL_VOLUME_PERMILLE`]).
    Volume(u16),
    /// For [`PersonalKey::Notify`].
    Notify(NotifyChoice),
    /// For [`PersonalKey::PrivateLeft`]: whether the person left or declined it.
    PrivateLeft(bool),
}

/// Whether the person's devices should be in a space, and how a device that is not
/// yet can get in. A device of an account that is a member needs no invite, so the
/// contacts and the topic check are all a sibling needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceFollow {
    /// `true`: be in the space; `false`: the person left it (or was removed), so
    /// their devices leave it quietly too.
    pub joined: bool,
    /// The space's name when written, shown while a device joins (at most
    /// [`MAX_FOLLOW_NAME_CHARS`]).
    pub name: String,
    /// Members who can admit a device, each an opaque address the shell
    /// understands (at most [`MAX_PRIVATE_CONTACTS`], each at most
    /// [`MAX_PRIVATE_CONTACT_BYTES`], as in a private channel link).
    pub contacts: Vec<Vec<u8>>,
    /// The check on the space's topic key, so a device accepts a Welcome only into
    /// the real space (as an invite link's `topic_check`).
    pub topic_check: Option<[u8; 32]>,
}

/// The longest space name a [`SpaceFollow`] carries, in characters.
pub const MAX_FOLLOW_NAME_CHARS: usize = 100;

impl PersonalEntry {
    /// Whether the value (if any) belongs to the key's family.
    pub fn is_consistent(&self) -> bool {
        matches!(
            (&self.key, &self.value),
            (_, None)
                | (PersonalKey::Space(_), Some(PersonalValue::Space(_)))
                | (
                    PersonalKey::ReadMark { .. },
                    Some(PersonalValue::ReadMark(_))
                )
                | (PersonalKey::Verified(_), Some(PersonalValue::Verified(_)))
                | (PersonalKey::Volume(_), Some(PersonalValue::Volume(_)))
                | (PersonalKey::Notify(_), Some(PersonalValue::Notify(_)))
                | (
                    PersonalKey::PrivateLeft(_),
                    Some(PersonalValue::PrivateLeft(_))
                )
        )
    }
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
    /// The channel of the space this post is in ([`ChannelId::GENERAL`] by default).
    pub channel: crate::ChannelId,
    /// The thread this post replies in: the id of the thread's ROOT post (a
    /// top-level post of the same channel). `None` for a post in the channel itself.
    /// A thread reply shows in its thread, not in the channel feed.
    pub thread: Option<MessageId>,
    /// A poll asked by this post (its `text` is the question). Votes are
    /// [`Content::Vote`] ops naming this post.
    pub poll: Option<Box<PollSpec>>,
}

/// The fewest options a poll may offer.
pub const MIN_POLL_OPTIONS: usize = 2;
/// The most options a poll may offer.
pub const MAX_POLL_OPTIONS: usize = 10;
/// The longest poll option, in characters.
pub const MAX_POLL_OPTION_CHARS: usize = 55;

/// The options of a poll carried on a [`Post`]. The post's text is the question.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollSpec {
    /// The answers, in display order ([`MIN_POLL_OPTIONS`] to [`MAX_POLL_OPTIONS`],
    /// each trimmed, non-empty, at most [`MAX_POLL_OPTION_CHARS`] characters, no
    /// control characters, no two equal).
    pub options: Vec<String>,
    /// Whether a voter may pick more than one option.
    pub multi: bool,
}

/// One member's vote in a poll, carried in a [`Content::Vote`]. Each `(poll, voter)`
/// is single-writer: the voter's vote with the greatest order wins, and an EMPTY
/// `choices` withdraws the vote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vote {
    /// The post that asked the poll.
    pub poll: MessageId,
    /// The chosen option indexes, strictly increasing. At most one for a
    /// single-choice poll (a vote with more folds onto nothing).
    pub choices: Vec<u8>,
}

/// Pin or unpin a post in its channel, carried in a [`Content::Pin`]. Per target
/// the pin op with the greatest order wins. Pinning needs Manage messages (`permission_for`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinChange {
    /// The pinned (or unpinned) post; its channel is the pin's channel.
    pub target: MessageId,
    /// Pin or unpin.
    pub op: PinOp,
}

/// Whether a [`PinChange`] pins or unpins its target.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum PinOp {
    /// Pin the post.
    Add,
    /// Unpin the post.
    Remove,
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

    /// This post as a reply in the thread rooted at `root`.
    pub fn in_thread(mut self, root: MessageId) -> Self {
        self.thread = Some(root);
        self
    }

    /// This post asking a poll with `options` (its text is the question).
    pub fn with_poll(mut self, options: Vec<String>, multi: bool) -> Self {
        self.poll = Some(Box::new(PollSpec { options, multi }));
        self
    }

    /// This post in `channel`.
    pub fn in_channel(mut self, channel: crate::ChannelId) -> Self {
        self.channel = channel;
        self
    }
}

/// A change to a space's channel list, logged as [`Content::Channel`]. Each needs
/// the Manage channels permission, which every member's engine checks before the
/// op is logged; the built-in [`ChannelId::GENERAL`](crate::ChannelId::GENERAL)
/// can be neither renamed nor deleted. A created channel's id is the creating op's
/// id. APPEND-ONLY: a new change takes the next variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelChange {
    /// Create a TEXT channel named `name` ([`ChannelKind::Text`]).
    Create { name: String },
    /// Rename `target` to `name` (the newest rename by its creator wins).
    Rename {
        target: crate::ChannelId,
        name: String,
    },
    /// Delete `target`: it leaves the channel list and its posts stop showing.
    Delete { target: crate::ChannelId },
    /// Link the PRIVATE channel `space` into this space and tell `invited` they
    /// may join it. A private channel is a space of its own (its own MLS group,
    /// so only its members can read it); this op is only the pointer that lets the
    /// invited accounts find it and lists it under this space for its members.
    /// Being named here admits nobody: the private channel's own context must
    /// approve the account. Repeating the op for the same `space` invites more
    /// people (the fold unions `invited`) and refreshes `contacts`.
    Private {
        space: crate::SpaceId,
        /// Accounts told to join (at most [`MAX_PRIVATE_INVITED`], no repeats).
        invited: Vec<crate::IdentityId>,
        /// Transport addresses of members of `space` who can admit a joiner,
        /// each an opaque encoding the shell understands (at most
        /// [`MAX_PRIVATE_CONTACTS`], each at most [`MAX_PRIVATE_CONTACT_BYTES`]).
        contacts: Vec<Vec<u8>>,
    },
    /// Set `target`'s one-line topic (empty clears it). The newest topic by
    /// `target`'s creator wins; `#general`'s topic may be set by any member until
    /// roles land.
    Topic {
        target: crate::ChannelId,
        topic: String,
    },
    /// File `target` under `category` (empty = none) at `rank` within it (lower
    /// first). The newest arrangement by `target`'s creator wins. `#general` is
    /// always listed first and cannot be arranged.
    Arrange {
        target: crate::ChannelId,
        category: String,
        rank: i32,
    },
    /// Create a VOICE channel named `name`: a channel like any other (it has an id,
    /// a name and a feed), and the only kind that can hold a call
    /// ([`ChannelKind::Voice`]). Renamed, deleted and arranged like a text channel.
    CreateVoice { name: String },
}

/// What a channel is for. Fixed by the op that created it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChannelKind {
    /// Messages only ([`ChannelChange::Create`], and `#general`).
    Text,
    /// Messages and a call people can join ([`ChannelChange::CreateVoice`]).
    Voice,
}

impl ChannelChange {
    /// The name and kind of the channel this op creates, if it creates one.
    pub fn creates(&self) -> Option<(&str, ChannelKind)> {
        match self {
            ChannelChange::Create { name } => Some((name, ChannelKind::Text)),
            ChannelChange::CreateVoice { name } => Some((name, ChannelKind::Voice)),
            _ => None,
        }
    }
}

/// A change to a space-wide policy, logged as [`Content::Policy`]. An append-only
/// enum: a new policy is a new variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyChange {
    /// Whether members share the space's recent history with a newcomer (the state
    /// bundle beside its Welcome). On by default. A member who may manage the space may
    /// switch it OFF and it then stays off (`harmony-model`'s `fold_policy`); a
    /// `ShareHistory(true)` is refused on send and ignored by the fold, so nobody
    /// can widen what newcomers see against another member's choice.
    ShareHistory(bool),
}

/// The most accounts one [`ChannelChange::Private`] op may invite (more people
/// take another op).
pub const MAX_PRIVATE_INVITED: usize = 32;
/// The most admitting contacts one [`ChannelChange::Private`] op may carry.
pub const MAX_PRIVATE_CONTACTS: usize = 3;
/// The most bytes one such contact may take.
pub const MAX_PRIVATE_CONTACT_BYTES: usize = 384;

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
    #[error("invalid channel name: {0}")]
    ChannelName(#[from] crate::ChannelNameError),
    #[error("invalid channel topic: {0}")]
    ChannelTopic(#[from] crate::ChannelTopicError),
    #[error("the general channel cannot be renamed, deleted or hold a call")]
    GeneralChannel,
    #[error("a private channel link invites too many or repeated accounts, or has bad contacts")]
    PrivateLink,
    #[error("a join request's name or note is too long or holds a control character")]
    JoinRequestText,
    #[error("invalid poll: {0}")]
    BadPoll(&'static str),
    #[error("invalid vote: choices must be distinct option numbers in increasing order")]
    BadVote,
    #[error("a personal entry has a value of another family, a bad name or bad contacts")]
    Personal,
}

/// The rules for a poll on a post: a non-empty question, [`MIN_POLL_OPTIONS`] to
/// [`MAX_POLL_OPTIONS`] options, each trimmed, non-empty, at most
/// [`MAX_POLL_OPTION_CHARS`] characters and free of control characters, and no two
/// options equal.
pub fn validate_poll(question: &str, poll: &PollSpec) -> Result<(), ContentError> {
    if question.trim().is_empty() {
        return Err(ContentError::BadPoll("a poll needs a question"));
    }
    if poll.options.len() < MIN_POLL_OPTIONS || poll.options.len() > MAX_POLL_OPTIONS {
        return Err(ContentError::BadPoll("a poll needs 2 to 10 options"));
    }
    for (i, option) in poll.options.iter().enumerate() {
        if option.trim() != option || option.is_empty() {
            return Err(ContentError::BadPoll("an option is empty or padded"));
        }
        if option.chars().count() > MAX_POLL_OPTION_CHARS {
            return Err(ContentError::BadPoll("an option is too long"));
        }
        if option.chars().any(char::is_control) {
            return Err(ContentError::BadPoll("an option holds a control character"));
        }
        if poll.options[..i].contains(option) {
            return Err(ContentError::BadPoll("two options are the same"));
        }
    }
    Ok(())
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
                if let Some(poll) = &post.poll {
                    validate_poll(&post.text, poll)?;
                }
                Ok(())
            }
            Content::Vote(vote) => {
                let increasing = vote.choices.windows(2).all(|w| w[0] < w[1]);
                let in_range = vote
                    .choices
                    .iter()
                    .all(|c| usize::from(*c) < MAX_POLL_OPTIONS);
                if !increasing || !in_range {
                    return Err(ContentError::BadVote);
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
            Content::Channel(change) => match change {
                ChannelChange::Create { name } | ChannelChange::CreateVoice { name } => {
                    crate::validate_channel_name(name)?;
                    Ok(())
                }
                ChannelChange::Rename { target, name } => {
                    if target.is_general() {
                        return Err(ContentError::GeneralChannel);
                    }
                    crate::validate_channel_name(name)?;
                    Ok(())
                }
                ChannelChange::Delete { target } => {
                    if target.is_general() {
                        return Err(ContentError::GeneralChannel);
                    }
                    Ok(())
                }
                ChannelChange::Topic { topic, .. } => {
                    crate::validate_channel_topic(topic)?;
                    Ok(())
                }
                ChannelChange::Arrange {
                    target, category, ..
                } => {
                    if target.is_general() {
                        return Err(ContentError::GeneralChannel);
                    }
                    crate::validate_category_name(category)?;
                    Ok(())
                }
                ChannelChange::Private {
                    invited, contacts, ..
                } => {
                    let repeats = invited
                        .iter()
                        .enumerate()
                        .any(|(i, account)| invited[..i].contains(account));
                    let bad_contact = contacts
                        .iter()
                        .any(|c| c.is_empty() || c.len() > MAX_PRIVATE_CONTACT_BYTES);
                    if invited.len() > MAX_PRIVATE_INVITED
                        || repeats
                        || contacts.len() > MAX_PRIVATE_CONTACTS
                        || bad_contact
                        || (!invited.is_empty() && contacts.is_empty())
                    {
                        return Err(ContentError::PrivateLink);
                    }
                    Ok(())
                }
            },
            Content::Admission(AdmissionOp::Request { name, note, .. }) => {
                let bad = |s: &str, max: usize| {
                    s.chars().count() > max || s.chars().any(char::is_control)
                };
                if bad(name, crate::MAX_JOIN_NAME_CHARS) || bad(note, crate::MAX_JOIN_NOTE_CHARS) {
                    return Err(ContentError::JoinRequestText);
                }
                Ok(())
            }
            Content::Call(event) if event.channel().is_general() => {
                Err(ContentError::GeneralChannel)
            }
            Content::Call(_) => Ok(()),
            Content::Personal(entry) => {
                if !entry.is_consistent() {
                    return Err(ContentError::Personal);
                }
                match &entry.value {
                    Some(PersonalValue::Space(follow)) => {
                        let bad_name = follow.name.chars().count() > MAX_FOLLOW_NAME_CHARS
                            || follow.name.chars().any(char::is_control);
                        let bad_contact = follow
                            .contacts
                            .iter()
                            .any(|c| c.is_empty() || c.len() > MAX_PRIVATE_CONTACT_BYTES);
                        if bad_name || bad_contact || follow.contacts.len() > MAX_PRIVATE_CONTACTS {
                            return Err(ContentError::Personal);
                        }
                        Ok(())
                    }
                    Some(PersonalValue::ReadMark(mark)) => {
                        if mark.is_valid() {
                            Ok(())
                        } else {
                            Err(ContentError::Personal)
                        }
                    }
                    Some(PersonalValue::Volume(permille))
                        if *permille > MAX_PERSONAL_VOLUME_PERMILLE =>
                    {
                        Err(ContentError::Personal)
                    }
                    Some(
                        PersonalValue::Verified(_)
                        | PersonalValue::Volume(_)
                        | PersonalValue::Notify(_)
                        | PersonalValue::PrivateLeft(_),
                    )
                    | None => Ok(()),
                }
            }
            Content::Delete { .. }
            | Content::Moderate { .. }
            | Content::Pin(_)
            | Content::Policy(_)
            | Content::Leave
            | Content::Admission(AdmissionOp::Decline { .. })
            | Content::Unknown { .. } => Ok(()),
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

    /// Whether this content is durable SPACE STATE rather than conversation: the
    /// channel list, the custom-emoji set and pins (and every later op kind whose fold
    /// describes the space, such as pins or the space profile). An admitting member
    /// sends a newcomer ALL of these, however old, beside the Welcome, plus only a
    /// window of recent conversation (`harmony-engine`'s state bundle). A new state
    /// kind MUST be added here, or newcomers will never see it.
    ///
    /// [`Content::Admission`] is deliberately NOT space state: invites, their uses and
    /// approvals live in the MLS group context (agreed per epoch, and in the Welcome
    /// itself), and a join request is a transient prompt the joiner re-logs while it
    /// waits, so a newcomer sees open requests within the repost interval. Nothing is
    /// ever authorized from the join-request fold.
    pub fn is_space_state(&self) -> bool {
        matches!(
            self,
            Content::Channel(_) | Content::Emoji(_) | Content::Pin(_) | Content::Policy(_)
        )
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

    /// The op this content revises or reacts to (an edit's, delete's, moderator
    /// removal's or reaction's target), which the store indexes so the target's dependants are found without
    /// a scan. A reply's quoted post is not a target: deleting it leaves the reply.
    pub fn target(&self) -> Option<&MessageId> {
        match self {
            Content::Edit { target, .. }
            | Content::Delete { target }
            | Content::Moderate { target, .. } => Some(target),
            Content::Reaction(reaction) => Some(&reaction.target),
            Content::Pin(change) => Some(&change.target),
            Content::Vote(vote) => Some(&vote.poll),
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

/// Adds a custom emoji to, or removes it from, a space's shared emoji set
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
    /// Add to or remove from the space's set.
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
///
/// Calls live in VOICE channels (`ChannelChange::CreateVoice`): each voice channel
/// holds its own call (a ROOM named by the channel's id), and a member is in at
/// most one room of a space at a time. `#general` is a text channel, so a call
/// event naming it is invalid ([`ContentError::GeneralChannel`]). Whether another
/// channel is a voice channel depends on the space's channel ops: the engine
/// refuses to SEND a join anywhere else, and the call fold ignores one.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum CallEvent {
    /// The author joined (or opened) the call in this voice channel.
    Join(crate::ChannelId),
    /// The author left the call in this voice channel.
    Leave(crate::ChannelId),
}

impl CallEvent {
    /// The channel whose call this is about.
    pub fn channel(&self) -> crate::ChannelId {
        match self {
            CallEvent::Join(channel) | CallEvent::Leave(channel) => *channel,
        }
    }

    /// Whether this is a join (else a leave).
    pub fn is_join(&self) -> bool {
        matches!(self, CallEvent::Join(_))
    }
}

/// A message as it lives in the local log, after decryption.
///
/// `lifetime_ms` is the author-chosen auto-deletion window (disappearing
/// messages): `None` means keep forever, `Some(ms)` means every peer deletes this
/// message once `ms` have elapsed since [`SendTime::wall_clock_ms`]. It is NOT part
/// of the content-addressed [`MessageId`] (which hashes only author/space/logical
/// /content), so a message's identity does not depend on its lifetime; only its
/// author can send it (author == MLS sender), so no one else can re-stamp it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub id: MessageId,
    pub space: crate::SpaceId,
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
/// RECORD traffic of a space. The encrypted-and-framed wire form is owned by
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
    /// revocations), so the space learns that member's rotations and revoked
    /// devices. Self-authenticating (every statement in it is signed by an account
    /// root), so it is safe to relay; like [`Self::Profile`] it is broadcast live and
    /// buffered for catch-up, and the receiver persists the merged result.
    Account(AccountAnnounce),
}

/// Ephemeral member state, carried on the per-epoch SIGNAL LANE rather than the
/// MLS application ratchet: confidential to the space, signed by the sending
/// device, NEVER logged and NEVER buffered for store-and-forward (meaningless once
/// stale). Sending one costs no ratchet step and no group-state write.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Signal {
    /// The sender's whole member state (see [`MemberState`]).
    State(MemberState),
    /// The sender is typing (see [`TypingBeat`]).
    Typing(TypingBeat),
    /// Whose screen shares the sender is watching (see [`WatchBeat`]).
    Watching(WatchBeat),
    /// Where to dial the sender's device for call media (see [`MediaReach`]).
    Reach(MediaReach),
    /// What the sender holds: its explicit acknowledgement (see
    /// [`crate::AckBeat`]).
    Ack(crate::AckBeat),
    /// A request for missed ops from one member's copy (see
    /// [`crate::RepairAsk`]).
    RepairAsk(crate::RepairAsk),
    /// One op served from a member's copy (see [`crate::RepairOp`]).
    RepairOp(crate::RepairOp),
}

/// One member's whole ephemeral state on a space, in ONE beat: whether it is
/// online, its manual availability and custom message, whether it is sharing its
/// screen there, and the wire-protocol generation it speaks. It replaces the four
/// separate presence, version, status and screen-share beats.
///
/// The sender sends it on every heartbeat (so a receiver that missed a change
/// converges within one heartbeat), at once whenever any field changes, and once
/// with `online = false` as a best-effort goodbye on a clean quit. Liveness is also
/// inferred from ABSENCE: a member whose last beat is older than the receiver's
/// freshness window is treated as offline even without a goodbye.
///
/// `sent_ms` is the sender's wall-clock stamp, a reorder tiebreak only (so a
/// late-arriving older beat cannot override a newer state); never a message-ordering
/// authority. `custom` is capped at [`STATUS_CUSTOM_MAX_SCALARS`] scalars /
/// [`STATUS_CUSTOM_MAX_BYTES`] bytes and must be control-char-free
/// ([`validate_status_custom`], checked on send AND on receipt).
///
/// FROZEN: `protocol` must stay readable by every later build, so a peer on an older
/// generation can still warn its user to update. New member-state information rides
/// a NEW signal kind, never a new field here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberState {
    /// Whether the sender is online. `false` is the best-effort goodbye.
    pub online: bool,
    /// The sender's chosen manual availability (a presentation overlay on `online`).
    pub availability: PresenceState,
    /// An optional free-text status message (empty = none). Capped/validated.
    pub custom: String,
    /// Whether the sender is sharing its screen on this space. The video itself
    /// rides the media plane; this lets a viewer clear the tile the moment the
    /// sharer stops instead of waiting for the idle timeout.
    pub sharing_screen: bool,
    /// The sender's wire-protocol generation (the engine's `PROTOCOL_VERSION`), so a
    /// receiver on an OLDER generation can warn its user to update (Compat-M3,
    /// DEFERRED.md #93). Self-asserted; the receiver bounds how far ahead it believes.
    pub protocol: u32,
    /// The sender's wall-clock millis when it emitted the beat (reorder tiebreak only).
    pub sent_ms: u64,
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
    /// The channel of the space the sender is typing in.
    pub channel: crate::ChannelId,
}

/// An ephemeral "I am watching these members' screen shares on this space" beat.
///
/// A sharer sends its screen frames ONLY to the devices whose newest beat names
/// its account, so a member in the call who is not watching (or is in another
/// voice room) costs the sharer no upload. The watcher sends it at once when the
/// list changes (an empty list when it stops watching), and repeats it every few
/// seconds while it watches; a sharer forgets a watcher whose beats stop. A
/// [`Signal`]: authenticated to its sending DEVICE, never logged, never relayed for
/// catch-up. `sent_ms` is a reorder tiebreak only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchBeat {
    /// The accounts whose screen share the sender is watching (at most
    /// [`MAX_WATCHED_SHARES`]; empty = watching nothing).
    pub sharers: Vec<crate::IdentityId>,
    /// The sender's wall-clock millis when it emitted the beat (reorder tiebreak only).
    pub sent_ms: u64,
}

/// "Dial this device HERE for call media": a call member's device sends it on the
/// space while it is in a call, so every other call member can open a media
/// connection to it even when the two are not gossip neighbours and never
/// exchanged a direct message (the only other address sources). Without it, two
/// members of a larger space (or of a small one whose overlay happens not to link
/// them) could sit in the same call and never hear each other.
///
/// It names the sender's transport endpoint and how to reach it. A sender with a
/// home relay gives ONLY that relay's url (no IP address: the connection starts
/// through the relay and the two endpoints then try a direct path, so only call
/// peers that actually connect see an address); a sender without one (local
/// mode) gives its direct addresses. Nothing here is trusted: the media
/// connection's attestation still proves which device answered, so a wrong or
/// forged address only costs a failed dial. A [`Signal`]: authenticated to its
/// sending DEVICE, never logged, never relayed for catch-up. `sent_ms` is a
/// reorder tiebreak only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaReach {
    /// The sender's transport endpoint id (its iroh public key).
    pub endpoint: [u8; 32],
    /// The sender's home relay url, if it has one (at most
    /// [`MAX_REACH_RELAY_URL_BYTES`] bytes).
    pub relay_url: Option<String>,
    /// Direct socket addresses, only when there is no relay (at most
    /// [`MAX_REACH_ADDRS`]).
    pub direct_addrs: Vec<std::net::SocketAddr>,
    /// The sender's wall-clock millis when it emitted the beat (reorder tiebreak only).
    pub sent_ms: u64,
}

/// The most direct addresses one [`MediaReach`] may carry.
pub const MAX_REACH_ADDRS: usize = 8;

/// The longest relay url one [`MediaReach`] may carry, in bytes.
pub const MAX_REACH_RELAY_URL_BYTES: usize = 256;

impl MediaReach {
    /// Whether the beat is within its caps (checked on send and on receipt).
    pub fn is_valid(&self) -> bool {
        self.direct_addrs.len() <= MAX_REACH_ADDRS
            && self
                .relay_url
                .as_ref()
                .is_none_or(|u| !u.is_empty() && u.len() <= MAX_REACH_RELAY_URL_BYTES)
    }
}

/// The most screen shares one [`WatchBeat`] may name. A voice room rarely has more
/// than a few sharers at once; the cap bounds the beat's size.
pub const MAX_WATCHED_SHARES: usize = 16;

/// Upper bound on a custom presence status, in Unicode scalar values. Short by
/// design — it renders as a compact line under a member's name, distinct from (and
/// much shorter than) the profile `status` bio ([`STATUS_MAX_SCALARS`](crate::STATUS_MAX_SCALARS)).
pub const STATUS_CUSTOM_MAX_SCALARS: usize = 80;
/// Upper bound on a custom presence status in UTF-8 bytes (bounds wire/app-frame size;
/// the scalar cap is the real product limit).
pub const STATUS_CUSTOM_MAX_BYTES: usize = 320;

/// A member's manual PRESENCE STATE: a PRESENTATION overlay on the automatic
/// online/offline reachability the heartbeat ([`MemberState::online`]) decides. Shown only
/// while the member is online; [`Active`](Self::Active) is the default (no override).
///
/// DISTINCT from the profile `status` bio (a long-lived self-description on
/// [`ProfileRecord`]): this is an ephemeral, per-session availability hint carried on
/// the signal lane like presence, never logged or relayed.
///
/// APPEND-ONLY: the variant order rides the wire (postcard encodes the variant index
/// inside [`MemberState`]), so never reorder/renumber — `Active`=0 / `Away`=1 / `Dnd`=2.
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
    /// wire inside a [`MemberState`]): `Active`=0 / `Away`=1 / `Dnd`=2.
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

    /// A [`Signal::State`] round-trips through postcard intact, every field.
    #[test]
    fn member_state_round_trips() {
        let state = MemberState {
            online: true,
            availability: PresenceState::Dnd,
            custom: "heads-down 🛠".to_string(),
            sharing_screen: true,
            protocol: 13,
            sent_ms: 99,
        };
        let bytes = postcard::to_allocvec(&Signal::State(state.clone())).expect("encode");
        match postcard::from_bytes::<Signal>(&bytes).expect("decode") {
            Signal::State(back) => assert_eq!(back, state),
            other => panic!("expected State, got {other:?}"),
        }
    }

    /// A [`Signal::Watching`] round-trips through postcard intact.
    #[test]
    fn watch_beat_round_trips() {
        let beat = WatchBeat {
            sharers: vec![crate::IdentityId([3; 32]), crate::IdentityId([4; 32])],
            sent_ms: 7,
        };
        let bytes = postcard::to_allocvec(&Signal::Watching(beat.clone())).expect("encode");
        match postcard::from_bytes::<Signal>(&bytes).expect("decode") {
            Signal::Watching(back) => assert_eq!(back, beat),
            other => panic!("expected Watching, got {other:?}"),
        }
    }

    /// A [`Signal::Reach`] round-trips, and its caps hold.
    #[test]
    fn media_reach_round_trips_and_is_capped() {
        let reach = MediaReach {
            endpoint: [9; 32],
            relay_url: Some("https://relay.example/".into()),
            direct_addrs: vec!["127.0.0.1:4000".parse().expect("addr")],
            sent_ms: 5,
        };
        assert!(reach.is_valid());
        let bytes = postcard::to_allocvec(&Signal::Reach(reach.clone())).expect("encode");
        match postcard::from_bytes::<Signal>(&bytes).expect("decode") {
            Signal::Reach(back) => assert_eq!(back, reach),
            other => panic!("expected Reach, got {other:?}"),
        }
        let many = MediaReach {
            direct_addrs: vec!["127.0.0.1:1".parse().expect("addr"); MAX_REACH_ADDRS + 1],
            ..reach.clone()
        };
        assert!(!many.is_valid());
        let long = MediaReach {
            relay_url: Some("x".repeat(MAX_REACH_RELAY_URL_BYTES + 1)),
            ..reach.clone()
        };
        assert!(!long.is_valid());
        let empty = MediaReach {
            relay_url: Some(String::new()),
            ..reach
        };
        assert!(!empty.is_valid());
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

/// A request to join through an invite that needs approval, and the answers to it
/// (DEFERRED.md #117). The approval itself is a change to the space CONTEXT (an
/// approved account is admitted on its next request); these ops only let every
/// member SEE the pending requests and hide the declined ones.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionOp {
    /// The member that received a request to join logs it for everyone. `name` and
    /// `note` are what the joiner typed (unverified: the account id is the fact).
    Request {
        account: crate::IdentityId,
        name: String,
        note: String,
        invite: crate::InviteKey,
    },
    /// A member declined `account`'s request; it stays hidden until a newer request.
    Decline { account: crate::IdentityId },
}
