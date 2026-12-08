//! Public space identity (maps 1:1 to an MLS group).

use serde::{Deserialize, Serialize};

/// A space: one MLS group. Its id is 32 bytes minted at random by the founder
/// (`harmony_runner`, OS RNG), so two spaces can share a NAME; the name, description
/// and icon are metadata carried in the space's context (see [`crate::SpaceContext`]).
/// The id is the MLS `GroupId`, the input of the gossip-topic derivation, a store key
/// and part of every message id.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SpaceId(pub [u8; 32]);

impl SpaceId {
    /// A deterministic id from a short label: the label's UTF-8 bytes, truncated or
    /// zero-padded to 32. For tests, fixtures and examples only; a real space's id is
    /// random.
    pub fn from_label(label: &str) -> Self {
        let mut id = [0u8; 32];
        let bytes = label.as_bytes();
        let n = bytes.len().min(32);
        id[..n].copy_from_slice(&bytes[..n]);
        Self(id)
    }

    /// The id as 64 lowercase hex digits (settings keys, logs).
    pub fn to_hex(&self) -> String {
        crate::hex::encode(&self.0)
    }

    /// Parse [`Self::to_hex`] output.
    pub fn from_hex(s: &str) -> Option<Self> {
        crate::hex::decode32(s).map(Self)
    }

    /// The first 8 hex digits, for a fallback label when no name is known yet.
    pub fn short(&self) -> String {
        crate::hex::encode(&self.0[..4])
    }
}

impl std::fmt::Debug for SpaceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SpaceId({})", self.short())
    }
}

impl std::fmt::Display for SpaceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.short())
    }
}

/// Maximum space-name length, counted in Unicode scalar values (`chars()`). Keeps
/// names readable in the rail and the topbar.
pub const MAX_SPACE_NAME_CHARS: usize = 30;

impl SpaceId {
    /// Validate a would-be space name for creation: non-empty after trimming and
    /// at most [`MAX_SPACE_NAME_CHARS`] scalar values. Returns the trimmed name on
    /// success, or a human-readable reason. Length is by scalar (`chars().count()`),
    /// matching how the cap is described to the user.
    pub fn validate_name(name: &str) -> Result<String, String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("Enter a space name".to_string());
        }
        let len = trimmed.chars().count();
        if len > MAX_SPACE_NAME_CHARS {
            return Err(format!(
                "Space name is too long ({len}/{MAX_SPACE_NAME_CHARS} characters)"
            ));
        }
        if trimmed.chars().any(is_verification_mark) {
            return Err("A space name cannot contain a check mark".to_string());
        }
        Ok(trimmed.to_string())
    }
}

/// A text channel INSIDE a space. A channel is not an MLS group: it is the id of the
/// [`ChannelChange::Create`](crate::ChannelChange::Create) op that made it, so
/// creating one costs one logged op and no commit. Every space also has a built-in
/// default channel, [`ChannelId::GENERAL`], that no op creates and none can rename or
/// delete. A post names its channel ([`Post::channel`](crate::Post::channel)); an
/// edit, delete or reaction belongs to its target's channel.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ChannelId(pub [u8; 32]);

impl ChannelId {
    /// The space's built-in default channel (shown as `#general`).
    pub const GENERAL: ChannelId = ChannelId([0; 32]);
    /// The name [`Self::GENERAL`] is shown under.
    pub const GENERAL_NAME: &'static str = "general";

    /// The channel a [`ChannelChange::Create`](crate::ChannelChange::Create) op with
    /// id `op` makes.
    pub fn created_by(op: &crate::MessageId) -> ChannelId {
        ChannelId(op.0)
    }

    /// Whether this is the built-in default channel.
    pub fn is_general(&self) -> bool {
        *self == Self::GENERAL
    }
}

impl Default for ChannelId {
    fn default() -> Self {
        Self::GENERAL
    }
}

impl core::fmt::Debug for ChannelId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.is_general() {
            write!(f, "ChannelId(general)")
        } else {
            write!(f, "ChannelId({:?})", crate::MessageId(self.0))
        }
    }
}

/// Maximum channel-name length in Unicode scalar values.
pub const MAX_CHANNEL_NAME_CHARS: usize = 30;

/// Validate a channel name: non-empty after trimming, at most
/// [`MAX_CHANNEL_NAME_CHARS`] scalars, and no control characters. Returns the
/// trimmed name. The receiving fold runs the same check, so a name a modified client
/// sends that this refuses is ignored everywhere.
pub fn validate_channel_name(name: &str) -> Result<String, ChannelNameError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ChannelNameError::Empty);
    }
    if trimmed.chars().count() > MAX_CHANNEL_NAME_CHARS {
        return Err(ChannelNameError::TooLong);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ChannelNameError::ControlChar);
    }
    Ok(trimmed.to_string())
}

/// The most characters a channel topic may have.
pub const MAX_CHANNEL_TOPIC_CHARS: usize = 120;

/// Check a channel TOPIC (the one-line description under its name): trimmed, at
/// most [`MAX_CHANNEL_TOPIC_CHARS`] scalars, no control characters. Empty clears
/// it. Returns the trimmed topic.
pub fn validate_channel_topic(topic: &str) -> Result<String, ChannelTopicError> {
    let trimmed = topic.trim();
    if trimmed.chars().count() > MAX_CHANNEL_TOPIC_CHARS {
        return Err(ChannelTopicError::TooLong);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ChannelTopicError::ControlChar);
    }
    Ok(trimmed.to_string())
}

/// Why a channel topic was refused ([`validate_channel_topic`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChannelTopicError {
    #[error("a channel topic can be at most {MAX_CHANNEL_TOPIC_CHARS} characters")]
    TooLong,
    #[error("a channel topic cannot contain control characters")]
    ControlChar,
}

/// Check a CATEGORY name a channel is filed under: empty (no category), or a valid
/// channel name ([`validate_channel_name`]). Returns the trimmed name.
pub fn validate_category_name(name: &str) -> Result<String, ChannelNameError> {
    if name.trim().is_empty() {
        Ok(String::new())
    } else {
        validate_channel_name(name)
    }
}

/// Why a channel name was refused ([`validate_channel_name`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChannelNameError {
    #[error("enter a channel name")]
    Empty,
    #[error("a channel name can be at most {MAX_CHANNEL_NAME_CHARS} characters")]
    TooLong,
    #[error("a channel name cannot contain control characters")]
    ControlChar,
}

/// Whether `c` looks like the "verified" mark the app shows for a DNS-verified
/// domain (✓ ✔ ☑ ✅ 🗸 and the heavy ballot ✔︎ forms). Space names refuse
/// these, so a name cannot imitate the badge (DEFERRED.md #117).
pub fn is_verification_mark(c: char) -> bool {
    matches!(
        c,
        '\u{2611}' | '\u{2705}' | '\u{2713}' | '\u{2714}' | '\u{1F5F8}' | '\u{1F5F9}' | '\u{2612}'
    )
}
