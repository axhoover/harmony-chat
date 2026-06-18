//! Public channel identity (maps 1:1 to an MLS group).

use serde::{Deserialize, Serialize};

/// A public channel everyone can join. Maps 1:1 to an MLS group (see CLAUDE.md).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct ChannelId(pub String);

/// Maximum channel-name length, counted in Unicode scalar values (`chars()`), as
/// enforced by the UI when creating a channel. Keeps names readable in the rail
/// and the topbar; existing longer names (created before this cap) still load.
pub const MAX_CHANNEL_NAME_CHARS: usize = 30;

impl ChannelId {
    /// Validate a would-be channel name for creation: non-empty after trimming and
    /// at most [`MAX_CHANNEL_NAME_CHARS`] scalar values. Returns the trimmed name on
    /// success, or a human-readable reason. Length is by scalar (`chars().count()`),
    /// matching how the cap is described to the user.
    pub fn validate_name(name: &str) -> Result<String, String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("Enter a channel name".to_string());
        }
        let len = trimmed.chars().count();
        if len > MAX_CHANNEL_NAME_CHARS {
            return Err(format!(
                "Channel name is too long ({len}/{MAX_CHANNEL_NAME_CHARS} characters)"
            ));
        }
        Ok(trimmed.to_string())
    }
}
