//! Public space identity (maps 1:1 to an MLS group).

use serde::{Deserialize, Serialize};

/// A public space everyone can join. Maps 1:1 to an MLS group (see CLAUDE.md).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct SpaceId(pub String);

/// Maximum space-name length, counted in Unicode scalar values (`chars()`), as
/// enforced by the UI when creating a space. Keeps names readable in the rail
/// and the topbar; existing longer names (created before this cap) still load.
pub const MAX_SPACE_NAME_CHARS: usize = 30;

impl SpaceId {
    /// Validate a would-be space name for creation: non-empty after trimming and
    /// at most [`MAX_SPACE_NAME_CHARS`] scalar values. Returns the trimmed name on
    /// success, or a human-readable reason. Length is by scalar (`chars().count()`),
    /// matching how the cap is described to the user.
    pub fn validate_name(name: &str) -> Result<String, String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("Enter a channel name".to_string());
        }
        let len = trimmed.chars().count();
        if len > MAX_SPACE_NAME_CHARS {
            return Err(format!(
                "Channel name is too long ({len}/{MAX_SPACE_NAME_CHARS} characters)"
            ));
        }
        Ok(trimmed.to_string())
    }
}
