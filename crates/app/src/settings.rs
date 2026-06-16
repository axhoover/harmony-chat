//! UI-only settings, persisted to a SEPARATE small JSON file — never the
//! protocol store (see CLAUDE.md). Holds the theme, the message-buffer TTL
//! preference, the local display name, and the local message colour.
//!
//! Load on start, save on change. `load` is total: a missing or unreadable file
//! yields [`Settings::default`] rather than an error, so a first run "just
//! works". `save` writes atomically (temp file + rename) so a crash mid-write
//! never corrupts the file. Both take an explicit path, so the round-trip is
//! unit-tested in a tempdir with no dependency on the real data directory.

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default message-buffer TTL: 3 days, in milliseconds.
pub const DEFAULT_TTL_MS: u64 = 3 * 24 * 60 * 60 * 1000;

/// Default local message colour (the dark-purple accent).
pub const DEFAULT_COLOR: &str = "#6D28D9";

/// Which palette the UI renders. `System` is accepted but currently behaves like
/// `Dark` — auto-detecting the OS theme is explicitly out of scope this
/// milestone (TODO).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    Dark,
    Light,
    System,
}

impl Theme {
    /// The concrete `data-theme` attribute value to put on the root element.
    /// `System` resolves to `dark` for now (see the type note).
    pub fn data_attr(self) -> &'static str {
        match self {
            Theme::Light => "light",
            Theme::Dark | Theme::System => "dark",
        }
    }

    /// The `<select>` option value identifying this theme (preserves `System`,
    /// unlike [`Self::data_attr`]).
    pub fn select_value(self) -> &'static str {
        match self {
            Theme::Dark => "dark",
            Theme::Light => "light",
            Theme::System => "system",
        }
    }

    /// Parse a `<select>` value back into a [`Theme`], defaulting to `Dark`.
    pub fn from_select(value: &str) -> Self {
        match value {
            "light" => Theme::Light,
            "system" => Theme::System,
            _ => Theme::Dark,
        }
    }
}

/// Persisted UI preferences. `#[serde(default)]` on every field means an older
/// or partial file still loads, with missing keys filled from [`Default`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: Theme,
    /// Store-and-forward buffer TTL preference (ms); plumbed to the relay via
    /// `RunnerHandle::set_ttl_ms`.
    pub ttl_ms: u64,
    /// Local display name shown on our own messages. Empty = fall back to the
    /// keystore username.
    pub display_name: String,
    /// Local message colour as `#rrggbb`.
    pub message_color: String,
    /// Short free-text status, broadcast with our profile (may be empty).
    pub status: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: Theme::Dark,
            ttl_ms: DEFAULT_TTL_MS,
            display_name: String::new(),
            message_color: DEFAULT_COLOR.to_string(),
            status: String::new(),
        }
    }
}

/// Why settings could not be saved.
#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("settings i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("settings serialization error: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// Load settings from `path`. Total: returns [`Settings::default`] when the file
/// is absent or cannot be parsed (a fresh install, or a file from a future
/// version) — UI preferences are never worth failing startup over.
pub fn load(path: impl AsRef<Path>) -> Settings {
    match std::fs::read(path.as_ref()) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => Settings::default(),
    }
}

/// Save settings to `path` atomically (write a sibling temp file, then rename),
/// creating the parent directory if needed.
pub fn save(path: impl AsRef<Path>, settings: &Settings) -> Result<(), SettingsError> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let bytes = serde_json::to_vec_pretty(settings)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn defaults_when_file_absent() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope/settings.json");
        let s = load(&path);
        assert_eq!(s, Settings::default());
        assert_eq!(s.theme, Theme::Dark);
        assert_eq!(s.ttl_ms, DEFAULT_TTL_MS);
        assert_eq!(s.message_color, DEFAULT_COLOR);
        assert!(s.display_name.is_empty());
    }

    #[test]
    fn round_trips_through_disk() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let original = Settings {
            theme: Theme::Light,
            ttl_ms: 12_345,
            display_name: "alice".to_string(),
            message_color: "#abcdef".to_string(),
            status: "away".to_string(),
        };
        save(&path, &original).expect("save");
        assert_eq!(load(&path), original);
    }

    #[test]
    fn unparseable_file_falls_back_to_default() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, b"{ this is not json").unwrap();
        assert_eq!(load(&path), Settings::default());
    }

    #[test]
    fn partial_file_fills_missing_with_defaults() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, br#"{"display_name":"bob"}"#).unwrap();
        let s = load(&path);
        assert_eq!(s.display_name, "bob");
        assert_eq!(s.ttl_ms, DEFAULT_TTL_MS); // missing -> default
        assert_eq!(s.theme, Theme::Dark);
    }

    #[test]
    fn theme_data_attr() {
        assert_eq!(Theme::Dark.data_attr(), "dark");
        assert_eq!(Theme::Light.data_attr(), "light");
        assert_eq!(Theme::System.data_attr(), "dark");
    }
}
