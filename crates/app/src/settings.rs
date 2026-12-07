//! UI-only settings, persisted to a SEPARATE small JSON file — never the
//! protocol store (see CLAUDE.md). Holds the theme, the message-buffer TTL
//! preference, the local display name, and the local message colour.
//!
//! Load on start, save on change. `load` is total: a missing or unreadable file
//! yields [`Settings::default`] rather than an error, so a first run "just
//! works". `save` writes atomically (temp file + rename) so a crash mid-write
//! never corrupts the file. Both take an explicit path, so the round-trip is
//! unit-tested in a tempdir with no dependency on the real data directory.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use harmony_core_types::PresenceState;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default message-buffer TTL: 3 days, in milliseconds.
pub const DEFAULT_TTL_MS: u64 = 3 * 24 * 60 * 60 * 1000;

/// Default screen-share capture height (1080p) — see [`Settings::screen_max_height`].
pub const DEFAULT_SCREEN_HEIGHT: u32 = 1080;
/// Default screen-share frame rate (30 fps) — see [`Settings::screen_fps`].
pub const DEFAULT_SCREEN_FPS: u32 = 30;
/// The capture-height options the screen-share quality picker offers (px; `(value, label)`).
pub const SCREEN_HEIGHT_OPTIONS: &[(u32, &str)] = &[(720, "720p"), (1080, "1080p")];
/// The frame-rate options the screen-share quality picker offers (`(value, label)`).
pub const SCREEN_FPS_OPTIONS: &[(u32, &str)] = &[(30, "30 fps"), (60, "60 fps")];

// === Manual presence status (the Active/Away/Dnd overlay) ===

/// The stable `<select>` value identifying a manual [`PresenceState`] in the status
/// picker. Pure; round-trips with [`status_state_from_select`].
pub fn status_state_select_value(state: PresenceState) -> &'static str {
    match state {
        PresenceState::Active => "active",
        PresenceState::Away => "away",
        PresenceState::Dnd => "dnd",
    }
}

/// A short human label for a manual [`PresenceState`], shown in the picker.
pub fn status_state_label(state: PresenceState) -> &'static str {
    match state {
        PresenceState::Active => "Active",
        PresenceState::Away => "Away",
        PresenceState::Dnd => "Do not disturb",
    }
}

/// Parse a `<select>` value back into a [`PresenceState`], defaulting to `Active`.
pub fn status_state_from_select(value: &str) -> PresenceState {
    match value {
        "away" => PresenceState::Away,
        "dnd" => PresenceState::Dnd,
        _ => PresenceState::Active,
    }
}

/// The manual states offered by the status picker, in display order.
pub const STATUS_STATES: &[PresenceState] = &[
    PresenceState::Active,
    PresenceState::Away,
    PresenceState::Dnd,
];

/// Default local message colour (the dark-purple accent).
pub const DEFAULT_COLOR: &str = "#6D28D9";

// === Message auto-deletion (disappearing messages) ===

const ONE_HOUR_MS: u64 = 60 * 60 * 1000;
const ONE_DAY_MS: u64 = 24 * ONE_HOUR_MS;
const ONE_WEEK_MS: u64 = 7 * ONE_DAY_MS;
const THIRTY_DAYS_MS: u64 = 30 * ONE_DAY_MS;
const ONE_YEAR_MS: u64 = 365 * ONE_DAY_MS;

/// Default per-message auto-deletion window: 1 year. `None` would mean "forever";
/// we default to a finite window so messages do not accumulate indefinitely, while
/// still being long enough not to surprise anyone.
pub const DEFAULT_MESSAGE_LIFETIME_MS: Option<u64> = Some(ONE_YEAR_MS);

/// The auto-deletion presets offered in Settings: `(option key, human label,
/// lifetime)`. The key is the stable `<select>` value; order is the dropdown order.
pub const MESSAGE_LIFETIME_PRESETS: &[(&str, &str, Option<u64>)] = &[
    ("forever", "Forever", None),
    ("1h", "1 hour", Some(ONE_HOUR_MS)),
    ("1d", "1 day", Some(ONE_DAY_MS)),
    ("1w", "1 week", Some(ONE_WEEK_MS)),
    ("30d", "30 days", Some(THIRTY_DAYS_MS)),
    ("1y", "1 year", Some(ONE_YEAR_MS)),
];

/// The preset `<select>` key for a stored lifetime, or `"1y"` if it matches no
/// preset (e.g. a hand-edited settings file).
pub fn lifetime_key(lifetime_ms: Option<u64>) -> &'static str {
    MESSAGE_LIFETIME_PRESETS
        .iter()
        .find(|(_, _, v)| *v == lifetime_ms)
        .map(|(k, _, _)| *k)
        .unwrap_or("1y")
}

/// The lifetime for a preset key, defaulting to [`DEFAULT_MESSAGE_LIFETIME_MS`]
/// for an unknown key.
pub fn lifetime_from_key(key: &str) -> Option<u64> {
    MESSAGE_LIFETIME_PRESETS
        .iter()
        .find(|(k, _, _)| *k == key)
        .map(|(_, _, v)| *v)
        .unwrap_or(DEFAULT_MESSAGE_LIFETIME_MS)
}

// === Per-user playback volume (the call-ui mixer gain) ===

/// The default per-user playback volume as a percent: 100% = the sender is heard
/// unchanged. Absent from [`Settings::volumes`] means this.
pub const DEFAULT_VOLUME_PERCENT: u32 = 100;

/// The maximum per-user playback volume the slider offers: 200% (a 2× boost). 0% is a
/// local mute of that person; the runner clamps the mixer gain the same way.
pub const MAX_VOLUME_PERCENT: u32 = 200;

/// Convert a stored mixer `gain` (1.0 = unchanged) to a 0..=200 slider/label percent.
/// Pure + total: rounds and clamps into range so a hand-edited settings file can never
/// drive the slider out of bounds.
pub fn gain_to_percent(gain: f32) -> u32 {
    if gain.is_nan() || gain <= 0.0 {
        return 0;
    }
    (gain * 100.0).round().clamp(0.0, MAX_VOLUME_PERCENT as f32) as u32
}

/// Convert a 0..=200 slider `percent` back to a mixer gain (the runner's
/// `set_volume` unit). Pure + total: clamps `percent` into range first.
pub fn percent_to_gain(percent: u32) -> f32 {
    percent.min(MAX_VOLUME_PERCENT) as f32 / 100.0
}

/// Which palette the UI renders. `System` follows the OS light/dark appearance
/// live: it maps to a distinct `data-theme="system"` whose CSS variables are
/// driven by the webview's own `prefers-color-scheme` media query (see
/// `assets/main.css`), so flipping the OS appearance updates the UI without a
/// restart. When the platform cannot report an appearance, `system` falls back to
/// the dark palette.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    Dark,
    Light,
    System,
}

impl Theme {
    /// The concrete `data-theme` attribute value to put on the root element. Each
    /// variant maps to its own attribute; `system` is resolved to a concrete
    /// palette in CSS via `prefers-color-scheme` rather than here.
    pub fn data_attr(self) -> &'static str {
        match self {
            Theme::Light => "light",
            Theme::Dark => "dark",
            Theme::System => "system",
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

/// How a space's active-call status appears in the rail. A user preference: some
/// people want the participant count, some only want to know a call is live, some
/// want no indicator at all. New users — and legacy settings files that predate the
/// field — default to [`CallIndicatorStyle::IconOnly`] via [`Settings::default`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CallIndicatorStyle {
    /// No active-call indicator in the rail.
    None,
    /// A call icon when a call is active, with no participant count (the default).
    #[default]
    IconOnly,
    /// A call icon plus the number of participants currently in the call.
    IconCount,
}

impl CallIndicatorStyle {
    /// The `<select>` option value identifying this style.
    pub fn select_value(self) -> &'static str {
        match self {
            CallIndicatorStyle::None => "none",
            CallIndicatorStyle::IconOnly => "icon",
            CallIndicatorStyle::IconCount => "count",
        }
    }

    /// Parse a `<select>` value back into a style, defaulting to `IconOnly`.
    pub fn from_select(value: &str) -> Self {
        match value {
            "none" => CallIndicatorStyle::None,
            "count" => CallIndicatorStyle::IconCount,
            _ => CallIndicatorStyle::IconOnly,
        }
    }
}

/// How hard the mic's noise suppressor works (Settings → Audio). Mirrors the runner's
/// [`harmony_runner::NoiseSuppression`], with a stable serialized name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoiseLevel {
    Off,
    Low,
    #[default]
    Moderate,
    High,
    VeryHigh,
}

impl NoiseLevel {
    /// Every level with its `<select>` value and label, in menu order.
    pub const OPTIONS: [(NoiseLevel, &'static str, &'static str); 5] = [
        (NoiseLevel::Off, "off", "Off"),
        (NoiseLevel::Low, "low", "Low"),
        (NoiseLevel::Moderate, "moderate", "Moderate"),
        (NoiseLevel::High, "high", "High"),
        (NoiseLevel::VeryHigh, "veryhigh", "Very high"),
    ];

    /// The `<select>` option value identifying this level.
    pub fn select_value(self) -> &'static str {
        Self::OPTIONS
            .iter()
            .find(|(level, _, _)| *level == self)
            .map_or("moderate", |(_, value, _)| value)
    }

    /// Parse a `<select>` value back into a level, defaulting to `Moderate`.
    pub fn from_select(value: &str) -> Self {
        Self::OPTIONS
            .iter()
            .find(|(_, v, _)| *v == value)
            .map_or(NoiseLevel::Moderate, |(level, _, _)| *level)
    }

    fn to_runner(self) -> harmony_runner::NoiseSuppression {
        use harmony_runner::NoiseSuppression as N;
        match self {
            NoiseLevel::Off => N::Off,
            NoiseLevel::Low => N::Low,
            NoiseLevel::Moderate => N::Moderate,
            NoiseLevel::High => N::High,
            NoiseLevel::VeryHigh => N::VeryHigh,
        }
    }
}

/// Persisted UI preferences. `#[serde(default)]` on every field means an older
/// or partial file still loads, with missing keys filled from [`Default`].
///
/// Not `Eq`: the per-user `volumes` are `f32` (which is only `PartialEq`). Equality is
/// still meaningful for change detection / tests via `PartialEq`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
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
    /// Our MANUAL presence STATE (Active/Away/Dnd): a presentation overlay broadcast on
    /// the ephemeral status rail and shown on our members-sidebar dot. DISTINCT from
    /// `status` (the profile bio): the bio is a signed, durable self-description; this is
    /// a per-session availability hint. Persisted so it survives a restart and is seeded
    /// to the runner via `set_status` on start. Defaults to `Active`.
    #[serde(default)]
    pub status_state: PresenceState,
    /// Our optional custom presence-status MESSAGE, broadcast alongside `status_state`
    /// (empty = none). Capped/validated before send. Persisted + seeded like
    /// `status_state`.
    #[serde(default)]
    pub status_custom: String,
    /// Auto-deletion window applied to OUR sent messages (`None` = keep forever);
    /// sent with each message so every peer deletes it on the same schedule. See
    /// [`MESSAGE_LIFETIME_PRESETS`].
    pub message_lifetime_ms: Option<u64>,
    /// Whether the user's custom stylesheet (stored separately at
    /// [`crate::paths::custom_css_path`]) is layered over the bundled theme. The CSS
    /// text itself is NOT kept here — only this on/off switch.
    pub custom_css_enabled: bool,
    /// The user's preferred space order, by space name. Drives the rail order on
    /// launch (spaces not listed here keep their discovery order, after the listed
    /// ones). Updated when the user drags to reorder. Stale names are harmless and
    /// pruned on the next save.
    pub space_order: Vec<String>,
    /// Chosen capture (microphone) device by name; `None` = the system default. Applied
    /// to the shared `DeviceSelection` and takes effect on the NEXT call start.
    pub input_device: Option<String>,
    /// Chosen playback (speaker) device by name; `None` = the system default. See
    /// [`Settings::input_device`].
    pub output_device: Option<String>,
    /// How a space's active voice call is shown in the rail (icon / icon+count /
    /// none). Default [`CallIndicatorStyle::IconOnly`].
    pub call_indicator: CallIndicatorStyle,
    /// Per-user PLAYBACK volume (the call-ui mixer gain), keyed by identity hex. `1.0` /
    /// absent = unchanged, `0.0` = local mute, up to `2.0` = boost. A LOCAL listening
    /// preference: seeded to the runner via `set_volume` on call start and updated as the
    /// user drags a participant's slider, so per-person balance sticks per-machine across
    /// calls. Never sent on the wire. A `BTreeMap` for stable serialization.
    pub volumes: BTreeMap<String, f32>,
    /// Per-space last-READ Lamport LOGICAL clock, keyed by space name (`SpaceId.0`).
    /// The durable watermark behind the rail's unread badge: a space's unread count is
    /// the chat messages (not our own) whose logical clock is ABOVE this marker. Advanced
    /// when the space is viewed — opened, or a message arrives while it is selected — so
    /// unread survives a restart (it is recomputed from this marker on startup). An absent
    /// space reads as `0` (everything unread). A pure UI concern, never on the wire; a
    /// `BTreeMap` for stable serialization, like `volumes`.
    pub last_read: BTreeMap<String, u64>,
    /// Screen-share capture height in pixels (`720` or `1080`; width follows the display
    /// aspect). Seeds the runner's [`harmony_runner::ScreenQuality`] via `set_screen_quality`
    /// on start + when changed; applies to the NEXT share. A LOCAL preference, never on the
    /// wire.
    pub screen_max_height: u32,
    /// Screen-share capture/encode frame rate (`30` or `60`). Pairs with
    /// [`Self::screen_max_height`] in the runner's [`harmony_runner::ScreenQuality`].
    pub screen_fps: u32,
    /// Let space members see when we are typing (sends the ephemeral typing beat).
    /// A LOCAL preference; when off we send no beats but still see others typing.
    pub show_typing: bool,
    /// Cancel the far end's voice when it leaks from our speaker into our mic, so calls
    /// work without headphones (DEFERRED.md #69). Seeded to the runner via
    /// `set_voice_processing` on start and when changed; applies to live calls at once.
    pub echo_cancellation: bool,
    /// How hard to suppress steady background noise on our mic. See
    /// [`Self::echo_cancellation`] for how it reaches the runner.
    pub noise_suppression: NoiseLevel,
    /// Even out our mic level (digital gain + limiter). See [`Self::echo_cancellation`].
    pub auto_gain: bool,
    /// Accounts we compared safety codes with and marked verified (redesign R11),
    /// as identity hex. LOCAL: never on the wire. Cleared for an account whose
    /// history forks.
    pub verified: BTreeSet<String>,
}

impl Settings {
    /// The runner's voice-processing settings for these preferences.
    pub fn voice_processing(&self) -> harmony_runner::VoiceProcessing {
        harmony_runner::VoiceProcessing {
            echo_cancellation: self.echo_cancellation,
            noise_suppression: self.noise_suppression.to_runner(),
            auto_gain: self.auto_gain,
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: Theme::System,
            ttl_ms: DEFAULT_TTL_MS,
            display_name: String::new(),
            message_color: DEFAULT_COLOR.to_string(),
            status: String::new(),
            status_state: PresenceState::Active,
            status_custom: String::new(),
            message_lifetime_ms: DEFAULT_MESSAGE_LIFETIME_MS,
            custom_css_enabled: false,
            space_order: Vec::new(),
            input_device: None,
            output_device: None,
            call_indicator: CallIndicatorStyle::IconOnly,
            volumes: BTreeMap::new(),
            last_read: BTreeMap::new(),
            screen_max_height: DEFAULT_SCREEN_HEIGHT,
            screen_fps: DEFAULT_SCREEN_FPS,
            show_typing: true,
            echo_cancellation: true,
            noise_suppression: NoiseLevel::Moderate,
            auto_gain: true,
            verified: BTreeSet::new(),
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

/// Load the user's custom stylesheet from `path`. Total: a missing or unreadable
/// file (or non-UTF-8 contents) yields an empty string rather than an error — a
/// stylesheet is never worth failing over, and "no custom CSS" is the safe default.
pub fn load_custom_css(path: impl AsRef<Path>) -> String {
    std::fs::read_to_string(path.as_ref()).unwrap_or_default()
}

/// Save the user's custom stylesheet to `path` atomically (temp file + rename),
/// creating the parent directory if needed — same durability as [`save`].
pub fn save_custom_css(path: impl AsRef<Path>, css: &str) -> Result<(), SettingsError> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    std::fs::write(&tmp, css.as_bytes())?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Remove the user's custom stylesheet file. Idempotent: a missing file is a
/// success (the end state — no custom CSS — is what we want either way).
pub fn clear_custom_css(path: impl AsRef<Path>) -> Result<(), SettingsError> {
    match std::fs::remove_file(path.as_ref()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SettingsError::Io(e)),
    }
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
        assert_eq!(s.theme, Theme::System);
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
            status_state: PresenceState::Dnd,
            status_custom: "heads-down".to_string(),
            message_lifetime_ms: Some(86_400_000),
            custom_css_enabled: true,
            space_order: vec!["general".to_string(), "random".to_string()],
            input_device: Some("Built-in Microphone".to_string()),
            output_device: None,
            call_indicator: CallIndicatorStyle::IconCount,
            volumes: BTreeMap::from([("ab12".to_string(), 0.0), ("cd34".to_string(), 1.5)]),
            last_read: BTreeMap::from([("general".to_string(), 42), ("random".to_string(), 7)]),
            screen_max_height: 720,
            screen_fps: 60,
            show_typing: false,
            echo_cancellation: false,
            noise_suppression: NoiseLevel::VeryHigh,
            auto_gain: false,
            verified: BTreeSet::from(["ab".repeat(32)]),
        };
        save(&path, &original).expect("save");
        assert_eq!(load(&path), original);
    }

    #[test]
    fn legacy_file_without_device_fields_loads() {
        // A settings file from before the device picker lacks input/output_device;
        // serde(default) fills them with None (the system default).
        let dir = tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, br#"{"display_name":"carol","theme":"dark"}"#).unwrap();
        let s = load(&path);
        assert_eq!(s.display_name, "carol");
        assert_eq!(s.input_device, None);
        assert_eq!(s.output_device, None);
        // A file predating the call indicator preference defaults to icon-only.
        assert_eq!(s.call_indicator, CallIndicatorStyle::IconOnly);
        // A file predating per-user volumes loads with an empty map (all unity).
        assert!(s.volumes.is_empty());
        // A file predating persisted unread loads with an empty last-read map (every
        // space reads as logical 0 -> everything unread until first viewed).
        assert!(s.last_read.is_empty());
    }

    #[test]
    fn voice_processing_defaults_on_and_maps_to_the_runner() {
        let s = Settings::default();
        assert_eq!(
            s.voice_processing(),
            harmony_runner::VoiceProcessing::default()
        );
        let off = Settings {
            echo_cancellation: false,
            noise_suppression: NoiseLevel::Off,
            auto_gain: false,
            ..Settings::default()
        };
        assert!(off.voice_processing().is_off());
        // Every menu entry parses back to itself; junk falls back to the default level.
        for (level, value, _) in NoiseLevel::OPTIONS {
            assert_eq!(level.select_value(), value);
            assert_eq!(NoiseLevel::from_select(value), level);
        }
        assert_eq!(NoiseLevel::from_select("loud"), NoiseLevel::Moderate);
    }

    #[test]
    fn volume_percent_round_trips_and_clamps() {
        // Exact conversions both ways at the key points.
        assert_eq!(gain_to_percent(1.0), DEFAULT_VOLUME_PERCENT);
        assert_eq!(gain_to_percent(0.0), 0);
        assert_eq!(gain_to_percent(2.0), MAX_VOLUME_PERCENT);
        assert_eq!(gain_to_percent(0.5), 50);
        assert_eq!(percent_to_gain(100), 1.0);
        assert_eq!(percent_to_gain(0), 0.0);
        assert_eq!(percent_to_gain(200), 2.0);
        // Out-of-range / degenerate inputs are clamped, never panic.
        assert_eq!(gain_to_percent(-1.0), 0);
        assert_eq!(gain_to_percent(f32::NAN), 0);
        assert_eq!(gain_to_percent(99.0), MAX_VOLUME_PERCENT);
        assert_eq!(percent_to_gain(500), 2.0);
        // Percent -> gain -> percent is stable across the slider range.
        for p in [0u32, 25, 50, 100, 150, 200] {
            assert_eq!(gain_to_percent(percent_to_gain(p)), p);
        }
    }

    #[test]
    fn custom_css_round_trips_and_clears() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nested/custom.css");
        // Absent file -> empty (the safe default), never an error.
        assert_eq!(load_custom_css(&path), "");

        let css = ".feed { background: #123456 }\n";
        save_custom_css(&path, css).expect("save css");
        assert_eq!(load_custom_css(&path), css);

        clear_custom_css(&path).expect("clear css");
        assert_eq!(load_custom_css(&path), "");
        // Clearing an already-absent file is a no-op success.
        clear_custom_css(&path).expect("clear is idempotent");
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
        assert_eq!(s.theme, Theme::System);
    }

    #[test]
    fn call_indicator_select_round_trip() {
        for style in [
            CallIndicatorStyle::None,
            CallIndicatorStyle::IconOnly,
            CallIndicatorStyle::IconCount,
        ] {
            assert_eq!(CallIndicatorStyle::from_select(style.select_value()), style);
        }
        // Default (new users) is icon-only; an unknown value falls back to it.
        assert_eq!(CallIndicatorStyle::default(), CallIndicatorStyle::IconOnly);
        assert_eq!(
            CallIndicatorStyle::from_select("nonsense"),
            CallIndicatorStyle::IconOnly
        );
    }

    #[test]
    fn status_state_select_round_trip() {
        for state in STATUS_STATES {
            assert_eq!(
                status_state_from_select(status_state_select_value(*state)),
                *state
            );
        }
        // An unknown value falls back to Active (the default / no override).
        assert_eq!(status_state_from_select("nonsense"), PresenceState::Active);
        assert_eq!(PresenceState::default(), PresenceState::Active);
    }

    #[test]
    fn legacy_file_without_status_fields_defaults_to_active() {
        // A settings file from before the manual-status feature lacks status_state /
        // status_custom; serde(default) fills them with Active / empty.
        let dir = tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, br#"{"display_name":"dave"}"#).unwrap();
        let s = load(&path);
        assert_eq!(s.status_state, PresenceState::Active);
        assert!(s.status_custom.is_empty());
    }

    #[test]
    fn theme_data_attr() {
        assert_eq!(Theme::Dark.data_attr(), "dark");
        assert_eq!(Theme::Light.data_attr(), "light");
        // `system` is a distinct attribute; CSS resolves it via prefers-color-scheme.
        assert_eq!(Theme::System.data_attr(), "system");
    }
}
