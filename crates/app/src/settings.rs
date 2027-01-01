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

/// Default screen-share capture height: `0`, "Original" (the shared screen or window at its
/// own size, the watcher fits it to their screen) — see [`Settings::screen_max_height`].
/// Original became the default once Windows got a hardware encoder (Alex, 2026-12-29).
pub const DEFAULT_SCREEN_HEIGHT: u32 = 0;
/// Default screen-share frame rate (30 fps) — see [`Settings::screen_fps`].
pub const DEFAULT_SCREEN_FPS: u32 = 30;
/// The capture-height options the screen-share quality picker offers (px; `(value, label)`).
/// `0` is "Original": the shared screen or window at its own resolution (up to 3840x2160),
/// whatever its shape.
pub const SCREEN_HEIGHT_OPTIONS: &[(u32, &str)] =
    &[(720, "720p"), (1080, "1080p"), (0, "Original")];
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

/// How tightly the message list is packed (Settings → Appearance). `Auto` is
/// cozy on a wide window and compact on a phone-sized one (CSS decides, by width),
/// so a phone gets the denser feed without anyone changing a setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Density {
    /// Cozy on a wide window, compact on a narrow (phone) one (the default).
    #[default]
    Auto,
    /// Roomy: full-size avatars and spacing everywhere.
    Cozy,
    /// Dense: small avatars and tight spacing everywhere.
    Compact,
}

impl Density {
    /// Every density with its `<select>` value and label, in menu order.
    pub const OPTIONS: [(Density, &'static str, &'static str); 3] = [
        (Density::Auto, "auto", "Automatic (compact on a phone)"),
        (Density::Cozy, "cozy", "Cozy"),
        (Density::Compact, "compact", "Compact"),
    ];

    /// Parse a `<select>` value back into a density, defaulting to `Auto`.
    pub fn from_select(value: &str) -> Self {
        Self::OPTIONS
            .iter()
            .find(|(_, v, _)| *v == value)
            .map_or(Density::Auto, |(d, _, _)| *d)
    }

    /// The `data-density` root attribute: none for `Auto`, so CSS picks by width.
    fn data_attr(self) -> Option<&'static str> {
        match self {
            Density::Auto => None,
            Density::Cozy => Some("cozy"),
            Density::Compact => Some("compact"),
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

/// Declares a small `<select>`-backed preference enum: its variants with their stable
/// `<select>` value (also the serialized name) and a human label, in menu order. Gives
/// `OPTIONS`, `select_value`, `label` and a total `from_select` that falls back to the
/// first-listed variant (the default) for unknown input, so a hand-edited settings file
/// or a stale DOM value never fails.
macro_rules! select_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident => ($value:literal, $label:literal) ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        $vis enum $name {
            $( $(#[$vmeta])* #[serde(rename = $value)] $variant ),+
        }

        impl $name {
            /// Every variant with its `<select>` value and label, in menu order.
            pub const OPTIONS: &'static [($name, &'static str, &'static str)] =
                &[ $( ($name::$variant, $value, $label) ),+ ];

            /// The `<select>` option value identifying this variant.
            #[allow(dead_code)] // not every enum's menu needs it
            pub fn select_value(self) -> &'static str {
                match self { $( $name::$variant => $value ),+ }
            }

            /// The human label shown in the menu.
            #[allow(dead_code)] // not every enum's menu needs it
            pub fn label(self) -> &'static str {
                match self { $( $name::$variant => $label ),+ }
            }

            /// Parse a `<select>` value, falling back to the first-listed variant.
            pub fn from_select(value: &str) -> Self {
                Self::OPTIONS
                    .iter()
                    .find(|(_, v, _)| *v == value)
                    .map_or(Self::OPTIONS[0].0, |(variant, _, _)| *variant)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::OPTIONS[0].0
            }
        }
    };
}

select_enum! {
    /// Animation preference (Settings → Accessibility). `System` follows the OS
    /// "reduce motion" setting (`prefers-reduced-motion`): no root attribute is set.
    pub enum Motion {
        System => ("system", "Follow system"),
        Reduced => ("reduced", "Reduce motion"),
        Full => ("full", "Full motion"),
    }
}

select_enum! {
    /// Contrast preference (Settings → Accessibility). `System` follows the OS
    /// (`prefers-contrast: more`): no root attribute is set.
    pub enum Contrast {
        System => ("system", "Follow system"),
        Standard => ("standard", "Standard"),
        High => ("high", "High contrast"),
    }
}

select_enum! {
    /// What the screen-reader live region announces (Settings → Accessibility).
    pub enum Announce {
        All => ("all", "Every new message"),
        MentionsAndErrors => ("mentions", "Mentions and errors only"),
        Off => ("off", "Nothing"),
    }
}

select_enum! {
    /// Which new messages notify (OS notification + sound) and which raise a rail
    /// badge, as a default (Settings → Notifications) or a per-space override (Space
    /// settings → Notifications). `Nothing` mutes the space: no notification and no
    /// badge.
    pub enum NotifyLevel {
        All => ("all", "All messages"),
        Mentions => ("mentions", "Only @mentions"),
        Nothing => ("nothing", "Nothing (mute)"),
    }
}

impl NotifyLevel {
    /// Whether a new post (that @-mentions us or not) notifies at this level.
    pub fn notifies(self, mentions_me: bool) -> bool {
        match self {
            NotifyLevel::All => true,
            NotifyLevel::Mentions => mentions_me,
            NotifyLevel::Nothing => false,
        }
    }

    /// Which rail badges show at this level: `(unread count, mention count)`. An
    /// `@mentions` space hides its plain unread count but keeps the mention badge; a
    /// muted space shows neither.
    pub fn badges(self) -> (bool, bool) {
        match self {
            NotifyLevel::All => (true, true),
            NotifyLevel::Mentions => (false, true),
            NotifyLevel::Nothing => (false, false),
        }
    }
}

/// Text-size range for Settings → Accessibility (a multiple of the 14 px base).
pub const TEXT_SCALE_RANGE: (f32, f32) = (0.85, 1.75);
/// Default message line height (unitless).
pub const DEFAULT_LINE_HEIGHT: f32 = 1.5;
/// Line-height range offered by the reading-spacing slider.
pub const LINE_HEIGHT_RANGE: (f32, f32) = (1.2, 2.2);
/// Letter-spacing range offered (em).
pub const LETTER_SPACING_RANGE: (f32, f32) = (0.0, 0.12);
/// Word-spacing range offered (em).
pub const WORD_SPACING_RANGE: (f32, f32) = (0.0, 0.5);

/// Clamp `value` into `range`, mapping NaN to `fallback`. Total: a hand-edited settings
/// file can never push a CSS variable out of the range the UI was designed for.
pub fn clamp_pref(value: f32, range: (f32, f32), fallback: f32) -> f32 {
    if value.is_nan() {
        return fallback;
    }
    value.clamp(range.0, range.1)
}

/// The appearance hooks a [`Settings`] value puts on the document root
/// (`document.documentElement`): data attributes (`None` = remove it, so CSS follows
/// the OS) and CSS custom properties. The CSS behind each hook lives in
/// `assets/main.css`. Pure, so the mapping is unit-tested.
#[derive(Clone, Debug, PartialEq)]
pub struct RootHooks {
    pub attrs: Vec<(&'static str, Option<&'static str>)>,
    pub vars: Vec<(&'static str, String)>,
}

impl RootHooks {
    /// The JavaScript that applies these hooks to `document.documentElement`. Every
    /// value is a fixed string or a formatted number, so nothing user-typed reaches
    /// the script.
    pub fn script(&self) -> String {
        let mut js = String::from("(() => { const r = document.documentElement; ");
        for (name, value) in &self.attrs {
            match value {
                Some(v) => js.push_str(&format!("r.setAttribute('{name}', '{v}'); ")),
                None => js.push_str(&format!("r.removeAttribute('{name}'); ")),
            }
        }
        for (name, value) in &self.vars {
            js.push_str(&format!("r.style.setProperty('{name}', '{value}'); "));
        }
        js.push_str("})()");
        js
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
    /// How tightly the message list is packed (`data-density`).
    pub density: Density,
    /// Per-user PLAYBACK volume (the call-ui mixer gain), keyed by identity hex. `1.0` /
    /// absent = unchanged, `0.0` = local mute, up to `2.0` = boost. A LOCAL listening
    /// preference: seeded to the runner via `set_volume` on call start and updated as the
    /// user drags a participant's slider, so per-person balance sticks per-machine across
    /// calls. Never sent on the wire. A `BTreeMap` for stable serialization.
    pub volumes: BTreeMap<String, f32>,
    /// Per-space last-READ Lamport LOGICAL clock, keyed by the space id in hex (`SpaceId::to_hex`).
    /// The durable watermark behind the rail's unread badge: a space's unread count is
    /// the chat messages (not our own) whose logical clock is ABOVE this marker. Advanced
    /// when the space is viewed — opened, or a message arrives while it is selected — so
    /// unread survives a restart (it is recomputed from this marker on startup). An absent
    /// space reads as `0` (everything unread). A pure UI concern, never on the wire; a
    /// `BTreeMap` for stable serialization, like `volumes`.
    pub last_read: BTreeMap<String, u64>,
    /// Private channels (their space id, hex) this device LEFT or declined, so an
    /// old invitation to one is not acted on again. Local, never on the wire.
    pub private_left: std::collections::BTreeSet<String>,
    /// Screen-share capture height in pixels (`720` or `1080`, or `0` for the source's own
    /// resolution; width follows the source's aspect). Seeds the runner's [`harmony_runner::ScreenQuality`] via `set_screen_quality`
    /// on start + when changed; applies to the NEXT share. A LOCAL preference, never on the
    /// wire.
    pub screen_max_height: u32,
    /// Screen-share capture/encode frame rate (`30` or `60`). Pairs with
    /// [`Self::screen_max_height`] in the runner's [`harmony_runner::ScreenQuality`].
    pub screen_fps: u32,
    /// Start watching a call member's screen share as soon as it begins. Off: a share
    /// shows a Watch button, and nothing of it is sent to us until we press it (a
    /// sharer uploads only to members who watch). A LOCAL preference.
    pub auto_watch_shares: bool,
    /// Let space members see when we are typing (sends the ephemeral typing beat).
    /// A LOCAL preference; when off we send no beats but still see others typing.
    pub show_typing: bool,
    /// Download a newer release in the background and offer a one-click restart
    /// (DEFERRED.md #94). Off: the app still checks, but only links to the release page.
    /// A LOCAL preference.
    pub auto_update: bool,
    /// Detailed network logging: the log file (`logfile.rs`) also records the network
    /// library's debug lines, with IP addresses and endpoint ids. Off by default; turned
    /// on for a test. A LOCAL preference of this device (never synced, kept on import).
    pub detailed_network_log: bool,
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
    /// For each verified account (identity hex), the hash (hex) of its account
    /// log's latest event when the person verified it, so the mark shared with
    /// their other devices names the account as it was then (R17).
    pub verified_heads: BTreeMap<String, String>,
    /// Accounts this person blocked, as identity hex (`direct.rs`): their message
    /// requests and conversations are dropped unseen, their posts in spaces fold
    /// away, and they are silent in calls. LOCAL: never on the wire; the runner gets
    /// it as part of the `DirectPolicy` at every start.
    pub blocked: BTreeSet<String>,
    /// Spaces (hex) whose members may NOT send us a message request. LOCAL, part of
    /// the `DirectPolicy`.
    pub dm_closed_spaces: BTreeSet<String>,

    // --- Accessibility (Settings → Accessibility); applied as root hooks, see
    // [`Settings::root_hooks`]. ---
    /// Text size as a multiple of the 14 px base (`--text-scale`).
    pub text_scale: f32,
    /// Animation preference (`data-motion`).
    pub motion: Motion,
    /// Contrast preference (`data-contrast`).
    pub contrast: Contrast,
    /// Always underline links, not only on hover (`data-underline-links`).
    pub underline_links: bool,
    /// Extra letter spacing in message text, in em (`--letter-spacing`).
    pub letter_spacing_em: f32,
    /// Extra word spacing in message text, in em (`--word-spacing`).
    pub word_spacing_em: f32,
    /// Message text line height, unitless (`--line-height`).
    pub line_height: f32,
    /// Colour author names with each person's chosen colour (`data-name-colors`).
    pub name_colors: bool,
    /// What the screen-reader live region announces.
    pub announce: Announce,

    // --- Notifications (Settings → Notifications; per space in Space settings). ---
    /// Show an OS notification for a new message that passes the notify level.
    pub desktop_notifications: bool,
    /// Play a short sound for a new message that passes the notify level.
    pub notification_sound: bool,
    /// Put the message text in the OS notification (off = "New message" only, so
    /// nothing readable shows on a locked or shared screen).
    pub notification_preview: bool,
    /// Also notify while Harmony is the focused window (never for the channel in view).
    pub notify_when_focused: bool,
    /// Default notify level for every space without an override.
    pub notify_level: NotifyLevel,
    /// Per-space notify level overrides, keyed by space name (`SpaceId.0`). Absent =
    /// [`Self::notify_level`]. A `BTreeMap` for stable serialization.
    pub space_notify: BTreeMap<String, NotifyLevel>,
    /// Width of the channel list beside the space rail, in px (drag its edge).
    /// Clamped to [`PANE_MIN_WIDTH`]..=[`PANE_MAX_WIDTH`] when used.
    pub channel_pane_width: u32,
    /// Width of the members list on the right, in px (drag its edge).
    pub members_pane_width: u32,
    /// The channel list is folded to its compact form (icons only).
    pub channel_pane_compact: bool,
    /// The members list is folded to its compact form (avatars only).
    pub members_pane_compact: bool,
    /// On a call's stage, the voice channel's chat is open beside it. Closed by
    /// default: the stage gets the room (Alex, 2026-12-29).
    pub stage_chat_open: bool,
    /// Width of that chat beside the stage, in px (drag its edge).
    pub stage_chat_width: u32,
    /// Which corner of the window the floating mini player sits in.
    pub pip_corner: PipCorner,
}

/// A corner of the window, for the call's floating mini player.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipCorner {
    TopLeft,
    TopRight,
    BottomLeft,
    #[default]
    BottomRight,
}

impl Settings {
    /// The notify level in force for `space` (its override, else the default).
    pub fn notify_level_for(&self, space: &str) -> NotifyLevel {
        self.space_notify
            .get(space)
            .copied()
            .unwrap_or(self.notify_level)
    }

    /// The root attributes and CSS variables these preferences put on the document
    /// root (see [`RootHooks`]). Numeric values are clamped into their UI ranges.
    pub fn root_hooks(&self) -> RootHooks {
        let motion = match self.motion {
            Motion::System => None,
            Motion::Reduced => Some("reduced"),
            Motion::Full => Some("full"),
        };
        let contrast = match self.contrast {
            Contrast::System => None,
            Contrast::Standard => Some("standard"),
            Contrast::High => Some("high"),
        };
        let attrs = vec![
            ("data-motion", motion),
            ("data-contrast", contrast),
            (
                "data-underline-links",
                self.underline_links.then_some("true"),
            ),
            ("data-name-colors", (!self.name_colors).then_some("off")),
            ("data-density", self.density.data_attr()),
        ];
        let vars = vec![
            (
                "--text-scale",
                format!("{:.2}", clamp_pref(self.text_scale, TEXT_SCALE_RANGE, 1.0)),
            ),
            (
                "--letter-spacing",
                format!(
                    "{:.3}em",
                    clamp_pref(self.letter_spacing_em, LETTER_SPACING_RANGE, 0.0)
                ),
            ),
            (
                "--word-spacing",
                format!(
                    "{:.3}em",
                    clamp_pref(self.word_spacing_em, WORD_SPACING_RANGE, 0.0)
                ),
            ),
            (
                "--line-height",
                format!(
                    "{:.2}",
                    clamp_pref(self.line_height, LINE_HEIGHT_RANGE, DEFAULT_LINE_HEIGHT)
                ),
            ),
        ];
        RootHooks { attrs, vars }
    }

    /// The runner's voice-processing settings for these preferences.
    pub fn voice_processing(&self) -> harmony_runner::VoiceProcessing {
        harmony_runner::VoiceProcessing {
            echo_cancellation: self.echo_cancellation,
            noise_suppression: self.noise_suppression.to_runner(),
            auto_gain: self.auto_gain,
        }
    }
}

/// Default width of the channel and members lists, in px.
pub const DEFAULT_PANE_WIDTH: u32 = 240;
/// Narrowest a side list can be dragged before it folds to its compact form.
pub const PANE_MIN_WIDTH: u32 = 180;
/// Widest a side list can be dragged.
pub const PANE_MAX_WIDTH: u32 = 420;
/// Width of a side list in its compact form, in px.
pub const PANE_COMPACT_WIDTH: u32 = 64;
/// Default width of the chat beside a call's stage, in px.
pub const DEFAULT_STAGE_CHAT_WIDTH: u32 = 340;

/// A side list's width clamped to the draggable range.
pub fn clamp_pane_width(width: u32) -> u32 {
    width.clamp(PANE_MIN_WIDTH, PANE_MAX_WIDTH)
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
            density: Density::Auto,
            volumes: BTreeMap::new(),
            last_read: BTreeMap::new(),
            private_left: std::collections::BTreeSet::new(),
            screen_max_height: DEFAULT_SCREEN_HEIGHT,
            screen_fps: DEFAULT_SCREEN_FPS,
            auto_watch_shares: true,
            show_typing: true,
            auto_update: true,
            detailed_network_log: false,
            echo_cancellation: true,
            noise_suppression: NoiseLevel::Moderate,
            auto_gain: true,
            verified: BTreeSet::new(),
            verified_heads: BTreeMap::new(),
            blocked: BTreeSet::new(),
            dm_closed_spaces: BTreeSet::new(),
            text_scale: 1.0,
            motion: Motion::System,
            contrast: Contrast::System,
            underline_links: false,
            letter_spacing_em: 0.0,
            word_spacing_em: 0.0,
            line_height: DEFAULT_LINE_HEIGHT,
            name_colors: true,
            announce: Announce::All,
            desktop_notifications: true,
            notification_sound: true,
            notification_preview: true,
            notify_when_focused: false,
            notify_level: NotifyLevel::All,
            space_notify: BTreeMap::new(),
            channel_pane_width: DEFAULT_PANE_WIDTH,
            members_pane_width: DEFAULT_PANE_WIDTH,
            channel_pane_compact: false,
            members_pane_compact: false,
            stage_chat_open: false,
            stage_chat_width: DEFAULT_STAGE_CHAT_WIDTH,
            pip_corner: PipCorner::BottomRight,
        }
    }
}

impl Settings {
    /// These settings as a file to move to another device: everything but this
    /// device's read markers (they belong to the history on this device) and its
    /// detailed network logging (a test switch, never carried to another device).
    pub fn for_export(&self) -> Settings {
        Settings {
            last_read: BTreeMap::new(),
            detailed_network_log: false,
            ..self.clone()
        }
    }

    /// `incoming` preferences (an imported file, or the defaults for a reset) with
    /// THIS device's own state kept from `self`: read markers, space order, and the
    /// chosen microphone and speaker (device names differ per machine).
    pub fn replaced_by(&self, incoming: Settings) -> Settings {
        Settings {
            last_read: self.last_read.clone(),
            space_order: self.space_order.clone(),
            input_device: self.input_device.clone(),
            output_device: self.output_device.clone(),
            ..incoming
        }
    }
}

/// Parse a settings file the person chose to import. Unlike [`load`] this is strict:
/// a file that is not Harmony settings JSON is an error to show, not a silent reset.
/// Missing keys still take their defaults.
pub fn parse_import(bytes: &[u8]) -> Result<Settings, SettingsError> {
    let value: serde_json::Value = serde_json::from_slice(bytes)?;
    if !value.is_object() {
        return Err(SettingsError::NotSettings);
    }
    Ok(serde_json::from_value(value)?)
}

/// Why settings could not be saved.
#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("settings i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("settings serialization error: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("that file does not hold Harmony settings")]
    NotSettings,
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
    fn side_lists_default_to_full_width_and_clamp() {
        let s = Settings::default();
        assert_eq!(s.channel_pane_width, DEFAULT_PANE_WIDTH);
        assert_eq!(s.members_pane_width, DEFAULT_PANE_WIDTH);
        assert!(!s.channel_pane_compact && !s.members_pane_compact);
        assert_eq!(clamp_pane_width(0), PANE_MIN_WIDTH);
        assert_eq!(clamp_pane_width(u32::MAX), PANE_MAX_WIDTH);
        assert_eq!(clamp_pane_width(300), 300);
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
            density: Density::Compact,
            volumes: BTreeMap::from([("ab12".to_string(), 0.0), ("cd34".to_string(), 1.5)]),
            private_left: std::collections::BTreeSet::from(["ef56".to_string()]),
            last_read: BTreeMap::from([("general".to_string(), 42), ("random".to_string(), 7)]),
            screen_max_height: 720,
            screen_fps: 60,
            auto_watch_shares: false,
            show_typing: false,
            auto_update: false,
            detailed_network_log: true,
            echo_cancellation: false,
            noise_suppression: NoiseLevel::VeryHigh,
            auto_gain: false,
            verified: BTreeSet::from(["ab".repeat(32)]),
            verified_heads: BTreeMap::from([("ab".repeat(32), "01".repeat(32))]),
            blocked: BTreeSet::from(["cd".repeat(32)]),
            dm_closed_spaces: BTreeSet::from(["ef".repeat(32)]),
            text_scale: 1.25,
            motion: Motion::Reduced,
            contrast: Contrast::High,
            underline_links: true,
            letter_spacing_em: 0.05,
            word_spacing_em: 0.1,
            line_height: 1.8,
            name_colors: false,
            announce: Announce::MentionsAndErrors,
            desktop_notifications: false,
            notification_sound: false,
            notification_preview: false,
            notify_when_focused: true,
            notify_level: NotifyLevel::Mentions,
            space_notify: BTreeMap::from([("noisy".to_string(), NotifyLevel::Nothing)]),
            channel_pane_width: 300,
            members_pane_width: 200,
            channel_pane_compact: true,
            members_pane_compact: false,
            stage_chat_open: true,
            stage_chat_width: 400,
            pip_corner: PipCorner::TopLeft,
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
    fn density_select_round_trip_and_defaults_to_auto() {
        for (d, value, _) in Density::OPTIONS {
            assert_eq!(Density::from_select(value), d);
        }
        assert_eq!(Density::from_select("bogus"), Density::Auto);
        // A settings file from before the field loads as Auto (CSS picks by width).
        let s: Settings = serde_json::from_str("{}").expect("empty settings parse");
        assert_eq!(s.density, Density::Auto);
        assert_eq!(Density::Auto.data_attr(), None);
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
    fn select_enums_round_trip_and_fall_back_to_the_default() {
        fn check<T: Copy + PartialEq + std::fmt::Debug + Default>(
            options: &[(T, &str, &str)],
            from: fn(&str) -> T,
            value: fn(T) -> &'static str,
        ) {
            for (variant, v, _) in options {
                assert_eq!(value(*variant), *v);
                assert_eq!(from(v), *variant);
            }
            assert_eq!(from("junk"), T::default());
            assert_eq!(T::default(), options[0].0);
        }
        check(Motion::OPTIONS, Motion::from_select, Motion::select_value);
        check(
            Contrast::OPTIONS,
            Contrast::from_select,
            Contrast::select_value,
        );
        check(
            Announce::OPTIONS,
            Announce::from_select,
            Announce::select_value,
        );
        check(
            NotifyLevel::OPTIONS,
            NotifyLevel::from_select,
            NotifyLevel::select_value,
        );
        // The serialized name is the select value.
        assert_eq!(
            serde_json::to_string(&NotifyLevel::Mentions).unwrap(),
            "\"mentions\""
        );
    }

    #[test]
    fn notify_levels_gate_notifications_and_badges() {
        assert!(NotifyLevel::All.notifies(false));
        assert!(NotifyLevel::Mentions.notifies(true));
        assert!(!NotifyLevel::Mentions.notifies(false));
        assert!(!NotifyLevel::Nothing.notifies(true));
        assert_eq!(NotifyLevel::All.badges(), (true, true));
        assert_eq!(NotifyLevel::Mentions.badges(), (false, true));
        assert_eq!(NotifyLevel::Nothing.badges(), (false, false));

        let mut s = Settings::default();
        assert_eq!(s.notify_level_for("any"), NotifyLevel::All);
        s.notify_level = NotifyLevel::Mentions;
        s.space_notify
            .insert("loud".to_string(), NotifyLevel::Nothing);
        assert_eq!(s.notify_level_for("loud"), NotifyLevel::Nothing);
        assert_eq!(s.notify_level_for("other"), NotifyLevel::Mentions);
    }

    #[test]
    fn root_hooks_follow_the_system_by_default_and_clamp() {
        let hooks = Settings::default().root_hooks();
        // Defaults set no attribute, so CSS follows prefers-reduced-motion/-contrast.
        assert!(hooks.attrs.iter().all(|(_, v)| v.is_none()), "{hooks:?}");
        assert!(hooks.vars.contains(&("--text-scale", "1.00".to_string())));
        assert!(hooks.vars.contains(&("--line-height", "1.50".to_string())));

        let s = Settings {
            motion: Motion::Reduced,
            contrast: Contrast::High,
            underline_links: true,
            name_colors: false,
            density: Density::Compact,
            text_scale: 9.0,
            line_height: f32::NAN,
            letter_spacing_em: -1.0,
            ..Settings::default()
        };
        let hooks = s.root_hooks();
        assert!(hooks.attrs.contains(&("data-motion", Some("reduced"))));
        assert!(hooks.attrs.contains(&("data-contrast", Some("high"))));
        assert!(hooks
            .attrs
            .contains(&("data-underline-links", Some("true"))));
        assert!(hooks.attrs.contains(&("data-name-colors", Some("off"))));
        assert!(hooks.attrs.contains(&("data-density", Some("compact"))));
        assert!(hooks.vars.contains(&("--text-scale", "1.75".to_string())));
        assert!(hooks.vars.contains(&("--line-height", "1.50".to_string())));
        assert!(hooks
            .vars
            .contains(&("--letter-spacing", "0.000em".to_string())));
        let js = hooks.script();
        assert!(
            js.contains("r.setAttribute('data-motion', 'reduced');"),
            "{js}"
        );
        assert!(
            js.contains("r.style.setProperty('--text-scale', '1.75');"),
            "{js}"
        );
    }

    #[test]
    fn export_import_and_reset_keep_this_devices_state() {
        let mine = Settings {
            display_name: "ann".into(),
            last_read: BTreeMap::from([("s".to_string(), 9)]),
            space_order: vec!["b".into(), "a".into()],
            input_device: Some("USB mic".into()),
            ..Settings::default()
        };
        let exported = mine.for_export();
        assert!(exported.last_read.is_empty());
        assert_eq!(exported.display_name, "ann");

        let other = Settings {
            display_name: "bea".into(),
            theme: Theme::Light,
            input_device: Some("Other mic".into()),
            ..Settings::default()
        };
        let merged = mine.replaced_by(other);
        assert_eq!(merged.display_name, "bea");
        assert_eq!(merged.theme, Theme::Light);
        assert_eq!(merged.last_read, mine.last_read);
        assert_eq!(merged.space_order, mine.space_order);
        assert_eq!(merged.input_device, mine.input_device);

        let reset = mine.replaced_by(Settings::default());
        assert_eq!(reset.display_name, "");
        assert_eq!(reset.last_read, mine.last_read);
    }

    #[test]
    fn import_is_strict_about_the_file_but_fills_missing_keys() {
        let s = parse_import(br#"{"display_name":"cy","theme":"light"}"#).unwrap();
        assert_eq!(s.display_name, "cy");
        assert_eq!(s.ttl_ms, DEFAULT_TTL_MS);
        assert!(parse_import(b"not json").is_err());
        assert!(matches!(
            parse_import(b"[1,2]"),
            Err(SettingsError::NotSettings)
        ));
        let round = parse_import(&serde_json::to_vec(&Settings::default()).unwrap()).unwrap();
        assert_eq!(round, Settings::default());
    }

    #[test]
    fn theme_data_attr() {
        assert_eq!(Theme::Dark.data_attr(), "dark");
        assert_eq!(Theme::Light.data_attr(), "light");
        // `system` is a distinct attribute; CSS resolves it via prefers-color-scheme.
        assert_eq!(Theme::System.data_attr(), "system");
    }
}
