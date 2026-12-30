//! Shared device resolution, enumeration, and the rebuild/backoff timing used by the
//! dedicated cpal device threads (milestone `media-live-robustness`).
//!
//! # Device-change recovery (Part B)
//! A device change (e.g. a Bluetooth A2DP↔HFP profile switch, or unplugging a headset)
//! fires cpal's error callback, which only raises a `rebuild` flag. The device thread
//! parks on that flag ([`park_until_stop_or_rebuild`]); when it trips, the thread drops
//! the dead stream, RE-RESOLVES the device ([`resolve_input_device`] /
//! [`resolve_output_device`], falling back to the default if the selected one is gone),
//! and rebuilds — so capture/playback resume within ~1 s without an app restart. If a
//! rebuild keeps failing (no device at all) the thread retries on a bounded, backed-off
//! interval ([`interruptible_sleep`] / [`next_backoff`]) instead of a hot spin.
//!
//! # Device selection (Part C)
//! [`input_devices`] / [`output_devices`] enumerate device names for the Settings
//! picker; [`resolve_input_device`] / [`resolve_output_device`] open a device by name
//! (falling back to the default).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use cpal::traits::HostTrait;

/// How long the device thread parks per wait iteration, so a missed unpark can never
/// strand it (it re-checks `stop`/`rebuild` on each wake).
pub(crate) const PARK_STEP: Duration = Duration::from_millis(200);

/// Initial retry backoff after a failed (re)build; doubles up to [`BACKOFF_MAX`].
pub(crate) const BACKOFF_BASE: Duration = Duration::from_millis(200);

/// Cap on the retry backoff, so a long-gone device is polled at worst this often.
pub(crate) const BACKOFF_MAX: Duration = Duration::from_secs(2);

/// The negotiated device layout the device thread reports back to its runner-facing
/// source/sink. `Copy` so it can be both sent on the ready channel and read locally.
#[derive(Clone, Copy)]
pub(crate) struct DeviceInfo {
    pub channels: u16,
    pub sample_rate: u32,
}

/// Enumerate the names of available INPUT (microphone) devices. The cpal 0.18 device
/// name is `Display` (`device.to_string()`); returns an empty list (never panics) if
/// enumeration fails.
pub fn input_devices() -> Vec<String> {
    let host = cpal::default_host();
    match host.input_devices() {
        Ok(devices) => devices.map(|d| d.to_string()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Enumerate the names of available OUTPUT (speaker) devices. See [`input_devices`].
pub fn output_devices() -> Vec<String> {
    let host = cpal::default_host();
    match host.output_devices() {
        Ok(devices) => devices.map(|d| d.to_string()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Resolve the INPUT device to open: the one whose `name()` matches `selected` if it is
/// `Some` and present, otherwise the system default. A selected-but-missing device logs
/// a warning and falls back to the default (so a removed device degrades gracefully).
pub(crate) fn resolve_input_device(selected: Option<&str>) -> Option<cpal::Device> {
    let devices: Vec<cpal::Device> = cpal::default_host()
        .input_devices()
        .map(|d| d.collect())
        .unwrap_or_default();
    if let Some(device) = pick_named(devices, selected) {
        return Some(device);
    }
    if selected.is_some() {
        // The device's name stays out of the log: it often holds a person's name.
        tracing::warn!("selected input device not found; using default");
    }
    cpal::default_host().default_input_device()
}

/// Resolve the OUTPUT device to open. See [`resolve_input_device`].
pub(crate) fn resolve_output_device(selected: Option<&str>) -> Option<cpal::Device> {
    let devices: Vec<cpal::Device> = cpal::default_host()
        .output_devices()
        .map(|d| d.collect())
        .unwrap_or_default();
    if let Some(device) = pick_named(devices, selected) {
        return Some(device);
    }
    if selected.is_some() {
        // The device's name stays out of the log: it often holds a person's name.
        tracing::warn!("selected output device not found; using default");
    }
    cpal::default_host().default_output_device()
}

/// Pick the device whose name (`to_string()`) matches `selected`, if any. Uses the pure
/// [`device_name_matches`] decision over the device names, then returns that device.
fn pick_named(devices: Vec<cpal::Device>, selected: Option<&str>) -> Option<cpal::Device> {
    let names: Vec<String> = devices.iter().map(|d| d.to_string()).collect();
    let matched = device_name_matches(&names, selected)?.to_string();
    devices.into_iter().find(|d| d.to_string() == matched)
}

/// The pure match decision behind [`find_device_by_name`]: given the available device
/// names and a selection, the chosen name (or `None` => fall back to default). A
/// `selected` that is `None` or absent from `available` yields `None`.
pub(crate) fn device_name_matches<'a>(
    available: &'a [String],
    selected: Option<&str>,
) -> Option<&'a str> {
    let selected = selected?;
    available
        .iter()
        .find(|name| name.as_str() == selected)
        .map(String::as_str)
}

/// Park until either `stop` or `rebuild` is set. Wakes at least every [`PARK_STEP`] so a
/// missed unpark cannot strand the thread.
pub(crate) fn park_until_stop_or_rebuild(stop: &AtomicBool, rebuild: &AtomicBool) {
    while !stop.load(Ordering::Acquire) && !rebuild.load(Ordering::Acquire) {
        std::thread::park_timeout(PARK_STEP);
    }
}

/// Sleep up to `dur`, waking early when `stop` is set (the runner-facing struct's drop
/// sets `stop` then unparks). Bounded and never a hot spin.
pub(crate) fn interruptible_sleep(stop: &AtomicBool, dur: Duration) {
    let mut slept = Duration::ZERO;
    while slept < dur && !stop.load(Ordering::Acquire) {
        let step = PARK_STEP.min(dur - slept);
        std::thread::park_timeout(step);
        slept += step;
    }
}

/// The next retry backoff: double the current, capped at [`BACKOFF_MAX`].
pub(crate) fn next_backoff(current: Duration) -> Duration {
    (current * 2).min(BACKOFF_MAX)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn device_name_match_or_fallback() {
        let available = vec!["Built-in".to_string(), "AirPods".to_string()];
        // A present selection matches.
        assert_eq!(
            device_name_matches(&available, Some("AirPods")),
            Some("AirPods")
        );
        // A missing selection => None (caller falls back to default).
        assert_eq!(device_name_matches(&available, Some("USB Mic")), None);
        // No selection => None (use default).
        assert_eq!(device_name_matches(&available, None), None);
        // Empty device list => None.
        assert_eq!(device_name_matches(&[], Some("AirPods")), None);
    }

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(next_backoff(BACKOFF_BASE), BACKOFF_BASE * 2);
        assert_eq!(next_backoff(BACKOFF_MAX), BACKOFF_MAX);
        assert_eq!(next_backoff(Duration::from_secs(10)), BACKOFF_MAX);
    }
}
