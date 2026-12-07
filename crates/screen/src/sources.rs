//! What to capture: a whole screen or one window (DEFERRED.md #86a, the share picker). Pure
//! data types plus pure helpers, so the app's picker can name sources on any OS; the real
//! enumeration, thumbnails and capture live in the per-OS backends (macOS ScreenCaptureKit,
//! Windows WGC). Other OSes get an empty list (capture is unsupported there).

use crate::error::ScreenError;
use crate::frame::RawFrame;

/// The chosen capture source. Ids are only meaningful on the machine that listed them and
/// only until that display / window goes away; they never leave this device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ShareSourceId {
    /// The primary display (what the Share button captured before the picker existed).
    #[default]
    EntireScreen,
    /// One display: a CGDirectDisplayID on macOS, an `HMONITOR` value on Windows.
    Display(u64),
    /// One window: a CGWindowID on macOS, an `HWND` value on Windows.
    Window(u64),
}

impl ShareSourceId {
    /// True for a window (as opposed to a whole screen).
    pub fn is_window(&self) -> bool {
        matches!(self, ShareSourceId::Window(_))
    }
}

/// A pickable capture source: its id plus the text the picker shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareSource {
    pub id: ShareSourceId,
    /// The window title, or the screen's name ("Screen 1").
    pub title: String,
    /// The owning application's name for a window (may be empty); empty for a screen.
    pub app: String,
}

/// Largest side of a picker thumbnail, in pixels.
pub const THUMBNAIL_MAX_WIDTH: u32 = 320;
/// See [`THUMBNAIL_MAX_WIDTH`].
pub const THUMBNAIL_MAX_HEIGHT: u32 = 180;

/// Scale `(w, h)` to fit inside `(max_w, max_h)`, keeping the aspect ratio, never upscaling,
/// and with both results even and at least 2 (so a thumbnail is also a valid [`RawFrame`]).
/// A zero-sized input yields `(max_w, max_h)` rounded down to even.
pub fn fit_within(w: u32, h: u32, max_w: u32, max_h: u32) -> (u32, u32) {
    let even = |v: u32| {
        let v = v.max(2);
        v - (v % 2)
    };
    if w == 0 || h == 0 {
        return (even(max_w), even(max_h));
    }
    let (w64, h64) = (u64::from(w), u64::from(h));
    let (mw, mh) = (u64::from(max_w.max(2)), u64::from(max_h.max(2)));
    // The binding constraint is whichever side overflows most.
    let (out_w, out_h) = if w64 * mh > h64 * mw {
        let ow = w64.min(mw);
        (ow, (h64 * ow / w64).max(1))
    } else {
        let oh = h64.min(mh);
        ((w64 * oh / h64).max(1), oh)
    };
    (even(out_w as u32), even(out_h as u32))
}

/// Sort sources the way the picker shows them: screens first (in the order listed), then
/// windows by application name and title, case-insensitively.
pub fn sort_sources(sources: &mut [ShareSource]) {
    sources.sort_by(|a, b| {
        let rank = |s: &ShareSource| u8::from(s.id.is_window());
        rank(a).cmp(&rank(b)).then_with(|| {
            if a.id.is_window() {
                (a.app.to_lowercase(), a.title.to_lowercase())
                    .cmp(&(b.app.to_lowercase(), b.title.to_lowercase()))
            } else {
                std::cmp::Ordering::Equal
            }
        })
    });
}

/// Enumerate what can be shared on this machine: every display, then every normal,
/// titled, on-screen window, in picker order. Empty where capture is unsupported.
pub fn list_sources() -> Result<Vec<ShareSource>, ScreenError> {
    #[cfg(target_os = "macos")]
    let mut sources = crate::capture_mac::list_sources()?;
    #[cfg(target_os = "windows")]
    let mut sources = crate::capture_win::list_sources()?;
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let mut sources: Vec<ShareSource> = Vec::new();
    sort_sources(&mut sources);
    Ok(sources)
}

/// A small still of `source` for the picker, at most [`THUMBNAIL_MAX_WIDTH`] x
/// [`THUMBNAIL_MAX_HEIGHT`]. Blocking (one screenshot), so call it off the UI thread. An
/// error just means the picker shows a placeholder.
pub fn source_thumbnail(source: ShareSourceId) -> Result<RawFrame, ScreenError> {
    #[cfg(target_os = "macos")]
    {
        crate::capture_mac::thumbnail(source)
    }
    #[cfg(target_os = "windows")]
    {
        crate::capture_win::thumbnail(source)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = source;
        Err(ScreenError::Capture(
            "screen capture is not supported on this OS".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_within_keeps_aspect_and_never_upscales() {
        // 16:9 screen into a 16:9 box.
        assert_eq!(fit_within(2560, 1440, 320, 180), (320, 180));
        // A tall window is bound by height.
        assert_eq!(fit_within(800, 1600, 320, 180), (90, 180));
        // A wide strip is bound by width.
        assert_eq!(fit_within(3000, 300, 320, 180), (320, 32));
        // Smaller than the box: unchanged (rounded to even).
        assert_eq!(fit_within(101, 57, 320, 180), (100, 56));
        // Degenerate sizes stay valid frames.
        assert_eq!(fit_within(0, 0, 320, 180), (320, 180));
        assert_eq!(fit_within(5000, 1, 320, 180), (320, 2));
    }

    #[test]
    fn sources_sort_screens_first_then_windows_by_app_and_title() {
        let src = |id, title: &str, app: &str| ShareSource {
            id,
            title: title.into(),
            app: app.into(),
        };
        let mut list = vec![
            src(ShareSourceId::Window(1), "zeta", "Safari"),
            src(ShareSourceId::Display(2), "Screen 2", ""),
            src(ShareSourceId::Window(2), "alpha", "safari"),
            src(ShareSourceId::Window(3), "notes", "Editor"),
            src(ShareSourceId::Display(1), "Screen 1", ""),
        ];
        sort_sources(&mut list);
        let ids: Vec<_> = list.iter().map(|s| s.id).collect();
        assert_eq!(
            ids,
            vec![
                ShareSourceId::Display(2),
                ShareSourceId::Display(1),
                ShareSourceId::Window(3),
                ShareSourceId::Window(2),
                ShareSourceId::Window(1),
            ]
        );
    }
}
