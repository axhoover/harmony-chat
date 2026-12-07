//! The REAL macOS screen capture backend (ScreenCaptureKit), the impure half of the
//! screen plane. macOS-only; MANUAL-tested (CI has no display).
//!
//! ScreenCaptureKit is configured to deliver BGRA frames already downscaled to the target
//! resolution (GPU-side scaling — no CPU resize), so the output handler only has to copy
//! each row out of the locked pixel buffer (dropping any stride padding) into a tight
//! [`RawFrame`]. Frames land latest-wins in a shared slot; [`ScreenCapture::next_frame`]
//! takes the most recent one, matching the media plane's "latest complete frame" policy.
//!
//! First capture triggers the macOS screen-recording permission prompt (TCC) — the
//! analogue of the microphone gate. Until the user grants it, no frames arrive.
//!
//! No `unsafe` here: `screencapturekit` / `apple-cf` expose a safe API (the `SCStream` it
//! returns is `Send + Sync`), so this composes with `#![forbid(unsafe_code)]`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use screencapturekit::cm::CMSampleBufferExt;
use screencapturekit::prelude::{
    CMSampleBuffer, PixelFormat as SckPixelFormat, SCContentFilter, SCDisplay, SCError,
    SCShareableContent, SCStream, SCStreamConfiguration, SCStreamDelegateTrait,
    SCStreamOutputTrait, SCStreamOutputType,
};
use screencapturekit::screenshot_manager::SCScreenshotManager;
use screencapturekit::shareable_content::SCShareableContentInfo;

use crate::capture::ScreenCapture;
use crate::error::ScreenError;
use crate::frame::{PixelFormat, RawFrame};
use crate::scale::{even, target_dimensions};
use crate::sources::{
    fit_within, ShareSource, ShareSourceId, THUMBNAIL_MAX_HEIGHT, THUMBNAIL_MAX_WIDTH,
};

/// Windows smaller than this (in points, either side) are not offered: they are
/// palettes, status items and other slivers nobody means to share.
const MIN_WINDOW_SIDE: f64 = 64.0;

fn sck(e: SCError) -> ScreenError {
    ScreenError::Capture(e.to_string())
}

/// The displays, main display first (the one at the global origin), then the rest in
/// ScreenCaptureKit's order.
fn ordered_displays(content: &SCShareableContent) -> Vec<SCDisplay> {
    let mut displays = content.displays();
    let main = displays
        .iter()
        .position(|d| {
            let o = d.frame().origin;
            o.x.abs() < 0.5 && o.y.abs() < 0.5
        })
        .unwrap_or(0);
    if main != 0 && main < displays.len() {
        let d = displays.remove(main);
        displays.insert(0, d);
    }
    displays
}

/// Enumerate the pickable capture sources: every display ("Entire screen" when there is
/// one, "Screen 1".."Screen N" otherwise), then each normal on-screen window of another
/// app. Returns [`ScreenError::Capture`] if ScreenCaptureKit refuses (e.g. screen-recording
/// permission not yet granted).
pub fn list_sources() -> Result<Vec<ShareSource>, ScreenError> {
    let content = SCShareableContent::get().map_err(sck)?;
    let displays = ordered_displays(&content);
    let single = displays.len() == 1;
    let mut sources: Vec<ShareSource> = displays
        .iter()
        .enumerate()
        .map(|(i, d)| ShareSource {
            id: ShareSourceId::Display(u64::from(d.display_id())),
            title: if single {
                "Entire screen".to_string()
            } else {
                format!("Screen {}", i + 1)
            },
            app: String::new(),
        })
        .collect();
    let own_pid = std::process::id();
    for window in content.windows() {
        // Only normal, on-screen, titled windows (layer 0 skips menubar/dock/overlays).
        if !window.is_on_screen() || window.window_layer() != 0 {
            continue;
        }
        let frame = window.frame();
        if frame.size.width < MIN_WINDOW_SIDE || frame.size.height < MIN_WINDOW_SIDE {
            continue;
        }
        let title = window.title().unwrap_or_default();
        if title.trim().is_empty() {
            continue;
        }
        let owner = window.owning_application();
        // Never offer our own windows (sharing the call into itself is a hall of mirrors).
        if owner
            .as_ref()
            .is_some_and(|a| u32::try_from(a.process_id()).ok() == Some(own_pid))
        {
            continue;
        }
        sources.push(ShareSource {
            id: ShareSourceId::Window(u64::from(window.window_id())),
            title,
            app: owner.map(|a| a.application_name()).unwrap_or_default(),
        });
    }
    Ok(sources)
}

/// The content filter for `source`, plus its NATIVE pixel size (points times the backing
/// scale where macOS 14 can tell us, else the point size).
fn filter_for(
    content: &SCShareableContent,
    source: ShareSourceId,
) -> Result<(SCContentFilter, (u32, u32)), ScreenError> {
    let (filter, fallback) = match source {
        ShareSourceId::EntireScreen | ShareSourceId::Display(_) => {
            let displays = ordered_displays(content);
            let display = match source {
                ShareSourceId::Display(id) => displays
                    .iter()
                    .find(|d| u64::from(d.display_id()) == id)
                    .ok_or_else(|| ScreenError::Capture("the chosen screen is gone".into()))?,
                _ => displays
                    .first()
                    .ok_or_else(|| ScreenError::Capture("no display available".into()))?,
            };
            let filter = SCContentFilter::create()
                .with_display(display)
                .with_excluding_windows(&[])
                .build();
            (filter, (display.width(), display.height()))
        }
        ShareSourceId::Window(id) => {
            let windows = content.windows();
            let window = windows
                .iter()
                .find(|w| u64::from(w.window_id()) == id)
                .ok_or_else(|| ScreenError::Capture("the chosen window is gone".into()))?;
            let frame = window.frame();
            let filter = SCContentFilter::create().with_window(window).build();
            (filter, (frame.size.width as u32, frame.size.height as u32))
        }
    };
    let native = SCShareableContentInfo::for_filter(&filter)
        .map(|info| info.pixel_size())
        .filter(|(w, h)| *w > 0 && *h > 0)
        .unwrap_or(fallback);
    Ok((filter, native))
}

/// A small BGRA still of `source` for the picker (macOS 14+; older systems get an error
/// and the picker shows a placeholder). Blocking.
pub fn thumbnail(source: ShareSourceId) -> Result<RawFrame, ScreenError> {
    let content = SCShareableContent::get().map_err(sck)?;
    let (filter, (w, h)) = filter_for(&content, source)?;
    let (tw, th) = fit_within(w, h, THUMBNAIL_MAX_WIDTH, THUMBNAIL_MAX_HEIGHT);
    let config = SCStreamConfiguration::new()
        .with_width(tw)
        .with_height(th)
        .with_pixel_format(SckPixelFormat::BGRA)
        .with_shows_cursor(false);
    let sample = SCScreenshotManager::capture_sample_buffer(&filter, &config).map_err(sck)?;
    copy_bgra(&sample).ok_or_else(|| ScreenError::Capture("empty screenshot".into()))
}

/// Copy the BGRA pixels of a captured sample into a tight [`RawFrame`] (dropping row
/// padding, trimming to even dimensions). `None` for a sample without a complete frame.
fn copy_bgra(sample: &CMSampleBuffer) -> Option<RawFrame> {
    let pixels = sample.image_buffer()?;
    let guard = pixels.lock_read_only().ok()?;
    let bw = even(guard.width() as u32) as usize;
    let bh = even(guard.height() as u32) as usize;
    let stride = guard.bytes_per_row();
    let src = guard.as_slice();
    let row_bytes = bw * 4;
    if bw == 0 || bh == 0 || stride < row_bytes {
        return None;
    }
    let mut data = Vec::with_capacity(bw * bh * 4);
    for y in 0..bh {
        let start = y * stride;
        data.extend_from_slice(src.get(start..start + row_bytes)?);
    }
    RawFrame::new(bw as u32, bh as u32, PixelFormat::Bgra, data).ok()
}

/// Real macOS capture of a display or one window. Holds the live `SCStream` (stopped on
/// drop) and a latest-frame slot the output handler writes and [`Self::next_frame`] drains.
pub struct MacScreenCapture {
    width: u32,
    height: u32,
    latest: Arc<Mutex<Option<RawFrame>>>,
    /// Raised by the stream delegate when ScreenCaptureKit stops the stream on its own
    /// (the shared window closed, its display unplugged).
    ended: Arc<AtomicBool>,
    stream: SCStream,
}

impl MacScreenCapture {
    /// Start capturing `source` (a display, the main display, or one window) as BGRA at
    /// `fps`, downscaled (GPU-side, by ScreenCaptureKit) so its HEIGHT is at most
    /// `max_height` while preserving aspect; both output dimensions are forced even (H.264
    /// 4:2:0). A window that is later resized is scaled to fit the fixed output size.
    /// Returns [`ScreenError::Capture`] if the source is gone or ScreenCaptureKit refuses
    /// (e.g. screen-recording permission not yet granted).
    pub fn new(source: ShareSourceId, max_height: u32, fps: u32) -> Result<Self, ScreenError> {
        let content = SCShareableContent::get().map_err(sck)?;
        let (filter, (native_w, native_h)) = filter_for(&content, source)?;
        let (width, height) = target_dimensions(native_w, native_h, max_height);
        // SCK scales the source into width x height (BGRA) on the GPU.
        let config = SCStreamConfiguration::new()
            .with_width(width)
            .with_height(height)
            .with_pixel_format(SckPixelFormat::BGRA)
            .with_fps(fps.max(1))
            .with_shows_cursor(true);

        let latest = Arc::new(Mutex::new(None));
        let ended = Arc::new(AtomicBool::new(false));
        let mut stream = SCStream::new_with_delegate(
            &filter,
            &config,
            EndWatcher {
                ended: Arc::clone(&ended),
            },
        );
        stream.add_output_handler(
            FrameSink {
                width,
                height,
                latest: Arc::clone(&latest),
                frames: std::sync::atomic::AtomicU64::new(0),
            },
            SCStreamOutputType::Screen,
        );
        stream.start_capture().map_err(sck)?;
        tracing::info!(?source, width, height, fps, "screen capture started");
        Ok(Self {
            width,
            height,
            latest,
            ended,
            stream,
        })
    }
}

/// Flags the end of a stream ScreenCaptureKit stopped by itself.
struct EndWatcher {
    ended: Arc<AtomicBool>,
}

impl SCStreamDelegateTrait for EndWatcher {
    fn did_stop_with_error(&self, error: SCError) {
        tracing::info!(%error, "screen capture stream stopped");
        self.ended.store(true, Ordering::Relaxed);
    }

    fn stream_did_stop(&self, error: Option<String>) {
        tracing::info!(?error, "screen capture stream stopped");
        self.ended.store(true, Ordering::Relaxed);
    }
}

impl ScreenCapture for MacScreenCapture {
    fn next_frame(&mut self) -> Option<RawFrame> {
        // Take the most recent frame (latest-wins); None if none arrived since last poll.
        self.latest.lock().ok().and_then(|mut slot| slot.take())
    }

    fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn ended(&self) -> bool {
        self.ended.load(Ordering::Relaxed)
    }
}

impl Drop for MacScreenCapture {
    fn drop(&mut self) {
        // Best-effort stop; ignore the result (we are tearing down).
        let _ = self.stream.stop_capture();
    }
}

/// The ScreenCaptureKit output handler: copies each delivered BGRA frame into the shared
/// latest slot. `Send + Sync` as the trait requires (dispatch queues call it off-thread).
struct FrameSink {
    /// The configured target size (what we asked SCK for). With `scales_to_fit`, the
    /// delivered buffer matches it; we still read the buffer's ACTUAL size defensively.
    width: u32,
    height: u32,
    latest: Arc<Mutex<Option<RawFrame>>>,
    /// Frames delivered so far — drives a throttled diagnostic log so a "no frames" /
    /// size-mismatch bug is visible (the live capture path has no CI coverage).
    frames: std::sync::atomic::AtomicU64,
}

impl SCStreamOutputTrait for FrameSink {
    fn did_output_sample_buffer(&self, sample: CMSampleBuffer, of_type: SCStreamOutputType) {
        if of_type != SCStreamOutputType::Screen {
            return;
        }
        // Only complete frames carry a pixel buffer; status/idle frames don't. The copy uses
        // the buffer's ACTUAL dimensions (not the requested config), so a delivered size that
        // differs never makes the row copy silently bail.
        let Some(frame) = copy_bgra(&sample) else {
            return;
        };
        let count = self.frames.fetch_add(1, Ordering::Relaxed);
        if count == 0 || count.is_multiple_of(120) {
            tracing::info!(
                frame = count,
                buffer = format!("{}x{}", frame.width, frame.height),
                config = format!("{}x{}", self.width, self.height),
                "screen capture delivered a frame"
            );
        }
        if let Ok(mut slot) = self.latest.lock() {
            *slot = Some(frame);
        }
    }
}
