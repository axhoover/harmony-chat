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

use std::sync::{Arc, Mutex};

use screencapturekit::cm::CMSampleBufferExt;
use screencapturekit::prelude::{
    CMSampleBuffer, PixelFormat as SckPixelFormat, SCContentFilter, SCShareableContent, SCStream,
    SCStreamConfiguration, SCStreamOutputTrait, SCStreamOutputType,
};

use crate::capture::ScreenCapture;
use crate::error::ScreenError;
use crate::frame::{PixelFormat, RawFrame};
use crate::sources::{ShareSource, ShareSourceId};

/// Enumerate the pickable capture sources: "Entire Screen" plus each normal on-screen
/// window (labelled "App — Title"). macOS-only. Returns [`ScreenError::Capture`] if
/// ScreenCaptureKit refuses (e.g. screen-recording permission not yet granted).
pub fn list_sources() -> Result<Vec<ShareSource>, ScreenError> {
    let content = SCShareableContent::get().map_err(|e| ScreenError::Capture(e.to_string()))?;
    let mut sources = vec![ShareSource {
        id: ShareSourceId::EntireScreen,
        label: "Entire Screen".to_string(),
    }];
    for window in content.windows() {
        // Only normal, on-screen, titled windows (layer 0 skips menubar/dock/overlays).
        if !window.is_on_screen() || window.window_layer() != 0 {
            continue;
        }
        let title = window.title().unwrap_or_default();
        if title.trim().is_empty() {
            continue;
        }
        let app = window
            .owning_application()
            .map(|a| a.application_name())
            .unwrap_or_default();
        let label = if app.is_empty() {
            title
        } else {
            format!("{app} — {title}")
        };
        sources.push(ShareSource {
            id: ShareSourceId::Window(window.window_id()),
            label,
        });
    }
    Ok(sources)
}

/// Real macOS screen capture of the primary display. Holds the live `SCStream` (stopped on
/// drop) and a latest-frame slot the output handler writes and [`Self::next_frame`] drains.
pub struct MacScreenCapture {
    width: u32,
    height: u32,
    latest: Arc<Mutex<Option<RawFrame>>>,
    stream: SCStream,
}

impl MacScreenCapture {
    /// Start capturing `source` (the entire primary display, or one window) as BGRA at
    /// `fps`, downscaled (GPU-side, by ScreenCaptureKit) so its HEIGHT is at most
    /// `max_height` while preserving aspect; both output dimensions are forced even (H.264
    /// 4:2:0). Capping the resolution keeps an all-intra frame under the carrier's ~1 MB cap
    /// and the inline encode cheap. Returns [`ScreenError::Capture`] if the source is gone
    /// or ScreenCaptureKit refuses (e.g. screen-recording permission not yet granted).
    pub fn new(source: ShareSourceId, max_height: u32, fps: u32) -> Result<Self, ScreenError> {
        let content = SCShareableContent::get().map_err(|e| ScreenError::Capture(e.to_string()))?;
        let (filter, width, height) = match source {
            ShareSourceId::EntireScreen => {
                let displays = content.displays();
                let display = displays
                    .first()
                    .ok_or_else(|| ScreenError::Capture("no display available".into()))?;
                let dims = target_dimensions(display.width(), display.height(), max_height);
                let filter = SCContentFilter::create()
                    .with_display(display)
                    .with_excluding_windows(&[])
                    .build();
                (filter, dims.0, dims.1)
            }
            ShareSourceId::Window(id) => {
                let windows = content.windows();
                let window = windows
                    .iter()
                    .find(|w| w.window_id() == id)
                    .ok_or_else(|| ScreenError::Capture("the chosen window is gone".into()))?;
                let frame = window.frame();
                let dims = target_dimensions(
                    frame.size.width as u32,
                    frame.size.height as u32,
                    max_height,
                );
                let filter = SCContentFilter::create().with_window(window).build();
                (filter, dims.0, dims.1)
            }
        };
        // SCK scales the source into exactly width x height (BGRA) on the GPU.
        // `scales_to_fit` keeps the delivered buffer at the configured size so the handler's
        // copy never has to cope with a surprise size.
        let config = SCStreamConfiguration::new()
            .with_width(width)
            .with_height(height)
            .with_pixel_format(SckPixelFormat::BGRA)
            .with_fps(fps.max(1))
            .with_scales_to_fit(true)
            .with_shows_cursor(true);

        let latest = Arc::new(Mutex::new(None));
        let mut stream = SCStream::new(&filter, &config);
        stream.add_output_handler(
            FrameSink {
                width,
                height,
                latest: Arc::clone(&latest),
                frames: std::sync::atomic::AtomicU64::new(0),
            },
            SCStreamOutputType::Screen,
        );
        stream
            .start_capture()
            .map_err(|e| ScreenError::Capture(e.to_string()))?;
        tracing::info!(?source, width, height, fps, "screen capture started");
        Ok(Self {
            width,
            height,
            latest,
            stream,
        })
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
        // Only complete frames carry a pixel buffer; status/idle frames don't.
        let Some(pixels) = sample.image_buffer() else {
            return;
        };
        let Ok(guard) = pixels.lock_read_only() else {
            tracing::warn!("screen frame: could not lock pixel buffer");
            return;
        };
        // Use the buffer's ACTUAL dimensions (not the requested config) so a delivered size
        // that differs never makes the row copy silently bail (which would yield zero
        // frames). Both are forced even for H.264 4:2:0.
        let bw = even(guard.width() as u32) as usize;
        let bh = even(guard.height() as u32) as usize;
        let stride = guard.bytes_per_row();
        let src = guard.as_slice();
        let row_bytes = bw * 4;
        let count = self
            .frames
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if count == 0 || count.is_multiple_of(120) {
            tracing::info!(
                frame = count,
                buffer = format!("{}x{}", guard.width(), guard.height()),
                config = format!("{}x{}", self.width, self.height),
                stride,
                src_len = src.len(),
                "screen capture delivered a frame"
            );
        }
        if bw == 0 || bh == 0 {
            return;
        }
        // Copy each row, dropping the stride padding => tightly packed BGRA.
        let mut data = Vec::with_capacity(bw * bh * 4);
        for y in 0..bh {
            let start = y * stride;
            match src.get(start..start + row_bytes) {
                Some(row) => data.extend_from_slice(row),
                None => {
                    if count == 0 {
                        tracing::warn!(
                            row = y,
                            need = start + row_bytes,
                            have = src.len(),
                            "screen frame: pixel buffer shorter than expected; dropping"
                        );
                    }
                    return;
                }
            }
        }
        if let Ok(frame) = RawFrame::new(bw as u32, bh as u32, PixelFormat::Bgra, data) {
            if let Ok(mut slot) = self.latest.lock() {
                *slot = Some(frame);
            }
        }
    }
}

/// Round `v` down to the nearest even number, with a floor of 2 (H.264 needs even dims).
fn even(v: u32) -> u32 {
    let v = v.max(2);
    v - (v % 2)
}

/// Compute the capture output dimensions: the display's aspect ratio scaled so its HEIGHT
/// is at most `max_height` (never upscaled), with both results forced even. Falls back to
/// 1280x720 for a degenerate (zero) display size.
fn target_dimensions(display_w: u32, display_h: u32, max_height: u32) -> (u32, u32) {
    if display_w == 0 || display_h == 0 {
        return (1280, 720);
    }
    let h = display_h.min(max_height.max(2));
    let w = (u64::from(display_w) * u64::from(h) / u64::from(display_h)) as u32;
    (even(w), even(h))
}

#[cfg(test)]
mod tests {
    use super::target_dimensions;

    #[test]
    fn target_dimensions_preserve_aspect_cap_and_even() {
        // 16:9 displays scale to 1280x720 at a 720 cap.
        assert_eq!(target_dimensions(2560, 1440, 720), (1280, 720));
        assert_eq!(target_dimensions(1920, 1080, 720), (1280, 720));
        // 16:10 preserves aspect; width stays even.
        let (w, h) = target_dimensions(1920, 1200, 720);
        assert_eq!(h, 720);
        assert_eq!(w, 1152);
        assert_eq!(w % 2, 0);
        // A display shorter than the cap is not upscaled.
        assert_eq!(target_dimensions(1366, 768, 1080), (1366, 768));
        // Degenerate size falls back.
        assert_eq!(target_dimensions(0, 0, 720), (1280, 720));
    }
}
