//! The REAL Windows screen capture backend (Windows.Graphics.Capture / WGC), the impure
//! half of the screen plane on Windows. Windows-only; MANUAL-tested (CI has no display).
//!
//! WGC delivers each captured frame as a GPU `IDirect3DSurface` (a D3D11 BGRA texture). This
//! backend, on a DEDICATED capture thread that owns the WinRT apartment + message pump:
//! creates a D3D11 device, wraps it as an `IDirect3DDevice`, builds a
//! `GraphicsCaptureItem` for the PRIMARY monitor, opens a `Direct3D11CaptureFramePool` +
//! `GraphicsCaptureSession`, and on each `FrameArrived` copies the GPU surface into a
//! CPU-readable STAGING texture, `Map`s it, copies each row (dropping the row pitch padding)
//! into a tight BGRA buffer, downscales to the target dimensions if the monitor is taller
//! than `max_height`, and lands the result latest-wins in a shared slot. The runner-facing
//! [`WinScreenCapture`] holds only `Send` things (the `Arc<Mutex<…>>` slot, an `AtomicBool`
//! stop flag, the join handle, the fixed target dims) and signals stop + joins on `Drop`.
//! [`ScreenCapture::next_frame`] drains the slot non-blocking; it NEVER touches WGC.
//!
//! There is no Windows screen-capture PERMISSION prompt (unlike macOS TCC), so there is no
//! gate to wait on — frames begin flowing as soon as the session starts.
//!
//! `unsafe` is needed for the D3D11 copy/Map FFI and the WinRT↔D3D11 interop; it is confined
//! to this module (scoped `#[allow(unsafe_code)]`) and every block is audited inline. No
//! `windows`/`openh264`/`screencapturekit` type escapes the public surface — every error is
//! flattened to [`ScreenError::Capture`].
//!
//! # Downscale quality (the flicker fix)
//! Unlike the macOS backend — which downscales GPU-side inside ScreenCaptureKit and never
//! resamples on the CPU — Windows captures at the monitor's NATIVE size and we shrink to the
//! cap on the CPU. The first cut point-sampled (nearest-neighbour); on a high-DPI / >cap
//! monitor that SHIMMERED frame-to-frame (sub-pixel motion of text/window edges flips which
//! single source pixel each output pixel grabs), which the remote macOS viewer rendered as
//! flicker. [`downscale_bgra`] now BOX/AREA-AVERAGES (each output pixel is the mean of the
//! source rectangle it covers), which is stable under that motion and anti-aliases fine
//! lines — still one CPU pass with integer accumulators.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use windows::core::Interface;
use windows::Foundation::TypedEventHandler;
use windows::Graphics::Capture::{
    Direct3D11CaptureFramePool, GraphicsCaptureItem, GraphicsCaptureSession,
};
use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
use windows::Graphics::DirectX::DirectXPixelFormat;
use windows::Graphics::SizeInt32;
use windows::Win32::Foundation::{HMODULE, POINT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Dxgi::IDXGIDevice;
use windows::Win32::Graphics::Gdi::{MonitorFromPoint, HMONITOR, MONITOR_DEFAULTTOPRIMARY};
use windows::Win32::System::WinRT::Direct3D11::{
    CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
};
use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;

use crate::capture::ScreenCapture;
use crate::error::ScreenError;
use crate::frame::{PixelFormat, RawFrame};
use crate::scale::{even, target_dimensions};
use crate::sources::{ShareSource, ShareSourceId};

/// Enumerate the pickable capture sources. On Windows, v1 only supports the ENTIRE primary
/// display (per-window/monitor selection is deferred — DEFERRED.md #81), so this is always
/// a single `Entire Screen` entry. Never fails.
pub fn list_sources() -> Result<Vec<ShareSource>, ScreenError> {
    Ok(vec![ShareSource {
        id: ShareSourceId::EntireScreen,
        label: "Entire Screen".to_string(),
    }])
}

/// Real Windows screen capture of the primary display via WGC. The capture pipeline lives on
/// a dedicated thread (owns the WinRT apartment + message pump); this struct is the
/// `Send` handle the runner holds.
pub struct WinScreenCapture {
    width: u32,
    height: u32,
    latest: Arc<Mutex<Option<RawFrame>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl WinScreenCapture {
    /// Start capturing the primary display as BGRA at `fps`, downscaled (CPU-side, after the
    /// GPU copy) so its HEIGHT is at most `max_height` while preserving aspect; both output
    /// dimensions are forced even (H.264 4:2:0). Capping the resolution keeps an inter-frame
    /// fragment under the carrier cap and the encode cheap.
    ///
    /// `source` is accepted for API parity with the macOS backend; v1 always captures the
    /// ENTIRE primary screen — a `ShareSourceId::Window(_)` falls back to it (per-window
    /// capture is deferred, DEFERRED.md #81).
    ///
    /// Returns [`ScreenError::Capture`] if WGC is unsupported (e.g. a too-old Windows) or the
    /// device/session could not be built.
    pub fn new(source: ShareSourceId, max_height: u32, fps: u32) -> Result<Self, ScreenError> {
        if !matches!(source, ShareSourceId::EntireScreen) {
            tracing::info!(
                ?source,
                "windows screen capture: per-window capture is unsupported; capturing entire screen"
            );
        }
        // Resolve the primary monitor up front so we can size the encoder before the capture
        // thread starts. SAFETY: `MonitorFromPoint` is a pure GDI query over a by-value POINT;
        // with MONITOR_DEFAULTTOPRIMARY it always returns the primary monitor handle and never
        // touches caller memory.
        let monitor = unsafe { MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY) };
        if monitor.is_invalid() {
            return Err(ScreenError::Capture("no primary monitor".into()));
        }

        // The monitor's pixel size, used only to choose the (aspect-preserved, capped, even)
        // target dimensions. The capture thread reads the frame's ACTUAL size defensively, so
        // a small mismatch here never breaks the row copy.
        let (mon_w, mon_h) = monitor_size(monitor);
        let (width, height) = target_dimensions(mon_w, mon_h, max_height);

        let latest: Arc<Mutex<Option<RawFrame>>> = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));

        // A oneshot for the worker to report whether WGC came up, so `new` can fail
        // synchronously (the caller falls back to a null capture on `Err`).
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();

        let latest_w = Arc::clone(&latest);
        let stop_w = Arc::clone(&stop);
        let fps = fps.max(1);
        // `HMONITOR` wraps a raw `*mut c_void`, which is not `Send`, so we carry its address
        // across the thread boundary as an `isize` and rebuild the handle inside the worker (a
        // monitor handle is a stable process-wide value, safe to pass by value).
        let monitor_raw = monitor.0 as isize;
        let worker = std::thread::Builder::new()
            .name("harmony-screen-wgc".to_string())
            .spawn(move || {
                let monitor = HMONITOR(monitor_raw as *mut core::ffi::c_void);
                run_capture_thread(monitor, width, height, fps, latest_w, stop_w, ready_tx);
            })
            .map_err(|e| ScreenError::Capture(format!("spawn capture thread: {e}")))?;

        // Wait for the worker's startup result. If the worker panicked before reporting, the
        // sender drops and `recv` errors — treat that as a capture failure.
        match ready_rx.recv() {
            Ok(Ok(())) => {
                tracing::info!(width, height, fps, "windows screen capture started");
                Ok(Self {
                    width,
                    height,
                    latest,
                    stop,
                    worker: Some(worker),
                })
            }
            Ok(Err(e)) => {
                stop.store(true, Ordering::SeqCst);
                let _ = worker.join();
                Err(ScreenError::Capture(e))
            }
            Err(_) => {
                stop.store(true, Ordering::SeqCst);
                let _ = worker.join();
                Err(ScreenError::Capture(
                    "capture thread exited before reporting readiness".into(),
                ))
            }
        }
    }
}

impl ScreenCapture for WinScreenCapture {
    fn next_frame(&mut self) -> Option<RawFrame> {
        // Latest-wins; None if nothing arrived since the last poll. Never blocks on WGC.
        self.latest.lock().ok().and_then(|mut slot| slot.take())
    }

    fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }
}

impl Drop for WinScreenCapture {
    fn drop(&mut self) {
        // Signal stop and join the capture thread, which closes the WGC session + pool.
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// The primary monitor's pixel size, read off its `MONITORINFO`. Falls back to 0x0 (which
/// makes [`target_dimensions`] use its 1280x720 default) if the query fails.
fn monitor_size(monitor: HMONITOR) -> (u32, u32) {
    use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, MONITORINFO};
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `info.cbSize` is set to the struct size as the API requires; `GetMonitorInfoW`
    // writes only within the provided `MONITORINFO` and returns FALSE on failure (handled).
    let ok = unsafe { GetMonitorInfoW(monitor, &mut info).as_bool() };
    if !ok {
        return (0, 0);
    }
    let rc = info.rcMonitor;
    let w = (rc.right - rc.left).max(0) as u32;
    let h = (rc.bottom - rc.top).max(0) as u32;
    (w, h)
}

/// The capture thread body: builds the D3D11 device + WGC session, runs a message pump, and
/// writes the latest frame into `latest` until `stop` is set. Reports its startup result via
/// `ready_tx` exactly once.
fn run_capture_thread(
    monitor: HMONITOR,
    width: u32,
    height: u32,
    fps: u32,
    latest: Arc<Mutex<Option<RawFrame>>>,
    stop: Arc<AtomicBool>,
    ready_tx: std::sync::mpsc::Sender<Result<(), String>>,
) {
    let session = match CaptureSession::start(monitor, width, height, fps, latest) {
        Ok(s) => s,
        Err(e) => {
            let _ = ready_tx.send(Err(e.to_string()));
            return;
        }
    };
    let _ = ready_tx.send(Ok(()));

    // Pump the apartment's message queue so WinRT can deliver `FrameArrived` callbacks. WGC
    // raises its events on this thread's queue, so without a pump no frames arrive. Poll the
    // stop flag between drains and sleep briefly to avoid a busy loop.
    pump_until_stopped(&stop);

    // Explicit teardown before the thread ends (also runs on the `CaptureSession` Drop, but
    // being explicit keeps the lifetime obvious). The session closes the pool + session.
    drop(session);
}

/// Drain pending window messages, then sleep ~10 ms, until `stop` is set. Pure message-pump
/// plumbing; isolated so the unsafe `PeekMessage`/`DispatchMessage` calls are auditable.
fn pump_until_stopped(stop: &AtomicBool) {
    use windows::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
    };
    while !stop.load(Ordering::SeqCst) {
        let mut msg = MSG::default();
        // SAFETY: `PeekMessageW`/`TranslateMessage`/`DispatchMessageW` operate on a stack `MSG`
        // we own; passing a null HWND + 0/0 filters drains this thread's whole queue. Each call
        // only reads/writes `msg`. PM_REMOVE pops the message; the loop exits when none remain.
        unsafe {
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Owns the live WGC session + frame pool + D3D11 device for one share, plus the `FrameArrived`
/// handler. Dropping it closes the session and pool. Not `Send`/`Sync` (WGC objects are
/// apartment-bound) — it lives entirely on the capture thread.
struct CaptureSession {
    session: GraphicsCaptureSession,
    frame_pool: Direct3D11CaptureFramePool,
    // Held to keep the device alive for the session's lifetime; the handler holds its own
    // clones of the device/context it needs.
    _device: ID3D11Device,
    _d3d_device: IDirect3DDevice,
}

impl CaptureSession {
    /// Build and start a WGC capture of `monitor`, delivering BGRA frames to `latest`
    /// downscaled to `width`x`height`. Returns a flattened [`ScreenError::Capture`] on any
    /// WGC/D3D11 failure.
    fn start(
        monitor: HMONITOR,
        width: u32,
        height: u32,
        fps: u32,
        latest: Arc<Mutex<Option<RawFrame>>>,
    ) -> Result<Self, ScreenError> {
        let (device, context) = create_d3d11_device()?;
        let d3d_device = wrap_as_winrt_device(&device)?;

        // The capture item for the primary monitor, via the WinRT activation-factory interop.
        let interop: IGraphicsCaptureItemInterop =
            windows::core::factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()
                .map_err(|e| ScreenError::Capture(format!("capture interop: {e}")))?;
        // SAFETY: `CreateForMonitor` is a WinRT interop call that takes our valid `HMONITOR`
        // and an out-param IID; the generic `T` (`GraphicsCaptureItem`) supplies the IID and
        // the returned interface is reference-counted by `windows-core`. The HMONITOR was
        // validated by the caller.
        let item: GraphicsCaptureItem = unsafe { interop.CreateForMonitor(monitor) }
            .map_err(|e| ScreenError::Capture(format!("capture item for monitor: {e}")))?;

        // Capture at the monitor's full size; we downscale on the CPU after the copy. WGC
        // needs the pool sized to the SOURCE, not the target.
        let item_size: SizeInt32 = item
            .Size()
            .map_err(|e| ScreenError::Capture(format!("item size: {e}")))?;

        // A free-threaded frame pool: callbacks may land on a pool worker thread, which is fine
        // because the handler only touches the `Arc<Mutex<…>>` slot and its own D3D clones.
        let frame_pool = Direct3D11CaptureFramePool::CreateFreeThreaded(
            &d3d_device,
            DirectXPixelFormat::B8G8R8A8UIntNormalized,
            2,
            item_size,
        )
        .map_err(|e| ScreenError::Capture(format!("frame pool: {e}")))?;

        let session = frame_pool
            .CreateCaptureSession(&item)
            .map_err(|e| ScreenError::Capture(format!("capture session: {e}")))?;

        // Hide the yellow capture border where the SDK supports it (Windows 11). Best-effort:
        // older builds lack the property and return an error we ignore.
        if let Err(e) = session.SetIsBorderRequired(false) {
            tracing::debug!(error = %e, "could not disable WGC capture border (older Windows)");
        }

        // The frame handler: copies each surface into a staging texture, downscales, and lands
        // the BGRA frame in `latest`. It owns clones of the device/context + the pool (to
        // recreate buffers / pull frames) so it is self-contained.
        let handler_state = Arc::new(FrameHandler {
            context,
            target_w: width,
            target_h: height,
            latest,
            frames: std::sync::atomic::AtomicU64::new(0),
        });
        let pool_for_cb = frame_pool.clone();
        let handler = TypedEventHandler::<Direct3D11CaptureFramePool, _>::new(
            move |_pool: windows::core::Ref<'_, Direct3D11CaptureFramePool>, _| {
                // Drain every available frame, keeping only the newest (latest-wins). The pool
                // returns an error once it is empty, which ends the loop.
                while let Ok(frame) = pool_for_cb.TryGetNextFrame() {
                    handler_state.on_frame(&frame);
                }
                Ok(())
            },
        );
        frame_pool
            .FrameArrived(&handler)
            .map_err(|e| ScreenError::Capture(format!("frame arrived hook: {e}")))?;

        session
            .StartCapture()
            .map_err(|e| ScreenError::Capture(format!("start capture: {e}")))?;

        let _ = fps; // WGC delivers at the display's native cadence; the runner paces to fps.

        Ok(Self {
            session,
            frame_pool,
            _device: device,
            _d3d_device: d3d_device,
        })
    }
}

impl Drop for CaptureSession {
    fn drop(&mut self) {
        // Best-effort close (we are tearing down); ignore errors.
        let _ = self.session.Close();
        let _ = self.frame_pool.Close();
    }
}

/// State the `FrameArrived` handler owns: the D3D11 context (for the GPU→staging copy + Map),
/// the target dimensions, and the shared latest-frame slot.
struct FrameHandler {
    context: ID3D11DeviceContext,
    target_w: u32,
    target_h: u32,
    latest: Arc<Mutex<Option<RawFrame>>>,
    frames: std::sync::atomic::AtomicU64,
}

impl FrameHandler {
    /// Process one captured WGC frame: copy the GPU surface into a CPU-readable staging
    /// texture, Map it, build a tight BGRA buffer (dropping row pitch), downscale to the
    /// target dims if needed, and store it latest-wins. Errors are logged + skipped — a single
    /// bad frame must not kill the session.
    fn on_frame(&self, frame: &windows::Graphics::Capture::Direct3D11CaptureFrame) {
        if let Err(e) = self.try_on_frame(frame) {
            let count = self.frames.load(Ordering::Relaxed);
            if count == 0 {
                tracing::warn!(error = %e, "windows screen frame copy failed");
            }
        }
    }

    fn try_on_frame(
        &self,
        frame: &windows::Graphics::Capture::Direct3D11CaptureFrame,
    ) -> Result<(), ScreenError> {
        let surface = frame
            .Surface()
            .map_err(|e| ScreenError::Capture(format!("frame surface: {e}")))?;
        // Reach the underlying D3D11 texture behind the WinRT surface.
        let access: IDirect3DDxgiInterfaceAccess = surface
            .cast()
            .map_err(|e| ScreenError::Capture(format!("surface interop: {e}")))?;
        // SAFETY: `GetInterface` returns the wrapped D3D11 texture for the IID we request
        // (`ID3D11Texture2D`); the surface keeps it alive and `windows-core` ref-counts the
        // returned interface. We immediately bind it to an owned smart pointer.
        let src_tex: ID3D11Texture2D = unsafe { access.GetInterface() }
            .map_err(|e| ScreenError::Capture(format!("texture from surface: {e}")))?;

        // The source description (size + format). SAFETY: `GetDesc` only writes the provided
        // `D3D11_TEXTURE2D_DESC` out-param; we read it after.
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { src_tex.GetDesc(&mut desc) };
        let src_w = desc.Width;
        let src_h = desc.Height;
        if src_w == 0 || src_h == 0 {
            return Ok(());
        }

        // A CPU-readable staging texture matching the source, the only way to read GPU pixels.
        let staging = self.create_staging(&src_tex, &desc)?;

        // Get the device's immediate context's device to issue the copy on `self.context`.
        // SAFETY: `CopyResource` copies the whole `src_tex` into `staging` (same size/format,
        // enforced by the matching desc); both are valid owned textures on this device.
        unsafe { self.context.CopyResource(&staging, &src_tex) };

        // Map the staging texture for CPU read. SAFETY: `Map` with subresource 0 +
        // D3D11_MAP_READ returns a row-pitched pointer to `staging`'s pixels; we pass a valid
        // out `D3D11_MAPPED_SUBRESOURCE` and `Unmap` it before returning. The pointer is only
        // dereferenced within the mapped region bounds computed from `RowPitch`/`src_h`.
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        unsafe {
            self.context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
        }
        .map_err(|e| ScreenError::Capture(format!("map staging: {e}")))?;

        let result = self.copy_and_scale(&mapped, src_w, src_h);

        // SAFETY: pairs with the successful `Map` above on the same subresource; releases the
        // CPU mapping. Always called even if `copy_and_scale` failed.
        unsafe { self.context.Unmap(&staging, 0) };

        let frame = result?;
        if let Ok(mut slot) = self.latest.lock() {
            *slot = Some(frame);
        }
        self.frames.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Create a CPU-read STAGING texture matching `desc`'s size/format (no bind flags, no mips).
    fn create_staging(
        &self,
        _src: &ID3D11Texture2D,
        desc: &D3D11_TEXTURE2D_DESC,
    ) -> Result<ID3D11Texture2D, ScreenError> {
        // Get the device from the context to call CreateTexture2D.
        // SAFETY: `GetDevice` returns the context's owning `ID3D11Device` (ref-counted by
        // `windows-core`); the context always has a device.
        let device = unsafe { self.context.GetDevice() }
            .map_err(|e| ScreenError::Capture(format!("context device: {e}")))?;

        let staging_desc = D3D11_TEXTURE2D_DESC {
            Width: desc.Width,
            Height: desc.Height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut staging: Option<ID3D11Texture2D> = None;
        // SAFETY: `CreateTexture2D` reads our staging desc and writes the new texture to the
        // out-param; on failure it returns an error we map. No initial data (None).
        unsafe { device.CreateTexture2D(&staging_desc, None, Some(&mut staging)) }
            .map_err(|e| ScreenError::Capture(format!("create staging texture: {e}")))?;
        staging.ok_or_else(|| ScreenError::Capture("staging texture not created".into()))
    }

    /// Build a tight BGRA [`RawFrame`] from the mapped staging texture: copy each row dropping
    /// the row pitch, then downscale to the target dims if the source is larger.
    fn copy_and_scale(
        &self,
        mapped: &D3D11_MAPPED_SUBRESOURCE,
        src_w: u32,
        src_h: u32,
    ) -> Result<RawFrame, ScreenError> {
        let stride = mapped.RowPitch as usize;
        // The TIGHT row is the source TEXTURE width (`src_w`), NOT the target — the mapped
        // staging texture is the full-size source, and `stride` (`RowPitch`) is its padded
        // per-row byte count. Using anything but the texture's own width here would shear the
        // image (the documented stride hazard). `tight_bgra_from_mapped` enforces
        // `stride >= src_w*4` and reads exactly `src_w*4` bytes per row, dropping the padding.
        let tight = tight_bgra_from_mapped(mapped.pData as *const u8, stride, src_w, src_h)?;

        // Downscale to the (even) target dims if the source is larger; otherwise even-crop the
        // tight copy as-is (matching the macOS path).
        let (out_w, out_h, out) = if src_w > self.target_w || src_h > self.target_h {
            let dw = self.target_w;
            let dh = self.target_h;
            let scaled = downscale_bgra(&tight, src_w, src_h, dw, dh);
            (dw, dh, scaled)
        } else {
            let ew = even(src_w);
            let eh = even(src_h);
            if ew == src_w && eh == src_h {
                (src_w, src_h, tight)
            } else {
                // Trim the odd last column/row so the buffer is even (rare; monitors are even).
                let cropped = crop_bgra(&tight, src_w, ew, eh);
                (ew, eh, cropped)
            }
        };
        RawFrame::new(out_w, out_h, PixelFormat::Bgra, out)
    }
}

/// Copy a row-pitched (strided) mapped BGRA region into a TIGHT `src_w*src_h*4` buffer,
/// dropping each row's `stride - src_w*4` padding bytes. Pulled out of [`FrameHandler`] so the
/// stride arithmetic (the documented tearing hazard) is unit-testable on a synthetic strided
/// buffer with NO D3D11. `stride` is the mapped `RowPitch` in bytes; it MUST be `>= src_w*4`.
///
/// # Safety
/// `data` must point to at least `stride * src_h` readable bytes (the D3D11 staging mapping
/// guarantees this for `RowPitch`/`Height`). The caller passes `mapped.pData`/`RowPitch` and
/// the texture's own `src_w`/`src_h`.
fn tight_bgra_from_mapped(
    data: *const u8,
    stride: usize,
    src_w: u32,
    src_h: u32,
) -> Result<Vec<u8>, ScreenError> {
    let row_bytes = src_w as usize * 4;
    if data.is_null() || stride < row_bytes || src_w == 0 || src_h == 0 {
        return Err(ScreenError::Capture("bad staging map".into()));
    }
    let mut tight = Vec::with_capacity(row_bytes * src_h as usize);
    for y in 0..src_h as usize {
        // SAFETY: `data` spans at least `stride * src_h` bytes (caller contract). `y < src_h`,
        // so `y*stride .. y*stride + row_bytes` is within `stride*src_h` (since
        // `row_bytes <= stride`); we read exactly `row_bytes` per row, dropping the padding.
        let row = unsafe { std::slice::from_raw_parts(data.add(y * stride), row_bytes) };
        tight.extend_from_slice(row);
    }
    Ok(tight)
}

/// Create a hardware D3D11 device + immediate context with BGRA support (required by WGC).
fn create_d3d11_device() -> Result<(ID3D11Device, ID3D11DeviceContext), ScreenError> {
    let mut device: Option<ID3D11Device> = None;
    let mut context: Option<ID3D11DeviceContext> = None;
    // SAFETY: `D3D11CreateDevice` fills the device/context out-params (or returns an error we
    // map). We pass no adapter (None → default), the hardware driver type, no software module
    // (HMODULE::default = null, required for a hardware driver), BGRA support (WGC needs it),
    // and no feature-level override (None). All pointers are valid stack out-params.
    unsafe {
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            HMODULE::default(),
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            None,
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            Some(&mut context),
        )
    }
    .map_err(|e| ScreenError::Capture(format!("create d3d11 device: {e}")))?;
    let device = device.ok_or_else(|| ScreenError::Capture("no d3d11 device".into()))?;
    let context = context.ok_or_else(|| ScreenError::Capture("no d3d11 context".into()))?;
    Ok((device, context))
}

/// Wrap a D3D11 device as a WinRT `IDirect3DDevice` (the type WGC's frame pool consumes),
/// going through its `IDXGIDevice` interface.
fn wrap_as_winrt_device(device: &ID3D11Device) -> Result<IDirect3DDevice, ScreenError> {
    let dxgi: IDXGIDevice = device
        .cast()
        .map_err(|e| ScreenError::Capture(format!("dxgi device: {e}")))?;
    // SAFETY: `CreateDirect3D11DeviceFromDXGIDevice` takes our valid `IDXGIDevice` and returns
    // an `IInspectable` for the WinRT device; we cast it to the typed `IDirect3DDevice`. The
    // returned object is ref-counted by `windows-core`.
    let inspectable = unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi) }
        .map_err(|e| ScreenError::Capture(format!("winrt device: {e}")))?;
    inspectable
        .cast::<IDirect3DDevice>()
        .map_err(|e| ScreenError::Capture(format!("winrt device cast: {e}")))
}

/// Crop a tight BGRA buffer to `dst_w`x`dst_h` (taking the top-left region). Used to drop an
/// odd last column/row so dimensions are even. `dst_w <= src_w`, `dst_h <= src_h`. The source
/// row stride is `src_w*4`; each output row is the first `dst_w*4` bytes of the matching
/// source row. Always returns a tight `dst_w*dst_h*4` buffer (a missing source row — which
/// cannot happen for a well-formed tight buffer — is zero-filled rather than truncating the
/// output, so the frame never ends up short and silently dropped).
fn crop_bgra(src: &[u8], src_w: u32, dst_w: u32, dst_h: u32) -> Vec<u8> {
    let src_stride = src_w as usize * 4;
    let dst_stride = dst_w as usize * 4;
    let mut out = vec![0u8; dst_stride * dst_h as usize];
    for y in 0..dst_h as usize {
        let start = y * src_stride;
        if let (Some(row), Some(dst)) = (
            src.get(start..start + dst_stride),
            out.get_mut(y * dst_stride..y * dst_stride + dst_stride),
        ) {
            dst.copy_from_slice(row);
        }
    }
    out
}

/// Downscale a tight BGRA buffer from `src_w`x`src_h` to `dst_w`x`dst_h` with a BOX /
/// AREA-AVERAGE filter: each destination pixel is the mean of every source pixel its
/// rectangle covers. This replaced the old nearest-neighbour sampler, which point-picked one
/// source pixel per destination pixel and so SHIMMERED frame-to-frame on a high-DPI / >cap
/// monitor (sub-pixel motion of text/edges flips which source pixel is chosen → flicker on the
/// macOS viewer). Averaging the covered area is stable under that motion and anti-aliases fine
/// lines, at a still allocation-light CPU cost (one pass, integer accumulators).
///
/// Correct for NON-INTEGER ratios: the source coverage of destination column `dx` is the
/// half-open span `[dx*src_w/dst_w, (dx+1)*src_w/dst_w)` (and likewise for rows), clamped so
/// every destination pixel averages at least one source pixel (and never past the source
/// edge). We are only ever called to SHRINK; the clamp keeps it total regardless. Both dst
/// dims must be non-zero (the caller's target dims always are). Returns a tight
/// `dst_w*dst_h*4` BGRA buffer.
fn downscale_bgra(src: &[u8], src_w: u32, src_h: u32, dst_w: u32, dst_h: u32) -> Vec<u8> {
    let src_stride = src_w as usize * 4;
    let dst_stride = dst_w as usize * 4;
    let mut out = vec![0u8; dst_stride * dst_h as usize];
    if dst_w == 0 || dst_h == 0 || src_w == 0 || src_h == 0 {
        return out;
    }
    let (sw, sh) = (u64::from(src_w), u64::from(src_h));
    let (dw, dh) = (u64::from(dst_w), u64::from(dst_h));
    for dy in 0..dst_h as usize {
        // The half-open source row span this destination row averages over (>= one row, and
        // never past the source's last row).
        let sy0 = (dy as u64 * sh / dh) as usize;
        let sy1 = (((dy as u64 + 1) * sh / dh) as usize)
            .max(sy0 + 1)
            .min(src_h as usize);
        let dst_row_base = dy * dst_stride;
        for dx in 0..dst_w as usize {
            let sx0 = (dx as u64 * sw / dw) as usize;
            let sx1 = (((dx as u64 + 1) * sw / dw) as usize)
                .max(sx0 + 1)
                .min(src_w as usize);
            // Sum each channel over the source rectangle, then divide by the pixel count.
            let (mut b, mut g, mut r, mut a) = (0u32, 0u32, 0u32, 0u32);
            let mut n = 0u32;
            for sy in sy0..sy1 {
                let row_base = sy * src_stride;
                for sx in sx0..sx1 {
                    let s = row_base + sx * 4;
                    if let Some(px) = src.get(s..s + 4) {
                        b += u32::from(px[0]);
                        g += u32::from(px[1]);
                        r += u32::from(px[2]);
                        a += u32::from(px[3]);
                        n += 1;
                    }
                }
            }
            if n == 0 {
                continue; // out-of-range span (defensive); leaves the zeroed pixel
            }
            let d = dst_row_base + dx * 4;
            if let Some(dst_px) = out.get_mut(d..d + 4) {
                dst_px[0] = (b / n) as u8;
                dst_px[1] = (g / n) as u8;
                dst_px[2] = (r / n) as u8;
                dst_px[3] = (a / n) as u8;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{crop_bgra, downscale_bgra, tight_bgra_from_mapped};

    /// A 4-byte BGRA pixel from a scalar so tests read clearly.
    fn px(v: u8) -> [u8; 4] {
        [v, v, v, 255]
    }

    /// The TEARING regression: a strided (row-padded) mapped buffer must copy out TIGHT,
    /// dropping exactly the padding each row — using the SOURCE width for the tight stride,
    /// not the padded `RowPitch`. A wrong stride here is precisely what shears the image.
    #[test]
    fn tight_copy_drops_row_pitch_padding() {
        // 2x2 BGRA source (8 tight bytes/row) laid out in a buffer with a 12-byte RowPitch
        // (4 bytes of trailing padding per row). The padding carries a sentinel that must
        // NEVER appear in the tight output.
        let src_w = 2u32;
        let src_h = 2u32;
        let row_bytes = src_w as usize * 4; // 8
        let stride = 12usize; // 8 real + 4 padding
        let mut strided = Vec::new();
        // Row 0 pixels 1,2 ; Row 1 pixels 3,4 — each row followed by 0xEE padding.
        for (a, b) in [(1u8, 2u8), (3u8, 4u8)] {
            strided.extend_from_slice(&px(a));
            strided.extend_from_slice(&px(b));
            strided.extend_from_slice(&[0xEE; 4]); // padding
        }
        assert_eq!(strided.len(), stride * src_h as usize);

        let tight =
            tight_bgra_from_mapped(strided.as_ptr(), stride, src_w, src_h).expect("tight copy");
        // Exactly the 4 pixels, tightly packed, with NO padding byte.
        assert_eq!(tight.len(), row_bytes * src_h as usize);
        assert_eq!(&tight[0..4], &px(1));
        assert_eq!(&tight[4..8], &px(2));
        assert_eq!(&tight[8..12], &px(3));
        assert_eq!(&tight[12..16], &px(4));
        assert!(!tight.contains(&0xEE), "padding leaked into the tight copy");
    }

    /// A `stride < src_w*4` (impossible for a real mapping, but a corruption guard) and a null
    /// pointer both fail closed rather than reading out of bounds.
    #[test]
    fn tight_copy_rejects_bad_stride_and_null() {
        // stride too small for the row.
        let buf = [0u8; 16];
        assert!(tight_bgra_from_mapped(buf.as_ptr(), 4, 2, 2).is_err());
        // null pointer.
        assert!(tight_bgra_from_mapped(std::ptr::null(), 8, 2, 2).is_err());
    }

    /// Box-average downscale, exact case: a 4x4 of four solid 2x2 quadrants -> 2x2 must yield
    /// each quadrant's (uniform) value — a clean integer-ratio average with KNOWN outputs.
    #[test]
    fn downscale_4x4_to_2x2_box_averages_quadrants() {
        // Quadrant values: TL=10, TR=20, BL=30, BR=40 (each fills a 2x2 block).
        let (w, h) = (4u32, 4u32);
        let val = |x: u32, y: u32| -> u8 {
            match (x < 2, y < 2) {
                (true, true) => 10,
                (false, true) => 20,
                (true, false) => 30,
                (false, false) => 40,
            }
        };
        let mut src = Vec::new();
        for y in 0..h {
            for x in 0..w {
                src.extend_from_slice(&px(val(x, y)));
            }
        }
        let out = downscale_bgra(&src, w, h, 2, 2);
        assert_eq!(out.len(), 2 * 2 * 4);
        // Each destination pixel covers exactly one uniform 2x2 quadrant -> that value.
        assert_eq!(&out[0..4], &px(10)); // TL
        assert_eq!(&out[4..8], &px(20)); // TR
        assert_eq!(&out[8..12], &px(30)); // BL
        assert_eq!(&out[12..16], &px(40)); // BR
    }

    /// Box-average downscale, true averaging: a 2x2 of {10,20,30,40} -> 1x1 must be the MEAN
    /// (25), not a point pick (nearest would have returned 10). This is the anti-shimmer
    /// property — the output reflects the whole covered area.
    #[test]
    fn downscale_2x2_to_1x1_is_the_mean_not_a_corner() {
        let mut src = Vec::new();
        for v in [10u8, 20, 30, 40] {
            src.extend_from_slice(&px(v));
        }
        let out = downscale_bgra(&src, 2, 2, 1, 1);
        assert_eq!(out.len(), 4);
        // (10+20+30+40)/4 = 25 on B,G,R; alpha is uniformly 255.
        assert_eq!(out, vec![25, 25, 25, 255]);
    }

    /// Non-integer ratio stays total and in-bounds: 3x3 -> 2x2 produces a correctly sized
    /// tight buffer and every pixel is a real average of a clamped source span (no panic, no
    /// out-of-range read). Spot-check the top-left destination pixel (covers src cols/rows
    /// {0} -> a single pixel; the clamp guarantees >= 1).
    #[test]
    fn downscale_3x3_to_2x2_non_integer_ratio_is_total() {
        let (w, h) = (3u32, 3u32);
        // Distinct per-pixel values 1..=9 so an averaging bug is visible.
        let mut src = Vec::new();
        for v in 1u8..=9 {
            src.extend_from_slice(&px(v));
        }
        let out = downscale_bgra(&src, w, h, 2, 2);
        assert_eq!(out.len(), 2 * 2 * 4);
        // dst(0,0): cols [0,1) rows [0,1) -> src(0,0)=1.
        assert_eq!(&out[0..4], &px(1));
        // Alpha preserved everywhere.
        for px4 in out.chunks(4) {
            assert_eq!(px4[3], 255);
        }
    }

    #[test]
    fn crop_drops_odd_edges() {
        // 3x3 -> 2x2 takes the top-left 2x2 region (the stride-drop copy on odd dims).
        let mut src = Vec::new();
        for v in [1u8, 2, 3, 4, 5, 6, 7, 8, 9] {
            src.extend_from_slice(&px(v));
        }
        let out = crop_bgra(&src, 3, 2, 2);
        assert_eq!(out.len(), 2 * 2 * 4);
        // Top-left 2x2 = rows {1,2 / 4,5}
        assert_eq!(&out[0..4], &px(1));
        assert_eq!(&out[4..8], &px(2));
        assert_eq!(&out[8..12], &px(4));
        assert_eq!(&out[12..16], &px(5));
    }

    /// Crop always returns a FULL `dst_w*dst_h*4` buffer (never short) so the frame is never
    /// silently dropped by `RawFrame::new`'s length check on an odd-dimension monitor.
    #[test]
    fn crop_output_is_always_full_length() {
        let mut src = Vec::new();
        for v in 1u8..=9 {
            src.extend_from_slice(&px(v));
        }
        let out = crop_bgra(&src, 3, 2, 2);
        assert_eq!(out.len(), 2 * 2 * 4);
    }
}
