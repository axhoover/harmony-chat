//! The REAL Windows screen capture backend (Windows.Graphics.Capture / WGC), the impure
//! half of the screen plane on Windows. Windows-only; MANUAL-tested (CI has no display).
//!
//! WGC delivers each captured frame as a GPU `IDirect3DSurface` (a D3D11 BGRA texture). This
//! backend, on a DEDICATED capture thread that owns the WinRT apartment + message pump:
//! creates a D3D11 device, wraps it as an `IDirect3DDevice`, builds a
//! `GraphicsCaptureItem` for the chosen MONITOR or WINDOW, opens a
//! `Direct3D11CaptureFramePool` + `GraphicsCaptureSession`, and on each `FrameArrived` copies
//! the GPU surface into a CPU-readable STAGING texture, `Map`s it, copies each row (dropping
//! the row pitch padding) into a tight BGRA buffer, scales it down (aspect kept) to the share's
//! height cap when it is larger, and lands the result latest-wins in a shared slot. A resized
//! window recreates the pool at its new size and the frames change size with it (the encoder
//! restarts the stream at the new size, so nothing is stretched); a closed window (the item's `Closed` event) marks the capture ended. The
//! runner-facing [`WinScreenCapture`] holds only `Send` things (the `Arc<Mutex<…>>` slot,
//! `AtomicBool` flags, the join handle, the starting target dims) and signals stop + joins on
//! `Drop`.
//! [`ScreenCapture::next_frame`] drains the slot non-blocking; it NEVER touches WGC.
//!
//! There is no Windows screen-capture PERMISSION prompt (unlike macOS TCC), so there is no
//! gate to wait on — frames begin flowing as soon as the session starts.
//!
//! The share picker's list ([`list_sources`]: `EnumDisplayMonitors` + `EnumWindows`, filtered
//! to visible, uncloaked, unowned, titled app windows) and thumbnails ([`thumbnail`]: GDI
//! `PrintWindow` / `BitBlt`) live here too.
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
use windows::core::BOOL;
use windows::Foundation::TypedEventHandler;
use windows::Graphics::Capture::{
    Direct3D11CaptureFramePool, GraphicsCaptureItem, GraphicsCaptureSession,
};
use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
use windows::Graphics::DirectX::DirectXPixelFormat;
use windows::Graphics::SizeInt32;
use windows::Win32::Foundation::{CloseHandle, HMODULE, HWND, LPARAM, POINT, RECT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Dxgi::IDXGIDevice;
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject,
    EnumDisplayMonitors, GetDC, GetDIBits, GetMonitorInfoW, MonitorFromPoint, ReleaseDC,
    SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HDC, HGDIOBJ, HMONITOR,
    MONITORINFO, MONITOR_DEFAULTTOPRIMARY, SRCCOPY,
};
use windows::Win32::Storage::Xps::{PrintWindow, PRINT_WINDOW_FLAGS};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::WinRT::Direct3D11::{
    CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
};
use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindow, GetWindowLongW, GetWindowRect, GetWindowTextLengthW, GetWindowTextW,
    GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, GWL_EXSTYLE, GW_OWNER,
    MONITORINFOF_PRIMARY, PW_RENDERFULLCONTENT, WS_EX_TOOLWINDOW,
};

use crate::capture::ScreenCapture;
use crate::error::ScreenError;
use crate::frame::{PixelFormat, RawFrame};
use crate::scale::{even, target_dimensions};
use crate::sources::{
    fit_within, ShareSource, ShareSourceId, THUMBNAIL_MAX_HEIGHT, THUMBNAIL_MAX_WIDTH,
};

/// Windows smaller than this (in pixels, either side) are not offered: tool palettes,
/// tray flyouts and other slivers nobody means to share.
const MIN_WINDOW_SIDE: i32 = 64;

/// Enumerate the pickable capture sources: every monitor (primary first; "Entire screen"
/// when there is one, "Screen 1".."Screen N" otherwise), then every normal, visible,
/// titled top-level window of another process (labelled with its title and the app's
/// executable name). Never fails: an enumeration error just yields fewer entries.
pub fn list_sources() -> Result<Vec<ShareSource>, ScreenError> {
    let monitors = enumerate_monitors();
    let single = monitors.len() == 1;
    let mut sources: Vec<ShareSource> = monitors
        .iter()
        .enumerate()
        .map(|(i, m)| ShareSource {
            id: ShareSourceId::Display(m.0 as usize as u64),
            title: if single {
                "Entire screen".to_string()
            } else {
                format!("Screen {}", i + 1)
            },
            app: String::new(),
        })
        .collect();
    let own_pid = std::process::id();
    for hwnd in enumerate_windows() {
        if let Some(source) = describe_window(hwnd, own_pid) {
            sources.push(source);
        }
    }
    Ok(sources)
}

/// Every monitor, the primary one first.
fn enumerate_monitors() -> Vec<HMONITOR> {
    unsafe extern "system" fn collect(
        monitor: HMONITOR,
        _hdc: HDC,
        _rect: *mut RECT,
        data: LPARAM,
    ) -> BOOL {
        // SAFETY: `data` is the `&mut Vec<HMONITOR>` passed below, alive for the whole
        // synchronous `EnumDisplayMonitors` call and touched by nothing else meanwhile.
        let out = unsafe { &mut *(data.0 as *mut Vec<HMONITOR>) };
        out.push(monitor);
        BOOL(1)
    }
    let mut monitors: Vec<HMONITOR> = Vec::new();
    // SAFETY: the callback only pushes into `monitors` (see above); no HDC / clip rect.
    let _ = unsafe {
        EnumDisplayMonitors(
            None,
            None,
            Some(collect),
            LPARAM(&mut monitors as *mut Vec<HMONITOR> as isize),
        )
    };
    // Stable sort: primary first, the rest in enumeration order.
    monitors.sort_by_key(|m| !monitor_is_primary(*m));
    monitors
}

/// Every top-level window, in z-order.
fn enumerate_windows() -> Vec<HWND> {
    unsafe extern "system" fn collect(hwnd: HWND, data: LPARAM) -> BOOL {
        // SAFETY: `data` is the `&mut Vec<HWND>` passed below, alive for the whole
        // synchronous `EnumWindows` call and touched by nothing else meanwhile.
        let out = unsafe { &mut *(data.0 as *mut Vec<HWND>) };
        out.push(hwnd);
        BOOL(1)
    }
    let mut windows: Vec<HWND> = Vec::new();
    // SAFETY: the callback only pushes into `windows` (see above).
    let _ = unsafe {
        EnumWindows(
            Some(collect),
            LPARAM(&mut windows as *mut Vec<HWND> as isize),
        )
    };
    windows
}

/// A picker entry for `hwnd`, or `None` if it is not something a person would share:
/// invisible, minimized, cloaked (another virtual desktop / a suspended UWP app), owned
/// (a dialog), a tool window, untitled, tiny, or one of our own windows.
fn describe_window(hwnd: HWND, own_pid: u32) -> Option<ShareSource> {
    // SAFETY (whole block): every call below is a read-only query on a window handle that
    // `EnumWindows` just returned. A window can close at any moment; each query then fails
    // or returns zero, which we treat as "skip", and none of them writes outside the
    // stack buffers we pass with their exact sizes.
    unsafe {
        if !IsWindowVisible(hwnd).as_bool() || IsIconic(hwnd).as_bool() {
            return None;
        }
        if GetWindow(hwnd, GW_OWNER).is_ok_and(|owner| !owner.is_invalid()) {
            return None;
        }
        let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        if ex_style & WS_EX_TOOLWINDOW.0 != 0 {
            return None;
        }
        let mut cloaked: u32 = 0;
        if DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            (&mut cloaked as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
        .is_ok()
            && cloaked != 0
        {
            return None;
        }
        let mut rect = RECT::default();
        if GetWindowRect(hwnd, &mut rect).is_err()
            || rect.right - rect.left < MIN_WINDOW_SIDE
            || rect.bottom - rect.top < MIN_WINDOW_SIDE
        {
            return None;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == own_pid {
            return None;
        }
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return None;
        }
        let mut buf = vec![0u16; len as usize + 1];
        let n = GetWindowTextW(hwnd, &mut buf);
        let title = String::from_utf16_lossy(buf.get(..n.max(0) as usize).unwrap_or_default());
        if title.trim().is_empty() {
            return None;
        }
        Some(ShareSource {
            id: ShareSourceId::Window(hwnd.0 as usize as u64),
            title,
            app: process_name(pid).unwrap_or_default(),
        })
    }
}

/// The executable name (without `.exe`) of process `pid`, if we may query it.
fn process_name(pid: u32) -> Option<String> {
    // SAFETY: `OpenProcess` with the limited query right returns an owned handle (closed
    // below on every path); `QueryFullProcessImageNameW` writes at most `size` UTF-16 units
    // into `buf` and updates `size` to the length written.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok();
        let _ = CloseHandle(process);
        if !ok {
            return None;
        }
        let path = String::from_utf16_lossy(buf.get(..size as usize)?);
        let file = path.rsplit(['\\', '/']).next()?;
        let stem = file
            .strip_suffix(".exe")
            .or_else(|| file.strip_suffix(".EXE"))
            .unwrap_or(file);
        Some(stem.to_string())
    }
}

/// True when `monitor` is the primary display.
fn monitor_is_primary(monitor: HMONITOR) -> bool {
    monitor_info(monitor).is_some_and(|info| info.dwFlags & MONITORINFOF_PRIMARY != 0)
}

fn monitor_info(monitor: HMONITOR) -> Option<MONITORINFO> {
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `info.cbSize` is set to the struct size as the API requires; `GetMonitorInfoW`
    // writes only within the provided `MONITORINFO` and returns FALSE on failure (handled).
    let ok = unsafe { GetMonitorInfoW(monitor, &mut info).as_bool() };
    ok.then_some(info)
}

/// Resolve a picker id to the handle WGC captures. `EntireScreen` is the primary monitor.
/// Fails if the window / monitor has gone away since it was listed.
fn resolve(source: ShareSourceId) -> Result<Target, ScreenError> {
    match source {
        ShareSourceId::EntireScreen => {
            // SAFETY: a pure GDI query over a by-value POINT; with MONITOR_DEFAULTTOPRIMARY
            // it always returns the primary monitor handle and never touches caller memory.
            let monitor =
                unsafe { MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY) };
            if monitor.is_invalid() {
                return Err(ScreenError::Capture("no primary monitor".into()));
            }
            Ok(Target::Monitor(monitor.0 as isize))
        }
        ShareSourceId::Display(id) => enumerate_monitors()
            .into_iter()
            .find(|m| m.0 as usize as u64 == id)
            .map(|m| Target::Monitor(m.0 as isize))
            .ok_or_else(|| ScreenError::Capture("the chosen screen is gone".into())),
        ShareSourceId::Window(id) => {
            let hwnd = HWND(id as usize as *mut core::ffi::c_void);
            // SAFETY: `IsWindow` only validates the handle value; any value is allowed.
            if unsafe { IsWindow(Some(hwnd)).as_bool() } {
                Ok(Target::Window(hwnd.0 as isize))
            } else {
                Err(ScreenError::Capture("the chosen window is gone".into()))
            }
        }
    }
}

/// What a capture thread captures. Window / monitor handles are raw pointers (not `Send`),
/// so they cross the thread boundary as their integer value; both are process-wide values
/// that stay valid while the window / monitor exists.
#[derive(Clone, Copy, Debug)]
enum Target {
    Monitor(isize),
    Window(isize),
}

/// A small BGRA still of `source` for the picker (GDI: `PrintWindow` for a window, a
/// screen `BitBlt` for a monitor), downscaled to the thumbnail box. Blocking but quick.
pub fn thumbnail(source: ShareSourceId) -> Result<RawFrame, ScreenError> {
    let (hwnd, rect) = match resolve(source)? {
        Target::Monitor(m) => {
            let info = monitor_info(HMONITOR(m as *mut core::ffi::c_void))
                .ok_or_else(|| ScreenError::Capture("monitor info".into()))?;
            (None, info.rcMonitor)
        }
        Target::Window(w) => {
            let hwnd = HWND(w as *mut core::ffi::c_void);
            let mut rect = RECT::default();
            // SAFETY: writes only the provided RECT; fails (handled) for a dead window.
            unsafe { GetWindowRect(hwnd, &mut rect) }
                .map_err(|e| ScreenError::Capture(format!("window rect: {e}")))?;
            (Some(hwnd), rect)
        }
    };
    let w = rect.right - rect.left;
    let h = rect.bottom - rect.top;
    if w <= 0 || h <= 0 {
        return Err(ScreenError::Capture("empty source".into()));
    }
    let full = gdi_grab(hwnd, rect.left, rect.top, w, h)?;
    let (tw, th) = fit_within(
        w as u32,
        h as u32,
        THUMBNAIL_MAX_WIDTH,
        THUMBNAIL_MAX_HEIGHT,
    );
    let small = downscale_bgra(&full, w as u32, h as u32, tw, th);
    RawFrame::new(tw, th, PixelFormat::Bgra, small)
}

/// Grab `w`x`h` BGRA pixels: the whole window `hwnd` (via `PrintWindow`, which also works
/// for a covered window), or the screen at `(x, y)` when `hwnd` is `None`. Alpha is forced
/// opaque (GDI leaves it undefined).
fn gdi_grab(hwnd: Option<HWND>, x: i32, y: i32, w: i32, h: i32) -> Result<Vec<u8>, ScreenError> {
    let mut pixels = vec![0u8; w as usize * h as usize * 4];
    // SAFETY (whole block): standard GDI capture. Every handle created here (memory DC,
    // bitmap) is released below on every path, and the screen DC is released with the
    // window it came from (none). `GetDIBits` writes at most `h` rows of `w` 32-bit pixels
    // (a top-down DIB, negative height) into `pixels`, which is exactly that size.
    unsafe {
        let screen = GetDC(None);
        if screen.is_invalid() {
            return Err(ScreenError::Capture("no screen DC".into()));
        }
        let mem = CreateCompatibleDC(Some(screen));
        let bitmap = CreateCompatibleBitmap(screen, w, h);
        let previous = SelectObject(mem, HGDIOBJ(bitmap.0));
        let drawn = match hwnd {
            Some(hwnd) => {
                PrintWindow(hwnd, mem, PRINT_WINDOW_FLAGS(PW_RENDERFULLCONTENT)).as_bool()
            }
            None => BitBlt(mem, 0, 0, w, h, Some(screen), x, y, SRCCOPY).is_ok(),
        };
        let mut info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let rows = if drawn {
            GetDIBits(
                mem,
                bitmap,
                0,
                h as u32,
                Some(pixels.as_mut_ptr().cast()),
                &mut info,
                DIB_RGB_COLORS,
            )
        } else {
            0
        };
        SelectObject(mem, previous);
        let _ = DeleteObject(HGDIOBJ(bitmap.0));
        let _ = DeleteDC(mem);
        ReleaseDC(None, screen);
        if rows != h {
            return Err(ScreenError::Capture(
                "could not read the source's pixels".into(),
            ));
        }
    }
    for px in pixels.as_chunks_mut::<4>().0 {
        px[3] = 255;
    }
    Ok(pixels)
}

/// Real Windows capture of a monitor or one window via WGC. The capture pipeline lives on
/// a dedicated thread (owns the WinRT apartment + message pump); this struct is the
/// `Send` handle the runner holds.
pub struct WinScreenCapture {
    width: u32,
    height: u32,
    latest: Arc<Mutex<Option<RawFrame>>>,
    stop: Arc<AtomicBool>,
    /// Raised when WGC reports the capture item closed (the window was closed or the
    /// monitor disconnected).
    ended: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl WinScreenCapture {
    /// Start capturing `source` (the primary monitor, a chosen monitor, or one window) as
    /// BGRA, downscaled on the CPU (after the GPU copy) so its HEIGHT is at most
    /// `max_height` while preserving aspect; both output dimensions are forced even (H.264
    /// 4:2:0). A `max_height` of 0 keeps the source's own resolution (up to the encoder's
    /// 3840x2160). A window resized later changes the frame size with it, aspect kept.
    ///
    /// Returns [`ScreenError::Capture`] if the source is gone, WGC is unsupported (e.g. a
    /// too-old Windows) or the device/session could not be built.
    pub fn new(source: ShareSourceId, max_height: u32, fps: u32) -> Result<Self, ScreenError> {
        let target = resolve(source)?;
        // A whole screen goes through Desktop Duplication first: unlike WGC it is told when
        // a game takes the screen in exclusive full screen (it loses access, and a fresh
        // duplication then shows the game), where WGC stops delivering frames. It falls back
        // to WGC when duplication cannot start (a remote session, an old driver).
        if let Target::Monitor(monitor) = target {
            match Self::spawn(
                "harmony-screen-dda",
                source,
                fps,
                move |latest, stop, ended, ready| {
                    crate::capture_dda::run(monitor, max_height, latest, stop, ended, ready);
                },
            ) {
                Ok(capture) => return Ok(capture),
                Err(e) => tracing::warn!(
                    error = %e,
                    "desktop duplication unavailable; capturing the screen with WGC"
                ),
            }
        }
        Self::spawn(
            "harmony-screen-wgc",
            source,
            fps,
            move |latest, stop, ended, ready| {
                run_capture_thread(target, max_height, latest, stop, ended, ready);
            },
        )
    }

    /// Start a capture thread running `body`, which must report its startup result (the
    /// output size it chose, or why it could not start) exactly once on the given sender,
    /// then fill the latest-frame slot until the stop flag is set.
    fn spawn(
        name: &str,
        source: ShareSourceId,
        fps: u32,
        body: impl FnOnce(
                Arc<Mutex<Option<RawFrame>>>,
                Arc<AtomicBool>,
                Arc<AtomicBool>,
                std::sync::mpsc::Sender<Result<(u32, u32), String>>,
            ) + Send
            + 'static,
    ) -> Result<Self, ScreenError> {
        let latest: Arc<Mutex<Option<RawFrame>>> = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let ended = Arc::new(AtomicBool::new(false));

        // The worker reports whether capture came up, and the output size it chose from the
        // source's real size, so `new` can fail synchronously and size the encoder.
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(u32, u32), String>>();

        let latest_w = Arc::clone(&latest);
        let stop_w = Arc::clone(&stop);
        let ended_w = Arc::clone(&ended);
        let fps = fps.max(1);
        let worker = std::thread::Builder::new()
            .name(name.to_string())
            .spawn(move || body(latest_w, stop_w, ended_w, ready_tx))
            .map_err(|e| ScreenError::Capture(format!("spawn capture thread: {e}")))?;

        // Wait for the worker's startup result. If the worker panicked before reporting, the
        // sender drops and `recv` errors — treat that as a capture failure.
        match ready_rx.recv() {
            Ok(Ok((width, height))) => {
                tracing::info!(
                    ?source,
                    width,
                    height,
                    fps,
                    method = name,
                    "windows screen capture started"
                );
                Ok(Self {
                    width,
                    height,
                    latest,
                    stop,
                    ended,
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

    fn ended(&self) -> bool {
        self.ended.load(Ordering::Relaxed)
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

/// The capture thread body: builds the D3D11 device + WGC session, runs a message pump, and
/// writes the latest frame into `latest` until `stop` is set. Reports its startup result
/// (with the chosen output size) via `ready_tx` exactly once.
fn run_capture_thread(
    target: Target,
    max_height: u32,
    latest: Arc<Mutex<Option<RawFrame>>>,
    stop: Arc<AtomicBool>,
    ended: Arc<AtomicBool>,
    ready_tx: std::sync::mpsc::Sender<Result<(u32, u32), String>>,
) {
    let session = match CaptureSession::start(target, max_height, latest, ended) {
        Ok(s) => s,
        Err(e) => {
            let _ = ready_tx.send(Err(e.to_string()));
            return;
        }
    };
    let _ = ready_tx.send(Ok((session.width, session.height)));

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
    /// The output size every delivered frame is scaled to.
    width: u32,
    height: u32,
    // Held to keep the device + item alive for the session's lifetime; the handler holds
    // its own clones of what it needs.
    _device: ID3D11Device,
    _item: GraphicsCaptureItem,
}

impl CaptureSession {
    /// Build and start a WGC capture of `target`, delivering BGRA frames to `latest`
    /// sized from the content and `max_height` (the reported size is the starting one). Raises `ended`
    /// when the item closes. Returns a flattened [`ScreenError::Capture`] on any WGC/D3D11
    /// failure.
    fn start(
        target: Target,
        max_height: u32,
        latest: Arc<Mutex<Option<RawFrame>>>,
        ended: Arc<AtomicBool>,
    ) -> Result<Self, ScreenError> {
        let (device, context) = create_d3d11_device()?;
        let d3d_device = wrap_as_winrt_device(&device)?;

        // The capture item, via the WinRT activation-factory interop.
        let interop: IGraphicsCaptureItemInterop =
            windows::core::factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()
                .map_err(|e| ScreenError::Capture(format!("capture interop: {e}")))?;
        // SAFETY: `CreateForMonitor` / `CreateForWindow` are WinRT interop calls that take a
        // monitor / window handle by value (an invalid one yields an error, handled) and an
        // out-param IID supplied by the generic `T`; the returned interface is ref-counted
        // by `windows-core`.
        let item: GraphicsCaptureItem = match target {
            Target::Monitor(m) => unsafe {
                interop.CreateForMonitor(HMONITOR(m as *mut core::ffi::c_void))
            },
            Target::Window(w) => unsafe {
                interop.CreateForWindow(HWND(w as *mut core::ffi::c_void))
            },
        }
        .map_err(|e| ScreenError::Capture(format!("capture item: {e}")))?;

        // Capture at the source's full size; we scale on the CPU after the copy. WGC needs
        // the pool sized to the SOURCE, not the target.
        let item_size: SizeInt32 = item
            .Size()
            .map_err(|e| ScreenError::Capture(format!("item size: {e}")))?;
        let (width, height) = target_dimensions(
            item_size.Width.max(0) as u32,
            item_size.Height.max(0) as u32,
            max_height,
        );

        // The item closes when its window closes or its monitor goes away; the runner
        // then ends the share instead of sending a frozen picture forever.
        let closed = TypedEventHandler::<GraphicsCaptureItem, windows::core::IInspectable>::new(
            move |_, _| {
                ended.store(true, Ordering::Relaxed);
                Ok(())
            },
        );
        item.Closed(&closed)
            .map_err(|e| ScreenError::Capture(format!("closed hook: {e}")))?;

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

        // The frame handler: copies each surface into a staging texture, scales, and lands
        // the BGRA frame in `latest`. When a window is resized it recreates the pool at the
        // new size so the next frames carry the whole window.
        let handler_state = Arc::new(FrameHandler {
            context,
            max_height,
            staging: Mutex::new(None),
            latest,
            frames: std::sync::atomic::AtomicU64::new(0),
            pool_size: Mutex::new(item_size),
            device: windows::core::AgileReference::new(&d3d_device)
                .map_err(|e| ScreenError::Capture(format!("agile device: {e}")))?,
        });
        let pool_for_cb = frame_pool.clone();
        let handler = TypedEventHandler::<Direct3D11CaptureFramePool, _>::new(
            move |_pool: windows::core::Ref<'_, Direct3D11CaptureFramePool>, _| {
                // Drain every available frame, keeping only the newest (latest-wins). The pool
                // returns an error once it is empty, which ends the loop.
                while let Ok(frame) = pool_for_cb.TryGetNextFrame() {
                    handler_state.on_frame(&frame);
                    handler_state.follow_resize(&pool_for_cb, &frame);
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

        Ok(Self {
            session,
            frame_pool,
            width,
            height,
            _device: device,
            _item: item,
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
/// the target dimensions, the shared latest-frame slot, and what it needs to follow a
/// window resize (the pool's current size + the WinRT device to recreate it on).
struct FrameHandler {
    context: ID3D11DeviceContext,
    /// The height cap from the share's quality (0 = the source's own resolution). Each
    /// frame's output size follows the CURRENT content size under this cap, so a resized
    /// window changes the stream's size instead of being stretched into the old one.
    max_height: u32,
    /// The CPU-readable staging texture, reused while the source keeps its size (creating
    /// one per frame cost an allocation and a driver round trip every frame).
    staging: Mutex<Option<(ID3D11Texture2D, u32, u32)>>,
    latest: Arc<Mutex<Option<RawFrame>>>,
    frames: std::sync::atomic::AtomicU64,
    pool_size: Mutex<SizeInt32>,
    /// The WinRT device, wrapped agile so the free-threaded handler may use it.
    device: windows::core::AgileReference<IDirect3DDevice>,
}

impl FrameHandler {
    /// A window that changes size keeps delivering frames at the pool's OLD size (clipped
    /// or padded). When a frame's content size differs from the pool, recreate the pool at
    /// the new size so the following frames carry the whole window at its new size.
    /// Best-effort: a failure keeps the old pool.
    fn follow_resize(
        &self,
        pool: &Direct3D11CaptureFramePool,
        frame: &windows::Graphics::Capture::Direct3D11CaptureFrame,
    ) {
        let Ok(content) = frame.ContentSize() else {
            return;
        };
        if content.Width <= 0 || content.Height <= 0 {
            return;
        }
        let Ok(mut current) = self.pool_size.lock() else {
            return;
        };
        if current.Width == content.Width && current.Height == content.Height {
            return;
        }
        let Ok(device) = self.device.resolve() else {
            return;
        };
        match pool.Recreate(
            &device,
            DirectXPixelFormat::B8G8R8A8UIntNormalized,
            2,
            content,
        ) {
            Ok(()) => *current = content,
            Err(e) => tracing::debug!(error = %e, "could not resize the capture pool"),
        }
    }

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
        // The picture fills only the top-left `ContentSize` of the surface: after a window
        // is resized, frames still come in the pool's old size until the pool is recreated
        // (`follow_resize`), and the rest of the surface is stale. Read only the content.
        let (content_w, content_h) = match frame.ContentSize() {
            Ok(c) if c.Width > 0 && c.Height > 0 => {
                ((c.Width as u32).min(src_w), (c.Height as u32).min(src_h))
            }
            _ => (src_w, src_h),
        };

        // A CPU-readable staging texture matching the source, the only way to read GPU pixels.
        let staging = self.staging_for(&desc)?;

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

        let result = self.copy_and_scale(&mapped, content_w, content_h);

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

    /// The staging texture for a `desc`-sized source: the cached one while the size holds,
    /// else a new one (cached for the next frames).
    fn staging_for(&self, desc: &D3D11_TEXTURE2D_DESC) -> Result<ID3D11Texture2D, ScreenError> {
        let mut cached = self
            .staging
            .lock()
            .map_err(|_| ScreenError::Capture("staging cache poisoned".into()))?;
        if let Some((tex, w, h)) = cached.as_ref() {
            if (*w, *h) == (desc.Width, desc.Height) {
                return Ok(tex.clone());
            }
        }
        let tex = self.create_staging(desc)?;
        *cached = Some((tex.clone(), desc.Width, desc.Height));
        Ok(tex)
    }

    /// Create a CPU-read STAGING texture matching `desc`'s size/format (no bind flags, no mips).
    fn create_staging(&self, desc: &D3D11_TEXTURE2D_DESC) -> Result<ID3D11Texture2D, ScreenError> {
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

    /// Build a tight BGRA [`RawFrame`] from the mapped staging texture: copy the top-left
    /// `src_w`x`src_h` content (dropping the row pitch and any stale surface beyond it), then
    /// scale it down, aspect kept, to the share's cap (or keep it as it is when it fits).
    fn copy_and_scale(
        &self,
        mapped: &D3D11_MAPPED_SUBRESOURCE,
        src_w: u32,
        src_h: u32,
    ) -> Result<RawFrame, ScreenError> {
        let stride = mapped.RowPitch as usize;
        // `stride` (`RowPitch`) is the texture's padded per-row byte count; we read exactly
        // `src_w*4` bytes per row (the content width, never more than the texture's), so a
        // wrong width here would shear the image (the documented stride hazard).
        // `tight_bgra_from_mapped` enforces `stride >= src_w*4`.
        let tight = tight_bgra_from_mapped(mapped.pData as *const u8, stride, src_w, src_h)?;

        // The output keeps the CONTENT's aspect: a source that fits the cap leaves as it is
        // (an odd last column/row trimmed), a larger one is box-scaled down. The encoder
        // follows a change of size by restarting the stream (`ScreenEncoder::encode_frame`),
        // so a resized window is never stretched.
        let (dw, dh) = target_dimensions(src_w, src_h, self.max_height);
        let out = if (even(src_w), even(src_h)) == (dw, dh) {
            if (src_w, src_h) == (dw, dh) {
                tight
            } else {
                crop_bgra(&tight, src_w, dw, dh)
            }
        } else {
            downscale_bgra(&tight, src_w, src_h, dw, dh)
        };
        RawFrame::new(dw, dh, PixelFormat::Bgra, out)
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
pub(crate) fn tight_bgra_from_mapped(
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
pub(crate) fn crop_bgra(src: &[u8], src_w: u32, dst_w: u32, dst_h: u32) -> Vec<u8> {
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
/// edge). Mostly called to SHRINK; when a window is resized smaller than the output size it
/// also enlarges (each destination pixel then copies its nearest source pixel), and the
/// clamp keeps it total either way. Both dst
/// dims must be non-zero (the caller's target dims always are). Returns a tight
/// `dst_w*dst_h*4` BGRA buffer.
pub(crate) fn downscale_bgra(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
) -> Vec<u8> {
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
