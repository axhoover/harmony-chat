//! Whole-screen capture on Windows through DXGI Desktop Duplication
//! (`IDXGIOutputDuplication`), the impure Windows-only half of a screen share of a MONITOR.
//! MANUAL-tested (CI has no interactive desktop).
//!
//! Why not only Windows.Graphics.Capture (`capture_win.rs`): when a game takes the screen in
//! exclusive full screen, WGC stops delivering frames (Alex's Dolphin share, 2026-12-29).
//! Desktop Duplication is told instead: `AcquireNextFrame` returns `DXGI_ERROR_ACCESS_LOST`
//! on a "switch from DWM on, DWM off, or other full-screen application", and the caller
//! "must release the IDXGIOutputDuplication interface and create a new
//! IDXGIOutputDuplication for the new content"
//! (<https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_2/nf-dxgi1_2-idxgioutputduplication-acquirenextframe>).
//! This thread does exactly that, retrying until the new duplication opens, so the share
//! follows the screen into and out of the game (a display-mode change shows up as a new frame
//! size, which the encoder follows).
//!
//! Desktop Duplication hands the mouse pointer over apart from the image; it is drawn in
//! with [`crate::pointer::draw_pointer`]. A rotated monitor is captured unrotated (rare;
//! left as is).
//!
//! Everything COM lives on this module's own thread; only [`RawFrame`]s leave it, through the
//! same latest-frame slot as the WGC path (the runner-facing handle is
//! [`crate::WinScreenCapture`]).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows::core::Interface;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter1, IDXGIFactory1, IDXGIOutput, IDXGIOutput1,
    IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT,
    DXGI_OUTDUPL_FRAME_INFO, DXGI_OUTDUPL_POINTER_POSITION, DXGI_OUTDUPL_POINTER_SHAPE_INFO,
    DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR, DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR,
    DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME,
};

use crate::capture_win::{crop_bgra, downscale_bgra, tight_bgra_from_mapped};
use crate::frame::{PixelFormat, RawFrame};
use crate::pointer::{draw_pointer, PointerKind, PointerShape};
use crate::scale::{even, target_dimensions};

/// How long one `AcquireNextFrame` waits for a new frame before the loop checks its stop
/// flag again.
const ACQUIRE_TIMEOUT_MS: u32 = 100;
/// The least time between two composed frames. A moving pointer updates far more often
/// than a share sends frames (up to the mouse's rate), and each composition copies and
/// scales the whole screen, so updates in between are folded into the next one.
const MIN_COMPOSE_GAP: Duration = Duration::from_millis(16);
/// The pause between attempts to open a new duplication after access was lost (a game
/// switching to or from exclusive full screen, a mode change, the secure desktop).
const REOPEN_PAUSE: Duration = Duration::from_millis(200);
/// How long the monitor may be missing from the system before the share ends by itself
/// (it was unplugged). Shorter outages (a mode change) just reopen.
const MONITOR_GONE_AFTER: Duration = Duration::from_secs(3);

/// Why a duplication step failed.
enum DupError {
    /// The duplication is no longer valid: open a new one.
    Lost,
    /// No output on any adapter shows this monitor (now).
    MonitorMissing,
    /// Anything else, with its text.
    Other(String),
}

impl DupError {
    fn text(&self) -> String {
        match self {
            DupError::Lost => "desktop duplication access lost".into(),
            DupError::MonitorMissing => "the screen is not connected".into(),
            DupError::Other(e) => e.clone(),
        }
    }
}

fn other(what: &str, e: windows::core::Error) -> DupError {
    DupError::Other(format!("{what}: {e}"))
}

/// The capture thread body for monitor `monitor` (an `HMONITOR` value): open the
/// duplication, report the starting output size on `ready` (or why it could not start), then
/// keep the newest frame in `latest` until `stop`, reopening whenever access is lost. Raises
/// `ended` once the monitor has been gone for [`MONITOR_GONE_AFTER`].
pub(crate) fn run(
    monitor: isize,
    max_height: u32,
    latest: Arc<Mutex<Option<RawFrame>>>,
    stop: Arc<AtomicBool>,
    ended: Arc<AtomicBool>,
    ready: std::sync::mpsc::Sender<Result<(u32, u32), String>>,
) {
    let mut dup = match Duplicator::open(monitor) {
        Ok(d) => d,
        Err(e) => {
            let _ = ready.send(Err(e.text()));
            return;
        }
    };
    let (w, h) = dup.mode_size();
    let _ = ready.send(Ok(target_dimensions(w, h, max_height)));

    let mut scene = Scene::default();
    let mut logged_error = false;
    // A change not yet composed, and when the last frame was composed.
    let mut pending = false;
    let mut last_compose: Option<Instant> = None;
    while !stop.load(Ordering::SeqCst) {
        if pending && last_compose.is_none_or(|at| at.elapsed() >= MIN_COMPOSE_GAP) {
            pending = false;
            last_compose = Some(Instant::now());
            if let Some(frame) = scene.compose(max_height) {
                if let Ok(mut slot) = latest.lock() {
                    *slot = Some(frame);
                }
            }
        }
        let wait = if pending {
            MIN_COMPOSE_GAP.as_millis() as u32
        } else {
            ACQUIRE_TIMEOUT_MS
        };
        match dup.next(&mut scene, wait) {
            Ok(changed) => pending |= changed,
            Err(DupError::Lost) => {
                tracing::info!("screen duplication lost (full screen or mode change); reopening");
                match reopen(monitor, &stop) {
                    Some(d) => {
                        dup = d;
                        // The pointer shape is sent again with the first frame of the new
                        // duplication; the old image stays until a new one arrives.
                    }
                    None => {
                        if !stop.load(Ordering::SeqCst) {
                            ended.store(true, Ordering::Relaxed);
                        }
                        return;
                    }
                }
            }
            Err(e) => {
                if !logged_error {
                    tracing::warn!(error = %e.text(), "screen duplication frame failed");
                    logged_error = true;
                }
                std::thread::sleep(REOPEN_PAUSE);
            }
        }
    }
}

/// Open a new duplication of `monitor`, retrying every [`REOPEN_PAUSE`] while access is
/// refused (the game is still switching, the secure desktop is up). `None` when `stop` was
/// set or the monitor stayed missing for [`MONITOR_GONE_AFTER`].
fn reopen(monitor: isize, stop: &AtomicBool) -> Option<Duplicator> {
    let mut missing_since: Option<Instant> = None;
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(REOPEN_PAUSE);
        match Duplicator::open(monitor) {
            Ok(d) => return Some(d),
            Err(DupError::MonitorMissing) => {
                let since = *missing_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= MONITOR_GONE_AFTER {
                    tracing::info!("shared screen disconnected; ending the share");
                    return None;
                }
            }
            Err(_) => missing_since = None,
        }
    }
    None
}

/// What the screen shows: the last desktop image (full size, tight BGRA) and the pointer.
#[derive(Default)]
struct Scene {
    desktop: Option<(Vec<u8>, u32, u32)>,
    pointer: Option<PointerShape>,
    position: DXGI_OUTDUPL_POINTER_POSITION,
}

impl Scene {
    /// The desktop with the pointer drawn in, scaled to the share's cap.
    fn compose(&self, max_height: u32) -> Option<RawFrame> {
        let (image, w, h) = self.desktop.as_ref()?;
        let (w, h) = (*w, *h);
        let mut out = image.clone();
        if let Some(shape) = self
            .pointer
            .as_ref()
            .filter(|_| self.position.Visible.as_bool())
        {
            draw_pointer(
                &mut out,
                w,
                h,
                shape,
                self.position.Position.x,
                self.position.Position.y,
            );
        }
        let (dw, dh) = target_dimensions(w, h, max_height);
        let out = if (even(w), even(h)) == (dw, dh) {
            if (w, h) == (dw, dh) {
                out
            } else {
                crop_bgra(&out, w, dw, dh)
            }
        } else {
            downscale_bgra(&out, w, h, dw, dh)
        };
        RawFrame::new(dw, dh, PixelFormat::Bgra, out).ok()
    }
}

/// One open duplication of a monitor, with the D3D11 device on the adapter that drives it.
struct Duplicator {
    dup: IDXGIOutputDuplication,
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    /// The CPU-readable copy target, reused while the size holds.
    staging: Option<(ID3D11Texture2D, u32, u32)>,
}

impl Duplicator {
    /// Find the output showing `monitor` on any adapter, make a device on that adapter and
    /// start duplicating it.
    fn open(monitor: isize) -> Result<Self, DupError> {
        // SAFETY: a plain factory creation; the result is a ref-counted COM pointer.
        let factory: IDXGIFactory1 =
            unsafe { CreateDXGIFactory1() }.map_err(|e| other("dxgi factory", e))?;
        let (adapter, output) = find_output(&factory, monitor).ok_or(DupError::MonitorMissing)?;
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        // SAFETY: creates a device on `adapter` (driver type UNKNOWN is required when an
        // adapter is given), writing only the two valid out-params.
        unsafe {
            D3D11CreateDevice(
                &adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
        }
        .map_err(|e| other("d3d11 device", e))?;
        let device = device.ok_or_else(|| DupError::Other("no d3d11 device".into()))?;
        let context = context.ok_or_else(|| DupError::Other("no d3d11 context".into()))?;
        let output1: IDXGIOutput1 = output.cast().map_err(|e| other("dxgi output1", e))?;
        // SAFETY: duplicates the output for `device` (same adapter, as required).
        let dup = unsafe { output1.DuplicateOutput(&device) }.map_err(|e| {
            if e.code() == DXGI_ERROR_ACCESS_LOST {
                DupError::Lost
            } else {
                other("duplicate output", e)
            }
        })?;
        Ok(Self {
            dup,
            device,
            context,
            staging: None,
        })
    }

    /// The monitor's current mode size in pixels.
    fn mode_size(&self) -> (u32, u32) {
        // SAFETY: reads the duplication's description into a returned struct.
        let desc = unsafe { self.dup.GetDesc() };
        (desc.ModeDesc.Width, desc.ModeDesc.Height)
    }

    /// Wait up to `timeout_ms` for the next frame and fold it into `scene`.
    /// `Ok(true)` when the image or the pointer changed, `Ok(false)` on a timeout or an
    /// update that changed nothing visible.
    fn next(&mut self, scene: &mut Scene, timeout_ms: u32) -> Result<bool, DupError> {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;
        // SAFETY: both out-params are valid locals; on success we own a frame that must be
        // released with `ReleaseFrame` (done below on every path).
        match unsafe {
            self.dup
                .AcquireNextFrame(timeout_ms, &mut info, &mut resource)
        } {
            Ok(()) => {}
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Ok(false),
            Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => return Err(DupError::Lost),
            Err(e) => return Err(other("acquire frame", e)),
        }
        let result = self.read(&info, resource.as_ref(), scene);
        // SAFETY: releases the frame acquired above (also after a failed read).
        let released = unsafe { self.dup.ReleaseFrame() };
        if let Err(e) = released {
            if e.code() == DXGI_ERROR_ACCESS_LOST {
                return Err(DupError::Lost);
            }
        }
        result
    }

    fn read(
        &mut self,
        info: &DXGI_OUTDUPL_FRAME_INFO,
        resource: Option<&IDXGIResource>,
        scene: &mut Scene,
    ) -> Result<bool, DupError> {
        let mut changed = false;
        if info.LastMouseUpdateTime != 0 {
            changed |= scene.position != info.PointerPosition;
            scene.position = info.PointerPosition;
        }
        if info.PointerShapeBufferSize > 0 {
            if let Some(shape) = self.pointer_shape(info.PointerShapeBufferSize)? {
                scene.pointer = Some(shape);
                changed = true;
            }
        }
        if info.LastPresentTime != 0 {
            if let Some(resource) = resource {
                let texture: ID3D11Texture2D =
                    resource.cast().map_err(|e| other("frame texture", e))?;
                scene.desktop = Some(self.copy_desktop(&texture)?);
                changed = true;
            }
        }
        Ok(changed)
    }

    /// The new pointer shape that came with this frame.
    fn pointer_shape(&self, size: u32) -> Result<Option<PointerShape>, DupError> {
        let mut data = vec![0u8; size as usize];
        let mut required = 0u32;
        let mut shape = DXGI_OUTDUPL_POINTER_SHAPE_INFO::default();
        // SAFETY: `data` has `size` writable bytes, as we tell the call; the other two
        // out-params are valid locals.
        unsafe {
            self.dup
                .GetFramePointerShape(size, data.as_mut_ptr().cast(), &mut required, &mut shape)
        }
        .map_err(|e| other("pointer shape", e))?;
        data.truncate(required.min(size) as usize);
        let kind = match shape.Type as i32 {
            t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME.0 => PointerKind::Monochrome,
            t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR.0 => PointerKind::Color,
            t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR.0 => PointerKind::MaskedColor,
            _ => return Ok(None),
        };
        Ok(Some(PointerShape {
            kind,
            width: shape.Width,
            height: shape.Height,
            pitch: shape.Pitch,
            data,
        }))
    }

    /// Copy the frame's desktop texture to the CPU as tight BGRA.
    fn copy_desktop(&mut self, texture: &ID3D11Texture2D) -> Result<(Vec<u8>, u32, u32), DupError> {
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        // SAFETY: writes only the provided description.
        unsafe { texture.GetDesc(&mut desc) };
        if desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM {
            return Err(DupError::Other(format!(
                "unexpected desktop format {:?}",
                desc.Format
            )));
        }
        let (w, h) = (desc.Width, desc.Height);
        let staging = self.staging_for(w, h)?;
        // SAFETY: same size and format (the staging texture was made from this size, BGRA).
        unsafe { self.context.CopyResource(&staging, texture) };
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        // SAFETY: maps subresource 0 of our staging texture for reading; unmapped below.
        unsafe {
            self.context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
        }
        .map_err(|e| other("map staging", e))?;
        let tight =
            tight_bgra_from_mapped(mapped.pData as *const u8, mapped.RowPitch as usize, w, h);
        // SAFETY: pairs with the successful Map above.
        unsafe { self.context.Unmap(&staging, 0) };
        let tight = tight.map_err(|e| DupError::Other(e.to_string()))?;
        Ok((tight, w, h))
    }

    fn staging_for(&mut self, w: u32, h: u32) -> Result<ID3D11Texture2D, DupError> {
        if let Some((tex, sw, sh)) = self.staging.as_ref() {
            if (*sw, *sh) == (w, h) {
                return Ok(tex.clone());
            }
        }
        let desc = D3D11_TEXTURE2D_DESC {
            Width: w,
            Height: h,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut tex: Option<ID3D11Texture2D> = None;
        // SAFETY: reads our description, writes the new texture to the out-param.
        unsafe { self.device.CreateTexture2D(&desc, None, Some(&mut tex)) }
            .map_err(|e| other("staging texture", e))?;
        let tex = tex.ok_or_else(|| DupError::Other("no staging texture".into()))?;
        self.staging = Some((tex.clone(), w, h));
        Ok(tex)
    }
}

/// The adapter and output that show `monitor`, if any.
fn find_output(factory: &IDXGIFactory1, monitor: isize) -> Option<(IDXGIAdapter1, IDXGIOutput)> {
    for a in 0.. {
        // SAFETY: enumeration by index; an error (DXGI_ERROR_NOT_FOUND) ends the list.
        let adapter = unsafe { factory.EnumAdapters1(a) }.ok()?;
        for o in 0.. {
            // SAFETY: as above, per adapter.
            let Ok(output) = (unsafe { adapter.EnumOutputs(o) }) else {
                break;
            };
            // SAFETY: fills and returns the output's description.
            if let Ok(desc) = unsafe { output.GetDesc() } {
                if desc.Monitor.0 as isize == monitor {
                    return Some((adapter, output));
                }
            }
        }
    }
    None
}
