//! `harmony-screen` — the impure SENDER-side screen-share shell (milestone screen-share):
//! capture a screen frame, H.264-encode it INTER-FRAME (a GOP — periodic IDR + P-frames),
//! and mux it into an MSE-appendable fragmented-MP4 segment. The receiver feeds those
//! segments straight to a `<video>` via Media Source Extensions — no decode in Rust (the
//! gate-zero spike proved macOS WKWebView decodes H.264 over MSE).
//!
//! # Where this sits (the screen plane is mostly already plumbed)
//! The media plane is track-agnostic: `TrackKind::Screen` / `CALL_SCREEN_TRACK` exist, the
//! runner registers the screen track every call, media-core reassembles + delivers inbound
//! screen frames IN ORDER (drop-to-keyframe on a gap), and the carrier ships whole frames
//! per QUIC stream. This crate fills the only gap: capture + encode + mux on the sender,
//! rendered via `<video>`/MSE on the receiver. NOTHING on the wire/track/keying/carrier
//! changes — only the per-frame `keyframe` bit now VARIES (true on IDR, false on P).
//!
//! # Boundary (deliberately narrow)
//! - Real capture on macOS (ScreenCaptureKit) AND Windows (Windows.Graphics.Capture / WGC),
//!   each behind the same [`ScreenCapture`] trait; the codec + muxer are cross-platform, so a
//!   non-capturing peer (e.g. Linux) can still VIEW a share. Both capture any display or
//!   one window ([`ShareSourceId`]); [`list_sources`] + [`source_thumbnail`] feed the app's
//!   share picker (DEFERRED.md #86a).
//! - INTER-FRAME H.264 (milestone screen-deltas, M2): a PERIODIC IDR every `2 * fps` frames
//!   with P-frame deltas between. A keyframe segment carries the init (`ftyp+moov+moof+mdat`)
//!   so any IDR (re)initializes a viewer; a P-frame is a `moof+mdat` fragment. Loss/join
//!   recovery is the next periodic IDR (≤ ~2 s) paired with media-core's in-order,
//!   drop-to-keyframe delivery (a P-frame is undecodable without its predecessors).
//! - 1080p / 30 fps / ~4.5 Mbps (milestone screen-hwencode). On macOS the encoder is
//!   VideoToolbox HARDWARE-accelerated ([`VideoToolboxEncoder`]) behind the [`H264Encode`]
//!   trait, with SOFTWARE openh264 as the fallback; the runner runs capture+encode OFF its
//!   loop on a per-share worker thread. 1080p60, Windows/Linux HW, and adaptive bitrate are
//!   next (DEFERRED.md #84/#85).
//!
//! # Crate boundaries
//! Sender-side only. No MLS/gossip/iroh/SFrame type appears here — the runner hands raw
//! frames in and gets opaque segment bytes out, which it ships via the existing
//! `send_media(channel, CALL_SCREEN_TRACK, bytes, keyframe)` path with the encoder's real
//! per-frame flag. `openh264` / `screencapturekit` types never escape the public surface
//! (errors flatten to strings).
//!
//! # Pipeline
//! `ScreenCapture` (real [`MacScreenCapture`] or test [`SyntheticScreenCapture`]) → a
//! [`RawFrame`] → [`ScreenEncoder::encode_frame`] (inter-frame H.264 → fMP4) →
//! [`EncodedSegment`] (the bytes + the keyframe flag).

// `unsafe` is DENIED crate-wide and the panic family is denied via the workspace lints; the
// ONLY exception is the macOS VideoToolbox FFI in `encode_vt` (C bindings, no safe wrapper),
// which carries a module-scoped `#[allow(unsafe_code)]` with each `unsafe` block audited.
#![deny(unsafe_code)]

mod access;
mod capture;
mod encode;
mod error;
mod frame;
mod mux;
// BGRA -> NV12 for the Windows hardware encoder. Compiled everywhere so its tests run on
// every CI runner.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
mod nv12;
mod pipeline;
// Drawing the pointer into a frame (Desktop Duplication delivers it apart). Compiled
// everywhere so its tests run on every CI runner; only the Windows capture calls it.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
mod pointer;
mod sources;

// Shared capture-dimension helpers, used by the real macOS + Windows backends. Compiled everywhere so its tests run on every CI runner; only the capture backends
// (macOS, Windows) call it.
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
mod scale;

#[cfg(target_os = "macos")]
mod capture_mac;

// The Windows screen capture backend (Windows.Graphics.Capture / WGC). The lone `unsafe`
// island on Windows (D3D11 staging-texture copy/Map + WinRT↔D3D11 interop are C FFI);
// scoped allow, audited blocks. Other targets never see it.
#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
mod capture_win;

// Whole-screen capture on Windows through DXGI Desktop Duplication (follows a game into
// exclusive full screen). Same kind of FFI island as `capture_win`; scoped allow.
#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
mod capture_dda;

// The Windows Media Foundation HARDWARE encoder backend (NVENC / AMF / Quick Sync through
// the driver's encoder transform). COM FFI island; scoped allow, audited blocks.
#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
mod encode_mf;

// The macOS VideoToolbox HARDWARE encoder backend. The lone `unsafe` island (VideoToolbox /
// CoreMedia / CoreVideo are C FFI); scoped allow, audited blocks. Other targets never see it.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod encode_vt;

pub use access::{capture_access, request_capture_access, AccessRequest, CaptureAccess};
pub use capture::{ScreenCapture, SyntheticScreenCapture};
pub use encode::{EncodeConfig, EncodedFrame, H264Encode, H264Encoder};
pub use error::ScreenError;
pub use frame::{PixelFormat, RawFrame};
pub use mux::Fmp4Muxer;
pub use pipeline::{EncodedSegment, ScreenEncoder};
pub use sources::{
    fit_within, list_sources, sort_sources, source_thumbnail, ShareSource, ShareSourceId,
    THUMBNAIL_MAX_HEIGHT, THUMBNAIL_MAX_WIDTH,
};

#[cfg(target_os = "macos")]
pub use capture_mac::MacScreenCapture;

#[cfg(target_os = "macos")]
pub use encode_vt::VideoToolboxEncoder;

#[cfg(target_os = "windows")]
pub use capture_win::WinScreenCapture;
