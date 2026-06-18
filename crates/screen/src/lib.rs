//! `harmony-screen` — the impure SENDER-side screen-share shell (milestone screen-share,
//! M1): capture a screen frame, H.264-encode it ALL-INTRA, and mux it into a single
//! MSE-appendable fragmented-MP4 segment. The receiver feeds those segments straight to a
//! `<video>` via Media Source Extensions — no decode in Rust (the gate-zero spike proved
//! macOS WKWebView decodes H.264 over MSE).
//!
//! # Where this sits (the screen plane is mostly already plumbed)
//! The media plane is track-agnostic: `TrackKind::Screen` / `CALL_SCREEN_TRACK` exist, the
//! runner registers the screen track every call, media-core reassembles inbound screen
//! frames as "latest complete frame", and the carrier ships whole frames (~1 MB) per QUIC
//! stream. This crate fills the only gap: capture + encode + mux on the sender, rendered
//! via `<video>`/MSE on the receiver. NOTHING on the wire/track/keying/carrier changes.
//!
//! # M1 boundary (deliberately narrow)
//! - macOS-only capture (ScreenCaptureKit); codec + muxer are cross-platform.
//! - ALL-INTRA H.264 (every frame an independently-decodable keyframe) so media-core's
//!   "latest complete frame" stays correct and a dropped frame just skips. Inter-frame
//!   deltas + the keyframe-on-loss handshake are M2 (`screen-deltas`, DEFERRED.md).
//! - Every frame is a SELF-CONTAINED fMP4 segment (`ftyp+moov+moof+mdat`): any single frame
//!   (re)initializes AND decodes, so there is no separate init-segment delivery, no
//!   late-joiner handshake, and reorder/loss on the per-frame QUIC streams is harmless.
//!
//! # Crate boundaries
//! Sender-side only. No MLS/gossip/iroh/SFrame type appears here — the runner hands raw
//! frames in and gets opaque segment bytes out, which it ships via the existing
//! `send_media(channel, CALL_SCREEN_TRACK, bytes, keyframe=true)` path. `openh264` /
//! `screencapturekit` types never escape the public surface (errors flatten to strings).
//!
//! # Pipeline
//! `ScreenCapture` (real [`MacScreenCapture`] or test [`SyntheticScreenCapture`]) → a
//! [`RawFrame`] → [`ScreenEncoder::encode_frame`] (all-intra H.264 → fMP4) → segment bytes.

#![forbid(unsafe_code)]

mod capture;
mod encode;
mod error;
mod frame;
mod mux;
mod pipeline;
mod sources;

#[cfg(target_os = "macos")]
mod capture_mac;

pub use capture::{ScreenCapture, SyntheticScreenCapture};
pub use encode::{EncodeConfig, EncodedFrame, H264Encoder};
pub use error::ScreenError;
pub use frame::{PixelFormat, RawFrame};
pub use mux::Fmp4Muxer;
pub use pipeline::ScreenEncoder;
pub use sources::{ShareSource, ShareSourceId};

#[cfg(target_os = "macos")]
pub use capture_mac::{list_sources, MacScreenCapture};
