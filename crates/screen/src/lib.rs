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
//! - macOS-only capture (ScreenCaptureKit); codec + muxer are cross-platform.
//! - INTER-FRAME H.264 (milestone screen-deltas, M2): a PERIODIC IDR every `2 * fps` frames
//!   with P-frame deltas between. A keyframe segment carries the init (`ftyp+moov+moof+mdat`)
//!   so any IDR (re)initializes a viewer; a P-frame is a `moof+mdat` fragment. Loss/join
//!   recovery is the next periodic IDR (≤ ~2 s) paired with media-core's in-order,
//!   drop-to-keyframe delivery (a P-frame is undecodable without its predecessors).
//! - 720p / 12 fps / 2.5 Mbps, SOFTWARE openh264. 1080p/60 + off-thread encode are next.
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
pub use pipeline::{EncodedSegment, ScreenEncoder};
pub use sources::{ShareSource, ShareSourceId};

#[cfg(target_os = "macos")]
pub use capture_mac::{list_sources, MacScreenCapture};
