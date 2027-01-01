//! Screen-share RENDER plumbing, app side (milestone screen-share, M1).
//!
//! Inbound screen frames arrive as [`harmony_engine::EngineEvent::ScreenFrame`] carrying a
//! fragmented-MP4 segment — a self-contained `ftyp+moov+moof+mdat` on a KEYFRAME (the
//! periodic IDR carries the init) or a `moof+mdat` media FRAGMENT on a P-frame (milestone
//! screen-deltas, M2). Getting those (potentially ~MB) bytes to the webview cheaply — NOT
//! base64-per-frame through the eval space — uses a custom protocol: the event pump drops
//! each segment into a small id-keyed [`ScreenStore`] and fires a TINY eval
//! (`window.harmonyScreen.push(senderHex, id)`); the JS manager then `fetch`es the bytes
//! over the `harmony-screen` asset protocol and `appendBuffer`s them to that sender's
//! `<video>` `SourceBuffer` (in `mode = "sequence"`), strictly in order. It appends the init
//! off the first keyframe it sees, again only when a keyframe's init CHANGES (the source was
//! resized, new SPS/PPS), and the media of every frame — a later keyframe after a gap
//! re-initializes nothing but re-syncs the picture. media-core delivers screen frames IN ORDER (drop-to-keyframe on a gap), so
//! the JS receives a decodable sequence. The webview decodes the H.264; nothing in Rust does.
//!
//! The whole render path was validated against the real WKWebView by the milestone's
//! gate-zero spikes (including this exact muxer's output).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use dioxus::desktop::{wry, AssetRequest, RequestAsyncResponder};
use harmony_runner::{ScreenBackend, ScreenCapture, ShareSourceId};

// The capture's height cap + frame rate are now a user-chosen [`harmony_runner::ScreenQuality`]
// (settings → runner → `capture(source, max_height, fps)`), not a fixed constant. The default lives in
// `settings` (`DEFAULT_SCREEN_HEIGHT` / `DEFAULT_SCREEN_FPS`).

/// Whether this build can SEND a screen share. Capture is implemented on macOS
/// (ScreenCaptureKit) and Windows (Windows.Graphics.Capture / WGC); the Share control is
/// shown only when true. Linux capture (PipeWire) is deferred — DEFERRED.md #81. A
/// non-capturing peer can still VIEW a share (the `<video>`/MSE render is cross-platform).
pub(crate) const SCREEN_SHARE_SUPPORTED: bool =
    cfg!(any(target_os = "macos", target_os = "windows"));

/// How long since a sender's last screen frame before its `<video>` tile is hidden
/// (an implicit "stopped sharing"). A few share-frames of grace so a brief stall does
/// not flap the tile.
pub(crate) const SCREEN_IDLE_TIMEOUT_MS: u64 = 2000;

/// After a sender's explicit "stopped sharing" signal (DEFERRED.md #85a), frames from
/// that sender are ignored for this long. The stop rides the message plane and the video
/// the media plane, so a last frame can land just AFTER the stop; without this grace it
/// would re-show the tile until the idle timeout. A "started sharing" signal lifts the
/// grace at once, so a quick re-share is held back by at most this window.
pub(crate) const SCREEN_STOP_GRACE_MS: u64 = 1000;

/// Whether a screen frame arriving at `now_ms` should be ignored because its sender
/// explicitly stopped sharing at `stopped_at_ms` less than [`SCREEN_STOP_GRACE_MS`] ago.
/// `None` (no recent stop) never ignores. Pure; a clock that went backwards (`now_ms <
/// stopped_at_ms`) counts as inside the grace.
pub(crate) fn frame_within_stop_grace(stopped_at_ms: Option<u64>, now_ms: u64) -> bool {
    stopped_at_ms.is_some_and(|t| now_ms.saturating_sub(t) < SCREEN_STOP_GRACE_MS)
}

/// Wall-clock milliseconds since the Unix epoch (the app's local time source for the
/// screen-sharer idle prune). Saturates to 0 on a pre-epoch clock.
pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Max buffered screen segments (across all senders) before the oldest is evicted —
/// a couple of seconds at the share rate. Bounds memory if the webview lags on fetches.
const SCREEN_STORE_CAP: usize = 96;

/// A bounded, id-keyed store of fMP4 screen segments awaiting fetch by the webview. The
/// event pump [`Self::push`]es each inbound segment (getting an id it hands to JS); the
/// custom-protocol asset handler [`Self::take`]s the bytes when the `<video>` fetches them.
/// `Clone` shares the one `Arc`; held by both the pump and the asset handler.
#[derive(Clone)]
pub(crate) struct ScreenStore(Arc<Mutex<Inner>>);

struct Inner {
    next_id: u64,
    frames: VecDeque<(u64, Vec<u8>)>,
}

impl ScreenStore {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(Inner {
            next_id: 1,
            frames: VecDeque::new(),
        })))
    }

    /// Store `bytes`, returning their fetch id. Evicts the oldest segment past the cap
    /// (the webview fell behind; latest-frame-wins makes dropping an old one safe).
    pub(crate) fn push(&self, bytes: Vec<u8>) -> u64 {
        let mut g = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let id = g.next_id;
        g.next_id = g.next_id.wrapping_add(1);
        g.frames.push_back((id, bytes));
        while g.frames.len() > SCREEN_STORE_CAP {
            g.frames.pop_front();
        }
        id
    }

    /// Remove and return the bytes for `id` (fetched exactly once by the webview), or
    /// `None` if it was evicted / already taken / unknown.
    pub(crate) fn take(&self, id: u64) -> Option<Vec<u8>> {
        let mut g = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let pos = g.frames.iter().position(|(fid, _)| *fid == id)?;
        g.frames.remove(pos).map(|(_, bytes)| bytes)
    }
}

/// Serve a `/harmony-screen/frame/<id>` request from the [`ScreenStore`] — the custom
/// protocol handler body. Responds with the segment bytes as `video/mp4` (taken once), or
/// 404 if the id was already fetched / evicted / malformed. Avoids the panic family: a
/// (practically impossible) response-builder error simply drops the responder.
pub(crate) fn serve(store: &ScreenStore, request: &AssetRequest, responder: RequestAsyncResponder) {
    let id = request
        .uri()
        .path()
        .rsplit('/')
        .next()
        .and_then(|s| s.parse::<u64>().ok());
    let resp = match id.and_then(|id| store.take(id)) {
        Some(bytes) => wry::http::Response::builder()
            .header("Content-Type", "video/mp4")
            .body(bytes)
            .ok(),
        None => wry::http::Response::builder()
            .status(404)
            .body(Vec::new())
            .ok(),
    };
    if let Some(resp) = resp {
        responder.respond(resp);
    }
}

/// The one-time JS that defines `window.harmonyScreen`, the per-sender Media Source manager.
/// The SourceBuffer mime — Constrained-Baseline H.264 in fMP4 (`avc1.42C01E`) — is embedded
/// in the script below; it was validated as `isTypeSupported` AND decodable for this exact
/// encoder/muxer output by the milestone's gate-zero spike against the real WKWebView.
/// `push(hex, id)` finds that sender's `<video id="harmony-screen-<hex>">`, lazily attaches a
/// MediaSource + sequence-mode SourceBuffer, starts fetching segment `id` over the custom
/// protocol at once, and appends the segments STRICTLY in push order, one append at a time
/// (an inter-frame stream decodes only if no frame is dropped or reordered; two overlapping
/// appends used to drop one, which smeared the picture until the next keyframe). A lost
/// frame makes it wait for the next keyframe. It detects a KEYFRAME segment STRUCTURALLY (an
/// `ftyp+moov` init prefix before the `moof`) rather than from a flag, and appends the init
/// only when it changes (the first keyframe, a new size, new SPS/PPS), so recovery keyframes
/// play without re-initializing the timeline. Re-attaches if Dioxus recreated the element.
/// Idempotent.
pub(crate) const SCREEN_MANAGER_JS: &str = r#"
(() => {
  if (window.harmonyScreen) return;
  const MIME = 'video/mp4; codecs="avc1.42C01E"';
  // Segments a sender may have waiting to be appended before the backlog is dropped. A
  // healthy pipeline holds one or two; a decoder this far behind starts again at the next
  // keyframe instead of growing its delay.
  const QMAX = 12;
  const mgr = {}; // hex -> per-sender state (see ensure)

  // Offset of the first media box (moof/styp) in a segment, i.e. where the init
  // (ftyp+moov) ends. 0 if the segment is already media-only / no moof found.
  function mediaStart(bytes) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let off = 0;
    while (off + 8 <= bytes.length) {
      const size = dv.getUint32(off);
      const fourcc = String.fromCharCode(bytes[off+4], bytes[off+5], bytes[off+6], bytes[off+7]);
      if (fourcc === "moof" || fourcc === "styp") return off;
      if (size < 8) break;
      off += size;
    }
    return 0;
  }

  function sameBytes(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }

  function ensure(hex) {
    const el = document.getElementById("harmony-screen-" + hex);
    if (!el) return null;
    let st = mgr[hex];
    if (st && st.el === el && st.ms && st.ms.readyState !== "closed") return st;
    // queue: segments in arrival order, each { id, bytes } where bytes is undefined while
    // its fetch runs and null if it failed. init: the init (ftyp+moov) the SourceBuffer was
    // last given. needKey: a frame was lost, so media waits for the next keyframe.
    st = { el, ms: null, sb: null, queue: [], init: null, needKey: true, lastId: 0 };
    mgr[hex] = st;
    // (Fullscreen is driven by the app via a CSS overlay + OS window — not the JS Fullscreen
    // API, which WKWebView blocks.)
    if (typeof MediaSource === "undefined" || !MediaSource.isTypeSupported(MIME)) return st;
    const ms = new MediaSource();
    st.ms = ms;
    el.muted = true;
    el.src = URL.createObjectURL(ms);
    ms.addEventListener("sourceopen", () => {
      try {
        const sb = ms.addSourceBuffer(MIME);
        try { sb.mode = "sequence"; } catch (e) {}
        sb.addEventListener("updateend", () => { syncLive(st); pump(st); });
        st.sb = sb;
        pump(st);
      } catch (e) {}
    });
    return st;
  }

  // Keep the playhead near the LIVE edge and bound the buffer. A live screen share should
  // show the newest frame; if the playhead drifts behind (bursty capture + fixed per-frame
  // durations), jump it forward, and evict the now-played buffer so memory + latency stay low.
  function syncLive(st) {
    try {
      const sb = st.sb, el = st.el, b = sb.buffered;
      if (!b.length) return;
      const end = b.end(b.length - 1);
      if (end - el.currentTime > 0.4) el.currentTime = Math.max(0, end - 0.05);
      // Evict already-played buffer (bound memory/latency), but KEEP MORE THAN ONE GOP
      // behind the playhead. The GOP is ~2 s (a periodic IDR every 2*fps frames), and a
      // live-edge seek (above) lands on the NEWEST frame — usually a P-frame up to ~2 s
      // past its keyframe. MSE must re-decode that GOP from its keyframe, so the keyframe
      // MUST still be buffered; evicting at 1.5 s dropped it mid-GOP and stalled playback
      // until the next IDR (the ~2 s freeze). Keep ~5 s (> 2 GOPs) so the seek target's
      // keyframe is always present. Guarded so a no-op remove can't loop on updateend.
      const cutoff = el.currentTime - 5.0;
      if (!sb.updating && cutoff > 0 && b.start(0) + 0.05 < cutoff) {
        try { sb.remove(0, cutoff); } catch (e) {}
      }
    } catch (e) {}
  }

  // What to append for one fetched segment, or null to skip it. A P-frame only decodes
  // against EVERY frame before it back to its keyframe, so the stream is appended strictly
  // in order and a lost frame (failed fetch, dropped backlog, refused append) skips media
  // until the next keyframe: a short freeze instead of a smeared, torn picture. A keyframe
  // segment carries the init (ftyp+moov+moof+mdat); the init is appended only when it
  // CHANGES (first keyframe, a new size, new SPS/PPS), since re-appending the same init
  // restarts the timeline (a visible flash); otherwise only its media is appended.
  function prepare(st, bytes) {
    const off = mediaStart(bytes);
    if (off > 0) {
      const init = bytes.subarray(0, off);
      st.needKey = false;
      if (sameBytes(init, st.init)) return bytes.subarray(off);
      st.init = init.slice();
      return bytes;
    }
    if (st.needKey || !st.init) return null;
    return bytes;
  }

  // Append the queue's head once its bytes are in and the SourceBuffer is free. Exactly one
  // append is in flight per sender; `updateend` calls back here for the next one.
  function pump(st) {
    while (st.sb && !st.sb.updating && st.queue.length > 0) {
      const head = st.queue[0];
      if (head.bytes === undefined) return; // still fetching; its arrival pumps again
      st.queue.shift();
      if (head.bytes === null) { st.needKey = true; continue; }
      const bytes = prepare(st, head.bytes);
      if (!bytes) continue;
      try {
        st.sb.appendBuffer(bytes);
      } catch (e) {
        st.needKey = true;
        continue;
      }
      const p = st.el.play(); if (p && p.catch) p.catch(() => {});
      return;
    }
  }

  window.harmonyScreen = {
    push: (hex, id) => {
      const st = ensure(hex);
      if (!st) return;
      // The store assigns ids in receive (capture/seq) order, so dropping any id that is
      // not strictly greater than the last keeps playback MONOTONIC — belt-and-suspenders
      // against an out-of-order push (the per-frame pushes are awaited in order upstream).
      if (id <= st.lastId) return;
      st.lastId = id;
      // Fetch at once (fetches overlap, so a slow one adds no delay to the next), but
      // append in push order: the entry keeps its place in the queue until its bytes land.
      const entry = { id, bytes: undefined };
      st.queue.push(entry);
      if (st.queue.length > QMAX) {
        st.queue.splice(0, st.queue.length - QMAX);
        st.needKey = true;
      }
      fetch("/harmony-screen/frame/" + id)
        .then((r) => (r.ok ? r.arrayBuffer() : null))
        .then((buf) => { entry.bytes = buf ? new Uint8Array(buf) : null; })
        .catch(() => { entry.bytes = null; })
        .then(() => pump(st));
    },
  };
})();
"#;

/// The app's [`ScreenBackend`]: hands the runner a real capture of the source the user
/// picked (a display or one window; macOS ScreenCaptureKit / Windows WGC), downscaled to the
/// chosen [`harmony_runner::ScreenQuality`] height + frame rate. The app only injects this
/// backend (and shows the Share control) where [`SCREEN_SHARE_SUPPORTED`]; elsewhere it
/// refuses.
pub(crate) struct AppScreenBackend;

impl ScreenBackend for AppScreenBackend {
    fn capture(
        &self,
        source: ShareSourceId,
        max_height: u32,
        fps: u32,
    ) -> Result<Box<dyn ScreenCapture + Send>, String> {
        #[cfg(target_os = "macos")]
        {
            harmony_screen::MacScreenCapture::new(source, max_height, fps)
                .map(|c| Box::new(c) as Box<dyn ScreenCapture + Send>)
                .map_err(|e| e.to_string())
        }
        #[cfg(target_os = "windows")]
        {
            harmony_screen::WinScreenCapture::new(source, max_height, fps)
                .map(|c| Box::new(c) as Box<dyn ScreenCapture + Send>)
                .map_err(|e| e.to_string())
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = (source, max_height, fps);
            Err("screen sharing is not supported on this system".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A frame inside the grace after a stop is ignored; at or past the grace, or with no
    /// stop on record, it is shown.
    #[test]
    fn stop_grace_window() {
        assert!(!frame_within_stop_grace(None, 5_000));
        assert!(frame_within_stop_grace(Some(5_000), 5_000));
        assert!(frame_within_stop_grace(
            Some(5_000),
            5_000 + SCREEN_STOP_GRACE_MS - 1
        ));
        assert!(!frame_within_stop_grace(
            Some(5_000),
            5_000 + SCREEN_STOP_GRACE_MS
        ));
        // A backwards clock stays inside the grace rather than underflowing.
        assert!(frame_within_stop_grace(Some(5_000), 4_000));
    }

    /// Run `SCREEN_MANAGER_JS` under Node against the fake webview in
    /// `screen_manager_test.js` (one scenario per call). Node is on every CI runner; a
    /// machine without it skips these checks with a note rather than failing.
    fn run_manager_scenario(scenario: &str) {
        let dir = std::env::temp_dir().join(format!(
            "harmony-screen-js-{}-{scenario}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let manager = dir.join("manager.js");
        std::fs::write(&manager, SCREEN_MANAGER_JS).expect("write manager");
        let harness = concat!(env!("CARGO_MANIFEST_DIR"), "/src/screen_manager_test.js");
        let out = match std::process::Command::new("node")
            .arg(harness)
            .arg(&manager)
            .arg(scenario)
            .output()
        {
            Ok(out) => out,
            Err(e) => {
                eprintln!("skipping {scenario}: node is not available ({e})");
                return;
            }
        };
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            out.status.success(),
            "{scenario}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The tearing Alex saw (2026-12-29): a frame arriving while the previous frame's fetch
    /// was still running started a second append; one of them was refused and its P-frame
    /// dropped, so every later frame decoded against the wrong picture until the next
    /// keyframe. Every frame must reach the decoder, in order.
    #[test]
    fn screen_share_never_drops_or_reorders_frames_when_fetches_overlap() {
        run_manager_scenario("overlapping_fetches");
        run_manager_scenario("out_of_order");
    }

    /// A frame that is lost anyway (a failed fetch) freezes the picture until the next
    /// keyframe instead of smearing it: the frames after the gap are not appended.
    #[test]
    fn screen_share_waits_for_a_keyframe_after_a_lost_frame() {
        run_manager_scenario("lost_frame");
    }

    /// A keyframe whose init differs (the shared window was resized) re-initializes the
    /// decoder; the same init again is not re-appended.
    #[test]
    fn screen_share_reinitializes_when_the_stream_changes_size() {
        run_manager_scenario("new_init");
    }
}
