//! Inline-media RENDER plumbing, app side (DEFERRED.md #38 — streamed inline media).
//!
//! Inline images/videos USED to render from a `data:{mime};base64,…` URI rebuilt PER
//! render, which capped inline preview at 16 MiB and bloated the webview. They now render
//! from a custom `harmony-file` asset protocol: the `<img>`/`<video>` `src` is
//! [`file_src`] and [`serve`] streams the blob bytes by hash straight from the local
//! store — no per-render base64, no inline cap, and a `<video>` issues HTTP `Range`
//! requests that read ONLY the requested byte span off disk (never the whole file).
//! Mirrors the `harmony-screen` protocol (see [`crate::screen`]).
//!
//! ## Why a path, not a `harmony-file://` scheme
//! `dioxus-desktop` 0.7's `use_asset_handler` does NOT register a `wry` custom scheme —
//! every handler is served on the app's own `dioxus://` origin and routed by the FIRST
//! path segment (see `dioxus_desktop::protocol::desktop_handler`). So the working screen
//! precedent fetches a root-relative `/harmony-screen/…`, and we do the same:
//! `/harmony-file/<base64url-mime>/<size>/<hex-hash>`. The mime rides the URL (base64url,
//! so it is always path-safe) because the runner returns only bytes — the handler needs
//! the declared mime to set `Content-Type`. The `size` (the `FileRef` byte length) rides
//! it too so the handler can resolve a `Range` and build the `206 Content-Range` total
//! WITHOUT first reading the blob; the store re-clamps every read to the real length.
//!
//! ## Threading + ranged reads (DEFERRED.md #24)
//! The handler runs on the webview thread and CANNOT read a Dioxus `Signal`, so it reads
//! the blob off-thread: it holds a thread-safe [`RunnerHandle`] populated when a session
//! unlocks, and spawns a task to read the bytes before responding (the asset handler runs
//! inside an entered tokio runtime). A `Range` request reads ONLY that span via
//! [`harmony_runner::RunnerHandle::read_blob_range`] (a genuine ranged disk read), so a
//! seeking `<video>` never buffers the whole file in RAM — there is NO whole-blob cache.
//! A request with no `Range` (an `<img>`, or a video's rare no-Range probe) reads the
//! whole blob via `file_bytes`, so it is refused (`413`) above
//! [`MAX_UNRANGED_READ_BYTES`]; the feed only renders an `<img>` up to that size, and a
//! `<video>` always sends a `Range`.
//!
//! The webview streaming itself is build-and-run validated (DEFERRED.md #16): only the
//! pure URL/`Range`/response math is unit-tested here.

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use dioxus::desktop::{wry, AssetRequest, RequestAsyncResponder};
use harmony_runner::{AvatarImage, RunnerHandle};

/// Content-Type used when the URL carries no decodable mime (best-effort; the hash is the
/// load-bearing part). The usual generic binary type.
const DEFAULT_MIME: &str = "application/octet-stream";

/// The most bytes ONE `206` response may carry. A media element's first request is
/// typically the OPEN-ended `Range: bytes=0-`, which resolves to the whole blob; capping
/// the served span (and signalling the real `/total`, so the client requests the next
/// window) keeps a large video bounded to this much RAM per in-flight response instead of
/// the whole file. 4 MiB is large enough for smooth progressive playback, small enough
/// that even several concurrent reads stay modest.
const MAX_RANGE_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

/// The largest blob a request WITHOUT a `Range` may read whole (DEFERRED.md #24). An
/// `<img>` never sends a `Range`, so this bounds the RAM one image render can take; the
/// feed shows a larger image as a Save card instead of previewing it inline. A request
/// whose URL carries no size is treated as over the cap.
pub(crate) const MAX_UNRANGED_READ_BYTES: u64 = 32 * 1024 * 1024;

/// Shared, thread-safe state for the `harmony-file` custom asset protocol. Holds the
/// [`RunnerHandle`] [`serve`] uses to read blob bytes off the webview thread (populated
/// once a session unlocks via [`Self::set_handle`]). No blob cache: a `Range` request
/// reads only its span off disk (DEFERRED.md #24), so repeat/seek requests never pin a
/// whole file in memory. `Clone` shares the one `Arc`; held by both the root component
/// (to set the handle) and the asset-handler closure.
#[derive(Clone)]
pub(crate) struct FileAssets(Arc<Inner>);

struct Inner {
    handle: Mutex<Option<RunnerHandle>>,
}

impl FileAssets {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Inner {
            handle: Mutex::new(None),
        }))
    }

    /// Record the live session's handle so the handler can read blobs. Called when a
    /// session unlocks; idempotent (a later session simply replaces it).
    pub(crate) fn set_handle(&self, handle: RunnerHandle) {
        *self.0.handle.lock().unwrap_or_else(|p| p.into_inner()) = Some(handle);
    }

    /// Clone the current handle, or `None` if no session has unlocked yet.
    pub(crate) fn handle(&self) -> Option<RunnerHandle> {
        self.0
            .handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

/// The `<img>`/`<video>` `src` that streams a blob by hash over the `harmony-file` asset
/// protocol: a root-relative path on the app origin (see module docs). The declared
/// `mime` rides the path base64url-encoded so it is always path-safe, and `size` (the
/// `FileRef` byte length) rides it so the handler can resolve a `Range` / `Content-Range`
/// total without reading the blob first.
pub(crate) fn file_src(hash: &[u8; 32], mime: &str, size: u64) -> String {
    format!(
        "/harmony-file/{}/{}/{}",
        encode_mime(mime),
        size,
        hash_to_hex(hash)
    )
}

/// The `src` an `<img>` renders a held avatar from: the same `harmony-file` asset path
/// as a file attachment, keyed by the avatar's content hash. Every avatar `<img>` of one
/// person therefore shares ONE short URL, so the webview fetches + decodes the image
/// once and reuses it, instead of each rendered avatar carrying a ~1.3x-size base64
/// `data:` copy of the bytes through the DOM (the old path). The bytes stay the
/// endpoint of the explicit blob fetch; nothing here re-propagates them.
pub(crate) fn avatar_src(image: &AvatarImage) -> String {
    file_src(&image.hash, image.mime.media_type(), u64::from(image.size))
}

/// The `src` a `<video>` preview of a held blob plays from. Linux streams it over the
/// loopback stream ([`crate::video_stream`]) because WebKitGTK cannot play media from a
/// custom scheme; macOS and Windows (and Linux if that stream failed to start) use the
/// same asset path as images.
pub(crate) fn video_src(hash: &[u8; 32], mime: &str, size: u64) -> String {
    #[cfg(target_os = "linux")]
    if let Some(src) = crate::video_stream::src(hash, mime, size) {
        return src;
    }
    file_src(hash, mime, size)
}

/// Serve a `/harmony-file/<b64-mime>/<size>/<hex>` request from the blob store — the
/// custom-protocol handler body. Parses the hash, mime + size, and an optional `Range`,
/// then responds 206 (a ranged read of JUST that span) or 200 (a whole-blob read when no
/// `Range` is sent), reading the bytes off the webview thread via the runner. A `Range`
/// request NEVER buffers the whole file (DEFERRED.md #24). Never panics: a bad hash → 400,
/// no session / unknown blob → 404, and a (practically impossible) builder error simply
/// drops the responder.
pub(crate) fn serve(assets: &FileAssets, request: &AssetRequest, responder: RequestAsyncResponder) {
    let path = request.uri().path();
    let Some(hash) = hash_from_path(path) else {
        respond_status(responder, 400);
        return;
    };
    let mime = mime_from_path(path);
    let total = size_from_path(path);
    let range_header = request
        .headers()
        .get(wry::http::header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let Some(handle) = assets.handle() else {
        respond_status(responder, 404);
        return;
    };

    // Resolve a single satisfiable byte range against the URL-declared total (the
    // FileRef size). A `<video>` always sends a `Range`, so it lands here and reads ONLY
    // the requested span; a missing/malformed `Range` (or an unknown total) falls through
    // to a full read. The store re-clamps every read to the real blob length.
    let ranged = total.and_then(|t| parse_range(range_header.as_deref(), t).map(|r| (r, t)));

    tokio::spawn(async move {
        match ranged {
            // Ranged read: only `[start, start + len)` is pulled off disk and held in
            // RAM, capped so an open-ended `bytes=0-` streams a window instead of whole.
            Some((r, total)) => {
                let len = (r.end - r.start + 1).min(MAX_RANGE_CHUNK_BYTES);
                match handle.read_blob_range(hash, r.start, len).await {
                    Ok(Some(bytes)) if !bytes.is_empty() => {
                        match build_partial(bytes, r.start, total, &mime) {
                            Some(resp) => responder.respond(resp),
                            None => respond_status(responder, 404),
                        }
                    }
                    // Present, but a range satisfiable against the declared total read
                    // nothing — only under a size mismatch; treat as unsatisfiable.
                    Ok(Some(_)) => respond_status(responder, 416),
                    // Absent blob or read error.
                    _ => respond_status(responder, 404),
                }
            }
            // No `Range`: a full read. Images are small; a `<video>` always sends a Range
            // so it never lands here and never buffers whole.
            None if !total.is_some_and(|t| t <= MAX_UNRANGED_READ_BYTES) => {
                respond_status(responder, 413);
            }
            None => match handle.file_bytes(hash).await {
                Ok(Some(bytes)) => {
                    if let Some(resp) = build_full(&bytes, &mime) {
                        responder.respond(resp);
                    }
                }
                _ => respond_status(responder, 404),
            },
        }
    });
}

/// A byte range to serve, inclusive of both ends and clamped to the body.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ByteRange {
    pub(crate) start: u64,
    pub(crate) end: u64,
}

/// Parse a single HTTP `Range` header value against a body of `total` bytes. Returns
/// `Some(range)` for a satisfiable single `bytes=start-end` / `bytes=start-` /
/// `bytes=-suffix`, clamped to the body; `None` to serve the FULL body (no header,
/// multiple ranges, a non-`bytes` unit, or anything malformed/unsatisfiable). Pure and
/// panic-free — the dispatch's "ignore/clamp malformed ranges to the full body".
pub(crate) fn parse_range(header: Option<&str>, total: u64) -> Option<ByteRange> {
    let spec = header?.trim().strip_prefix("bytes=")?;
    // Single range only; a comma means a multipart range we do not serve → full body.
    if spec.contains(',') {
        return None;
    }
    if total == 0 {
        return None;
    }
    let last = total - 1;
    let (start_s, end_s) = spec.split_once('-')?;
    let (start_s, end_s) = (start_s.trim(), end_s.trim());

    if start_s.is_empty() {
        // Suffix form `bytes=-N`: the last N bytes.
        let n: u64 = end_s.parse().ok()?;
        if n == 0 {
            return None;
        }
        return Some(ByteRange {
            start: total.saturating_sub(n),
            end: last,
        });
    }

    let start: u64 = start_s.parse().ok()?;
    if start > last {
        return None; // unsatisfiable → full body
    }
    let end = if end_s.is_empty() {
        last
    } else {
        end_s.parse::<u64>().ok()?.min(last)
    };
    if end < start {
        return None;
    }
    Some(ByteRange { start, end })
}

/// A full-body `200 OK`. `None` only on a (practically impossible) builder error.
fn build_full(bytes: &[u8], mime: &str) -> Option<wry::http::Response<Vec<u8>>> {
    wry::http::Response::builder()
        .status(200)
        .header("Content-Type", mime)
        .header("Accept-Ranges", "bytes")
        .header("Content-Length", bytes.len().to_string())
        .body(bytes.to_vec())
        .ok()
}

/// A `206 Partial Content` whose body is the ALREADY-ranged `bytes` for
/// `[start, start + bytes.len())` of a `total`-byte blob. `bytes` come straight from a
/// ranged disk read (never the whole blob), so the body is moved in as-is and the range
/// `end` is derived from its length — keeping `Content-Range` / `Content-Length` exactly
/// consistent with the body even if the declared total ever disagreed with the real one.
/// `None` only on an empty body or a (practically impossible) builder error.
fn build_partial(
    bytes: Vec<u8>,
    start: u64,
    total: u64,
    mime: &str,
) -> Option<wry::http::Response<Vec<u8>>> {
    let len = bytes.len() as u64;
    let end = start.checked_add(len)?.checked_sub(1)?;
    wry::http::Response::builder()
        .status(206)
        .header("Content-Type", mime)
        .header("Accept-Ranges", "bytes")
        .header("Content-Range", format!("bytes {start}-{end}/{total}"))
        .header("Content-Length", len.to_string())
        .body(bytes)
        .ok()
}

/// Send a bodyless status response (e.g. 400/404). Drops the responder on a builder error.
fn respond_status(responder: RequestAsyncResponder, status: u16) {
    if let Ok(resp) = wry::http::Response::builder()
        .status(status)
        .body(Vec::new())
    {
        responder.respond(resp);
    }
}

/// The non-empty path segments of a `harmony-file` request, in order. A well-formed
/// request is `["harmony-file", <b64-mime>, <size>, <hex-hash>]`; tolerant of a trailing
/// slash (empties are dropped).
fn segments(path: &str) -> Vec<&str> {
    path.split('/').filter(|s| !s.is_empty()).collect()
}

/// Parse the 32-byte blob hash from a `harmony-file` request path: the LAST non-empty
/// path segment, decoded as exactly 64 hex chars. `None` for anything else (→ a 400,
/// never a panic).
pub(crate) fn hash_from_path(path: &str) -> Option<[u8; 32]> {
    hash_from_hex(segments(path).last()?)
}

/// Parse the declared blob byte length carried in the path: the SECOND-to-last non-empty
/// segment (before the hash). `None` if missing/garbled — the handler then serves a full
/// read rather than a ranged one.
pub(crate) fn size_from_path(path: &str) -> Option<u64> {
    let segs = segments(path);
    let n = segs.len();
    if n < 2 {
        return None;
    }
    segs[n - 2].parse::<u64>().ok()
}

/// Decode the file mime carried in the path: the THIRD-to-last non-empty segment (before
/// `<size>/<hash>`), base64url(no-pad)-encoded so it is always path-safe. Falls back to
/// [`DEFAULT_MIME`] on a missing/garbled segment (Content-Type is best-effort).
pub(crate) fn mime_from_path(path: &str) -> String {
    let segs = segments(path);
    let n = segs.len();
    if n < 3 {
        return DEFAULT_MIME.to_string();
    }
    decode_mime(segs[n - 3]).unwrap_or_else(|| DEFAULT_MIME.to_string())
}

/// base64url(no-pad)-encode a mime for a path segment. Empty mime encodes the default so
/// the path never collapses an empty segment (which would misalign the parse).
fn encode_mime(mime: &str) -> String {
    let mime = if mime.is_empty() { DEFAULT_MIME } else { mime };
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mime)
}

/// Inverse of [`encode_mime`]: `None` on a non-base64 / non-UTF-8 / empty segment.
fn decode_mime(seg: &str) -> Option<String> {
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(seg)
        .ok()?;
    let s = String::from_utf8(raw).ok()?;
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Lower-hex of a 32-byte blob hash (64 chars). Inverse of [`hash_from_hex`].
pub(crate) fn hash_to_hex(hash: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in hash {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Decode exactly 64 lower/upper-hex chars into a 32-byte hash; `None` otherwise.
fn hash_from_hex(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = hex.get(i * 2..i * 2 + 2)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An avatar renders from the SAME `harmony-file` path a file does, keyed by its
    /// content hash: the handler parses back exactly the hash, mime and size.
    #[test]
    fn avatar_src_round_trips_through_the_file_path() {
        let image = AvatarImage {
            mime: harmony_core_types::AvatarMime::Webp,
            hash: [0xab; 32],
            size: 4321,
        };
        let src = avatar_src(&image);
        assert!(src.starts_with("/harmony-file/"));
        assert_eq!(hash_from_path(&src), Some([0xab; 32]));
        assert_eq!(mime_from_path(&src), "image/webp");
        assert_eq!(size_from_path(&src), Some(4321));
        // Same image => same URL, so the webview loads + decodes it once.
        assert_eq!(src, avatar_src(&image.clone()));
    }

    #[test]
    fn range_absent_serves_full() {
        assert_eq!(parse_range(None, 1000), None);
    }

    #[test]
    fn range_explicit_start_end() {
        assert_eq!(
            parse_range(Some("bytes=0-99"), 1000),
            Some(ByteRange { start: 0, end: 99 })
        );
        assert_eq!(
            parse_range(Some("bytes=200-499"), 1000),
            Some(ByteRange {
                start: 200,
                end: 499
            })
        );
    }

    #[test]
    fn range_open_ended_runs_to_last_byte() {
        assert_eq!(
            parse_range(Some("bytes=100-"), 1000),
            Some(ByteRange {
                start: 100,
                end: 999
            })
        );
    }

    #[test]
    fn range_suffix_is_last_n_bytes() {
        assert_eq!(
            parse_range(Some("bytes=-50"), 1000),
            Some(ByteRange {
                start: 950,
                end: 999
            })
        );
        // Suffix larger than the body clamps to the whole body.
        assert_eq!(
            parse_range(Some("bytes=-5000"), 1000),
            Some(ByteRange { start: 0, end: 999 })
        );
    }

    #[test]
    fn range_end_is_clamped_to_body() {
        assert_eq!(
            parse_range(Some("bytes=900-5000"), 1000),
            Some(ByteRange {
                start: 900,
                end: 999
            })
        );
    }

    #[test]
    fn range_malformed_falls_back_to_full() {
        for h in [
            "bytes=abc",     // non-numeric
            "bytes=10-5",    // reversed
            "bytes=0-1,4-5", // multipart
            "items=0-1",     // wrong unit
            "0-1",           // missing unit
            "bytes=2000-",   // start past end
            "bytes=-0",      // empty suffix
            "bytes=",        // empty spec
        ] {
            assert_eq!(
                parse_range(Some(h), 1000),
                None,
                "expected full body for {h:?}"
            );
        }
        // A range against an empty body is never satisfiable.
        assert_eq!(parse_range(Some("bytes=0-0"), 0), None);
    }

    #[test]
    fn partial_response_has_correct_range_math() {
        // The handler passes the EXACT ranged bytes (already read for the span); the
        // builder derives `end` + Content-Length from the body length, against the
        // declared total. Mirror a range of 10-19 over a 256-byte blob.
        let body: Vec<u8> = (10u8..=19).collect();
        let resp = build_partial(body.clone(), 10, 256, "video/mp4").expect("response");
        assert_eq!(resp.status().as_u16(), 206);
        assert_eq!(
            resp.headers()
                .get("Content-Range")
                .and_then(|v| v.to_str().ok()),
            Some("bytes 10-19/256")
        );
        assert_eq!(
            resp.headers()
                .get("Content-Length")
                .and_then(|v| v.to_str().ok()),
            Some("10")
        );
        assert_eq!(
            resp.headers()
                .get("Accept-Ranges")
                .and_then(|v| v.to_str().ok()),
            Some("bytes")
        );
        assert_eq!(resp.body(), &body);
    }

    #[test]
    fn full_response_advertises_ranges() {
        let body = vec![7u8; 42];
        let resp = build_full(&body, "image/png").expect("response");
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(
            resp.headers()
                .get("Content-Length")
                .and_then(|v| v.to_str().ok()),
            Some("42")
        );
        assert_eq!(
            resp.headers()
                .get("Accept-Ranges")
                .and_then(|v| v.to_str().ok()),
            Some("bytes")
        );
        assert_eq!(resp.body().len(), 42);
    }

    #[test]
    fn hash_round_trips_through_hex() {
        let mut hash = [0u8; 32];
        for (i, b) in hash.iter_mut().enumerate() {
            *b = i as u8;
        }
        let hex = hash_to_hex(&hash);
        assert_eq!(hex.len(), 64);
        assert_eq!(hash_from_hex(&hex), Some(hash));
        // Uppercase is accepted too.
        assert_eq!(hash_from_hex(&hex.to_uppercase()), Some(hash));
    }

    #[test]
    fn hash_from_hex_rejects_bad_input() {
        assert_eq!(hash_from_hex(""), None);
        assert_eq!(hash_from_hex("00"), None); // too short
        assert_eq!(hash_from_hex(&"z".repeat(64)), None); // non-hex
        assert_eq!(hash_from_hex(&"0".repeat(63)), None); // odd/short length
        assert_eq!(hash_from_hex(&"0".repeat(66)), None); // too long
    }

    #[test]
    fn url_round_trips_hash_mime_and_size() {
        let hash = [0xabu8; 32];
        let src = file_src(&hash, "video/mp4", 123_456);
        assert!(src.starts_with("/harmony-file/"));
        assert_eq!(hash_from_path(&src), Some(hash));
        assert_eq!(mime_from_path(&src), "video/mp4");
        assert_eq!(size_from_path(&src), Some(123_456));
    }

    #[test]
    fn url_handles_plus_in_mime() {
        let hash = [1u8; 32];
        let src = file_src(&hash, "image/svg+xml", 42);
        assert_eq!(hash_from_path(&src), Some(hash));
        assert_eq!(mime_from_path(&src), "image/svg+xml");
        assert_eq!(size_from_path(&src), Some(42));
    }

    #[test]
    fn empty_mime_falls_back_to_default() {
        let hash = [2u8; 32];
        let src = file_src(&hash, "", 7);
        assert_eq!(hash_from_path(&src), Some(hash));
        assert_eq!(mime_from_path(&src), DEFAULT_MIME);
        assert_eq!(size_from_path(&src), Some(7));
    }

    #[test]
    fn path_parse_tolerates_trailing_slash() {
        let hash = [3u8; 32];
        let src = format!("{}/", file_src(&hash, "image/png", 99));
        assert_eq!(hash_from_path(&src), Some(hash));
        assert_eq!(mime_from_path(&src), "image/png");
        assert_eq!(size_from_path(&src), Some(99));
    }

    #[test]
    fn bad_path_yields_no_hash() {
        assert_eq!(hash_from_path("/harmony-file/"), None);
        assert_eq!(hash_from_path("/harmony-file/notahash"), None);
        // Too few segments / a non-numeric size: mime defaults and size is unknown
        // (the handler then serves a full read instead of a ranged one).
        assert_eq!(mime_from_path("/harmony-file/deadbeef"), DEFAULT_MIME);
        assert_eq!(size_from_path("/harmony-file/deadbeef"), None);
        assert_eq!(size_from_path("/harmony-file/notanumber/abc"), None);
    }
}
