//! Inline-media RENDER plumbing, app side (DEFERRED.md #38 — streamed inline media).
//!
//! Inline images/videos USED to render from a `data:{mime};base64,…` URI built by
//! [`crate::profile::file_data_uri`] and cloned PER render, which capped inline preview at
//! 16 MiB ([`crate::INLINE_RENDER_MAX_BYTES`]) and bloated the webview. They now render
//! from a custom `harmony-file` asset protocol: the `<img>`/`<video>` `src` is
//! [`file_src`] and [`serve`] streams the blob bytes by hash straight from the local
//! store — no per-render base64, no inline cap, and a `<video>` can issue HTTP `Range`
//! requests to seek without buffering the whole file. Mirrors the `harmony-screen`
//! protocol (see [`crate::screen`]).
//!
//! ## Why a path, not a `harmony-file://` scheme
//! `dioxus-desktop` 0.7's `use_asset_handler` does NOT register a `wry` custom scheme —
//! every handler is served on the app's own `dioxus://` origin and routed by the FIRST
//! path segment (see `dioxus_desktop::protocol::desktop_handler`). So the working screen
//! precedent fetches a root-relative `/harmony-screen/…`, and we do the same:
//! `/harmony-file/<base64url-mime>/<hex-hash>`. The mime rides the URL (base64url, so it
//! is always path-safe) because [`harmony_runner::RunnerHandle::file_bytes`] returns only
//! bytes — the handler needs the declared mime to set `Content-Type`.
//!
//! ## Threading
//! The handler runs on the webview thread and CANNOT read a Dioxus `Signal`, so it reads
//! the blob off-thread: it holds a thread-safe [`RunnerHandle`] populated when a session
//! unlocks, and on a cache miss spawns a task that calls `file_bytes(hash).await` before
//! responding (the asset handler runs inside an entered tokio runtime). A small bounded
//! cache serves a `<video>`'s many `Range` requests for one file from memory.
//!
//! The webview streaming itself is build-and-run validated (DEFERRED.md #16): only the
//! pure URL/`Range`/response math is unit-tested here.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use dioxus::desktop::{wry, AssetRequest, RequestAsyncResponder};
use harmony_runner::RunnerHandle;

/// Total bytes the in-handler cache may hold before evicting the oldest file. A
/// `<video>` issues many `Range` requests for one file; caching the whole blob once (per
/// hash) serves them all from memory. Bounded so we never pin many large files at once:
/// ~64 MiB is a couple of typical preview files, well under the 150 MiB send cap. A
/// single file larger than this is still served (alone), just re-read when next evicted —
/// a true ranged DISK read is the deeper follow-up (DEFERRED.md #38).
const FILE_CACHE_BUDGET_BYTES: usize = 64 * 1024 * 1024;

/// Content-Type used when the URL carries no decodable mime (best-effort; the hash is the
/// load-bearing part). Matches the empty-mime fallback in [`crate::profile::file_data_uri`].
const DEFAULT_MIME: &str = "application/octet-stream";

/// Shared, thread-safe state for the `harmony-file` custom asset protocol. Holds the
/// [`RunnerHandle`] [`serve`] uses to read blob bytes off the webview thread (populated
/// once a session unlocks via [`Self::set_handle`]), plus a small bounded cache so
/// repeat/`Range` requests for one file serve from memory. `Clone` shares the one `Arc`;
/// held by both the root component (to set the handle) and the asset-handler closure.
#[derive(Clone)]
pub(crate) struct FileAssets(Arc<Inner>);

struct Inner {
    handle: Mutex<Option<RunnerHandle>>,
    cache: Mutex<Cache>,
}

/// A bounded, recency-ordered cache of whole blobs (front = oldest). Bytes are
/// `Arc`-shared so a lookup is a cheap refcount bump; the response copies only the
/// requested range out.
struct Cache {
    entries: VecDeque<([u8; 32], Arc<Vec<u8>>)>,
    total: usize,
}

impl FileAssets {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Inner {
            handle: Mutex::new(None),
            cache: Mutex::new(Cache {
                entries: VecDeque::new(),
                total: 0,
            }),
        }))
    }

    /// Record the live session's handle so the handler can read blobs. Called when a
    /// session unlocks; idempotent (a later session simply replaces it).
    pub(crate) fn set_handle(&self, handle: RunnerHandle) {
        *self.0.handle.lock().unwrap_or_else(|p| p.into_inner()) = Some(handle);
    }

    /// Clone the current handle, or `None` if no session has unlocked yet.
    fn handle(&self) -> Option<RunnerHandle> {
        self.0
            .handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Cached bytes for `hash`, if present (refreshing recency to the back).
    fn cache_get(&self, hash: &[u8; 32]) -> Option<Arc<Vec<u8>>> {
        let mut c = self.0.cache.lock().unwrap_or_else(|p| p.into_inner());
        let pos = c.entries.iter().position(|(h, _)| h == hash)?;
        let entry = c.entries.remove(pos)?;
        let bytes = Arc::clone(&entry.1);
        c.entries.push_back(entry);
        Some(bytes)
    }

    /// Insert bytes for `hash`, evicting the oldest entries past the size budget. Keeps
    /// at least one entry so a single over-budget file is still served. Never panics.
    fn cache_put(&self, hash: [u8; 32], bytes: Arc<Vec<u8>>) {
        let mut c = self.0.cache.lock().unwrap_or_else(|p| p.into_inner());
        // Replace any existing entry for the same hash (avoid double-counting its size).
        if let Some(pos) = c.entries.iter().position(|(h, _)| *h == hash) {
            if let Some(old) = c.entries.remove(pos) {
                c.total = c.total.saturating_sub(old.1.len());
            }
        }
        c.total = c.total.saturating_add(bytes.len());
        c.entries.push_back((hash, bytes));
        while c.total > FILE_CACHE_BUDGET_BYTES && c.entries.len() > 1 {
            if let Some(old) = c.entries.pop_front() {
                c.total = c.total.saturating_sub(old.1.len());
            }
        }
    }
}

/// The `<img>`/`<video>` `src` that streams a blob by hash over the `harmony-file` asset
/// protocol: a root-relative path on the app origin (see module docs). The declared
/// `mime` rides the path base64url-encoded so it is always path-safe.
pub(crate) fn file_src(hash: &[u8; 32], mime: &str) -> String {
    format!("/harmony-file/{}/{}", encode_mime(mime), hash_to_hex(hash))
}

/// Serve a `/harmony-file/<b64-mime>/<hex>` request from the blob store — the
/// custom-protocol handler body. Parses the hash + an optional `Range`, then responds
/// 200 (full) or 206 (partial), reading the blob off the webview thread via the runner.
/// Never panics: a bad hash → 400, no session / unknown blob → 404, and a (practically
/// impossible) response-builder error simply drops the responder.
pub(crate) fn serve(assets: &FileAssets, request: &AssetRequest, responder: RequestAsyncResponder) {
    let path = request.uri().path();
    let Some(hash) = hash_from_path(path) else {
        respond_status(responder, 400);
        return;
    };
    let mime = mime_from_path(path);
    let range = request
        .headers()
        .get(wry::http::header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    // Cache hit: respond inline, no runner round-trip / spawn.
    if let Some(bytes) = assets.cache_get(&hash) {
        respond_bytes(responder, bytes.as_slice(), range.as_deref(), &mime);
        return;
    }

    // Cache miss: need the live session's handle to read the blob.
    let Some(handle) = assets.handle() else {
        respond_status(responder, 404);
        return;
    };
    let assets = assets.clone();
    tokio::spawn(async move {
        match handle.file_bytes(hash).await {
            Ok(Some(bytes)) => {
                let bytes = Arc::new(bytes);
                assets.cache_put(hash, Arc::clone(&bytes));
                respond_bytes(responder, bytes.as_slice(), range.as_deref(), &mime);
            }
            _ => respond_status(responder, 404),
        }
    });
}

/// A byte range to serve, inclusive of both ends and clamped to the body.
#[derive(Debug, PartialEq, Eq)]
struct ByteRange {
    start: u64,
    end: u64,
}

/// Parse a single HTTP `Range` header value against a body of `total` bytes. Returns
/// `Some(range)` for a satisfiable single `bytes=start-end` / `bytes=start-` /
/// `bytes=-suffix`, clamped to the body; `None` to serve the FULL body (no header,
/// multiple ranges, a non-`bytes` unit, or anything malformed/unsatisfiable). Pure and
/// panic-free — the dispatch's "ignore/clamp malformed ranges to the full body".
fn parse_range(header: Option<&str>, total: u64) -> Option<ByteRange> {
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

/// Build + send a 200 (full) or 206 (partial) response carrying (a slice of) `bytes`,
/// with the `Range`/`Content-*` headers a `<video>` needs to seek.
fn respond_bytes(responder: RequestAsyncResponder, bytes: &[u8], range: Option<&str>, mime: &str) {
    let resp = match parse_range(range, bytes.len() as u64) {
        Some(r) => build_partial(bytes, &r, mime),
        None => build_full(bytes, mime),
    };
    if let Some(resp) = resp {
        responder.respond(resp);
    }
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

/// A `206 Partial Content` carrying `bytes[start..=end]`, with `Content-Range`. Falls
/// back to `None` if the (already-clamped) range cannot index the slice.
fn build_partial(bytes: &[u8], r: &ByteRange, mime: &str) -> Option<wry::http::Response<Vec<u8>>> {
    let total = bytes.len() as u64;
    let start = usize::try_from(r.start).ok()?;
    let end = usize::try_from(r.end).ok()?;
    let slice = bytes.get(start..=end)?.to_vec();
    wry::http::Response::builder()
        .status(206)
        .header("Content-Type", mime)
        .header("Accept-Ranges", "bytes")
        .header(
            "Content-Range",
            format!("bytes {}-{}/{}", r.start, r.end, total),
        )
        .header("Content-Length", slice.len().to_string())
        .body(slice)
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

/// Parse the 32-byte blob hash from a `harmony-file` request path: the LAST non-empty
/// path segment, decoded as exactly 64 hex chars. `None` for anything else (→ a 400,
/// never a panic).
fn hash_from_path(path: &str) -> Option<[u8; 32]> {
    let seg = path.split('/').rfind(|s| !s.is_empty())?;
    hash_from_hex(seg)
}

/// Decode the file mime carried in the path: the SECOND-to-last non-empty segment,
/// base64url(no-pad)-encoded so it is always path-safe. Falls back to [`DEFAULT_MIME`] on
/// a missing/garbled segment (Content-Type is best-effort).
fn mime_from_path(path: &str) -> String {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let n = segs.len();
    if n < 2 {
        return DEFAULT_MIME.to_string();
    }
    decode_mime(segs[n - 2]).unwrap_or_else(|| DEFAULT_MIME.to_string())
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
fn hash_to_hex(hash: &[u8; 32]) -> String {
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
        let body: Vec<u8> = (0..=255u16).map(|b| b as u8).collect(); // 256 bytes
        let r = parse_range(Some("bytes=10-19"), body.len() as u64).expect("range");
        let resp = build_partial(&body, &r, "video/mp4").expect("response");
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
        assert_eq!(resp.body(), &(10u8..=19).collect::<Vec<u8>>());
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
    fn url_round_trips_hash_and_mime() {
        let hash = [0xabu8; 32];
        let src = file_src(&hash, "video/mp4");
        assert!(src.starts_with("/harmony-file/"));
        assert_eq!(hash_from_path(&src), Some(hash));
        assert_eq!(mime_from_path(&src), "video/mp4");
    }

    #[test]
    fn url_handles_plus_in_mime() {
        let hash = [1u8; 32];
        let src = file_src(&hash, "image/svg+xml");
        assert_eq!(hash_from_path(&src), Some(hash));
        assert_eq!(mime_from_path(&src), "image/svg+xml");
    }

    #[test]
    fn empty_mime_falls_back_to_default() {
        let hash = [2u8; 32];
        let src = file_src(&hash, "");
        assert_eq!(hash_from_path(&src), Some(hash));
        assert_eq!(mime_from_path(&src), DEFAULT_MIME);
    }

    #[test]
    fn path_parse_tolerates_trailing_slash() {
        let hash = [3u8; 32];
        let src = format!("{}/", file_src(&hash, "image/png"));
        assert_eq!(hash_from_path(&src), Some(hash));
        assert_eq!(mime_from_path(&src), "image/png");
    }

    #[test]
    fn bad_path_yields_no_hash() {
        assert_eq!(hash_from_path("/harmony-file/"), None);
        assert_eq!(hash_from_path("/harmony-file/notahash"), None);
        assert_eq!(mime_from_path("/harmony-file/deadbeef"), DEFAULT_MIME);
    }

    #[test]
    fn cache_evicts_past_budget_but_keeps_one() {
        let assets = FileAssets::new();
        let big = Arc::new(vec![0u8; FILE_CACHE_BUDGET_BYTES + 10]);
        assets.cache_put([1u8; 32], Arc::clone(&big));
        // A single over-budget file is kept (we never evict the last entry).
        assert!(assets.cache_get(&[1u8; 32]).is_some());
        // Adding a second file evicts the oldest to get back under budget.
        assets.cache_put([2u8; 32], Arc::new(vec![0u8; 16]));
        assert!(assets.cache_get(&[1u8; 32]).is_none());
        assert!(assets.cache_get(&[2u8; 32]).is_some());
    }

    #[test]
    fn cache_replaces_same_hash_without_double_counting() {
        let assets = FileAssets::new();
        assets.cache_put([9u8; 32], Arc::new(vec![0u8; 100]));
        assets.cache_put([9u8; 32], Arc::new(vec![0u8; 200]));
        let got = assets.cache_get(&[9u8; 32]).expect("present");
        assert_eq!(got.len(), 200);
    }
}
