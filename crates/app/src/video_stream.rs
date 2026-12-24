//! Linux-only LOOPBACK stream for inline `<video>` previews.
//!
//! Every other inline file renders from the `harmony-file` asset path on the app's
//! `dioxus://` origin ([`crate::file_asset`]). On Linux that fails for `<video>`:
//! WebKitGTK's GStreamer media player cannot load a source from a custom URI scheme
//! (WebKit bug 146351, <https://bugs.webkit.org/show_bug.cgi?id=146351>), so every
//! video showed a black "cannot play" box even though the handler answered each `Range`
//! correctly. Images, avatars and `fetch()` are unaffected; macOS (WKWebView) and Windows
//! (WebView2) are unaffected and keep the asset path.
//!
//! So on Linux the app also listens on `127.0.0.1:<random port>` and a `<video>` points
//! at `http://127.0.0.1:<port>/<token>/harmony-file/<b64-mime>/<size>/<hex>` (the same
//! path shape as [`crate::file_asset::file_src`], behind a secret prefix). Rules:
//! - Bound to IPv4 LOOPBACK only; nothing off the machine can connect.
//! - Every request must start with the per-launch 256-bit random TOKEN (OS RNG), so
//!   another local user's process or a web page in a browser cannot read blobs by hash.
//!   A request without it gets a bare 404.
//! - Only `GET` / `HEAD` of a held blob, by the hash in the path. Nothing else is served.
//! - Memory stays bounded whatever the file size: the requested span (the whole file
//!   when there is no `Range`) is written in [`STREAM_CHUNK_BYTES`] reads off disk
//!   ([`harmony_runner::RunnerHandle::read_blob_range`]), each sent before the next is
//!   read, so TCP back-pressure paces the disk reads and a 300 MiB video never sits in RAM.
//! - At most [`MAX_CONNECTIONS`] at once; a request head must arrive within
//!   [`HEAD_TIMEOUT`] and fit in [`MAX_HEAD_BYTES`]. One request per connection
//!   (`Connection: close`).
//!
//! The parsing and planning are pure and unit-tested below; the socket loop is
//! build-and-run verified (two app instances on Linux).

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::file_asset::{self, FileAssets};

/// Bytes read off disk and written per step while streaming a response.
const STREAM_CHUNK_BYTES: u64 = 1024 * 1024;
/// The most bytes a request head (request line + headers) may take.
const MAX_HEAD_BYTES: usize = 8 * 1024;
/// How long a client has to send its request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// The most connections served at once; more are closed at once.
const MAX_CONNECTIONS: usize = 16;

/// `http://127.0.0.1:<port>/<token>`, set once the listener is bound.
static BASE: OnceLock<String> = OnceLock::new();

/// The `src` for a `<video>` preview of a held blob, or `None` when the loopback stream
/// is not running (then the caller uses the asset path).
pub(crate) fn src(hash: &[u8; 32], mime: &str, size: u64) -> Option<String> {
    BASE.get()
        .map(|base| format!("{base}{}", file_asset::file_src(hash, mime, size)))
}

/// Start the loopback stream once per process. Idempotent; a failure is logged and
/// leaves videos on the asset path (which cannot play on Linux, but nothing breaks).
/// Must be called with a tokio runtime entered (the Dioxus desktop renderer's).
pub(crate) fn start(assets: FileAssets) {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }
    if let Err(e) = try_start(assets) {
        tracing::warn!("video preview stream not started: {e}");
    }
}

fn try_start(assets: FileAssets) -> Result<(), String> {
    let runtime = tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
    let token = random_token()?;
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let token = Arc::<str>::from(token);
    let base = format!("http://127.0.0.1:{port}/{token}");
    runtime.spawn(async move {
        let listener = match TcpListener::from_std(listener) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!("video preview stream: {e}");
                return;
            }
        };
        // Publish the URL only once the listener can accept.
        let _ = BASE.set(base);
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                drop(stream); // too many at once
                continue;
            };
            let assets = assets.clone();
            let token = Arc::clone(&token);
            tokio::spawn(async move {
                serve_connection(stream, &assets, &token).await;
                drop(permit);
            });
        }
    });
    Ok(())
}

/// 32 random bytes from the OS, lower-hex.
fn random_token() -> Result<String, String> {
    use rand_core::RngCore as _;
    let mut bytes = [0u8; 32];
    rand_core::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| e.to_string())?;
    Ok(file_asset::hash_to_hex(&bytes))
}

/// Serve ONE request on `stream`, then close it. Errors (a client that went away, a
/// blob that vanished) just end the connection.
async fn serve_connection(mut stream: TcpStream, assets: &FileAssets, token: &str) {
    let Ok(Some(head)) = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut stream)).await else {
        return;
    };
    let request = match parse_request(&head, token) {
        Ok(r) => r,
        Err(status) => {
            let _ = stream.write_all(status_only(status).as_bytes()).await;
            return;
        }
    };
    let Some(handle) = assets.handle() else {
        let _ = stream.write_all(status_only(404).as_bytes()).await;
        return;
    };
    let (Some(hash), Some(total)) = (
        file_asset::hash_from_path(&request.path),
        file_asset::size_from_path(&request.path),
    ) else {
        let _ = stream.write_all(status_only(404).as_bytes()).await;
        return;
    };
    let mime = header_safe_mime(&file_asset::mime_from_path(&request.path));
    let Some(plan) = plan(total, request.range.as_deref()) else {
        let _ = stream.write_all(status_only(416).as_bytes()).await;
        return;
    };

    // Read the first chunk BEFORE the head, so an unknown blob is a clean 404.
    let first_len = plan.len().min(STREAM_CHUNK_BYTES);
    let first = match handle.read_blob_range(hash, plan.start, first_len).await {
        Ok(Some(bytes)) if !bytes.is_empty() => bytes,
        _ => {
            let _ = stream.write_all(status_only(404).as_bytes()).await;
            return;
        }
    };
    if stream
        .write_all(response_head(&plan, &mime).as_bytes())
        .await
        .is_err()
        || request.head_only
    {
        return;
    }
    let mut sent = first.len() as u64;
    if stream.write_all(&first).await.is_err() {
        return;
    }
    drop(first);
    while sent < plan.len() {
        let want = (plan.len() - sent).min(STREAM_CHUNK_BYTES);
        let chunk = match handle.read_blob_range(hash, plan.start + sent, want).await {
            Ok(Some(bytes)) if !bytes.is_empty() => bytes,
            // The blob is shorter than its FileRef said, or went away: stop. The client
            // sees a short body and retries or gives up.
            _ => return,
        };
        sent += chunk.len() as u64;
        if stream.write_all(&chunk).await.is_err() {
            return; // the player seeked or closed
        }
    }
    let _ = stream.flush().await;
}

/// Read up to the end of the request head (`\r\n\r\n`). `None` if the client closes
/// first or the head exceeds [`MAX_HEAD_BYTES`]. Bytes after the head (a body) are
/// ignored: only `GET`/`HEAD` are served.
async fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = find_head_end(&buf) {
            buf.truncate(end);
            return String::from_utf8(buf).ok();
        }
        if buf.len() > MAX_HEAD_BYTES {
            return None;
        }
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// A parsed request we will serve.
#[derive(Debug, PartialEq, Eq)]
struct Request {
    /// `HEAD`: send the head only.
    head_only: bool,
    /// The path after the token: `/harmony-file/<b64-mime>/<size>/<hex>`.
    path: String,
    /// The `Range` header value, if any.
    range: Option<String>,
}

/// Parse a request head. `Err(status)` for anything we do not serve: 405 for a method
/// other than GET/HEAD, 404 for a path without the token or of the wrong shape, 400 for
/// a malformed request line.
fn parse_request(head: &str, token: &str) -> Result<Request, u16> {
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(400u16)?;
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(400);
    };
    if !version.starts_with("HTTP/1.") {
        return Err(400);
    }
    let head_only = match method {
        "GET" => false,
        "HEAD" => true,
        _ => return Err(405),
    };
    // Drop any query string; the path carries everything.
    let target = target.split('?').next().unwrap_or("");
    let rest = target
        .strip_prefix('/')
        .and_then(|t| t.split_once('/'))
        .filter(|(given, _)| tokens_match(given, token))
        .map(|(_, rest)| format!("/{rest}"))
        .ok_or(404u16)?;
    let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() != 4 || segs[0] != "harmony-file" {
        return Err(404);
    }
    let range = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("range"))
        .map(|(_, value)| value.trim().to_owned());
    Ok(Request {
        head_only,
        path: rest,
        range,
    })
}

/// Compare the given token to ours without stopping at the first difference.
fn tokens_match(given: &str, ours: &str) -> bool {
    given.len() == ours.len()
        && given
            .bytes()
            .zip(ours.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// What to send: bytes `start..=end` of a `total`-byte blob, as a 206 or a 200.
#[derive(Debug, PartialEq, Eq)]
struct Plan {
    partial: bool,
    start: u64,
    end: u64,
    total: u64,
}

impl Plan {
    fn len(&self) -> u64 {
        self.end - self.start + 1
    }
}

/// Decide the span to send. A satisfiable single `Range` is a 206 of that span; no
/// `Range` (or one [`file_asset::parse_range`] rejects) is a 200 of the whole blob,
/// still streamed in chunks. `None` (a 416) only for an empty blob.
fn plan(total: u64, range: Option<&str>) -> Option<Plan> {
    if total == 0 {
        return None;
    }
    Some(match file_asset::parse_range(range, total) {
        Some(r) => Plan {
            partial: true,
            start: r.start,
            end: r.end,
            total,
        },
        None => Plan {
            partial: false,
            start: 0,
            end: total - 1,
            total,
        },
    })
}

/// The response head for `plan`.
fn response_head(plan: &Plan, mime: &str) -> String {
    let mut head = if plan.partial {
        format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\n",
            plan.start, plan.end, plan.total
        )
    } else {
        "HTTP/1.1 200 OK\r\n".to_owned()
    };
    head.push_str(&format!(
        "Content-Type: {mime}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n",
        plan.len()
    ));
    head
}

/// A bodyless response with `status`.
fn status_only(status: u16) -> String {
    let reason = match status {
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        416 => "Range Not Satisfiable",
        _ => "Error",
    };
    format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

/// The mime from the URL goes into a response header, so anything but a plain
/// `type/subtype` token falls back to the generic type (no header injection).
fn header_safe_mime(mime: &str) -> String {
    let ok = !mime.is_empty()
        && mime.len() <= 127
        && mime
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'+' | b'.' | b'_'));
    if ok {
        mime.to_owned()
    } else {
        "application/octet-stream".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "ab12";

    fn path() -> String {
        file_asset::file_src(&[7u8; 32], "video/mp4", 1000)
    }

    #[test]
    fn a_get_with_the_token_and_a_range_parses() {
        let head = format!(
            "GET /{TOKEN}{} HTTP/1.1\r\nHost: 127.0.0.1\r\nrange: bytes=10-19",
            path()
        );
        let r = parse_request(&head, TOKEN).expect("served");
        assert!(!r.head_only);
        assert_eq!(r.path, path());
        assert_eq!(r.range.as_deref(), Some("bytes=10-19"));
        assert_eq!(file_asset::hash_from_path(&r.path), Some([7u8; 32]));
        assert_eq!(file_asset::size_from_path(&r.path), Some(1000));
    }

    #[test]
    fn head_is_served_without_a_body() {
        let head = format!("HEAD /{TOKEN}{} HTTP/1.1", path());
        assert!(parse_request(&head, TOKEN).expect("served").head_only);
    }

    #[test]
    fn a_wrong_or_missing_token_is_not_found() {
        assert_eq!(
            parse_request(&format!("GET /ab13{} HTTP/1.1", path()), TOKEN),
            Err(404)
        );
        assert_eq!(
            parse_request(&format!("GET /ab1{} HTTP/1.1", path()), TOKEN),
            Err(404)
        );
        assert_eq!(
            parse_request(&format!("GET {} HTTP/1.1", path()), TOKEN),
            Err(404)
        );
    }

    #[test]
    fn only_harmony_file_paths_of_the_right_shape_are_served() {
        for target in [
            format!("/{TOKEN}/other/a/1/b"),
            format!("/{TOKEN}/harmony-file/a/1"),
            format!("/{TOKEN}/harmony-file/a/1/b/c"),
            format!("/{TOKEN}/"),
        ] {
            assert_eq!(
                parse_request(&format!("GET {target} HTTP/1.1"), TOKEN),
                Err(404),
                "{target}"
            );
        }
    }

    #[test]
    fn other_methods_and_malformed_lines_are_refused() {
        assert_eq!(
            parse_request(&format!("POST /{TOKEN}{} HTTP/1.1", path()), TOKEN),
            Err(405)
        );
        assert_eq!(parse_request("GET", TOKEN), Err(400));
        assert_eq!(
            parse_request(&format!("GET /{TOKEN}{} SPDY/3", path()), TOKEN),
            Err(400)
        );
        assert_eq!(
            parse_request(&format!("GET /{TOKEN}{} HTTP/1.1 x", path()), TOKEN),
            Err(400)
        );
    }

    #[test]
    fn a_range_is_a_partial_span_and_no_range_is_the_whole_file() {
        assert_eq!(
            plan(1000, Some("bytes=10-19")),
            Some(Plan {
                partial: true,
                start: 10,
                end: 19,
                total: 1000
            })
        );
        let whole = plan(1000, None).expect("plan");
        assert!(!whole.partial);
        assert_eq!((whole.start, whole.end, whole.len()), (0, 999, 1000));
        // An open-ended range streams to the end (in chunks), not a capped window.
        assert_eq!(plan(1000, Some("bytes=500-")).map(|p| p.len()), Some(500));
        assert_eq!(plan(0, None), None);
    }

    #[test]
    fn heads_carry_consistent_lengths() {
        let p = plan(1000, Some("bytes=10-19")).expect("plan");
        let head = response_head(&p, "video/mp4");
        assert!(head.starts_with("HTTP/1.1 206 Partial Content\r\n"));
        assert!(head.contains("Content-Range: bytes 10-19/1000\r\n"));
        assert!(head.contains("Content-Length: 10\r\n"));
        assert!(head.ends_with("\r\n\r\n"));
        let full = response_head(&plan(1000, None).expect("plan"), "video/mp4");
        assert!(full.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(full.contains("Content-Length: 1000\r\n"));
    }

    #[test]
    fn a_mime_cannot_inject_headers() {
        assert_eq!(header_safe_mime("video/mp4"), "video/mp4");
        assert_eq!(header_safe_mime("image/svg+xml"), "image/svg+xml");
        assert_eq!(
            header_safe_mime("video/mp4\r\nSet-Cookie: x"),
            "application/octet-stream"
        );
        assert_eq!(header_safe_mime(""), "application/octet-stream");
    }

    #[test]
    fn the_head_ends_at_the_blank_line() {
        assert_eq!(find_head_end(b"GET / HTTP/1.1\r\n\r\nbody"), Some(14));
        assert_eq!(find_head_end(b"GET / HTTP/1.1\r\n"), None);
    }

    #[test]
    fn tokens_compare_whole() {
        assert!(tokens_match("abcd", "abcd"));
        assert!(!tokens_match("abce", "abcd"));
        assert!(!tokens_match("abc", "abcd"));
    }
}
