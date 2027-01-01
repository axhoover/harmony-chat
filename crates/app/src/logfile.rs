//! The app's LOG FILE: what Harmony did, kept on this device for testing and bug
//! reports. Before it the app logged only to stderr, which is lost when the app is
//! opened from Finder, the Start menu or the home screen.
//!
//! What it writes, and where:
//! - `<data folder>/logs/harmony.log` (Settings → Advanced → Log file shows the path and
//!   opens the folder). It never leaves the device: nothing here sends it anywhere.
//! - At most [`MAX_FILE_BYTES`] per file: a full file moves to `harmony.log.1`
//!   (the older one to `.2`) and [`KEEP_OLD`] old files are kept, so the folder holds at
//!   most 15 MB. Files untouched for [`MAX_AGE`] are deleted at launch.
//! - The NORMAL level is Harmony's own info lines plus every crate's warnings and
//!   errors ([`NORMAL_FILTER`]): joins, calls, catch-up, failures. No line logs message
//!   text, keys, invite codes, relay links or passwords (the log calls were checked for
//!   this), and every line also passes [`scrub`] before it is written, which takes out
//!   what a line could still carry by accident: every link becomes `<link>`, IP
//!   addresses become `<ip>`, the home folder becomes `~`, and every id (accounts,
//!   devices, spaces, network endpoints) becomes a pseudonym like `<#1f0c9a2e>` that is
//!   stable within one run of the app and cannot be turned back into the id, since the
//!   key is random per run and never written down. So the normal log does not say who
//!   talked to whom or from where.
//! - DETAILED NETWORK LOGGING (Settings → Advanced, OFF by default, a setting of this
//!   device only) adds the network library's debug lines ([`DETAILED_NETWORK_FILTER`]:
//!   connections, paths, relays, hole punching) and, to make them useful, keeps IP
//!   addresses, endpoint ids and the host of a link (never its path, query or user
//!   name, and only the scheme of a non-web link such as an invite). It applies at once.
//!   Still no message text, keys, invite codes, relay links or passwords: those are not
//!   in any line at either level.
//!
//! stderr keeps logging as before (`RUST_LOG` still works there); the file has its own
//! filter, so `RUST_LOG` cannot make the file log more than the levels above.

use std::collections::hash_map::RandomState;
use std::fs::{self, File, OpenOptions};
use std::hash::BuildHasher;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{reload, EnvFilter, Layer, Registry};

/// The log folder's name inside the data folder.
pub(crate) const LOG_DIR: &str = "logs";
/// The current log file's name; old ones get `.1`, `.2`.
pub(crate) const LOG_FILE: &str = "harmony.log";
/// One file's size cap.
pub(crate) const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;
/// How many full files are kept besides the current one.
pub(crate) const KEEP_OLD: usize = 2;
/// Log files not written for this long are deleted at launch.
pub(crate) const MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// What the file records at the normal level: Harmony's own info lines (the directive
/// `harmony` covers the app, whose crate is the `harmony` binary, and every
/// `harmony_*` crate, since a target matches by prefix) and every crate's warnings.
/// `screen_diag` (a line per few screen frames) and openmls' expected validation noise
/// stay out.
pub(crate) const NORMAL_FILTER: &str = "harmony=info,warn,openmls=off,screen_diag=off";
/// What detailed network logging adds: the debug lines of iroh (and its gossip, blobs
/// and relay crates, which share the prefix) and of its QUIC stack.
pub(crate) const DETAILED_NETWORK_FILTER: &str = "iroh=debug,noq_proto=debug,noq_udp=debug";

/// stderr's filter when `RUST_LOG` is not set. It used to name `harmony_app`, which no
/// target matches (the app's crate is the `harmony` binary), so the app's own info
/// lines never showed.
const STDERR_DEFAULT: &str = "harmony=info,screen_diag=info,warn,openmls=off";

/// The file's filter directives at a level.
pub(crate) fn file_filter(detailed: bool) -> String {
    if detailed {
        format!("{NORMAL_FILTER},{DETAILED_NETWORK_FILTER}")
    } else {
        NORMAL_FILTER.to_string()
    }
}

/// The log file's path in `data_dir`.
pub(crate) fn log_path(data_dir: &Path) -> PathBuf {
    data_dir.join(LOG_DIR).join(LOG_FILE)
}

/// The running log: the file sink and the handle that changes the file's level.
struct Installed {
    file: LogFile,
    filter: reload::Handle<EnvFilter, Registry>,
}

static INSTALLED: OnceLock<Installed> = OnceLock::new();

/// Install logging: stderr as before, plus the log file in `data_dir` (when there is
/// one) at the level `detailed` picks. Also records panics in the log. Call once, first
/// thing in `main`.
pub(crate) fn init(data_dir: Option<&Path>, detailed: bool) {
    let stderr_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(STDERR_DEFAULT));
    let stderr = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_filter(stderr_filter);
    let file = data_dir.map(|dir| LogFile::open(dir.join(LOG_DIR), detailed));
    let (filter, handle) = reload::Layer::new(EnvFilter::new(file_filter(detailed)));
    let file_layer = file.clone().map(|file| {
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(file)
            .with_filter(filter)
    });
    // The file layer goes first so its filter's handle names the plain `Registry`.
    let _ = tracing_subscriber::registry()
        .with(file_layer)
        .with(stderr)
        .try_init();
    if let Some(file) = file {
        let _ = INSTALLED.set(Installed {
            file,
            filter: handle,
        });
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        tracing::error!("panic: {info}");
        previous(info);
    }));
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        protocol = harmony_engine::PROTOCOL_VERSION,
        os = std::env::consts::OS,
        arch = std::env::consts::ARCH,
        detailed_network = detailed,
        "Harmony started"
    );
}

/// Turn detailed network logging on or off; applies at once.
pub(crate) fn set_detailed(on: bool) {
    let Some(installed) = INSTALLED.get() else {
        return;
    };
    if installed.file.0.detailed.swap(on, Ordering::SeqCst) == on {
        return;
    }
    if let Err(e) = installed
        .filter
        .modify(|filter| *filter = EnvFilter::new(file_filter(on)))
    {
        tracing::warn!("could not change the log level: {e}");
    }
    tracing::info!(detailed_network = on, "log level changed");
}

/// The log file sink. Each event is collected by a [`LineWriter`] and appended,
/// scrubbed, in one piece.
#[derive(Clone)]
struct LogFile(Arc<Inner>);

struct Inner {
    dir: PathBuf,
    sink: Mutex<Sink>,
    detailed: AtomicBool,
    /// The home folder as text, replaced by `~` in every line.
    home: Option<String>,
    /// The pseudonym key: random per run, never written down.
    key: RandomState,
}

struct Sink {
    file: Option<File>,
    written: u64,
}

impl LogFile {
    fn open(dir: PathBuf, detailed: bool) -> Self {
        if let Err(e) = fs::create_dir_all(&dir) {
            eprintln!("harmony: could not create the log folder: {e}");
        }
        delete_old(&dir, SystemTime::now());
        let home = directories::BaseDirs::new()
            .map(|dirs| dirs.home_dir().display().to_string())
            .filter(|home| home.len() > 1);
        let (file, written) = match open_append(&dir.join(LOG_FILE)) {
            Ok((file, len)) => (Some(file), len),
            Err(e) => {
                eprintln!("harmony: could not open the log file: {e}");
                (None, 0)
            }
        };
        LogFile(Arc::new(Inner {
            dir,
            sink: Mutex::new(Sink { file, written }),
            detailed: AtomicBool::new(detailed),
            home,
            key: RandomState::new(),
        }))
    }
}

impl Inner {
    fn append(&self, bytes: &[u8]) {
        let text = String::from_utf8_lossy(bytes);
        let pseudonym = |id: &str| -> String {
            format!(
                "<#{:08x}>",
                self.key.hash_one(id.to_ascii_lowercase()) as u32
            )
        };
        let line = scrub(
            &text,
            &Scrub {
                detailed: self.detailed.load(Ordering::Relaxed),
                home: self.home.as_deref(),
                pseudonym: &pseudonym,
            },
        );
        let mut sink = self
            .sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if sink.written > 0 && sink.written + line.len() as u64 > MAX_FILE_BYTES {
            sink.file = None; // Windows cannot rename an open file.
            rotate(&self.dir);
            match open_append(&self.dir.join(LOG_FILE)) {
                Ok((file, len)) => {
                    sink.file = Some(file);
                    sink.written = len;
                }
                Err(_) => sink.written = 0,
            }
        }
        if let Some(file) = sink.file.as_mut() {
            if file.write_all(line.as_bytes()).is_ok() {
                sink.written += line.len() as u64;
            }
        }
    }
}

fn open_append(path: &Path) -> std::io::Result<(File, u64)> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    Ok((file, len))
}

/// `harmony.log` → `.1` → `.2`; the oldest kept file is overwritten.
fn rotate(dir: &Path) {
    for i in (1..=KEEP_OLD).rev() {
        let from = if i == 1 {
            dir.join(LOG_FILE)
        } else {
            dir.join(format!("{LOG_FILE}.{}", i - 1))
        };
        let to = dir.join(format!("{LOG_FILE}.{i}"));
        let _ = fs::remove_file(&to);
        let _ = fs::rename(&from, &to);
    }
}

/// Delete our log files (`harmony.log`, `harmony.log.N`) not written since
/// `now - MAX_AGE`. Nothing else in the folder is touched.
fn delete_old(dir: &Path, now: SystemTime) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !is_log_name(name) {
            continue;
        }
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age > MAX_AGE);
        if old {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Whether `name` is one of the files this module writes.
fn is_log_name(name: &str) -> bool {
    name == LOG_FILE
        || name
            .strip_prefix(LOG_FILE)
            .and_then(|rest| rest.strip_prefix('.'))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

impl<'a> MakeWriter<'a> for LogFile {
    type Writer = LineWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LineWriter {
            log: self.0.clone(),
            buf: Vec::new(),
        }
    }
}

/// Collects one event's formatted bytes; appends them when dropped.
struct LineWriter {
    log: Arc<Inner>,
    buf: Vec<u8>,
}

impl Write for LineWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for LineWriter {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            self.log.append(&self.buf);
        }
    }
}

// === Scrubbing ===

/// How [`scrub`] treats a line.
pub(crate) struct Scrub<'a> {
    /// Detailed network logging is on: keep IP addresses, ids and link hosts.
    pub detailed: bool,
    /// The home folder, replaced by `~`.
    pub home: Option<&'a str>,
    /// Maps an id (its first 8 hex digits) to its pseudonym.
    pub pseudonym: &'a dyn Fn(&str) -> String,
}

/// Take out of one formatted log line what must not be written (see the module
/// docs). Pure and total.
pub(crate) fn scrub(line: &str, how: &Scrub<'_>) -> String {
    let line = match how.home {
        Some(home) if home.len() > 1 => line.replace(home, "~"),
        _ => line.to_string(),
    };
    let line = scrub_links(&line, how.detailed);
    if how.detailed {
        line
    } else {
        scrub_addresses(&line, how.pseudonym)
    }
}

fn is_scheme_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')
}

/// Replace every `scheme://…` link: by `<link>`, or (detailed) by its scheme and host
/// alone for a web link and its scheme alone for any other.
fn scrub_links(line: &str, detailed: bool) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(sep) = rest.find("://") {
        let before = &rest[..sep];
        let scheme_start = before
            .char_indices()
            .rev()
            .find(|(_, c)| !is_scheme_char(*c))
            .map_or(0, |(i, c)| i + c.len_utf8());
        let scheme = &before[scheme_start..];
        let after = &rest[sep + 3..];
        if !scheme.starts_with(|c: char| c.is_ascii_alphabetic()) {
            out.push_str(&rest[..sep + 3]);
            rest = after;
            continue;
        }
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'))
            .unwrap_or(after.len());
        let mut body = &after[..end];
        while let Some(last) = body.chars().last() {
            if matches!(last, '.' | ',' | ';' | ':' | ')' | ']' | '}') {
                body = &body[..body.len() - 1];
            } else {
                break;
            }
        }
        out.push_str(&before[..scheme_start]);
        if detailed {
            let web = matches!(
                scheme.to_ascii_lowercase().as_str(),
                "http" | "https" | "ws" | "wss"
            );
            let authority_end = body.find(['/', '?', '#']).unwrap_or(body.len());
            let authority = &body[..authority_end];
            let host = authority.rsplit('@').next().unwrap_or("");
            out.push_str(scheme);
            out.push_str("://");
            if web {
                out.push_str(host);
                if authority_end < body.len() {
                    out.push_str("/…");
                }
            } else if !body.is_empty() {
                out.push('…');
            }
        } else {
            out.push_str("<link>");
        }
        rest = &after[body.len()..];
    }
    out.push_str(rest);
    out
}

/// A character of a token that could be an address or an id.
fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '%')
}

/// Replace IP addresses by `<ip>` and hex ids by their pseudonym.
fn scrub_addresses(line: &str, pseudonym: &dyn Fn(&str) -> String) -> String {
    let mut out = String::with_capacity(line.len());
    let mut prev: Option<char> = None;
    let mut chars = line.char_indices().peekable();
    while let Some((start, c)) = chars.next() {
        if !is_token_char(c) {
            out.push(c);
            prev = Some(c);
            continue;
        }
        let mut end = start + c.len_utf8();
        while let Some(&(i, next)) = chars.peek() {
            if !is_token_char(next) {
                break;
            }
            end = i + next.len_utf8();
            chars.next();
        }
        let token = &line[start..end];
        let next = chars.peek().map(|&(_, c)| c);
        out.push_str(&scrub_token(token, prev, next, pseudonym));
        prev = token.chars().last();
    }
    out
}

fn scrub_token(
    token: &str,
    prev: Option<char>,
    next: Option<char>,
    pseudonym: &dyn Fn(&str) -> String,
) -> String {
    // Sentence punctuation after a token is kept as it is.
    let core = token.trim_end_matches(['.', ':']);
    let tail = &token[core.len()..];
    if core.is_empty() {
        return token.to_string();
    }
    if is_ipv4(core) || is_ipv6(core) {
        return format!("<ip>{tail}");
    }
    if is_hex_id(core, prev, next) {
        let short: String = core.chars().take(8).collect();
        return format!("{}{tail}", pseudonym(&short));
    }
    token.to_string()
}

/// `a.b.c.d` with an optional `:port`.
fn is_ipv4(token: &str) -> bool {
    let (addr, port) = match token.split_once(':') {
        Some((addr, port)) => (addr, Some(port)),
        None => (token, None),
    };
    if port.is_some_and(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    is_dotted_quad(addr)
}

fn is_dotted_quad(addr: &str) -> bool {
    let parts: Vec<&str> = addr.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

/// An IPv6 address (with an optional `%zone`): at least two colons, at most one
/// `::`, every group 1 to 4 hex digits (the last may be a dotted quad).
fn is_ipv6(token: &str) -> bool {
    let addr = token.split('%').next().unwrap_or(token);
    if addr.matches(':').count() < 2 || addr.matches("::").count() > 1 || addr.contains(":::") {
        return false;
    }
    let groups: Vec<&str> = addr.split(':').collect();
    if groups.len() > 9 || groups.iter().all(|g| g.is_empty()) {
        return false;
    }
    let last = groups.len() - 1;
    groups.iter().enumerate().all(|(i, g)| {
        g.is_empty()
            || (g.len() <= 4 && g.bytes().all(|b| b.is_ascii_hexdigit()))
            || (i == last && is_dotted_quad(g))
    })
}

/// A hex id: at least 8 hex digits, mixing letters and digits, or any 8+ hex digits
/// inside an id's `Name(…)` (Harmony prints ids as `SpaceId(1f0c9a2e…)`). Plain
/// numbers and words stay readable.
fn is_hex_id(token: &str, prev: Option<char>, next: Option<char>) -> bool {
    if token.len() < 8 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let in_id = prev == Some('(') && matches!(next, Some(')') | Some('…'));
    in_id
        || (token.bytes().any(|b| b.is_ascii_alphabetic())
            && token.bytes().any(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_pseudonym(id: &str) -> String {
        format!("<#{id}>")
    }

    fn normal(line: &str) -> String {
        scrub(
            line,
            &Scrub {
                detailed: false,
                home: Some("/home/alex"),
                pseudonym: &fake_pseudonym,
            },
        )
    }

    fn detailed(line: &str) -> String {
        scrub(
            line,
            &Scrub {
                detailed: true,
                home: Some("/home/alex"),
                pseudonym: &fake_pseudonym,
            },
        )
    }

    #[test]
    fn a_relay_share_link_never_reaches_the_log() {
        let line = "WARN relay: could not open https://anonymous:pw@cloud.example.org/s/AbCdEf123?x=1, retrying";
        assert_eq!(normal(line), "WARN relay: could not open <link>, retrying");
        assert_eq!(
            detailed(line),
            "WARN relay: could not open https://cloud.example.org/…, retrying"
        );
    }

    #[test]
    fn an_invite_link_never_reaches_the_log_even_when_detailed() {
        let line = "x harmony://join/QUJDREVGR0hJSktMTU5PUA end";
        assert_eq!(normal(line), "x <link> end");
        assert_eq!(detailed(line), "x harmony://… end");
    }

    #[test]
    fn ip_addresses_are_hidden_at_the_normal_level_only() {
        let line = "path 192.168.1.20:51820 and [2001:db8::1]:443 and fe80::1%en0 and ::1";
        assert_eq!(normal(line), "path <ip> and [<ip>]:443 and <ip> and <ip>");
        assert_eq!(detailed(line), line);
    }

    #[test]
    fn ids_become_pseudonyms_that_match_between_short_and_full_forms() {
        let full = "a".repeat(8) + &"1".repeat(56);
        let line = format!("peer {full} space=SpaceId(12345678…) id IdentityId(ab12cd34…)");
        assert_eq!(
            normal(&line),
            "peer <#aaaaaaaa> space=SpaceId(<#12345678>…) id IdentityId(<#ab12cd34>…)"
        );
        assert_eq!(detailed(&line), line);
    }

    #[test]
    fn ordinary_numbers_times_and_words_are_kept() {
        let line = "2026-12-29T23:19:19.123456Z  INFO harmony_runner::loop_state: call stats bytes_sent=12345678 frames=42 at 1.5s v0.3.3 deadbeef ok.";
        assert_eq!(normal(line), line);
    }

    #[test]
    fn the_home_folder_becomes_a_tilde() {
        assert_eq!(
            normal("could not hold /home/alex/Desktop/x.png"),
            "could not hold ~/Desktop/x.png"
        );
    }

    #[test]
    fn scrubbing_is_total_on_odd_input() {
        for line in [
            "",
            "://",
            "a://",
            "::",
            ":::",
            "....",
            "%",
            "x://\u{e9}",
            "\u{2026}",
        ] {
            let _ = normal(line);
            let _ = detailed(line);
        }
    }

    #[test]
    fn only_our_own_log_files_are_recognised() {
        assert!(is_log_name("harmony.log"));
        assert!(is_log_name("harmony.log.2"));
        assert!(!is_log_name("harmony.log."));
        assert!(!is_log_name("harmony.log.x"));
        assert!(!is_log_name("store.redb"));
    }

    #[test]
    fn a_full_file_rotates_and_old_files_are_capped() {
        let dir = std::env::temp_dir().join(format!("harmony-log-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let log = LogFile::open(dir.clone(), false);
        let line = "x".repeat(1024 * 1024) + "\n";
        for _ in 0..(MAX_FILE_BYTES as usize / line.len() + 1) * (KEEP_OLD + 3) {
            log.0.append(line.as_bytes());
        }
        let mut names: Vec<String> = fs::read_dir(&dir)
            .map(|entries| {
                entries
                    .flatten()
                    .filter_map(|e| e.file_name().to_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        assert_eq!(names, vec!["harmony.log", "harmony.log.1", "harmony.log.2"]);
        for name in &names {
            let len = fs::metadata(dir.join(name)).map(|m| m.len()).unwrap_or(0);
            assert!(len <= MAX_FILE_BYTES, "{name} is {len} bytes");
        }
        // Nothing is old yet; a week later everything is.
        delete_old(&dir, SystemTime::now());
        assert_eq!(fs::read_dir(&dir).map(|e| e.count()).unwrap_or(0), 3);
        delete_old(&dir, SystemTime::now() + MAX_AGE + Duration::from_secs(60));
        assert_eq!(fs::read_dir(&dir).map(|e| e.count()).unwrap_or(0), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_switch_adds_network_lines_with_addresses_at_once() {
        let dir = std::env::temp_dir().join(format!("harmony-log-switch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = LogFile::open(dir.clone(), false);
        let (filter, handle) = reload::Layer::new(EnvFilter::new(file_filter(false)));
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(file.clone())
                .with_filter(filter),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target: "iroh::socket", "hidden path 10.1.2.3:4000");
            tracing::info!(target: "harmony_runner::x", "normal path 10.1.2.3:4000");
            file.0.detailed.store(true, Ordering::SeqCst);
            let _ = handle.modify(|f| *f = EnvFilter::new(file_filter(true)));
            tracing::debug!(target: "iroh::socket", "shown path 10.1.2.3:4000");
            tracing::debug!(target: "noq_proto::endpoint", "quic line");
            tracing::debug!(target: "harmony_runner::x", "our debug stays out");
        });
        let text = fs::read_to_string(dir.join(LOG_FILE)).unwrap_or_default();
        assert!(!text.contains("hidden path"), "{text}");
        assert!(text.contains("normal path <ip>"), "{text}");
        assert!(text.contains("shown path 10.1.2.3:4000"), "{text}");
        assert!(text.contains("quic line"), "{text}");
        assert!(!text.contains("our debug"), "{text}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_detailed_filter_adds_the_network_lines() {
        assert!(!file_filter(false).contains("iroh"));
        assert!(file_filter(true).ends_with(DETAILED_NETWORK_FILTER));
    }
}
