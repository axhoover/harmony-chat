//! A space's DEPOT: an optional, always-on, NON-participant store-and-forward
//! folder (any WebDAV server, e.g. a Nextcloud share), shown as "Relay" in the app.
//!
//! Members upload their own sealed frames to it and poll it for everyone else's,
//! so two members never need to be online at the same time. The depot is a dumb
//! file store: it runs none of our code, sees only sealed files (see the
//! `harmony-depot` crate), and decides nothing (authority stays in the MLS group
//! context). Its configuration lives in the space context ([`crate::SpaceContext::depot`]),
//! so it changes only by commit, needs Manage space, and reaches a joiner in its
//! Welcome.
//!
//! These are plain types and pure validation; the I/O is in `harmony-depot`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Most bytes in a depot URL.
pub const MAX_DEPOT_URL_BYTES: usize = 512;
/// Most bytes in a depot user name.
pub const MAX_DEPOT_USERNAME_BYTES: usize = 128;
/// Most bytes in a depot password (an app password or a share password).
pub const MAX_DEPOT_PASSWORD_BYTES: usize = 256;
/// Fewest days a depot keeps a file nobody has acknowledged.
pub const MIN_DEPOT_RETENTION_DAYS: u16 = 1;
/// Most days a depot keeps a file nobody has acknowledged.
pub const MAX_DEPOT_RETENTION_DAYS: u16 = 365;
/// The default retention.
pub const DEFAULT_DEPOT_RETENTION_DAYS: u16 = 30;
/// Smallest size cap of a space's depot folder, in MiB.
pub const MIN_DEPOT_MAX_MB: u32 = 16;
/// Largest size cap of a space's depot folder, in MiB (64 GiB).
pub const MAX_DEPOT_MAX_MB: u32 = 65_536;
/// The default size cap, in MiB.
pub const DEFAULT_DEPOT_MAX_MB: u32 = 512;
/// Largest MEDIA budget of a space's depot, in MiB (64 GiB). `0` turns files
/// through the relay off.
pub const MAX_DEPOT_MEDIA_MB: u32 = 65_536;
/// The default media budget, in MiB.
pub const DEFAULT_DEPOT_MEDIA_MB: u32 = 1024;
/// Largest "largest file" setting, in MiB: the largest file anyone may send.
pub const MAX_DEPOT_MEDIA_FILE_MB: u32 = (crate::MAX_FILE_BYTES / (1024 * 1024)) as u32;
/// The default largest file the relay carries, in MiB.
pub const DEFAULT_DEPOT_MEDIA_FILE_MB: u32 = 100;

/// How a space with a depot moves its messages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DepotMode {
    /// Messages go to the depot AND over the peer-to-peer overlay; while the
    /// depot is reachable, peers skip peer-to-peer catch-up, and when it is down
    /// they fall back to it.
    #[default]
    DepotAndPeers,
    /// Messages go to the depot only (no gossip broadcast of messages, no
    /// peer-to-peer catch-up). Ephemeral member state and calls stay
    /// peer-to-peer.
    DepotOnly,
}

/// Where a space's depot is and how to log in to it. Every member holds these
/// credentials (they are in the space context), so the app recommends a
/// folder-scoped credential such as a Nextcloud share link.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepotConfig {
    /// The WebDAV folder URL (`https://`, or `http://` to a loopback host for
    /// testing). Several spaces may use the same URL: each gets its own opaque
    /// subfolder.
    pub url: String,
    /// HTTP Basic user name; empty for none. A Nextcloud share link uses
    /// `anonymous`.
    pub username: String,
    /// HTTP Basic password; empty for none.
    pub password: String,
    /// How messages move.
    pub mode: DepotMode,
    /// Days after which any member deletes a file even if not every device has
    /// read it. A file holding a commit stays until every device has it (a
    /// device away for longer must still be able to follow the group).
    pub retention_days: u16,
    /// The folder's size cap in MiB: members' clients stop writing at it and
    /// delete the oldest files to get under it. Counts messages only: files
    /// have their own budget ([`Self::media_mb`]).
    pub max_mb: u32,
    /// The MEDIA budget in MiB: how much room attached files may take in the
    /// folder (`0` = files never go through the relay). When a new file does
    /// not fit, the OLDEST files are deleted to make room; a file is also
    /// deleted once every device of the space holds it, or after the retention.
    /// Kept apart from [`Self::max_mb`] so files never push out messages or
    /// membership changes.
    pub media_mb: u32,
    /// The largest file, in MiB, that goes through the relay (bigger ones
    /// travel only peer to peer), so one big file cannot empty the buffer.
    pub media_file_mb: u32,
}

impl std::fmt::Debug for DepotConfig {
    // Never print the password (the context is logged at debug).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DepotConfig")
            .field("url", &self.url)
            .field("username", &self.username)
            .field(
                "password",
                &if self.password.is_empty() { "" } else { "***" },
            )
            .field("mode", &self.mode)
            .field("retention_days", &self.retention_days)
            .field("max_mb", &self.max_mb)
            .field("media_mb", &self.media_mb)
            .field("media_file_mb", &self.media_file_mb)
            .finish()
    }
}

/// Why a [`DepotConfig`] is invalid.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum DepotConfigError {
    #[error("the relay URL must start with https:// (http:// only to this computer)")]
    Scheme,
    #[error("the relay URL has no host")]
    Host,
    #[error("the relay URL must not carry a user name, password, query or fragment")]
    UrlParts,
    #[error(
        "this is a Nextcloud ACCOUNT address (/remote.php/), which would hand every member \
         your whole Nextcloud: share one dedicated folder by link and paste that link instead"
    )]
    AccountUrl,
    #[error("a relay field is too long")]
    TooLong,
    #[error("a relay field contains a control character or a space")]
    ControlChar,
    #[error("the retention must be {MIN_DEPOT_RETENTION_DAYS} to {MAX_DEPOT_RETENTION_DAYS} days")]
    Retention,
    #[error("the size limit must be {MIN_DEPOT_MAX_MB} to {MAX_DEPOT_MAX_MB} MB")]
    MaxSize,
    #[error("the file buffer must be 0 (off) to {MAX_DEPOT_MEDIA_MB} MB")]
    MediaSize,
    #[error(
        "the largest file must be 1 to {MAX_DEPOT_MEDIA_FILE_MB} MB, and no bigger than the file buffer"
    )]
    MediaFileSize,
}

impl DepotConfig {
    /// A config for `url` with no credentials, the default mode and retention.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            username: String::new(),
            password: String::new(),
            mode: DepotMode::default(),
            retention_days: DEFAULT_DEPOT_RETENTION_DAYS,
            max_mb: DEFAULT_DEPOT_MAX_MB,
            media_mb: DEFAULT_DEPOT_MEDIA_MB,
            media_file_mb: DEFAULT_DEPOT_MEDIA_FILE_MB,
        }
    }

    /// The size cap in bytes.
    pub fn max_bytes(&self) -> u64 {
        u64::from(self.max_mb) * 1024 * 1024
    }

    /// The media budget in bytes (`0`: files do not go through the relay).
    pub fn media_bytes(&self) -> u64 {
        u64::from(self.media_mb) * 1024 * 1024
    }

    /// Whether a file of `size` bytes goes through the relay: files are on,
    /// and it fits both the largest-file limit and the budget.
    pub fn carries_file(&self, size: u64) -> bool {
        size > 0
            && self.media_mb > 0
            && size <= u64::from(self.media_file_mb) * 1024 * 1024
            && size <= self.media_bytes()
    }

    /// Check the limits and the URL's shape (no network).
    pub fn validate(&self) -> Result<(), DepotConfigError> {
        if self.url.len() > MAX_DEPOT_URL_BYTES
            || self.username.len() > MAX_DEPOT_USERNAME_BYTES
            || self.password.len() > MAX_DEPOT_PASSWORD_BYTES
        {
            return Err(DepotConfigError::TooLong);
        }
        if self
            .url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
            || self.username.chars().any(char::is_control)
            || self.password.chars().any(char::is_control)
        {
            return Err(DepotConfigError::ControlChar);
        }
        if !(MIN_DEPOT_RETENTION_DAYS..=MAX_DEPOT_RETENTION_DAYS).contains(&self.retention_days) {
            return Err(DepotConfigError::Retention);
        }
        if !(MIN_DEPOT_MAX_MB..=MAX_DEPOT_MAX_MB).contains(&self.max_mb) {
            return Err(DepotConfigError::MaxSize);
        }
        if self.media_mb > MAX_DEPOT_MEDIA_MB {
            return Err(DepotConfigError::MediaSize);
        }
        if !(1..=MAX_DEPOT_MEDIA_FILE_MB).contains(&self.media_file_mb)
            || (self.media_mb > 0 && self.media_file_mb > self.media_mb)
        {
            return Err(DepotConfigError::MediaFileSize);
        }
        let (scheme, rest) = self.url.split_once("://").ok_or(DepotConfigError::Scheme)?;
        let authority = rest.split('/').next().unwrap_or_default();
        if authority.contains('@') || rest.contains('?') || rest.contains('#') {
            return Err(DepotConfigError::UrlParts);
        }
        // A Nextcloud/ownCloud ACCOUNT endpoint reaches the whole account with
        // the account's credentials. Every member gets these credentials, so only
        // a folder-scoped share link is accepted (see `nextcloud_share_config`).
        // The server decodes percent-escapes before it routes (`remote%2Ephp` IS
        // `remote.php` to nginx and Apache), and Nextcloud's own rewrite rules send
        // `/remote/…` to `remote.php`, so judge the DECODED path and refuse both.
        let path = rest.split_once('/').map_or("", |(_, p)| p);
        let path = percent_decode(path)
            .ok_or(DepotConfigError::UrlParts)?
            .to_ascii_lowercase();
        if path
            .split('/')
            .any(|segment| segment == "remote.php" || segment == "remote")
        {
            return Err(DepotConfigError::AccountUrl);
        }
        let host = host_of(authority);
        if host.is_empty() {
            return Err(DepotConfigError::Host);
        }
        match scheme.to_ascii_lowercase().as_str() {
            "https" => Ok(()),
            "http" if is_loopback_host(host) => Ok(()),
            _ => Err(DepotConfigError::Scheme),
        }
    }

    /// The URL's host, for display ("uses a relay at cloud.example.com").
    pub fn host(&self) -> &str {
        let rest = self
            .url
            .split_once("://")
            .map_or(self.url.as_str(), |(_, r)| r);
        host_of(rest.split('/').next().unwrap_or_default())
    }
}

/// Just enough of a space's depot to REACH it: its URL and login, without the
/// space's settings. An invite link carries this (docs/relay.md §8) so a newcomer
/// can leave its join request in the relay folder while no member is online. It
/// is the same share link every member already holds.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepotAccess {
    pub url: String,
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for DepotAccess {
    // Never print the password (tickets and invites are logged at debug).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DepotAccess")
            .field("url", &self.url)
            .field("username", &self.username)
            .field(
                "password",
                &if self.password.is_empty() { "" } else { "***" },
            )
            .finish()
    }
}

impl DepotAccess {
    /// A config to open a backend with: this login and every setting at its
    /// default (a joiner reads and writes only its join folder, so the space's
    /// mode, retention and size cap do not apply).
    pub fn to_config(&self) -> DepotConfig {
        DepotConfig {
            username: self.username.clone(),
            password: self.password.clone(),
            ..DepotConfig::new(self.url.clone())
        }
    }

    /// The same checks as [`DepotConfig::validate`]: an access read from an
    /// invite link is untrusted input.
    pub fn validate(&self) -> Result<(), DepotConfigError> {
        self.to_config().validate()
    }
}

impl DepotConfig {
    /// The URL and login of this depot (what an invite link carries).
    pub fn access(&self) -> DepotAccess {
        DepotAccess {
            url: self.url.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
        }
    }
}

/// `path` with every `%XX` escape decoded, repeatedly until none is left (so a
/// double escape cannot hide a segment either). `None` for a malformed escape or
/// a result that is not UTF-8.
fn percent_decode(path: &str) -> Option<String> {
    let mut current = path.to_string();
    // Each round shortens the string, so this ends; the bound is a backstop.
    for _ in 0..8 {
        if !current.contains('%') {
            return Some(current);
        }
        let bytes = current.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let hex = current.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        current = String::from_utf8(out).ok()?;
    }
    None
}

/// The host part of an `authority` (`host[:port]`, `[v6]:port`).
fn host_of(authority: &str) -> &str {
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split(']').next().unwrap_or_default();
    }
    authority.split(':').next().unwrap_or_default()
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Turn a pasted Nextcloud public share link (`https://host[/path]/s/<token>`,
/// also `/index.php/s/<token>`) into its WebDAV config (Nextcloud 29 and later:
/// `https://host[/path]/public.php/dav/files/<token>`, user `anonymous`, the
/// share password if it has one). `None` when `link` is not such a link.
pub fn nextcloud_share_config(link: &str, share_password: &str) -> Option<DepotConfig> {
    let link = link.trim().trim_end_matches('/');
    let (base, token) = link.rsplit_once("/s/")?;
    let base = base.strip_suffix("/index.php").unwrap_or(base);
    if token.is_empty() || !token.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let config = DepotConfig {
        url: format!("{base}/public.php/dav/files/{token}"),
        username: "anonymous".into(),
        password: share_password.to_string(),
        mode: DepotMode::default(),
        ..DepotConfig::new("")
    };
    config.validate().ok().map(|()| config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_urls_are_accepted_and_plain_http_only_to_loopback() {
        assert!(DepotConfig::new("https://dav.example.com/harmony")
            .validate()
            .is_ok());
        assert!(DepotConfig::new("http://127.0.0.1:8080/dav")
            .validate()
            .is_ok());
        assert!(DepotConfig::new("http://localhost/dav").validate().is_ok());
        assert!(DepotConfig::new("http://[::1]:9/dav").validate().is_ok());
        assert_eq!(
            DepotConfig::new("http://cloud.example.com/dav").validate(),
            Err(DepotConfigError::Scheme)
        );
        assert_eq!(
            DepotConfig::new("ftp://cloud.example.com").validate(),
            Err(DepotConfigError::Scheme)
        );
        assert_eq!(
            DepotConfig::new("cloud.example.com").validate(),
            Err(DepotConfigError::Scheme)
        );
    }

    #[test]
    fn urls_with_credentials_queries_or_no_host_are_refused() {
        for bad in [
            "https://me:pw@cloud.example.com/dav",
            "https://cloud.example.com/dav?x=1",
            "https://cloud.example.com/dav#frag",
        ] {
            assert_eq!(
                DepotConfig::new(bad).validate(),
                Err(DepotConfigError::UrlParts),
                "{bad}"
            );
        }
        assert_eq!(
            DepotConfig::new("https:///dav").validate(),
            Err(DepotConfigError::Host)
        );
        assert_eq!(
            DepotConfig::new("https://a b/dav").validate(),
            Err(DepotConfigError::ControlChar)
        );
    }

    #[test]
    fn a_nextcloud_account_endpoint_is_refused() {
        for bad in [
            "https://cloud.example.com/remote.php/dav/files/alex/harmony",
            "https://cloud.example.com/nextcloud/remote.php/webdav/harmony",
            // The same endpoint behind a percent-escape (decoded by the server
            // before routing), a double escape, or Nextcloud's `/remote/` rewrite.
            "https://cloud.example.com/remote%2Ephp/dav/files/alex/harmony",
            "https://cloud.example.com/REMOTE%2ePHP/dav/files/alex/harmony",
            "https://cloud.example.com/remote%252ephp/dav/files/alex/harmony",
            "https://cloud.example.com/remote/dav/files/alex/harmony",
            "https://cloud.example.com/REMOTE.PHP/dav",
        ] {
            assert_eq!(
                DepotConfig::new(bad).validate(),
                Err(DepotConfigError::AccountUrl),
                "{bad}"
            );
        }
        // A share link's public endpoint is fine.
        assert!(
            DepotConfig::new("https://cloud.example.com/public.php/dav/files/Tok")
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn retention_and_lengths_are_bounded() {
        let mut config = DepotConfig::new("https://h/d");
        config.retention_days = 0;
        assert_eq!(config.validate(), Err(DepotConfigError::Retention));
        config.retention_days = MAX_DEPOT_RETENTION_DAYS + 1;
        assert_eq!(config.validate(), Err(DepotConfigError::Retention));
        config.retention_days = 7;
        config.max_mb = MIN_DEPOT_MAX_MB - 1;
        assert_eq!(config.validate(), Err(DepotConfigError::MaxSize));
        config.max_mb = MAX_DEPOT_MAX_MB + 1;
        assert_eq!(config.validate(), Err(DepotConfigError::MaxSize));
        config.max_mb = DEFAULT_DEPOT_MAX_MB;
        config.password = "x".repeat(MAX_DEPOT_PASSWORD_BYTES + 1);
        assert_eq!(config.validate(), Err(DepotConfigError::TooLong));
    }

    #[test]
    fn the_media_budget_and_largest_file_are_bounded() {
        const MB: u64 = 1024 * 1024;
        let mut config = DepotConfig::new("https://h/d");
        assert_eq!(config.validate(), Ok(()));
        assert!(config.carries_file(1));
        assert!(config.carries_file(u64::from(DEFAULT_DEPOT_MEDIA_FILE_MB) * MB));
        assert!(!config.carries_file(u64::from(DEFAULT_DEPOT_MEDIA_FILE_MB) * MB + 1));
        assert!(!config.carries_file(0));
        config.media_mb = MAX_DEPOT_MEDIA_MB + 1;
        assert_eq!(config.validate(), Err(DepotConfigError::MediaSize));
        // A largest file bigger than the buffer could never fit.
        config.media_mb = 50;
        config.media_file_mb = 51;
        assert_eq!(config.validate(), Err(DepotConfigError::MediaFileSize));
        config.media_file_mb = 0;
        assert_eq!(config.validate(), Err(DepotConfigError::MediaFileSize));
        config.media_file_mb = MAX_DEPOT_MEDIA_FILE_MB + 1;
        config.media_mb = MAX_DEPOT_MEDIA_MB;
        assert_eq!(config.validate(), Err(DepotConfigError::MediaFileSize));
        config.media_file_mb = MAX_DEPOT_MEDIA_FILE_MB;
        assert_eq!(config.validate(), Ok(()));
        assert!(config.carries_file(crate::MAX_FILE_BYTES));
        // Files off: nothing goes through the relay, whatever the largest file says.
        config.media_mb = 0;
        assert_eq!(config.validate(), Ok(()));
        assert!(!config.carries_file(1));
    }

    #[test]
    fn debug_never_prints_the_password() {
        let mut config = DepotConfig::new("https://h/d");
        config.password = "hunter2".into();
        let shown = format!("{config:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("***"));
    }

    #[test]
    fn a_nextcloud_share_link_becomes_its_public_webdav_endpoint() {
        let config =
            nextcloud_share_config("https://cloud.example.com/s/AbC123xyz", "").expect("link");
        assert_eq!(
            config.url,
            "https://cloud.example.com/public.php/dav/files/AbC123xyz"
        );
        assert_eq!(config.username, "anonymous");
        let config = nextcloud_share_config(
            " https://example.org/nextcloud/index.php/s/Tok3n/ ",
            "secret",
        )
        .expect("link");
        assert_eq!(
            config.url,
            "https://example.org/nextcloud/public.php/dav/files/Tok3n"
        );
        assert_eq!(config.password, "secret");
        assert_eq!(config.host(), "example.org");
        assert!(nextcloud_share_config("https://cloud.example.com/f/123", "").is_none());
        assert!(nextcloud_share_config("https://cloud.example.com/s/", "").is_none());
        assert!(nextcloud_share_config("http://cloud.example.com/s/abc", "").is_none());
    }

    #[test]
    fn an_invites_relay_access_hides_its_password_and_is_validated() {
        let mut config = DepotConfig::new("https://cloud.example.com/public.php/dav/files/abc");
        config.username = "anonymous".into();
        config.password = "hunter2".into();
        config.mode = DepotMode::DepotOnly;
        let access = config.access();
        assert!(!format!("{access:?}").contains("hunter2"));
        assert_eq!(access.validate(), Ok(()));
        let back = access.to_config();
        assert_eq!(back.url, config.url);
        assert_eq!(back.password, "hunter2");
        // Settings are not carried: a joiner uses the defaults.
        assert_eq!(back.mode, DepotMode::default());
        // An account URL or plain http to another host is refused, as for a config.
        let account = DepotAccess {
            url: "https://cloud.example.com/remote.php/dav/files/alex".into(),
            ..access.clone()
        };
        assert_eq!(account.validate(), Err(DepotConfigError::AccountUrl));
        let plain = DepotAccess {
            url: "http://cloud.example.com/s/abc".into(),
            ..access
        };
        assert_eq!(plain.validate(), Err(DepotConfigError::Scheme));
    }
}
