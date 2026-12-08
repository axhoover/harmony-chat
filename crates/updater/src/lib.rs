//! `harmony-updater`: how a running Harmony learns about, checks and installs a newer
//! release (DEFERRED.md #94).
//!
//! The GitHub release IS the update feed, the same way as in Alex's FreeTube fork and
//! CCwiki. Every published release carries one small [`Manifest`] (`harmony-update.json`)
//! that names the release's version and, per platform, one asset with its size and
//! SHA-256. There is NO release signing key (Alex's decision, 2026-12-08): the builds are
//! unsigned, and a person approves the app once on first launch.
//!
//! What the app checks, in order:
//! 1. the manifest came over HTTPS from a FIXED URL on github.com, from this repository's
//!    newest published release (the URL is a constant here, never taken from a response);
//! 2. the manifest's version is strictly NEWER than the running one (no downgrade, no
//!    reinstall of the same version);
//! 3. the downloaded asset has exactly the size and SHA-256 the manifest promises;
//! 4. on macOS the unpacked bundle is the Harmony bundle, at the promised version, with
//!    an intact code seal.
//!
//! Nothing that is downloaded is unpacked, executed or put in place before steps 1 to 3
//! pass. The trust anchor is therefore TLS + GitHub + whoever can publish a release on
//! the repository (the maintainer's account and the release workflow). The SHA-256 check
//! catches a corrupted or truncated download; it is not a defence against someone who can
//! publish a release, since they write the manifest too. See `docs/releasing.md`.
//!
//! This crate does NO networking. The app fetches bytes (it already has an HTTP client)
//! and feeds them to [`manifest::parse_manifest`] and [`stage::StagedDownload`]. The
//! per-OS install step ([`install`]) uses only `std` and the OS's own tools. It depends on
//! no other Harmony crate.

pub mod error;
pub mod install;
pub mod manifest;
pub mod stage;
pub mod target;
pub mod version;

pub use error::UpdateError;
pub use manifest::{decide, parse_manifest, Asset, Decision, Manifest};
pub use version::Version;

/// The GitHub repository whose releases are the update feed.
pub const REPOSITORY: &str = "axhoover/harmony-chat";

/// Where the newest published release's manifest lives. GitHub redirects
/// `releases/latest/download/<name>` to that asset of the newest release that is neither a
/// draft nor a pre-release, with no API rate limit.
pub fn manifest_url() -> String {
    format!(
        "https://github.com/{REPOSITORY}/releases/latest/download/{}",
        manifest::MANIFEST_NAME
    )
}

/// The download URL of one asset of the release tagged `v<version>`. Built HERE from a
/// validated version and file name; a manifest never supplies a URL, so a manifest cannot
/// point the app at another host or path.
pub fn asset_url(version: &Version, name: &str) -> String {
    format!("https://github.com/{REPOSITORY}/releases/download/v{version}/{name}")
}

/// The human-readable page of the release tagged `v<version>`.
pub fn release_page_url(version: &Version) -> String {
    format!("https://github.com/{REPOSITORY}/releases/tag/v{version}")
}
