//! `harmony-updater`: how a running Harmony learns about, verifies and installs a newer
//! release (DEFERRED.md #94).
//!
//! The GitHub release IS the update feed. Every published release carries one small
//! [`Manifest`] (`harmony-update.json`) and its detached hybrid Ed25519 + ML-DSA-44
//! signature (`harmony-sig`)
//! (`harmony-update.json.sig`), made in CI with the project's RELEASE KEY. The manifest
//! names the release's version and, per platform, one asset with its size and SHA-256.
//!
//! The trust chain, in the order the app walks it:
//! 1. the signature over the manifest verifies under a public key COMPILED INTO this
//!    build ([`release_key::TRUSTED_RELEASE_KEYS`]);
//! 2. the manifest's version is strictly NEWER than the running one (no downgrade, no
//!    reinstall of the same version);
//! 3. the downloaded asset has exactly the size and SHA-256 the manifest promises;
//! 4. on macOS the unpacked bundle is the Harmony bundle, at the promised version, with
//!    an intact code seal.
//!
//! Nothing that is downloaded is unpacked, executed or put in place before steps 1 to 3
//! pass. TLS and GitHub are NOT part of the trust chain: whoever serves the bytes, only a
//! holder of the release key can make the app install them. What the signature does not
//! give is freshness: a party that can block or replay GitHub's answers can keep an app on
//! an old version (a "freeze"), but can never move it to a build the release key did not
//! sign, nor backwards.
//!
//! This crate does NO networking. The app fetches bytes (it already has an HTTP client)
//! and feeds them to [`manifest::verify_manifest`] and [`stage::StagedDownload`]. The
//! per-OS install step ([`install`]) uses only `std` and the OS's own tools. The one crate
//! dependency on the rest of Harmony is `harmony-sig`, its signature scheme.

pub mod error;
pub mod install;
pub mod manifest;
pub mod release_key;
pub mod stage;
pub mod target;
pub mod version;

pub use error::UpdateError;
pub use manifest::{decide, sign_manifest, verify_manifest, Asset, Decision, Manifest};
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

/// Where the manifest's detached signature lives (see [`manifest_url`]).
pub fn signature_url() -> String {
    format!(
        "https://github.com/{REPOSITORY}/releases/latest/download/{}",
        manifest::SIGNATURE_NAME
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
