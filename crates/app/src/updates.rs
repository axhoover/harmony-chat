//! In-app updates (DEFERRED.md #94): check, download, verify, and hand over to
//! `harmony-updater` to install.
//!
//! This module is the NETWORK half and the glue; every decision about what may be
//! installed lives in `harmony-updater` (manifest checks, strict version order, size and
//! SHA-256 of the download, per-OS install). There is no release signing key (Alex,
//! 2026-12-08, as in the FreeTube fork and CCwiki's unsigned builds): the manifest is
//! trusted because it comes over HTTPS from a fixed github.com URL, and every request and
//! redirect is held to GitHub's own hosts ([`is_github_host`]). Download URLs are built
//! from the parsed version (never read from a response), and so is the release-page link.
//!
//! When the newest release carries no manifest, the check falls back to the tag-only
//! comparison (#94 v0), which can only ever show a link to the release page.

use std::path::PathBuf;
use std::time::Duration;

use harmony_updater::install::{self, InstallKind, InstallSupport, Relaunch};
use harmony_updater::manifest::MAX_MANIFEST_BYTES;
use harmony_updater::stage::{self, StagedDownload};
use harmony_updater::{Asset, Decision, UpdateError, Version};

/// Whether this binary was built by the release workflow, which sets
/// `HARMONY_RELEASE_BUILD` while compiling. Any other build (`cargo run`, a local
/// `dx bundle`) is somebody's work in progress: it still shows the "available" link, but
/// never downloads or replaces itself.
pub(crate) const RELEASE_BUILD: bool = option_env!("HARMONY_RELEASE_BUILD").is_some();

/// How often a running app looks for a new release after its first check.
pub(crate) const RECHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// GitHub's unauthenticated "latest release" endpoint, for the tag-only fallback.
const RELEASES_API_URL: &str = "https://api.github.com/repos/axhoover/harmony-chat/releases/latest";
/// GitHub answers 403 without a User-Agent. Generic on purpose: it names the app, never
/// the person or the device.
const USER_AGENT: &str = "harmony-chat";
/// Time allowed for each small request (manifest, tag).
const SMALL_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// A download fails only when NO bytes arrive for this long, not on total time.
const DOWNLOAD_STALL_TIMEOUT: Duration = Duration::from_secs(60);

/// A verified download waiting to be installed.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ReadyUpdate {
    pub(crate) version: Version,
    pub(crate) asset: Asset,
    pub(crate) staged: PathBuf,
    pub(crate) kind: InstallKind,
    pub(crate) staging_dir: PathBuf,
}

/// What the app shows about updates.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) enum UpdateState {
    /// Nothing to show: up to date, not checked yet, or the check failed quietly.
    #[default]
    None,
    /// A newer release exists and the person installs it by hand from `url`.
    Available { version: String, url: String },
    /// A newer release is downloaded and verified; one click installs it.
    Ready(ReadyUpdate),
    /// The install is running; the app is about to restart.
    Installing { version: String },
}

/// The result of one check, with a line for Settings to show.
pub(crate) struct CheckResult {
    pub(crate) state: UpdateState,
    pub(crate) status: String,
}

/// The version of the running build.
pub(crate) fn running_version() -> Option<Version> {
    Version::parse(env!("CARGO_PKG_VERSION"))
}

/// Look for a newer release and, when `auto_download` is on and this copy can update in
/// place, download and verify it. Never fails from the caller's view: every problem ends
/// as [`UpdateState::None`] (or a plain link) plus a status line, and a debug/warn log.
///
/// Runs on the tokio runtime (not the UI task), since it hashes and writes files.
pub(crate) async fn check(auto_download: bool) -> CheckResult {
    match tokio::spawn(check_inner(auto_download)).await {
        Ok(result) => result,
        Err(e) => {
            tracing::warn!("update check task failed: {e}");
            CheckResult {
                state: UpdateState::None,
                status: "The update check could not run.".to_string(),
            }
        }
    }
}

async fn check_inner(auto_download: bool) -> CheckResult {
    // The App Store (or Xcode, for a trial build) updates the iPhone app; Apple's rules
    // forbid an app that downloads new code (guideline 2.5.2).
    if cfg!(target_os = "ios") {
        return quiet("On iPhone, Harmony is updated by reinstalling it, not from here.");
    }
    let Some(running) = running_version() else {
        return quiet("This build has no release version, so it does not check for updates.");
    };
    let Some(client) = http_client() else {
        return quiet("The update check could not start.");
    };

    let manifest_bytes = match fetch_small(
        &client,
        &harmony_updater::manifest_url(),
        MAX_MANIFEST_BYTES,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::debug!("update check: no manifest ({e}); tag-only check");
            return tag_only_check(&client, &running).await;
        }
    };
    let manifest = match harmony_updater::parse_manifest(&manifest_bytes) {
        Ok(manifest) => manifest,
        Err(e) => {
            tracing::warn!("update check: {e}");
            return quiet(
                "The newest release's update information could not be read, so it was ignored.",
            );
        }
    };

    let target = harmony_updater::target::current_target();
    let (version, asset) = match harmony_updater::decide(&manifest, &running, target) {
        Decision::UpToDate => return quiet(&format!("Harmony {running} is up to date.")),
        Decision::Available { version, asset } => (version, asset),
    };
    tracing::info!(%version, "a newer Harmony release is available");
    let link = |status: String| CheckResult {
        state: UpdateState::Available {
            version: version.to_string(),
            url: harmony_updater::release_page_url(&version),
        },
        status,
    };

    let Some(asset) = asset else {
        return link(format!(
            "Harmony {version} is available. It has no automatic update for this system."
        ));
    };
    let kind = match install::install_support(RELEASE_BUILD) {
        InstallSupport::InPlace(kind) => kind,
        InstallSupport::Manual(why) => {
            return link(format!("Harmony {version} is available. {why}"));
        }
    };
    if !auto_download {
        return link(format!(
            "Harmony {version} is available. Automatic download is off."
        ));
    }
    let Some(staging_dir) = crate::paths::data_dir().map(|dir| dir.join("updates")) else {
        return link(format!(
            "Harmony {version} is available, but there is nowhere to download it to."
        ));
    };

    match download(&client, &version, &asset, &staging_dir).await {
        Ok(staged) => CheckResult {
            status: format!("Harmony {version} is downloaded and verified."),
            state: UpdateState::Ready(ReadyUpdate {
                version,
                asset,
                staged,
                kind,
                staging_dir,
            }),
        },
        Err(e) => {
            tracing::warn!("update download failed: {e}");
            link(format!(
                "Harmony {version} is available, but downloading it failed: {e}"
            ))
        }
    }
}

fn quiet(status: &str) -> CheckResult {
    CheckResult {
        state: UpdateState::None,
        status: status.to_string(),
    }
}

/// Whether `host` is one of GitHub's own: `github.com`, `api.github.com`, or a
/// `*.githubusercontent.com` asset host (where release downloads are redirected). With no
/// release signature, these hosts (over HTTPS) are the trust anchor, so a redirect
/// anywhere else is refused.
pub(crate) fn is_github_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host == "github.com"
        || host == "api.github.com"
        || host
            .strip_suffix(".githubusercontent.com")
            .is_some_and(|label| !label.is_empty() && !label.contains('.'))
}

/// Whether a request (or a redirect) may go to `url`: HTTPS to a GitHub host only.
fn is_allowed_url(url: &reqwest::Url) -> bool {
    url.scheme() == "https" && url.host_str().is_some_and(is_github_host)
}

fn http_client() -> Option<reqwest::Client> {
    let redirects = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            attempt.error("too many redirects")
        } else if is_allowed_url(attempt.url()) {
            attempt.follow()
        } else {
            attempt.error("redirect away from GitHub refused")
        }
    });
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .redirect(redirects)
        .https_only(true)
        .connect_timeout(SMALL_REQUEST_TIMEOUT)
        .read_timeout(DOWNLOAD_STALL_TIMEOUT)
        .build()
        .map_err(|e| tracing::debug!("update check: client build failed: {e}"))
        .ok()
}

/// GET a small file, refusing anything over `max` bytes (checked as the body arrives, so
/// a server cannot make the app buffer more than that).
async fn fetch_small(client: &reqwest::Client, url: &str, max: usize) -> Result<Vec<u8>, String> {
    let mut response = client
        .get(url)
        .timeout(SMALL_REQUEST_TIMEOUT)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("the server answered {}", response.status()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if body.len().saturating_add(chunk.len()) > max {
            return Err(format!("the answer is larger than {max} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Download `asset` of release `version` into the staging directory, or reuse a file an
/// earlier launch already downloaded if it still verifies. The returned file has exactly
/// the manifest's size and SHA-256.
async fn download(
    client: &reqwest::Client,
    version: &Version,
    asset: &Asset,
    staging_dir: &std::path::Path,
) -> Result<PathBuf, String> {
    // Reuse an earlier download (hashing a file blocks, so off the async workers).
    let existing = staging_dir.join(&asset.name);
    if existing.is_file() {
        let (path, expected) = (existing.clone(), asset.clone());
        let verified = tokio::task::spawn_blocking(move || stage::verify_file(&path, &expected))
            .await
            .map_err(|e| e.to_string())?;
        if verified.is_ok() {
            tracing::debug!("update: reusing the verified download from an earlier launch");
            return Ok(existing);
        }
    }
    // Older downloads, partial files and a stale install script only cost disk space.
    stage::clear_staging(staging_dir, None);

    let url = harmony_updater::asset_url(version, &asset.name);
    let mut response = client.get(&url).send().await.map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("the server answered {}", response.status()));
    }
    if response
        .content_length()
        .is_some_and(|length| length != asset.size)
    {
        return Err(UpdateError::WrongSize {
            expected: asset.size,
            found: response.content_length().unwrap_or_default(),
        }
        .to_string());
    }
    let mut staged = StagedDownload::create(staging_dir, asset).map_err(|e| e.to_string())?;
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        staged.write(&chunk).map_err(|e| e.to_string())?;
    }
    staged.finish().map_err(|e| e.to_string())
}

/// Put a verified download in place (macOS, Linux) or prepare its installer (Windows).
/// The running app is untouched on failure (or, in the rare half-way case, the error says
/// exactly where things are). Nothing is started yet: see [`launch`].
pub(crate) async fn install(ready: ReadyUpdate) -> Result<Relaunch, String> {
    tokio::task::spawn_blocking(move || {
        install::install(
            &ready.kind,
            &ready.staged,
            &ready.asset,
            &ready.version,
            &ready.staging_dir,
        )
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())
}

/// Start the new version (on Windows: the helper that installs, then starts it). The
/// caller exits right after an `Ok`.
pub(crate) async fn launch(relaunch: Relaunch) -> Result<(), String> {
    tokio::task::spawn_blocking(move || relaunch.launch())
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------------------
// Tag-only fallback (#94 v0)
// ---------------------------------------------------------------------------------------

/// The one field read from the GitHub release JSON. The page link is NOT taken from the
/// response: it is rebuilt from the parsed version, so a response can never make the app
/// open an arbitrary URL.
#[derive(serde::Deserialize)]
struct GithubRelease {
    tag_name: String,
}

/// Compare the newest release's TAG with the running version. Unsigned, so it can only
/// ever produce a link to that release's page on github.com, never a download.
async fn tag_only_check(client: &reqwest::Client, running: &Version) -> CheckResult {
    let response = client
        .get(RELEASES_API_URL)
        .header("Accept", "application/vnd.github+json")
        .timeout(SMALL_REQUEST_TIMEOUT)
        .send()
        .await;
    let response = match response {
        Ok(response) if response.status().is_success() => response,
        Ok(response) => {
            // A 404 (no releases yet), a 403 (rate-limited): nothing to show.
            tracing::debug!("update check: non-success status {}", response.status());
            return quiet("No published release was found.");
        }
        Err(e) => {
            tracing::debug!("update check: request failed: {e}");
            return quiet("The update check could not reach GitHub.");
        }
    };
    let release = match response.json::<GithubRelease>().await {
        Ok(release) => release,
        Err(e) => {
            tracing::debug!("update check: response did not parse: {e}");
            return quiet("The update check got an answer it could not read.");
        }
    };
    match newer_tag(&release.tag_name, running) {
        Some(version) => {
            tracing::info!(%version, "a newer Harmony release is available");
            CheckResult {
                state: UpdateState::Available {
                    version: version.to_string(),
                    url: harmony_updater::release_page_url(&version),
                },
                status: format!("Harmony {version} is available from the release page."),
            }
        }
        None => quiet(&format!("Harmony {running} is up to date.")),
    }
}

/// The version a release tag names, if it is a plain `vX.Y.Z` (or `X.Y.Z`) NEWER than
/// `running`. Anything else (a pre-release suffix, garbage) is no update.
pub(crate) fn newer_tag(tag: &str, running: &Version) -> Option<Version> {
    let tag = tag.trim();
    let core = tag.strip_prefix(['v', 'V']).unwrap_or(tag);
    Version::parse(core).filter(|version| version > running)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(major: u64, minor: u64, patch: u64) -> Version {
        Version {
            major,
            minor,
            patch,
        }
    }

    #[test]
    fn a_newer_plain_tag_is_an_update() {
        assert_eq!(newer_tag("v0.2.0", &v(0, 1, 9)), Some(v(0, 2, 0)));
        assert_eq!(newer_tag("0.2.0", &v(0, 1, 9)), Some(v(0, 2, 0)));
        assert_eq!(newer_tag(" V1.0.0\n", &v(0, 9, 9)), Some(v(1, 0, 0)));
        assert_eq!(newer_tag("v0.10.0", &v(0, 9, 0)), Some(v(0, 10, 0)));
    }

    #[test]
    fn an_equal_older_or_odd_tag_is_not() {
        assert_eq!(newer_tag("v0.1.9", &v(0, 1, 9)), None);
        assert_eq!(newer_tag("v0.1.8", &v(0, 1, 9)), None);
        for odd in [
            "",
            "v",
            "latest",
            "v1.0",
            "v1.0.0-rc1",
            "vv1.0.0",
            "v9.9.9/../x",
        ] {
            assert_eq!(newer_tag(odd, &v(0, 1, 9)), None, "{odd:?}");
        }
    }

    #[test]
    fn the_running_build_has_a_release_version() {
        // The update path compares against it; the workspace version must stay X.Y.Z.
        assert!(running_version().is_some());
    }

    #[test]
    fn only_github_hosts_are_trusted() {
        for host in [
            "github.com",
            "GitHub.com",
            "api.github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
        ] {
            assert!(is_github_host(host), "{host}");
        }
        for host in [
            "",
            "evil.com",
            "github.com.evil.com",
            "evilgithub.com",
            "githubusercontent.com",
            ".githubusercontent.com",
            "a.b.githubusercontent.com",
            "githubusercontent.com.evil.com",
            "gist.github.com.evil",
        ] {
            assert!(!is_github_host(host), "{host}");
        }
        let url = |u: &str| reqwest::Url::parse(u).unwrap();
        assert!(is_allowed_url(&url(&harmony_updater::manifest_url())));
        assert!(!is_allowed_url(&url("http://github.com/x")));
        assert!(!is_allowed_url(&url("https://evil.com/x")));
    }

    #[test]
    fn links_are_built_from_the_version_and_stay_on_the_release_repo() {
        let url = harmony_updater::release_page_url(&v(1, 2, 3));
        assert_eq!(
            url,
            "https://github.com/axhoover/harmony-chat/releases/tag/v1.2.3"
        );
        let asset = harmony_updater::asset_url(&v(1, 2, 3), "Harmony-1.2.3-linux-x86_64.AppImage");
        assert_eq!(
            asset,
            "https://github.com/axhoover/harmony-chat/releases/download/v1.2.3/Harmony-1.2.3-linux-x86_64.AppImage"
        );
    }
}
