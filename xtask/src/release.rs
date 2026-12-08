//! Release tooling: the update manifest.
//!
//! There is no release signing key (Alex, 2026-12-08, as in the FreeTube fork): a release
//! is trusted because it is published on this repository's GitHub Releases by the release
//! workflow. See `docs/releasing.md`.
//!
//! - `cargo xtask release-manifest <dir>`: hash this version's update assets in `dir`,
//!   write `harmony-update.json` + `SHA256SUMS` there, and read the manifest back exactly
//!   as the app will.
//! - `cargo xtask release-verify <dir>`: check a downloaded release's manifest and every
//!   asset it lists (size and SHA-256).
//! - `cargo xtask release-version`: print the workspace version.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use harmony_updater::manifest::{MANIFEST_FORMAT, MANIFEST_NAME};
use harmony_updater::stage::file_size_and_sha256;
use harmony_updater::target::{asset_name, KNOWN_TARGETS};
use harmony_updater::{parse_manifest, Asset, Manifest, Version};

/// The checksum list written beside the manifest, in `sha256sum` format.
const CHECKSUMS_NAME: &str = "SHA256SUMS";

/// The version every crate in the workspace carries (`[workspace.package] version`).
pub fn workspace_version() -> anyhow::Result<Version> {
    let text = env!("CARGO_PKG_VERSION");
    Version::parse(text)
        .with_context(|| format!("the workspace version {text:?} is not major.minor.patch"))
}

/// Build the manifest for `version` from the assets in `dir`. Every known target's asset
/// must be there: a release is published whole or not at all.
pub fn build_manifest(version: &Version, dir: &Path) -> anyhow::Result<Manifest> {
    let mut assets = Vec::new();
    for target in KNOWN_TARGETS {
        let name = asset_name(version, target)
            .with_context(|| format!("no asset name for target {target}"))?;
        let path = dir.join(&name);
        if !path.is_file() {
            bail!("{} is missing (the {target} build)", path.display());
        }
        let (size, sha256) = file_size_and_sha256(&path)?;
        assets.push(Asset {
            target: (*target).to_string(),
            name,
            size,
            sha256,
        });
    }
    let manifest = Manifest {
        format: MANIFEST_FORMAT,
        version: version.to_string(),
        assets,
    };
    manifest.validate()?;
    Ok(manifest)
}

/// Write `harmony-update.json` and `SHA256SUMS` into `dir`.
pub fn write_manifest(version: &Version, dir: &Path) -> anyhow::Result<Manifest> {
    // Start clean, so SHA256SUMS never lists a stale manifest.
    for name in [MANIFEST_NAME, CHECKSUMS_NAME] {
        let _ = fs::remove_file(dir.join(name));
    }
    let manifest = build_manifest(version, dir)?;
    let mut bytes =
        serde_json::to_vec_pretty(&manifest).context("could not encode the manifest")?;
    bytes.push(b'\n');

    // Every file a person might download, in `sha256sum --check` format.
    let mut names: Vec<String> = fs::read_dir(dir)
        .with_context(|| format!("could not list {}", dir.display()))?
        .flatten()
        .filter(|entry| entry.path().is_file())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    names.sort();
    let mut checksums = String::new();
    for name in &names {
        let (_, sha256) = file_size_and_sha256(&dir.join(name))?;
        checksums.push_str(&format!("{sha256}  {name}\n"));
    }

    let write = |name: &str, content: &[u8]| {
        let path = dir.join(name);
        fs::write(&path, content).with_context(|| format!("could not write {}", path.display()))
    };
    write(MANIFEST_NAME, &bytes)?;
    write(CHECKSUMS_NAME, checksums.as_bytes())?;
    Ok(manifest)
}

/// `release-manifest <dir>`.
pub fn manifest(dir: Option<&str>) -> anyhow::Result<()> {
    let dir = PathBuf::from(dir.context("usage: cargo xtask release-manifest <dir>")?);
    let version = workspace_version()?;
    let manifest = write_manifest(&version, &dir)?;
    // Read it back and check it the way the app will.
    verify_dir(&dir)?;
    println!("wrote {MANIFEST_NAME} and {CHECKSUMS_NAME} for Harmony {version}:");
    for asset in &manifest.assets {
        println!("  {}  {} ({} bytes)", asset.sha256, asset.name, asset.size);
    }
    Ok(())
}

/// Parse the manifest in `dir` as the app does, and check every asset it lists against
/// its size and SHA-256. An asset that is not in `dir` is an error.
pub fn verify_dir(dir: &Path) -> anyhow::Result<Manifest> {
    let bytes = fs::read(dir.join(MANIFEST_NAME))
        .with_context(|| format!("could not read {MANIFEST_NAME} in {}", dir.display()))?;
    let manifest = parse_manifest(&bytes)?;
    for asset in &manifest.assets {
        harmony_updater::stage::verify_file(&dir.join(&asset.name), asset)
            .with_context(|| asset.name.clone())?;
    }
    Ok(manifest)
}

/// `release-verify <dir>`.
pub fn verify(dir: Option<&str>) -> anyhow::Result<()> {
    let dir = PathBuf::from(dir.context("usage: cargo xtask release-verify <dir>")?);
    let manifest = verify_dir(&dir)?;
    println!(
        "Harmony {}: the manifest and {} asset(s) check out",
        manifest.version,
        manifest.assets.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const V: Version = Version {
        major: 1,
        minor: 2,
        patch: 3,
    };

    fn release_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for target in KNOWN_TARGETS {
            let name = asset_name(&V, target).unwrap();
            fs::write(dir.path().join(name), format!("bytes of {target}")).unwrap();
        }
        fs::write(dir.path().join("Harmony-1.2.3-linux-amd64.deb"), b"deb").unwrap();
        dir
    }

    #[test]
    fn the_manifest_ci_writes_is_one_the_app_accepts() {
        let dir = release_dir();
        let manifest = write_manifest(&V, dir.path()).unwrap();
        assert_eq!(manifest.version, "1.2.3");
        assert_eq!(manifest.assets.len(), KNOWN_TARGETS.len());
        assert_eq!(verify_dir(dir.path()).unwrap(), manifest);
    }

    #[test]
    fn verify_catches_a_changed_asset() {
        let dir = release_dir();
        write_manifest(&V, dir.path()).unwrap();
        let name = asset_name(&V, KNOWN_TARGETS[0]).unwrap();
        fs::write(dir.path().join(name), b"something else entirely").unwrap();
        assert!(verify_dir(dir.path()).is_err());
    }

    #[test]
    fn checksums_cover_every_file_but_themselves() {
        let dir = release_dir();
        write_manifest(&V, dir.path()).unwrap();
        let checksums = fs::read_to_string(dir.path().join(CHECKSUMS_NAME)).unwrap();
        let listed: Vec<&str> = checksums
            .lines()
            .filter_map(|line| line.split_once("  ").map(|(_, name)| name))
            .collect();
        // The four update assets and the .deb; written before the manifest.
        assert_eq!(listed.len(), KNOWN_TARGETS.len() + 1);
        assert!(listed.contains(&"Harmony-1.2.3-linux-amd64.deb"));
        assert!(!listed.contains(&CHECKSUMS_NAME));
        // Running it again gives the same list (stale outputs are removed first).
        write_manifest(&V, dir.path()).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join(CHECKSUMS_NAME)).unwrap(),
            checksums
        );
    }

    #[test]
    fn a_release_missing_one_platform_gets_no_manifest() {
        let dir = release_dir();
        let name = asset_name(&V, KNOWN_TARGETS[1]).unwrap();
        fs::remove_file(dir.path().join(name)).unwrap();
        assert!(write_manifest(&V, dir.path()).is_err());
        assert!(!dir.path().join(MANIFEST_NAME).exists());
    }

    #[test]
    fn the_workspace_version_is_a_release_version() {
        assert!(workspace_version().is_ok());
    }
}
