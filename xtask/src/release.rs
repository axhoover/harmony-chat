//! Release tooling: the release key, and the signed update manifest.
//!
//! - `cargo xtask release-keygen [key-file]`: make the release key ONCE. Writes the
//!   private key to `key-file` (default `~/.config/harmony/release-key`) and adds the
//!   public key to `crates/updater/src/release_key.rs`.
//! - `cargo xtask release-check-key`: confirm the private key in `$HARMONY_RELEASE_KEY`
//!   (or the file named by `$HARMONY_RELEASE_KEY_FILE`) is one this source tree trusts.
//!   The release workflow runs it FIRST, so a missing or wrong secret fails in seconds.
//! - `cargo xtask release-manifest <dir>`: hash this version's update assets in `dir`,
//!   write `harmony-update.json` + `.sig` + `SHA256SUMS` there, and verify the result
//!   exactly as the app will.
//! - `cargo xtask release-verify <dir>`: check a downloaded release the way the app does.
//! - `cargo xtask release-version`: print the workspace version.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use harmony_sig::SigningKey;
use harmony_updater::manifest::{MANIFEST_FORMAT, MANIFEST_NAME, SIGNATURE_NAME};
use harmony_updater::release_key::{trusted_keys, TRUSTED_RELEASE_KEYS};
use harmony_updater::stage::file_size_and_sha256;
use harmony_updater::target::{asset_name, KNOWN_TARGETS};
use harmony_updater::{sign_manifest, verify_manifest, Asset, Manifest, Version};
use rand_core::RngCore;

/// The environment variable holding the private key itself (the CI secret).
const KEY_ENV: &str = "HARMONY_RELEASE_KEY";
/// The environment variable naming a file that holds the private key.
const KEY_FILE_ENV: &str = "HARMONY_RELEASE_KEY_FILE";
/// The line `release-keygen` inserts a new public key above.
const KEYS_END_MARKER: &str = "    // release-keys:end";
/// The checksum list written beside the manifest, in `sha256sum` format.
const CHECKSUMS_NAME: &str = "SHA256SUMS";

/// The version every crate in the workspace carries (`[workspace.package] version`).
pub fn workspace_version() -> anyhow::Result<Version> {
    let text = env!("CARGO_PKG_VERSION");
    Version::parse(text)
        .with_context(|| format!("the workspace version {text:?} is not major.minor.patch"))
}

fn workspace_root() -> PathBuf {
    // xtask's manifest is `<root>/xtask/Cargo.toml`.
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn default_key_file() -> anyhow::Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .context("no home directory; pass the key file's path")?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("harmony")
        .join("release-key"))
}

/// A private key file's content → the key. The file is the hex of the 32-byte seed.
pub fn parse_private_key(text: &str) -> anyhow::Result<SigningKey> {
    let bytes: [u8; 32] = hex::decode(text.trim())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .context("the release key is not 64 hex characters (a 32-byte harmony-sig seed)")?;
    Ok(SigningKey::from_seed(&bytes))
}

/// The private key from `$HARMONY_RELEASE_KEY`, else from the file named by
/// `$HARMONY_RELEASE_KEY_FILE`, else from the default key file.
fn load_private_key() -> anyhow::Result<SigningKey> {
    if let Some(text) = std::env::var(KEY_ENV).ok().filter(|t| !t.trim().is_empty()) {
        return parse_private_key(&text).with_context(|| format!("${KEY_ENV}"));
    }
    let path = match std::env::var_os(KEY_FILE_ENV).filter(|p| !p.is_empty()) {
        Some(path) => PathBuf::from(path),
        None => default_key_file()?,
    };
    let text = fs::read_to_string(&path).with_context(|| {
        format!(
            "no release key: ${KEY_ENV} is not set and {} could not be read. \
             Run `cargo xtask release-keygen` once, and add the key file's content as the \
             {KEY_ENV} repository secret.",
            path.display()
        )
    })?;
    parse_private_key(&text).with_context(|| path.display().to_string())
}

fn public_hex(key: &SigningKey) -> String {
    hex::encode(key.public().as_bytes())
}

/// `release-keygen [key-file]`.
pub fn keygen(key_file: Option<&str>) -> anyhow::Result<()> {
    let path = match key_file {
        Some(path) => PathBuf::from(path),
        None => default_key_file()?,
    };
    if path.exists() {
        bail!(
            "{} already exists. Every installed copy of Harmony trusts its public key; \
             delete the file by hand only if you really mean to replace the key.",
            path.display()
        );
    }
    let mut seed = [0u8; 32];
    rand_core::OsRng
        .try_fill_bytes(&mut seed)
        .map_err(|e| anyhow::anyhow!("the OS random number generator failed: {e}"))?;
    let key = SigningKey::from_seed(&seed);
    seed.fill(0);
    write_private_key(&path, &key)?;
    let public = public_hex(&key);
    let source = workspace_root()
        .join("crates")
        .join("updater")
        .join("src")
        .join("release_key.rs");
    let text = fs::read_to_string(&source)
        .with_context(|| format!("could not read {}", source.display()))?;
    let patched = add_public_key(&text, &public)?;
    fs::write(&source, patched).with_context(|| format!("could not write {}", source.display()))?;

    println!("private key: {}", path.display());
    println!("             Keep it, back it up, never commit it.");
    println!("public key:  {public}");
    println!(
        "             Added to {}. Commit that file.",
        source.display()
    );
    println!();
    println!("Next: add the private key file's content as the repository secret {KEY_ENV}");
    println!("(GitHub: Settings > Secrets and variables > Actions > New repository secret).");
    Ok(())
}

fn write_private_key(path: &Path, key: &SigningKey) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create {}", parent.display()))?;
    }
    let content = format!("{}\n", hex::encode(key.seed()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Readable by its owner only, from the moment it exists.
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("could not create {}", path.display()))?;
    std::io::Write::write_all(&mut file, content.as_bytes())
        .with_context(|| format!("could not write {}", path.display()))
}

/// Insert `public` as a new entry of `TRUSTED_RELEASE_KEYS` in the source text of
/// `release_key.rs`, above the end marker.
pub fn add_public_key(source: &str, public: &str) -> anyhow::Result<String> {
    if source.contains(public) {
        bail!("release_key.rs already lists {public}");
    }
    if source.matches(KEYS_END_MARKER).count() != 1 {
        bail!("release_key.rs has lost its `// release-keys:end` marker; add the key by hand");
    }
    Ok(source.replacen(
        KEYS_END_MARKER,
        &format!("    \"{public}\",\n{KEYS_END_MARKER}"),
        1,
    ))
}

/// `release-check-key`.
pub fn check_key() -> anyhow::Result<()> {
    let key = load_private_key()?;
    let public = public_hex(&key);
    if !TRUSTED_RELEASE_KEYS.contains(&public.as_str()) {
        bail!(
            "the release key's public half ({public}) is not in \
             crates/updater/src/release_key.rs, so no installed app would accept what it \
             signs. Commit the public key that `cargo xtask release-keygen` printed, or fix \
             the {KEY_ENV} secret."
        );
    }
    println!("release key OK (public key {public})");
    Ok(())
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

/// Write `harmony-update.json`, its signature and `SHA256SUMS` into `dir`.
pub fn write_signed_manifest(
    version: &Version,
    dir: &Path,
    key: &SigningKey,
) -> anyhow::Result<Manifest> {
    // Start clean, so SHA256SUMS never lists a stale manifest.
    for name in [MANIFEST_NAME, SIGNATURE_NAME, CHECKSUMS_NAME] {
        let _ = fs::remove_file(dir.join(name));
    }
    let manifest = build_manifest(version, dir)?;
    let mut bytes =
        serde_json::to_vec_pretty(&manifest).context("could not encode the manifest")?;
    bytes.push(b'\n');
    let signature = sign_manifest(&bytes, key)?;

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
    write(SIGNATURE_NAME, signature.as_bytes())?;
    write(CHECKSUMS_NAME, checksums.as_bytes())?;
    Ok(manifest)
}

/// `release-manifest <dir>`.
pub fn manifest(dir: Option<&str>) -> anyhow::Result<()> {
    let dir = PathBuf::from(dir.context("usage: cargo xtask release-manifest <dir>")?);
    let version = workspace_version()?;
    let key = load_private_key()?;
    let manifest = write_signed_manifest(&version, &dir, &key)?;
    // Read it back and check it the way the app will, with the keys the app has.
    verify_dir(&dir)?;
    println!("wrote {MANIFEST_NAME}, {SIGNATURE_NAME} and {CHECKSUMS_NAME} for Harmony {version}:");
    for asset in &manifest.assets {
        println!("  {}  {} ({} bytes)", asset.sha256, asset.name, asset.size);
    }
    Ok(())
}

/// Verify the manifest in `dir` against the committed release keys, and every asset it
/// lists against its size and SHA-256. An asset that is not in `dir` is an error.
pub fn verify_dir(dir: &Path) -> anyhow::Result<Manifest> {
    let keys = trusted_keys()?;
    let bytes = fs::read(dir.join(MANIFEST_NAME))
        .with_context(|| format!("could not read {MANIFEST_NAME} in {}", dir.display()))?;
    let signature = fs::read_to_string(dir.join(SIGNATURE_NAME))
        .with_context(|| format!("could not read {SIGNATURE_NAME} in {}", dir.display()))?;
    let manifest = verify_manifest(&bytes, &signature, &keys)?;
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
        "Harmony {}: the manifest's signature and {} asset(s) verify",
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

    fn key() -> SigningKey {
        SigningKey::from_seed(&[7; 32])
    }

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
    fn the_manifest_ci_signs_is_one_the_app_accepts() {
        let dir = release_dir();
        let manifest = write_signed_manifest(&V, dir.path(), &key()).unwrap();
        assert_eq!(manifest.version, "1.2.3");
        assert_eq!(manifest.assets.len(), KNOWN_TARGETS.len());

        let bytes = fs::read(dir.path().join(MANIFEST_NAME)).unwrap();
        let signature = fs::read_to_string(dir.path().join(SIGNATURE_NAME)).unwrap();
        let verified = verify_manifest(&bytes, &signature, &[key().public().clone()]).unwrap();
        assert_eq!(verified, manifest);
        for asset in &verified.assets {
            harmony_updater::stage::verify_file(&dir.path().join(&asset.name), asset).unwrap();
        }
        // Another key's signature over the same manifest is refused.
        let other = SigningKey::from_seed(&[8; 32]);
        assert!(verify_manifest(&bytes, &signature, &[other.public().clone()]).is_err());
    }

    #[test]
    fn checksums_cover_every_file_but_themselves() {
        let dir = release_dir();
        write_signed_manifest(&V, dir.path(), &key()).unwrap();
        let checksums = fs::read_to_string(dir.path().join(CHECKSUMS_NAME)).unwrap();
        let listed: Vec<&str> = checksums
            .lines()
            .filter_map(|line| line.split_once("  ").map(|(_, name)| name))
            .collect();
        // The four update assets and the .deb; written before the manifest and signature.
        assert_eq!(listed.len(), KNOWN_TARGETS.len() + 1);
        assert!(listed.contains(&"Harmony-1.2.3-linux-amd64.deb"));
        assert!(!listed.contains(&CHECKSUMS_NAME));
        // Running it again gives the same list (stale outputs are removed first).
        write_signed_manifest(&V, dir.path(), &key()).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join(CHECKSUMS_NAME)).unwrap(),
            checksums
        );
    }

    #[test]
    fn a_release_missing_one_platform_is_not_signed() {
        let dir = release_dir();
        let name = asset_name(&V, KNOWN_TARGETS[1]).unwrap();
        fs::remove_file(dir.path().join(name)).unwrap();
        assert!(write_signed_manifest(&V, dir.path(), &key()).is_err());
        assert!(!dir.path().join(MANIFEST_NAME).exists());
        assert!(!dir.path().join(SIGNATURE_NAME).exists());
    }

    #[test]
    fn private_keys_are_64_hex_characters() {
        let text = format!("{}\n", hex::encode([7u8; 32]));
        assert_eq!(parse_private_key(&text).unwrap().seed(), &[7u8; 32]);
        for bad in [
            "",
            "abcd",
            &"zz".repeat(32),
            &"00".repeat(31),
            &"00".repeat(33),
        ] {
            assert!(parse_private_key(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn keygen_adds_the_public_key_between_the_markers() {
        let source = "pub const TRUSTED_RELEASE_KEYS: &[&str] = &[\n    // release-keys:begin\n    // release-keys:end\n];\n";
        let public = "ab".repeat(32);
        let patched = add_public_key(source, &public).unwrap();
        assert_eq!(
            patched,
            format!("pub const TRUSTED_RELEASE_KEYS: &[&str] = &[\n    // release-keys:begin\n    \"{public}\",\n    // release-keys:end\n];\n")
        );
        // Adding the same key twice, or patching a file without the marker, is refused.
        assert!(add_public_key(&patched, &public).is_err());
        assert!(add_public_key("no marker here", &public).is_err());
        // A second key lands below the first (the rotation order the docs describe).
        let second = "cd".repeat(32);
        let twice = add_public_key(&patched, &second).unwrap();
        assert!(twice.find(&public) < twice.find(&second));
    }

    #[test]
    fn the_committed_source_still_has_its_marker() {
        let source = fs::read_to_string(
            workspace_root()
                .join("crates")
                .join("updater")
                .join("src")
                .join("release_key.rs"),
        )
        .unwrap();
        assert!(add_public_key(&source, &"ab".repeat(32)).is_ok());
    }

    #[test]
    fn the_workspace_version_is_a_release_version() {
        assert!(workspace_version().is_ok());
    }
}
