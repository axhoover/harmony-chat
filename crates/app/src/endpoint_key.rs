//! Persistence of the iroh **endpoint** (transport) secret key.
//!
//! The endpoint key is the transport identity other peers address us by. The
//! transport's `spawn(.., None)` generates a fresh one each launch, so the
//! `EndpointId` (its deterministic Ed25519 public key) would CHANGE on every
//! restart — making a reopened peer undiscoverable under the connection string it
//! published before. We persist the secret in its own data-dir file so the
//! `EndpointId` stays stable across restarts.
//!
//! This is kept SEPARATE from `keystore.json`: it is the transport key, never the
//! messaging identity (see CLAUDE.md "two keys, kept separate"). It is also lower
//! stakes — a transport key is freely regenerable (only addressing churns, never
//! message confidentiality), which is why a malformed file is regenerated rather
//! than failing startup. The round-trip is unit-tested in a tempdir below.

use std::path::Path;

use thiserror::Error;

/// Why the endpoint key could not be created/persisted. Reading is best-effort
/// (a missing or malformed file regenerates), so only the create+write path errors.
#[derive(Debug, Error)]
pub enum EndpointKeyError {
    #[error("endpoint key i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Load the persisted 32-byte endpoint secret from `path`, or create + persist a
/// fresh random one if the file is absent or malformed. The returned bytes are
/// fed to `IrohTransport::spawn(.., Some(bytes))`.
pub fn load_or_create(path: impl AsRef<Path>) -> Result<[u8; 32], EndpointKeyError> {
    let path = path.as_ref();
    if let Ok(bytes) = std::fs::read(path) {
        if let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice()) {
            return Ok(key);
        }
        // Wrong length: a truncated/corrupt file. A transport key is regenerable,
        // so overwrite rather than fail (the peer just gets a new EndpointId once).
        tracing::warn!(path = %path.display(), "endpoint key malformed; regenerating");
    }
    let key = harmony_transport::IrohTransport::generate_endpoint_secret();
    write_atomic(path, &key)?;
    Ok(key)
}

/// Write `key` to `path` atomically (sibling temp file + rename), creating the
/// parent directory, with owner-only permissions where the platform supports it.
fn write_atomic(path: &Path, key: &[u8; 32]) -> Result<(), EndpointKeyError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    std::fs::write(&tmp, key)?;
    // Best effort: keep the secret owner-readable only before it lands.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn creates_then_reloads_the_same_key() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("endpoint_key");
        let first = load_or_create(&path).expect("create");
        assert!(path.exists(), "the key file is persisted on first load");
        let second = load_or_create(&path).expect("reload");
        assert_eq!(
            first, second,
            "a persisted endpoint key is stable across loads (stable EndpointId)"
        );
    }

    #[test]
    fn distinct_paths_get_distinct_keys() {
        let dir = tempdir().unwrap();
        let a = load_or_create(dir.path().join("a")).expect("a");
        let b = load_or_create(dir.path().join("b")).expect("b");
        assert_ne!(a, b, "independent data dirs get independent transport keys");
    }

    #[test]
    fn malformed_file_is_regenerated_then_stable() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("endpoint_key");
        std::fs::write(&path, b"too short").unwrap();
        let key = load_or_create(&path).expect("regenerate");
        assert_eq!(
            std::fs::read(&path).unwrap().len(),
            32,
            "the malformed file was replaced with a valid 32-byte key"
        );
        assert_eq!(load_or_create(&path).expect("reload"), key, "stable after");
    }
}
