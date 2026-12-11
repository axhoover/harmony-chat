//! The "stay signed in" seam: a 256-bit secret per keychain factor, held in a
//! platform secret store (macOS Keychain, Windows Credential Manager, Linux
//! Secret Service). The keystore only talks to [`SecretStore`]; the OS-backed
//! implementation lives in the app shell so this crate stays testable.

use std::collections::BTreeMap;
use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::IdentityError;

/// A minimal secret store keyed by entry name.
pub trait SecretStore {
    /// Store (or replace) `secret` under `entry`.
    fn put(&self, entry: &str, secret: &[u8; 32]) -> Result<(), IdentityError>;
    /// The secret under `entry`, or `None` if there is none.
    fn get(&self, entry: &str) -> Result<Option<Zeroizing<[u8; 32]>>, IdentityError>;
    /// Remove `entry`. Removing a missing entry is not an error.
    fn delete(&self, entry: &str) -> Result<(), IdentityError>;
}

/// An in-memory [`SecretStore`] for tests and for platforms with no secret
/// store. Holds nothing across restarts.
#[derive(Default)]
pub struct MemorySecretStore {
    entries: Mutex<BTreeMap<String, Zeroizing<[u8; 32]>>>,
}

impl SecretStore for MemorySecretStore {
    fn put(&self, entry: &str, secret: &[u8; 32]) -> Result<(), IdentityError> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| IdentityError::Keychain("poisoned".into()))?;
        map.insert(entry.to_string(), Zeroizing::new(*secret));
        Ok(())
    }

    fn get(&self, entry: &str) -> Result<Option<Zeroizing<[u8; 32]>>, IdentityError> {
        let map = self
            .entries
            .lock()
            .map_err(|_| IdentityError::Keychain("poisoned".into()))?;
        Ok(map.get(entry).cloned())
    }

    fn delete(&self, entry: &str) -> Result<(), IdentityError> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| IdentityError::Keychain("poisoned".into()))?;
        map.remove(entry);
        Ok(())
    }
}

/// A [`SecretStore`] that keeps each secret in its own file in one directory, readable
/// only by this user (directory `0700`, files `0600` on Unix).
///
/// This is what "stay signed in" uses on macOS instead of the Keychain. Builds that are
/// not signed with an Apple-issued certificate (Harmony's releases are ad-hoc sealed, see
/// `docs/releasing.md`) are known to the Keychain only by their code hash, which changes
/// with every update, so every update would ask for the keychain password again, even
/// after "Always Allow". The trade-off: any program running as this user can read these
/// files (the Keychain would have asked first). Other accounts on the machine cannot.
pub struct FileSecretStore {
    dir: std::path::PathBuf,
}

impl FileSecretStore {
    /// A store in `dir` (created on the first `put`).
    pub fn new(dir: impl Into<std::path::PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The file for `entry`. Entry names are the keystore's own (`hex:hex:hex`), so only
    /// lowercase hex digits and `:` are accepted; `:` becomes `-` in the file name. Nothing
    /// else can reach the path, so an entry can never name a file outside `dir`.
    fn path(&self, entry: &str) -> Result<std::path::PathBuf, IdentityError> {
        let valid = !entry.is_empty()
            && entry
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b':');
        if !valid {
            return Err(IdentityError::Keychain(format!(
                "unexpected secret entry name {entry:?}"
            )));
        }
        Ok(self.dir.join(entry.replace(':', "-")))
    }

    fn io_err(what: &str, e: std::io::Error) -> IdentityError {
        IdentityError::Keychain(format!("{what}: {e}"))
    }
}

impl SecretStore for FileSecretStore {
    fn put(&self, entry: &str, secret: &[u8; 32]) -> Result<(), IdentityError> {
        use std::io::Write as _;

        let path = self.path(entry)?;
        let mut dir = std::fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
        dir.create(&self.dir)
            .map_err(|e| Self::io_err("could not create the secret folder", e))?;

        // Write a fresh temporary file, then rename it over the entry, so a crash never
        // leaves a half-written secret.
        let temporary = path.with_extension("tmp");
        let _ = std::fs::remove_file(&temporary);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let written = options.open(&temporary).and_then(|mut file| {
            file.write_all(secret)?;
            file.sync_all()
        });
        if let Err(e) = written {
            let _ = std::fs::remove_file(&temporary);
            return Err(Self::io_err("could not write the secret", e));
        }
        std::fs::rename(&temporary, &path).map_err(|e| {
            let _ = std::fs::remove_file(&temporary);
            Self::io_err("could not save the secret", e)
        })
    }

    fn get(&self, entry: &str) -> Result<Option<Zeroizing<[u8; 32]>>, IdentityError> {
        let path = self.path(entry)?;
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Self::io_err("could not read the secret", e)),
        };
        let secret: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::Keychain("stored secret has the wrong length".into()))?;
        Ok(Some(Zeroizing::new(secret)))
    }

    fn delete(&self, entry: &str) -> Result<(), IdentityError> {
        match std::fs::remove_file(self.path(entry)?) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Self::io_err("could not remove the secret", e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTRY: &str = "00ff:a1b2:c3d4";

    #[test]
    fn a_file_store_keeps_puts_replaces_and_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path().join("signed-in"));
        assert!(store.get(ENTRY).unwrap().is_none());
        store.delete(ENTRY).unwrap(); // a missing entry is not an error

        store.put(ENTRY, &[7u8; 32]).unwrap();
        assert_eq!(*store.get(ENTRY).unwrap().unwrap(), [7u8; 32]);
        // A second store on the same folder (the next launch) sees it.
        let again = FileSecretStore::new(dir.path().join("signed-in"));
        assert_eq!(*again.get(ENTRY).unwrap().unwrap(), [7u8; 32]);

        store.put(ENTRY, &[9u8; 32]).unwrap();
        assert_eq!(*store.get(ENTRY).unwrap().unwrap(), [9u8; 32]);
        // No temporary file is left behind.
        let names: Vec<_> = std::fs::read_dir(dir.path().join("signed-in"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("00ff-a1b2-c3d4")]);

        store.delete(ENTRY).unwrap();
        assert!(store.get(ENTRY).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn only_this_user_can_read_the_secrets() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("signed-in");
        let store = FileSecretStore::new(&folder);
        store.put(ENTRY, &[1u8; 32]).unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&folder), 0o700);
        assert_eq!(mode(&folder.join("00ff-a1b2-c3d4")), 0o600);
    }

    #[test]
    fn entry_names_cannot_leave_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        for bad in ["", "../x", "a/b", "ABC", "x.tmp", "..", "a\\b"] {
            assert!(store.put(bad, &[0u8; 32]).is_err(), "{bad:?}");
            assert!(store.get(bad).is_err(), "{bad:?}");
            assert!(store.delete(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_damaged_secret_is_an_error_not_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        std::fs::write(dir.path().join("00ff-a1b2-c3d4"), [1u8; 31]).unwrap();
        assert!(store.get(ENTRY).is_err());
    }
}
