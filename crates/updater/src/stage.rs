//! A download that only becomes a file once it is exactly what the manifest promised.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::{Asset, UpdateError};

/// A download in progress. Bytes go to `<name>.part`, hashed as they arrive and cut off
/// the moment they exceed the promised size; [`StagedDownload::finish`] renames the file
/// to `<name>` ONLY IF its size and SHA-256 are the manifest's. Dropping an unfinished
/// download deletes the partial file, so a file called `<name>` in the staging directory
/// was always complete and correct when it was written.
pub struct StagedDownload {
    file: Option<File>,
    part: PathBuf,
    dest: PathBuf,
    hasher: Sha256,
    written: u64,
    expected_size: u64,
    expected_digest: [u8; 32],
}

impl StagedDownload {
    /// Start a download of `asset` into `dir` (created if missing). `asset` must come from
    /// a verified manifest; its name is checked again here because it becomes a path.
    pub fn create(dir: &Path, asset: &Asset) -> Result<Self, UpdateError> {
        let expected_digest = asset
            .sha256_bytes()
            .ok_or_else(|| UpdateError::InvalidManifest("malformed sha256".to_string()))?;
        if asset.name.contains(['/', '\\']) || asset.name.starts_with('.') || asset.name.is_empty()
        {
            return Err(UpdateError::InvalidManifest(format!(
                "asset name {:?} is not a plain file name",
                asset.name
            )));
        }
        fs::create_dir_all(dir)
            .map_err(|e| UpdateError::io(format!("could not create {}", dir.display()), e))?;
        let dest = dir.join(&asset.name);
        let part = dir.join(format!("{}.part", asset.name));
        let file = File::create(&part)
            .map_err(|e| UpdateError::io(format!("could not create {}", part.display()), e))?;
        Ok(Self {
            file: Some(file),
            part,
            dest,
            hasher: Sha256::new(),
            written: 0,
            expected_size: asset.size,
            expected_digest,
        })
    }

    /// Append one chunk. Fails, and the download is over, once more bytes arrive than the
    /// manifest promised: a server cannot make the app fill the disk.
    pub fn write(&mut self, chunk: &[u8]) -> Result<(), UpdateError> {
        let total = self.written.saturating_add(chunk.len() as u64);
        if total > self.expected_size {
            return Err(UpdateError::TooLarge {
                expected: self.expected_size,
            });
        }
        let Some(file) = self.file.as_mut() else {
            return Err(UpdateError::InvalidManifest(
                "the download was already finished".to_string(),
            ));
        };
        file.write_all(chunk)
            .map_err(|e| UpdateError::io(format!("could not write {}", self.part.display()), e))?;
        self.hasher.update(chunk);
        self.written = total;
        Ok(())
    }

    /// Bytes received so far.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// The size the manifest promised.
    pub fn expected_size(&self) -> u64 {
        self.expected_size
    }

    /// Check size and digest, then make the download a real file. Returns its path.
    pub fn finish(mut self) -> Result<PathBuf, UpdateError> {
        if self.written != self.expected_size {
            return Err(UpdateError::WrongSize {
                expected: self.expected_size,
                found: self.written,
            });
        }
        let digest: [u8; 32] = std::mem::take(&mut self.hasher).finalize().into();
        if digest != self.expected_digest {
            return Err(UpdateError::WrongDigest);
        }
        if let Some(file) = self.file.take() {
            file.sync_all().map_err(|e| {
                UpdateError::io(format!("could not flush {}", self.part.display()), e)
            })?;
        }
        fs::rename(&self.part, &self.dest)
            .map_err(|e| UpdateError::io(format!("could not move {}", self.part.display()), e))?;
        Ok(self.dest.clone())
    }
}

impl Drop for StagedDownload {
    fn drop(&mut self) {
        // After a successful `finish` the partial file was renamed away and this is a
        // no-op; otherwise it removes what was written.
        self.file = None;
        let _ = fs::remove_file(&self.part);
    }
}

/// Re-check a file against the manifest's size and SHA-256. Run on a file staged by an
/// earlier launch before reusing it, and AGAIN right before installing: the staging
/// directory is user-writable, so what is installed is whatever passes this check at that
/// moment, not whatever passed it at download time.
pub fn verify_file(path: &Path, asset: &Asset) -> Result<(), UpdateError> {
    let expected_digest = asset
        .sha256_bytes()
        .ok_or_else(|| UpdateError::InvalidManifest("malformed sha256".to_string()))?;
    let context = || format!("could not read {}", path.display());
    let mut file = File::open(path).map_err(|e| UpdateError::io(context(), e))?;
    let found = file
        .metadata()
        .map_err(|e| UpdateError::io(context(), e))?
        .len();
    if found != asset.size {
        return Err(UpdateError::WrongSize {
            expected: asset.size,
            found,
        });
    }
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    let mut total: u64 = 0;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| UpdateError::io(context(), e))?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > asset.size {
            return Err(UpdateError::TooLarge {
                expected: asset.size,
            });
        }
        hasher.update(buffer.get(..read).unwrap_or_default());
    }
    if total != asset.size {
        return Err(UpdateError::WrongSize {
            expected: asset.size,
            found: total,
        });
    }
    let digest: [u8; 32] = hasher.finalize().into();
    if digest != expected_digest {
        return Err(UpdateError::WrongDigest);
    }
    Ok(())
}

/// Delete everything in the staging directory except `keep` (a file name). Best effort:
/// old downloads and partial files only cost disk space.
pub fn clear_staging(dir: &Path, keep: Option<&str>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if keep.is_some_and(|name| entry.file_name().to_str() == Some(name)) {
            continue;
        }
        let path = entry.path();
        let _ = if path.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
    }
}

/// The size and SHA-256 (lowercase hex) of a file, read in pieces. What the release
/// tooling writes into a manifest.
pub fn file_size_and_sha256(path: &Path) -> Result<(u64, String), UpdateError> {
    let context = || format!("could not read {}", path.display());
    let mut file = File::open(path).map_err(|e| UpdateError::io(context(), e))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    let mut total: u64 = 0;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| UpdateError::io(context(), e))?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        hasher.update(buffer.get(..read).unwrap_or_default());
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// The SHA-256 of `bytes`, as the lowercase hex a manifest carries.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset_for(bytes: &[u8]) -> Asset {
        Asset {
            target: "other".to_string(),
            name: "payload.bin".to_string(),
            size: bytes.len() as u64,
            sha256: sha256_hex(bytes),
        }
    }

    fn tempdir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn a_correct_download_becomes_the_named_file() {
        let dir = tempdir();
        let payload = b"the new version".to_vec();
        let asset = asset_for(&payload);
        let mut staged = StagedDownload::create(dir.path(), &asset).unwrap();
        for chunk in payload.chunks(4) {
            staged.write(chunk).unwrap();
        }
        assert_eq!(staged.written(), payload.len() as u64);
        let path = staged.finish().unwrap();
        assert_eq!(path, dir.path().join("payload.bin"));
        assert_eq!(fs::read(&path).unwrap(), payload);
        assert!(!dir.path().join("payload.bin.part").exists());
        assert!(verify_file(&path, &asset).is_ok());
    }

    #[test]
    fn a_wrong_digest_leaves_no_file_behind() {
        let dir = tempdir();
        let asset = asset_for(b"what was promised");
        let mut staged = StagedDownload::create(dir.path(), &asset).unwrap();
        staged.write(b"what was SERVED!!!").unwrap_err(); // one byte too long: refused
        let mut staged = StagedDownload::create(dir.path(), &asset).unwrap();
        staged.write(b"what was SERVED!!").unwrap(); // same length, other bytes
        let got = staged.finish();
        assert!(matches!(got, Err(UpdateError::WrongDigest)), "{got:?}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_short_download_is_refused() {
        let dir = tempdir();
        let asset = asset_for(b"0123456789");
        let mut staged = StagedDownload::create(dir.path(), &asset).unwrap();
        staged.write(b"01234").unwrap();
        let got = staged.finish();
        assert!(
            matches!(
                got,
                Err(UpdateError::WrongSize {
                    expected: 10,
                    found: 5
                })
            ),
            "{got:?}"
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_download_is_cut_off_at_the_promised_size() {
        let dir = tempdir();
        let asset = asset_for(b"0123456789");
        let mut staged = StagedDownload::create(dir.path(), &asset).unwrap();
        staged.write(b"0123456789").unwrap();
        let got = staged.write(b"x");
        assert!(
            matches!(got, Err(UpdateError::TooLarge { expected: 10 })),
            "{got:?}"
        );
        // Nothing past the promised size reached the disk.
        assert_eq!(
            fs::metadata(dir.path().join("payload.bin.part"))
                .unwrap()
                .len(),
            10
        );
        drop(staged);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn an_abandoned_download_is_deleted() {
        let dir = tempdir();
        let asset = asset_for(b"0123456789");
        let mut staged = StagedDownload::create(dir.path(), &asset).unwrap();
        staged.write(b"0123").unwrap();
        drop(staged);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_name_that_is_a_path_is_refused() {
        let dir = tempdir();
        for name in ["../escape", "a/b", "a\\b", ".hidden", ""] {
            let mut asset = asset_for(b"x");
            asset.name = name.to_string();
            assert!(
                StagedDownload::create(dir.path(), &asset).is_err(),
                "{name:?}"
            );
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn verify_file_catches_a_file_changed_after_staging() {
        let dir = tempdir();
        let payload = b"the new version".to_vec();
        let asset = asset_for(&payload);
        let path = dir.path().join("payload.bin");
        fs::write(&path, &payload).unwrap();
        assert!(verify_file(&path, &asset).is_ok());

        fs::write(&path, b"the NEW version").unwrap(); // same size
        assert!(matches!(
            verify_file(&path, &asset),
            Err(UpdateError::WrongDigest)
        ));
        fs::write(&path, b"longer than what was promised").unwrap();
        assert!(matches!(
            verify_file(&path, &asset),
            Err(UpdateError::WrongSize { .. })
        ));
        fs::remove_file(&path).unwrap();
        assert!(matches!(
            verify_file(&path, &asset),
            Err(UpdateError::Io { .. })
        ));
    }

    #[test]
    fn file_size_and_sha256_matches_the_in_memory_digest() {
        let dir = tempdir();
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let path = dir.path().join("big.bin");
        fs::write(&path, &payload).unwrap();
        assert_eq!(
            file_size_and_sha256(&path).unwrap(),
            (payload.len() as u64, sha256_hex(&payload))
        );
        // The well-known digest of the empty input.
        fs::write(&path, b"").unwrap();
        assert_eq!(
            file_size_and_sha256(&path).unwrap(),
            (
                0,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string()
            )
        );
    }

    #[test]
    fn clear_staging_keeps_only_the_named_file() {
        let dir = tempdir();
        fs::write(dir.path().join("keep.bin"), b"k").unwrap();
        fs::write(dir.path().join("old.bin"), b"o").unwrap();
        fs::write(dir.path().join("old.bin.part"), b"p").unwrap();
        fs::create_dir(dir.path().join("scratch")).unwrap();
        fs::write(dir.path().join("scratch").join("x"), b"x").unwrap();
        clear_staging(dir.path(), Some("keep.bin"));
        let left: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("keep.bin")]);
        clear_staging(dir.path(), None);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        clear_staging(&dir.path().join("missing"), None); // no panic, no error
    }
}
