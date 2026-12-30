//! Keep hold of a dragged file that will be DELETED when its drag ends.
//!
//! Some drag sources hand over a file that lives in a temporary folder and remove it
//! as soon as the drag is over. The macOS screenshot thumbnail (the preview that
//! floats in the corner after Cmd+Shift+4) is the one people meet: its file sits in
//! `$TMPDIR/TemporaryItems/NSIRD_screencaptureui_…/` and is gone once dropped, which
//! is before the webview's `drop` event reaches Rust and the app reads it ("Couldn't
//! read “Screenshot ….png”").
//!
//! So while such a file is dragged OVER the chat (the drag is still live, the file
//! still exists), [`hold`] links it, or copies it when a link is not possible, into
//! the app's own `drop-hold` folder; the drop then reads that copy ([`take`]) and
//! deletes it. Only files in a temporary location are held ([`is_transient`]), so a
//! drag of an ordinary file costs nothing. At most one drag's files are held at a
//! time, and the folder is emptied the first time it is used in a run.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// The held copies of the files of the drag in progress: (dragged path, copy).
static HELD: Mutex<Vec<(PathBuf, PathBuf)>> = Mutex::new(Vec::new());
/// Whether this run emptied the hold folder yet (left-overs of a crash).
static SWEPT: Mutex<bool> = Mutex::new(false);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The folder copies are held in: `<data dir>/drop-hold`.
fn hold_dir() -> Option<PathBuf> {
    crate::paths::data_dir().map(|dir| dir.join("drop-hold"))
}

/// The temporary folders of this system, as given and as resolved (on macOS
/// `$TMPDIR` is under `/var`, a link to `/private/var`, and a drag may name either).
fn temp_roots() -> Vec<PathBuf> {
    let tmp = std::env::temp_dir();
    let mut roots = vec![tmp.clone()];
    if let Ok(real) = tmp.canonicalize() {
        if !roots.contains(&real) {
            roots.push(real);
        }
    }
    roots
}

/// Whether `path` lives where its owner may delete it as soon as the drag ends: under
/// one of `temp_roots`, or in a `TemporaryItems` folder (where macOS apps keep the
/// files they hand to a drag).
pub(crate) fn is_transient(path: &Path, temp_roots: &[PathBuf]) -> bool {
    path.components().any(|c| c.as_os_str() == "TemporaryItems")
        || temp_roots
            .iter()
            .any(|root| !root.as_os_str().is_empty() && path.starts_with(root))
}

/// Hold a copy of every transient file among `paths` (the files of the drag now over
/// the chat). Called on every `dragover`, so a file already held is skipped; copies of
/// files from an earlier drag are let go. Best effort: a file that cannot be held is
/// read from where it is at the drop, as before.
pub(crate) fn hold(paths: &[PathBuf]) {
    let roots = temp_roots();
    let wanted: Vec<&PathBuf> = paths.iter().filter(|p| is_transient(p, &roots)).collect();
    let mut held = lock(&HELD);
    if wanted.is_empty() && held.is_empty() {
        return;
    }
    let Some(dir) = hold_dir() else { return };
    sweep_once(&dir, &held);
    // Let go of the copies of an earlier drag.
    held.retain(|(from, copy)| {
        let keep = paths.contains(from);
        if !keep {
            remove(copy);
        }
        keep
    });
    for path in wanted {
        if held.iter().any(|(from, _)| from == path) {
            continue;
        }
        if let Some(copy) = hold_one(&dir, path) {
            held.push((path.clone(), copy));
        }
    }
}

/// Empty the hold folder once per run, unless it already holds this run's copies.
fn sweep_once(dir: &Path, held: &[(PathBuf, PathBuf)]) {
    let mut swept = lock(&SWEPT);
    if *swept || !held.is_empty() {
        return;
    }
    *swept = true;
    if let Err(e) = std::fs::remove_dir_all(dir) {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(path = %dir.display(), error = %e, "could not empty the drop hold folder");
        }
    }
}

/// Link (or else copy) `path` into `dir` under a name no other held file has.
fn hold_one(dir: &Path, path: &Path) -> Option<PathBuf> {
    if !path.is_file() {
        return None;
    }
    if let Err(e) = std::fs::create_dir_all(dir) {
        tracing::warn!(path = %dir.display(), error = %e, "could not create the drop hold folder");
        return None;
    }
    let name = path.file_name()?.to_string_lossy().into_owned();
    let copy = (0u32..1000)
        .map(|n| dir.join(format!("{n}-{name}")))
        .find(|candidate| !candidate.exists())?;
    // A hard link is instant and costs no space; it fails across volumes, where a
    // copy (a clone on APFS) does the job.
    if std::fs::hard_link(path, &copy).is_ok() {
        return Some(copy);
    }
    match std::fs::copy(path, &copy) {
        Ok(_) => Some(copy),
        Err(e) => {
            // The file's name stays out of the log (it may never be sent); its kind is enough.
            tracing::warn!(extension = %extension(path), error = %e, "could not hold a dragged file");
            remove(&copy);
            None
        }
    }
}

/// The held copy of the dropped file `path`, if any; it is no longer held, so the
/// caller deletes it ([`release`]) once read.
pub(crate) fn take(path: &Path) -> Option<PathBuf> {
    let mut held = lock(&HELD);
    let at = held.iter().position(|(from, _)| from == path)?;
    Some(held.swap_remove(at).1)
}

/// Delete a copy handed out by [`take`].
pub(crate) fn release(copy: &Path) {
    remove(copy);
}

/// A file's extension for the log, never its name.
fn extension(path: &Path) -> String {
    path.extension()
        .map(|e| e.to_string_lossy().chars().take(10).collect())
        .unwrap_or_default()
}

fn remove(copy: &Path) {
    if let Err(e) = std::fs::remove_file(copy) {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(extension = %extension(copy), error = %e, "could not delete a held drop");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_macos_screenshot_thumbnail_drag_is_transient() {
        let roots = vec![PathBuf::from("/var/folders/ab/xyz/T/")];
        let shot = Path::new(
            "/var/folders/ab/xyz/T/TemporaryItems/NSIRD_screencaptureui_Q1w2/Screenshot 2026-12-28 at 1.47.15 PM.png",
        );
        assert!(is_transient(shot, &roots));
        // The same file named through the resolved `/private/var` link.
        let private = Path::new(
            "/private/var/folders/ab/xyz/T/TemporaryItems/NSIRD_screencaptureui_Q1w2/Screenshot.png",
        );
        assert!(is_transient(private, &roots));
        assert!(is_transient(
            Path::new("/private/var/folders/ab/xyz/T/other.png"),
            &[PathBuf::from("/private/var/folders/ab/xyz/T")]
        ));
    }

    #[test]
    fn an_ordinary_file_is_not_held() {
        let roots = vec![PathBuf::from("/var/folders/ab/xyz/T/"), PathBuf::new()];
        assert!(!is_transient(
            Path::new("/Users/alex/Desktop/Screenshot 2026-12-28 at 1.47.15 PM.png"),
            &roots
        ));
        // A prefix that is not a whole folder name does not count.
        assert!(!is_transient(
            Path::new("/var/folders/ab/xyzzy/a.png"),
            &roots
        ));
    }

    /// The bug: the drag source deletes its file when the drop ends, before the app
    /// reads it. A file held while it was dragged over the chat is still readable.
    #[test]
    fn a_dragged_temporary_file_deleted_at_the_drop_still_reads() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let source = tmp
            .path()
            .join("TemporaryItems")
            .join("NSIRD_screencaptureui_x");
        std::fs::create_dir_all(&source).expect("mkdir");
        let shot = source.join("Screenshot.png");
        std::fs::write(&shot, b"\x89PNG pixels").expect("write");
        let dir = tmp.path().join("hold");

        let copy = hold_one(&dir, &shot).expect("held");
        // The screenshot tool removes its file (and folder) as the drag ends.
        std::fs::remove_dir_all(&source).expect("rm");
        assert_eq!(std::fs::read(&copy).expect("read"), b"\x89PNG pixels");
        release(&copy);
        assert!(!copy.exists());
    }

    #[test]
    fn two_held_files_of_the_same_name_do_not_collide() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let a = tmp.path().join("a").join("x.png");
        let b = tmp.path().join("b").join("x.png");
        for (p, body) in [(&a, b"A"), (&b, b"B")] {
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(p, body).expect("write");
        }
        let dir = tmp.path().join("hold");
        let ca = hold_one(&dir, &a).expect("a");
        let cb = hold_one(&dir, &b).expect("b");
        assert_ne!(ca, cb);
        assert_eq!(std::fs::read(&ca).expect("a"), b"A");
        assert_eq!(std::fs::read(&cb).expect("b"), b"B");
        // A path that is gone (or a folder) is not held.
        assert!(hold_one(&dir, &tmp.path().join("missing.png")).is_none());
        assert!(hold_one(&dir, tmp.path()).is_none());
    }
}
