//! Where the app keeps its files on disk. One data directory holds three
//! distinct things, kept distinct on purpose:
//! - `keystore.json` — the identity keystore (`harmony-identity`),
//! - `store.redb`    — the durable protocol store (`harmony-store`),
//! - `settings.json` — UI-only preferences (`crate::settings`), NOT protocol.
//!
//! All three derive from one [`data_dir`], so the `HARMONY_DATA_DIR` override
//! (below) moves the whole set together — that is what lets several
//! `harmony-app` instances run side by side on one machine.

use std::path::PathBuf;

use directories::ProjectDirs;

/// Environment override for the data directory. When set (and non-empty), it
/// replaces the platform default so a second instance can use its own keystore +
/// store + settings (e.g. `HARMONY_DATA_DIR=/tmp/harmony-bob cargo run -p
/// harmony-app`).
pub const DATA_DIR_ENV: &str = "HARMONY_DATA_DIR";

fn project_dirs() -> Option<ProjectDirs> {
    ProjectDirs::from("computer", "harmony", "harmony-chat")
}

/// The data directory for harmony-chat, created if missing.
///
/// Resolution: `HARMONY_DATA_DIR` if set (lets multiple instances coexist),
/// otherwise the EXISTING platform-default location (unchanged, so data written
/// before this override existed is not orphaned). Returns `None` only when no
/// override is set AND no home/data directory can be determined.
pub fn data_dir() -> Option<PathBuf> {
    let dir = match std::env::var_os(DATA_DIR_ENV) {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => project_dirs().map(|dirs| dirs.data_dir().to_path_buf())?,
    };
    // Best effort: the downstream writers (Keystore::create, settings::save) also
    // create parents, but ensuring it here means a fresh override dir exists
    // before RedbStore::open (which does not create parents) is called.
    if let Err(e) = std::fs::create_dir_all(&dir) {
        tracing::warn!(path = %dir.display(), error = %e, "could not create data directory");
    }
    Some(dir)
}

/// The identity keystore path.
pub fn keystore_path() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("keystore.json"))
}

/// The durable protocol store (redb) path.
pub fn store_path() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("store.redb"))
}

/// The persisted iroh **endpoint** (transport) secret key path. Kept separate
/// from `keystore.json` on purpose — this is the transport key, not the messaging
/// identity (see CLAUDE.md "two keys, kept separate"). Persisting it keeps the
/// `EndpointId` stable across restarts so a reopened peer stays addressable.
pub fn endpoint_key_path() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("endpoint_key"))
}

/// The UI-settings JSON path.
pub fn settings_path() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("settings.json"))
}

/// The user's custom stylesheet path. UI-only (display): the contents are layered
/// over the bundled theme at render time and never touch the protocol store. Kept
/// in its own file rather than `settings.json` because a stylesheet can be large.
pub fn custom_css_path() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("custom.css"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One test (not several) because it mutates the process-global env var:
    /// `HARMONY_DATA_DIR` redirects ALL THREE files into the same overridden
    /// directory and creating it is part of resolving; an empty value is ignored
    /// (falls back to the platform default, leaving existing data in place).
    #[test]
    fn env_override_directs_all_three_files_then_falls_back_when_empty() {
        let base = std::env::temp_dir().join(format!("harmony-paths-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        std::env::set_var(DATA_DIR_ENV, &base);
        assert_eq!(data_dir(), Some(base.clone()));
        assert!(base.is_dir(), "data_dir() creates the directory if missing");
        assert_eq!(keystore_path(), Some(base.join("keystore.json")));
        assert_eq!(store_path(), Some(base.join("store.redb")));
        assert_eq!(settings_path(), Some(base.join("settings.json")));

        // Empty is treated as unset: resolution no longer points at the override.
        std::env::set_var(DATA_DIR_ENV, "");
        assert_ne!(data_dir(), Some(base.clone()));

        std::env::remove_var(DATA_DIR_ENV);
        let _ = std::fs::remove_dir_all(&base);
    }
}
