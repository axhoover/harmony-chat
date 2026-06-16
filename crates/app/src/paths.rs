//! Where the app keeps its files on disk. One data directory holds three
//! distinct things, kept distinct on purpose:
//! - `keystore.json` — the identity keystore (`harmony-identity`),
//! - `store.redb`    — the durable protocol store (`harmony-store`),
//! - `settings.json` — UI-only preferences (`crate::settings`), NOT protocol.
//!
//! All paths share one [`directories::ProjectDirs`] root so they live together
//! and match [`harmony_identity::default_keystore_path`].

use std::path::PathBuf;

use directories::ProjectDirs;

fn project_dirs() -> Option<ProjectDirs> {
    ProjectDirs::from("computer", "harmony", "harmony-chat")
}

/// The platform data directory for harmony-chat, or `None` if no home/data
/// directory can be determined.
pub fn data_dir() -> Option<PathBuf> {
    project_dirs().map(|dirs| dirs.data_dir().to_path_buf())
}

/// The identity keystore path (mirrors [`harmony_identity::default_keystore_path`]).
pub fn keystore_path() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("keystore.json"))
}

/// The durable protocol store (redb) path.
pub fn store_path() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("store.redb"))
}

/// The UI-settings JSON path.
pub fn settings_path() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("settings.json"))
}
