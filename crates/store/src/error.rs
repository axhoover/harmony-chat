//! The persistence-boundary error type + its `map_err` helpers.

use harmony_core_types::ChannelId;
use thiserror::Error;

/// Errors surfaced at the persistence boundary.
#[derive(Debug, Error)]
pub enum StoreError {
    /// An I/O failure opening or accessing the database file.
    #[error("io error: {0}")]
    Io(String),
    /// A backend (redb transaction/table) failure.
    #[error("backend error: {0}")]
    Backend(String),
    /// A value could not be (de)serialized.
    #[error("serialization error: {0}")]
    Serialization(String),
    /// The requested key (e.g. a channel's group state) does not exist.
    #[error("not found: {0:?}")]
    NotFound(ChannelId),
    /// Stored bytes are present but structurally invalid.
    #[error("corrupt data: {0}")]
    Corrupt(String),
    /// The database was written by a build with a different storage schema. There
    /// is no migration: the data directory must be reset (or opened by the build
    /// that wrote it). `found` is 0 for a database from before the version gate.
    #[error("store schema {found} is not supported (this build uses {expected}); reset the data directory")]
    SchemaMismatch { found: u64, expected: u64 },
}

pub(crate) fn backend(e: impl core::fmt::Display) -> StoreError {
    StoreError::Backend(e.to_string())
}

pub(crate) fn serialization(e: impl core::fmt::Display) -> StoreError {
    StoreError::Serialization(e.to_string())
}
