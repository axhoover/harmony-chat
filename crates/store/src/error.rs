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
}

pub(crate) fn backend(e: impl core::fmt::Display) -> StoreError {
    StoreError::Backend(e.to_string())
}

pub(crate) fn serialization(e: impl core::fmt::Display) -> StoreError {
    StoreError::Serialization(e.to_string())
}
