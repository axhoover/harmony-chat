//! File-attachment reference. Content-addressed: only this metadata propagates;
//! the bytes move out of band via an explicit blob fetch (see [`FileRef`]).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum file size we will serve or fetch, in bytes (150 MiB). A guard against
/// oversize abuse; the propagation cost is unaffected because only the [`FileRef`]
/// metadata is ever broadcast. Fits a `u32`, so transport length checks are exact.
/// (Inline preview is gated separately and much smaller — large files download
/// rather than render; see the app's render threshold.)
pub const MAX_FILE_BYTES: u64 = 150 * 1024 * 1024;
/// Maximum file-name length in UTF-8 bytes (display + download hint only).
pub const MAX_FILE_NAME_BYTES: usize = 255;
/// Maximum declared MIME-type length in UTF-8 bytes.
pub const MAX_MIME_BYTES: usize = 127;

/// A content-addressed reference to a file attachment — the ONLY file artifact that
/// propagates (inside a [`Content::File`](crate::Content::File) chat message). It
/// names the bytes without carrying them; the bytes move only via an explicit blob
/// fetch keyed by [`hash`](Self::hash). Putting file bytes onto any propagation path
/// is a bug, the same invariant as [`AvatarRef`](crate::AvatarRef).
///
/// `hash` is the BLAKE3 of the file bytes (matches iroh-blobs' content hash);
/// `size` is their exact length (a fetch rejects a mismatch); `name` is the original
/// filename (display + download); `mime` is the IANA media type for rendering
/// (`image/*` and `video/*` render inline), or empty if unknown.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct FileRef {
    pub hash: [u8; 32],
    pub size: u64,
    pub name: String,
    pub mime: String,
}

impl FileRef {
    /// Whether this file should render as an inline image (`image/*`).
    pub fn is_image(&self) -> bool {
        self.mime.starts_with("image/")
    }

    /// Whether this file should render as an inline video (`video/*`).
    pub fn is_video(&self) -> bool {
        self.mime.starts_with("video/")
    }

    /// Validate the author-controlled fields against the documented caps. Pure and
    /// panic-free; the first violation wins. The size cap is the real abuse guard;
    /// the name/mime ceilings only bound wire/log size and reject control chars.
    pub fn validate(&self) -> Result<(), FileError> {
        if self.size == 0 {
            return Err(FileError::Empty);
        }
        if self.size > MAX_FILE_BYTES {
            return Err(FileError::TooLarge);
        }
        if self.name.trim().is_empty() {
            return Err(FileError::NameEmpty);
        }
        if self.name.len() > MAX_FILE_NAME_BYTES {
            return Err(FileError::NameTooLong);
        }
        if self.mime.len() > MAX_MIME_BYTES {
            return Err(FileError::MimeTooLong);
        }
        if self.name.chars().any(char::is_control) || self.mime.chars().any(char::is_control) {
            return Err(FileError::ControlChar);
        }
        Ok(())
    }
}

/// Typed reasons a [`FileRef`] fails validation. Pure; never panics.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum FileError {
    #[error("file is empty")]
    Empty,
    #[error("file exceeds the maximum upload size")]
    TooLarge,
    #[error("file name is empty")]
    NameEmpty,
    #[error("file name exceeds 255 UTF-8 bytes")]
    NameTooLong,
    #[error("mime type exceeds 127 UTF-8 bytes")]
    MimeTooLong,
    #[error("file name or mime contains a control character")]
    ControlChar,
}
