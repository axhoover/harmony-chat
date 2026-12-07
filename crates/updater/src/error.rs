//! The one error type of the update path.

use std::path::PathBuf;

/// Everything that can stop an update. Every variant leaves the installed app untouched,
/// except [`UpdateError::Swap`], which says so in its message.
#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("this build has no release key, so it cannot verify an update")]
    NoReleaseKey,
    #[error("the release key {0:?}… in this build is not a valid hybrid public key")]
    BadReleaseKey(String),
    #[error("the update manifest is larger than {max} bytes")]
    ManifestTooLarge { max: usize },
    #[error("the update manifest's signature file is not one hybrid signature in hex")]
    MalformedSignature,
    #[error("the update manifest's signature does not verify against Harmony's release key")]
    BadSignature,
    #[error("the update manifest could not be read: {0}")]
    MalformedManifest(String),
    #[error("the update manifest has format {found}, and this build reads format {expected}")]
    UnsupportedFormat { found: u32, expected: u32 },
    #[error("the update manifest is not valid: {0}")]
    InvalidManifest(String),
    #[error("the download is larger than the {expected} bytes the release promised")]
    TooLarge { expected: u64 },
    #[error("the download is {found} bytes, and the release promised {expected}")]
    WrongSize { expected: u64, found: u64 },
    #[error("the download's SHA-256 does not match the one the release promised")]
    WrongDigest,
    #[error("the release key could not sign the manifest")]
    Signing,
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{tool} failed: {detail}")]
    Tool { tool: &'static str, detail: String },
    #[error("the downloaded archive does not hold exactly one app")]
    NoBundle,
    #[error("the downloaded app is {found:?}, not Harmony")]
    WrongBundle { found: String },
    #[error(
        "the downloaded app says it is version {found:?}, not the {expected} the release promised"
    )]
    WrongBundleVersion { expected: String, found: String },
    #[error("this copy of Harmony cannot replace itself: {0}")]
    NotReplaceable(String),
    #[error("the new version could not be put in place at {path}: {detail}")]
    Swap { path: PathBuf, detail: String },
    #[error("the new version is installed, but it could not be started: {0}")]
    Relaunch(String),
}

impl UpdateError {
    /// Wrap an I/O error with what was being attempted.
    pub(crate) fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}
