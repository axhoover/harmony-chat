//! `harmony-depot`: a space's optional DEPOT, an always-on, non-participant
//! store-and-forward folder on any WebDAV server (a Nextcloud share link works),
//! shown as "Relay" in the app. See `docs/relay.md`.
//!
//! The depot is a dumb file store. It runs none of our code and is trusted for
//! nothing but availability: every device uploads its OWN frames (sealed again
//! under a key only members derive, [`layout`]), polls for everyone else's
//! ([`reader`]), records how far it has read in a sealed ack file, and deletes what
//! every device has read or what is older than the retention ([`prune`]). MLS still
//! authenticates every frame in the engine; the depot can withhold or delete files
//! (liveness), never forge or read one.
//!
//! The pure modules ([`layout`], [`reader`], [`prune`]) are deterministic and
//! unit-tested; [`client`] moves sealed bytes over a [`DepotBackend`]
//! ([`WebDavBackend`] for real, [`MemoryBackend`] in tests). Names no MLS, iroh or
//! engine type.

pub mod backend;
pub mod client;
pub mod layout;
pub mod prune;
pub mod reader;
pub mod webdav;

pub use backend::{BackendError, DepotBackend, DirListing, Entry, MemoryBackend};
pub use client::{DepotClient, Fetched};
pub use layout::{AckFile, DepotKeys, FrameFile, RunId, Tag, NOTE_FILE};
pub use prune::{plan_prune, AckEntry, PrunePlan};
pub use reader::{FrameKey, Listing, Reader};
pub use webdav::WebDavBackend;

use thiserror::Error;

/// Most bytes of frames one upload carries (a sealed file stays well under the
/// WebDAV backend's read cap).
pub const MAX_UPLOAD_BYTES: usize = 1024 * 1024;

/// Errors from the depot.
#[derive(Debug, Error)]
pub enum DepotError {
    #[error(transparent)]
    Backend(#[from] BackendError),
    /// The folder holds things Harmony did not put there.
    #[error(
        "this folder already holds other files ({}); share a new, empty folder used only for Harmony",
        .0.join(", ")
    )]
    NotDedicated(Vec<String>),
    #[error("sealing a relay file failed")]
    Seal,
    #[error("a relay file does not open under this space's key")]
    Open,
    #[error("relay file codec error: {0}")]
    Codec(String),
    #[error("the OS random number generator failed: {0}")]
    Rng(String),
    #[error("the relay returned different bytes than were written")]
    ProbeMismatch,
}
