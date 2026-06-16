//! Durable per-channel **bootstrap peers**, so a restart can reconnect without
//! the user re-pasting a connection string.
//!
//! When the user joins a channel they paste an inviter's [`PeerAddr`]; the runner
//! keeps that only in memory (`catch_up_peers`), so on a process restart it is
//! gone and the rebuilt transport has no one to dial — the channel is silently
//! severed. We remember those addresses here, in a small JSON sidecar in the data
//! dir (like `settings.json`, NOT the protocol store), and replay them into
//! `join_channel` on restart.
//!
//! Load on start, update on a successful join. I/O is total/atomic, mirroring
//! `settings`: a missing or unreadable file yields an empty book, and `save`
//! writes a temp file then renames. The round-trip is unit-tested below.

use std::collections::BTreeMap;
use std::path::Path;

use harmony_core_types::ChannelId;
use harmony_transport::PeerAddr;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Persisted map of channel name -> the bootstrap peers to dial when reconnecting.
/// A `BTreeMap` keeps the on-disk JSON stable/diff-friendly.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerBook {
    channels: BTreeMap<String, Vec<PeerAddr>>,
}

impl PeerBook {
    /// The remembered bootstrap peers for `channel` (empty if none, e.g. a channel
    /// we founded).
    pub fn peers(&self, channel: &ChannelId) -> Vec<PeerAddr> {
        self.channels.get(&channel.0).cloned().unwrap_or_default()
    }

    /// Remember `peers` as the bootstrap set for `channel`, replacing any previous
    /// entry. An empty set is ignored: a founder has nothing to dial, and we must
    /// not erase a real entry (e.g. on a later founder-side rejoin).
    pub fn set(&mut self, channel: &ChannelId, peers: Vec<PeerAddr>) {
        if peers.is_empty() {
            return;
        }
        self.channels.insert(channel.0.clone(), peers);
    }
}

/// Why the peer book could not be saved.
#[derive(Debug, Error)]
pub enum PeerBookError {
    #[error("peer book i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("peer book serialization error: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// Load the peer book from `path`. Total: an absent or unparseable file yields an
/// empty book — a fresh install reconnects nothing, which is correct.
pub fn load(path: impl AsRef<Path>) -> PeerBook {
    match std::fs::read(path.as_ref()) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => PeerBook::default(),
    }
}

/// Save the peer book to `path` atomically (temp file + rename), creating the
/// parent directory if needed.
pub fn save(path: impl AsRef<Path>, book: &PeerBook) -> Result<(), PeerBookError> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let bytes = serde_json::to_vec_pretty(book)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Load, remember `peers` for `channel`, and save back — the one call a join site
/// makes. Best-effort: a save failure is logged, never surfaced to the user (a
/// lost reconnect hint is recoverable by re-pasting the connection string).
pub fn remember(path: impl AsRef<Path>, channel: &ChannelId, peers: Vec<PeerAddr>) {
    if peers.is_empty() {
        return;
    }
    let path = path.as_ref();
    let mut book = load(path);
    book.set(channel, peers);
    if let Err(e) = save(path, &book) {
        tracing::warn!(error = %e, "could not persist bootstrap peers");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use tempfile::tempdir;

    fn addr(tag: u8, port: u16) -> PeerAddr {
        PeerAddr {
            endpoint_pubkey: [tag; 32],
            direct_addrs: vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)],
            relay_url: None,
        }
    }

    fn channel(name: &str) -> ChannelId {
        ChannelId(name.to_string())
    }

    #[test]
    fn empty_when_file_absent() {
        let dir = tempdir().unwrap();
        let book = load(dir.path().join("nope/peers.json"));
        assert_eq!(book, PeerBook::default());
        assert!(book.peers(&channel("general")).is_empty());
    }

    #[test]
    fn round_trips_through_disk() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("peers.json");
        let mut book = PeerBook::default();
        book.set(&channel("general"), vec![addr(1, 4242), addr(2, 4243)]);
        book.set(&channel("random"), vec![addr(3, 5000)]);
        save(&path, &book).expect("save");
        assert_eq!(load(&path), book);
    }

    #[test]
    fn set_ignores_empty_and_replaces_nonempty() {
        let mut book = PeerBook::default();
        let ch = channel("general");
        book.set(&ch, vec![addr(1, 1)]);
        book.set(&ch, Vec::new()); // ignored: must not erase the real entry
        assert_eq!(book.peers(&ch), vec![addr(1, 1)]);
        book.set(&ch, vec![addr(9, 9)]); // replaces
        assert_eq!(book.peers(&ch), vec![addr(9, 9)]);
    }

    #[test]
    fn remember_persists_and_accumulates() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("peers.json");
        remember(&path, &channel("general"), vec![addr(1, 4242)]);
        remember(&path, &channel("random"), vec![addr(2, 5000)]);
        // A second join site (or a later run) sees both channels.
        let book = load(&path);
        assert_eq!(book.peers(&channel("general")), vec![addr(1, 4242)]);
        assert_eq!(book.peers(&channel("random")), vec![addr(2, 5000)]);
        // An empty remember is a no-op (founder path).
        remember(&path, &channel("founded"), Vec::new());
        assert!(load(&path).peers(&channel("founded")).is_empty());
    }

    #[test]
    fn unparseable_file_falls_back_to_empty() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("peers.json");
        std::fs::write(&path, b"{ not json").unwrap();
        assert_eq!(load(&path), PeerBook::default());
    }
}
