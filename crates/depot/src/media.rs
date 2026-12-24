//! FILES through the relay (`docs/relay.md` §9): a bounded buffer of attached
//! files, so a member who was offline when a file was sent can still open it
//! while the sender is offline.
//!
//! ```text
//! <root>/<space tag>/m/<file tag>.hd             sealed MediaManifest (written LAST)
//! <root>/<space tag>/m/<file tag>-<idx:08x>.hd   sealed chunk `idx` of the file's bytes
//! ```
//!
//! A file is cut into [`MEDIA_CHUNK_BYTES`] chunks, each sealed like every
//! other depot file (the topic-key-derived seal, its own path as AAD, so a
//! chunk cannot be moved to another file or index). Its tag is a keyed hash of
//! the file's content hash, so the server cannot match a buffered file to a
//! known one. The manifest goes up after the last chunk: a file without one is
//! an upload in progress (or abandoned) and nobody downloads it.
//!
//! Nothing read from the buffer is trusted beyond availability. Anyone with the
//! share link can delete or replace these files, and a former member still
//! holds the seal key, so a reader downloads only files a live message of the
//! space references, takes their size and hash from THAT message's `FileRef`,
//! and keeps the bytes only when their BLAKE3 hash is the referenced one.
//!
//! [`plan_media`] decides what any member may delete (pure, deterministic):
//! a file every device holds, a file past the retention, an upload abandoned
//! for a day, junk; and, over the budget, the OLDEST files first. Files have
//! their own budget ([`harmony_core_types::DepotConfig::media_mb`]), apart from
//! the frame cap, so a file never pushes out a message or a commit.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::backend::{BackendError, Entry};
use crate::client::DepotClient;
use crate::layout::{DepotKeys, Tag, SEALED_EXT};
use crate::prune::AckEntry;
use crate::reader::FileInfo;
use crate::DepotError;

/// Plaintext bytes per chunk. A sealed chunk (plus 41 bytes of seal) stays
/// under [`crate::MAX_STORED_FILE_BYTES`], the most any read accepts.
pub const MEDIA_CHUNK_BYTES: usize = 3 * 1024 * 1024;

/// Bytes the seal adds to each stored file (version, nonce, tag).
pub const SEAL_OVERHEAD: u64 = 1 + 24 + 16;

/// How long a file with no manifest (an upload that never finished) stays.
pub const MEDIA_INCOMPLETE_GRACE_MS: u64 = 24 * 60 * 60 * 1000;

/// How many chunks a file of `size` bytes has.
pub fn media_chunk_count(size: u64) -> u64 {
    size.div_ceil(MEDIA_CHUNK_BYTES as u64)
}

/// The plaintext length of chunk `idx` of a file of `size` bytes (0 past the end).
pub fn media_chunk_len(size: u64, idx: u64) -> u64 {
    let start = idx.saturating_mul(MEDIA_CHUNK_BYTES as u64);
    size.saturating_sub(start).min(MEDIA_CHUNK_BYTES as u64)
}

/// The bytes a whole file takes in the buffer once sealed.
pub fn media_stored_bytes(size: u64) -> u64 {
    let chunks = media_chunk_count(size);
    // Every chunk's seal, plus the manifest (its postcard is under 64 bytes).
    size + chunks * SEAL_OVERHEAD + SEAL_OVERHEAD + 64
}

/// What the manifest says: which file this is. Sealed under its own path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaManifest {
    /// The file's BLAKE3 content hash (its `FileRef::hash`).
    pub hash: [u8; 32],
    /// Its size in bytes.
    pub size: u64,
}

/// A name in the media folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaName {
    Manifest(Tag),
    Chunk(Tag, u64),
}

/// Parse a media folder entry's name.
pub fn parse_media_name(name: &str) -> Option<MediaName> {
    let stem = name.strip_suffix(&format!(".{SEALED_EXT}"))?;
    match stem.split_once('-') {
        None => Tag::parse(stem).map(MediaName::Manifest),
        Some((tag, idx)) => {
            let tag = Tag::parse(tag)?;
            if idx.len() != 8
                || !idx
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return None;
            }
            Some(MediaName::Chunk(tag, u64::from_str_radix(idx, 16).ok()?))
        }
    }
}

impl DepotKeys {
    /// A file's tag: a keyed hash of its content hash.
    pub fn media_tag(&self, hash: &[u8; 32]) -> Tag {
        let full = *blake3::keyed_hash(&self.media, hash).as_bytes();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        Tag(out)
    }

    /// `<space>/m/`
    pub fn media_dir(&self) -> String {
        format!("{}m/", self.space_dir())
    }

    /// `<space>/m/<tag>.hd`
    pub fn media_manifest_path(&self, tag: &Tag) -> String {
        format!("{}{}.{SEALED_EXT}", self.media_dir(), tag.hex())
    }

    /// `<space>/m/<tag>-<idx>.hd`
    pub fn media_chunk_path(&self, tag: &Tag, idx: u64) -> String {
        format!("{}{}-{idx:08x}.{SEALED_EXT}", self.media_dir(), tag.hex())
    }

    /// Open a manifest found under `tag`. Its hash must give that tag.
    pub fn open_media_manifest(
        &self,
        tag: &Tag,
        sealed: &[u8],
    ) -> Result<MediaManifest, DepotError> {
        let plain = self.open(&self.media_manifest_path(tag), sealed)?;
        let manifest: MediaManifest =
            postcard::from_bytes(&plain).map_err(|e| DepotError::Codec(e.to_string()))?;
        if &self.media_tag(&manifest.hash) != tag {
            return Err(DepotError::Open);
        }
        Ok(manifest)
    }
}

/// One buffered file as listed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MediaEntry {
    pub manifest: Option<FileInfo>,
    pub chunks: BTreeMap<u64, FileInfo>,
}

impl MediaEntry {
    /// Its bytes on the server (unreported sizes count as 0).
    pub fn bytes(&self) -> u64 {
        self.manifest
            .iter()
            .chain(self.chunks.values())
            .filter_map(|f| f.size)
            .sum()
    }

    /// When it was stored: the manifest's time (the upload finished), else
    /// its first chunk's.
    pub fn stored_ms(&self) -> Option<u64> {
        self.manifest
            .and_then(|m| m.modified_ms)
            .or_else(|| self.chunks.values().filter_map(|c| c.modified_ms).min())
    }

    /// The newest time of any of its files (an upload still under way moves it).
    pub fn newest_ms(&self) -> Option<u64> {
        self.manifest
            .iter()
            .chain(self.chunks.values())
            .filter_map(|f| f.modified_ms)
            .max()
    }

    /// Whether every chunk of a `size`-byte file and the manifest are listed.
    pub fn is_complete(&self, size: u64) -> bool {
        self.manifest.is_some()
            && (0..media_chunk_count(size)).all(|i| self.chunks.contains_key(&i))
    }
}

/// The media folder as listed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MediaListing {
    pub files: BTreeMap<Tag, MediaEntry>,
    /// Entries that are not media files (deleted by pruning), with their sizes.
    pub junk: Vec<(String, Option<u64>)>,
}

impl MediaListing {
    /// Sort a folder's entries into files and junk.
    pub fn from_entries(entries: &[Entry]) -> Self {
        let mut out = Self::default();
        for entry in entries {
            let info = FileInfo {
                modified_ms: entry.modified_ms,
                size: entry.size,
            };
            match (entry.is_dir, parse_media_name(&entry.name)) {
                (false, Some(MediaName::Manifest(tag))) => {
                    out.files.entry(tag).or_default().manifest = Some(info);
                }
                (false, Some(MediaName::Chunk(tag, idx))) => {
                    out.files.entry(tag).or_default().chunks.insert(idx, info);
                }
                _ => out.junk.push((entry.name.clone(), entry.size)),
            }
        }
        out
    }

    /// Everything in the folder, junk included.
    pub fn total_bytes(&self) -> u64 {
        self.files.values().map(MediaEntry::bytes).sum::<u64>()
            + self.junk.iter().filter_map(|(_, s)| *s).sum::<u64>()
    }

    /// Forget files that were deleted.
    pub fn forget(&mut self, plan: &MediaPlan) {
        for tag in &plan.evict {
            self.files.remove(tag);
        }
        self.junk.retain(|(name, _)| !plan.junk.contains(name));
    }

    /// Files oldest first (by when they were stored, then tag), skipping `keep`.
    fn oldest_first(&self, keep: &BTreeSet<Tag>) -> Vec<(Tag, u64)> {
        let mut files: Vec<(u64, Tag, u64)> = self
            .files
            .iter()
            .filter(|(tag, _)| !keep.contains(tag))
            .map(|(tag, e)| (e.stored_ms().unwrap_or(0), *tag, e.bytes()))
            .collect();
        files.sort();
        files
            .into_iter()
            .map(|(_, tag, bytes)| (tag, bytes))
            .collect()
    }
}

/// The limits pruning applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaPolicy {
    pub retention_ms: u64,
    pub budget_bytes: u64,
}

/// What to delete from the media folder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MediaPlan {
    pub evict: Vec<Tag>,
    pub junk: Vec<String>,
}

impl MediaPlan {
    pub fn is_empty(&self) -> bool {
        self.evict.is_empty() && self.junk.is_empty()
    }
}

/// What any member may delete from the media folder (PURE). `keep` is never
/// evicted (a file this client is uploading right now). Times are the server's.
///
/// A file goes when EVERY device in `roster` lists it in its ack (everyone has
/// it), when it was stored longer ago than the retention, or when its upload
/// never finished (no manifest) within [`MEDIA_INCOMPLETE_GRACE_MS`]. Then, while
/// the folder is over the budget, the OLDEST remaining files go first: recent
/// files are the ones people are about to open, and older ones have had longer
/// to reach everyone.
pub fn plan_media(
    listing: &MediaListing,
    acks: &BTreeMap<Tag, AckEntry>,
    roster: &BTreeSet<Tag>,
    server_now_ms: u64,
    policy: MediaPolicy,
    keep: &BTreeSet<Tag>,
) -> MediaPlan {
    let mut plan = MediaPlan {
        junk: listing.junk.iter().map(|(name, _)| name.clone()).collect(),
        ..MediaPlan::default()
    };
    let held_by_all = |tag: &Tag| {
        !roster.is_empty()
            && roster.iter().all(|device| {
                acks.get(device)
                    .and_then(|a| a.ack.as_ref())
                    .is_some_and(|a| a.media.contains(tag))
            })
    };
    let age = |at: Option<u64>| at.map(|at| server_now_ms.saturating_sub(at));
    let mut evicted = BTreeSet::new();
    for (tag, entry) in &listing.files {
        if keep.contains(tag) {
            continue;
        }
        // Retention counts from a finished upload; an unfinished one is
        // judged by when it last moved.
        let expired = entry.manifest.is_some()
            && age(entry.stored_ms()).is_some_and(|a| a > policy.retention_ms);
        let abandoned = entry.manifest.is_none()
            && age(entry.newest_ms()).is_some_and(|a| a > MEDIA_INCOMPLETE_GRACE_MS);
        if held_by_all(tag) || expired || abandoned {
            evicted.insert(*tag);
        }
    }
    let mut used: u64 = listing
        .files
        .iter()
        .filter(|(tag, _)| !evicted.contains(*tag))
        .map(|(_, e)| e.bytes())
        .sum();
    for (tag, bytes) in listing.oldest_first(keep) {
        if used <= policy.budget_bytes {
            break;
        }
        if evicted.insert(tag) {
            used = used.saturating_sub(bytes);
        }
    }
    plan.evict = evicted.into_iter().collect();
    plan
}

/// The files to evict, OLDEST first, so that `need` more bytes fit in
/// `budget` (pure). `keep` is never evicted, and its bytes already count
/// (a resumed upload). `None` if even an empty folder could not take it.
pub fn make_room(
    listing: &MediaListing,
    need: u64,
    budget: u64,
    keep: &BTreeSet<Tag>,
) -> Option<Vec<Tag>> {
    let kept: u64 = keep
        .iter()
        .filter_map(|t| listing.files.get(t))
        .map(MediaEntry::bytes)
        .sum();
    if need.saturating_add(kept) > budget {
        return None;
    }
    let mut used = listing.total_bytes();
    let mut out = Vec::new();
    for (tag, bytes) in listing.oldest_first(keep) {
        if used.saturating_add(need) <= budget {
            break;
        }
        out.push(tag);
        used = used.saturating_sub(bytes);
    }
    Some(out)
}

impl DepotClient {
    /// The media folder's listing and the server's clock (empty if the folder
    /// does not exist yet).
    pub async fn list_media(&self) -> Result<(MediaListing, Option<u64>), DepotError> {
        match self.backend.list(&self.keys.media_dir()).await {
            Ok(listing) => Ok((
                MediaListing::from_entries(&listing.entries),
                listing.server_now_ms,
            )),
            Err(BackendError::NotFound) => Ok((MediaListing::default(), None)),
            Err(e) => Err(e.into()),
        }
    }

    async fn put_media(&self, path: &str, sealed: Vec<u8>) -> Result<(), DepotError> {
        match self.backend.put(path, sealed.clone()).await {
            Err(BackendError::Conflict) | Err(BackendError::NotFound) => {
                self.make_dirs(None).await?;
                self.backend.mkcol(&self.keys.media_dir()).await?;
                self.backend.put(path, sealed).await?;
                Ok(())
            }
            other => Ok(other?),
        }
    }

    /// Store chunk `idx` of the file tagged `tag`.
    pub async fn upload_media_chunk(
        &self,
        tag: &Tag,
        idx: u64,
        bytes: &[u8],
    ) -> Result<(), DepotError> {
        if bytes.len() > MEDIA_CHUNK_BYTES {
            return Err(DepotError::FileTooLarge(bytes.len()));
        }
        let path = self.keys.media_chunk_path(tag, idx);
        let sealed = self.keys.seal(&path, bytes)?;
        self.put_media(&path, sealed).await
    }

    /// Store a file's manifest (after its last chunk: it marks the file whole).
    pub async fn upload_media_manifest(&self, manifest: &MediaManifest) -> Result<(), DepotError> {
        let tag = self.keys.media_tag(&manifest.hash);
        let path = self.keys.media_manifest_path(&tag);
        let plain =
            postcard::to_allocvec(manifest).map_err(|e| DepotError::Codec(e.to_string()))?;
        let sealed = self.keys.seal(&path, &plain)?;
        self.put_media(&path, sealed).await
    }

    /// A file's manifest: `None` if it is gone, `Err(Open)` if it does not open
    /// or names another file.
    pub async fn fetch_media_manifest(
        &self,
        tag: &Tag,
    ) -> Result<Option<MediaManifest>, DepotError> {
        match self.backend.get(&self.keys.media_manifest_path(tag)).await {
            Ok(Some(sealed)) => self.keys.open_media_manifest(tag, &sealed).map(Some),
            Ok(None) => Ok(None),
            Err(BackendError::TooLarge(_)) => Err(DepotError::Open),
            Err(e) => Err(e.into()),
        }
    }

    /// Chunk `idx` of a file: `None` if it is gone, `Err(Open)` if it does not
    /// open (damaged, or written for another file or index).
    pub async fn fetch_media_chunk(
        &self,
        tag: &Tag,
        idx: u64,
    ) -> Result<Option<Vec<u8>>, DepotError> {
        let path = self.keys.media_chunk_path(tag, idx);
        match self.backend.get(&path).await {
            Ok(Some(sealed)) => self.keys.open(&path, &sealed).map(Some),
            Ok(None) => Ok(None),
            Err(BackendError::TooLarge(_)) => Err(DepotError::Open),
            Err(e) => Err(e.into()),
        }
    }

    /// Delete a buffered file: its manifest first (so nobody starts reading
    /// it), then its chunks.
    pub async fn delete_media(&self, tag: &Tag, entry: &MediaEntry) -> Result<(), DepotError> {
        if entry.manifest.is_some() {
            self.backend
                .delete(&self.keys.media_manifest_path(tag))
                .await?;
        }
        for idx in entry.chunks.keys() {
            self.backend
                .delete(&self.keys.media_chunk_path(tag, *idx))
                .await?;
        }
        Ok(())
    }

    /// Carry out a media plan against `listing`; returns how many files went.
    pub async fn prune_media(
        &self,
        listing: &MediaListing,
        plan: &MediaPlan,
    ) -> Result<usize, DepotError> {
        let mut done = 0;
        for tag in &plan.evict {
            if let Some(entry) = listing.files.get(tag) {
                self.delete_media(tag, entry).await?;
                done += 1;
            }
        }
        for name in &plan.junk {
            if crate::client::is_safe_name(name) {
                self.backend
                    .delete(&format!("{}{name}", self.keys.media_dir()))
                    .await?;
                done += 1;
            }
        }
        Ok(done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{DepotBackend, MemoryBackend};
    use crate::layout::AckFile;
    use std::sync::Arc;

    const MB: u64 = 1024 * 1024;

    fn keys() -> DepotKeys {
        DepotKeys::derive(&[7; 32])
    }

    fn info(at: u64, size: u64) -> FileInfo {
        FileInfo {
            modified_ms: Some(at),
            size: Some(size),
        }
    }

    /// A complete file of `size` bytes stored at `at`.
    fn whole(at: u64, size: u64) -> MediaEntry {
        let chunks = media_chunk_count(size);
        MediaEntry {
            manifest: Some(info(at, 80)),
            chunks: (0..chunks)
                .map(|i| (i, info(at, media_chunk_len(size, i) + SEAL_OVERHEAD)))
                .collect(),
        }
    }

    fn listing(files: &[(u8, MediaEntry)]) -> MediaListing {
        MediaListing {
            files: files
                .iter()
                .map(|(t, e)| (Tag([*t; 16]), e.clone()))
                .collect(),
            junk: Vec::new(),
        }
    }

    fn ack(device: u8, media: &[u8]) -> (Tag, AckEntry) {
        (
            Tag([device; 16]),
            AckEntry {
                ack: Some(AckFile {
                    device: Tag([device; 16]),
                    cursors: Vec::new(),
                    media: media.iter().map(|t| Tag([*t; 16])).collect(),
                    updated_ms: 0,
                }),
                modified_ms: Some(0),
            },
        )
    }

    fn roster(devices: &[u8]) -> BTreeSet<Tag> {
        devices.iter().map(|d| Tag([*d; 16])).collect()
    }

    const LOOSE: MediaPolicy = MediaPolicy {
        retention_ms: 1_000_000,
        budget_bytes: u64::MAX,
    };

    #[test]
    fn chunks_cover_the_file_exactly() {
        let chunk = MEDIA_CHUNK_BYTES as u64;
        assert_eq!(media_chunk_count(1), 1);
        assert_eq!(media_chunk_count(chunk), 1);
        assert_eq!(media_chunk_count(chunk + 1), 2);
        assert_eq!(media_chunk_len(chunk + 1, 0), chunk);
        assert_eq!(media_chunk_len(chunk + 1, 1), 1);
        assert_eq!(media_chunk_len(chunk + 1, 2), 0);
        // The largest file anyone may send fits the read cap chunk by chunk.
        assert!(MEDIA_CHUNK_BYTES as u64 + SEAL_OVERHEAD <= crate::MAX_STORED_FILE_BYTES as u64);
        assert_eq!(media_chunk_count(harmony_core_types::MAX_FILE_BYTES), 100);
    }

    #[test]
    fn names_round_trip_and_bind_the_file() {
        let k = keys();
        let tag = k.media_tag(&[1; 32]);
        assert_ne!(tag, k.media_tag(&[2; 32]));
        assert_ne!(tag, DepotKeys::derive(&[8; 32]).media_tag(&[1; 32]));
        let manifest = k.media_manifest_path(&tag);
        let chunk = k.media_chunk_path(&tag, 0x2a);
        assert!(manifest.starts_with(&k.media_dir()));
        let name = |p: &str| p.rsplit('/').next().unwrap_or_default().to_string();
        assert_eq!(
            parse_media_name(&name(&manifest)),
            Some(MediaName::Manifest(tag))
        );
        assert_eq!(
            parse_media_name(&name(&chunk)),
            Some(MediaName::Chunk(tag, 0x2a))
        );
        assert_eq!(parse_media_name("movie.mkv"), None);
        assert_eq!(parse_media_name(&format!("{}-2a.hd", tag.hex())), None);
        assert_eq!(
            parse_media_name(&format!("{}-0000002A.hd", tag.hex())),
            None
        );
    }

    #[test]
    fn a_file_every_device_holds_goes() {
        let l = listing(&[(1, whole(10, 5 * MB)), (2, whole(20, MB))]);
        let acks: BTreeMap<_, _> = [ack(0xa, &[1, 2]), ack(0xb, &[1])].into();
        let plan = plan_media(&l, &acks, &roster(&[0xa, 0xb]), 30, LOOSE, &BTreeSet::new());
        assert_eq!(plan.evict, vec![Tag([1; 16])]);
        // A device with no ack holds nothing.
        let plan = plan_media(
            &l,
            &acks,
            &roster(&[0xa, 0xb, 0xc]),
            30,
            LOOSE,
            &BTreeSet::new(),
        );
        assert!(plan.is_empty());
        // An empty roster never counts as "everyone has it".
        let plan = plan_media(&l, &acks, &BTreeSet::new(), 30, LOOSE, &BTreeSet::new());
        assert!(plan.is_empty());
    }

    #[test]
    fn expired_and_abandoned_files_go_and_junk_is_listed() {
        let mut abandoned = whole(0, MB);
        abandoned.manifest = None;
        let mut in_progress = whole(0, MB);
        in_progress.manifest = None;
        in_progress
            .chunks
            .insert(1, info(MEDIA_INCOMPLETE_GRACE_MS, 10));
        let mut l = listing(&[
            (1, whole(0, MB)),
            (2, abandoned),
            (3, in_progress),
            (4, whole(MEDIA_INCOMPLETE_GRACE_MS, MB)),
        ]);
        l.junk.push(("movie.mkv".into(), Some(9)));
        let policy = MediaPolicy {
            retention_ms: MEDIA_INCOMPLETE_GRACE_MS / 2,
            budget_bytes: u64::MAX,
        };
        let now = MEDIA_INCOMPLETE_GRACE_MS + 1;
        let plan = plan_media(
            &l,
            &BTreeMap::new(),
            &roster(&[1]),
            now,
            policy,
            &BTreeSet::new(),
        );
        assert_eq!(plan.evict, vec![Tag([1; 16]), Tag([2; 16])]);
        assert_eq!(plan.junk, vec!["movie.mkv".to_string()]);
        let mut after = l.clone();
        after.forget(&plan);
        assert_eq!(after.files.len(), 2);
        assert!(after.junk.is_empty());
    }

    #[test]
    fn over_the_budget_the_oldest_files_go_first() {
        let l = listing(&[
            (3, whole(30, 4 * MB)),
            (1, whole(10, 4 * MB)),
            (2, whole(20, 4 * MB)),
        ]);
        let policy = MediaPolicy {
            retention_ms: u64::MAX,
            budget_bytes: 9 * MB,
        };
        let plan = plan_media(
            &l,
            &BTreeMap::new(),
            &roster(&[1]),
            40,
            policy,
            &BTreeSet::new(),
        );
        assert_eq!(plan.evict, vec![Tag([1; 16])]);
        // A file being uploaded is never evicted; the next oldest goes instead.
        let keep = [Tag([1; 16])].into();
        let plan = plan_media(&l, &BTreeMap::new(), &roster(&[1]), 40, policy, &keep);
        assert_eq!(plan.evict, vec![Tag([2; 16])]);
        // Files everyone holds go first and may already make room.
        let acks: BTreeMap<_, _> = [ack(1, &[3])].into();
        let plan = plan_media(&l, &acks, &roster(&[1]), 40, policy, &BTreeSet::new());
        assert_eq!(plan.evict, vec![Tag([3; 16])]);
    }

    #[test]
    fn making_room_evicts_the_oldest_and_refuses_what_cannot_fit() {
        let l = listing(&[(2, whole(20, 4 * MB)), (1, whole(10, 4 * MB))]);
        let used = l.total_bytes();
        assert_eq!(
            make_room(&l, MB, used + MB, &BTreeSet::new()),
            Some(Vec::new())
        );
        assert_eq!(
            make_room(&l, MB, used, &BTreeSet::new()),
            Some(vec![Tag([1; 16])])
        );
        assert_eq!(
            make_room(&l, 6 * MB, 7 * MB, &BTreeSet::new()),
            Some(vec![Tag([1; 16]), Tag([2; 16])])
        );
        assert_eq!(make_room(&l, 8 * MB, 7 * MB, &BTreeSet::new()), None);
        // Our own half-done upload stays and counts.
        let keep = [Tag([1; 16])].into();
        assert_eq!(make_room(&l, MB, 6 * MB, &keep), Some(vec![Tag([2; 16])]));
        assert_eq!(make_room(&l, 2 * MB, 6 * MB, &keep), None);
    }

    #[test]
    fn the_plan_does_not_depend_on_listing_order() {
        let a = listing(&[(1, whole(10, MB)), (2, whole(10, MB)), (3, whole(5, MB))]);
        let b = listing(&[(3, whole(5, MB)), (2, whole(10, MB)), (1, whole(10, MB))]);
        let policy = MediaPolicy {
            retention_ms: u64::MAX,
            budget_bytes: 2 * MB,
        };
        let pa = plan_media(
            &a,
            &BTreeMap::new(),
            &roster(&[1]),
            20,
            policy,
            &BTreeSet::new(),
        );
        let pb = plan_media(
            &b,
            &BTreeMap::new(),
            &roster(&[1]),
            20,
            policy,
            &BTreeSet::new(),
        );
        assert_eq!(pa, pb);
        // Same stored time: the smaller tag counts as older.
        assert_eq!(pa.evict, vec![Tag([1; 16]), Tag([3; 16])]);
    }

    #[tokio::test]
    async fn a_file_round_trips_and_is_pruned_whole() {
        let backend = Arc::new(MemoryBackend::new());
        let client = DepotClient::new(backend.clone(), keys());
        let bytes: Vec<u8> = (0..(MEDIA_CHUNK_BYTES + 5)).map(|i| i as u8).collect();
        let hash = *blake3::hash(&bytes).as_bytes();
        let tag = client.keys().media_tag(&hash);
        backend.set_now(100);
        for (idx, chunk) in bytes.chunks(MEDIA_CHUNK_BYTES).enumerate() {
            client
                .upload_media_chunk(&tag, idx as u64, chunk)
                .await
                .expect("chunk");
        }
        let manifest = MediaManifest {
            hash,
            size: bytes.len() as u64,
        };
        let (half, _) = client.list_media().await.expect("list");
        assert!(!half.files[&tag].is_complete(manifest.size));
        client
            .upload_media_manifest(&manifest)
            .await
            .expect("manifest");
        let (listing, now) = client.list_media().await.expect("list");
        assert_eq!(now, Some(100));
        assert!(listing.files[&tag].is_complete(manifest.size));
        assert_eq!(listing.files[&tag].stored_ms(), Some(100));
        assert_eq!(
            client.fetch_media_manifest(&tag).await.expect("manifest"),
            Some(manifest.clone())
        );
        let mut back = Vec::new();
        for idx in 0..media_chunk_count(manifest.size) {
            back.extend(
                client
                    .fetch_media_chunk(&tag, idx)
                    .await
                    .expect("chunk")
                    .expect("present"),
            );
        }
        assert_eq!(back, bytes);
        // A chunk moved to another index does not open.
        let first = backend
            .get(&client.keys().media_chunk_path(&tag, 0))
            .await
            .expect("get")
            .expect("present");
        backend.plant(&client.keys().media_chunk_path(&tag, 1), &first);
        assert!(matches!(
            client.fetch_media_chunk(&tag, 1).await,
            Err(DepotError::Open)
        ));
        // A manifest copied under another file's tag does not open.
        let sealed = backend
            .get(&client.keys().media_manifest_path(&tag))
            .await
            .expect("get")
            .expect("present");
        let other = Tag([9; 16]);
        backend.plant(&client.keys().media_manifest_path(&other), &sealed);
        assert!(matches!(
            client.fetch_media_manifest(&other).await,
            Err(DepotError::Open)
        ));
        // Junk and the whole file go.
        backend.plant(&format!("{}movie.mkv", client.keys().media_dir()), b"x");
        let (listing, _) = client.list_media().await.expect("list");
        assert_eq!(listing.junk.len(), 1);
        let plan = MediaPlan {
            evict: vec![tag, other],
            junk: vec!["movie.mkv".into()],
        };
        assert_eq!(client.prune_media(&listing, &plan).await.expect("prune"), 3);
        let (after, _) = client.list_media().await.expect("list");
        assert_eq!(after, MediaListing::default());
        assert_eq!(client.fetch_media_manifest(&tag).await.expect("gone"), None);
    }

    #[tokio::test]
    async fn the_media_folder_is_made_on_first_upload() {
        let backend = Arc::new(MemoryBackend::new());
        let client = DepotClient::new(backend.clone(), keys());
        assert_eq!(
            client.list_media().await.expect("list").0,
            MediaListing::default()
        );
        client
            .upload_media_chunk(&Tag([1; 16]), 0, b"x")
            .await
            .expect("chunk");
        assert_eq!(client.list_media().await.expect("list").0.files.len(), 1);
        assert!(matches!(
            client
                .upload_media_chunk(&Tag([1; 16]), 1, &vec![0; MEDIA_CHUNK_BYTES + 1])
                .await,
            Err(DepotError::FileTooLarge(_))
        ));
    }
}
