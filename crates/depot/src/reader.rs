//! What to fetch from a depot and how far we have read: PURE and deterministic.
//!
//! A reader keeps one CURSOR per writer run ("I settled every file of this run up
//! to `seq`") and the files it fetched but could not settle yet (a frame of an
//! epoch it has not reached). A cursor moves only over files that are fully
//! settled, in sequence order, skipping only sequence numbers the listing no
//! longer has (pruned), so a file is never skipped while it still exists.
//! Losing the cursors (a new device, a lost ack file) only re-fetches files,
//! which replay idempotently.

use std::collections::{BTreeMap, BTreeSet};

use crate::layout::{RunId, Tag};

/// Most bytes of fetched-but-unsettled frames a reader holds. Past it the held
/// files are dropped and fetched again later (they stay in the depot).
pub const MAX_HELD_BYTES: usize = 32 * 1024 * 1024;

/// One file in a listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInfo {
    /// The server's modification time (ms), if it reported one.
    pub modified_ms: Option<u64>,
    /// Its size in bytes, if the server reported it.
    pub size: Option<u64>,
}

/// One writer run's folder in a listing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunListing {
    /// The folder's ETag, if the server reports one (a changed ETag means a
    /// changed folder; an unchanged one lets the next poll skip listing it).
    pub etag: Option<String>,
    /// The folder's modification time (ms).
    pub modified_ms: Option<u64>,
    /// Its frame files by sequence number.
    pub files: BTreeMap<u64, FileInfo>,
    /// Entries of the run folder that are not frame files (nobody running
    /// Harmony writes them; pruning deletes them), with their sizes.
    pub junk: Vec<(String, Option<u64>)>,
}

/// Every writer run of a space's depot folder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub runs: BTreeMap<RunId, RunListing>,
}

impl Listing {
    /// Drop what a prune deleted, so the listing shows the folder as it is now.
    pub fn forget(&mut self, plan: &crate::prune::PrunePlan) {
        for (run, seq) in &plan.files {
            if let Some(r) = self.runs.get_mut(run) {
                r.files.remove(seq);
            }
        }
        for (run, name) in &plan.junk {
            if let Some(r) = self.runs.get_mut(run) {
                r.junk.retain(|(n, _)| n != name);
            }
        }
        for run in &plan.runs {
            self.runs.remove(run);
        }
    }

    /// Bytes the listed frame and junk files take (unknown sizes count as 0).
    pub fn total_bytes(&self) -> u64 {
        self.runs
            .values()
            .flat_map(|r| {
                r.files
                    .values()
                    .map(|f| f.size)
                    .chain(r.junk.iter().map(|(_, size)| *size))
            })
            .map(|size| size.unwrap_or(0))
            .fold(0u64, u64::saturating_add)
    }
}

/// One frame handed to the engine: where it came from and its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FrameKey {
    pub run: RunId,
    pub seq: u64,
    pub index: usize,
}

#[derive(Clone, Debug)]
struct HeldFile {
    stored_ms: u64,
    /// `None` once settled.
    frames: Vec<Option<Vec<u8>>>,
}

impl HeldFile {
    fn settled(&self) -> bool {
        self.frames.iter().all(Option::is_none)
    }

    fn bytes(&self) -> usize {
        self.frames.iter().flatten().map(Vec::len).sum()
    }
}

/// A space's depot reader state.
#[derive(Clone, Debug)]
pub struct Reader {
    own_run: RunId,
    own_device: Tag,
    cursors: BTreeMap<RunId, u64>,
    held: BTreeMap<(RunId, u64), HeldFile>,
}

impl Reader {
    /// A reader for this device (`own_device`) writing as `own_run`.
    pub fn new(own_run: RunId, own_device: Tag) -> Self {
        Self {
            own_run,
            own_device,
            cursors: BTreeMap::new(),
            held: BTreeMap::new(),
        }
    }

    /// Restore cursors (from our own ack file), never moving one backwards.
    pub fn restore(&mut self, cursors: &[(RunId, u64)]) {
        for (run, seq) in cursors {
            if *run == self.own_run {
                continue;
            }
            let at = self.cursors.entry(*run).or_insert(0);
            *at = (*at).max(*seq);
        }
    }

    /// The cursors, for our ack file.
    pub fn cursors(&self) -> Vec<(RunId, u64)> {
        self.cursors.iter().map(|(r, s)| (*r, *s)).collect()
    }

    /// The files to fetch next: every listed file of another run past its cursor
    /// that we do not already hold, oldest first per run, at most `limit`.
    pub fn wanted(&self, listing: &Listing, limit: usize) -> Vec<(RunId, u64)> {
        let mut out = Vec::new();
        for (run, files) in &listing.runs {
            if *run == self.own_run {
                continue;
            }
            let after = self.cursors.get(run).copied().unwrap_or(0);
            for seq in files
                .files
                .range(after.saturating_add(1)..)
                .map(|(s, _)| *s)
            {
                if out.len() >= limit {
                    return out;
                }
                if !self.held.contains_key(&(*run, seq)) {
                    out.push((*run, seq));
                }
            }
        }
        out
    }

    /// Record a fetched file. A file of our own device (an earlier run of ours)
    /// is settled at once: we never read our own frames back. `frames: None` is a
    /// file that is gone or unreadable: also settled (nothing in it to wait for).
    pub fn admit(
        &mut self,
        run: RunId,
        seq: u64,
        stored_ms: u64,
        writer: Option<Tag>,
        frames: Option<Vec<Vec<u8>>>,
    ) {
        let frames = match (writer, frames) {
            (Some(writer), Some(frames)) if writer != self.own_device => {
                frames.into_iter().map(Some).collect()
            }
            _ => Vec::new(),
        };
        self.held.insert((run, seq), HeldFile { stored_ms, frames });
        if self.held_bytes() > MAX_HELD_BYTES {
            // Never skip: dropping held files only means fetching them again.
            self.held.clear();
        }
    }

    /// Every unsettled frame, in (run, seq, index) order: each writer's own send
    /// order, which the engine keeps within an epoch.
    pub fn offer(&self) -> Vec<(FrameKey, &[u8], u64)> {
        let mut out = Vec::new();
        for ((run, seq), file) in &self.held {
            for (index, frame) in file.frames.iter().enumerate() {
                if let Some(bytes) = frame {
                    out.push((
                        FrameKey {
                            run: *run,
                            seq: *seq,
                            index,
                        },
                        bytes.as_slice(),
                        file.stored_ms,
                    ));
                }
            }
        }
        out
    }

    /// Mark frames settled (the engine applied them or will never need them).
    pub fn settle(&mut self, keys: impl IntoIterator<Item = FrameKey>) {
        for key in keys {
            if let Some(slot) = self
                .held
                .get_mut(&(key.run, key.seq))
                .and_then(|f| f.frames.get_mut(key.index))
            {
                *slot = None;
            }
        }
    }

    /// Move each run's cursor over its settled files, in order, against the
    /// current `listing`; forget runs the listing no longer has. Returns whether
    /// any cursor changed.
    pub fn advance(&mut self, listing: &Listing) -> bool {
        let before = self.cursors.clone();
        let live: BTreeSet<RunId> = listing.runs.keys().copied().collect();
        self.cursors.retain(|run, _| live.contains(run));
        self.held.retain(|(run, _), _| live.contains(run));
        for (run, files) in &listing.runs {
            if *run == self.own_run {
                continue;
            }
            let mut cursor = self.cursors.get(run).copied().unwrap_or(0);
            for seq in files
                .files
                .range(cursor.saturating_add(1)..)
                .map(|(s, _)| *s)
            {
                match self.held.get(&(*run, seq)) {
                    Some(file) if file.settled() => {
                        self.held.remove(&(*run, seq));
                        cursor = seq;
                    }
                    _ => break,
                }
            }
            if cursor > 0 {
                self.cursors.insert(*run, cursor);
            }
        }
        // Held files the listing no longer has (pruned) are gone for good.
        self.held.retain(|(run, seq), _| {
            listing
                .runs
                .get(run)
                .is_some_and(|files| files.files.contains_key(seq))
        });
        before != self.cursors
    }

    /// Bytes of unsettled frames held.
    pub fn held_bytes(&self) -> usize {
        self.held.values().map(HeldFile::bytes).sum()
    }

    /// Whether anything fetched is still waiting for an epoch.
    pub fn has_held(&self) -> bool {
        self.held.values().any(|f| !f.settled())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: RunId = RunId([0; 16]);
    const A: RunId = RunId([1; 16]);
    const B: RunId = RunId([2; 16]);
    const MY_DEVICE: Tag = Tag([9; 16]);
    const THEIR_DEVICE: Tag = Tag([8; 16]);

    fn listing(runs: &[(RunId, &[u64])]) -> Listing {
        Listing {
            runs: runs
                .iter()
                .map(|(run, seqs)| {
                    (
                        *run,
                        RunListing {
                            etag: None,
                            modified_ms: None,
                            files: seqs
                                .iter()
                                .map(|s| {
                                    (
                                        *s,
                                        FileInfo {
                                            modified_ms: Some(*s),
                                            size: None,
                                        },
                                    )
                                })
                                .collect(),
                            junk: Vec::new(),
                        },
                    )
                })
                .collect(),
        }
    }

    fn frames(n: usize) -> Option<Vec<Vec<u8>>> {
        Some((0..n).map(|i| vec![i as u8]).collect())
    }

    #[test]
    fn wants_every_file_past_the_cursor_except_our_own_run() {
        let mut reader = Reader::new(ME, MY_DEVICE);
        let l = listing(&[(ME, &[1, 2]), (A, &[1, 2, 3]), (B, &[5])]);
        assert_eq!(reader.wanted(&l, 10), vec![(A, 1), (A, 2), (A, 3), (B, 5)]);
        assert_eq!(reader.wanted(&l, 2), vec![(A, 1), (A, 2)]);
        reader.restore(&[(A, 2), (ME, 9)]);
        assert_eq!(reader.wanted(&l, 10), vec![(A, 3), (B, 5)]);
    }

    #[test]
    fn a_cursor_moves_only_over_settled_files_in_order() {
        let mut reader = Reader::new(ME, MY_DEVICE);
        let l = listing(&[(A, &[1, 2, 3])]);
        for seq in 1..=3 {
            reader.admit(A, seq, 0, Some(THEIR_DEVICE), frames(2));
        }
        assert_eq!(reader.wanted(&l, 10), Vec::new());
        // Settle file 1 fully and file 3 fully, file 2 only half.
        let keys: Vec<FrameKey> = reader
            .offer()
            .into_iter()
            .map(|(k, _, _)| k)
            .filter(|k| k.seq != 2 || k.index == 0)
            .collect();
        reader.settle(keys);
        assert!(reader.advance(&l));
        assert_eq!(reader.cursors(), vec![(A, 1)]);
        assert_eq!(reader.offer().len(), 1);
        assert!(reader.has_held());
        // Settling the held frame lets the cursor pass 2 and 3.
        let rest: Vec<FrameKey> = reader.offer().into_iter().map(|(k, _, _)| k).collect();
        reader.settle(rest);
        assert!(reader.advance(&l));
        assert_eq!(reader.cursors(), vec![(A, 3)]);
        assert!(!reader.has_held());
        assert!(!reader.advance(&l));
    }

    #[test]
    fn pruned_gaps_are_skipped_but_a_listed_unfetched_file_never_is() {
        let mut reader = Reader::new(ME, MY_DEVICE);
        // 2 was pruned; 4 is listed but not fetched yet.
        let l = listing(&[(A, &[1, 3, 4])]);
        reader.admit(A, 1, 0, Some(THEIR_DEVICE), frames(0));
        reader.admit(A, 3, 0, Some(THEIR_DEVICE), frames(0));
        reader.advance(&l);
        assert_eq!(reader.cursors(), vec![(A, 3)]);
        assert_eq!(reader.wanted(&l, 10), vec![(A, 4)]);
    }

    #[test]
    fn our_own_devices_files_and_unreadable_files_settle_at_once() {
        let mut reader = Reader::new(ME, MY_DEVICE);
        let l = listing(&[(A, &[1, 2])]);
        reader.admit(A, 1, 0, Some(MY_DEVICE), frames(3));
        reader.admit(A, 2, 0, None, None);
        assert!(reader.offer().is_empty());
        reader.advance(&l);
        assert_eq!(reader.cursors(), vec![(A, 2)]);
    }

    #[test]
    fn runs_that_vanish_are_forgotten() {
        let mut reader = Reader::new(ME, MY_DEVICE);
        reader.restore(&[(A, 4), (B, 2)]);
        reader.admit(B, 3, 0, Some(THEIR_DEVICE), frames(1));
        assert!(reader.advance(&listing(&[(A, &[5])])));
        assert_eq!(reader.cursors(), vec![(A, 4)]);
        assert!(reader.offer().is_empty());
    }

    #[test]
    fn too_many_held_bytes_drops_them_to_be_fetched_again() {
        let mut reader = Reader::new(ME, MY_DEVICE);
        let big = vec![0u8; MAX_HELD_BYTES / 2 + 1];
        reader.admit(A, 1, 0, Some(THEIR_DEVICE), Some(vec![big.clone()]));
        reader.admit(A, 2, 0, Some(THEIR_DEVICE), Some(vec![big]));
        assert_eq!(reader.held_bytes(), 0);
        let l = listing(&[(A, &[1, 2])]);
        reader.advance(&l);
        assert_eq!(reader.cursors(), Vec::new());
        assert_eq!(reader.wanted(&l, 10), vec![(A, 1), (A, 2)]);
    }
}
