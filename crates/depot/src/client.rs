//! One space's depot over a [`DepotBackend`]: the async operations the runner
//! drives (prepare, upload, list, fetch, acks, prune, probe). Every decision is in
//! the pure modules; this only moves sealed bytes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::backend::{BackendError, DepotBackend};
use crate::layout::{
    is_depot_root_entry, parse_ack_name, parse_frame_name, AckFile, DepotKeys, FrameFile, RunId,
    Tag, NOTE_FILE, NOTE_TEXT,
};
use crate::prune::{plan_prune, AckEntry, CommitFiles, PrunePlan, PrunePolicy};
use crate::reader::{FileInfo, Listing, RunListing};
use crate::DepotError;

/// Most foreign names reported by [`DepotError::NotDedicated`].
const MAX_FOREIGN_NAMES: usize = 5;

/// A listed name we may join onto a path: one plain segment, nothing that could
/// climb out of the folder or be read as a query.
pub(crate) fn is_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 255
        && !name
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '?' | '#' | '%') || c.is_control())
}

/// Refuse a depot ROOT that holds anything Harmony did not put there (the folder
/// must be dedicated: everyone holding its link can read and delete all of it),
/// and leave the explanatory note if it is missing. Every client runs it before
/// its first write: members ([`DepotClient::check_root`]) and joiners
/// ([`crate::join::JoinClient`]).
pub async fn check_root(backend: &dyn DepotBackend) -> Result<(), DepotError> {
    let root = backend.list("").await?;
    let foreign: Vec<String> = root
        .entries
        .iter()
        .filter(|e| !is_depot_root_entry(&e.name, e.is_dir))
        .map(|e| e.name.clone())
        .take(MAX_FOREIGN_NAMES)
        .collect();
    if !foreign.is_empty() {
        return Err(DepotError::NotDedicated(foreign));
    }
    if !root.entries.iter().any(|e| e.name == NOTE_FILE) {
        backend
            .put(NOTE_FILE, NOTE_TEXT.as_bytes().to_vec())
            .await?;
    }
    Ok(())
}

/// A fetched frame file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fetched {
    /// Opened.
    File(FrameFile),
    /// Gone (pruned since the listing).
    Missing,
    /// Present but does not open under this space's key (not ours, or damaged).
    Unreadable,
}

/// One space's depot.
#[derive(Clone)]
pub struct DepotClient {
    pub(crate) backend: Arc<dyn DepotBackend>,
    pub(crate) keys: DepotKeys,
}

impl std::fmt::Debug for DepotClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DepotClient")
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

impl DepotClient {
    pub fn new(backend: Arc<dyn DepotBackend>, keys: DepotKeys) -> Self {
        Self { backend, keys }
    }

    pub fn keys(&self) -> &DepotKeys {
        &self.keys
    }

    /// The backend this client writes to (shared with the space's join folders).
    pub fn backend(&self) -> Arc<dyn DepotBackend> {
        Arc::clone(&self.backend)
    }

    /// Refuse a root folder that holds anything Harmony did not put there (the
    /// folder must be dedicated: every member can read and delete all of it),
    /// and leave the explanatory note if it is missing.
    pub async fn check_root(&self) -> Result<(), DepotError> {
        check_root(self.backend.as_ref()).await
    }

    /// Check the root and make this space's folders (and `run`'s).
    pub async fn prepare(&self, run: &RunId) -> Result<(), DepotError> {
        self.check_root().await?;
        self.make_dirs(Some(run)).await
    }

    pub(crate) async fn make_dirs(&self, run: Option<&RunId>) -> Result<(), DepotError> {
        self.backend.mkcol(&self.keys.space_dir()).await?;
        self.backend.mkcol(&self.keys.writers_dir()).await?;
        self.backend.mkcol(&self.keys.acks_dir()).await?;
        if let Some(run) = run {
            self.backend.mkcol(&self.keys.run_dir(run)).await?;
        }
        Ok(())
    }

    /// Upload `file` as `run`'s `seq`th file (idempotent: a retry of the same
    /// `(run, seq)` replaces it). Recreates the folders once if they are gone
    /// (another member pruned an empty run folder).
    ///
    /// `used_bytes` is what the folder held at the last listing and `max_bytes`
    /// its cap: an upload that would pass the cap is refused (`FolderFull`).
    pub async fn upload(
        &self,
        run: &RunId,
        seq: u64,
        file: &FrameFile,
        used_bytes: u64,
        max_bytes: u64,
    ) -> Result<(), DepotError> {
        let sealed = self.keys.seal_frames(run, seq, file)?;
        if sealed.len() > crate::MAX_STORED_FILE_BYTES {
            return Err(DepotError::FileTooLarge(sealed.len()));
        }
        if used_bytes.saturating_add(sealed.len() as u64) > max_bytes {
            const MB: u64 = 1024 * 1024;
            return Err(DepotError::FolderFull {
                used_mb: used_bytes.div_ceil(MB),
                cap_mb: max_bytes / MB,
            });
        }
        let path = self.keys.frame_path(run, seq);
        match self.backend.put(&path, sealed.clone()).await {
            Err(BackendError::Conflict) | Err(BackendError::NotFound) => {
                self.make_dirs(Some(run)).await?;
                self.backend.put(&path, sealed).await?;
                Ok(())
            }
            other => Ok(other?),
        }
    }

    /// List every writer run. With `reuse`, a run whose folder ETag and
    /// modification time are unchanged since `previous` is not listed again (the
    /// caller lists everything afresh now and then, in case a server keeps a
    /// folder's ETag when its contents change). Returns the listing and the
    /// server's clock.
    pub async fn list(
        &self,
        previous: &Listing,
        reuse: bool,
    ) -> Result<(Listing, Option<u64>), DepotError> {
        let writers = match self.backend.list(&self.keys.writers_dir()).await {
            Ok(listing) => listing,
            Err(BackendError::NotFound) => return Ok((Listing::default(), None)),
            Err(e) => return Err(e.into()),
        };
        let mut server_now = writers.server_now_ms;
        let mut out = Listing::default();
        for entry in writers.entries.iter().filter(|e| e.is_dir) {
            let Some(run) = RunId::parse(&entry.name) else {
                continue;
            };
            if let (true, Some(etag), Some(before)) = (reuse, &entry.etag, previous.runs.get(&run))
            {
                if before.etag.as_ref() == Some(etag) && before.modified_ms == entry.modified_ms {
                    out.runs.insert(run, before.clone());
                    continue;
                }
            }
            let files = match self.backend.list(&self.keys.run_dir(&run)).await {
                Ok(listing) => listing,
                // Pruned between the two listings.
                Err(BackendError::NotFound) => continue,
                Err(e) => return Err(e.into()),
            };
            server_now = server_now.max(files.server_now_ms);
            out.runs.insert(
                run,
                RunListing {
                    etag: entry.etag.clone(),
                    modified_ms: entry.modified_ms,
                    files: files
                        .entries
                        .iter()
                        .filter(|e| !e.is_dir)
                        .filter_map(|e| {
                            parse_frame_name(&e.name).map(|seq| {
                                (
                                    seq,
                                    FileInfo {
                                        modified_ms: e.modified_ms,
                                        size: e.size,
                                    },
                                )
                            })
                        })
                        .collect(),
                    junk: files
                        .entries
                        .iter()
                        .filter(|e| e.is_dir || parse_frame_name(&e.name).is_none())
                        .filter(|e| is_safe_name(&e.name))
                        .map(|e| (e.name.clone(), e.size))
                        .collect(),
                },
            );
        }
        Ok((out, server_now))
    }

    /// Fetch and open `run`'s `seq`th file.
    pub async fn fetch(&self, run: &RunId, seq: u64) -> Result<Fetched, DepotError> {
        let sealed = match self.backend.get(&self.keys.frame_path(run, seq)).await {
            Ok(Some(sealed)) => sealed,
            Ok(None) => return Ok(Fetched::Missing),
            // Bigger than any Harmony client writes: nothing in it to wait for
            // (pruning deletes it).
            Err(BackendError::TooLarge(_)) => return Ok(Fetched::Unreadable),
            Err(e) => return Err(e.into()),
        };
        Ok(match self.keys.open_frames(run, seq, &sealed) {
            Ok(file) => Fetched::File(file),
            Err(_) => Fetched::Unreadable,
        })
    }

    /// Every ack file, opened where possible.
    pub async fn read_acks(&self) -> Result<BTreeMap<Tag, AckEntry>, DepotError> {
        let listing = match self.backend.list(&self.keys.acks_dir()).await {
            Ok(listing) => listing,
            Err(BackendError::NotFound) => return Ok(BTreeMap::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = BTreeMap::new();
        for entry in listing.entries.iter().filter(|e| !e.is_dir) {
            let Some(tag) = parse_ack_name(&entry.name) else {
                continue;
            };
            let ack = match self.backend.get(&self.keys.ack_path(&tag)).await? {
                Some(sealed) => self.keys.open_ack(&tag, &sealed).ok(),
                None => continue,
            };
            out.insert(
                tag,
                AckEntry {
                    ack,
                    modified_ms: entry.modified_ms,
                },
            );
        }
        Ok(out)
    }

    /// Our own ack file, if it exists and opens (to restore our cursors).
    pub async fn read_own_ack(&self, device: &Tag) -> Result<Option<AckFile>, DepotError> {
        Ok(match self.backend.get(&self.keys.ack_path(device)).await? {
            Some(sealed) => self.keys.open_ack(device, &sealed).ok(),
            None => None,
        })
    }

    /// Write (replace) our ack file.
    pub async fn write_ack(&self, ack: &AckFile) -> Result<(), DepotError> {
        let sealed = self.keys.seal_ack(ack)?;
        let path = self.keys.ack_path(&ack.device);
        match self.backend.put(&path, sealed.clone()).await {
            Err(BackendError::Conflict) | Err(BackendError::NotFound) => {
                self.make_dirs(None).await?;
                self.backend.put(&path, sealed).await?;
                Ok(())
            }
            other => Ok(other?),
        }
    }

    /// Plan and carry out a prune of the folder as `listing` shows it: read the
    /// acks, open up to `inspect_limit` expired files whose contents `known` does
    /// not cover (`is_commit` says whether a frame is an MLS commit), plan again
    /// and delete. Returns the plan carried out and what is now known about the
    /// listed files (keep it for the next prune).
    #[allow(clippy::too_many_arguments)]
    pub async fn prune_folder(
        &self,
        listing: &Listing,
        roster: &BTreeSet<Tag>,
        own_run: RunId,
        server_now_ms: u64,
        policy: PrunePolicy,
        known: &CommitFiles,
        inspect_limit: usize,
        is_commit: impl Fn(&[u8]) -> bool,
    ) -> Result<(PrunePlan, CommitFiles), DepotError> {
        let acks = self.read_acks().await?;
        // Forget files that are gone.
        let mut commits: CommitFiles = known
            .iter()
            .filter(|((run, seq), _)| {
                listing
                    .runs
                    .get(run)
                    .is_some_and(|r| r.files.contains_key(seq))
            })
            .map(|(k, v)| (*k, *v))
            .collect();
        let plan = |commits: &CommitFiles| {
            plan_prune(
                listing,
                &acks,
                roster,
                own_run,
                server_now_ms,
                policy,
                commits,
            )
        };
        let mut planned = plan(&commits);
        if !planned.inspect.is_empty() {
            for (run, seq) in planned.inspect.iter().take(inspect_limit) {
                let holds = match self.fetch(run, *seq).await? {
                    Fetched::File(file) => file.frames.iter().any(|f| is_commit(f)),
                    Fetched::Missing | Fetched::Unreadable => false,
                };
                commits.insert((*run, *seq), holds);
            }
            planned = plan(&commits);
        }
        if !planned.is_empty() {
            self.prune(&planned).await?;
        }
        for file in &planned.files {
            commits.remove(file);
        }
        Ok((planned, commits))
    }

    /// Carry out a prune plan; returns how many deletions succeeded.
    pub async fn prune(&self, plan: &PrunePlan) -> Result<usize, DepotError> {
        let mut done = 0;
        for (run, seq) in &plan.files {
            self.backend
                .delete(&self.keys.frame_path(run, *seq))
                .await?;
            done += 1;
        }
        for run in &plan.runs {
            self.backend.delete(&self.keys.run_dir(run)).await?;
            done += 1;
        }
        for tag in &plan.acks {
            self.backend.delete(&self.keys.ack_path(tag)).await?;
            done += 1;
        }
        for (run, name) in &plan.junk {
            if is_safe_name(name) {
                self.backend
                    .delete(&format!("{}{name}", self.keys.run_dir(run)))
                    .await?;
                done += 1;
            }
        }
        Ok(done)
    }

    /// "Test connection": the folder is dedicated, we can create folders, write,
    /// read back and delete a file.
    pub async fn probe(&self) -> Result<(), DepotError> {
        self.check_root().await?;
        self.make_dirs(None).await?;
        let path = format!(
            "{}probe.{}",
            self.keys.space_dir(),
            crate::layout::SEALED_EXT
        );
        let sealed = self.keys.seal(&path, b"probe")?;
        self.backend.put(&path, sealed.clone()).await?;
        let back = self.backend.get(&path).await?;
        self.backend.delete(&path).await?;
        if back.as_deref() != Some(sealed.as_slice()) {
            return Err(DepotError::ProbeMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MemoryBackend;
    use crate::reader::Reader;

    fn client(backend: &Arc<MemoryBackend>, topic: u8) -> DepotClient {
        DepotClient::new(backend.clone(), DepotKeys::derive(&[topic; 32]))
    }

    fn file(writer: Tag, frames: &[&[u8]]) -> FrameFile {
        FrameFile {
            writer,
            frames: frames.iter().map(|f| f.to_vec()).collect(),
        }
    }

    #[tokio::test]
    async fn a_folder_with_other_files_is_refused() {
        let backend = Arc::new(MemoryBackend::new());
        backend.plant("FreeTube/history.db", b"x");
        backend.plant("notes.txt", b"y");
        let err = client(&backend, 1)
            .probe()
            .await
            .expect_err("not dedicated");
        match err {
            DepotError::NotDedicated(names) => {
                assert!(names.contains(&"FreeTube".to_string()));
                assert!(names.contains(&"notes.txt".to_string()));
            }
            other => panic!("unexpected {other:?}"),
        }
        // Nothing was written.
        assert_eq!(backend.file_paths().len(), 2);
    }

    #[tokio::test]
    async fn a_probe_leaves_only_the_note_and_the_space_folder() {
        let backend = Arc::new(MemoryBackend::new());
        client(&backend, 1).probe().await.expect("probe");
        assert_eq!(backend.file_paths(), vec![NOTE_FILE.to_string()]);
        // Two spaces share one folder.
        client(&backend, 2).probe().await.expect("second space");
    }

    #[tokio::test]
    async fn two_writers_exchange_frames_through_the_depot() {
        let backend = Arc::new(MemoryBackend::new());
        let alice = client(&backend, 1);
        let bob = client(&backend, 1);
        let (alice_run, bob_run) = (RunId([0xa; 16]), RunId([0xb; 16]));
        let (alice_dev, bob_dev) = (Tag([1; 16]), Tag([2; 16]));
        alice.prepare(&alice_run).await.expect("prepare");
        backend.set_now(1_000);
        alice
            .upload(
                &alice_run,
                1,
                &file(alice_dev, &[b"hi", b"there"]),
                0,
                u64::MAX,
            )
            .await
            .expect("up");
        alice
            .upload(&alice_run, 2, &file(alice_dev, &[b"again"]), 0, u64::MAX)
            .await
            .expect("up");

        let mut reader = Reader::new(bob_run, bob_dev);
        let (listing, now) = bob.list(&Listing::default(), true).await.expect("list");
        assert_eq!(now, Some(1_000));
        let wanted = reader.wanted(&listing, 100);
        assert_eq!(wanted, vec![(alice_run, 1), (alice_run, 2)]);
        for (run, seq) in wanted {
            match bob.fetch(&run, seq).await.expect("fetch") {
                Fetched::File(f) => reader.admit(run, seq, 1_000, Some(f.writer), Some(f.frames)),
                other => panic!("unexpected {other:?}"),
            }
        }
        let got: Vec<Vec<u8>> = reader.offer().iter().map(|(_, b, _)| b.to_vec()).collect();
        assert_eq!(
            got,
            vec![b"hi".to_vec(), b"there".to_vec(), b"again".to_vec()]
        );
        let keys: Vec<_> = reader.offer().into_iter().map(|(k, _, _)| k).collect();
        reader.settle(keys);
        assert!(reader.advance(&listing));

        // Acks: once both devices have read alice's files, they can go.
        bob.write_ack(&AckFile {
            device: bob_dev,
            cursors: reader.cursors(),
            media: Vec::new(),
            updated_ms: 0,
        })
        .await
        .expect("ack");
        alice
            .write_ack(&AckFile {
                device: alice_dev,
                cursors: vec![(alice_run, 2)],
                media: Vec::new(),
                updated_ms: 0,
            })
            .await
            .expect("ack");
        let acks = alice.read_acks().await.expect("acks");
        assert_eq!(acks.len(), 2);
        let roster = [alice_dev, bob_dev].into_iter().collect();
        let policy = PrunePolicy {
            retention_ms: 1_000_000,
            max_bytes: u64::MAX,
        };
        let plan = plan_prune(
            &listing,
            &acks,
            &roster,
            alice_run,
            1_000,
            policy,
            &BTreeMap::new(),
        );
        assert_eq!(plan.files, vec![(alice_run, 1), (alice_run, 2)]);
        assert_eq!(alice.prune(&plan).await.expect("prune"), 2);
        let (after, _) = bob.list(&listing, true).await.expect("list");
        assert!(after
            .runs
            .get(&alice_run)
            .is_some_and(|r| r.files.is_empty()));
        assert_eq!(
            bob.read_own_ack(&bob_dev)
                .await
                .expect("own")
                .map(|a| a.cursors),
            Some(vec![(alice_run, 2)])
        );
    }

    #[tokio::test]
    async fn another_spaces_files_do_not_open_and_a_pruned_run_is_recreated() {
        let backend = Arc::new(MemoryBackend::new());
        let one = client(&backend, 1);
        let run = RunId([3; 16]);
        one.prepare(&run).await.expect("prepare");
        one.upload(&run, 1, &file(Tag([1; 16]), &[b"x"]), 0, u64::MAX)
            .await
            .expect("up");
        // Plant the same bytes under another space's folder: they do not open there.
        let other = client(&backend, 2);
        other.prepare(&run).await.expect("prepare");
        let bytes = backend
            .get(&one.keys().frame_path(&run, 1))
            .await
            .expect("get")
            .expect("present");
        backend.plant(&other.keys().frame_path(&run, 1), &bytes);
        assert_eq!(
            other.fetch(&run, 1).await.expect("fetch"),
            Fetched::Unreadable
        );
        assert_eq!(other.fetch(&run, 2).await.expect("fetch"), Fetched::Missing);
        // Someone deleted our run folder: the next upload makes it again.
        backend
            .delete(&one.keys().run_dir(&run))
            .await
            .expect("delete");
        one.upload(&run, 2, &file(Tag([1; 16]), &[b"y"]), 0, u64::MAX)
            .await
            .expect("re-up");
        assert!(matches!(
            one.fetch(&run, 2).await.expect("fetch"),
            Fetched::File(_)
        ));
    }

    #[tokio::test]
    async fn an_unchanged_run_is_not_listed_again() {
        let backend = Arc::new(MemoryBackend::new());
        let c = client(&backend, 1);
        let run = RunId([3; 16]);
        c.prepare(&run).await.expect("prepare");
        c.upload(&run, 1, &file(Tag([1; 16]), &[b"x"]), 0, u64::MAX)
            .await
            .expect("up");
        let (first, _) = c.list(&Listing::default(), true).await.expect("list");
        // A stale cached copy with the same ETag is reused as is.
        let mut cached = first.clone();
        if let Some(r) = cached.runs.get_mut(&run) {
            r.files.insert(
                99,
                FileInfo {
                    modified_ms: None,
                    size: None,
                },
            );
        }
        let (second, _) = c.list(&cached, true).await.expect("list");
        assert!(second.runs[&run].files.contains_key(&99));
        // Without reuse it is listed afresh.
        let (fresh, _) = c.list(&cached, false).await.expect("list");
        assert!(!fresh.runs[&run].files.contains_key(&99));
        // A changed folder is listed afresh.
        backend.set_now(5);
        c.upload(&run, 2, &file(Tag([1; 16]), &[b"y"]), 0, u64::MAX)
            .await
            .expect("up");
        let (third, _) = c.list(&cached, true).await.expect("list");
        assert_eq!(
            third.runs[&run].files.keys().copied().collect::<Vec<_>>(),
            vec![1, 2]
        );
    }

    #[tokio::test]
    async fn uploads_stop_at_the_cap_and_junk_and_sizes_are_listed() {
        let backend = Arc::new(MemoryBackend::new());
        let c = client(&backend, 1);
        let run = RunId([3; 16]);
        c.prepare(&run).await.expect("prepare");
        c.upload(&run, 1, &file(Tag([1; 16]), &[b"x"]), 0, 1 << 20)
            .await
            .expect("fits");
        assert!(matches!(
            c.upload(
                &run,
                2,
                &file(Tag([1; 16]), &[b"y"]),
                (1 << 20) - 10,
                1 << 20
            )
            .await,
            Err(DepotError::FolderFull { .. })
        ));
        backend.plant(&format!("{}movie.mkv", c.keys().run_dir(&run)), &[0; 50]);
        let (listing, _) = c.list(&Listing::default(), false).await.expect("list");
        let r = &listing.runs[&run];
        assert!(r.files[&1].size.is_some_and(|s| s > 0));
        assert_eq!(r.junk, vec![("movie.mkv".to_string(), Some(50))]);
        assert!(listing.total_bytes() > 50);
        let plan = PrunePlan {
            junk: vec![(run, "movie.mkv".into())],
            ..PrunePlan::default()
        };
        c.prune(&plan).await.expect("prune");
        let (listing, _) = c.list(&Listing::default(), false).await.expect("list");
        assert!(listing.runs[&run].junk.is_empty());
    }

    #[tokio::test]
    async fn an_expired_commit_file_is_kept_for_a_device_that_is_away() {
        let backend = Arc::new(MemoryBackend::new());
        let c = client(&backend, 1);
        let run = RunId([3; 16]);
        let (me, away) = (Tag([1; 16]), Tag([2; 16]));
        c.prepare(&run).await.expect("prepare");
        // File 1 holds a "commit" (here: a frame starting with C), file 2 does not.
        c.upload(&run, 1, &file(me, &[b"Commit"]), 0, u64::MAX)
            .await
            .expect("up");
        c.upload(&run, 2, &file(me, &[b"post"]), 0, u64::MAX)
            .await
            .expect("up");
        let is_commit = |f: &[u8]| f.first() == Some(&b'C');
        let (listing, _) = c.list(&Listing::default(), false).await.expect("list");
        let roster: BTreeSet<Tag> = [me, away].into_iter().collect();
        let policy = PrunePolicy {
            retention_ms: 10,
            max_bytes: u64::MAX,
        };
        // 100 ms later both are past the retention; `away` never read them.
        let (done, known) = c
            .prune_folder(
                &listing,
                &roster,
                RunId([9; 16]),
                100,
                policy,
                &BTreeMap::new(),
                8,
                is_commit,
            )
            .await
            .expect("prune");
        assert_eq!(done.files, vec![(run, 2)]);
        assert_eq!(known, [((run, 1), true)].into());
        let (after, _) = c.list(&listing, false).await.expect("list");
        assert_eq!(
            after.runs[&run].files.keys().copied().collect::<Vec<_>>(),
            vec![1]
        );
        // A second prune needs to open nothing.
        let (done, again) = c
            .prune_folder(
                &after,
                &roster,
                RunId([9; 16]),
                200,
                policy,
                &known,
                0,
                is_commit,
            )
            .await
            .expect("prune");
        assert!(done.is_empty());
        assert_eq!(again, known);
    }

    #[tokio::test]
    async fn a_relay_that_is_down_is_an_error_not_a_panic() {
        let backend = Arc::new(MemoryBackend::new());
        backend.set_down(true);
        let c = client(&backend, 1);
        assert!(matches!(
            c.probe().await,
            Err(DepotError::Backend(BackendError::Network(_)))
        ));
    }
}
