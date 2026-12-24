//! What any member may delete from a space's depot folder: PURE and deterministic.
//!
//! - A frame file goes once EVERY device in the space's current roster has an
//!   ack file whose cursor for that run is at or past it (everyone has it).
//! - Past the retention it goes too (the backstop for a device that never comes
//!   back, as `harmony-relay`'s TTL is for peers), UNLESS it holds a commit: a
//!   device that was away longer than the retention still needs every commit to
//!   follow the group to its current epoch (it misses the old messages, not the
//!   space). Whether an expired file holds a commit is learned by opening it: the
//!   caller passes what it already knows (`commits`) and the plan lists the
//!   expired files it still needs to look at (`inspect`), which are kept until then.
//! - The folder has a size cap. Over it, the oldest files go first, commit files
//!   last, until it fits (the cap wins: a full relay helps nobody).
//! - A file bigger than any Harmony client writes ([`crate::MAX_STORED_FILE_BYTES`])
//!   and anything in a run folder that is not a frame file goes at once.
//! - A run folder goes once it is empty and older than [`EMPTY_RUN_GRACE_MS`]
//!   (never our own live run: we are about to write into it).
//! - An ack file goes once its device is no longer in the roster and it is older
//!   than the retention.
//!
//! Times are the depot server's (`modified_ms` from the listing, `server_now_ms`
//! from its `Date`), so members' clocks never matter. A deletion that races
//! another member's is harmless (already gone).

use std::collections::{BTreeMap, BTreeSet};

use crate::layout::{AckFile, RunId, Tag};
use crate::reader::Listing;

/// How long an empty run folder stays (a writer that just made it is about to
/// upload into it).
pub const EMPTY_RUN_GRACE_MS: u64 = 24 * 60 * 60 * 1000;

/// What pruning knows about files it opened: whether each holds a commit.
pub type CommitFiles = BTreeMap<(RunId, u64), bool>;

/// What to delete, and what to look into first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrunePlan {
    pub files: Vec<(RunId, u64)>,
    pub runs: Vec<RunId>,
    pub acks: Vec<Tag>,
    /// Names in run folders that are not frame files.
    pub junk: Vec<(RunId, String)>,
    /// Expired files not known to hold a commit or not: open them, record the
    /// answer in `commits`, and plan again.
    pub inspect: Vec<(RunId, u64)>,
}

impl PrunePlan {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
            && self.runs.is_empty()
            && self.acks.is_empty()
            && self.junk.is_empty()
    }
}

/// One ack file as read: its contents (if it opened) and its server time.
#[derive(Clone, Debug)]
pub struct AckEntry {
    pub ack: Option<AckFile>,
    pub modified_ms: Option<u64>,
}

/// The space's limits, from its relay config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrunePolicy {
    /// Files older than this go (unless they hold a commit).
    pub retention_ms: u64,
    /// The folder's size cap in bytes.
    pub max_bytes: u64,
}

/// Decide what to delete. `roster` is the device tag of every device in the
/// space now (ours included); `commits` says, for files already opened, whether
/// they hold a commit.
pub fn plan_prune(
    listing: &Listing,
    acks: &BTreeMap<Tag, AckEntry>,
    roster: &BTreeSet<Tag>,
    own_run: RunId,
    server_now_ms: u64,
    policy: PrunePolicy,
    commits: &CommitFiles,
) -> PrunePlan {
    let old = |modified: Option<u64>, age: u64| {
        modified.is_some_and(|m| server_now_ms.saturating_sub(m) > age)
    };
    // Per roster device, its cursors; `None` if any roster device has no ack.
    let cursors: Option<Vec<BTreeMap<RunId, u64>>> = if roster.is_empty() {
        None
    } else {
        roster
            .iter()
            .map(|tag| {
                acks.get(tag)
                    .and_then(|e| e.ack.as_ref())
                    .map(|a| a.cursors.iter().copied().collect())
            })
            .collect()
    };
    let everyone_has = |run: &RunId, seq: u64| {
        cursors.as_ref().is_some_and(|all| {
            all.iter()
                .all(|c| c.get(run).is_some_and(|&read| read >= seq))
        })
    };

    let mut plan = PrunePlan::default();
    // Files kept so far: (is a commit file, modified, run, seq, size).
    let mut kept: Vec<(bool, u64, RunId, u64, u64)> = Vec::new();
    for (run, folder) in &listing.runs {
        for (name, _) in &folder.junk {
            plan.junk.push((*run, name.clone()));
        }
        for (seq, info) in &folder.files {
            let size = info.size.unwrap_or(0);
            if size > crate::MAX_STORED_FILE_BYTES as u64 || everyone_has(run, *seq) {
                plan.files.push((*run, *seq));
                continue;
            }
            let holds_commit = commits.get(&(*run, *seq)).copied();
            if old(info.modified_ms, policy.retention_ms) {
                match holds_commit {
                    Some(false) => {
                        plan.files.push((*run, *seq));
                        continue;
                    }
                    Some(true) => {}
                    None => plan.inspect.push((*run, *seq)),
                }
            }
            kept.push((
                holds_commit == Some(true),
                info.modified_ms.unwrap_or(server_now_ms),
                *run,
                *seq,
                size,
            ));
        }
    }
    // The size cap: oldest first, commit files last.
    let mut total: u64 = kept.iter().map(|k| k.4).fold(0, u64::saturating_add);
    if total > policy.max_bytes {
        kept.sort();
        let mut dropped = BTreeSet::new();
        for (_, _, run, seq, size) in &kept {
            if total <= policy.max_bytes {
                break;
            }
            plan.files.push((*run, *seq));
            dropped.insert((*run, *seq));
            total = total.saturating_sub(*size);
        }
        kept.retain(|k| !dropped.contains(&(k.2, k.3)));
        plan.inspect.retain(|f| !dropped.contains(f));
    }
    let live_runs: BTreeSet<RunId> = kept.iter().map(|k| k.2).collect();
    for (run, folder) in &listing.runs {
        if !live_runs.contains(run)
            && *run != own_run
            && old(folder.modified_ms, EMPTY_RUN_GRACE_MS)
        {
            plan.runs.push(*run);
        }
    }
    plan.files.sort();
    for (tag, entry) in acks {
        if !roster.contains(tag) && old(entry.modified_ms, policy.retention_ms) {
            plan.acks.push(*tag);
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reader::{FileInfo, RunListing};

    const DAY: u64 = 24 * 60 * 60 * 1000;
    const ME: RunId = RunId([0; 16]);
    const A: RunId = RunId([1; 16]);
    const D1: Tag = Tag([1; 16]);
    const D2: Tag = Tag([2; 16]);
    const GONE: Tag = Tag([3; 16]);

    /// (run, run folder modtime, [(seq, stored_ms)]).
    type RunSpec<'a> = (RunId, Option<u64>, &'a [(u64, u64)]);

    fn listing(runs: &[RunSpec<'_>]) -> Listing {
        Listing {
            runs: runs
                .iter()
                .map(|(run, modified, files)| {
                    (
                        *run,
                        RunListing {
                            etag: None,
                            modified_ms: *modified,
                            files: files
                                .iter()
                                .map(|(s, m)| {
                                    (
                                        *s,
                                        FileInfo {
                                            modified_ms: Some(*m),
                                            size: Some(100),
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

    const POLICY: PrunePolicy = PrunePolicy {
        retention_ms: 30 * DAY,
        max_bytes: u64::MAX,
    };

    fn planned(
        l: &Listing,
        acks: &BTreeMap<Tag, AckEntry>,
        roster: &BTreeSet<Tag>,
        now: u64,
        retention_ms: u64,
    ) -> PrunePlan {
        let none_hold_commits: BTreeMap<(RunId, u64), bool> = l
            .runs
            .iter()
            .flat_map(|(r, f)| f.files.keys().map(move |s| ((*r, *s), false)))
            .collect();
        plan_prune(
            l,
            acks,
            roster,
            ME,
            now,
            PrunePolicy {
                retention_ms,
                ..POLICY
            },
            &none_hold_commits,
        )
    }

    fn ack(device: Tag, cursors: &[(RunId, u64)], modified: u64) -> (Tag, AckEntry) {
        (
            device,
            AckEntry {
                ack: Some(AckFile {
                    device,
                    cursors: cursors.to_vec(),
                    media: Vec::new(),
                    updated_ms: 0,
                }),
                modified_ms: Some(modified),
            },
        )
    }

    fn roster(tags: &[Tag]) -> BTreeSet<Tag> {
        tags.iter().copied().collect()
    }

    #[test]
    fn a_file_goes_once_every_roster_device_has_read_it() {
        let l = listing(&[(A, Some(0), &[(1, 10), (2, 10), (3, 10)])]);
        let acks = [ack(D1, &[(A, 3)], 10), ack(D2, &[(A, 2)], 10)].into();
        let plan = planned(&l, &acks, &roster(&[D1, D2]), 100, 30 * DAY);
        assert_eq!(plan.files, vec![(A, 1), (A, 2)]);
        assert!(plan.runs.is_empty());
    }

    #[test]
    fn a_roster_device_without_an_ack_keeps_everything_until_retention() {
        let l = listing(&[(A, Some(0), &[(1, 10), (2, 50 * DAY)])]);
        let acks = [ack(D1, &[(A, 9)], 10)].into();
        let plan = planned(&l, &acks, &roster(&[D1, D2]), 40 * DAY, 30 * DAY);
        // Only the file older than the retention goes.
        assert_eq!(plan.files, vec![(A, 1)]);
        // An empty roster (not known yet) prunes by age only.
        let plan = planned(&l, &acks, &BTreeSet::new(), 40 * DAY, 30 * DAY);
        assert_eq!(plan.files, vec![(A, 1)]);
    }

    #[test]
    fn empty_old_runs_go_but_never_our_own() {
        let l = listing(&[
            (A, Some(0), &[]),
            (ME, Some(0), &[]),
            (RunId([5; 16]), Some(2 * DAY), &[]),
        ]);
        let plan = planned(&l, &BTreeMap::new(), &roster(&[D1]), 2 * DAY, 30 * DAY);
        assert_eq!(plan.runs, vec![A]);
        // A run whose last files are all being deleted now counts as empty.
        let l = listing(&[(A, Some(0), &[(1, 0)])]);
        let acks = [ack(D1, &[(A, 1)], 0)].into();
        let plan = planned(&l, &acks, &roster(&[D1]), 2 * DAY, 30 * DAY);
        assert_eq!(plan.files, vec![(A, 1)]);
        assert_eq!(plan.runs, vec![A]);
    }

    #[test]
    fn ack_files_of_departed_devices_go_after_retention() {
        let l = Listing::default();
        let acks = [
            ack(D1, &[], 0),
            ack(GONE, &[], 0),
            ack(Tag([4; 16]), &[], 35 * DAY),
        ]
        .into();
        let plan = planned(&l, &acks, &roster(&[D1]), 40 * DAY, 30 * DAY);
        assert_eq!(plan.acks, vec![GONE]);
    }

    #[test]
    fn unknown_times_never_count_as_old() {
        let mut l = listing(&[(A, None, &[])]);
        if let Some(run) = l.runs.get_mut(&A) {
            run.files.insert(
                1,
                FileInfo {
                    modified_ms: None,
                    size: None,
                },
            );
        }
        let plan = planned(&l, &BTreeMap::new(), &roster(&[D1]), u64::MAX, 1);
        assert!(plan.is_empty());
    }

    #[test]
    fn an_expired_file_with_a_commit_stays_until_everyone_has_it() {
        // D2 has been away 40 days and read nothing of run A.
        let l = listing(&[(A, Some(0), &[(1, 0), (2, 0), (3, 39 * DAY)])]);
        let acks = [ack(D1, &[(A, 3)], 40 * DAY), ack(D2, &[], 0)].into();
        let r = roster(&[D1, D2]);
        // Nothing known yet: both expired files are kept and listed to open.
        let first = plan_prune(&l, &acks, &r, ME, 40 * DAY, POLICY, &BTreeMap::new());
        assert!(first.files.is_empty());
        assert_eq!(first.inspect, vec![(A, 1), (A, 2)]);
        // File 1 holds a commit: it stays; file 2 holds only messages: it goes.
        let known = [((A, 1), true), ((A, 2), false)].into();
        let second = plan_prune(&l, &acks, &r, ME, 40 * DAY, POLICY, &known);
        assert_eq!(second.files, vec![(A, 2)]);
        assert!(second.inspect.is_empty());
        assert!(second.runs.is_empty());
        // Once D2 has read it, the commit file goes too.
        let acks = [ack(D1, &[(A, 3)], 41 * DAY), ack(D2, &[(A, 1)], 41 * DAY)].into();
        let third = plan_prune(&l, &acks, &r, ME, 41 * DAY, POLICY, &known);
        assert_eq!(third.files, vec![(A, 1), (A, 2)]);
    }

    #[test]
    fn over_the_cap_the_oldest_go_first_and_commit_files_last() {
        // Five 100-byte files, nobody has read any; a 250-byte cap.
        let l = listing(&[(A, Some(0), &[(1, 10), (2, 20), (3, 30), (4, 40), (5, 50)])]);
        let acks = [ack(D1, &[], 0)].into();
        let known = [((A, 1), true)].into();
        let policy = PrunePolicy {
            retention_ms: 30 * DAY,
            max_bytes: 250,
        };
        let p = plan_prune(&l, &acks, &roster(&[D1]), ME, 100, policy, &known);
        // 2, 3 and 4 go (the oldest non-commit files); the commit file 1 and the newest stay.
        assert_eq!(p.files, vec![(A, 2), (A, 3), (A, 4)]);
        // Under a cap that even the commit file breaks, it goes too.
        let tight = PrunePolicy {
            max_bytes: 0,
            ..policy
        };
        let p = plan_prune(&l, &acks, &roster(&[D1]), ME, 100, tight, &known);
        assert_eq!(p.files.len(), 5);
    }

    #[test]
    fn oversized_files_and_junk_go_at_once() {
        let mut l = listing(&[(A, Some(0), &[(1, 10), (2, 10)])]);
        if let Some(run) = l.runs.get_mut(&A) {
            if let Some(f) = run.files.get_mut(&2) {
                f.size = Some(crate::MAX_STORED_FILE_BYTES as u64 + 1);
            }
            run.junk.push(("movie.mkv".into(), Some(1 << 30)));
        }
        let acks = [ack(D1, &[], 0)].into();
        let p = plan_prune(&l, &acks, &roster(&[D1]), ME, 100, POLICY, &BTreeMap::new());
        assert_eq!(p.files, vec![(A, 2)]);
        assert_eq!(p.junk, vec![(A, "movie.mkv".to_string())]);
    }
}
