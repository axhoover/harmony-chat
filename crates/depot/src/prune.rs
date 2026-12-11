//! What any member may delete from a space's depot folder: PURE and deterministic.
//!
//! - A frame file goes once EVERY device in the space's current roster has an
//!   ack file whose cursor for that run is at or past it (everyone has it), or
//!   once the depot has held it longer than the retention (the backstop for a
//!   device that never comes back, as `harmony-relay`'s TTL is for peers).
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

/// What to delete.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrunePlan {
    pub files: Vec<(RunId, u64)>,
    pub runs: Vec<RunId>,
    pub acks: Vec<Tag>,
}

impl PrunePlan {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.runs.is_empty() && self.acks.is_empty()
    }
}

/// One ack file as read: its contents (if it opened) and its server time.
#[derive(Clone, Debug)]
pub struct AckEntry {
    pub ack: Option<AckFile>,
    pub modified_ms: Option<u64>,
}

/// Decide what to delete. `roster` is the device tag of every device in the
/// space now (ours included).
pub fn plan_prune(
    listing: &Listing,
    acks: &BTreeMap<Tag, AckEntry>,
    roster: &BTreeSet<Tag>,
    own_run: RunId,
    server_now_ms: u64,
    retention_ms: u64,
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
    for (run, folder) in &listing.runs {
        let mut kept = 0usize;
        for (seq, info) in &folder.files {
            if everyone_has(run, *seq) || old(info.modified_ms, retention_ms) {
                plan.files.push((*run, *seq));
            } else {
                kept += 1;
            }
        }
        if kept == 0 && *run != own_run && old(folder.modified_ms, EMPTY_RUN_GRACE_MS) {
            plan.runs.push(*run);
        }
    }
    for (tag, entry) in acks {
        if !roster.contains(tag) && old(entry.modified_ms, retention_ms) {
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
                                        },
                                    )
                                })
                                .collect(),
                        },
                    )
                })
                .collect(),
        }
    }

    fn ack(device: Tag, cursors: &[(RunId, u64)], modified: u64) -> (Tag, AckEntry) {
        (
            device,
            AckEntry {
                ack: Some(AckFile {
                    device,
                    cursors: cursors.to_vec(),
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
        let plan = plan_prune(&l, &acks, &roster(&[D1, D2]), ME, 100, 30 * DAY);
        assert_eq!(plan.files, vec![(A, 1), (A, 2)]);
        assert!(plan.runs.is_empty());
    }

    #[test]
    fn a_roster_device_without_an_ack_keeps_everything_until_retention() {
        let l = listing(&[(A, Some(0), &[(1, 10), (2, 50 * DAY)])]);
        let acks = [ack(D1, &[(A, 9)], 10)].into();
        let plan = plan_prune(&l, &acks, &roster(&[D1, D2]), ME, 40 * DAY, 30 * DAY);
        // Only the file older than the retention goes.
        assert_eq!(plan.files, vec![(A, 1)]);
        // An empty roster (not known yet) prunes by age only.
        let plan = plan_prune(&l, &acks, &BTreeSet::new(), ME, 40 * DAY, 30 * DAY);
        assert_eq!(plan.files, vec![(A, 1)]);
    }

    #[test]
    fn empty_old_runs_go_but_never_our_own() {
        let l = listing(&[
            (A, Some(0), &[]),
            (ME, Some(0), &[]),
            (RunId([5; 16]), Some(2 * DAY), &[]),
        ]);
        let plan = plan_prune(&l, &BTreeMap::new(), &roster(&[D1]), ME, 2 * DAY, 30 * DAY);
        assert_eq!(plan.runs, vec![A]);
        // A run whose last files are all being deleted now counts as empty.
        let l = listing(&[(A, Some(0), &[(1, 0)])]);
        let acks = [ack(D1, &[(A, 1)], 0)].into();
        let plan = plan_prune(&l, &acks, &roster(&[D1]), ME, 2 * DAY, 30 * DAY);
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
        let plan = plan_prune(&l, &acks, &roster(&[D1]), ME, 40 * DAY, 30 * DAY);
        assert_eq!(plan.acks, vec![GONE]);
    }

    #[test]
    fn unknown_times_never_count_as_old() {
        let mut l = listing(&[(A, None, &[])]);
        if let Some(run) = l.runs.get_mut(&A) {
            run.files.insert(1, FileInfo { modified_ms: None });
        }
        let plan = plan_prune(&l, &BTreeMap::new(), &roster(&[D1]), ME, u64::MAX, 1);
        assert!(plan.is_empty());
    }
}
