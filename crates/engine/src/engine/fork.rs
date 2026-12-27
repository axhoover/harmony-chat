//! Healing a split (docs/sync-model.md rule R18, DEFERRED.md #6).
//!
//! Without a central orderer two members can finalize DIFFERENT commits for the
//! same epoch: a competing commit lost on the way, or one that arrived after the
//! settle window closed. Each side then goes on at the same epoch NUMBER in a
//! different group, and before R18 neither ever read the other again.
//!
//! Every device now keeps a FORK POINT for each of its last
//! [`FORK_KEEP_EPOCHS`] epochs: the group's state as that epoch began, and the
//! commit it left the epoch by. When a commit for one of those epochs arrives
//! that is NOT the one we left it by and has the smaller hash (the tie-break
//! every member already uses inside the settle window, [`fork_winner`]), the
//! device revives the fork point and checks the commit there exactly like a live
//! one (it must authenticate in that epoch, so a commit of another branch, or a
//! forgery, is refused). If it passes, the device switches to it: it continues
//! from the fork point plus that commit, forgets the epochs after the fork
//! point, hands back the intents of its own abandoned commits
//! ([`EngineEvent::CommitRejected`], as for a commit that lost its epoch), and
//! re-dates the ops it sent on the abandoned side so the acknowledgements of the
//! winning side make it resend them (D4). Commits of the winning side that
//! follow arrive by catch-up and apply normally.
//!
//! # What a rollback may undo (security review of PR 86)
//! Any seated member holds an old epoch's keys and can make a commit for it,
//! grinding its hash below the real one. So a rollback must never undo anything
//! but key refreshes: it is refused unless EVERY commit it abandons (the one we
//! left the fork epoch by and each one after it) changed neither the group's
//! leaves nor the space context ([`ForkPoint::changed`]). Kicks, bans, role
//! changes, revocations, adds, ownership transfers and deletions therefore stand;
//! a split that involves one stays split (a documented residual). The winning
//! commit must also come from a device that still has a leaf in our current epoch
//! and is still valid (not revoked), from an account not banned now, and the
//! relay folder's pick (D2) is never overturned. The winning commit itself is
//! judged at the fork epoch, whose context is then the current one.

use harmony_crypto::StateEntries;

use super::*;

/// How many of the most recent epochs keep a fork point. A split found later
/// than this many epochs after it began stays split (reported as a warning).
pub(super) const FORK_KEEP_EPOCHS: u64 = 4;

/// How long a fork point is kept: the relay buffer's TTL, past which nobody
/// can serve the commits of either side any more. Also bounds how far back a
/// stolen disk reaches: a fork point holds that epoch's secrets.
pub(super) const FORK_KEEP_MS: u64 = harmony_relay::DEFAULT_TTL_MS;

/// How often the tick drops fork points older than [`FORK_KEEP_MS`].
pub(super) const FORK_PRUNE_INTERVAL_MS: u64 = 10 * 60 * 1000;

/// The durable fork point of one epoch (store: `space ‖ epoch`). Stored as
/// `at_ms BE ‖ postcard(ForkPoint)`, so the age check reads 8 bytes.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct ForkPoint {
    /// BLAKE3 of the commit we left this epoch by ([`CommitId`]).
    pub(super) left_by: [u8; 32],
    /// That commit's authenticated author.
    pub(super) author: IdentityId,
    /// That commit changed the group's leaves or the space context (anything
    /// but a key refresh): a rollback past it is refused.
    pub(super) changed: bool,
    /// What the commit was for, when it was ours: handed back if we abandon it.
    pub(super) own: Option<CommitIntent>,
    /// The relay folder sequenced this space's commits when we left the epoch
    /// (D2): the folder picked that commit, and R18 never overturns it (members
    /// still following the folder would not switch, so it would split them).
    pub(super) by_folder: bool,
    /// The group's state as this epoch began.
    pub(super) entries: StateEntries,
}

impl ForkPoint {
    fn encode(&self, at_ms: u64) -> Result<Vec<u8>, EngineError> {
        let mut blob = at_ms.to_be_bytes().to_vec();
        blob.extend(postcard_body(self)?);
        Ok(blob)
    }

    fn decode(blob: &[u8]) -> Option<(u64, ForkPoint)> {
        let at = u64::from_be_bytes(blob.get(..8)?.try_into().ok()?);
        let point = postcard::from_bytes(blob.get(8..)?).ok()?;
        Some((at, point))
    }
}

/// Whether `theirs` wins an epoch we left by `ours` (R18): the smaller hash,
/// as in the settle window ([`harmony_relay::winner`]), so a late commit is
/// judged by the same rule as a timely one and every device holding both picks
/// the same.
pub(super) fn fork_winner(ours: &CommitId, theirs: &CommitId) -> bool {
    theirs < ours
}

/// After a revive at the fork point failed, wait this long before reviving
/// again for the same space: a revive loads a whole group state, and anyone on
/// the topic can send a frame that looks like an old commit.
pub(super) const FORK_RETRY_MS: u64 = 2_000;

/// How many old-epoch commits are kept per space to be tried again: ones that
/// arrived during that wait (tried on a later tick), and ones that applied
/// nowhere we could revive (tried again after we switch sides: the winning
/// side's later commits can arrive before its commit for the split epoch).
/// Catch-up hands a commit over once, so a commit dropped here could leave the
/// device split, or an epoch behind, for good.
pub(super) const FORK_WAITING_MAX: usize = 16;

impl<S: EngineStore> Engine<S> {
    /// Keep a fork point for the epoch the commit `commit` (by `author`) just
    /// took us out of, from the copy of that epoch the group keeps (D1). Called
    /// right after every merge. Drops fork points more than
    /// [`FORK_KEEP_EPOCHS`] epochs old. A fork point that cannot be made only
    /// costs the healing of a split at that epoch.
    pub(super) fn record_fork_point(
        &mut self,
        space: &SpaceId,
        commit: &[u8],
        author: IdentityId,
        own: Option<CommitIntent>,
        now_ms: u64,
    ) -> Result<(), EngineError> {
        // A deleted space keeps no history and no old keys.
        if self.deleted.contains_key(space) {
            return Ok(());
        }
        let Some(SpaceEntry::Active(active)) = self.spaces.get(space) else {
            return Ok(());
        };
        let current = active.group.epoch();
        let Some((epoch, _)) = active.group.previous_space_context() else {
            return Ok(());
        };
        if epoch.checked_add(1) != Some(current) {
            return Ok(());
        }
        // Unknown counts as a change: never roll back past what we cannot judge.
        let changed = active
            .group
            .last_commit_changed_roster_or_context()
            .unwrap_or(true);
        // A point left by a change of leaves or context is never revived (a
        // rollback may only undo key refreshes): it only has to say so. Its
        // epoch's state, which grows with the member count and holds that
        // epoch's secrets, is kept only where a switch could use it.
        let entries = if changed {
            StateEntries::new()
        } else {
            match active.group.previous_state_entries() {
                Some((_, entries)) => entries,
                None => return Ok(()),
            }
        };
        let point = ForkPoint {
            left_by: *CommitId::of(commit).as_bytes(),
            author,
            changed,
            own,
            by_folder: self.sequenced.contains(space),
            entries,
        };
        self.store
            .save_fork_point(space, epoch, &point.encode(now_ms)?)?;
        for old in self.store.fork_point_epochs(space)? {
            if old.saturating_add(FORK_KEEP_EPOCHS) < current {
                self.store.delete_fork_point(space, old)?;
            }
        }
        Ok(())
    }

    /// Drop every fork point older than [`FORK_KEEP_MS`] (on the tick). Reads
    /// only each point's first 8 bytes' worth of meaning, but the store hands
    /// back whole values; there are at most [`FORK_KEEP_EPOCHS`] per space.
    pub(super) fn prune_fork_points(&mut self, now_ms: u64) -> Result<(), EngineError> {
        let spaces: Vec<SpaceId> = self.spaces.keys().cloned().collect();
        for space in spaces {
            for epoch in self.store.fork_point_epochs(&space)? {
                let stale = match self.store.load_fork_point(&space, epoch)? {
                    Some(blob) => ForkPoint::decode(&blob)
                        .is_none_or(|(at, _)| now_ms.saturating_sub(at) > FORK_KEEP_MS),
                    None => false,
                };
                if stale {
                    self.store.delete_fork_point(&space, epoch)?;
                }
            }
        }
        Ok(())
    }

    /// A commit for an epoch we already left arrived (`commit`, its wire
    /// bytes). If it wins that epoch over the commit we left it by, switch to
    /// it (R18). Otherwise ignore it, as before. Never fails a catch-up batch:
    /// a commit we cannot judge is skipped with a warning.
    pub(super) fn consider_fork(
        &mut self,
        space: &SpaceId,
        commit: Vec<u8>,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let ignore = |step: &mut EngineStep, why: &str| {
            step.events.push(EngineEvent::Warning(format!(
                "ignored a stale / wrong-epoch commit on channel {space:?}{why}"
            )));
        };
        let (Some(current), Ok(meta)) = (self.epoch(space), frame_meta(&commit)) else {
            ignore(step, "");
            return Ok(());
        };
        let epoch = meta.epoch;
        if epoch >= current || self.deleted.contains_key(space) {
            ignore(step, "");
            return Ok(());
        }
        let Some((at_ms, point)) = self
            .store
            .load_fork_point(space, epoch)?
            .as_deref()
            .and_then(ForkPoint::decode)
        else {
            ignore(step, "");
            return Ok(());
        };
        let theirs = CommitId::of(&commit);
        let ours = CommitId(point.left_by);
        // The commit we took (a replay): nothing to decide.
        if theirs == ours {
            return Ok(());
        }
        if !fork_winner(&ours, &theirs) {
            ignore(step, " (the commit we took wins its epoch)");
            return Ok(());
        }
        if point.by_folder {
            ignore(step, " (the relay folder picked the commit we took)");
            return Ok(());
        }
        if now_ms.saturating_sub(at_ms) > FORK_KEEP_MS {
            ignore(step, " (its fork point is too old to heal a split)");
            return Ok(());
        }
        // Everything a switch would abandon must be a key refresh, and we must
        // know it for every epoch from the fork point on.
        if !self.only_key_refreshes_since(space, epoch, current)? {
            ignore(
                step,
                " (it would undo a change of members, roles or settings made since)",
            );
            return Ok(());
        }
        if self
            .fork_tried
            .get(space)
            .is_some_and(|at| now_ms.saturating_sub(*at) < FORK_RETRY_MS)
        {
            keep_waiting(&mut self.fork_deferred, space, commit);
            ignore(
                step,
                " (a revive failed moments ago; trying it again shortly)",
            );
            return Ok(());
        }
        // Judge it in the epoch it was made for, with every check a live commit
        // gets. A commit of another branch fails here (its membership tag).
        let (candidate, author, device) = match SpaceGroup::fork_from(
            space,
            point.entries.clone(),
            super::space_context::context_guard,
            &commit,
        ) {
            Ok(applied) => applied,
            Err(_) => {
                self.fork_tried.insert(space.clone(), now_ms);
                keep_waiting(&mut self.fork_unplaced, space, commit);
                ignore(step, " (it does not apply at its epoch)");
                return Ok(());
            }
        };
        // Its device must still be seated here and valid, and its account not
        // banned: a removed, revoked or banned device never takes us back.
        let banned = self
            .space_context(space)
            .is_some_and(|context| context.is_banned(&author));
        let seated = matches!(
            self.spaces.get(space),
            Some(SpaceEntry::Active(a)) if a.group.has_device(&device)
        );
        if banned || !seated || !self.device_is_valid(&author, &device) {
            ignore(
                step,
                " (it would win its epoch, but its device has since been removed here)",
            );
            return Ok(());
        }
        self.switch_to_fork(space, epoch, at_ms, commit, author, candidate, now_ms, step)
    }

    /// From the tick: once no failed revive is recent ([`FORK_RETRY_MS`]),
    /// process again every commit kept for a space, oldest epoch first (then
    /// smallest hash), as if it had just arrived: one for the epoch we are in
    /// is applied like a live commit, an older one is judged here again.
    pub(super) fn retry_deferred_forks(
        &mut self,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let ready: Vec<SpaceId> = self
            .fork_deferred
            .keys()
            .filter(|space| {
                self.fork_tried
                    .get(*space)
                    .is_none_or(|at| now_ms.saturating_sub(*at) >= FORK_RETRY_MS)
            })
            .cloned()
            .collect();
        for space in ready {
            let Some(mut commits) = self.fork_deferred.remove(&space) else {
                continue;
            };
            commits.sort_by_cached_key(|c| {
                let epoch = harmony_crypto::frame_meta(c).map_or(u64::MAX, |m| m.epoch);
                (epoch, CommitId::of(c))
            });
            for commit in commits {
                if self.epoch(&space).is_none() {
                    break;
                }
                self.process_live(&space, commit, FrameSource::Live, now_ms, step)?;
            }
        }
        Ok(())
    }

    /// Whether every epoch from `epoch` up to `current` has a fork point and
    /// was left by a commit that changed neither the leaves nor the context.
    fn only_key_refreshes_since(
        &self,
        space: &SpaceId,
        epoch: u64,
        current: u64,
    ) -> Result<bool, EngineError> {
        for e in epoch..current {
            let point = self
                .store
                .load_fork_point(space, e)?
                .as_deref()
                .and_then(ForkPoint::decode);
            match point {
                Some((_, point)) if !point.changed => {}
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Continue `space` from the fork point of `epoch` plus the winning
    /// `commit` (already applied in `candidate`).
    #[allow(clippy::too_many_arguments)]
    fn switch_to_fork(
        &mut self,
        space: &SpaceId,
        epoch: u64,
        at_ms: u64,
        commit: Vec<u8>,
        author: IdentityId,
        candidate: SpaceGroup,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // The intents of our own commits on the side we leave, oldest first.
        let mut intents = Vec::new();
        let mut kept = None;
        for e in self.store.fork_point_epochs(space)? {
            if e < epoch {
                continue;
            }
            let point = self
                .store
                .load_fork_point(space, e)?
                .as_deref()
                .and_then(ForkPoint::decode);
            if let Some((_, point)) = point {
                if let Some(intent) = point.own.clone() {
                    intents.push(intent);
                }
                if e == epoch {
                    kept = Some(point);
                }
            }
            if e > epoch {
                self.store.delete_fork_point(space, e)?;
            }
        }
        let left = self.epoch(space).unwrap_or(0);
        let settling;
        {
            let Some(SpaceEntry::Active(active)) = self.spaces.get_mut(space) else {
                return Err(EngineError::NotJoined(space.clone()));
            };
            if let Some(pending) = active.pending.take() {
                intents.push(pending.intent);
            }
            // Commits waiting for the settle window at the epoch we leave may
            // be this side's next ones: process them again on the next tick.
            settling = active.foreign_settle.take();
            active.past_epoch_since = None;
            active.group = candidate;
        }
        // The fork point stays; it is now left by the winner.
        if let Some(mut point) = kept {
            point.changed = match self.spaces.get(space) {
                Some(SpaceEntry::Active(a)) => a
                    .group
                    .last_commit_changed_roster_or_context()
                    .unwrap_or(true),
                _ => true,
            };
            point.left_by = *CommitId::of(&commit).as_bytes();
            point.author = author.clone();
            point.own = None;
            if point.changed {
                // Never revived again (see `record_fork_point`).
                point.entries = StateEntries::new();
            }
            self.store
                .save_fork_point(space, epoch, &point.encode(at_ms)?)?;
        }
        self.fork_tried.remove(space);
        // Commits that applied nowhere before may belong to this side: try
        // them again on the next tick.
        let unplaced = self.fork_unplaced.remove(space).unwrap_or_default();
        for commit in unplaced
            .into_iter()
            .chain(settling.into_iter().flat_map(|s| s.commits))
        {
            keep_waiting(&mut self.fork_deferred, space, commit);
        }
        // Epochs seen on the side we left mean nothing here.
        self.witnessed_epoch.remove(space);
        self.witnessed_at.remove(space);
        self.behind.remove(space);
        let now_epoch = self.epoch(space).unwrap_or(0);
        self.rebase_sent_after_fork(space, epoch, now_epoch)?;
        self.observe_commit(space, now_ms, commit)?;
        self.persist_group(space)?;
        // The winning commit removed us (a kick that raced a key refresh).
        if self.removed_us(space, &author, step)? {
            for intent in intents {
                step.events.push(EngineEvent::CommitRejected {
                    space: space.clone(),
                    intent,
                });
            }
            return Ok(());
        }
        self.epoch_advanced(space, step)?;
        step.events.push(EngineEvent::Warning(format!(
            "channel {space:?} had split at epoch {epoch}: left our side (epoch {left}) \
             for the winning commit by {author:?}"
        )));
        step.events.push(EngineEvent::MembershipChanged {
            space: space.clone(),
        });
        for intent in intents {
            step.events.push(EngineEvent::CommitRejected {
                space: space.clone(),
                intent,
            });
        }
        self.maybe_announce(space, now_ms, step)?;
        self.flush_pending_sends(space, now_ms, step)?;
        self.emit_sync_if_changed(space, step);
        Ok(())
    }

    /// Forget `space`'s fork points (leaving it).
    pub(super) fn forget_fork_points(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        self.store.delete_fork_points(space)?;
        Ok(())
    }
}

/// Keep `commit` in `space`'s list in `lists` (once; at most
/// [`FORK_WAITING_MAX`], the oldest dropped first).
pub(super) fn keep_waiting(
    lists: &mut HashMap<SpaceId, Vec<Vec<u8>>>,
    space: &SpaceId,
    commit: Vec<u8>,
) {
    let list = lists.entry(space.clone()).or_default();
    let id = CommitId::of(&commit);
    if list.iter().any(|c| CommitId::of(c) == id) {
        return;
    }
    if list.len() >= FORK_WAITING_MAX {
        list.remove(0);
    }
    list.push(commit);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(b: u8) -> IdentityId {
        IdentityId([b; 32])
    }

    #[test]
    fn the_smaller_hash_wins() {
        let (a, b) = (CommitId([1; 32]), CommitId([2; 32]));
        assert!(fork_winner(&b, &a));
        assert!(!fork_winner(&a, &b));
        assert!(!fork_winner(&a, &a));
    }

    #[test]
    fn a_fork_point_round_trips_with_its_time() {
        let point = ForkPoint {
            left_by: [7; 32],
            author: id(3),
            changed: true,
            own: Some(CommitIntent::SelfUpdate),
            by_folder: true,
            entries: vec![(vec![1], vec![2, 3])],
        };
        let (at, back) = ForkPoint::decode(&point.encode(42).unwrap()).unwrap();
        assert_eq!(at, 42);
        assert_eq!(back.left_by, [7; 32]);
        assert!(back.changed);
        assert_eq!(back.own, Some(CommitIntent::SelfUpdate));
        assert!(back.by_folder);
        assert_eq!(back.entries, vec![(vec![1], vec![2, 3])]);
    }
}
