//! Frames read from a space's DEPOT (an always-on WebDAV folder, shown as
//! "Relay"; see the `harmony-depot` crate and `docs/relay.md`).
//!
//! A depot is a dumb file store: every device uploads its OWN frames, and a
//! reader fetches everyone else's in whatever order the listing gives. Nothing
//! orders frames across writers, so the engine does it here, the one way that
//! decrypts: by MLS epoch, the application frames of an epoch BEFORE the commit
//! that leaves it. A frame of a later epoch than ours is HELD (not settled) until
//! the commit that reaches it arrives.
//!
//! # Which commit wins an epoch
//! Two commits for the same epoch can both be in the depot. Live members resolve
//! such a pair by the BLAKE3 min-hash tie-break when they see both within their
//! settle window, and otherwise the first one finalizes and the late one is
//! stale. A depot reader approximates exactly that with the depot's OWN clock
//! (each file's server modification time, compared with the server's `Date`):
//! among an epoch's commits, the candidates are those stored within
//! [`DEPOT_COMMIT_WINDOW_MS`] of the first one, and the min-hash AUTHENTIC
//! candidate is applied. An epoch's commits are applied only once that window has
//! closed by the server's clock, so a reader never applies a commit a lower-hash
//! competitor could still beat. This is the HIGH-1 passive-settle rule moved onto
//! the depot's clock; its residual is the same (a competitor stored after the
//! window is stale, DEFERRED.md #6).
//!
//! # The folder as sequencer (docs/sync-model.md D2)
//! While the folder works ([`Engine::set_commit_sequencer`]), this is the ONLY
//! way a commit is applied: gossip and catch-up commits are ignored, so every
//! member that reads the folder applies the same winner. The committer's own
//! commit is among the candidates (the runner hands it back with its stored
//! time, since a reader never fetches its own files); a foreign winner beats
//! our pending commit whatever the hashes ([`harmony_relay::adopt_sequenced`]).
//!
//! Every frame still passes the full MLS + context-guard checks in
//! `process_live`: the depot can withhold or reorder files (liveness only), never
//! forge one.

use super::*;

/// How long after an epoch's FIRST stored commit a competing commit for the same
/// epoch is still a candidate, by the depot's clock. Kept well inside the
/// committers' settle window (`EngineConfig::settle_window_ms`, 30 s) less a
/// depot poll, so a committer that polls the depot sees every candidate before it
/// finalizes.
pub const DEPOT_COMMIT_WINDOW_MS: u64 = 15_000;

/// Whether a frame read from (or written to) the depot is an MLS commit, from
/// its cleartext framing alone (no key needed). Pruning keeps files holding one
/// until every device has read them, so a device that was away longer than the
/// retention can still follow the group (docs/relay.md §6).
pub fn depot_frame_is_commit(mls: &[u8]) -> bool {
    frame_meta(mls).is_ok_and(|meta| meta.is_commit)
}

/// One frame read from a depot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepotFrame {
    /// The opaque MLS frame (no relay tag), or a direct envelope with its
    /// `TAG_DIRECT` in front.
    pub mls: Vec<u8>,
    /// When the depot stored the file it came in (the server's clock, ms).
    pub stored_ms: u64,
}

/// What [`Engine::apply_depot_frames`] did.
#[derive(Debug, Default)]
pub struct DepotApplied {
    pub step: EngineStep,
    /// Per input frame (same order): `true` when it is SETTLED (applied, stale,
    /// a losing commit or unreadable) and need never be offered again; `false`
    /// when it is HELD for an epoch we have not reached.
    pub settled: Vec<bool>,
}

struct Pending {
    index: usize,
    epoch: u64,
    is_commit: bool,
}

impl<S: EngineStore> Engine<S> {
    /// Whether `space`'s relay folder decides its commits (docs/sync-model.md
    /// D2). The runner turns it on while the folder works and off while it
    /// fails, so a member who cannot reach the folder falls back to the peers'
    /// rule (the residual: members on different rules can still fork, F9).
    ///
    /// While on: a commit from gossip or catch-up is ignored (the folder brings
    /// it), our own pending commit is not finalized by the settle timer, our own
    /// commit read from the folder (the runner hands it back with its stored
    /// time) finalizes it when it wins, and a foreign winner from the folder is
    /// adopted whatever its hash.
    pub fn set_commit_sequencer(&mut self, space: &SpaceId, on: bool) {
        if on {
            self.sequenced.insert(space.clone());
        } else {
            self.sequenced.remove(space);
        }
    }

    /// Whether `space`'s commits are sequenced by its relay folder (D2).
    pub fn commit_sequencer(&self, space: &SpaceId) -> bool {
        self.sequenced.contains(space)
    }

    /// Apply frames read from `space`'s depot in the one order that decrypts (see
    /// the module docs). `server_now_ms` is the depot server's clock (its `Date`
    /// header), compared only with the frames' `stored_ms`. Frames of an epoch we
    /// have not reached are held (reported unsettled); pass them again with the
    /// next read. One durable sync for the whole call.
    pub fn apply_depot_frames(
        &mut self,
        space: &SpaceId,
        frames: &[DepotFrame],
        server_now_ms: u64,
        now_ms: u64,
    ) -> Result<DepotApplied, EngineError> {
        self.batched(|engine| engine.apply_depot_unbatched(space, frames, server_now_ms, now_ms))
    }

    fn apply_depot_unbatched(
        &mut self,
        space: &SpaceId,
        frames: &[DepotFrame],
        server_now_ms: u64,
        now_ms: u64,
    ) -> Result<DepotApplied, EngineError> {
        let mut out = DepotApplied {
            step: EngineStep::default(),
            settled: vec![false; frames.len()],
        };
        let group_id = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a.group.group_id().to_vec(),
            // Still joining: hold everything until the Welcome lands.
            Some(SpaceEntry::Joining(_)) => return Ok(out),
            None => return Err(EngineError::NotJoined(space.clone())),
        };
        let mut pending = Vec::new();
        for (index, frame) in frames.iter().enumerate() {
            // A direct conversation's envelope (docs/direct-messages.md) rides the
            // folder whole, tag included (an MLS frame starts 0x00 0x01, so the
            // two never collide). It needs no epoch order: process it now.
            if let Some((&harmony_relay::TAG_DIRECT, envelope)) = frame.mls.split_first() {
                self.process_direct_envelope(space, envelope, now_ms, &mut out.step)?;
                out.settled[index] = true;
                continue;
            }
            match frame_meta(&frame.mls) {
                Ok(meta) if meta.group_id == group_id => pending.push(Pending {
                    index,
                    epoch: meta.epoch,
                    is_commit: meta.is_commit,
                }),
                // Unreadable or another group's: nothing to hold it for.
                _ => out.settled[index] = true,
            }
        }

        while let Some(current) = self.epoch(space) {
            // Anything older than our epoch can no longer be decrypted or applied.
            for p in pending.iter().filter(|p| p.epoch < current) {
                out.settled[p.index] = true;
            }
            pending.retain(|p| p.epoch >= current);

            // The application frames of this epoch first, in the order given
            // (each writer's own order, which is its ratchet order).
            let (now, later): (Vec<_>, Vec<_>) = pending
                .into_iter()
                .partition(|p| p.epoch == current && !p.is_commit);
            pending = later;
            for p in now {
                self.apply_depot_one(space, &frames[p.index].mls, now_ms, &mut out.step)?;
                out.settled[p.index] = true;
            }

            // Then this epoch's commit, once its competitors' window has closed.
            let mut commits: Vec<usize> = pending
                .iter()
                .filter(|p| p.epoch == current && p.is_commit)
                .map(|p| p.index)
                .collect();
            let Some(first) = commits.iter().map(|&i| frames[i].stored_ms).min() else {
                break;
            };
            if server_now_ms < first.saturating_add(DEPOT_COMMIT_WINDOW_MS) {
                break;
            }
            let window_end = first.saturating_add(DEPOT_COMMIT_WINDOW_MS);
            commits.retain(|&i| frames[i].stored_ms <= window_end);
            commits.sort_by_key(|&i| CommitId::of(&frames[i].mls));
            // The min-hash commit that MLS accepts wins (a refused one advances
            // nothing, and every member refuses it the same way).
            for &i in &commits {
                self.apply_depot_one(space, &frames[i].mls, now_ms, &mut out.step)?;
                if self.epoch(space) != Some(current) {
                    break;
                }
            }
            if self.epoch(space) != Some(current) {
                // The winner applied: every other commit of this epoch lost (or
                // came after the window and is stale).
                for p in pending.iter().filter(|p| p.epoch == current && p.is_commit) {
                    out.settled[p.index] = true;
                }
                pending.retain(|p| !(p.epoch == current && p.is_commit));
                continue;
            }
            // No candidate of the window applied (each was refused, as every
            // member refuses it). Only those are settled: a commit stored after
            // the window is still a candidate, with a window of its own, so a frame
            // that merely LOOKS like a commit (anyone with the folder and the seal
            // key can store one) cannot make us discard the real one after it.
            for &i in &commits {
                out.settled[i] = true;
            }
            pending.retain(|p| !commits.contains(&p.index));
        }
        self.emit_sync_if_changed(space, &mut out.step);
        Ok(out)
    }

    /// Apply one depot frame. A frame MLS refuses is skipped with a warning, never
    /// fatal: one bad file must not stall the whole depot.
    fn apply_depot_one(
        &mut self,
        space: &SpaceId,
        mls: &[u8],
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        match self.process_live(space, mls.to_vec(), FrameSource::Depot, now_ms, step) {
            Ok(()) => Ok(()),
            Err(EngineError::Crypto(e)) => {
                step.events.push(EngineEvent::Warning(format!(
                    "skipped a relay frame on space {space:?}: {e}"
                )));
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}
