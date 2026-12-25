//! The commit-conflict RESOLVER: drive two peers who committed concurrently to
//! CONVERGE on the same MLS group state.
//!
//! This is the orchestration half (the pure tie-break lives in [`crate::winner`]).
//! It applies the resolution algorithm via `harmony-crypto`'s in-memory
//! primitives and never touches raw OpenMLS types or iroh.
//!
//! # The algorithm
//! Only COMMITS conflict (add_member / remove_member / self_update each advance
//! the MLS epoch, and MLS requires one linear chain). Application messages do
//! not conflict and are not this layer's concern.
//!
//! For a contested epoch `E`, let `S` be the set of competing commits:
//! `{ our local pending commit, if any } ∪ { foreign competing commits observed }`.
//! The winner is the commit in `S` whose BLAKE3 hash (over its exact wire bytes)
//! is lexicographically smallest — see [`crate::winner`]. At finalization each
//! peer, independently and with no coordinator:
//! - winner is OUR pending commit -> merge it; ignore the foreign losers
//!   ([`Outcome::LocalWon`]).
//! - winner is a FOREIGN commit -> discard our pending commit; apply the winning
//!   foreign commit; ignore the other foreign losers ([`Outcome::LocalLost`]).
//! - we had no pending commit -> simply apply the winning foreign commit (if
//!   any) — no contest from our side ([`Outcome::NoConflict`]).
//!
//! Because every peer computes the winner over the SAME set `S` of byte-identical
//! commits, all peers advance to the same epoch `E+1` via the same commit.
//!
//! # Rollback vs. intent (read this before "fixing" a re-try)
//! The resolver rolls back the failed *commit*, NOT the user's *intent*. If B's
//! "remove spammer S" commit loses, the resolver discards that commit and applies
//! the winner — it does NOT re-issue the removal. Re-originating the intent
//! (B re-submitting "remove S" on the new epoch) is the CALLER's decision; the
//! resolver only signals [`Outcome::LocalLost`] so the caller can choose to
//! retry. The resolver never auto-retries.
//!
//! # Finalization timing is OUT of scope
//! The resolver does NOT decide WHEN it has seen all competitors (no timers, no
//! settle window — that is engine/transport policy, a later milestone).
//! [`resolve_epoch`] is an explicit call; the resolver decides only WHAT the
//! outcome is given the set at that moment.
//!
//! # Deferred boundary (documented, not handled)
//! A competing commit for epoch `E` that arrives AFTER this peer has already
//! finalized `E` (it is now at `E+1`) is treated as stale and dropped: feeding it
//! to [`resolve_epoch`] surfaces [`harmony_crypto::CryptoError::CommitConflict`]
//! (wrong-epoch), wrapped as [`RelayError::Crypto`], and changes nothing. This is
//! correct for a single concurrent conflict. The case where that late arrival had
//! a LOWER hash — and would have won had we waited — is the multi-commit /
//! partition-healing scenario this milestone explicitly does NOT solve.
//!
//! # Threat model
//! - Injection / forged frames are IGNORED here: MLS authentication rejects them
//!   inside `harmony-crypto` before they ever reach this layer.
//! - Suppression and malicious reordering by a relaying peer are OUT of the
//!   current threat model — a withholding peer only costs liveness (it cannot
//!   forge convergence on a different state), and is covered later, if ever.

use crate::winner::winner;
use harmony_crypto::{CryptoError, Incoming, SpaceGroup};
use thiserror::Error;

/// Opaque, TLS-serialized commit wire bytes (as produced by `harmony-crypto`).
/// The resolver treats these as opaque — it only hashes and replays them.
pub type CommitBytes = Vec<u8>;

/// The fate, from the LOCAL peer's perspective, of resolving a contested epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// We had a pending commit and it won the tie-break: it was merged, and the
    /// foreign competitors were discarded.
    LocalWon,
    /// We had a pending commit and a FOREIGN commit won: our pending commit was
    /// discarded (rolled back) and the winner applied. The caller MAY now
    /// re-originate its intent on the new epoch — the resolver does not.
    LocalLost,
    /// We had no pending commit of our own. The winning foreign commit (if any)
    /// was applied without contest.
    NoConflict,
}

/// Errors raised while resolving a contested epoch.
#[derive(Debug, Error)]
pub enum RelayError {
    /// A `harmony-crypto` primitive failed while applying or rolling back a
    /// commit. Notably wraps [`CryptoError::CommitConflict`] for the deferred
    /// "late commit after finalization" boundary (a stale, wrong-epoch commit).
    #[error("crypto primitive failed during epoch resolution")]
    Crypto(#[source] CryptoError),
    /// The winning frame was not a handshake commit we could apply (crypto
    /// returned an application message, or a conflict implying an unexpected
    /// lingering pending commit). Signals a caller/state inconsistency rather
    /// than a normal conflict — surfaced, never papered over.
    #[error("winning frame was not an applicable commit")]
    NotACommit,
}

impl From<CryptoError> for RelayError {
    fn from(e: CryptoError) -> Self {
        RelayError::Crypto(e)
    }
}

/// Resolve a contested MLS epoch on `group` and converge it onto the winning
/// commit.
///
/// - `local_pending`: the wire bytes of OUR staged-but-unmerged commit for this
///   epoch, if we have one in flight. When `Some`, `group` must currently hold
///   that pending commit (`group.has_pending_commit()` is `true`) — i.e. the
///   caller produced it via `self_update` / `add_member` / `remove_member` and
///   has not yet merged it.
/// - `foreign`: the wire bytes of every competing foreign commit observed for
///   the same epoch.
///
/// Applies the algorithm documented at the module level and returns the
/// [`Outcome`] from the local peer's perspective. See the module docs for the
/// rollback-vs-intent distinction and the deferred late-arrival boundary.
pub fn resolve_epoch(
    group: &mut SpaceGroup,
    local_pending: Option<CommitBytes>,
    foreign: &[CommitBytes],
) -> Result<Outcome, RelayError> {
    match local_pending {
        // We have a commit in flight: it contends with the foreign commits.
        Some(local) => {
            // Build the contested set S, with OUR commit pinned at index 0.
            let mut contested: Vec<&[u8]> = Vec::with_capacity(1 + foreign.len());
            contested.push(local.as_slice());
            for competitor in foreign {
                contested.push(competitor);
            }

            // `contested` always holds at least our commit, so `winner` is
            // `Some`; default to our commit (index 0) for total safety.
            let win = winner(&contested).unwrap_or(0);
            if win == 0 {
                // Our pending commit won: apply it; ignore the foreign losers
                // (their committers will discard them and adopt ours).
                group.merge_pending()?;
                Ok(Outcome::LocalWon)
            } else {
                // A foreign commit won. Roll back OUR commit (not our intent),
                // then apply the winner. The other foreign losers are ignored.
                let winning = contested[win].to_vec();
                group.discard_pending_commit()?;
                apply_winning_commit(group, &winning)?;
                Ok(Outcome::LocalLost)
            }
        }
        // No commit of our own: just apply the winning foreign commit, if any.
        None => {
            // `None` means there was nothing to resolve (empty foreign set).
            if let Some(index) = winner(foreign) {
                apply_winning_commit(group, &foreign[index])?;
            }
            Ok(Outcome::NoConflict)
        }
    }
}

/// Converge `group` onto a commit an outside SEQUENCER already chose for this
/// epoch (the space's relay folder, docs/sync-model.md D2): our own pending
/// commit, if any, LOST whatever its hash, because every member that reads the
/// folder adopts the same winner. Rolls back our commit (not our intent) and
/// applies the winner.
pub fn adopt_sequenced(group: &mut SpaceGroup, winning: &[u8]) -> Result<Outcome, RelayError> {
    let had_pending = group.has_pending_commit();
    if had_pending {
        group.discard_pending_commit()?;
    }
    apply_winning_commit(group, winning)?;
    Ok(if had_pending {
        Outcome::LocalLost
    } else {
        Outcome::NoConflict
    })
}

/// Apply a commit we have decided is the winner. The group must have no pending
/// commit of its own at this point, so `process_incoming` cleanly merges it.
fn apply_winning_commit(group: &mut SpaceGroup, commit: &[u8]) -> Result<(), RelayError> {
    match group.process_incoming(commit)? {
        Incoming::MembershipChanged { .. } => Ok(()),
        // The winner was supposed to be a commit. An application payload, or a
        // conflict (which would mean a pending commit still lingers), is a
        // caller/state inconsistency — surface it, do not guess.
        Incoming::Application { .. } | Incoming::Conflict { .. } => Err(RelayError::NotACommit),
    }
}
