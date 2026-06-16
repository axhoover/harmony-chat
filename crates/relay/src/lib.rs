//! `harmony-relay`: convergence and store-and-forward for a serverless,
//! coordinator-free MLS group.
//!
//! MLS requires every member to apply Commits in the SAME linear order, but
//! harmony has no central Delivery Service to impose one. Two members who commit
//! in the same epoch (add_member / remove_member / self_update) therefore
//! collide. `harmony-crypto` DETECTS such a collision and keeps state intact;
//! THIS crate RESOLVES it, driving both peers to converge on the same epoch.
//!
//! # Milestones
//! - **One — the commit-conflict resolver ([`resolver`], [`winner`]).** Pure,
//!   in-memory convergence: a coordinator-free BLAKE3 tie-break over commit wire
//!   bytes that every peer computes identically. This is implemented.
//! - **Two — store-and-forward ([`outbox`]).** Buffer the ordered encrypted +
//!   handshake stream for offline peers and replay it in causal order on return.
//!   Skeleton only; the iroh wiring, GC, timers, and finalization *timing* policy
//!   live here later.
//!
//! # Boundaries (see CLAUDE.md)
//! Non-test code in this crate depends on NEITHER iroh NOR raw OpenMLS types. It
//! drives `harmony-crypto`'s opaque-bytes primitives and `harmony-core-types`
//! only; commits cross the boundary as opaque, TLS-serialized `Vec<u8>`.
//!
//! # Threat model
//! - Injection / forged frames are IGNORED: MLS authentication rejects them
//!   inside `harmony-crypto` before they reach this layer.
//! - Suppression and malicious reordering by a relaying peer are OUT of the
//!   current threat model — a withholding peer only costs liveness (it cannot
//!   force convergence on a divergent state); covered later, if ever.
//!
//! # Deferred boundary
//! A competing commit for epoch `E` that arrives AFTER a peer has finalized `E`
//! (it is already on `E+1`) is dropped as stale (wrong-epoch). This is correct
//! for a single concurrent conflict. The case where that late arrival had a lower
//! hash — the multi-commit / partition-healing scenario — is explicitly NOT
//! solved in this milestone. See [`resolver`] for details.

mod outbox;
mod resolver;
mod winner;

pub use outbox::{Outbox, PendingFrame};
pub use resolver::{resolve_epoch, CommitBytes, Outcome, RelayError};
pub use winner::{winner, CommitId};
