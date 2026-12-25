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
//! - **Two — store-and-forward ([`store_forward`], [`wire`]).** Every online peer
//!   BUFFERS a space's ordered encrypted + handshake stream so an offline peer
//!   can PULL "everything I have not applied" on return and replay it in the
//!   one order that decrypts. Implemented: the [`Relay`] buffer, per-(space,
//!   responder instance) catch-up cursors (persisted via `harmony-store`),
//!   byte-bounded windowed batches, the [`RelayMsg`] wire
//!   vocabulary + framing, and explicit (timer-free) GC. The iroh wiring and the
//!   *when-to-prune* / finalization timing policy are engine glue, still later.
//!
//! # Boundaries (see CLAUDE.md)
//! Non-test code in this crate depends on NEITHER iroh NOR raw OpenMLS types. It
//! drives `harmony-crypto`'s opaque-bytes primitives, `harmony-core-types`, and
//! `harmony-store`'s offline persistence only; commits and buffered frames cross
//! the boundary as opaque `Vec<u8>`. The [`wire`] framing defines how a relay
//! control message rides the SAME opaque transport as a live space frame, but
//! references no iroh type — the engine wires it to `harmony-transport`.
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

mod resolver;
mod store_forward;
mod winner;
mod wire;

pub use resolver::{adopt_sequenced, resolve_epoch, CommitBytes, Outcome, RelayError};
pub use store_forward::{
    AppliedBatch, FrameKind, FrameTag, OpRef, Relay, StoreForwardError,
    DEFAULT_MAX_BUFFERED_BYTES_PER_SPACE, DEFAULT_TTL_MS, DIRECT_TTL_MS,
    MAX_BUFFERED_DIRECT_BYTES_PER_SPACE, MAX_CATCH_UP_BATCH_FRAMES, MAX_CATCH_UP_CURSORS,
};
pub use winner::{winner, CommitId};
pub use wire::{
    decode_frame, frame_direct, frame_live, frame_relay, frame_signal, BufferedFrame,
    CatchUpCursor, InboundFrame, RelayInstance, RelayMsg, WireError, TAG_DIRECT, TAG_LIVE,
    TAG_RELAY, TAG_SIGNAL,
};
