//! Store-and-forward — MILESTONE TWO. Every online peer is a *partial Delivery
//! Service*: it BUFFERS the channel's frames so a peer that was offline can catch
//! up on rejoin.
//!
//! Live frames still PUSH to online peers (that is `harmony-transport`); this
//! adds the PULL catch-up path. A returning peer asks for "everything after my
//! high-water mark" ([`Relay::make_catch_up_request`]); buffering peers reply
//! with the missing frames ([`Relay::handle_request`]); the returning peer
//! replays them in order ([`Relay::apply_batch`]).
//!
//! # The one ordering invariant
//! An application frame is encrypted to a SPECIFIC epoch. Replaying it before the
//! commit that advanced the group into that epoch leaves the catching-up peer
//! unable to decrypt it. So ALL frame types — commits AND application frames —
//! share ONE per-channel sequence, captured in the buffering peer's local receive
//! order at [`Relay::observe`] time, and are replayed in that exact sequence.
//! Never separate or reorder them.
//!
//! # Per-(peer, channel) marks, never global
//! A peer rejoins one channel at a time and tracks progress independently per
//! channel: the high-water mark is keyed by channel. A single global cursor would
//! be a bug (catching up on one channel would skip another's backlog). Marks are
//! persisted via [`RelayMarkStore`] so they survive restart (a restarted peer
//! does not re-request a whole channel's history).
//!
//! # Buffers are memory-only; only marks persist (a deliberate choice)
//! The per-channel frame buffers live in memory; only the tiny per-channel marks
//! are persisted. Store-and-forward is best-effort and redundant across every
//! online peer, so a restarted peer simply re-buffers live traffic going forward
//! and serves less history — any other still-online peer covers the gap.
//! Persisting opaque buffers durably on every [`Relay::observe`] would add heavy
//! per-frame write amplification on top of the message log and group-state
//! snapshots for no correctness gain. The marks, by contrast, MUST survive
//! restart, so those alone are persisted.
//!
//! # Garbage collection: implicit-ack + TTL backstop, caller-driven
//! [`Relay::prune`] drops a buffered frame when EITHER:
//! - **Implicit ack** — every KNOWN member has originated a frame at a `seq`
//!   past it. Originating a frame proves a member had the channel up to its own
//!   known point, so it advances that member's acked mark. A "known member" is
//!   any identity the relay has seen originate on the channel; a member with no
//!   origination holds the threshold at 0.
//! - **TTL backstop** — the frame is older than [`Relay::ttl_ms`] (default
//!   [`DEFAULT_TTL_MS`], 3 days). This reaps frames a silent lurker (who never
//!   originates, so never acks) would otherwise pin forever.
//!
//! GC is an EXPLICIT [`Relay::prune`] call — there are NO background timers or
//! tasks in this crate. WHEN to prune is the caller's (engine's) policy.
//!
//! # Threat model (consistent with CLAUDE.md)
//! The buffer stores OPAQUE bytes and never decrypts. Forged/injected frames are
//! ignored — MLS authentication rejects them downstream in `harmony-crypto`.
//! Suppression / malicious reordering by a buffering peer is OUT of scope (a
//! withholding peer costs only liveness). We do NOT authenticate buffered content
//! here.

use std::collections::HashMap;

use harmony_core_types::{ChannelId, IdentityId};
use harmony_store::{RelayMarkStore, StoreError};
use thiserror::Error;

use crate::wire::{BufferedFrame, RelayMsg};

/// Milliseconds in one day.
const MS_PER_DAY: u64 = 24 * 60 * 60 * 1000;
/// Default TTL backstop for buffered frames: 3 days (per-client-settable via
/// [`Relay::set_ttl_ms`]).
pub const DEFAULT_TTL_MS: u64 = 3 * MS_PER_DAY;

/// Errors from the store-and-forward layer.
///
/// Distinct from the resolver's `RelayError` (milestone one) — these only cover
/// the catch-up path.
#[derive(Debug, Error)]
pub enum StoreForwardError {
    /// [`Relay::handle_request`] was handed something other than a
    /// [`RelayMsg::CatchUpRequest`].
    #[error("expected a CatchUpRequest")]
    NotARequest,
    /// [`Relay::apply_batch`] was handed something other than a
    /// [`RelayMsg::CatchUpBatch`].
    #[error("expected a CatchUpBatch")]
    NotABatch,
    /// Persisting or loading catch-up marks via [`RelayMarkStore`] failed.
    #[error("relay mark persistence failed")]
    Store(#[from] StoreError),
}

/// One buffered frame: opaque bytes, its per-channel seq, and when we buffered it
/// (for the TTL backstop).
struct Entry {
    seq: u64,
    buffered_at_ms: u64,
    bytes: Vec<u8>,
}

/// A channel's ordered buffer plus its seq counter. `entries` is append-only in
/// observe order, so it is naturally sorted ascending by `seq`.
#[derive(Default)]
struct ChannelBuffer {
    next_seq: u64,
    entries: Vec<Entry>,
}

/// A node's store-and-forward state: per-channel buffers, per-(member, channel)
/// implicit-ack marks, this node's per-channel catch-up cursor, and the relay
/// opt-out / TTL settings.
///
/// All methods are synchronous and network-free; the only outside contact is the
/// injected [`RelayMarkStore`] in [`Relay::load_marks`] / [`Relay::persist_marks`],
/// which is itself offline.
pub struct Relay {
    /// BUFFER-BY-DEFAULT opt-out. When `false`, this peer does not buffer/serve
    /// replays for others (it still tracks its OWN catch-up cursor and applies
    /// batches): [`Relay::handle_request`] returns an empty batch and
    /// [`Relay::observe`] buffers nothing.
    enabled: bool,
    /// TTL backstop in milliseconds (see [`Relay::prune`]).
    ttl_ms: u64,
    /// Per-channel ordered frame buffers (memory-only).
    channels: HashMap<ChannelId, ChannelBuffer>,
    /// Per channel, the highest seq each known member has originated (their
    /// implicit-ack mark). Inner-map keys are the channel's known members.
    acked: HashMap<ChannelId, HashMap<IdentityId, u64>>,
    /// This node's per-channel catch-up cursor (high-water mark). Cached in
    /// memory; flushed to / warmed from a [`RelayMarkStore`].
    local_mark: HashMap<ChannelId, u64>,
}

impl Default for Relay {
    fn default() -> Self {
        Self::new()
    }
}

impl Relay {
    /// A relay with the defaults: buffering ENABLED, TTL [`DEFAULT_TTL_MS`].
    pub fn new() -> Self {
        Self::with_config(true, DEFAULT_TTL_MS)
    }

    /// A relay with an explicit opt-out flag and TTL.
    pub fn with_config(enabled: bool, ttl_ms: u64) -> Self {
        Self {
            enabled,
            ttl_ms,
            channels: HashMap::new(),
            acked: HashMap::new(),
            local_mark: HashMap::new(),
        }
    }

    /// Whether this peer buffers/serves replays for others.
    pub fn relay_enabled(&self) -> bool {
        self.enabled
    }

    /// Opt in/out of buffering & serving replays for others.
    pub fn set_relay_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// The TTL backstop in milliseconds.
    pub fn ttl_ms(&self) -> u64 {
        self.ttl_ms
    }

    /// Set the per-client TTL backstop in milliseconds.
    pub fn set_ttl_ms(&mut self, ttl_ms: u64) {
        self.ttl_ms = ttl_ms;
    }

    /// Buffer a live frame, assign it the channel's next seq, and advance the
    /// originating member's implicit-ack mark. Returns the assigned seq.
    ///
    /// `now_ms` is the buffer timestamp (wall-clock ms), used only by the TTL
    /// backstop in [`Relay::prune`]; it is caller-supplied so this layer stays
    /// deterministic with no ambient clock. `origin` is the member that
    /// originated the frame (a forged origin only costs the forger a bit of GC
    /// liveness; the bytes are never trusted here).
    ///
    /// When `relay_enabled == false` the frame is NOT buffered, but the seq
    /// counter still advances and the origin still acks — so opting out costs only
    /// the willingness to SERVE history, not local bookkeeping.
    pub fn observe(
        &mut self,
        channel: &ChannelId,
        origin: &IdentityId,
        now_ms: u64,
        bytes: Vec<u8>,
    ) -> u64 {
        let buf = self.channels.entry(channel.clone()).or_default();
        buf.next_seq += 1;
        let seq = buf.next_seq;
        if self.enabled {
            buf.entries.push(Entry {
                seq,
                buffered_at_ms: now_ms,
                bytes,
            });
        }
        // Implicit ack: this member proved it had the channel up to its own known
        // point, so advance its acked mark. seq is monotonic, so this only grows.
        let mark = self
            .acked
            .entry(channel.clone())
            .or_default()
            .entry(origin.clone())
            .or_insert(0);
        *mark = (*mark).max(seq);
        seq
    }

    /// Build a catch-up request for `channel` from this node's persisted/cached
    /// high-water mark: "send me everything after `since`."
    pub fn make_catch_up_request(&self, channel: &ChannelId) -> RelayMsg {
        RelayMsg::CatchUpRequest {
            channel: channel.clone(),
            since: self.local_mark.get(channel).copied().unwrap_or(0),
        }
    }

    /// Answer a [`RelayMsg::CatchUpRequest`] with a [`RelayMsg::CatchUpBatch`] of
    /// every buffered frame with `seq > since`, in seq order.
    ///
    /// Returns an EMPTY batch (not an error) when `relay_enabled == false`: an
    /// opted-out peer is reachable but serves no history. Errors only if handed a
    /// message that is not a request.
    pub fn handle_request(&self, req: &RelayMsg) -> Result<RelayMsg, StoreForwardError> {
        let (channel, since) = match req {
            RelayMsg::CatchUpRequest { channel, since } => (channel, *since),
            RelayMsg::CatchUpBatch { .. } => return Err(StoreForwardError::NotARequest),
        };
        let frames = if self.enabled {
            self.channels
                .get(channel)
                .map(|buf| {
                    buf.entries
                        .iter()
                        .filter(|e| e.seq > since)
                        .map(|e| BufferedFrame {
                            seq: e.seq,
                            bytes: e.bytes.clone(),
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(RelayMsg::CatchUpBatch {
            channel: channel.clone(),
            frames,
        })
    }

    /// Apply a [`RelayMsg::CatchUpBatch`]: return the missing frames' opaque bytes
    /// IN SEQ ORDER for the caller to feed into `harmony-crypto`, and advance this
    /// node's high-water mark.
    ///
    /// Frames at or below the current mark are skipped (idempotent re-apply), but
    /// the mark still advances to the highest seq seen. Persist the new mark with
    /// [`Relay::persist_marks`] when convenient; losing that flush only re-fetches
    /// already-applied frames later, which is harmless.
    pub fn apply_batch(&mut self, batch: RelayMsg) -> Result<Vec<Vec<u8>>, StoreForwardError> {
        let (channel, mut frames) = match batch {
            RelayMsg::CatchUpBatch { channel, frames } => (channel, frames),
            RelayMsg::CatchUpRequest { .. } => return Err(StoreForwardError::NotABatch),
        };
        // The buffering peer already sends in order, but never trust ordering off
        // the wire: replay order is the invariant this whole layer protects.
        frames.sort_by_key(|f| f.seq);

        let start = self.local_mark.get(&channel).copied().unwrap_or(0);
        let mut mark = start;
        let mut out = Vec::with_capacity(frames.len());
        for f in frames {
            if f.seq > start {
                out.push(f.bytes);
            }
            mark = mark.max(f.seq);
        }
        self.local_mark.insert(channel, mark);
        Ok(out)
    }

    /// Garbage-collect buffered frames: drop any frame that EITHER every known
    /// member has acked past (implicit ack) OR is older than the TTL. Returns the
    /// number of frames dropped across all channels.
    ///
    /// `now_ms` is the current wall-clock time (ms); a frame's age is
    /// `now_ms - buffered_at_ms`, saturating so backwards clock skew never reaps
    /// a fresh frame. This is the ONLY GC entry point — no background timers.
    pub fn prune(&mut self, now_ms: u64) -> usize {
        let ttl_ms = self.ttl_ms;
        let acked = &self.acked;
        let mut dropped = 0;
        for (channel, buf) in self.channels.iter_mut() {
            // The implicit-ack threshold is the LOWEST acked mark across known
            // members: a frame is safe to drop only once EVERY known member has
            // originated past it. No known members -> threshold 0 (drop nothing
            // by the ack rule; the TTL is the only reaper).
            let ack_threshold = acked
                .get(channel)
                .and_then(|members| members.values().min().copied())
                .unwrap_or(0);
            let before = buf.entries.len();
            buf.entries.retain(|e| {
                let acked_by_all = e.seq <= ack_threshold;
                let expired = now_ms.saturating_sub(e.buffered_at_ms) > ttl_ms;
                !(acked_by_all || expired)
            });
            dropped += before - buf.entries.len();
        }
        dropped
    }

    /// Warm this node's in-memory catch-up cursors from a [`RelayMarkStore`] at
    /// startup. Merges (takes the max) so it is safe to call over existing state.
    pub fn load_marks(&mut self, store: &impl RelayMarkStore) -> Result<(), StoreForwardError> {
        for (channel, mark) in store.list_marks()? {
            let slot = self.local_mark.entry(channel).or_insert(0);
            *slot = (*slot).max(mark);
        }
        Ok(())
    }

    /// Flush this node's catch-up cursors to a [`RelayMarkStore`] so they survive
    /// restart. The caller chooses cadence (e.g. after applying a batch); GC and
    /// persistence are both explicit, caller-driven calls in this crate.
    pub fn persist_marks(&self, store: &mut impl RelayMarkStore) -> Result<(), StoreForwardError> {
        for (channel, mark) in &self.local_mark {
            store.save_mark(channel, *mark)?;
        }
        Ok(())
    }
}
