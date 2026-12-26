//! Store-and-forward — MILESTONE TWO. Every online peer is a *partial Delivery
//! Service*: it BUFFERS the space's frames so a peer that was offline can catch
//! up on rejoin.
//!
//! Live frames still PUSH to online peers (that is `harmony-transport`); this
//! adds the PULL catch-up path. A returning peer asks for "everything I have not
//! applied" ([`Relay::make_catch_up_request`]); buffering peers reply with the
//! missing frames ([`Relay::handle_request`]); the returning peer replays them in
//! order ([`Relay::apply_batch`]).
//!
//! # The one ordering invariant
//! An application frame is encrypted to a SPECIFIC epoch. Replaying it before the
//! commit that advanced the group into that epoch leaves the catching-up peer
//! unable to decrypt it. So ALL frame types — commits AND application frames —
//! share ONE per-space sequence, captured in the buffering peer's local receive
//! order at [`Relay::observe`] time, and are replayed in that exact sequence.
//! Never separate or reorder them.
//!
//! # Cursors are per (space, responder instance), never global
//! A buffering peer numbers a space's frames with ITS OWN counter, in ITS OWN
//! receive order, and the counter restarts whenever that peer restarts (buffers
//! are memory-only). So a sequence number means nothing outside the run that
//! assigned it. Each run is a [`RelayInstance`] (16 random bytes the host mints
//! at construction), and a requester keeps one cursor per `(space, instance)`
//! — at most [`MAX_CATCH_UP_CURSORS`] per space, least recently used evicted.
//! A single per-space high-water mark compared one peer's numbers against
//! another's: after catching up from A (at 5 000) a peer asked a restarted C
//! (at 300) for "after 5 000" and silently skipped C's frames (trust-model F1).
//!
//! Losing a cursor (eviction, a fresh instance) only re-fetches frames already
//! applied, which is harmless: replay is idempotent (a replayed frame fails to
//! decrypt or is a stale commit, and is skipped). Skipping a frame is the one
//! outcome this layer must never produce, so every rule below errs toward
//! re-fetching:
//! - A batch carries the cursor it was served from (`after`). One whose `after`
//!   is above our own cursor for that instance would leave a gap, so it is
//!   ignored (on gossip it may answer another member's request).
//! - A batch carries its instance's `head` (highest seq assigned). Our cursor
//!   above `head` is impossible for that instance (forged), so it resets to 0
//!   rather than staying stuck above every future frame.
//!
//! Cursors are persisted via [`RelayMarkStore`] so they survive restart (a
//! restarted peer does not re-request history it already applied).
//!
//! # Batches are byte-bounded; a far-behind peer pulls window by window
//! A served batch must fit the carrier it rides (gossip caps a message at
//! ~4 KiB; the direct space at 1 MiB), so [`Relay::handle_request`] takes a
//! byte budget and serves the OLDEST window that fits, setting `more` when frames
//! remain. [`Relay::apply_batch`] reports that the requester should ask again
//! (only when the batch advanced its cursor, so a stale duplicate cannot loop).
//! DEFERRED.md #103.
//!
//! # Application frames are memory-only; commits and cursors persist
//! The per-space frame buffers live in memory, and the tiny cursor sets are
//! persisted. COMMIT frames are the exception (DEFERRED.md #119): the engine
//! also writes each one it buffers to the store and [`Relay::load_commits`]
//! re-buffers them at startup, because a member who misses a commit can decrypt
//! nothing after it, and an admin change made while every other member was
//! offline would otherwise die with its author's restart. Commits are rare and
//! small next to the message traffic.
//!
//! Application frames are best-effort and redundant across every online peer, so
//! a restarted peer simply re-buffers live traffic going forward and serves less
//! history; any other still-online peer covers the gap. Persisting every one on
//! [`Relay::observe`] would add heavy per-frame write amplification on top of the
//! message log and group-state snapshots. The cursors MUST survive restart.
//! Because a restart starts a NEW
//! [`RelayInstance`], nobody's cursor for the old run is ever compared against
//! the new run's numbering.
//!
//! # Garbage collection: explicit acknowledgements + TTL backstop, caller-driven
//! [`Relay::prune`] drops a buffered frame when EITHER every device that needs
//! it HOLDS it, OR the TTL fires. Whether every device holds a frame is the
//! caller's judgement (the `held` predicate), made from each roster device's
//! EXPLICIT acknowledgement: the engine's ack beat names, per originating
//! device, the op sequence numbers the acknowledging device holds, and the
//! epoch it has reached (docs/sync-model.md, D4/R2). The relay only tags each
//! frame at [`Relay::observe`] with what that judgement needs ([`FrameTag`]: its
//! kind, the epoch it was sent in, and for a numbered op its originating device
//! and sequence number); it never parses MLS and keeps no acknowledgement state.
//!
//! Acks used to be IMPLICIT: a device's own send advanced its mark past every
//! frame buffered before it. That lost frames twice over. When marks were per
//! account, a laptop's reply acknowledged a frame for its offline sibling phone
//! (F2); and even per device, a device that posts while its catch-up is still
//! running has not thereby received what was buffered before its post (F2b,
//! found by the TLA+ `Delivery` model). An explicit ack says only what the device
//! holds.
//!
//! - **TTL backstop** — any frame older than [`Relay::ttl_ms`] (default
//!   [`DEFAULT_TTL_MS`], 3 days) is reaped regardless of acks, so a device that
//!   never acknowledges (an older build, a vanished device) costs memory only up
//!   to the TTL and the byte cap. A member offline past the TTL is the deferred
//!   remove/re-add case, NOT handled here; the op's author repairs a frame it
//!   knows a device lacks by sending the op again (the engine's resend).
//! - **Direct envelopes** are anonymous to their carriers: only their own TTL
//!   ([`DIRECT_TTL_MS`]) and byte budget reap them.
//!
//! GC is an EXPLICIT [`Relay::prune`] call — there are NO background timers or
//! tasks in this crate. WHEN to prune (and the judgement) is the caller's
//! (engine's) policy.
//!
//! # Threat model (consistent with CLAUDE.md)
//! The buffer stores OPAQUE bytes and never decrypts. Forged/injected frames are
//! ignored — MLS authentication rejects them downstream in `harmony-crypto`.
//! Suppression / malicious reordering by a buffering peer is OUT of scope (a
//! withholding peer costs only liveness). We do NOT authenticate buffered content
//! here. Batches themselves are unauthenticated too, so the CURSOR is the asset
//! to protect: a forged batch can only move the cursor of the instance it names,
//! an impossible cursor self-heals (`head`), and the host decides which batches
//! reach [`Relay::apply_batch`] (the runner applies a direct-space batch only
//! from a peer it asked; the gossip overlay is members-only, DEFERRED.md #105).

use std::collections::{HashMap, VecDeque};

use harmony_core_types::{DeviceId, SpaceId};
use harmony_store::{RelayMark, RelayMarkStore, StoreError};
use thiserror::Error;

use crate::wire::{frame_relay, BufferedFrame, CatchUpCursor, RelayInstance, RelayMsg, WireError};

/// Milliseconds in one day.
const MS_PER_DAY: u64 = 24 * 60 * 60 * 1000;
/// Default TTL backstop for buffered frames: 3 days (per-client-settable via
/// [`Relay::set_ttl_ms`]).
pub const DEFAULT_TTL_MS: u64 = 3 * MS_PER_DAY;

/// Default per-space store-and-forward buffer cap: 64 MiB (per-client-settable
/// via [`Relay::set_max_buffered_bytes`]). A generous memory backstop ABOVE the
/// TTL — normal traffic never reaches it. When a space's buffered bytes exceed
/// it, [`Relay::observe`] evicts OLDEST-first, preferring best-effort application
/// frames over commits (see [`Relay::observe`]). A peer offline beyond the cap's
/// reach re-syncs the same way it would past TTL expiry: a fresh join once it has
/// fallen too far behind.
pub const DEFAULT_MAX_BUFFERED_BYTES_PER_SPACE: usize = 64 * 1024 * 1024;

/// How long a DIRECT-message envelope stays in a space's buffer: 14 days. It has
/// no originator to ack it (envelopes are anonymous to their carriers), so only
/// this TTL and [`MAX_BUFFERED_DIRECT_BYTES_PER_SPACE`] reap it.
pub const DIRECT_TTL_MS: u64 = 14 * MS_PER_DAY;

/// The per-space byte budget of the DIRECT lane, apart from the space's own
/// frames so envelopes never push out the space's history (nor the reverse):
/// 8 MiB, oldest envelope evicted first.
pub const MAX_BUFFERED_DIRECT_BYTES_PER_SPACE: usize = 8 * 1024 * 1024;

/// Hard cap on the number of frames in a single catch-up batch, applied on BOTH
/// the serve side ([`Relay::handle_request`] never emits more than this) and the
/// apply side ([`Relay::apply_batch`] rejects a larger batch). Catch-up batches
/// are a space's missed history; a few thousand frames is generous. A far-behind
/// peer catches up incrementally over repeated requests rather than in one
/// oversized message — bounding both the served allocation and the attacker-
/// controlled work an inbound batch can force.
pub const MAX_CATCH_UP_BATCH_FRAMES: usize = 8192;

/// Most catch-up cursors kept (and sent) per space: one per responder run this
/// node caught up from recently. Each peer restart mints a new
/// [`RelayInstance`], so the set would otherwise grow without bound; the least
/// recently used cursor is evicted, which only costs a re-fetch of frames already
/// applied from that run. A request carrying more is rejected
/// ([`StoreForwardError::TooManyCursors`]), which also bounds a request's size
/// (16 x ~26 bytes) well under the gossip frame cap.
pub const MAX_CATCH_UP_CURSORS: usize = 16;

/// Errors from the store-and-forward layer.
///
/// Distinct from the resolver's `RelayError` — these only cover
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
    /// [`Relay::apply_batch`] was handed a batch with more than
    /// [`MAX_CATCH_UP_BATCH_FRAMES`] frames — a malicious/oversized batch. Rejected
    /// (never truncated, which would skip real history and corrupt the seq mark)
    /// before any allocation; nothing is applied and no cursor moves.
    #[error("catch-up batch too large: {frames} frames exceeds the cap of {max}")]
    BatchTooLarge {
        /// The oversized batch's frame count.
        frames: usize,
        /// The enforced cap ([`MAX_CATCH_UP_BATCH_FRAMES`]).
        max: usize,
    },
    /// [`Relay::handle_request`] was handed a request with more than
    /// [`MAX_CATCH_UP_CURSORS`] cursors. Nothing is served.
    #[error("catch-up request carries {cursors} cursors; the cap is {max}")]
    TooManyCursors {
        /// The request's cursor count.
        cursors: usize,
        /// The enforced cap ([`MAX_CATCH_UP_CURSORS`]).
        max: usize,
    },
    /// [`Relay::apply_batch`] was handed a batch whose frames are not strictly
    /// ascending within `(after, head]`. An honest responder never sends one;
    /// nothing is applied and no cursor moves.
    #[error("malformed catch-up batch: frames are not strictly ascending within (after, head]")]
    MalformedBatch,
    /// Encoding a served batch (to measure it against the byte budget) failed.
    #[error("catch-up batch encoding failed")]
    Wire(#[from] WireError),
    /// Persisting or loading catch-up cursors via [`RelayMarkStore`] failed.
    #[error("relay cursor persistence failed")]
    Store(#[from] StoreError),
}

/// Whether a buffered frame is an epoch-advancing handshake COMMIT or an ordinary
/// application frame. The relay never parses MLS — the engine, which already
/// classified the frame while processing it, tags it at [`Relay::observe`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    /// An epoch-advancing handshake commit. Retained until every device that
    /// needs it holds it (so a member that missed it can still pull it), with
    /// the TTL as the only backstop for a vanished member; durable (#119).
    Commit,
    /// An ordinary application frame. Retained like a commit, but evicted first
    /// under the byte cap and never persisted.
    App,
    /// A direct-message envelope carried through the space
    /// ([`Relay::observe_direct`]): no ack, its own TTL and byte budget.
    Direct,
}

/// One op's identity across every holder: the DEVICE that originated it and
/// that device's own sequence number for it in the space (docs/sync-model.md,
/// D4). Unlike a buffer seq, which only means something within the run that
/// assigned it, this names the same op at every holder and on every carrier, so
/// a device can acknowledge an op it got live, by catch-up or from the relay
/// folder alike.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OpRef {
    /// The originating device.
    pub device: DeviceId,
    /// That device's sequence number for the op in this space (from 1).
    pub seq: u64,
}

/// What [`Relay::prune`]'s caller needs to judge whether every device holds a
/// buffered frame: its kind, the epoch it was sent in (`None` when the engine
/// could not tell), and, for a numbered op, which op it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameTag {
    /// Commit or application frame.
    pub kind: FrameKind,
    /// The epoch the frame was sent in: a commit's is the epoch it closes.
    pub epoch: Option<u64>,
    /// The op an application frame carries, when it is a numbered op.
    pub op: Option<OpRef>,
}

impl FrameTag {
    /// A commit sent in (closing) `epoch`.
    pub fn commit(epoch: Option<u64>) -> Self {
        Self {
            kind: FrameKind::Commit,
            epoch,
            op: None,
        }
    }

    /// An application frame sent in `epoch`, carrying `op` when numbered.
    pub fn app(epoch: u64, op: Option<OpRef>) -> Self {
        Self {
            kind: FrameKind::App,
            epoch: Some(epoch),
            op,
        }
    }

    fn direct() -> Self {
        Self {
            kind: FrameKind::Direct,
            epoch: None,
            op: None,
        }
    }
}

/// One buffered frame: opaque bytes, its per-space seq, its tag (for the
/// retention judgement), and when we buffered it (for the TTL backstop).
struct Entry {
    seq: u64,
    buffered_at_ms: u64,
    tag: FrameTag,
    bytes: Vec<u8>,
}

impl Entry {
    fn kind(&self) -> FrameKind {
        self.tag.kind
    }
}

/// A space's ordered buffer plus its seq counter. `entries` is append-only in
/// observe order, so it is naturally sorted ascending by `seq`. `buffered_bytes`
/// is the running sum of `entries`' frame byte lengths — maintained on push and
/// eviction so the per-space memory cap (see [`Relay::observe`]) can be enforced
/// without re-summing every frame.
#[derive(Default)]
struct SpaceBuffer {
    next_seq: u64,
    /// Bytes of the space's own frames (commits and application frames).
    buffered_bytes: usize,
    /// Bytes of the direct lane's envelopes.
    direct_bytes: usize,
    /// A deque so evicting at the front (the common case at the byte cap) is
    /// O(1), not a shift of every buffered frame.
    entries: VecDeque<Entry>,
}

/// Evict OLDEST-first from `buf` until its buffered bytes are within `cap`. The
/// buffer is a generous memory backstop above the TTL, so to MINIMIZE catch-up
/// damage when it does trip, evict the oldest best-effort application frame first;
/// only evict the oldest commit when no application frame remains AND we are still
/// over cap (a pathological case). `entries` stays seq-ordered (oldest at the
/// front) and `buffered_bytes` stays exact; `next_seq` / ack marks are untouched —
/// only the buffer and its byte counter shrink.
fn evict_over_cap(buf: &mut SpaceBuffer, cap: usize) {
    while buf.buffered_bytes > cap && !buf.entries.is_empty() {
        // The oldest App frame (lowest index, since entries are seq-ascending);
        // failing that, the oldest commit. Direct envelopes have their own budget.
        let idx = buf
            .entries
            .iter()
            .position(|e| e.kind() == FrameKind::App)
            .or_else(|| {
                buf.entries
                    .iter()
                    .position(|e| e.kind() == FrameKind::Commit)
            });
        let Some(idx) = idx else {
            break;
        };
        let Some(removed) = buf.entries.remove(idx) else {
            break;
        };
        buf.buffered_bytes = buf.buffered_bytes.saturating_sub(removed.bytes.len());
    }
}

/// Evict the OLDEST direct envelopes from `buf` until the direct lane is within
/// `cap`.
fn evict_direct_over_cap(buf: &mut SpaceBuffer, cap: usize) {
    while buf.direct_bytes > cap {
        let Some(idx) = buf
            .entries
            .iter()
            .position(|e| e.kind() == FrameKind::Direct)
        else {
            break;
        };
        let Some(removed) = buf.entries.remove(idx) else {
            break;
        };
        buf.direct_bytes = buf.direct_bytes.saturating_sub(removed.bytes.len());
    }
}

/// One in-memory catch-up cursor plus its last-use stamp (for LRU eviction and
/// for ordering the request, most recently used first).
#[derive(Clone, Copy, Debug)]
struct CursorSlot {
    instance: RelayInstance,
    seq: u64,
    touched: u64,
}

/// The outcome of [`Relay::apply_batch`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AppliedBatch {
    /// The frames not yet applied, IN SEQ ORDER, for the caller to feed to
    /// `harmony-crypto`. Empty when the batch was ignored or all duplicates.
    pub frames: Vec<Vec<u8>>,
    /// The direct-message envelopes among the new frames, IN SEQ ORDER, for the
    /// caller's direct handler (they are not frames of the space's group).
    pub direct: Vec<Vec<u8>>,
    /// The responder holds more, and this batch advanced our cursor: ask that
    /// responder again ([`Relay::make_catch_up_request`]) to pull the next window.
    pub ask_more: bool,
    /// The space's cursor set changed; persist it
    /// ([`Relay::persist_cursors`]).
    pub cursors_changed: bool,
}

/// A node's store-and-forward state: per-space buffers, this node's
/// per-(space, responder instance) catch-up cursors, and the relay opt-out / TTL
/// settings.
///
/// All methods are synchronous and network-free; the only outside contact is the
/// injected [`RelayMarkStore`] in [`Relay::load_marks`] / [`Relay::persist_marks`],
/// which is itself offline.
pub struct Relay {
    /// This run's identity: names the numbering of every seq this relay assigns
    /// (see [`RelayInstance`]). Supplied by the host; never persisted.
    instance: RelayInstance,
    /// BUFFER-BY-DEFAULT opt-out. When `false`, this peer does not buffer/serve
    /// replays for others (it still tracks its OWN catch-up cursor and applies
    /// batches): [`Relay::handle_request`] returns an empty batch and
    /// [`Relay::observe`] buffers nothing.
    enabled: bool,
    /// TTL backstop in milliseconds (see [`Relay::prune`]).
    ttl_ms: u64,
    /// Per-space buffered-bytes cap (memory backstop above the TTL); defaults to
    /// [`DEFAULT_MAX_BUFFERED_BYTES_PER_SPACE`]. See [`Relay::observe`].
    max_buffered_bytes: usize,
    /// Per-space ordered frame buffers (memory-only).
    spaces: HashMap<SpaceId, SpaceBuffer>,
    /// This node's catch-up cursors: per space, at most
    /// [`MAX_CATCH_UP_CURSORS`] responder instances. Cached in memory; flushed to
    /// / warmed from a [`RelayMarkStore`].
    cursors: HashMap<SpaceId, Vec<CursorSlot>>,
    /// Monotonic stamp for [`CursorSlot::touched`].
    touch_clock: u64,
}

impl Relay {
    /// A relay for the run `instance` with the defaults: buffering ENABLED, TTL
    /// [`DEFAULT_TTL_MS`]. `instance` MUST be fresh for every construction (the
    /// host mints it from the OS CSPRNG): reusing one across a restart makes
    /// requesters compare the new run's seqs against cursors for the old run.
    pub fn new(instance: RelayInstance) -> Self {
        Self::with_config(instance, true, DEFAULT_TTL_MS)
    }

    /// A relay for the run `instance` with an explicit opt-out flag and TTL.
    pub fn with_config(instance: RelayInstance, enabled: bool, ttl_ms: u64) -> Self {
        Self {
            instance,
            enabled,
            ttl_ms,
            max_buffered_bytes: DEFAULT_MAX_BUFFERED_BYTES_PER_SPACE,
            spaces: HashMap::new(),
            cursors: HashMap::new(),
            touch_clock: 0,
        }
    }

    /// This run's [`RelayInstance`].
    pub fn instance(&self) -> RelayInstance {
        self.instance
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

    /// The per-space buffered-bytes cap (memory backstop above the TTL).
    pub fn max_buffered_bytes(&self) -> usize {
        self.max_buffered_bytes
    }

    /// Set the per-space buffered-bytes cap. Defaults to
    /// [`DEFAULT_MAX_BUFFERED_BYTES_PER_SPACE`]; a low-memory client may shrink
    /// it. The cap is a backstop ABOVE the TTL — shrinking it only changes when the
    /// oldest-first eviction in [`Relay::observe`] begins.
    pub fn set_max_buffered_bytes(&mut self, max: usize) {
        self.max_buffered_bytes = max;
    }

    /// This node's currently-buffered byte total for `space` (0 if unbuffered or
    /// unknown). Introspection for the memory cap; the buffer itself is opaque.
    pub fn buffered_bytes(&self, space: &SpaceId) -> usize {
        self.spaces
            .get(space)
            .map(|buf| buf.buffered_bytes)
            .unwrap_or(0)
    }

    /// Buffer a frame and assign it the space's next seq. Returns the seq.
    ///
    /// `now_ms` is the buffer timestamp (wall-clock ms), used only by the TTL
    /// backstop in [`Relay::prune`]; it is caller-supplied so this layer stays
    /// deterministic with no ambient clock. `tag` is what the engine learned
    /// while processing the frame (kind, epoch, op): [`Relay::prune`] hands it
    /// back to the caller's judgement. Observing a frame acknowledges nothing:
    /// acknowledgements are explicit (see the module docs, F2b).
    ///
    /// When `relay_enabled == false` the frame is NOT buffered, but the seq
    /// counter still advances, so opting out costs only the willingness to SERVE
    /// history.
    ///
    /// After buffering, the per-space memory cap
    /// ([`Relay::set_max_buffered_bytes`], default
    /// [`DEFAULT_MAX_BUFFERED_BYTES_PER_SPACE`]) is enforced by evicting
    /// OLDEST-first — preferring best-effort application frames over commits (see
    /// [`evict_over_cap`]). This is a backstop ABOVE the TTL: normal traffic never
    /// reaches it, and hitting it can drop the very-oldest frames (a peer offline
    /// beyond the cap re-syncs via a fresh join, as it would past TTL expiry).
    pub fn observe(&mut self, space: &SpaceId, now_ms: u64, tag: FrameTag, bytes: Vec<u8>) -> u64 {
        let cap = self.max_buffered_bytes;
        let buf = self.spaces.entry(space.clone()).or_default();
        buf.next_seq += 1;
        let seq = buf.next_seq;
        if self.enabled {
            buf.buffered_bytes = buf.buffered_bytes.saturating_add(bytes.len());
            buf.entries.push_back(Entry {
                seq,
                buffered_at_ms: now_ms,
                tag,
                bytes,
            });
            evict_over_cap(buf, cap);
        }
        seq
    }

    /// Buffer a DIRECT-message envelope carried through `space` and assign it the
    /// space's next seq, so catch-up serves it in order with the space's frames.
    /// Unlike [`Self::observe`] it advances no ack mark (the envelope is anonymous
    /// to its carriers), it is kept for [`DIRECT_TTL_MS`] whatever the acks say,
    /// and it counts against the direct lane's own budget
    /// ([`MAX_BUFFERED_DIRECT_BYTES_PER_SPACE`], oldest first). Disabled
    /// buffering still advances the seq. Returns the assigned seq.
    pub fn observe_direct(&mut self, space: &SpaceId, now_ms: u64, bytes: Vec<u8>) -> u64 {
        let buf = self.spaces.entry(space.clone()).or_default();
        buf.next_seq += 1;
        let seq = buf.next_seq;
        if self.enabled {
            buf.direct_bytes = buf.direct_bytes.saturating_add(bytes.len());
            buf.entries.push_back(Entry {
                seq,
                buffered_at_ms: now_ms,
                tag: FrameTag::direct(),
                bytes,
            });
            evict_direct_over_cap(buf, MAX_BUFFERED_DIRECT_BYTES_PER_SPACE);
        }
        seq
    }

    /// Bytes buffered in `space`'s direct lane.
    pub fn buffered_direct_bytes(&self, space: &SpaceId) -> usize {
        self.spaces.get(space).map_or(0, |buf| buf.direct_bytes)
    }

    /// Build a catch-up request for `space`: "send me everything I have not
    /// applied". Carries every cursor this node holds for the space, most
    /// recently used first (at most [`MAX_CATCH_UP_CURSORS`]); a responder with no
    /// entry serves from its oldest buffered frame.
    pub fn make_catch_up_request(&self, space: &SpaceId) -> RelayMsg {
        RelayMsg::CatchUpRequest {
            space: space.clone(),
            cursors: self.cursors_mru(space),
        }
    }

    /// The cursor this node holds for `(space, instance)`, if any.
    pub fn cursor(&self, space: &SpaceId, instance: &RelayInstance) -> Option<u64> {
        self.cursors
            .get(space)?
            .iter()
            .find(|slot| slot.instance == *instance)
            .map(|slot| slot.seq)
    }

    /// `space`'s cursors, most recently used first.
    fn cursors_mru(&self, space: &SpaceId) -> Vec<CatchUpCursor> {
        let mut slots = self.cursors.get(space).cloned().unwrap_or_default();
        slots.sort_by_key(|slot| std::cmp::Reverse(slot.touched));
        slots
            .into_iter()
            .take(MAX_CATCH_UP_CURSORS)
            .map(|slot| CatchUpCursor {
                instance: slot.instance,
                seq: slot.seq,
            })
            .collect()
    }

    /// Set the cursor for `(space, instance)` to `seq` and mark it most
    /// recently used, evicting the least recently used cursor if the space is
    /// at [`MAX_CATCH_UP_CURSORS`].
    fn set_cursor(&mut self, space: &SpaceId, instance: RelayInstance, seq: u64) {
        self.touch_clock = self.touch_clock.saturating_add(1);
        let touched = self.touch_clock;
        let slots = self.cursors.entry(space.clone()).or_default();
        if let Some(slot) = slots.iter_mut().find(|slot| slot.instance == instance) {
            slot.seq = seq;
            slot.touched = touched;
            return;
        }
        if slots.len() >= MAX_CATCH_UP_CURSORS {
            if let Some(lru) = slots
                .iter()
                .enumerate()
                .min_by_key(|(_, slot)| slot.touched)
                .map(|(idx, _)| idx)
            {
                slots.swap_remove(lru);
            }
        }
        slots.push(CursorSlot {
            instance,
            seq,
            touched,
        });
    }

    /// Answer a [`RelayMsg::CatchUpRequest`] with this run's
    /// [`RelayMsg::CatchUpBatch`]: the oldest window of buffered frames past the
    /// requester's cursor for [`Self::instance`], whose framed wire size
    /// (`TAG_RELAY ‖ postcard(batch)`, exactly what [`frame_relay`] emits) is at
    /// most `max_bytes`, and at most [`MAX_CATCH_UP_BATCH_FRAMES`] frames.
    ///
    /// - The requester's cursor is its entry for this instance, or 0 if it has
    ///   none. A cursor ABOVE this run's head is impossible for this run, so the
    ///   window starts from 0 instead (the batch's `head` tells the requester to
    ///   reset); a requester never stays stuck above every frame.
    /// - The window is cut at the budget and `more` is set when frames remain, so
    ///   the requester pulls the rest window by window (DEFERRED.md #103). The
    ///   FIRST frame is always included even if it alone exceeds `max_bytes`: an
    ///   MLS frame cannot be split, and skipping it would lose it. The host sizes
    ///   budgets so a frame that crossed a carrier also fits a one-frame batch on
    ///   it.
    ///
    /// Returns `Ok(None)` when there is nothing to send: relaying is disabled
    /// (`relay_enabled == false`), the space has no buffer, or the requester is
    /// already up to date. An empty answer carries no information the requester
    /// needs, so none is sent. Errors if handed something other than a request,
    /// or a request with more than [`MAX_CATCH_UP_CURSORS`] cursors.
    pub fn handle_request(
        &self,
        req: &RelayMsg,
        max_bytes: usize,
    ) -> Result<Option<RelayMsg>, StoreForwardError> {
        let (space, cursors) = match req {
            RelayMsg::CatchUpRequest { space, cursors } => (space, cursors),
            RelayMsg::CatchUpBatch { .. } => return Err(StoreForwardError::NotARequest),
        };
        if cursors.len() > MAX_CATCH_UP_CURSORS {
            return Err(StoreForwardError::TooManyCursors {
                cursors: cursors.len(),
                max: MAX_CATCH_UP_CURSORS,
            });
        }
        if !self.enabled {
            return Ok(None);
        }
        let Some(buf) = self.spaces.get(space) else {
            return Ok(None);
        };
        let head = buf.next_seq;
        let requested = cursors
            .iter()
            .find(|cursor| cursor.instance == self.instance)
            .map_or(0, |cursor| cursor.seq);
        let after = if requested > head { 0 } else { requested };
        // `entries` is seq-ascending, so the window is a suffix.
        let start = buf.entries.partition_point(|e| e.seq <= after);
        let pending = buf.entries.range(start..);
        let pending_len = pending.len();
        if pending_len == 0 {
            return Ok(None);
        }

        // Exact size accounting. The encoded batch with NO frames costs
        // `empty_len` bytes, one of which is the frames-vec length varint (0).
        // With `n` frames that varint costs `varint_len(n)` and each frame adds
        // its own encoding; every other field is independent of the window.
        let empty = RelayMsg::CatchUpBatch {
            space: space.clone(),
            instance: self.instance,
            head,
            after,
            frames: Vec::new(),
            more: false,
        };
        let fixed = frame_relay(&empty)?.len().saturating_sub(1);
        let mut frames_len = 0usize;
        let mut taken = 0usize;
        for entry in pending.clone().take(MAX_CATCH_UP_BATCH_FRAMES) {
            let next_frames_len = frames_len.saturating_add(buffered_frame_len(entry));
            let next_count = taken.saturating_add(1);
            let size = fixed
                .saturating_add(varint_len(next_count as u64))
                .saturating_add(next_frames_len);
            if taken > 0 && size > max_bytes {
                break;
            }
            frames_len = next_frames_len;
            taken = next_count;
        }
        let frames = pending
            .take(taken)
            .map(|e| BufferedFrame {
                seq: e.seq,
                direct: e.kind() == FrameKind::Direct,
                bytes: e.bytes.clone(),
            })
            .collect();
        Ok(Some(RelayMsg::CatchUpBatch {
            space: space.clone(),
            instance: self.instance,
            head,
            after,
            frames,
            more: taken < pending_len,
        }))
    }

    /// Apply a [`RelayMsg::CatchUpBatch`]: return the frames not yet applied, IN
    /// SEQ ORDER, for the caller to feed into `harmony-crypto`, and advance the
    /// cursor for the batch's instance.
    ///
    /// Let `cur` be our cursor for the batch's instance (0 if none):
    /// - `cur > head` is impossible for that instance (a forged cursor), so `cur`
    ///   resets to 0 and the reset is recorded.
    /// - `after > cur`: applying would skip `(cur, after]`, so the batch is
    ///   IGNORED (on gossip it answers another member's request). Nothing is
    ///   returned and the cursor does not move (beyond a reset).
    /// - Otherwise the frames with `seq > cur` are returned, the cursor moves to
    ///   the last frame's seq, and [`AppliedBatch::ask_more`] is set iff the
    ///   responder has `more` AND this batch advanced the cursor (a duplicate
    ///   cannot trigger a request loop).
    ///
    /// Rejected without touching any cursor: a batch over
    /// [`MAX_CATCH_UP_BATCH_FRAMES`] frames (checked before any per-frame work,
    /// [`StoreForwardError::BatchTooLarge`]), and one whose frames are not
    /// strictly ascending within `(after, head]`
    /// ([`StoreForwardError::MalformedBatch`]). Truncating or sorting either
    /// would risk skipping real history. Persist a change with
    /// [`Relay::persist_cursors`]; losing that flush only re-fetches frames
    /// already applied, which is harmless.
    pub fn apply_batch(&mut self, batch: RelayMsg) -> Result<AppliedBatch, StoreForwardError> {
        let (space, instance, head, after, frames, more) = match batch {
            RelayMsg::CatchUpBatch {
                space,
                instance,
                head,
                after,
                frames,
                more,
            } => (space, instance, head, after, frames, more),
            RelayMsg::CatchUpRequest { .. } => return Err(StoreForwardError::NotABatch),
        };
        // Reject an oversized batch before the per-frame loop: that loop (and the
        // engine's downstream `process_live` over every frame) is the attacker-
        // controlled work this guards.
        if frames.len() > MAX_CATCH_UP_BATCH_FRAMES {
            return Err(StoreForwardError::BatchTooLarge {
                frames: frames.len(),
                max: MAX_CATCH_UP_BATCH_FRAMES,
            });
        }
        // Replay order is the invariant this layer protects, so never repair an
        // out-of-order batch: reject it.
        let mut prev = after;
        for frame in &frames {
            if frame.seq <= prev || frame.seq > head {
                return Err(StoreForwardError::MalformedBatch);
            }
            prev = frame.seq;
        }

        let held = self.cursor(&space, &instance);
        let reset = held.is_some_and(|seq| seq > head);
        let cur = if reset { 0 } else { held.unwrap_or(0) };
        if after > cur {
            if reset {
                self.set_cursor(&space, instance, 0);
            }
            return Ok(AppliedBatch {
                frames: Vec::new(),
                direct: Vec::new(),
                ask_more: false,
                cursors_changed: reset,
            });
        }
        let last = frames.last().map_or(cur, |frame| frame.seq);
        let (direct, out): (Vec<BufferedFrame>, Vec<BufferedFrame>) = frames
            .into_iter()
            .filter(|frame| frame.seq > cur)
            .partition(|frame| frame.direct);
        let out: Vec<Vec<u8>> = out.into_iter().map(|frame| frame.bytes).collect();
        let direct: Vec<Vec<u8>> = direct.into_iter().map(|frame| frame.bytes).collect();
        let advanced = last > cur;
        if advanced || reset {
            self.set_cursor(&space, instance, last.max(cur));
        }
        Ok(AppliedBatch {
            frames: out,
            direct,
            ask_more: more && advanced,
            cursors_changed: advanced || reset,
        })
    }

    /// Garbage-collect buffered frames: drop any frame that every device which
    /// needs it HOLDS (`held`, the caller's judgement from explicit
    /// acknowledgements), OR that is older than the TTL. Returns the number of
    /// frames dropped across all spaces.
    ///
    /// `held(space, tag)` must answer from the space's CURRENT roster: true only
    /// when every roster device that needs the frame has acknowledged holding
    /// it. A device that never acknowledged anything holds nothing, so the frame
    /// waits for it (or the TTL / byte cap). Direct envelopes are never offered
    /// to `held`: only their own TTL reaps them.
    ///
    /// `now_ms` is the current wall-clock time (ms); a frame's age is
    /// `now_ms - buffered_at_ms`, saturating so backwards clock skew never reaps
    /// a fresh frame. This is the ONLY GC entry point — no background timers.
    pub fn prune(&mut self, now_ms: u64, held: impl Fn(&SpaceId, &FrameTag) -> bool) -> usize {
        let ttl_ms = self.ttl_ms;
        let mut dropped = 0;
        for (space, buf) in self.spaces.iter_mut() {
            let before = buf.entries.len();
            buf.entries.retain(|e| {
                let age = now_ms.saturating_sub(e.buffered_at_ms);
                if e.kind() == FrameKind::Direct {
                    // Nobody acks an envelope: only its own TTL reaps it.
                    return age <= DIRECT_TTL_MS;
                }
                !(age > ttl_ms || held(space, &e.tag))
            });
            // Keep the byte counters exact alongside the prune (mirrors the running
            // totals maintained on push/eviction in `observe`).
            let (direct, own): (Vec<&Entry>, Vec<&Entry>) = buf
                .entries
                .iter()
                .partition(|e| e.kind() == FrameKind::Direct);
            buf.buffered_bytes = own.iter().map(|e| e.bytes.len()).sum();
            buf.direct_bytes = direct.iter().map(|e| e.bytes.len()).sum();
            dropped += before - buf.entries.len();
        }
        dropped
    }

    /// Warm this node's in-memory catch-up cursors from a [`RelayMarkStore`] at
    /// startup, REPLACING any in-memory cursors for the listed spaces. Each
    /// stored set is in most-recently-used-first order (as
    /// [`Self::persist_cursors`] writes it) and keeps that order; a stored set
    /// longer than [`MAX_CATCH_UP_CURSORS`] keeps its most recent entries.
    pub fn load_cursors(&mut self, store: &impl RelayMarkStore) -> Result<(), StoreForwardError> {
        for (space, marks) in store.list_marks()? {
            self.cursors.remove(&space);
            // Oldest first, so the most recently used ends up with the highest stamp.
            for mark in marks.iter().take(MAX_CATCH_UP_CURSORS).rev() {
                self.set_cursor(&space, RelayInstance(mark.instance), mark.seq);
            }
        }
        Ok(())
    }

    /// Flush `space`'s catch-up cursors to a [`RelayMarkStore`] (most recently
    /// used first) so they survive restart. The caller chooses cadence (e.g.
    /// after applying a batch that reported [`AppliedBatch::cursors_changed`]).
    pub fn persist_cursors(
        &self,
        space: &SpaceId,
        store: &mut impl RelayMarkStore,
    ) -> Result<(), StoreForwardError> {
        let marks: Vec<RelayMark> = self
            .cursors_mru(space)
            .into_iter()
            .map(|cursor| RelayMark {
                instance: cursor.instance.0,
                seq: cursor.seq,
            })
            .collect();
        store.save_marks(space, &marks)?;
        Ok(())
    }

    /// Drop ALL in-memory state for `space`: its frame buffer and this node's
    /// catch-up cursors. Used when LEAVING a
    /// space — the relay stops buffering/serving and tracking it. Idempotent: a
    /// space with no state is a no-op. Note this clears only the memory-only
    /// state; the durable cursors are deleted via [`RelayMarkStore::delete_marks`]
    /// by the caller (the engine), since the relay never deletes from a store.
    pub fn forget_space(&mut self, space: &SpaceId) {
        self.spaces.remove(space);
        self.cursors.remove(space);
    }

    /// How many COMMIT frames this node buffers for `space`. The engine keeps
    /// its durable commit buffer ([`RelayMarkStore::append_relay_commit`]) at
    /// this length: commits leave the buffer oldest first (ack threshold, TTL and
    /// eviction all drop a prefix), so the durable rows to keep are the newest.
    pub fn buffered_commits(&self, space: &SpaceId) -> usize {
        self.spaces.get(space).map_or(0, |buf| {
            buf.entries
                .iter()
                .filter(|e| e.kind() == FrameKind::Commit)
                .count()
        })
    }

    /// Re-buffer every space's durable COMMIT frames at startup
    /// (DEFERRED.md #119), oldest first, before any live frame. Each gets a fresh
    /// seq in THIS run (cursors are per run, so a requester simply re-fetches
    /// them and skips what it already applied) and keeps its original
    /// `buffered_at_ms`, so the TTL still counts from when it was first buffered.
    /// `epoch_of` reads the epoch each commit closes from its cleartext framing
    /// (the relay never parses MLS); they stay until every device that needs one
    /// holds it, or the TTL reaps them. A no-op when buffering is disabled.
    pub fn load_commits(
        &mut self,
        store: &impl RelayMarkStore,
        epoch_of: impl Fn(&[u8]) -> Option<u64>,
    ) -> Result<(), StoreForwardError> {
        if !self.enabled {
            return Ok(());
        }
        for (space, commits) in store.list_relay_commits()? {
            let buf = self.spaces.entry(space).or_default();
            for (buffered_at_ms, bytes) in commits {
                buf.next_seq += 1;
                buf.buffered_bytes = buf.buffered_bytes.saturating_add(bytes.len());
                buf.entries.push_back(Entry {
                    seq: buf.next_seq,
                    buffered_at_ms,
                    tag: FrameTag::commit(epoch_of(&bytes)),
                    bytes,
                });
            }
        }
        Ok(())
    }
}

/// Bytes postcard spends on `value` as a varint (LEB128: 7 bits per byte, at
/// least one byte).
fn varint_len(value: u64) -> usize {
    let bits = (u64::BITS - value.leading_zeros()) as usize;
    bits.div_ceil(7).max(1)
}

/// Bytes one [`BufferedFrame`] built from `entry` adds to an encoded batch:
/// `varint(seq) ‖ direct flag ‖ varint(len) ‖ bytes`.
fn buffered_frame_len(entry: &Entry) -> usize {
    varint_len(entry.seq)
        .saturating_add(1)
        .saturating_add(varint_len(entry.bytes.len() as u64))
        .saturating_add(entry.bytes.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_len_matches_postcard_at_every_boundary() {
        for value in [
            0u64,
            1,
            127,
            128,
            16_383,
            16_384,
            (1 << 21) - 1,
            1 << 21,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            let encoded = postcard::to_allocvec(&value).expect("encode");
            assert_eq!(varint_len(value), encoded.len(), "value {value}");
        }
    }

    #[test]
    fn buffered_frame_len_matches_postcard() {
        for (seq, len) in [(1u64, 0usize), (127, 127), (128, 128), (300, 20_000)] {
            let entry = Entry {
                seq,
                buffered_at_ms: 0,
                tag: FrameTag::app(0, None),
                bytes: vec![0xAB; len],
            };
            for direct in [false, true] {
                let frame = BufferedFrame {
                    seq,
                    direct,
                    bytes: entry.bytes.clone(),
                };
                let encoded = postcard::to_allocvec(&frame).expect("encode");
                assert_eq!(
                    buffered_frame_len(&entry),
                    encoded.len(),
                    "seq {seq} len {len}"
                );
            }
        }
    }
}
