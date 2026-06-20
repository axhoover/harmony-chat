//! A per-KID sliding anti-replay window (RFC 9605 §9.3 — the standard
//! IPsec/DTLS anti-replay window).
//!
//! The receiver tracks, per KID, the highest accepted CTR (`max_ctr`) and a
//! 64-bit `mask` of which of the 64 CTRs at-or-below it have already been seen
//! (`mask` bit `i` ⇒ `max_ctr - i` was accepted). A frame whose `(kid, ctr)` was
//! already accepted, or whose `ctr` falls below the window floor
//! (`max_ctr - 63`), is a replay.
//!
//! # Check order (load-bearing)
//! [`ReplayWindow::check_and_set`] MUST be called ONLY after the AEAD has
//! authenticated the frame. A forged/corrupt frame (one that fails AEAD) must
//! never reach this window — otherwise an attacker injecting a high CTR would
//! advance `max_ctr` and DoS the legitimate (lower-CTR) frames that follow. The
//! protector enforces this by decrypting first and replay-checking only on
//! success (see [`crate::protector`]).

/// Number of CTR positions the window covers below-and-including `max_ctr`. A
/// `u64` mask gives exactly 64 positions: `max_ctr` down to `max_ctr - 63`.
const WINDOW_WIDTH: u64 = 64;

/// A sliding replay window over one KID's authenticated CTR stream.
///
/// `Default` is the empty window: nothing accepted yet, so the FIRST frame is
/// accepted at whatever CTR it carries (CTR 0 is a legitimate first value).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReplayWindow {
    /// The highest CTR accepted so far (meaningless until `seen_any`).
    max_ctr: u64,
    /// Bit `i` set ⇒ `max_ctr - i` has been accepted. Bit 0 (i.e. `max_ctr`
    /// itself) is set for every non-empty window.
    mask: u64,
    /// Whether any frame has been accepted. Distinguishes the empty window from
    /// one whose `max_ctr` is genuinely 0.
    seen_any: bool,
}

impl ReplayWindow {
    /// Check `ctr` against the window and, if accepted, record it.
    ///
    /// Returns `true` to ACCEPT (a new high-water, or an unseen in-window
    /// reorder) and `false` to REJECT as a replay (an exact repeat, or a CTR
    /// below the window floor). On accept the window is updated; on reject it is
    /// left unchanged.
    pub(crate) fn check_and_set(&mut self, ctr: u64) -> bool {
        if !self.seen_any {
            // First frame on this KID: accept at whatever CTR it carries.
            self.seen_any = true;
            self.max_ctr = ctr;
            self.mask = 1; // bit 0 == max_ctr itself
            return true;
        }

        if ctr > self.max_ctr {
            // New high-water: slide the window up by the gap, then mark the top.
            let shift = ctr - self.max_ctr;
            self.mask = if shift >= WINDOW_WIDTH {
                // Everything previously seen falls below the new floor.
                1
            } else {
                (self.mask << shift) | 1
            };
            self.max_ctr = ctr;
            return true;
        }

        // ctr <= max_ctr: it must sit within [max_ctr - 63, max_ctr] and be unseen.
        let diff = self.max_ctr - ctr;
        if diff >= WINDOW_WIDTH {
            return false; // below the window floor — too old, treat as a replay
        }
        let bit = 1u64 << diff;
        if self.mask & bit != 0 {
            return false; // already seen — a replay
        }
        self.mask |= bit;
        true
    }
}
