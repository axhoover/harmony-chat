//! Causal ordering primitives.
//!
//! Wall-clock timestamps are NOT trusted for ordering across peers: clocks
//! drift, and asynchronous relay means messages arrive late. A Lamport clock
//! gives a total order consistent with causality; that order is what the UI
//! renders.
//!
//! This crate is pure and deterministic on purpose — it is the heart of the
//! "out-of-order delivery" correctness story and MUST stay unit-testable
//! without any network or crypto. See CLAUDE.md.

use serde::{Deserialize, Serialize};

/// A monotonic Lamport clock local to one peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LamportClock {
    counter: u64,
}

impl LamportClock {
    pub fn new() -> Self {
        Self::default()
    }

    /// Tick for a locally-originated event; returns the new timestamp.
    pub fn tick(&mut self) -> u64 {
        self.counter = self.counter.saturating_add(1);
        self.counter
    }

    /// Merge a timestamp observed on an incoming message, then tick. Guarantees
    /// the local counter ends up strictly greater than `observed`.
    pub fn observe(&mut self, observed: u64) -> u64 {
        self.counter = self.counter.max(observed).saturating_add(1);
        self.counter
    }

    pub fn current(&self) -> u64 {
        self.counter
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_is_monotonic() {
        let mut c = LamportClock::new();
        assert_eq!(c.tick(), 1);
        assert_eq!(c.tick(), 2);
        assert_eq!(c.tick(), 3);
    }

    #[test]
    fn observe_advances_past_remote() {
        let mut c = LamportClock::new();
        c.tick(); // local = 1
        assert_eq!(c.observe(10), 11);
        assert!(c.current() > 10);
    }

    #[test]
    fn observe_of_stale_remote_still_advances() {
        let mut c = LamportClock::new();
        c.observe(5); // -> 6
        assert_eq!(c.observe(2), 7); // stale remote must still advance
    }
}
