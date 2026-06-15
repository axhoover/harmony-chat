//! The headless client core: wires identity + crypto + transport + relay +
//! store + ordering together.
//!
//! There is NO UI and NO real network here. The UI (`app`) drives this, and
//! tests drive it with in-memory fakes. Keeping the engine headless IS the
//! testing strategy: the gnarly ordering / relay / commit-conflict logic gets
//! deterministic tests without spinning up iroh or a window. See CLAUDE.md.

use harmony_core_types::{ChannelId, IdentityId, Message};
use harmony_ordering::LamportClock;

/// Events the engine emits up to the UI.
#[derive(Debug)]
pub enum EngineEvent {
    MessageReceived(Message),
    ChannelJoined(ChannelId),
}

/// The client core.
pub struct Engine {
    clock: LamportClock,
    me: IdentityId,
}

impl Engine {
    pub fn new(me: IdentityId) -> Self {
        Self {
            clock: LamportClock::new(),
            me,
        }
    }

    pub fn me(&self) -> &IdentityId {
        &self.me
    }

    /// Send text to a channel. Stub: assigns a logical time. The real impl will
    /// encrypt via `harmony-crypto` and broadcast via `harmony-transport`.
    pub fn send_text(&mut self, _channel: &ChannelId, _text: String) -> u64 {
        self.clock.tick()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_advances_logical_clock() {
        let mut e = Engine::new(IdentityId([7u8; 32]));
        let ch = ChannelId("general".into());
        assert_eq!(e.send_text(&ch, "hi".into()), 1);
        assert_eq!(e.send_text(&ch, "again".into()), 2);
    }
}
