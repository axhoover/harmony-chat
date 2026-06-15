//! Local persistence: the message log + MLS group state, durable and ordered.
//!
//! The message log is append-only, keyed by (channel, logical timestamp) so the
//! UI can render a stable order even as late messages arrive. MLS group/ratchet
//! state must persist so a restart does not lose the ability to decrypt.

use harmony_core_types::{ChannelId, Message};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("backend error: {0}")]
    Backend(String),
}

/// Append-only, causally-ordered message log.
pub trait MessageLog {
    fn append(&mut self, message: Message) -> Result<(), StoreError>;
    /// Messages for a channel in causal (logical-timestamp) order.
    fn history(&self, channel: &ChannelId) -> Result<Vec<Message>, StoreError>;
}
