//! Shareable channel **invite links** for one-step joins.
//!
//! An invite bundles exactly the two inputs the existing join flow already
//! consumes — the channel name and ONE bootstrap [`PeerAddr`] (the inviter, i.e.
//! whoever created the link). The recipient pastes it into the Join box and the
//! app calls `RunnerHandle::join_channel(channel, [inviter])`. This is a pure
//! UI-level convenience: NO protocol change, and it respects the load-bearing
//! "exactly one inviter" routing (DEFERRED.md) — the joiner uses the single
//! embedded address as its bootstrap, exactly like a manual connection-string join.
//! The inviter must be online when the invite is redeemed (DEFERRED.md).
//!
//! An invite deliberately carries NO gossip topic key: the channel's `TopicKey`
//! reaches the joiner only with its MLS Welcome, after the inviter admits it
//! (DEFERRED.md #105), so the link alone never reveals the channel's overlay.
//!
//! Wire form: `harmony://join/<base64>` where the base64 (URL-safe, no padding) is
//! `postcard(Invite)`. The `harmony://join/` scheme is chosen so the SAME string
//! can later be wired to an OS protocol handler (click-to-launch) without changing
//! the format. A pure codec — no I/O, no protocol logic — round-trip unit-tested
//! below, mirroring [`crate::connstr`].

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use harmony_core_types::ChannelId;
use harmony_transport::PeerAddr;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The URI scheme + path prefix every invite link carries.
const INVITE_PREFIX: &str = "harmony://join/";

/// A decoded invite: which channel, and the one peer to bootstrap from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    pub channel: ChannelId,
    /// The inviter's transport address — the joiner's single bootstrap peer.
    pub inviter: PeerAddr,
}

/// Why an invite link could not be decoded.
#[derive(Debug, Error)]
pub enum InviteError {
    #[error("not valid base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("not a valid invite: {0}")]
    Postcard(#[from] postcard::Error),
}

/// Whether `s` looks like an invite link (carries the `harmony://join/` scheme).
/// The Join UI uses this to choose the invite path vs a raw connection string —
/// both are base64, so keying off the scheme avoids ambiguity.
pub fn is_invite_link(s: &str) -> bool {
    s.trim().starts_with(INVITE_PREFIX)
}

/// Encode an [`Invite`] as a `harmony://join/<base64>` link.
pub fn encode(invite: &Invite) -> Result<String, postcard::Error> {
    let bytes = postcard::to_allocvec(invite)?;
    Ok(format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes)))
}

/// Decode an invite link back into an [`Invite`]. Surrounding whitespace (from a
/// sloppy paste) is trimmed, and the `harmony://join/` prefix is optional so a bare
/// payload still works.
pub fn decode(s: &str) -> Result<Invite, InviteError> {
    let trimmed = s.trim();
    let payload = trimmed.strip_prefix(INVITE_PREFIX).unwrap_or(trimmed);
    let bytes = URL_SAFE_NO_PAD.decode(payload)?;
    Ok(postcard::from_bytes(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    fn sample() -> Invite {
        Invite {
            channel: ChannelId("general".to_string()),
            inviter: PeerAddr {
                endpoint_pubkey: [7u8; 32],
                direct_addrs: vec![SocketAddr::new(Ipv4Addr::new(127, 0, 0, 1).into(), 4242)],
                relay_url: Some("https://relay.example".to_string()),
            },
        }
    }

    #[test]
    fn round_trips_with_scheme() {
        let invite = sample();
        let link = encode(&invite).expect("encode");
        assert!(link.starts_with(INVITE_PREFIX));
        assert_eq!(decode(&link).expect("decode"), invite);
    }

    #[test]
    fn decodes_bare_payload_without_scheme() {
        let invite = sample();
        let link = encode(&invite).expect("encode");
        let bare = link.strip_prefix(INVITE_PREFIX).unwrap();
        assert_eq!(decode(bare).expect("decode bare"), invite);
    }

    #[test]
    fn tolerates_surrounding_whitespace() {
        let invite = sample();
        let link = encode(&invite).expect("encode");
        let padded = format!("  \n{link}\t ");
        assert_eq!(decode(&padded).expect("decode"), invite);
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode("harmony://join/!!!not base64!!!").is_err());
        // Valid base64 but not an Invite.
        let not_invite = format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode([0xffu8; 2]));
        assert!(decode(&not_invite).is_err());
    }
}
