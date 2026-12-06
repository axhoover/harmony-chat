//! Shareable channel **invite links** for one-step joins.
//!
//! An invite bundles the channel name and a few CONTACTS (DEFERRED.md #8): the
//! inviter first, then up to three other members it recently heard from
//! (`RunnerHandle::invite_contacts`). The recipient pastes it into the Join box and
//! the app calls `RunnerHandle::join_channel(channel, contacts)`. The runner asks
//! one contact at a time and keeps trying until one is online, also across
//! restarts, so the inviter does NOT have to be online when the invite is redeemed:
//! any member admits a joiner on its own. A contact is a transport address (an
//! endpoint key plus addresses), not a messaging identity.
//!
//! An invite deliberately carries NO gossip topic key: the channel's `TopicKey`
//! reaches the joiner only with its MLS Welcome, after a member admits it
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

/// A decoded invite: which channel, and the members to ask for admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    pub channel: ChannelId,
    /// Transport addresses of members who can admit the joiner, inviter first.
    /// Never empty in a link this app creates; [`decode`] refuses an empty list.
    pub contacts: Vec<PeerAddr>,
}

/// Why an invite link could not be decoded.
#[derive(Debug, Error)]
pub enum InviteError {
    #[error("not valid base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("not a valid invite: {0}")]
    Postcard(#[from] postcard::Error),
    #[error("the invite names no one to ask")]
    NoContacts,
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
    let invite: Invite = postcard::from_bytes(&bytes)?;
    if invite.contacts.is_empty() {
        return Err(InviteError::NoContacts);
    }
    Ok(invite)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    fn contact(tag: u8) -> PeerAddr {
        PeerAddr {
            endpoint_pubkey: [tag; 32],
            direct_addrs: vec![SocketAddr::new(Ipv4Addr::new(127, 0, 0, tag).into(), 4242)],
            relay_url: Some("https://relay.example".to_string()),
        }
    }

    fn sample() -> Invite {
        Invite {
            channel: ChannelId("general".to_string()),
            contacts: vec![contact(7), contact(8), contact(9)],
        }
    }

    #[test]
    fn an_invite_with_no_contacts_is_refused() {
        let empty = Invite {
            channel: ChannelId("general".to_string()),
            contacts: Vec::new(),
        };
        let link = encode(&empty).expect("encode");
        assert!(matches!(decode(&link), Err(InviteError::NoContacts)));
    }

    #[test]
    fn four_contacts_still_make_a_pasteable_link() {
        let invite = Invite {
            channel: ChannelId("general".to_string()),
            contacts: (1..=4).map(contact).collect(),
        };
        let link = encode(&invite).expect("encode");
        assert!(link.len() < 1_000, "{} chars", link.len());
        assert_eq!(decode(&link).expect("decode"), invite);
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
