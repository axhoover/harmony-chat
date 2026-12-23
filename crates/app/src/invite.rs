//! Shareable space **invite links** for one-step joins.
//!
//! An invite (v2, DEFERRED.md #117) bundles the space's 32-byte id, the invite's
//! SECRET seed, the space's name as a hint, and a few CONTACTS (DEFERRED.md #8): the
//! inviter first, then up to three other members it recently heard from
//! (`RunnerHandle::invite_contacts`). The recipient pastes it into the Join box and
//! the app calls `RunnerHandle::join_space(space, contacts)`. The runner asks
//! one contact at a time and keeps trying until one is online, also across
//! restarts, so the inviter does NOT have to be online when the invite is redeemed:
//! any member admits a joiner on its own. A contact is a transport address (an
//! endpoint key plus addresses), not a messaging identity.
//!
//! The secret is what admits: the joiner signs its KeyPackage with the invite key
//! derived from it, and a member admits only a proof under a key the space's
//! context lists (live, not used up). It also unlocks the space's preview card.
//!
//! An invite deliberately carries NO gossip topic key: the space's `TopicKey`
//! reaches the joiner only with its MLS Welcome, after a member admits it
//! (DEFERRED.md #105), so the link alone never reveals the space's overlay.
//!
//! Wire form: `harmony://join/<base64>` where the base64 (URL-safe, no padding) is
//! `postcard(Invite)`. The `harmony://join/` scheme is chosen so the SAME string
//! can later be wired to an OS protocol handler (click-to-launch) without changing
//! the format. A pure codec — no I/O, no protocol logic — round-trip unit-tested
//! below, mirroring [`crate::connstr`].

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use harmony_core_types::{DepotAccess, SpaceId};
use harmony_transport::PeerAddr;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The URI scheme + path prefix every invite link carries.
const INVITE_PREFIX: &str = "harmony://join/";

/// A decoded invite: which space, and the members to ask for admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    /// [`INVITE_VERSION`]; any other value is refused (no older form is read).
    pub version: u8,
    pub space: SpaceId,
    /// The invite's secret seed (DEFERRED.md #117).
    pub secret: [u8; 32],
    /// The space's name when the link was made: a hint shown while joining,
    /// replaced by the real name once we are in.
    pub name: String,
    /// Transport addresses of members who can admit the joiner, inviter first.
    /// Never empty in a link this app creates; [`decode`] refuses an empty list.
    pub contacts: Vec<PeerAddr>,
    /// The space's relay folder (its share link), when the inviter left the
    /// "join while everyone is offline" switch on (docs/relay.md §8): the join
    /// request then also waits there, so a member who comes online later admits
    /// the joiner even if the two are never online together. Anyone holding the
    /// link can reach that folder (never read it): see the docs' threat model.
    pub relay: Option<DepotAccess>,
    /// A one-way check on the space's topic key (`harmony_depot::topic_check`):
    /// the joiner refuses a Welcome whose topic key does not match, so whoever
    /// sees its KeyPackage cannot seat it in a group of their own that claims
    /// to be this space (docs/relay.md §8). Reveals nothing about the key.
    pub topic_check: [u8; 32],
}

/// The invite-link format version (3 = invites v2 plus the optional relay link).
pub const INVITE_VERSION: u8 = 3;

/// Why an invite link could not be decoded.
#[derive(Debug, Error)]
pub enum InviteError {
    #[error("not valid base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("not a valid invite: {0}")]
    Postcard(#[from] postcard::Error),
    #[error("the invite names no one to ask")]
    NoContacts,
    #[error("this invite link is from another version of Harmony")]
    Version,
}

/// Every invite link in `text` (a post's plain text), in order, deduplicated.
/// A link ends at the first character outside the URL-safe base64 alphabet.
pub fn find_links(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(INVITE_PREFIX) {
        let after = &rest[at + INVITE_PREFIX.len()..];
        let len = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .unwrap_or(after.len());
        if len > 0 {
            let link = format!("{INVITE_PREFIX}{}", &after[..len]);
            if !out.contains(&link) {
                out.push(link);
            }
        }
        rest = &after[len..];
    }
    out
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
    if bytes.first() != Some(&INVITE_VERSION) {
        return Err(InviteError::Version);
    }
    let mut invite: Invite = postcard::from_bytes(&bytes)?;
    // The name is only a hint, but keep it displayable.
    invite.name = invite
        .name
        .chars()
        .filter(|c| !c.is_control() && !harmony_core_types::is_verification_mark(*c))
        .take(harmony_core_types::MAX_SPACE_NAME_CHARS)
        .collect();
    if invite.contacts.is_empty() {
        return Err(InviteError::NoContacts);
    }
    // A relay link that fails the same checks as a space's relay (https, never a
    // Nextcloud account URL) is dropped: the join still goes peer to peer.
    if invite.relay.as_ref().is_some_and(|r| r.validate().is_err()) {
        invite.relay = None;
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
            version: INVITE_VERSION,
            space: SpaceId([5; 32]),
            secret: [6; 32],
            name: "Rust Club".into(),
            contacts: vec![contact(7), contact(8), contact(9)],
            relay: None,
            topic_check: [3; 32],
        }
    }

    fn relay(url: &str) -> DepotAccess {
        DepotAccess {
            url: url.into(),
            username: "anonymous".into(),
            password: "share-pass".into(),
        }
    }

    #[test]
    fn the_relay_link_rides_along_and_a_bad_one_is_dropped() {
        let good = Invite {
            relay: Some(relay(
                "https://cloud.example.com/public.php/dav/files/AbC123",
            )),
            contacts: (1..=4).map(contact).collect(),
            ..sample()
        };
        let link = encode(&good).expect("encode");
        assert!(link.len() < 1_200, "{} chars", link.len());
        assert_eq!(decode(&link).expect("decode"), good);
        // An account URL (the owner's whole Nextcloud) is never used.
        let account = Invite {
            relay: Some(relay("https://cloud.example.com/remote.php/dav/files/alex")),
            ..sample()
        };
        let got = decode(&encode(&account).expect("encode")).expect("decode");
        assert_eq!(got.relay, None);
        assert_eq!(got.contacts, sample().contacts);
    }

    #[test]
    fn an_invite_with_no_contacts_is_refused() {
        let empty = Invite {
            contacts: Vec::new(),
            ..sample()
        };
        let link = encode(&empty).expect("encode");
        assert!(matches!(decode(&link), Err(InviteError::NoContacts)));
    }

    #[test]
    fn four_contacts_still_make_a_pasteable_link() {
        let invite = Invite {
            contacts: (1..=4).map(contact).collect(),
            ..sample()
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
    fn another_version_is_refused_and_the_name_hint_is_cleaned() {
        let old = Invite {
            version: 1,
            ..sample()
        };
        let link = encode(&old).expect("encode");
        assert!(matches!(decode(&link), Err(InviteError::Version)));
        let odd = Invite {
            name: format!("a\u{7}b{}", "x".repeat(100)),
            ..sample()
        };
        let got = decode(&encode(&odd).expect("encode")).expect("decode");
        assert!(got.name.starts_with("abx"));
        assert_eq!(
            got.name.chars().count(),
            harmony_core_types::MAX_SPACE_NAME_CHARS
        );
    }

    #[test]
    fn links_are_found_in_text_and_deduplicated() {
        let link = encode(&sample()).expect("encode");
        let text = format!("join us: {link}. or ({link}) harmony://join/ end");
        assert_eq!(find_links(&text), vec![link.clone()]);
        assert!(decode(&find_links(&text)[0]).is_ok());
        assert!(find_links("no links here").is_empty());
        let other = encode(&Invite {
            space: SpaceId([9; 32]),
            ..sample()
        })
        .expect("encode");
        assert_eq!(find_links(&format!("{other}\n{link}")), vec![other, link]);
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode("harmony://join/!!!not base64!!!").is_err());
        // Valid base64 but not an Invite.
        let not_invite = format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode([0xffu8; 2]));
        assert!(decode(&not_invite).is_err());
    }
}
