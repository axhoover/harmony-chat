//! Copy-pasteable peer **connection strings** for manual bootstrap.
//!
//! Discovery is deferred (see CLAUDE.md "Peer connectivity"), so two users
//! connect by exchanging a [`PeerAddr`] out of band. We serialise it compactly
//! with postcard and wrap that in URL-safe base64 (no padding) so it survives a
//! copy/paste into a chat or email cleanly. This is a pure codec — no I/O, no
//! protocol logic — and is round-trip unit-tested below.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use harmony_transport::PeerAddr;
#[cfg(test)]
use thiserror::Error;

/// Why a connection string could not be decoded.
// Joining takes an invite link since invites v2 (#117); decoding a bare
// connection string is kept for the round-trip tests only.
#[cfg(test)]
#[derive(Debug, Error)]
pub enum ConnStrError {
    #[error("not valid base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("not a valid peer address: {0}")]
    Postcard(#[from] postcard::Error),
}

/// Encode a [`PeerAddr`] as a connection string.
pub fn encode(addr: &PeerAddr) -> Result<String, postcard::Error> {
    let bytes = postcard::to_allocvec(addr)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Decode a connection string back into a [`PeerAddr`]. Surrounding whitespace
/// (from a sloppy paste) is trimmed first.
#[cfg(test)]
pub fn decode(s: &str) -> Result<PeerAddr, ConnStrError> {
    let bytes = URL_SAFE_NO_PAD.decode(s.trim())?;
    Ok(postcard::from_bytes(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    fn sample() -> PeerAddr {
        PeerAddr {
            endpoint_pubkey: [9u8; 32],
            direct_addrs: vec![
                SocketAddr::new(Ipv4Addr::new(127, 0, 0, 1).into(), 4242),
                SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 60000),
            ],
            relay_url: Some("https://relay.example".to_string()),
        }
    }

    #[test]
    fn round_trips() {
        let addr = sample();
        let s = encode(&addr).expect("encode");
        let back = decode(&s).expect("decode");
        assert_eq!(addr, back);
    }

    #[test]
    fn tolerates_surrounding_whitespace() {
        let addr = sample();
        let s = encode(&addr).expect("encode");
        let padded = format!("  \n{s}\t ");
        assert_eq!(decode(&padded).expect("decode"), addr);
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode("!!!not base64!!!").is_err());
        // Valid base64 but not a PeerAddr.
        let not_addr = URL_SAFE_NO_PAD.encode([0xffu8; 2]);
        assert!(decode(&not_addr).is_err());
    }
}
