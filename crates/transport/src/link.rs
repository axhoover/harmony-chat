//! The one-shot **device-link** channel (identity v2, docs/identity.md §6.2).
//!
//! The NEW device (`B`) binds a throwaway endpoint with [`LinkListener::bind`]
//! and shows its [`LinkCode`]: that endpoint's address plus a fresh 32-byte
//! one-time secret. The EXISTING device (`A`) takes the code and [`dial`]s it.
//! Both sides then prove knowledge of the secret with a BLAKE3-keyed MAC over a
//! transcript binding BOTH endpoint ids, so:
//!
//! - a dialer without the secret is refused by `B` (wrong code fails closed);
//! - `A` reached the endpoint named in the code (QUIC authenticates the
//!   endpoint key), and that endpoint proved it holds the secret;
//! - a tag cannot be replayed onto another connection, because the transcript
//!   names both endpoint keys.
//!
//! Both screens then show the same 6-digit [`LinkSession::confirmation`]. It is
//! the guard against someone who saw the code dialing `B` first: `B`'s user
//! confirms the numbers match before accepting anything `A` sends.
//!
//! After the handshake the session is a plain length-prefixed message pipe
//! ([`LinkSession::send`] / [`LinkSession::recv`]); what travels on it (the
//! device key, the certificate, the root, the history) is the caller's concern.
//! The listener accepts exactly ONE connection and expires after its timeout.

use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, SecretKey};
use serde::{Deserialize, Serialize};

use crate::config::{NetMode, PeerAddr};
use crate::error::TransportError;
use crate::iroh::{bind_endpoint, endpoint_peer_addr};

/// ALPN of the device-link channel. Only the throwaway link endpoint speaks it.
pub const LINK_ALPN: &[u8] = b"harmony/link/1";

/// Domain separation for the link transcript.
const LINK_DOMAIN: &[u8] = b"harmony-link:v1\0";

/// How long a link code stays valid (docs/identity.md §6.2).
pub const LINK_CODE_TTL: Duration = Duration::from_secs(5 * 60);

/// Bound on the handshake itself once a connection exists (anti-slow-loris).
const LINK_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// How long [`LinkListener::bind`] waits for a home relay in
/// [`NetMode::Internet`], so the code carries a relay url.
const LINK_ONLINE_WAIT: Duration = Duration::from_secs(5);

/// Upper bound on one message on the link (the history handoff is chunked by
/// the caller below this).
pub const MAX_LINK_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// QUIC close code for a link that ended normally.
const LINK_CLOSE_OK: u32 = 0;
/// QUIC close code for a link refused in the handshake.
const LINK_CLOSE_REFUSED: u32 = 1;

/// What the new device shows and the existing device enters: the listener's
/// address and the one-time secret. Serializable so the caller picks the text
/// encoding (`harmony://link/...`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkCode {
    /// The listener endpoint's address.
    pub addr: PeerAddr,
    /// The one-time secret both sides MAC the transcript with.
    pub secret: [u8; 32],
}

/// The new device's single-use link endpoint.
pub struct LinkListener {
    endpoint: Endpoint,
    secret: [u8; 32],
}

impl std::fmt::Debug for LinkListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkListener")
            .field("endpoint", &self.endpoint.id())
            .finish_non_exhaustive()
    }
}

impl LinkListener {
    /// Bind a fresh endpoint (ephemeral key) and draw a fresh secret.
    pub async fn bind(mode: NetMode) -> Result<Self, TransportError> {
        let endpoint = bind_endpoint(mode, SecretKey::generate(), vec![LINK_ALPN.to_vec()]).await?;
        if mode == NetMode::Internet {
            // Best effort: a code without a relay url still works on a LAN.
            let _ = tokio::time::timeout(LINK_ONLINE_WAIT, endpoint.online()).await;
        }
        Ok(Self {
            endpoint,
            secret: SecretKey::generate().to_bytes(),
        })
    }

    /// The code to show the user.
    pub fn code(&self) -> LinkCode {
        LinkCode {
            addr: endpoint_peer_addr(&self.endpoint),
            secret: self.secret,
        }
    }

    /// Wait (up to `timeout`) for ONE dialer and run the handshake with it.
    /// Consumes the listener: whatever happens, the code is spent.
    pub async fn accept(self, timeout: Duration) -> Result<LinkSession, TransportError> {
        let result = tokio::time::timeout(timeout, self.accept_inner()).await;
        match result {
            Ok(Ok(session)) => Ok(session),
            Ok(Err(e)) => {
                self.endpoint.close().await;
                Err(e)
            }
            Err(_) => {
                self.endpoint.close().await;
                Err(TransportError::Link("link code expired".to_string()))
            }
        }
    }

    async fn accept_inner(&self) -> Result<LinkSession, TransportError> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| TransportError::Link("link endpoint closed".to_string()))?;
        let connection = incoming.await.map_err(link_err)?;
        let dialer = *connection.remote_id().as_bytes();
        let listener = *self.endpoint.id().as_bytes();
        let transcript = transcript(&dialer, &listener);
        let handshake = async {
            let (mut send, mut recv) = connection.accept_bi().await.map_err(link_err)?;
            let tag = read_framed(&mut recv, 32).await?;
            if !tag_matches(&self.secret, ROLE_DIALER, &transcript, &tag) {
                return Err(TransportError::Link("wrong link code".to_string()));
            }
            write_framed(
                &mut send,
                mac(&self.secret, ROLE_LISTENER, &transcript).as_bytes(),
            )
            .await?;
            Ok::<_, TransportError>((send, recv))
        };
        match tokio::time::timeout(LINK_HANDSHAKE_TIMEOUT, handshake).await {
            Ok(Ok((send, recv))) => Ok(LinkSession {
                endpoint: self.endpoint.clone(),
                connection,
                send,
                recv,
                confirmation: confirmation(&self.secret, &transcript),
            }),
            Ok(Err(e)) => {
                connection.close(LINK_CLOSE_REFUSED.into(), b"refused");
                Err(e)
            }
            Err(_) => {
                connection.close(LINK_CLOSE_REFUSED.into(), b"timeout");
                Err(TransportError::Link("link handshake timed out".to_string()))
            }
        }
    }
}

/// Dial a link code from the existing device and run the handshake. Binds its
/// own throwaway endpoint (ephemeral key), so the main transport's endpoint id
/// never appears on the link.
pub async fn dial(mode: NetMode, code: &LinkCode) -> Result<LinkSession, TransportError> {
    let endpoint = bind_endpoint(mode, SecretKey::generate(), Vec::new()).await?;
    match dial_inner(&endpoint, code).await {
        Ok(session) => Ok(session),
        Err(e) => {
            endpoint.close().await;
            Err(e)
        }
    }
}

async fn dial_inner(endpoint: &Endpoint, code: &LinkCode) -> Result<LinkSession, TransportError> {
    let addr = code.addr.to_endpoint_addr()?;
    let handshake = async {
        let connection = endpoint.connect(addr, LINK_ALPN).await.map_err(link_err)?;
        let dialer = *endpoint.id().as_bytes();
        let listener = *connection.remote_id().as_bytes();
        if listener != code.addr.endpoint_pubkey {
            return Err(TransportError::Link(
                "reached the wrong endpoint".to_string(),
            ));
        }
        let transcript = transcript(&dialer, &listener);
        let (mut send, mut recv) = connection.open_bi().await.map_err(link_err)?;
        write_framed(
            &mut send,
            mac(&code.secret, ROLE_DIALER, &transcript).as_bytes(),
        )
        .await?;
        let tag = read_framed(&mut recv, 32).await?;
        if !tag_matches(&code.secret, ROLE_LISTENER, &transcript, &tag) {
            connection.close(LINK_CLOSE_REFUSED.into(), b"refused");
            return Err(TransportError::Link(
                "the other device did not prove the code".to_string(),
            ));
        }
        Ok(LinkSession {
            endpoint: endpoint.clone(),
            connection,
            send,
            recv,
            confirmation: confirmation(&code.secret, &transcript),
        })
    };
    tokio::time::timeout(LINK_HANDSHAKE_TIMEOUT, handshake)
        .await
        .map_err(|_| TransportError::Link("could not reach the other device".to_string()))?
}

/// An authenticated link between the two devices.
pub struct LinkSession {
    endpoint: Endpoint,
    connection: Connection,
    send: SendStream,
    recv: RecvStream,
    confirmation: u32,
}

impl std::fmt::Debug for LinkSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkSession")
            .field("endpoint", &self.endpoint.id())
            .finish_non_exhaustive()
    }
}

impl LinkSession {
    /// The 6-digit number both devices show, zero-padded.
    pub fn confirmation(&self) -> String {
        format!("{:06}", self.confirmation)
    }

    /// Send one message.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        if payload.len() > MAX_LINK_MESSAGE_BYTES {
            return Err(TransportError::Link("link message too large".to_string()));
        }
        write_framed(&mut self.send, payload).await
    }

    /// Receive one message (at most [`MAX_LINK_MESSAGE_BYTES`]).
    pub async fn recv(&mut self) -> Result<Vec<u8>, TransportError> {
        read_framed(&mut self.recv, MAX_LINK_MESSAGE_BYTES).await
    }

    /// Finish our stream, wait briefly for the peer to finish theirs, and close
    /// the throwaway endpoint.
    pub async fn close(mut self) {
        let _ = self.send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.recv.read_to_end(0)).await;
        self.connection.close(LINK_CLOSE_OK.into(), b"done");
        self.endpoint.close().await;
    }
}

const ROLE_DIALER: &[u8] = b"dialer";
const ROLE_LISTENER: &[u8] = b"listener";

/// The transcript both sides MAC: domain ‖ dialer endpoint ‖ listener endpoint.
fn transcript(dialer: &[u8; 32], listener: &[u8; 32]) -> Vec<u8> {
    let mut t = Vec::with_capacity(LINK_DOMAIN.len() + 64);
    t.extend_from_slice(LINK_DOMAIN);
    t.extend_from_slice(dialer);
    t.extend_from_slice(listener);
    t
}

fn mac(secret: &[u8; 32], role: &[u8], transcript: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new_keyed(secret);
    hasher.update(role);
    hasher.update(transcript);
    hasher.finalize()
}

/// Constant-time tag check (`blake3::Hash`'s `PartialEq<[u8; 32]>` is).
fn tag_matches(secret: &[u8; 32], role: &[u8], transcript: &[u8], tag: &[u8]) -> bool {
    match <[u8; 32]>::try_from(tag) {
        Ok(tag) => mac(secret, role, transcript) == tag,
        Err(_) => false,
    }
}

/// The 6-digit confirmation number. Derived from the secret AND both endpoint
/// ids, so a third party who dialed with a stolen code lands on a different
/// number than the real existing device would (its endpoint id differs).
fn confirmation(secret: &[u8; 32], transcript: &[u8]) -> u32 {
    let hash = mac(secret, b"confirm", transcript);
    let mut first = [0u8; 8];
    first.copy_from_slice(&hash.as_bytes()[..8]);
    // Bias from `mod 10^6` over 2^64 is < 2^-44: negligible.
    (u64::from_be_bytes(first) % 1_000_000) as u32
}

fn link_err(e: impl std::fmt::Display) -> TransportError {
    TransportError::Link(e.to_string())
}

async fn write_framed(send: &mut SendStream, payload: &[u8]) -> Result<(), TransportError> {
    let len = u32::try_from(payload.len())
        .map_err(|_| TransportError::Link("link message too large".to_string()))?;
    send.write_all(&len.to_be_bytes()).await.map_err(link_err)?;
    send.write_all(payload).await.map_err(link_err)
}

async fn read_framed(recv: &mut RecvStream, max: usize) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await.map_err(link_err)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max {
        return Err(TransportError::Link(format!(
            "link message too large: {len} > {max}"
        )));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await.map_err(link_err)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn tags_bind_role_secret_and_both_endpoints() {
        let secret = [7u8; 32];
        let t = transcript(&[1; 32], &[2; 32]);
        let tag = mac(&secret, ROLE_DIALER, &t);
        assert!(tag_matches(&secret, ROLE_DIALER, &t, tag.as_bytes()));
        assert!(!tag_matches(&secret, ROLE_LISTENER, &t, tag.as_bytes()));
        assert!(!tag_matches(&[8; 32], ROLE_DIALER, &t, tag.as_bytes()));
        let swapped = transcript(&[2; 32], &[1; 32]);
        assert!(!tag_matches(&secret, ROLE_DIALER, &swapped, tag.as_bytes()));
        assert!(!tag_matches(
            &secret,
            ROLE_DIALER,
            &t,
            &tag.as_bytes()[..31]
        ));
    }

    #[test]
    fn confirmation_is_six_digits_and_depends_on_the_dialer() {
        let secret = [7u8; 32];
        let a = confirmation(&secret, &transcript(&[1; 32], &[2; 32]));
        let b = confirmation(&secret, &transcript(&[3; 32], &[2; 32]));
        assert!(a < 1_000_000 && b < 1_000_000);
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn loopback_link_agrees_and_carries_messages() {
        let listener = LinkListener::bind(NetMode::Local).await.unwrap();
        let code = listener.code();
        let accept = tokio::spawn(async move { listener.accept(Duration::from_secs(10)).await });
        let mut a = dial(NetMode::Local, &code).await.unwrap();
        let mut b = accept.await.unwrap().unwrap();
        assert_eq!(a.confirmation(), b.confirmation());
        assert_eq!(a.confirmation().len(), 6);

        b.send(b"offer").await.unwrap();
        assert_eq!(a.recv().await.unwrap(), b"offer");
        a.send(&vec![9u8; 100_000]).await.unwrap();
        assert_eq!(b.recv().await.unwrap().len(), 100_000);
        let closing = tokio::spawn(b.close());
        a.close().await;
        closing.await.unwrap();
    }

    #[tokio::test]
    async fn a_wrong_secret_fails_closed_on_both_sides() {
        let listener = LinkListener::bind(NetMode::Local).await.unwrap();
        let mut code = listener.code();
        code.secret[0] ^= 1;
        let accept = tokio::spawn(async move { listener.accept(Duration::from_secs(10)).await });
        assert!(dial(NetMode::Local, &code).await.is_err());
        assert!(accept.await.unwrap().is_err(), "the code is spent");
    }

    #[tokio::test]
    async fn an_unused_code_expires() {
        let listener = LinkListener::bind(NetMode::Local).await.unwrap();
        let err = listener
            .accept(Duration::from_millis(50))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("expired"));
    }
}
