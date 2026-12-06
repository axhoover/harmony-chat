//! The iroh `ProtocolHandler`s (direct / profile / media) and the mutual
//! attestation handshake that gates the media carrier. Each handler holds only
//! shared `Arc` state passed in by `IrohTransport`; none names the transport itself.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use harmony_attestation::{
    Attestation, AttestationHandshake, AttestationSigner, AttestedPeer, ChallengeSource,
    HandshakeOut, VerifiedBindings, VerifiedDevice, CHALLENGE_LEN,
};
use harmony_core_types::{DeviceId, IdentityId};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::SecretKey;
use tokio::sync::mpsc;

use crate::error::TransportError;
use crate::{lock, DIRECT_ACK, MAX_DIRECT_BYTES, MAX_HANDSHAKE_MSG_BYTES, MAX_MEDIA_FRAME_BYTES};

/// An inbound, directly-addressed opaque blob, tagged with the transport-level
/// sender that delivered it over [`DIRECT_ALPN`].
///
/// As with [`IncomingFrame::sender`], `sender` is the raw iroh endpoint
/// public-key bytes — a transport id, NOT a messaging [`IdentityId`]. Do not
/// treat it as authentication; the payload (and any reply-to address inside it)
/// is what the higher layer routes on.
///
/// [`IdentityId`]: harmony_core_types::IdentityId
#[derive(Clone, Debug)]
pub struct DirectFrame {
    /// Raw iroh endpoint public-key bytes of the sender.
    pub sender: [u8; 32],
    /// The opaque payload, exactly as sent.
    pub payload: Vec<u8>,
}

/// [`ProtocolHandler`] for [`DIRECT_ALPN`]: accepts one bidirectional stream per
/// connection, reads the whole payload, fans it into the shared direct-inbox
/// channel, then acks so the sender can close cleanly.
#[derive(Debug, Clone)]
pub(crate) struct DirectProtocol {
    pub(crate) inbox: mpsc::Sender<DirectFrame>,
}

impl ProtocolHandler for DirectProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let sender = *connection.remote_id().as_bytes();
        let (mut send, mut recv) = connection
            .accept_bi()
            .await
            .map_err(AcceptError::from_err)?;
        let payload = recv
            .read_to_end(MAX_DIRECT_BYTES)
            .await
            .map_err(AcceptError::from_err)?;
        // Consumer gone -> drop the frame; nothing else to do.
        let _ = self.inbox.send(DirectFrame { sender, payload }).await;
        send.write_all(DIRECT_ACK)
            .await
            .map_err(AcceptError::from_err)?;
        send.finish().map_err(AcceptError::from_err)?;
        // Let the peer read the ack and close before we drop the connection.
        connection.closed().await;
        Ok(())
    }
}

/// Shared map of records we will answer profile pulls with: `IdentityId` bytes ->
/// opaque postcard `ProfileRecord` bytes. The higher layer (runner) populates it
/// via [`IrohTransport::publish_profile_record`]; the [`ProfileProtocol`] reads it.
pub(crate) type ServedProfiles = Arc<Mutex<HashMap<[u8; 32], Vec<u8>>>>;

/// [`ProtocolHandler`] for [`PROFILE_ALPN`]: reads a 32-byte identity request and
/// writes back that identity's latest record bytes (1-byte present-marker, then
/// the opaque postcard bytes) or a single `0` byte for "unknown". Transport never
/// parses the record — it serves opaque bytes only, and NEVER avatar bytes.
#[derive(Debug, Clone)]
pub(crate) struct ProfileProtocol {
    pub(crate) records: ServedProfiles,
}

impl ProtocolHandler for ProfileProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let (mut send, mut recv) = connection
            .accept_bi()
            .await
            .map_err(AcceptError::from_err)?;
        let request = recv.read_to_end(32).await.map_err(AcceptError::from_err)?;
        let mut response = Vec::new();
        if let Ok(identity) = <[u8; 32]>::try_from(request.as_slice()) {
            match lock(&self.records).get(&identity).cloned() {
                Some(bytes) => {
                    response.push(1);
                    response.extend_from_slice(&bytes);
                }
                None => response.push(0),
            }
        } else {
            // Malformed request length: answer "unknown" rather than erroring.
            response.push(0);
        }
        send.write_all(&response)
            .await
            .map_err(AcceptError::from_err)?;
        send.finish().map_err(AcceptError::from_err)?;
        connection.closed().await;
        Ok(())
    }
}

// === Real-time media carrier (MEDIA_ALPN) ===

/// The injected attestation signer, held as a `'static` trait object so one
/// signer is shared across the [`MEDIA_ALPN`] handler and every media dial. The
/// real impl is `harmony-identity`'s keystore-derived signer; only plain bytes
/// (the hybrid `SignatureKey` and signature `Vec<u8>`) cross between this crate
/// and that signer (NEVER an iroh/noq key or signature type), so transport stays
/// off whatever `ed25519-dalek` major iroh/noq resolve.
pub type DynSigner = Arc<dyn AttestationSigner + Send + Sync>;

/// An inbound media frame, tagged with the AUTHENTICATED sending device.
///
/// Unlike [`IncomingFrame::sender`] / [`DirectFrame::sender`] (raw, self-asserted
/// transport ids), `sender` here is the device PROVEN by the connection's mutual
/// attestation handshake — the `EndpointId` ↔ device binding (RFC 9605 §7.2) that
/// `Engine::handle_media_inbound` needs to enforce its per-sender SFrame check (each
/// device is its own MLS leaf, so its own KID). A frame is only ever emitted on an
/// attested connection, so the device and its account are trustworthy, not claims.
#[derive(Clone, Debug)]
pub struct MediaInbound {
    /// The attested device that sent the frame.
    pub sender: DeviceId,
    /// The account that device belongs to (from its verified credential).
    pub identity: IdentityId,
    /// The opaque (already-encrypted) frame payload, exactly as sent.
    pub frame: Vec<u8>,
}

/// A live, attested OUTBOUND media connection to one peer (we send, the peer
/// receives), plus its bounded in-flight send streams.
pub(crate) struct MediaConn {
    /// The dialed QUIC connection (one DIRECTION).
    pub(crate) connection: Connection,
    /// The peer's authenticated endpoint id, kept so [`IrohTransport::disconnect_media`]
    /// can forget the binding on teardown.
    pub(crate) endpoint_id: [u8; 32],
    /// Retained send streams, oldest first; trimmed to [`MEDIA_MAX_INFLIGHT_STREAMS`]
    /// on each send (oldest reset). Bounds memory under faster-than-link production.
    pub(crate) inflight: VecDeque<SendStream>,
}

/// A [`ChallengeSource`] that mints fresh, unpredictable 32-byte challenges from
/// iroh's CSPRNG (the bytes of a freshly generated endpoint secret), so the media
/// carrier needs no separate RNG dependency. Each value is independent and
/// non-repeating — exactly the freshness the attestation replay guard relies on.
struct EndpointChallenges;

impl ChallengeSource for EndpointChallenges {
    fn fresh_challenge(&mut self) -> [u8; CHALLENGE_LEN] {
        SecretKey::generate().to_bytes()
    }
}

/// Frame one attestation control message: a 4-byte big-endian length prefix then
/// the payload. Pure and deterministic — pinned by the golden handshake test.
pub(crate) fn frame_message(payload: &[u8]) -> Result<Vec<u8>, TransportError> {
    let len = u32::try_from(payload.len()).map_err(|_| TransportError::MediaFrameTooLarge)?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Write one length-prefixed control message to the handshake stream.
async fn write_framed(send: &mut SendStream, payload: &[u8]) -> Result<(), TransportError> {
    let framed = frame_message(payload)?;
    send.write_all(&framed)
        .await
        .map_err(|e| TransportError::MediaAttestation(e.to_string()))
}

/// Read one length-prefixed control message, bounded by `max` bytes.
async fn read_framed(recv: &mut RecvStream, max: usize) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|e| TransportError::MediaAttestation(e.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max {
        return Err(TransportError::MediaAttestation(format!(
            "control message too large: {len} > {max}"
        )));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| TransportError::MediaAttestation(e.to_string()))?;
    Ok(buf)
}

/// Upper bound on how long a single media attestation handshake may take before it
/// is reaped (anti-DoS, MEDIUM). [`run_attestation`] does unbounded framed reads for
/// the peer's challenge + attestation; a slow-loris peer that opens the control
/// bi-stream (unblocking `accept_bi`) but never finishes would otherwise park the
/// accept/dial task FOREVER, so each call site wraps it in a `tokio::time::timeout`
/// of this duration. 10 s is generous for a real handshake even over a relay; the
/// `cfg(test)` value is short so the in-crate stalled-handshake regression test stays
/// snappy. ONE constant so both the inbound-accept and outbound-dial sites agree.
#[cfg(not(test))]
pub(crate) const MEDIA_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
pub(crate) const MEDIA_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(1);

/// Upper bound on concurrent, not-yet-attested INBOUND media handshakes (anti-DoS,
/// DEFERRED.md #101). [`MEDIA_HANDSHAKE_TIMEOUT`] bounds how long each one lives;
/// this bounds how many live at once, so a peer opening connections at rate R can
/// no longer hold ~R x timeout accept tasks (and their sockets) on a public
/// endpoint. A connection that arrives while every slot is taken is CLOSED at once
/// (reason [`MEDIA_HANDSHAKE_BUSY`]) rather than queued, because queueing would park
/// the very tasks this cap exists to bound. A real call has one handshake per
/// participant, re-dialled on failure, so 32 is far above honest use; a flood can
/// still delay honest handshakes until it stops (liveness, which is out of the
/// threat model), but never exhaust the host.
#[cfg(not(test))]
pub(crate) const MAX_CONCURRENT_MEDIA_HANDSHAKES: usize = 32;
#[cfg(test)]
pub(crate) const MAX_CONCURRENT_MEDIA_HANDSHAKES: usize = 2;

/// QUIC close reason for an inbound media connection refused because
/// [`MAX_CONCURRENT_MEDIA_HANDSHAKES`] handshakes are already in flight.
pub(crate) const MEDIA_HANDSHAKE_BUSY: &[u8] = b"media handshake capacity";

/// Run the MUTUAL attestation handshake over a single control bi stream and
/// return the peer's AUTHENTICATED identity, recording the binding in `bindings`.
///
/// Both sides prove AND verify: each draws a fresh challenge, signs its OWN
/// endpoint id under the peer's challenge, and verifies the peer's attestation
/// against the connection's authenticated `remote_id()` and the challenge it
/// chose. The dialer OPENS the control stream (its first write unblocks the
/// accepter's `accept_bi`); the accepter ACCEPTS it. On ANY failure the binding is
/// NOT recorded and the error bubbles — the caller closes the connection.
pub(crate) async fn run_attestation(
    connection: &Connection,
    is_dialer: bool,
    local_endpoint_id: [u8; 32],
    signer: &DynSigner,
    bindings: &Arc<Mutex<VerifiedBindings>>,
) -> Result<VerifiedDevice, TransportError> {
    let peer_endpoint_id = *connection.remote_id().as_bytes();

    let (mut send, mut recv) = if is_dialer {
        connection
            .open_bi()
            .await
            .map_err(|e| TransportError::MediaAttestation(e.to_string()))?
    } else {
        connection
            .accept_bi()
            .await
            .map_err(|e| TransportError::MediaAttestation(e.to_string()))?
    };

    // 1. Our fresh challenge.
    let mut challenges = EndpointChallenges;
    let (mut handshake, out) = AttestationHandshake::start(&mut challenges);
    let my_challenge = match out {
        HandshakeOut::Challenge(challenge) => challenge,
        HandshakeOut::Attestation(_) => {
            return Err(TransportError::MediaAttestation(
                "handshake start did not yield a challenge".to_string(),
            ))
        }
    };
    write_framed(&mut send, &my_challenge).await?;

    // 2. Peer's challenge -> sign our OWN endpoint id under it.
    let peer_challenge_bytes = read_framed(&mut recv, MAX_HANDSHAKE_MSG_BYTES).await?;
    let peer_challenge: [u8; CHALLENGE_LEN] = peer_challenge_bytes
        .as_slice()
        .try_into()
        .map_err(|_| TransportError::MediaAttestation("malformed peer challenge".to_string()))?;
    // `signer.as_ref()` is the `&dyn AttestationSigner` trait object the handshake's
    // `?Sized` generic accepts (an `Arc<dyn _>` is not itself `AttestationSigner`).
    let attestation = match handshake
        .on_peer_challenge(peer_challenge, local_endpoint_id, signer.as_ref())
        .map_err(|e| TransportError::MediaAttestation(e.to_string()))?
    {
        HandshakeOut::Attestation(attestation) => attestation,
        HandshakeOut::Challenge(_) => {
            return Err(TransportError::MediaAttestation(
                "on_peer_challenge did not yield an attestation".to_string(),
            ))
        }
    };
    let attestation_bytes = attestation
        .to_bytes()
        .map_err(|e| TransportError::MediaAttestation(e.to_string()))?;
    write_framed(&mut send, &attestation_bytes).await?;
    let _ = send.finish();

    // 3. Peer's attestation -> verify against its authenticated endpoint + OUR challenge.
    let peer_attestation_bytes = read_framed(&mut recv, MAX_HANDSHAKE_MSG_BYTES).await?;
    let peer_attestation = Attestation::from_bytes(&peer_attestation_bytes)
        .map_err(|e| TransportError::MediaAttestation(e.to_string()))?;
    let device = handshake
        .on_peer_attestation(&peer_attestation, peer_endpoint_id)
        .map_err(|e| TransportError::MediaAttestation(e.to_string()))?;
    if !handshake.is_complete() {
        return Err(TransportError::MediaAttestation(
            "handshake did not complete".to_string(),
        ));
    }

    // Record the authenticated binding (the conflict guard lives inside `record`).
    lock(bindings)
        .record(
            peer_endpoint_id,
            AttestedPeer {
                identity: device.identity.clone(),
                device_key: device.device_key.clone(),
            },
        )
        .map_err(|e| TransportError::MediaAttestation(e.to_string()))?;
    Ok(device)
}

/// [`ProtocolHandler`] for [`MEDIA_ALPN`]: a LONG-LIVED handler (unlike the
/// one-shot [`DirectProtocol`]) that attests the connection ONCE, then receives
/// one media frame per unidirectional stream for the connection's whole life,
/// tagging each with the attested sender identity.
#[derive(Clone)]
pub(crate) struct MediaProtocol {
    pub(crate) inbox: mpsc::Sender<MediaInbound>,
    pub(crate) signer: DynSigner,
    pub(crate) bindings: Arc<Mutex<VerifiedBindings>>,
    pub(crate) local_endpoint_id: [u8; 32],
    /// One permit per in-flight inbound handshake, [`MAX_CONCURRENT_MEDIA_HANDSHAKES`]
    /// in total. Held only while attesting; an attested connection gives it back.
    pub(crate) handshake_slots: Arc<tokio::sync::Semaphore>,
}

// `ProtocolHandler` requires `Debug`, but the injected signer is a trait object
// that is not `Debug` — so hand-roll one that elides it (never logs key material).
impl std::fmt::Debug for MediaProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaProtocol")
            .field("local_endpoint_id", &self.local_endpoint_id)
            .finish_non_exhaustive()
    }
}

impl ProtocolHandler for MediaProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let peer_endpoint_id = *connection.remote_id().as_bytes();

        // 0. Admission (DEFERRED.md #101): take a handshake slot or refuse at once.
        //    Never wait for one — a waiting task is exactly what the cap bounds.
        let Ok(slot) = Arc::clone(&self.handshake_slots).try_acquire_owned() else {
            connection.close(0u32.into(), MEDIA_HANDSHAKE_BUSY);
            return Err(AcceptError::from_err(TransportError::MediaAttestation(
                "too many media handshakes in flight".to_string(),
            )));
        };

        // 1. Mutual attestation (accepter role). This records the authenticated
        //    binding; the returned identity IS `VerifiedBindings::identity_for(
        //    remote_id())` (RFC 9605 §7.2 — what the inbound rail authenticates the
        //    sender by). On ANY failure: close, record nothing, carry no media. The
        //    handshake is BOUNDED by `MEDIA_HANDSHAKE_TIMEOUT` so a slow-loris peer
        //    that opens this stream but stalls cannot park the accept task forever.
        let sender = match tokio::time::timeout(
            MEDIA_HANDSHAKE_TIMEOUT,
            run_attestation(
                &connection,
                false,
                self.local_endpoint_id,
                &self.signer,
                &self.bindings,
            ),
        )
        .await
        {
            Ok(Ok(identity)) => identity,
            Ok(Err(error)) => {
                connection.close(0u32.into(), b"attestation failed");
                return Err(AcceptError::from_err(error));
            }
            Err(_elapsed) => {
                connection.close(0u32.into(), b"attestation timed out");
                return Err(AcceptError::from_err(TransportError::MediaAttestation(
                    "handshake timed out".to_string(),
                )));
            }
        };
        // Attested: the slot covers only the unauthenticated phase, so a long-lived
        // call connection does not hold one.
        drop(slot);

        // 2. One frame per uni stream, tagged with the attested sender, until the
        //    connection closes.
        loop {
            let mut stream = match connection.accept_uni().await {
                Ok(stream) => stream,
                Err(_) => break, // connection closed / errored
            };
            match stream.read_to_end(MAX_MEDIA_FRAME_BYTES).await {
                Ok(frame) => {
                    // Consumer gone -> stop receiving; nothing more to do.
                    if self
                        .inbox
                        .send(MediaInbound {
                            sender: sender.device_id,
                            identity: sender.identity.clone(),
                            frame,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                // Oversize / malformed single frame: drop THIS stream and keep the
                // connection (one bad frame is a liveness loss, not fatal).
                Err(_) => {
                    let _ = stream.stop(0u32.into());
                }
            }
        }

        // 3. Connection gone -> forget the binding (per-connection validity).
        lock(&self.bindings).forget_endpoint(peer_endpoint_id);
        Ok(())
    }
}
