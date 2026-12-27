//! Loopback integration tests (real iroh + attestation + SFrame carrier). No
//! deterministic core here — this exercises the live transport over loopback.

use super::*;
use crate::protocols::{
    frame_message, MAX_CONCURRENT_MEDIA_HANDSHAKES, MEDIA_HANDSHAKE_BUSY, MEDIA_HANDSHAKE_TIMEOUT,
};
use harmony_account::{AccountLog, DeviceCert, DeviceCredential};
use harmony_attestation::{Attestation, AttestationSigner, CHALLENGE_LEN};
use harmony_core_types::{DeviceId, IdentityId};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;

/// Generous wall-clock budget for real-network handshakes in-process. Long
/// enough not to be flaky in CI, short enough that a hang fails loudly.
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// A fixed test topic key. Peers that must meet share the same byte.
fn key(byte: u8) -> TopicKey {
    TopicKey([byte; 32])
}

fn space(name: &str) -> SpaceId {
    SpaceId::from_label(name)
}

// --- Attestation test fixtures (fixed-key signers; deterministic) ---
use harmony_account::harmony_sig::SigningKey;
use harmony_attestation::{encode_message, AttestError};
use harmony_core_types::SignatureKey;

/// A fixed-key, deterministic [`AttestationSigner`] for one device of a fixed
/// account over the seed `seed`, mirroring `harmony-identity`'s real signer — it
/// signs ONLY the domain-tagged attestation message, never arbitrary bytes.
struct FixedSigner {
    key: SigningKey,
    id: IdentityId,
    credential: Vec<u8>,
}

impl FixedSigner {
    fn new(seed: u8) -> Self {
        let root = SigningKey::from_seed(&[seed; 32]);
        let key = SigningKey::from_seed(&[seed.wrapping_add(100); 32]);
        let built = AccountLog::create(&root, [0u8; 32]).and_then(|log| {
            let cert = DeviceCert::issue(&log, &root, key.public().clone(), 0, "test")?;
            let id = log.identity();
            Ok((id, DeviceCredential { log, cert }.to_bytes()?))
        });
        // Fixed seeds always build; an empty credential would only fail verification.
        let (id, credential) = built.unwrap_or((IdentityId([seed; 32]), Vec::new()));
        Self {
            key,
            id,
            credential,
        }
    }

    fn device(&self) -> DeviceId {
        harmony_account::device_id(self.key.public())
    }
}

impl AttestationSigner for FixedSigner {
    fn attest(
        &self,
        endpoint_id: [u8; 32],
        challenge: [u8; 32],
    ) -> Result<Attestation, AttestError> {
        let message = encode_message(endpoint_id, challenge);
        Ok(Attestation {
            credential: self.credential.clone(),
            signature: self.key.sign(&message).map_err(|_| AttestError::Signing)?,
        })
    }
    fn identity(&self) -> IdentityId {
        self.id.clone()
    }
    fn device_key(&self) -> SignatureKey {
        self.key.public().clone()
    }
}

/// A signer that produces a STRUCTURALLY-valid but cryptographically-INVALID
/// attestation (a zero signature under a real device credential), so a verifier
/// rejects it — the "garbled handshake" peer.
struct BadSigner {
    inner: FixedSigner,
}

impl AttestationSigner for BadSigner {
    fn attest(
        &self,
        _endpoint_id: [u8; 32],
        _challenge: [u8; 32],
    ) -> Result<Attestation, AttestError> {
        Ok(Attestation {
            credential: self.inner.credential.clone(),
            signature: vec![0u8; harmony_core_types::SIGNATURE_LEN],
        })
    }
    fn identity(&self) -> IdentityId {
        self.inner.identity()
    }
    fn device_key(&self) -> SignatureKey {
        self.inner.device_key()
    }
}

/// A real (good) injected signer over seed `[seed; 32]`.
fn signer(seed: u8) -> DynSigner {
    Arc::new(FixedSigner::new(seed))
}

/// The device a [`signer`] over `seed` attests as.
fn signer_device(seed: u8) -> DeviceId {
    FixedSigner::new(seed).device()
}

/// Two in-process endpoints, manually bootstrapped to each other, round-trip
/// an opaque frame over space "general".
#[tokio::test]
async fn two_endpoint_round_trip() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;

    let alice_addr = alice.local_peer_addr();
    let bob_addr = bob.local_peer_addr();

    let general = space("general");

    // Each joins, seeding the other as bootstrap. join_channel is
    // non-blocking, so both subscriptions register before either connects.
    alice
        .join_space(&general, &key(1), std::slice::from_ref(&bob_addr))
        .await?;
    bob.join_space(&general, &key(1), std::slice::from_ref(&alice_addr))
        .await?;

    let mut bob_inbox = bob.subscribe();

    // Await connectivity on both sides before broadcasting (no sleeps).
    timeout(TEST_TIMEOUT, alice.wait_joined(&general)).await??;
    timeout(TEST_TIMEOUT, bob.wait_joined(&general)).await??;

    let payload = b"opaque-mls-ciphertext".to_vec();
    alice.broadcast(&general, payload.clone()).await?;

    let frame = timeout(TEST_TIMEOUT, bob_inbox.recv())
        .await?
        .ok_or("inbound channel closed before a frame arrived")?;

    assert_eq!(frame.space, general, "frame tagged with wrong channel");
    assert_eq!(
        frame.bytes, payload,
        "frame bytes were not preserved exactly"
    );
    assert_eq!(
        frame.sender, alice_addr.endpoint_pubkey,
        "frame not tagged with the sender's endpoint key"
    );
    Ok(())
}

/// Two halves of one space that each have a neighbour (what a healed network
/// partition leaves) stay apart: gossip only looks for peers with none left.
/// Asking the overlay to rejoin a remembered member of the other half joins them,
/// so a frame from the far side arrives again.
#[tokio::test]
async fn halves_of_a_space_stay_apart_until_asked_to_rejoin(
) -> Result<(), Box<dyn std::error::Error>> {
    let a = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let b = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let c = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let d = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let general = space("general");
    for (me, other) in [(&a, &b), (&b, &a), (&c, &d), (&d, &c)] {
        me.join_space(&general, &key(1), &[other.local_peer_addr()])
            .await?;
    }
    for t in [&a, &b, &c, &d] {
        timeout(TEST_TIMEOUT, t.wait_joined(&general)).await??;
    }
    let mut a_inbox = a.subscribe();

    // Split: d's broadcast never reaches a.
    d.broadcast(&general, b"from the far side".to_vec()).await?;
    let split = timeout(Duration::from_millis(1500), a_inbox.recv()).await;
    assert!(split.is_err(), "the halves were not apart to begin with");

    // A neighbour already connected and ourselves are never asked again.
    let asked = a
        .rejoin_space_peers(
            &general,
            &[
                a.local_peer_addr(),
                b.local_peer_addr(),
                c.local_peer_addr(),
            ],
        )
        .await?;
    assert_eq!(asked, 1, "only the member of the other half is asked");

    let healed = b"after the rejoin".to_vec();
    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    loop {
        d.broadcast(&general, healed.clone()).await?;
        match timeout(Duration::from_millis(500), a_inbox.recv()).await {
            Ok(Some(frame)) if frame.bytes == healed => break,
            Ok(Some(_)) | Err(_) => {}
            Ok(None) => return Err("inbound channel closed".into()),
        }
        if tokio::time::Instant::now() > deadline {
            return Err("the halves never joined after the rejoin".into());
        }
    }
    Ok(())
}

/// A broadcast of exactly [`MAX_GOSSIP_PAYLOAD_BYTES`] crosses the real
/// iroh-gossip overlay intact: the engine sizes catch-up batches to this bound
/// (DEFERRED.md #103), so it must never exceed what gossip actually delivers.
#[tokio::test]
async fn broadcast_of_the_max_payload_is_delivered() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let alice_addr = alice.local_peer_addr();
    let bob_addr = bob.local_peer_addr();
    let general = space("general");
    alice
        .join_space(&general, &key(1), std::slice::from_ref(&bob_addr))
        .await?;
    bob.join_space(&general, &key(1), std::slice::from_ref(&alice_addr))
        .await?;
    let mut bob_inbox = bob.subscribe();
    timeout(TEST_TIMEOUT, alice.wait_joined(&general)).await??;
    timeout(TEST_TIMEOUT, bob.wait_joined(&general)).await??;

    // Incompressible-looking content so nothing could shortcut the size.
    let payload: Vec<u8> = (0..MAX_GOSSIP_PAYLOAD_BYTES)
        .map(|i| (i.wrapping_mul(31) % 251) as u8)
        .collect();
    alice.broadcast(&general, payload.clone()).await?;
    let frame = timeout(TEST_TIMEOUT, bob_inbox.recv())
        .await?
        .ok_or("inbound channel closed before a frame arrived")?;
    assert_eq!(frame.bytes, payload, "the max-size payload arrives intact");
    Ok(())
}

/// A directly-addressed blob reaches exactly the addressed peer's direct
/// inbox, tagged with the sender's endpoint key, with no gossip topic joined
/// at all.
#[tokio::test]
async fn direct_round_trip() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;

    let alice_addr = alice.local_peer_addr();
    let bob_addr = bob.local_peer_addr();

    let mut bob_direct = bob.subscribe_direct();

    let payload = b"opaque-key-package".to_vec();
    timeout(TEST_TIMEOUT, alice.send_direct(&bob_addr, payload.clone())).await??;

    let frame = timeout(TEST_TIMEOUT, bob_direct.recv())
        .await?
        .ok_or("direct inbox closed before a blob arrived")?;
    assert_eq!(frame.payload, payload, "direct payload not preserved");
    assert_eq!(
        frame.sender, alice_addr.endpoint_pubkey,
        "direct blob not tagged with the sender's endpoint key"
    );
    Ok(())
}

/// A frame broadcast on a space B never joined must not reach B's
/// receiver, which is scoped to "general".
#[tokio::test]
async fn space_isolation() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;

    let alice_addr = alice.local_peer_addr();
    let bob_addr = bob.local_peer_addr();

    let general = space("general");
    let random = space("random");

    // Both share "general"; only Alice also joins "random".
    alice
        .join_space(&general, &key(1), std::slice::from_ref(&bob_addr))
        .await?;
    bob.join_space(&general, &key(1), std::slice::from_ref(&alice_addr))
        .await?;
    alice
        .join_space(&random, &key(1), std::slice::from_ref(&bob_addr))
        .await?;

    let mut bob_inbox = bob.subscribe();

    timeout(TEST_TIMEOUT, alice.wait_joined(&general)).await??;
    timeout(TEST_TIMEOUT, bob.wait_joined(&general)).await??;

    let leaked = b"should-stay-on-random".to_vec();
    let expected = b"belongs-on-general".to_vec();

    // Broadcast the isolated frame first, then a control frame on the shared
    // space. Bob receives the control frame; the "random" frame must never
    // appear, because Bob is not subscribed to that topic at all.
    alice.broadcast(&random, leaked.clone()).await?;
    alice.broadcast(&general, expected.clone()).await?;

    loop {
        let frame = timeout(TEST_TIMEOUT, bob_inbox.recv())
            .await?
            .ok_or("inbound channel closed before the control frame arrived")?;
        assert_ne!(
            frame.bytes, leaked,
            "a frame from an unjoined channel leaked to the general receiver"
        );
        if frame.space == general && frame.bytes == expected {
            break;
        }
    }
    Ok(())
}

/// Broadcasting on a never-joined space surfaces NotJoined, never panics.
#[tokio::test]
async fn broadcast_without_join_is_not_joined() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let general = space("general");

    let err = alice
        .broadcast(&general, b"no-topic-here".to_vec())
        .await
        .expect_err("broadcast on an unjoined channel must fail");

    match err {
        TransportError::NotJoined(got) => assert_eq!(got, general),
        other => panic!("expected NotJoined, got {other:?}"),
    }
    Ok(())
}

/// REPRO (H1): the iroh endpoint key is the *transport identity*. When
/// [`IrohTransport::spawn`] is given `None` (exactly what `harmony-app` passes
/// — see `crates/app/src/main.rs`, `IrohTransport::spawn(net, None)`), each
/// spawn calls `SecretKey::generate()`, so the `EndpointId` (= the Ed25519
/// public key derived from that secret) is DIFFERENT every launch. That is why
/// a restarted peer is undiscoverable to its old peers: they know its previous
/// `EndpointId`, and the connection string it published is now stale. This test
/// fails the moment that instability is removed, documenting the bug.
#[tokio::test]
async fn endpoint_id_is_ephemeral_when_secret_key_is_none() -> Result<(), Box<dyn std::error::Error>>
{
    // Two independent launches with no persisted key — the app's current path.
    let first = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let first_id = first.local_peer_addr().endpoint_pubkey;
    first.shutdown().await;

    let second = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let second_id = second.local_peer_addr().endpoint_pubkey;
    second.shutdown().await;

    assert_ne!(
        first_id, second_id,
        "with secret_key=None the EndpointId is regenerated each launch — a \
             restarted peer is no longer addressable under its previous identity"
    );
    Ok(())
}

/// The fix shape (for the diagnosis, not yet wired into the app): persisting
/// the endpoint secret and feeding it back as `Some(bytes)` yields a STABLE
/// `EndpointId` across launches — so discovery / a published connection string
/// keep resolving to the same peer after a restart. This proves the remedy is
/// purely about key persistence, with no change to the transport surface.
#[tokio::test]
async fn endpoint_id_is_stable_when_secret_key_is_persisted(
) -> Result<(), Box<dyn std::error::Error>> {
    let secret = [7u8; 32];

    let first = IrohTransport::spawn(NetMode::Local, Some(secret), signer(1)).await?;
    let first_id = first.local_peer_addr().endpoint_pubkey;
    first.shutdown().await;

    let second = IrohTransport::spawn(NetMode::Local, Some(secret), signer(1)).await?;
    let second_id = second.local_peer_addr().endpoint_pubkey;
    second.shutdown().await;

    assert_eq!(
        first_id, second_id,
        "the same persisted endpoint secret must yield the same EndpointId \
             across restarts (EndpointId is the deterministic Ed25519 public key)"
    );
    Ok(())
}

/// The per-space connectivity watch reflects CURRENT neighbor presence: it
/// goes `false -> true` when a neighbor appears and `true -> false` when the
/// only neighbor leaves (it does NOT latch). This backs the live connection
/// indicator.
#[tokio::test]
async fn connection_status_tracks_neighbor_up_and_down() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let alice_addr = alice.local_peer_addr();
    let bob_addr = bob.local_peer_addr();
    let general = space("general");

    alice
        .join_space(&general, &key(1), std::slice::from_ref(&bob_addr))
        .await?;
    bob.join_space(&general, &key(1), std::slice::from_ref(&alice_addr))
        .await?;

    let mut status = alice
        .connection_status(&general)
        .ok_or("a joined channel exposes connection status")?;

    // Up: a neighbor appears.
    timeout(TEST_TIMEOUT, status.wait_for(|c| *c)).await??;

    // Down: Bob leaves; Alice's only neighbor goes away, so the watch resets to
    // false — proving the watch is current, not latched.
    bob.shutdown().await;
    drop(bob);
    timeout(TEST_TIMEOUT, status.wait_for(|c| !*c)).await??;

    Ok(())
}

/// serve_blob on one endpoint, fetch_blob from a second: the bytes come back
/// byte-identical and their BLAKE3 equals the returned content hash.
#[tokio::test]
async fn serve_then_fetch_blob_round_trips() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let alice_addr = alice.local_peer_addr();

    let payload = b"normalized-avatar-bytes".repeat(10);
    let hash = alice.serve_blob(payload.clone()).await?;
    assert_eq!(
        &hash,
        blake3::hash(&payload).as_bytes(),
        "serve_blob returns the BLAKE3 content hash"
    );

    let len = payload.len() as u32;
    let fetched = timeout(TEST_TIMEOUT, bob.fetch_blob(&alice_addr, hash, len)).await??;
    assert_eq!(fetched, payload, "fetched bytes are byte-identical");
    assert_eq!(
        blake3::hash(&fetched).as_bytes(),
        &hash,
        "fetched bytes hash to the requested hash"
    );
    Ok(())
}

/// serve_blob a file-sized payload on one endpoint, fetch_file from a second:
/// the larger file cap is honoured and the bytes round-trip byte-identically.
#[tokio::test]
async fn serve_then_fetch_file_round_trips() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let alice_addr = alice.local_peer_addr();

    // ~512 KiB — well over the avatar cap, well under the file cap.
    let payload = b"file-attachment-bytes".repeat(25_000);
    let hash = alice.serve_blob(payload.clone()).await?;

    let len = payload.len() as u64;
    let mut reports = Vec::new();
    timeout(
        TEST_TIMEOUT,
        bob.fetch_file(&alice_addr, hash, len, |n| reports.push(n)),
    )
    .await??;
    // The fetch lands in the local store; nothing was handed back in memory.
    assert!(
        bob.has_blob(hash).await,
        "the fetched blob is held completely"
    );
    let fetched = bob
        .read_blob(hash)
        .await
        .ok_or("fetched blob is readable")?;
    assert_eq!(fetched, payload, "fetched file bytes are byte-identical");
    assert_eq!(blake3::hash(&fetched).as_bytes(), &hash);
    // Progress is cumulative, never decreasing, and never past the committed size.
    assert!(!reports.is_empty(), "a remote fetch reports progress");
    assert!(reports.windows(2).all(|w| w[0] <= w[1]), "{reports:?}");
    assert!(reports.iter().all(|&n| n <= len), "{reports:?}");
    Ok(())
}

/// A `FileRef` that UNDERSTATES the blob's size cannot make us pull the whole blob:
/// the fetch aborts once more than the committed size has arrived, and the blob is
/// not held completely afterwards.
#[tokio::test]
async fn fetch_file_aborts_past_the_committed_size() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let payload = b"understated".repeat(50_000);
    let hash = alice.serve_blob(payload.clone()).await?;

    let lie = 1_024;
    let result = timeout(
        TEST_TIMEOUT,
        bob.fetch_file(&alice.local_peer_addr(), hash, lie, |_| {}),
    )
    .await?;
    assert!(
        matches!(result, Err(TransportError::BlobLength { .. })),
        "{result:?}"
    );
    assert!(
        !bob.has_blob(hash).await,
        "the oversize blob was not completed"
    );
    Ok(())
}

/// read_blob_range serves EXACTLY the requested byte span (start / middle / tail),
/// clamps a past-EOF request to the blob, and returns None for an absent blob —
/// the deterministic proof the read is genuinely ranged (not whole-then-slice).
#[tokio::test]
async fn read_blob_range_returns_exact_spans() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;

    // ~5000 bytes spanning several bao chunks, each byte distinct mod 256 so a
    // wrong offset/length is caught (not just a length check).
    let payload: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
    let total = payload.len() as u64;
    let hash = alice.serve_blob(payload.clone()).await?;

    // Start of the blob.
    let head = alice.read_blob_range(hash, 0, 100).await?.expect("present");
    assert_eq!(head, &payload[0..100], "head range");

    // A middle span crossing a chunk boundary (1024).
    let mid = alice
        .read_blob_range(hash, 1000, 200)
        .await?
        .expect("present");
    assert_eq!(mid, &payload[1000..1200], "middle range");

    // The tail, open-ended past the requested length → clamped to EOF.
    let tail = alice
        .read_blob_range(hash, total - 50, 9999)
        .await?
        .expect("present");
    assert_eq!(tail, &payload[(total as usize - 50)..], "tail range");

    // A span starting at EOF (and one wholly past it) reads nothing, but the blob
    // is present so it is Some(empty), not None.
    let at_eof = alice
        .read_blob_range(hash, total, 100)
        .await?
        .expect("present");
    assert!(at_eof.is_empty(), "offset at EOF yields no bytes");
    let past_eof = alice
        .read_blob_range(hash, total + 1000, 100)
        .await?
        .expect("present");
    assert!(past_eof.is_empty(), "offset past EOF yields no bytes");

    // A zero-length read of a present blob is an empty span, not None.
    let zero = alice.read_blob_range(hash, 0, 0).await?.expect("present");
    assert!(zero.is_empty(), "zero-length read");

    // An absent blob is None, never a panic.
    assert!(
        alice.read_blob_range([9u8; 32], 0, 100).await?.is_none(),
        "absent blob is None"
    );
    Ok(())
}

/// fetch_file rejects a commitment over the file cap up front, never streaming.
#[tokio::test]
async fn fetch_file_rejects_oversize_commitment() -> Result<(), Box<dyn std::error::Error>> {
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let result = bob
        .fetch_file(
            &alice.local_peer_addr(),
            [7u8; 32],
            harmony_core_types::MAX_FILE_BYTES + 1,
            |_| {},
        )
        .await;
    assert!(matches!(result, Err(TransportError::BlobLength { .. })));
    Ok(())
}

/// fetch_blob of a hash no provider holds returns a typed error, never a hang
/// or panic.
#[tokio::test]
async fn fetch_unknown_blob_is_typed_error() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let alice_addr = alice.local_peer_addr();

    let result = timeout(TEST_TIMEOUT, bob.fetch_blob(&alice_addr, [9u8; 32], 16)).await?;
    assert!(
        matches!(result, Err(TransportError::Blob(_))),
        "unknown hash must be a typed Blob error, got {result:?}"
    );
    Ok(())
}

/// fetch_blob whose expected length disagrees with the served blob is rejected
/// with [`TransportError::BlobLength`].
#[tokio::test]
async fn fetch_blob_rejects_wrong_expected_len() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let alice_addr = alice.local_peer_addr();

    let payload = b"some-bytes".to_vec();
    let hash = alice.serve_blob(payload.clone()).await?;
    let wrong = payload.len() as u32 + 1;
    let result = timeout(TEST_TIMEOUT, bob.fetch_blob(&alice_addr, hash, wrong)).await?;
    assert!(
        matches!(result, Err(TransportError::BlobLength { .. })),
        "a length mismatch must be rejected, got {result:?}"
    );
    Ok(())
}

/// A profile pull returns the published record bytes for a known identity and
/// `None` for an unknown one — and never carries avatar bytes.
#[tokio::test]
async fn profile_pull_round_trips_and_unknown_is_none() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let alice_addr = alice.local_peer_addr();

    let id = [3u8; 32];
    let record = b"opaque-postcard-profile-record".to_vec();
    alice.publish_profile_record(id, record.clone());

    let got = timeout(TEST_TIMEOUT, bob.fetch_profile(&alice_addr, id)).await??;
    assert_eq!(got, Some(record), "published record is returned verbatim");

    let none = timeout(TEST_TIMEOUT, bob.fetch_profile(&alice_addr, [4u8; 32])).await??;
    assert_eq!(none, None, "an unknown identity yields None");
    Ok(())
}

/// The topic derivation is deterministic per (name, key), distinct across
/// names AND across keys, and pinned to a known-answer vector so an accidental
/// change to the derivation (which would split every space) fails loudly — no
/// network needed.
#[test]
fn topic_derivation_is_deterministic_and_distinct() {
    let a1 = space_topic(&space("general"), &key(1));
    let a2 = space_topic(&space("general"), &key(1));
    let other_name = space_topic(&space("random"), &key(1));
    let other_key = space_topic(&space("general"), &key(2));
    assert_eq!(a1.as_bytes(), a2.as_bytes(), "same name+key -> same topic");
    assert_ne!(
        a1.as_bytes(),
        other_name.as_bytes(),
        "different name -> different topic"
    );
    assert_ne!(
        a1.as_bytes(),
        other_key.as_bytes(),
        "same name, different key -> different topic (#105)"
    );

    // The topic is NOT the old guessable name-only BLAKE3(v1 domain || name).
    let mut guess = blake3::Hasher::new();
    guess.update(b"harmony-channel-topic:v1\0");
    guess.update(b"general");
    assert_ne!(a1.as_bytes(), guess.finalize().as_bytes());

    // Known answer: BLAKE3-keyed([1; 32], "harmony-space-topic:v3\0" ||
    // SpaceId::from_label("general")), i.e. "general" zero-padded to 32 bytes.
    assert_eq!(
        hex(a1.as_bytes()),
        "79bafd95a729cd41a4531fd1b91976f4d2e3688282981f7d4d837fced9ebcf68",
        "the topic derivation changed: every peer must agree on it"
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Two endpoints that bootstrap each other on the SAME space name but hold
/// DIFFERENT topic keys never become gossip neighbours and never see each
/// other's frames — the #105 property: knowing (or guessing) a space's name
/// and a peer's address is not enough to reach its overlay.
#[tokio::test]
async fn same_name_different_key_never_meets() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let alice_addr = alice.local_peer_addr();
    let bob_addr = bob.local_peer_addr();
    let general = space("general");

    alice
        .join_space(&general, &key(1), std::slice::from_ref(&bob_addr))
        .await?;
    bob.join_space(&general, &key(2), std::slice::from_ref(&alice_addr))
        .await?;
    let mut bob_inbox = bob.subscribe();

    // A matching pair joins well inside this window on loopback (see
    // `two_endpoint_round_trip`); a mismatched pair must not join at all.
    let window = Duration::from_secs(3);
    assert!(
        timeout(window, alice.wait_joined(&general)).await.is_err(),
        "peers on different topic keys became gossip neighbours"
    );
    assert!(
        timeout(window, bob.wait_joined(&general)).await.is_err(),
        "peers on different topic keys became gossip neighbours"
    );

    // A broadcast with no neighbour may error or be a no-op; either way it must
    // never reach Bob.
    let _ = alice.broadcast(&general, b"private".to_vec()).await;
    assert!(
        timeout(Duration::from_millis(500), bob_inbox.recv())
            .await
            .is_err(),
        "a frame crossed between different topic keys"
    );
    Ok(())
}

// =========================================================================
// Real-time media carrier (MEDIA_ALPN) — loopback, real attestation.
// Alice = signer(1), Bob = signer(2), Carol = signer(3).
// =========================================================================

/// 1. Attested round-trip: a frame Alice sends arrives at Bob tagged with
///    Alice's ATTESTED identity (proving the binding works).
#[tokio::test]
async fn media_attested_round_trip() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(2)).await?;
    let bob_addr = bob.local_peer_addr();
    let alice_id = signer_device(1);
    let bob_id = signer_device(2);

    let mut bob_media = bob.subscribe_media();
    timeout(TEST_TIMEOUT, alice.connect_media(&bob_addr, bob_id)).await??;

    let payload = b"opaque-sframe-ciphertext".to_vec();
    timeout(
        TEST_TIMEOUT,
        alice.send_media_frame(bob_id, payload.clone()),
    )
    .await??;

    let inbound = timeout(TEST_TIMEOUT, bob_media.recv())
        .await?
        .ok_or("media inbox closed before a frame arrived")?;
    assert_eq!(
        inbound.sender, alice_id,
        "frame tagged with the ATTESTED sender identity, not a raw transport id"
    );
    assert_eq!(inbound.frame, payload, "frame bytes preserved exactly");
    Ok(())
}

/// 1b. `media_rtt` reports `Some(rtt)` for an attested, connected peer and `None`
///     for a peer we hold no media connection to — the read backing the call-scoped
///     per-participant ping (free, no extra traffic).
#[tokio::test]
async fn media_rtt_some_when_connected_none_otherwise() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(2)).await?;
    let bob_addr = bob.local_peer_addr();
    let bob_id = signer_device(2);

    // Before any media connection, there is nothing to measure.
    assert_eq!(
        alice.media_rtt(&bob_id),
        None,
        "no media connection yet -> no RTT"
    );

    timeout(TEST_TIMEOUT, alice.connect_media(&bob_addr, bob_id)).await??;

    assert!(
        alice.media_rtt(&bob_id).is_some(),
        "an attested, connected peer yields an RTT estimate"
    );
    // A peer we never connected to stays None.
    assert_eq!(
        alice.media_rtt(&signer_device(9)),
        None,
        "an absent peer yields None"
    );
    Ok(())
}

/// 2. Multiple frames on one connection all arrive whole, including a ~64 KB
///    screen-keyframe-sized frame (one stream per frame -> no fragmentation).
///    Cross-stream order is not guaranteed by QUIC, so assert the SET arrives.
#[tokio::test]
async fn media_multi_frame_and_large_frame_intact() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(2)).await?;
    let bob_addr = bob.local_peer_addr();
    let bob_id = signer_device(2);

    let mut bob_media = bob.subscribe_media();
    timeout(TEST_TIMEOUT, alice.connect_media(&bob_addr, bob_id)).await??;

    let frames: Vec<Vec<u8>> = vec![
        b"frame-a".to_vec(),
        b"frame-b".to_vec(),
        b"frame-c".to_vec(),
        vec![0x5a; 64 * 1024], // ~64 KB simulated screen keyframe
    ];
    for frame in &frames {
        timeout(TEST_TIMEOUT, alice.send_media_frame(bob_id, frame.clone())).await??;
    }

    let mut received: Vec<Vec<u8>> = Vec::new();
    for _ in 0..frames.len() {
        let inbound = timeout(TEST_TIMEOUT, bob_media.recv())
            .await?
            .ok_or("media inbox closed before all frames arrived")?;
        received.push(inbound.frame);
    }
    for frame in &frames {
        assert!(
            received.contains(frame),
            "every sent frame arrives whole (large frame intact, no fragmentation)"
        );
    }
    Ok(())
}

/// 3. Dialing the right address but the WRONG expected identity is rejected
///    with MediaIdentityMismatch; no connection is cached.
#[tokio::test]
async fn media_identity_mismatch_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(2)).await?;
    let bob_addr = bob.local_peer_addr();
    let wrong = signer_device(3); // not Bob's identity (2)

    let err = timeout(TEST_TIMEOUT, alice.connect_media(&bob_addr, wrong))
        .await?
        .expect_err("a wrong expected identity must be rejected");
    assert!(
        matches!(err, TransportError::MediaIdentityMismatch),
        "expected MediaIdentityMismatch, got {err:?}"
    );

    // No connection was cached for the (mismatched) identity.
    let send_err = alice
        .send_media_frame(wrong, b"x".to_vec())
        .await
        .expect_err("no connection should have been cached");
    assert!(matches!(send_err, TransportError::NoMediaConnection));
    Ok(())
}

/// 4. A peer that garbles the handshake (invalid attestation) is rejected:
///    connect_media errors, no frame is ever delivered, and the transport keeps
///    running (it can still attest a good peer afterwards).
#[tokio::test]
async fn media_attestation_failure_closes_and_survives() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    // Bob's signer produces an invalid attestation.
    let bob_bad: DynSigner = Arc::new(BadSigner {
        inner: FixedSigner::new(2),
    });
    let bob = IrohTransport::spawn(NetMode::Local, None, bob_bad).await?;
    let bob_addr = bob.local_peer_addr();

    let mut bob_media = bob.subscribe_media();
    let err = timeout(
        TEST_TIMEOUT,
        alice.connect_media(&bob_addr, signer_device(2)),
    )
    .await?
    .expect_err("a garbled handshake must fail");
    assert!(
        matches!(err, TransportError::MediaAttestation(_)),
        "expected MediaAttestation, got {err:?}"
    );

    // No MediaInbound is ever emitted on Bob's side.
    let nothing = timeout(Duration::from_millis(300), bob_media.recv()).await;
    assert!(
        nothing.is_err(),
        "no media frame should reach a rejected peer"
    );

    // Alice's transport keeps running: it can still attest a good peer.
    let carol = IrohTransport::spawn(NetMode::Local, None, signer(3)).await?;
    timeout(
        TEST_TIMEOUT,
        alice.connect_media(&carol.local_peer_addr(), signer_device(3)),
    )
    .await??;
    Ok(())
}

/// 5. Bidirectional: each peer dials the other over its OWN connection; both
///    directions deliver with the correct attested sender.
#[tokio::test]
async fn media_bidirectional_attested() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(2)).await?;
    let alice_id = signer_device(1);
    let bob_id = signer_device(2);
    let alice_addr = alice.local_peer_addr();
    let bob_addr = bob.local_peer_addr();

    let mut alice_media = alice.subscribe_media();
    let mut bob_media = bob.subscribe_media();

    timeout(TEST_TIMEOUT, alice.connect_media(&bob_addr, bob_id)).await??;
    timeout(TEST_TIMEOUT, bob.connect_media(&alice_addr, alice_id)).await??;

    timeout(
        TEST_TIMEOUT,
        alice.send_media_frame(bob_id, b"a->b".to_vec()),
    )
    .await??;
    timeout(
        TEST_TIMEOUT,
        bob.send_media_frame(alice_id, b"b->a".to_vec()),
    )
    .await??;

    let at_bob = timeout(TEST_TIMEOUT, bob_media.recv())
        .await?
        .ok_or("bob received nothing")?;
    assert_eq!(at_bob.sender, alice_id);
    assert_eq!(at_bob.frame, b"a->b");

    let at_alice = timeout(TEST_TIMEOUT, alice_media.recv())
        .await?
        .ok_or("alice received nothing")?;
    assert_eq!(at_alice.sender, bob_id);
    assert_eq!(at_alice.frame, b"b->a");
    Ok(())
}

/// 6. Sending to an identity with no attested connection is a typed
///    NoMediaConnection, never a panic.
#[tokio::test]
async fn media_send_before_connect_is_typed_error() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let err = alice
        .send_media_frame(signer_device(2), b"no-conn".to_vec())
        .await
        .expect_err("send without connect must fail");
    assert!(
        matches!(err, TransportError::NoMediaConnection),
        "expected NoMediaConnection, got {err:?}"
    );
    Ok(())
}

/// 7. An over-cap frame is rejected with MediaFrameTooLarge and the connection
///    survives (a subsequent normal frame still arrives).
#[tokio::test]
async fn media_frame_too_large_is_rejected_and_survives() -> Result<(), Box<dyn std::error::Error>>
{
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(2)).await?;
    let bob_addr = bob.local_peer_addr();
    let bob_id = signer_device(2);

    let mut bob_media = bob.subscribe_media();
    timeout(TEST_TIMEOUT, alice.connect_media(&bob_addr, bob_id)).await??;

    let too_big = vec![0u8; MAX_MEDIA_FRAME_BYTES + 1];
    let err = alice
        .send_media_frame(bob_id, too_big)
        .await
        .expect_err("an over-cap frame must be rejected");
    assert!(
        matches!(err, TransportError::MediaFrameTooLarge),
        "expected MediaFrameTooLarge, got {err:?}"
    );

    // The connection is unaffected: a normal frame still arrives.
    let ok = b"still-works".to_vec();
    timeout(TEST_TIMEOUT, alice.send_media_frame(bob_id, ok.clone())).await??;
    let inbound = timeout(TEST_TIMEOUT, bob_media.recv())
        .await?
        .ok_or("connection did not survive the oversize rejection")?;
    assert_eq!(inbound.frame, ok);
    Ok(())
}

/// 8. disconnect_media closes the connection; subsequent sends are
///    NoMediaConnection.
#[tokio::test]
async fn media_disconnect_forgets_connection() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(2)).await?;
    let bob_addr = bob.local_peer_addr();
    let bob_id = signer_device(2);

    let mut bob_media = bob.subscribe_media();
    timeout(TEST_TIMEOUT, alice.connect_media(&bob_addr, bob_id)).await??;
    timeout(
        TEST_TIMEOUT,
        alice.send_media_frame(bob_id, b"pre-disconnect".to_vec()),
    )
    .await??;
    let _ = timeout(TEST_TIMEOUT, bob_media.recv()).await?;

    alice.disconnect_media(bob_id).await;

    let err = alice
        .send_media_frame(bob_id, b"after".to_vec())
        .await
        .expect_err("send after disconnect must fail");
    assert!(
        matches!(err, TransportError::NoMediaConnection),
        "expected NoMediaConnection after disconnect, got {err:?}"
    );
    Ok(())
}

/// 9. Golden: the control-stream message framing encodes to EXACT bytes (pins
///    the wire format — a 4-byte big-endian length prefix then the payload).
#[test]
fn media_handshake_framing_is_golden() -> Result<(), Box<dyn std::error::Error>> {
    // A 32-byte challenge frames to [00 00 00 20] ++ the 32 bytes.
    let challenge = [0xABu8; CHALLENGE_LEN];
    let mut expected_challenge = vec![0, 0, 0, 32];
    expected_challenge.extend_from_slice(&challenge);
    assert_eq!(frame_message(&challenge)?, expected_challenge);

    // A fixed attestation frames to [00 00 09 BF] ++ its 2 495 postcard bytes
    // (the 8-byte credential with its varint length 0x08, then the varint
    // length [B4 13] = 2 484 + the hybrid signature bytes).
    let sig_len = harmony_core_types::SIGNATURE_LEN;
    let att = Attestation {
        credential: vec![0x11u8; 8],
        signature: vec![0x22u8; sig_len],
    };
    let body = att.to_bytes()?;
    let mut expected_att = vec![0, 0, 0x09, 0xBF];
    expected_att.push(0x08);
    expected_att.extend_from_slice(&[0x11u8; 8]);
    expected_att.extend_from_slice(&[0xB4, 0x13]);
    expected_att.extend_from_slice(&vec![0x22u8; sig_len]);
    assert_eq!(frame_message(&body)?, expected_att);
    Ok(())
}

/// 10. Bounded in-flight: sending past the per-peer cap resets the oldest
///     stream rather than growing unboundedly (the cap holds; reset frames may
///     be lost — acceptable backpressure).
#[tokio::test]
async fn media_in_flight_streams_are_bounded() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let bob = IrohTransport::spawn(NetMode::Local, None, signer(2)).await?;
    let bob_addr = bob.local_peer_addr();
    let bob_id = signer_device(2);

    let mut bob_media = bob.subscribe_media();
    timeout(TEST_TIMEOUT, alice.connect_media(&bob_addr, bob_id)).await??;

    // Send well past the cap.
    let total = MEDIA_MAX_INFLIGHT_STREAMS + 10;
    for i in 0..total {
        timeout(
            TEST_TIMEOUT,
            alice.send_media_frame(bob_id, vec![i as u8; 8]),
        )
        .await??;
    }

    // The retained in-flight set never exceeds the cap.
    assert_eq!(
        alice.media_inflight_len(&bob_id),
        MEDIA_MAX_INFLIGHT_STREAMS,
        "in-flight streams must be bounded by the cap"
    );

    // The connection is still alive: at least one frame is delivered.
    let inbound = timeout(TEST_TIMEOUT, bob_media.recv())
        .await?
        .ok_or("no frame delivered under backpressure")?;
    assert_eq!(inbound.frame.len(), 8);
    Ok(())
}

/// 11. The media inbox is single-consumer, exactly like `subscribe`: a second
///     `subscribe_media` returns an already-closed receiver, never panicking.
#[tokio::test]
async fn media_subscribe_is_single_consumer() -> Result<(), Box<dyn std::error::Error>> {
    let alice = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let _first = alice.subscribe_media();
    let mut second = alice.subscribe_media();
    assert!(
        second.recv().await.is_none(),
        "a second subscribe_media yields a closed receiver"
    );
    Ok(())
}

/// 12. Anti-DoS (MEDIUM): a STALLED attestation handshake is REAPED within
///     `MEDIA_HANDSHAKE_TIMEOUT`, not parked forever. A raw second endpoint connects
///     on MEDIA_ALPN, opens the control bi-stream (so the server's `accept_bi`
///     resolves and `run_attestation` begins), and DELIBERATELY never sends its
///     challenge — a slow-loris. Before the timeout wrapper the server's accept task
///     would block on the framed read forever; now it must close the connection well
///     under the generous `TEST_TIMEOUT` (the in-crate `MEDIA_HANDSHAKE_TIMEOUT` is
///     1 s). We observe the close from the client side.
#[tokio::test]
async fn media_stalled_handshake_is_reaped_not_parked() -> Result<(), Box<dyn std::error::Error>> {
    // Leading `::iroh` reaches the EXTERNAL crate (the in-crate `mod iroh` is glob-
    // imported via `use super::*`, which would otherwise shadow these names).
    use ::iroh::endpoint::presets;
    use ::iroh::{Endpoint, RelayMode, SecretKey};
    use std::net::Ipv4Addr;

    let server = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let server_addr = server.local_peer_addr().to_endpoint_addr()?;

    // A raw endpoint that speaks the MEDIA_ALPN wire but stalls the handshake.
    // Mirrors NetMode::Local's bind (loopback, relays off) so a dial by full
    // address works with no discovery.
    let attacker = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .crypto_provider(crate::pq_tls::hybrid_only_crypto_provider())
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))?
        .bind()
        .await?;

    let conn = attacker.connect(server_addr, MEDIA_ALPN).await?;
    // Open the control bi-stream and nudge a byte so the server's `accept_bi`
    // resolves and `run_attestation` starts — then stall (never send a challenge).
    let (mut send, _recv) = conn.open_bi().await?;
    send.write_all(&[0u8]).await?;

    // The server reaps the stalled handshake and closes the connection. Observe the
    // close from the client side, bounded WELL under TEST_TIMEOUT: it must NOT hang.
    let closed = timeout(TEST_TIMEOUT, conn.closed()).await;
    assert!(
        closed.is_ok(),
        "server must reap a stalled handshake and close the connection, \
         not park the accept task forever"
    );
    Ok(())
}

/// 13. Anti-DoS (DEFERRED.md #101): concurrent UNATTESTED media handshakes are
///     CAPPED. With every slot held by a stalled (slow-loris) connection, the next
///     connection is refused at once with the capacity close reason instead of
///     parking another accept task; once the stalled ones are reaped by the
///     handshake timeout, their slots come back and a new connection is admitted
///     (it then gets reaped for stalling too, proving it reached the handshake).
#[tokio::test]
async fn media_unattested_handshakes_are_capped() -> Result<(), Box<dyn std::error::Error>> {
    use ::iroh::endpoint::{presets, ConnectionError};
    use ::iroh::{Endpoint, RelayMode, SecretKey};
    use std::net::Ipv4Addr;

    let server = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let server_addr = server.local_peer_addr().to_endpoint_addr()?;
    let attacker = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .crypto_provider(crate::pq_tls::hybrid_only_crypto_provider())
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))?
        .bind()
        .await?;

    // Open a stalled handshake: connect on MEDIA_ALPN and never open the control
    // stream, so the server's handshake waits (in `accept_bi`) until its timeout.
    async fn stall(
        attacker: &Endpoint,
        addr: ::iroh::EndpointAddr,
    ) -> Result<::iroh::endpoint::Connection, Box<dyn std::error::Error>> {
        Ok(attacker.connect(addr, MEDIA_ALPN).await?)
    }
    fn close_reason(err: &ConnectionError) -> Option<Vec<u8>> {
        match err {
            ConnectionError::ApplicationClosed(close) => Some(close.reason.to_vec()),
            _ => None,
        }
    }

    let mut held = Vec::new();
    for _ in 0..MAX_CONCURRENT_MEDIA_HANDSHAKES {
        held.push(stall(&attacker, server_addr.clone()).await?);
    }
    // Let the server's accept handlers take their slots (connect returns at the
    // QUIC level, slightly before the router runs the handler). Well inside the
    // 1 s test handshake timeout, so the held slots are not reaped yet.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let refused = stall(&attacker, server_addr.clone()).await?;
    let err = timeout(MEDIA_HANDSHAKE_TIMEOUT / 3, refused.closed())
        .await
        .map_err(|_| "an over-cap handshake must be refused at once, not parked")?;
    assert_eq!(
        close_reason(&err).as_deref(),
        Some(MEDIA_HANDSHAKE_BUSY),
        "refused for capacity, not reaped by the timeout"
    );

    // The held ones are reaped by the handshake timeout, releasing their slots.
    for conn in &held {
        let err = timeout(TEST_TIMEOUT, conn.closed()).await?;
        assert_eq!(
            close_reason(&err).as_deref(),
            Some(&b"attestation timed out"[..])
        );
    }
    let admitted = stall(&attacker, server_addr).await?;
    let err = timeout(TEST_TIMEOUT, admitted.closed()).await?;
    assert_eq!(
        close_reason(&err).as_deref(),
        Some(&b"attestation timed out"[..]),
        "a slot freed by the reaper admits the next handshake"
    );
    Ok(())
}

/// NetMode::Local negotiates ONLY the post-quantum hybrid X25519MLKEM768 group: a
/// peer offering only classical key exchange cannot complete a QUIC handshake with
/// it, while a hybrid-capable peer (every other Local-mode test) can. This is what
/// proves the loopback suite exercises the PQ handshake end to end through iroh.
#[tokio::test(flavor = "multi_thread")]
async fn local_mode_refuses_a_classical_only_peer() -> Result<(), Box<dyn std::error::Error>> {
    use ::iroh::endpoint::presets;
    use ::iroh::{Endpoint, RelayMode, SecretKey};
    use std::net::Ipv4Addr;

    let server = IrohTransport::spawn(NetMode::Local, None, signer(1)).await?;
    let server_addr = server.local_peer_addr().to_endpoint_addr()?;

    let dial = |provider| {
        let server_addr = server_addr.clone();
        async move {
            let ep = Endpoint::builder(presets::Minimal)
                .secret_key(SecretKey::generate())
                .crypto_provider(provider)
                .relay_mode(RelayMode::Disabled)
                .clear_ip_transports()
                .bind_addr((Ipv4Addr::LOCALHOST, 0))?
                .bind()
                .await?;
            let res = timeout(TEST_TIMEOUT, ep.connect(server_addr, DIRECT_ALPN)).await;
            Ok::<_, Box<dyn std::error::Error>>(matches!(res, Ok(Ok(_))))
        }
    };

    let classical = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    assert!(
        !dial(classical).await?,
        "a classical-only (X25519/P-256/P-384) peer must not complete a handshake"
    );
    assert!(
        dial(crate::pq_tls::hybrid_only_crypto_provider()).await?,
        "a hybrid X25519MLKEM768 peer must connect"
    );
    Ok(())
}
