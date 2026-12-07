//! `EngineConfig`: the host-supplied tunables, fixed once at construction.

use harmony_media_sframe::CipherSuite;
use harmony_relay::DEFAULT_TTL_MS;

use crate::engine::MEDIA_MAX_DATAGRAM_PAYLOAD;

/// Default [`EngineConfig::catch_up_gossip_budget`]: 128 KiB. A gossip catch-up
/// batch is broadcast to the whole space overlay, so it stays far below
/// `harmony_transport::MAX_GOSSIP_PAYLOAD_BYTES` (the 256 KiB gossip cap minus
/// framing) to keep that fan-out cheap; a far-behind peer uses the direct carrier
/// ([`CATCH_UP_DIRECT_BUDGET`]). 128 KiB holds several post-quantum commits
/// (~5-26 KB each in spaces of up to 16 members) and dozens of chat frames, each
/// of which carries a ~2.5 KB hybrid Ed25519 + ML-DSA-44 MLS signature since
/// protocol 16 (DEFERRED.md #107); a single larger commit is
/// always served alone (a batch includes its first frame whatever its size), which
/// the gossip cap covers. The engine does not depend on the transport, so the
/// runner's tests pin the two together.
pub const CATCH_UP_GOSSIP_BUDGET: usize = 128 * 1024;

/// Default [`EngineConfig::catch_up_direct_budget`]: 512 KiB, an eighth of the
/// direct space's 4 MiB payload cap (`harmony_transport::MAX_DIRECT_BYTES`), so
/// the runner's envelope around the batch (the reply-to address and the artifact
/// framing) always fits, with a wide margin. Large windows keep a
/// far-behind peer's catch-up to a few round trips.
pub const CATCH_UP_DIRECT_BUDGET: usize = 512 * 1024;

/// Default [`EngineConfig::max_commit_frame_bytes`]: 256 KiB less 128 bytes,
/// equal to `harmony_transport::MAX_GOSSIP_PAYLOAD_BYTES`. A commit is broadcast as
/// ONE live gossip frame (`TAG_LIVE ‖ commit`), so a bigger one never reaches the
/// space. The runner's tests pin the two together.
pub const MAX_COMMIT_FRAME_BYTES: usize = 256 * 1024 - 128;

/// Default [`EngineConfig::max_welcome_bytes`]: 4 MiB less 64 KiB. A Welcome
/// travels over the direct space (4 MiB payload cap,
/// `harmony_transport::MAX_DIRECT_BYTES`) inside the runner's envelope (reply-to
/// address, topic key); 64 KiB is left for that. The runner's tests pin the two
/// together.
pub const MAX_WELCOME_BYTES: usize = 4 * 1024 * 1024 - 64 * 1024;

#[derive(Clone, Debug)]
pub struct EngineConfig {
    /// How long (ms) a locally-issued commit must sit uncontested before
    /// [`Engine::tick`] finalizes it. See the crate-level note on the settle
    /// window.
    pub settle_window_ms: u64,
    /// How long (ms) a PASSIVE peer (one with no local pending commit) buffers
    /// same-epoch FOREIGN commits before applying only the BLAKE3 min-hash AUTHENTIC
    /// winner — converging with the committers instead of applying whichever commit
    /// the network delivered first (HIGH-1; closes same-epoch divergence by delivery
    /// reordering). See [`Engine::tick`] / the passive-settle resolve.
    ///
    /// Deliberately SHORT and INDEPENDENT of [`Self::settle_window_ms`] (30 s). That
    /// window only finalizes an UNCONTESTED local commit; a committer that meets a
    /// competitor resolves the tie-break IMMEDIATELY (the conflict arm), so it never
    /// waits the full window. Only the passive peer must wait, and only long enough to
    /// span the inter-arrival spread of commits broadcast at ~the same instant
    /// (sub-second to a few seconds under gossip + relays). Convergence does not
    /// require this to equal the committer window — the committers pin their own commit
    /// and resolve pairwise; the passive peer only needs to observe both competitors
    /// before it applies. Short keeps membership-change latency low on passive peers
    /// (which apply instantly today, so this is the new latency cost). Default: 3 s.
    ///
    /// RESIDUAL (be honest): this closes reorder-divergence only when BOTH authentic
    /// competitors arrive within the window. If the loser arrives first and the winner
    /// arrives AFTER it closes, the passive peer applies the loser and the late winner
    /// is then a stale wrong-epoch commit (dropped) — the same permanent same-epoch
    /// divergence HIGH-1 describes, now gated behind "inter-arrival spread > window"
    /// instead of "any reorder". That is reachable by ordinary LATENCY (a slow
    /// relay-fallback / mobile path), NOT only by malicious suppression, so this is a
    /// tunable per-deployment liveness/safety trade, not an absolute boundary. It
    /// degrades to the already-documented late-arrival boundary (see
    /// `harmony_relay::resolver` module docs); fully closing it needs same-epoch fork
    /// detection (predecessor / transcript / tree-hash compare) = the deferred
    /// ≥3-competitor / partition-healing work (DEFERRED.md #6), out of scope here.
    pub passive_settle_window_ms: u64,
    /// Store-and-forward TTL backstop (ms), handed to [`Relay`].
    pub ttl_ms: u64,
    /// Whether this peer buffers & serves replays for others (it still tracks its
    /// own catch-up cursors either way). See [`Relay::relay_enabled`].
    pub relay_enabled: bool,
    /// The SFrame cipher suite used to key media calls (RFC 9605 §4.5). It is NOT
    /// carried on the wire (SFrame decrypt takes the suite as a parameter), so it
    /// MUST be identical across every peer in a call. Drives the exported `base_key`
    /// length ([`CipherSuite::nk`]). Default: `AES_256_GCM_SHA512_128` (0x0005): a
    /// 256-bit AEAD key keeps a ~128-bit margin against Grover's quadratic speed-up,
    /// matching the AES-256 the post-quantum MLS ciphersuite uses and CNSA 2.0's
    /// symmetric requirement. The 16-byte tag and 12-byte nonce are unchanged, so the
    /// per-frame overhead is the same as 0x0004.
    pub call_cipher_suite: CipherSuite,
    /// The epoch reorder-window width `E` (bits) of the RFC 9605 §5.2 KID structure
    /// (`epoch mod 2^E` is folded into every KID). Because it shapes the on-wire KID
    /// it MUST be identical across every peer in a call. Also bounds how many recent
    /// epochs' base keys the provider caches (`2^E`). Default: 8 (a 256-epoch window).
    pub call_epoch_bits: u32,
    /// Max bytes of one outbound media datagram payload (the `media-core`
    /// [`MediaConfig::max_datagram_payload`]). Default: [`MEDIA_MAX_DATAGRAM_PAYLOAD`]
    /// (1 MB), deliberately LARGE so `media-core` never fragments — the transport
    /// carrier rides one whole frame per QUIC uni stream (the MoQ pattern), so one
    /// frame => one [`OutboundMedia`] => one stream. MUST stay `<=` the transport's
    /// `MAX_MEDIA_FRAME_BYTES` wire cap. Tests that exercise `media-core`'s
    /// fragmentation/reassembly set this small.
    pub media_max_datagram_payload: usize,
    /// Byte budget for a catch-up batch this peer SERVES over the gossip overlay
    /// (a request that arrived via [`Engine::handle_inbound`]): the whole framed
    /// batch (`TAG_RELAY ‖ postcard(batch)`) is at most this, so it fits one gossip
    /// message. A far-behind requester pulls the rest window by window
    /// (DEFERRED.md #103). Default: [`CATCH_UP_GOSSIP_BUDGET`].
    pub catch_up_gossip_budget: usize,
    /// Byte budget for a catch-up batch this peer serves over the DIRECT space
    /// ([`Engine::answer_catch_up`]). Must leave room under the direct payload cap
    /// for the runner's envelope. Default: [`CATCH_UP_DIRECT_BUDGET`].
    pub catch_up_direct_budget: usize,
    /// Largest framed commit (`TAG_LIVE ‖ commit`) this peer will stage. A commit
    /// grows with the space (post-quantum UpdatePath, about 1.2 KB per member), and
    /// one too big for the broadcast carrier would reach nobody while we still
    /// finalized it alone, forking the space. Over the limit, the commit is rolled
    /// back and [`crate::EngineError::CommitTooLarge`] returned instead. Default:
    /// [`MAX_COMMIT_FRAME_BYTES`].
    pub max_commit_frame_bytes: usize,
    /// Largest Welcome this peer will stage with an add (it carries the whole
    /// ratchet tree, about 1.7 KB per member). Over the limit the add is rolled
    /// back with [`crate::EngineError::CommitTooLarge`]. Default: [`MAX_WELCOME_BYTES`].
    pub max_welcome_bytes: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            // 30s: comfortably past a gossip round-trip without stranding intent.
            settle_window_ms: 30_000,
            // 3s: long enough to span the inter-arrival spread of concurrent commits,
            // short enough to keep passive membership-change latency low (see field).
            passive_settle_window_ms: 3_000,
            ttl_ms: DEFAULT_TTL_MS,
            relay_enabled: true,
            // AES-256-GCM: a per-deployment constant (see field doc).
            call_cipher_suite: CipherSuite::Aes256GcmSha512Tag128,
            call_epoch_bits: 8,
            // LARGE: no fragmentation; whole frame per transport stream (see field doc).
            media_max_datagram_payload: MEDIA_MAX_DATAGRAM_PAYLOAD,
            catch_up_gossip_budget: CATCH_UP_GOSSIP_BUDGET,
            catch_up_direct_budget: CATCH_UP_DIRECT_BUDGET,
            max_commit_frame_bytes: MAX_COMMIT_FRAME_BYTES,
            max_welcome_bytes: MAX_WELCOME_BYTES,
        }
    }
}
