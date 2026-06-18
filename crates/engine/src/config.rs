//! `EngineConfig`: the host-supplied tunables, fixed once at construction.

use harmony_media_sframe::CipherSuite;
use harmony_relay::DEFAULT_TTL_MS;

use crate::engine::MEDIA_MAX_DATAGRAM_PAYLOAD;

#[derive(Clone, Debug)]
pub struct EngineConfig {
    /// How long (ms) a locally-issued commit must sit uncontested before
    /// [`Engine::tick`] finalizes it. See the crate-level note on the settle
    /// window.
    pub settle_window_ms: u64,
    /// Store-and-forward TTL backstop (ms), handed to [`Relay`].
    pub ttl_ms: u64,
    /// Whether this peer buffers & serves replays for others (it still tracks its
    /// own catch-up cursor either way). See [`Relay::relay_enabled`].
    pub relay_enabled: bool,
    /// The SFrame cipher suite used to key media calls (RFC 9605 §4.5). It is NOT
    /// carried on the wire (SFrame decrypt takes the suite as a parameter), so it
    /// MUST be identical across every peer in a call. Drives the exported `base_key`
    /// length ([`CipherSuite::nk`]). Default: `AES_128_GCM_SHA256_128` (0x0004).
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
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            // 30s: comfortably past a gossip round-trip without stranding intent.
            settle_window_ms: 30_000,
            ttl_ms: DEFAULT_TTL_MS,
            relay_enabled: true,
            // RFC 9605 §4.5 default suite; a per-deployment constant (see field doc).
            call_cipher_suite: CipherSuite::Aes128GcmSha256Tag128,
            call_epoch_bits: 8,
            // LARGE: no fragmentation; whole frame per transport stream (see field doc).
            media_max_datagram_payload: MEDIA_MAX_DATAGRAM_PAYLOAD,
        }
    }
}
