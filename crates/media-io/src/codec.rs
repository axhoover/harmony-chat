//! The voice codec seam: PCM (`&[i16]`) <-> opaque Opus packet bytes (`Vec<u8>`).
//!
//! [`VoiceCodec`] is the trait the M2 runner loop will be generic over (so it is
//! testable against a fake), and [`OpusVoiceCodec`] is the production libopus impl.
//! Encoder and decoder are STATEFUL (Opus carries inter-frame prediction state),
//! hence `&mut self` throughout.

use crate::{
    MediaIoError, CHANNELS, FRAME_SAMPLES, MAX_PACKET_BYTES, SAMPLE_RATE_HZ, VOICE_BITRATE_BPS,
};

/// A stateful voice codec: one 20 ms PCM frame in, one opaque packet out (and back).
///
/// The packet bytes are deliberately OPAQUE — the caller (the media plane) treats
/// them exactly as it already treats any `Vec<u8>` media payload: SFrame-encrypt,
/// fragment-if-needed, ship, and on the far side decode back to PCM for playback.
pub trait VoiceCodec {
    /// Encode exactly one frame of PCM into an opaque packet.
    ///
    /// `pcm.len()` MUST equal [`FRAME_SAMPLES`]; otherwise this returns
    /// [`MediaIoError::FrameSize`] (never an out-of-bounds access).
    fn encode(&mut self, pcm: &[i16]) -> Result<Vec<u8>, MediaIoError>;

    /// Decode one packet into `out`, returning the number of samples written.
    ///
    /// `out.len()` MUST be at least [`FRAME_SAMPLES`]; a shorter buffer returns
    /// [`MediaIoError::OutputTooSmall`]. A malformed packet returns
    /// [`MediaIoError::Codec`].
    fn decode(&mut self, packet: &[u8], out: &mut [i16]) -> Result<usize, MediaIoError>;

    /// Packet-loss concealment: synthesize one frame to cover a dropped packet
    /// (the `MediaLoss` slot), returning the number of samples written. Implemented
    /// via Opus PLC (decode of an empty packet). `out.len()` MUST be at least
    /// [`FRAME_SAMPLES`].
    fn conceal(&mut self, out: &mut [i16]) -> Result<usize, MediaIoError>;
}

/// The production [`VoiceCodec`]: real libopus at 48 kHz / mono / VoIP.
///
/// `opus::Encoder` and `opus::Decoder` are both `Send` (each owns a libopus state
/// pointer), so this type is `Send` — an M2 async task can own one. It is NOT `Sync`
/// (the codec state is mutated per frame); give each direction/stream its own codec.
pub struct OpusVoiceCodec {
    enc: opus::Encoder,
    dec: opus::Decoder,
}

impl OpusVoiceCodec {
    /// Build a 48 kHz / mono / VoIP codec at [`VOICE_BITRATE_BPS`].
    ///
    /// Any libopus construction failure is flattened to [`MediaIoError::Codec`].
    pub fn new() -> Result<Self, MediaIoError> {
        let mut enc = opus::Encoder::new(SAMPLE_RATE_HZ, channels(), opus::Application::Voip)
            .map_err(flatten)?;
        enc.set_bitrate(opus::Bitrate::Bits(VOICE_BITRATE_BPS))
            .map_err(flatten)?;
        let dec = opus::Decoder::new(SAMPLE_RATE_HZ, channels()).map_err(flatten)?;
        Ok(Self { enc, dec })
    }
}

impl VoiceCodec for OpusVoiceCodec {
    fn encode(&mut self, pcm: &[i16]) -> Result<Vec<u8>, MediaIoError> {
        if pcm.len() != FRAME_SAMPLES {
            return Err(MediaIoError::FrameSize {
                expected: FRAME_SAMPLES,
                got: pcm.len(),
            });
        }
        // A stack scratch buffer sized to the per-frame cap — no heap churn, fully
        // deterministic. libopus writes `n` bytes and returns the count.
        let mut scratch = [0u8; MAX_PACKET_BYTES];
        let n = self.enc.encode(pcm, &mut scratch).map_err(flatten)?;
        let bytes = scratch.get(..n).ok_or_else(|| {
            MediaIoError::Codec(format!(
                "opus encode reported {n} bytes, exceeds {MAX_PACKET_BYTES}-byte scratch"
            ))
        })?;
        Ok(bytes.to_vec())
    }

    fn decode(&mut self, packet: &[u8], out: &mut [i16]) -> Result<usize, MediaIoError> {
        if out.len() < FRAME_SAMPLES {
            return Err(MediaIoError::OutputTooSmall {
                needed: FRAME_SAMPLES,
                got: out.len(),
            });
        }
        self.dec.decode(packet, out, false).map_err(flatten)
    }

    fn conceal(&mut self, out: &mut [i16]) -> Result<usize, MediaIoError> {
        if out.len() < FRAME_SAMPLES {
            return Err(MediaIoError::OutputTooSmall {
                needed: FRAME_SAMPLES,
                got: out.len(),
            });
        }
        // An empty input slice is libopus's documented PLC trigger: it conceals one
        // frame (`out.len()` samples) and never reads `packet`.
        self.dec.decode(&[], out, false).map_err(flatten)
    }
}

/// The fixed channel layout. `CHANNELS == 1` => mono; anything else is unreachable
/// this milestone (stereo deferred), and we keep the mapping total/panic-free.
fn channels() -> opus::Channels {
    match CHANNELS {
        2 => opus::Channels::Stereo,
        _ => opus::Channels::Mono,
    }
}

/// Flatten an `opus::Error` into [`MediaIoError::Codec`] so no `opus` type escapes.
fn flatten(err: opus::Error) -> MediaIoError {
    MediaIoError::Codec(err.to_string())
}
