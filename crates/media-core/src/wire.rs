//! The fixed 12-byte little-endian fragmentation header, and the framing that
//! prepends it to each SFrame-ciphertext fragment.
//!
//! ```text
//! off size field
//! 0   1    version = 0x01
//! 1   1    track_id
//! 2   1    flags         bit0=keyframe, bit1=frame_end (last fragment), rest reserved=0
//! 3   1    reserved = 0
//! 4   2    frag_count (u16 LE)   total fragments in this frame (>=1)
//! 6   2    frag_index (u16 LE)   0-based, < frag_count
//! 8   4    frame_seq  (u32 LE)   per-(sender,track) monotonic
//! 12  ..   payload: SFrame ciphertext fragment
//! ```
//!
//! The `sender` is NOT in the header: it comes from the authenticated transport and
//! is passed to [`crate::MediaEngine::handle_inbound`]. Reassembly keys on
//! `(sender, track_id, frame_seq)`.
//!
//! Decoding never panics and never indexes out of bounds: the header is read by
//! irrefutable destructuring of a fixed-size array, and the payload via a checked
//! slice. Reserved bits are IGNORED on read (forward-compatibility), written as 0.

use crate::{error::MediaCoreError, TrackId};

/// Length of the fixed header that prefixes every fragment.
pub const HEADER_LEN: usize = 12;
/// The only wire version this milestone speaks.
pub const WIRE_VERSION: u8 = 0x01;
/// `flags` bit0: this frame is a keyframe (decodable without prior frames).
pub const FLAG_KEYFRAME: u8 = 0b0000_0001;
/// `flags` bit1: this is the LAST fragment of the frame.
pub const FLAG_FRAME_END: u8 = 0b0000_0010;

/// The parsed header of one fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentHeader {
    pub track: TrackId,
    pub keyframe: bool,
    /// `true` on the last fragment of the frame (`frag_index == frag_count - 1`).
    pub frame_end: bool,
    pub frag_count: u16,
    pub frag_index: u16,
    pub frame_seq: u32,
}

impl FragmentHeader {
    /// Serialize this header followed by `payload` into one datagram.
    pub fn encode(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
        out.push(WIRE_VERSION);
        out.push(self.track.0);
        let mut flags = 0u8;
        if self.keyframe {
            flags |= FLAG_KEYFRAME;
        }
        if self.frame_end {
            flags |= FLAG_FRAME_END;
        }
        out.push(flags);
        out.push(0); // reserved
        out.extend_from_slice(&self.frag_count.to_le_bytes());
        out.extend_from_slice(&self.frag_index.to_le_bytes());
        out.extend_from_slice(&self.frame_seq.to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Parse a datagram into its header and a borrow of the fragment payload.
    ///
    /// Returns [`MediaCoreError::MalformedDatagram`] for a short datagram, an
    /// unknown version, a zero `frag_count`, or `frag_index >= frag_count`.
    pub fn decode(datagram: &[u8]) -> Result<(FragmentHeader, &[u8]), MediaCoreError> {
        let head = datagram
            .get(..HEADER_LEN)
            .ok_or(MediaCoreError::MalformedDatagram(
                "datagram shorter than header",
            ))?;
        // `head` is exactly HEADER_LEN bytes; destructure (no indexing, no panic).
        let [version, track, flags, _reserved, fc0, fc1, fi0, fi1, s0, s1, s2, s3] =
            <[u8; HEADER_LEN]>::try_from(head)
                .map_err(|_| MediaCoreError::MalformedDatagram("header length mismatch"))?;
        if version != WIRE_VERSION {
            return Err(MediaCoreError::MalformedDatagram(
                "unsupported wire version",
            ));
        }
        let frag_count = u16::from_le_bytes([fc0, fc1]);
        let frag_index = u16::from_le_bytes([fi0, fi1]);
        let frame_seq = u32::from_le_bytes([s0, s1, s2, s3]);
        if frag_count == 0 {
            return Err(MediaCoreError::MalformedDatagram("frag_count must be >= 1"));
        }
        if frag_index >= frag_count {
            return Err(MediaCoreError::MalformedDatagram(
                "frag_index >= frag_count",
            ));
        }
        // `head` proved len >= HEADER_LEN, so the tail slice is always present.
        let payload = datagram.get(HEADER_LEN..).unwrap_or_default();
        let header = FragmentHeader {
            track: TrackId(track),
            keyframe: flags & FLAG_KEYFRAME != 0,
            frame_end: flags & FLAG_FRAME_END != 0,
            frag_count,
            frag_index,
            frame_seq,
        };
        Ok((header, payload))
    }
}
