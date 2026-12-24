//! The one Exif fact we keep: ORIENTATION (TIFF tag 0x0112), so a photo stays the right
//! way up after everything else is removed. Signal for iOS keeps exactly this tag too
//! (`NormalizedImage.preservedMetadata`).

use crate::bytes::{be_u16, be_u32, slice};
use crate::ScrubError;

const ORIENTATION_TAG: u16 = 0x0112;
const TYPE_SHORT: u16 = 3;

/// The orientation (1..=8) in a TIFF structure (the body of a JPEG `Exif\0\0` APP1 or a
/// PNG `eXIf` chunk), if IFD0 holds a valid one. Anything malformed reads as `None`
/// (the photo is then sent without an orientation, never refused for it).
pub(crate) fn orientation(tiff: &[u8]) -> Option<u8> {
    read_orientation(tiff).ok().flatten()
}

fn read_orientation(tiff: &[u8]) -> Result<Option<u8>, ScrubError> {
    let little = match slice(tiff, 0, 2)? {
        b"II" => true,
        b"MM" => false,
        _ => return Ok(None),
    };
    let u16_at = |pos: usize| -> Result<u16, ScrubError> {
        let v = be_u16(tiff, pos)?;
        Ok(if little { v.swap_bytes() } else { v })
    };
    let u32_at = |pos: usize| -> Result<u32, ScrubError> {
        let v = be_u32(tiff, pos)?;
        Ok(if little { v.swap_bytes() } else { v })
    };
    if u16_at(2)? != 42 {
        return Ok(None);
    }
    let ifd = usize::try_from(u32_at(4)?).map_err(|_| ScrubError::Truncated)?;
    let count = usize::from(u16_at(ifd)?);
    for i in 0..count {
        let entry = ifd + 2 + i * 12;
        if u16_at(entry)? == ORIENTATION_TAG {
            if u16_at(entry + 2)? != TYPE_SHORT {
                return Ok(None);
            }
            let value = u16_at(entry + 8)?;
            return Ok(u8::try_from(value).ok().filter(|v| (1..=8).contains(v)));
        }
    }
    Ok(None)
}

/// A minimal big-endian TIFF structure holding ONLY the orientation tag.
pub(crate) fn orientation_only(orientation: u8) -> Vec<u8> {
    let mut t = Vec::with_capacity(26);
    t.extend_from_slice(b"MM\0\x2a"); // big-endian TIFF, magic 42
    t.extend_from_slice(&8u32.to_be_bytes()); // IFD0 right after the header
    t.extend_from_slice(&1u16.to_be_bytes()); // one entry
    t.extend_from_slice(&ORIENTATION_TAG.to_be_bytes());
    t.extend_from_slice(&TYPE_SHORT.to_be_bytes());
    t.extend_from_slice(&1u32.to_be_bytes()); // count
    t.extend_from_slice(&u16::from(orientation).to_be_bytes());
    t.extend_from_slice(&[0, 0]); // value padding
    t.extend_from_slice(&0u32.to_be_bytes()); // no next IFD
    t
}

/// A minimal big-endian TIFF structure with NO entries (an empty but valid Exif body).
pub(crate) fn empty() -> Vec<u8> {
    let mut t = Vec::with_capacity(14);
    t.extend_from_slice(b"MM\0\x2a");
    t.extend_from_slice(&8u32.to_be_bytes());
    t.extend_from_slice(&0u16.to_be_bytes());
    t.extend_from_slice(&0u32.to_be_bytes());
    t
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A little-endian TIFF with a GPS-ish dummy tag and an orientation, like a camera's.
    pub(crate) fn camera_tiff(orientation: u16) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(b"II\x2a\0");
        t.extend_from_slice(&8u32.to_le_bytes());
        t.extend_from_slice(&2u16.to_le_bytes());
        // Make (0x010F) ASCII "Pixel" stored at offset 38.
        t.extend_from_slice(&0x010Fu16.to_le_bytes());
        t.extend_from_slice(&2u16.to_le_bytes());
        t.extend_from_slice(&6u32.to_le_bytes());
        t.extend_from_slice(&38u32.to_le_bytes());
        t.extend_from_slice(&ORIENTATION_TAG.to_le_bytes());
        t.extend_from_slice(&TYPE_SHORT.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        t.extend_from_slice(&orientation.to_le_bytes());
        t.extend_from_slice(&[0, 0]);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(b"Pixel\0");
        t
    }

    #[test]
    fn reads_orientation_in_either_byte_order() {
        assert_eq!(orientation(&camera_tiff(6)), Some(6));
        assert_eq!(orientation(&orientation_only(8)), Some(8));
        assert_eq!(orientation(&camera_tiff(9)), None, "out of range");
        assert_eq!(orientation(&empty()), None);
        assert_eq!(orientation(b"II"), None);
        assert_eq!(orientation(b""), None);
    }
}
