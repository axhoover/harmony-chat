//! JPEG: rebuild the marker stream keeping only what DECODING needs.
//!
//! Kept: every non-APP segment (tables, frame, scans, restart interval), APP0 `JFIF`
//! (with any embedded thumbnail removed), APP2 `ICC_PROFILE` (colour) and APP14 `Adobe`
//! (colour transform). Dropped: APP1 (Exif, XMP: location, device, times, owner), every
//! other APPn (IPTC, FlashPix, MPF, maker data), COM comments, the JFXX thumbnail, and
//! anything after the primary image's EOI (MPF secondary images, gain maps, the video of
//! a "motion photo", each of which can carry its own Exif). The orientation from the
//! Exif is written back as a one-tag Exif segment. The compressed image data is copied
//! byte for byte: nothing is re-encoded.

use crate::bytes::{be_u16, slice, u8_at};
use crate::{exif, ScrubError};

const SOI: u8 = 0xD8;
const EOI: u8 = 0xD9;
const SOS: u8 = 0xDA;
const APP0: u8 = 0xE0;
const APP1: u8 = 0xE1;
const APP2: u8 = 0xE2;
const APP14: u8 = 0xEE;
const COM: u8 = 0xFE;

pub(crate) fn scrub(data: &[u8]) -> Result<Vec<u8>, ScrubError> {
    if slice(data, 0, 2)? != [0xFF, SOI] {
        return Err(ScrubError::Malformed("no JPEG start marker"));
    }
    let mut body: Vec<u8> = Vec::with_capacity(data.len());
    // Where the leading JFIF APP0 ends in `body` (the Exif must follow it).
    let mut after_jfif = 0usize;
    let mut first_segment = true;
    let mut orientation = None;
    let mut pos = 2usize;
    loop {
        if u8_at(data, pos)? != 0xFF {
            return Err(ScrubError::Malformed("expected a JPEG marker"));
        }
        // Skip fill bytes: any run of 0xFF before the marker code.
        while u8_at(data, pos)? == 0xFF {
            pos += 1;
        }
        let marker = u8_at(data, pos)?;
        pos += 1;
        match marker {
            EOI => {
                body.extend_from_slice(&[0xFF, EOI]);
                break;
            }
            SOI => return Err(ScrubError::Malformed("second JPEG start marker")),
            // Standalone markers (TEM, RSTn) carry no length.
            0x01 | 0xD0..=0xD7 => {
                body.extend_from_slice(&[0xFF, marker]);
                continue;
            }
            0x00 => return Err(ScrubError::Malformed("stuffed byte outside scan data")),
            _ => {}
        }
        let len = usize::from(be_u16(data, pos)?);
        if len < 2 {
            return Err(ScrubError::Malformed("JPEG segment length under 2"));
        }
        let payload = slice(data, pos + 2, len - 2)?;
        let seg_end = pos + len;
        match marker {
            APP0 if payload.starts_with(b"JFIF\0") => {
                // Version, units and density (bytes 5..12), thumbnail size forced to 0x0.
                let head = slice(payload, 0, 12)?;
                body.extend_from_slice(&[0xFF, APP0, 0, 16]);
                body.extend_from_slice(head);
                body.extend_from_slice(&[0, 0]);
                if first_segment {
                    after_jfif = body.len();
                }
            }
            APP1 => {
                if let Some(tiff) = payload.strip_prefix(b"Exif\0\0") {
                    orientation = orientation.or_else(|| exif::orientation(tiff));
                }
            }
            APP2 if payload.starts_with(b"ICC_PROFILE\0") => {
                body.extend_from_slice(&[0xFF, marker]);
                body.extend_from_slice(slice(data, pos, len)?);
            }
            APP14 if payload.starts_with(b"Adobe") => {
                body.extend_from_slice(&[0xFF, marker]);
                body.extend_from_slice(slice(data, pos, len)?);
            }
            0xE0..=0xEF | COM => {} // every other APPn and comments: dropped
            _ => {
                body.extend_from_slice(&[0xFF, marker]);
                body.extend_from_slice(slice(data, pos, len)?);
            }
        }
        first_segment = false;
        pos = seg_end;
        if marker == SOS {
            // Entropy-coded data runs until a marker that is not a stuffed 0xFF00 or a
            // restart marker; a run of 0xFF fill bytes may precede that marker.
            let start = pos;
            loop {
                let rel = data
                    .get(pos..)
                    .and_then(|rest| rest.iter().position(|b| *b == 0xFF))
                    .ok_or(ScrubError::Truncated)?;
                let ff = pos + rel;
                let next = u8_at(data, ff + 1)?;
                if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                    pos = ff + 2;
                    continue;
                }
                body.extend_from_slice(slice(data, start, ff - start)?);
                pos = ff;
                break;
            }
        }
    }

    let mut out = Vec::with_capacity(body.len() + 64);
    out.extend_from_slice(&[0xFF, SOI]);
    let (head, tail) = body.split_at(after_jfif.min(body.len()));
    out.extend_from_slice(head);
    if let Some(o) = orientation.filter(|o| *o != 1) {
        let tiff = exif::orientation_only(o);
        let seg_len = u16::try_from(2 + 6 + tiff.len())
            .map_err(|_| ScrubError::Malformed("orientation segment too long"))?;
        out.extend_from_slice(&[0xFF, APP1]);
        out.extend_from_slice(&seg_len.to_be_bytes());
        out.extend_from_slice(b"Exif\0\0");
        out.extend_from_slice(&tiff);
    }
    out.extend_from_slice(tail);
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::exif::tests::camera_tiff;

    fn segment(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut s = vec![0xFF, marker];
        s.extend_from_slice(&u16::try_from(payload.len() + 2).unwrap_or(0).to_be_bytes());
        s.extend_from_slice(payload);
        s
    }

    /// A structurally complete JPEG: JFIF with a thumbnail, Exif (orientation + make),
    /// XMP, ICC, a comment, tables, one scan with stuffed bytes and a restart marker,
    /// EOI, then an MPF-style trailing image.
    pub(crate) fn camera_jpeg(orientation: u16) -> Vec<u8> {
        let mut j = vec![0xFF, SOI];
        let mut jfif = b"JFIF\0\x01\x02\x00\x00\x48\x00\x48".to_vec();
        jfif.extend_from_slice(&[1, 1, 0xAA, 0xBB, 0xCC]); // 1x1 RGB thumbnail
        j.extend(segment(APP0, &jfif));
        let mut exif = b"Exif\0\0".to_vec();
        exif.extend(camera_tiff(orientation));
        j.extend(segment(APP1, &exif));
        j.extend(segment(
            APP1,
            b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta>GPS</x:xmpmeta>",
        ));
        j.extend(segment(APP2, b"ICC_PROFILE\0\x01\x01profile"));
        j.extend(segment(APP2, b"MPF\0secondary image index"));
        j.extend(segment(0xED, b"Photoshop 3.0\0IPTC by-line"));
        j.extend(segment(COM, b"taken at home"));
        j.extend(segment(0xDB, &[0u8; 65])); // DQT
        j.extend(segment(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0])); // SOF0
        j.extend(segment(0xC4, &[0u8; 20])); // DHT
        j.extend(segment(SOS, &[1, 1, 0, 0, 63, 0])); // SOS
        j.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xFF]); // scan
        j.extend_from_slice(&[0xFF, EOI]);
        // Trailing secondary image with its own Exif.
        j.extend_from_slice(&[0xFF, SOI]);
        j.extend(segment(APP1, b"Exif\0\0secret"));
        j.extend_from_slice(&[0xFF, EOI]);
        j
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn strips_everything_identifying_and_keeps_the_picture() {
        let out = scrub(&camera_jpeg(6)).expect("scrub");
        for leak in [
            &b"Pixel"[..],
            b"GPS",
            b"IPTC",
            b"taken at home",
            b"MPF",
            b"secret",
            &[0xAA, 0xBB, 0xCC],
        ] {
            assert!(
                !contains(&out, leak),
                "{:?} survived",
                String::from_utf8_lossy(leak)
            );
        }
        // Colour and the compressed scan survive byte for byte, and the file ends at EOI.
        assert!(contains(&out, b"ICC_PROFILE\0\x01\x01profile"));
        assert!(contains(
            &out,
            &[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xD9]
        ));
        assert!(out.ends_with(&[0xFF, EOI]));
        assert_eq!(out.windows(2).filter(|w| *w == [0xFF, SOI]).count(), 1);
    }

    #[test]
    fn keeps_the_orientation_right_after_jfif() {
        let out = scrub(&camera_jpeg(6)).expect("scrub");
        // SOI, then the 16-byte JFIF APP0 (no thumbnail), then the one-tag Exif.
        assert_eq!(&out[2..4], &[0xFF, APP0]);
        assert_eq!(&out[4..6], &[0, 16]);
        assert_eq!(&out[20..22], &[0xFF, APP1]);
        let exif_len = usize::from(u16::from_be_bytes([out[22], out[23]]));
        let tiff = &out[24 + 6..22 + exif_len];
        assert_eq!(crate::exif::orientation(tiff), Some(6));
        // Scrubbing again changes nothing.
        assert_eq!(scrub(&out).expect("again"), out);
    }

    #[test]
    fn an_upright_photo_gets_no_exif_at_all() {
        let out = scrub(&camera_jpeg(1)).expect("scrub");
        assert!(!contains(&out, b"Exif"));
    }

    #[test]
    fn malformed_input_is_an_error_not_a_panic() {
        let good = camera_jpeg(6);
        for cut in 0..good.len() - 30 {
            let _ = scrub(&good[..cut]);
        }
        assert!(scrub(b"not a jpeg").is_err());
        assert!(scrub(&[0xFF, SOI, 0xFF, 0xE1, 0x00, 0x01]).is_err());
    }
}
