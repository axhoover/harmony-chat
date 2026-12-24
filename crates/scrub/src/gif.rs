//! GIF: walk the block stream and drop comment extensions and application extensions
//! other than animation looping (`NETSCAPE2.0`, `ANIMEXTS1.0`) and colour (`ICCRGBG1012`),
//! which removes XMP. Image data and graphic-control blocks are copied as-is; anything
//! after the trailer is dropped.

use crate::bytes::{slice, u8_at};
use crate::ScrubError;

const KEEP_APPS: &[&[u8; 11]] = &[b"NETSCAPE2.0", b"ANIMEXTS1.0", b"ICCRGBG1012"];

pub(crate) fn scrub(data: &[u8]) -> Result<Vec<u8>, ScrubError> {
    let sig = slice(data, 0, 6)?;
    if sig != b"GIF87a" && sig != b"GIF89a" {
        return Err(ScrubError::Malformed("no GIF signature"));
    }
    let packed = u8_at(data, 10)?;
    let mut pos = 13usize;
    if packed & 0x80 != 0 {
        pos += 3 * (2usize << (packed & 0x07));
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(slice(data, 0, pos)?);
    loop {
        match u8_at(data, pos)? {
            0x3B => {
                out.push(0x3B);
                return Ok(out);
            }
            0x21 => {
                let label = u8_at(data, pos + 1)?;
                let end = skip_sub_blocks(data, pos + 2)?;
                let keep = match label {
                    0xFE => false, // comment
                    0xFF => {
                        let first = slice(data, pos + 2, 12)?;
                        first[0] == 11 && KEEP_APPS.iter().any(|k| &first[1..] == k.as_slice())
                    }
                    _ => true, // graphic control, plain text
                };
                if keep {
                    out.extend_from_slice(slice(data, pos, end - pos)?);
                }
                pos = end;
            }
            0x2C => {
                let start = pos;
                let packed = u8_at(data, pos + 9)?;
                pos += 10;
                if packed & 0x80 != 0 {
                    pos += 3 * (2usize << (packed & 0x07));
                }
                // LZW minimum code size, then the image data sub-blocks.
                u8_at(data, pos)?;
                let end = skip_sub_blocks(data, pos + 1)?;
                out.extend_from_slice(slice(data, start, end - start)?);
                pos = end;
            }
            _ => return Err(ScrubError::Malformed("unknown GIF block")),
        }
    }
}

/// The position just past a run of data sub-blocks starting at `pos` (each a size byte
/// then that many bytes, ended by a zero size).
fn skip_sub_blocks(data: &[u8], mut pos: usize) -> Result<usize, ScrubError> {
    loop {
        let size = usize::from(u8_at(data, pos)?);
        pos += 1;
        if size == 0 {
            return Ok(pos);
        }
        slice(data, pos, size)?;
        pos += size;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn camera_gif() -> Vec<u8> {
        let mut g = b"GIF89a".to_vec();
        g.extend_from_slice(&[1, 0, 1, 0, 0x80, 0, 0]); // 1x1, 2-colour global table
        g.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
        g.extend_from_slice(b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x00\x00\x00");
        g.extend_from_slice(b"\x21\xFE\x0Dmade by Alex!\x00");
        g.extend_from_slice(b"\x21\xFF\x0BXMP DataXMP\x05<GPS>\x00");
        g.extend_from_slice(&[0x21, 0xF9, 4, 0, 10, 0, 0, 0]); // graphic control
        g.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0]);
        g.push(0x3B);
        g.extend_from_slice(b"after trailer");
        g
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn drops_comments_and_xmp_keeps_looping_and_frames() {
        let out = scrub(&camera_gif()).expect("scrub");
        for leak in [&b"Alex"[..], b"GPS", b"XMP", b"after trailer"] {
            assert!(!contains(&out, leak));
        }
        assert!(contains(&out, b"NETSCAPE2.0"));
        assert!(contains(&out, &[0x21, 0xF9, 4, 0, 10, 0, 0, 0]));
        assert!(out.ends_with(&[0x44, 0x01, 0, 0x3B]));
        assert_eq!(scrub(&out).expect("again"), out);
    }

    #[test]
    fn truncation_is_an_error() {
        let good = camera_gif();
        for cut in 0..good.len() - 13 {
            assert!(scrub(&good[..cut]).is_err(), "cut at {cut}");
        }
    }
}
