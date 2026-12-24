//! WebP: keep the image chunks (`VP8 `, `VP8L`, `VP8X`, `ALPH`, `ANIM`, `ANMF`, `ICCP`)
//! and drop `EXIF`, `XMP ` and every other chunk, clearing the matching `VP8X` flags and
//! rewriting the RIFF size. WebP renderers do not apply an Exif orientation, so none is
//! kept. Anything after the RIFF payload is dropped.

use crate::bytes::{le_u32, slice, to_usize};
use crate::ScrubError;

const KEEP: &[&[u8; 4]] = &[
    b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ANIM", b"ANMF", b"ICCP",
];
/// `VP8X` flag bits for Exif and XMP metadata.
const EXIF_FLAG: u8 = 0x08;
const XMP_FLAG: u8 = 0x04;

pub(crate) fn scrub(data: &[u8]) -> Result<Vec<u8>, ScrubError> {
    if slice(data, 0, 4)? != b"RIFF" || slice(data, 8, 4)? != b"WEBP" {
        return Err(ScrubError::Malformed("not a RIFF WEBP file"));
    }
    let riff_len = to_usize(u64::from(le_u32(data, 4)?))?;
    let end = 8usize.checked_add(riff_len).ok_or(ScrubError::Truncated)?;
    if end > data.len() {
        return Err(ScrubError::Truncated);
    }
    let mut chunks: Vec<u8> = Vec::with_capacity(data.len());
    let mut pos = 12usize;
    while pos < end {
        let kind = slice(data, pos, 4)?;
        let len = to_usize(u64::from(le_u32(data, pos + 4)?))?;
        let padded = len + (len & 1);
        let total = 8usize.checked_add(padded).ok_or(ScrubError::Truncated)?;
        if pos + total > end {
            return Err(ScrubError::Truncated);
        }
        if KEEP.iter().any(|k| k.as_slice() == kind) {
            let start = chunks.len();
            chunks.extend_from_slice(slice(data, pos, total)?);
            if kind == b"VP8X" {
                if let Some(flags) = chunks.get_mut(start + 8) {
                    *flags &= !(EXIF_FLAG | XMP_FLAG);
                }
            }
        }
        pos += total;
    }
    let size = u32::try_from(4 + chunks.len()).map_err(|_| ScrubError::Truncated)?;
    let mut out = Vec::with_capacity(12 + chunks.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend(chunks);
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut c = kind.to_vec();
        c.extend_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_le_bytes());
        c.extend_from_slice(body);
        if body.len() % 2 == 1 {
            c.push(0);
        }
        c
    }

    pub(crate) fn camera_webp() -> Vec<u8> {
        let mut body = b"WEBP".to_vec();
        body.extend(chunk(
            b"VP8X",
            &[EXIF_FLAG | XMP_FLAG | 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ));
        body.extend(chunk(b"ICCP", b"icc"));
        body.extend(chunk(b"VP8 ", b"frame"));
        body.extend(chunk(b"EXIF", b"MM\0*GPS"));
        body.extend(chunk(b"XMP ", b"<xmp>owner</xmp>"));
        let mut f = b"RIFF".to_vec();
        f.extend_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_le_bytes());
        f.extend(body);
        f.extend_from_slice(b"junk after");
        f
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn drops_exif_and_xmp_and_fixes_the_header() {
        let out = scrub(&camera_webp()).expect("scrub");
        for leak in [&b"GPS"[..], b"owner", b"junk after"] {
            assert!(!contains(&out, leak));
        }
        assert!(contains(&out, b"VP8 \x05\0\0\0frame\0"));
        assert!(contains(&out, b"ICCP\x03\0\0\0icc\0"));
        // VP8X keeps ICC (0x20), loses Exif and XMP.
        assert_eq!(out[12 + 8], 0x20);
        assert_eq!(
            le_u32(&out, 4).expect("size") as usize,
            out.len() - 8,
            "RIFF size covers the rest"
        );
        assert_eq!(scrub(&out).expect("again"), out);
    }

    #[test]
    fn truncation_is_an_error() {
        let good = camera_webp();
        for cut in 0..good.len() - 11 {
            assert!(scrub(&good[..cut]).is_err(), "cut at {cut}");
        }
    }
}
