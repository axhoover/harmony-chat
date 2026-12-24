//! PNG: keep only the chunks that affect how the image looks (the allow-list Signal for
//! iOS uses in `NormalizedImage.pngChunkTypesToKeep`, plus the PNG third-edition HDR
//! colour chunks `cICP` / `mDCV` / `cLLI` and `sBIT`). Text (`tEXt`, `zTXt`, `iTXt`),
//! `tIME`, `eXIf` and every private chunk are dropped, as is anything after `IEND`. An
//! `eXIf` orientation is written back as a one-tag `eXIf` before the first `IDAT`.

use crate::bytes::{be_u32, slice, to_usize};
use crate::{exif, ScrubError};

const SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

const KEEP: &[&[u8; 4]] = &[
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sRGB", b"bKGD",
    b"pHYs", b"sPLT", b"acTL", b"fcTL", b"fdAT", b"sBIT", b"cICP", b"mDCV", b"cLLI",
];

pub(crate) fn scrub(data: &[u8]) -> Result<Vec<u8>, ScrubError> {
    if slice(data, 0, 8)? != SIGNATURE {
        return Err(ScrubError::Malformed("no PNG signature"));
    }
    // First pass: the orientation, if any.
    let mut orientation = None;
    let mut chunks = Vec::new();
    let mut pos = 8usize;
    loop {
        let len = to_usize(u64::from(be_u32(data, pos)?))?;
        let kind = slice(data, pos + 4, 4)?;
        let total = 12usize.checked_add(len).ok_or(ScrubError::Truncated)?;
        let chunk = slice(data, pos, total)?;
        if kind == b"eXIf" {
            orientation = orientation.or_else(|| exif::orientation(slice(chunk, 8, len).ok()?));
        }
        chunks.push((pos, total, [kind[0], kind[1], kind[2], kind[3]]));
        pos += total;
        if kind == b"IEND" {
            break;
        }
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(SIGNATURE);
    let mut orientation_written = false;
    for (start, total, kind) in chunks {
        if kind == *b"IDAT" && !orientation_written {
            if let Some(o) = orientation.filter(|o| *o != 1) {
                out.extend(chunk(b"eXIf", &exif::orientation_only(o))?);
            }
            orientation_written = true;
        }
        if KEEP.contains(&&kind) {
            out.extend_from_slice(slice(data, start, total)?);
        }
    }
    Ok(out)
}

/// A PNG chunk with its CRC.
fn chunk(kind: &[u8; 4], body: &[u8]) -> Result<Vec<u8>, ScrubError> {
    let len = u32::try_from(body.len()).map_err(|_| ScrubError::Malformed("chunk too long"))?;
    let mut c = Vec::with_capacity(body.len() + 12);
    c.extend_from_slice(&len.to_be_bytes());
    c.extend_from_slice(kind);
    c.extend_from_slice(body);
    let crc = crc32(&c[4..]);
    c.extend_from_slice(&crc.to_be_bytes());
    Ok(c)
}

/// CRC-32 (ISO 3309 / PNG), bitwise: only ever run over a few dozen bytes.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for b in bytes {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::exif::tests::camera_tiff;

    pub(crate) fn camera_png(orientation: u16) -> Vec<u8> {
        let mut p = SIGNATURE.to_vec();
        p.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]).expect("c"));
        p.extend(chunk(b"tEXt", b"Author\0Alex").expect("c"));
        p.extend(chunk(b"iTXt", b"XML:com.adobe.xmp\0\0\0\0\0GPS").expect("c"));
        p.extend(chunk(b"eXIf", &camera_tiff(orientation)).expect("c"));
        p.extend(chunk(b"tIME", &[7, 234, 12, 24, 0, 0, 0]).expect("c"));
        p.extend(chunk(b"iCCP", b"icc\0\0data").expect("c"));
        p.extend(chunk(b"prVt", b"private").expect("c"));
        p.extend(chunk(b"IDAT", b"pixels").expect("c"));
        p.extend(chunk(b"IEND", b"").expect("c"));
        p.extend_from_slice(b"trailing secret");
        p
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn crc_matches_the_png_reference() {
        // The IEND chunk's CRC is famous: AE 42 60 82.
        assert_eq!(crc32(b"IEND"), 0xAE42_6082);
    }

    #[test]
    fn strips_text_time_exif_private_and_trailing_data() {
        let out = scrub(&camera_png(6)).expect("scrub");
        for leak in [
            &b"Alex"[..],
            b"GPS",
            b"Pixel",
            b"tIME",
            b"private",
            b"trailing secret",
        ] {
            assert!(
                !contains(&out, leak),
                "{:?} survived",
                String::from_utf8_lossy(leak)
            );
        }
        assert!(contains(&out, b"iCCPicc\0\0data"));
        assert!(contains(&out, b"IDATpixels"));
        assert!(out.ends_with(&chunk(b"IEND", b"").expect("c")));
        // The orientation comes back as the only Exif fact, before IDAT.
        let exif_at = out.windows(4).position(|w| w == b"eXIf").expect("eXIf");
        let idat_at = out.windows(4).position(|w| w == b"IDAT").expect("IDAT");
        assert!(exif_at < idat_at);
        assert_eq!(
            exif::orientation(&out[exif_at + 4..exif_at + 4 + 26]),
            Some(6)
        );
        assert_eq!(scrub(&out).expect("again"), out);
    }

    #[test]
    fn an_upright_png_gets_no_exif() {
        assert!(!contains(&scrub(&camera_png(1)).expect("scrub"), b"eXIf"));
    }

    #[test]
    fn truncation_is_an_error() {
        let good = camera_png(6);
        for cut in 0..good.len() - 40 {
            assert!(scrub(&good[..cut]).is_err(), "cut at {cut}");
        }
    }
}
