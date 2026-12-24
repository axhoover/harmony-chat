//! `harmony-scrub`: remove identifying metadata from photos and videos before they are
//! shared, LOSSLESSLY (no pixel or sample is re-encoded) and without guessing.
//!
//! A phone photo carries the GPS position it was taken at, the device make, model and
//! serial-like identifiers, the time, the editing software and sometimes the owner's
//! name; a phone video carries the same in its QuickTime / MP4 metadata. Sharing a file
//! must not share those. This crate is PURE (bytes in, bytes out, no I/O, no clock) and
//! never panics on hostile input: anything it cannot parse is a [`ScrubError`], and the
//! caller then asks the person before sending the original.
//!
//! | Format | What is removed | What is kept |
//! |---|---|---|
//! | JPEG | Exif, XMP, IPTC, MPF and other APPn, comments, thumbnails, data after EOI | tables, scans, JFIF, ICC, Adobe, orientation |
//! | PNG | text chunks, `tIME`, `eXIf`, private chunks, data after IEND | image and colour chunks, orientation |
//! | WebP | `EXIF`, `XMP `, unknown chunks | image, animation, ICC |
//! | GIF | comments, XMP and other application blocks | frames, looping, ICC |
//! | MP4 / MOV / 3GP | `udta`, `meta`, XMP `uuid` (as same-size `free` boxes), header times | all media and indexes |
//! | HEIC / AVIF | Exif and XMP item bytes (in place) | the image items and their properties |
//!
//! For comparison, Signal re-encodes photos on Android and desktop (which drops all
//! metadata) and on iOS strips everything but the orientation from a photo it does not
//! re-encode; it does not strip metadata from a video it sends without transcoding (see
//! the PR that added this crate for links to their source).

mod bmff;
mod bytes;
mod exif;
mod gif;
mod jpeg;
mod png;
mod webp;

use thiserror::Error;

/// A file's format, from its first bytes (never from its name).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Jpeg,
    Png,
    Webp,
    Gif,
    /// HEIC / HEIF (HEVC-coded still images).
    Heic,
    /// AVIF (AV1-coded still images).
    Avif,
    /// An ISO base media movie: MP4, MOV, M4V, M4A, 3GP.
    Movie,
    /// A photo format whose metadata this crate cannot remove (TIFF, camera RAW, JPEG
    /// XL). The caller must treat it as "could not be cleaned".
    UnsupportedImage,
    /// Anything else (documents, archives, audio...): not a photo or video.
    Other,
}

impl Format {
    /// Whether this is a photo or video whose metadata should be removed before sharing.
    pub fn is_media(self) -> bool {
        !matches!(self, Format::Other)
    }
}

/// What could not be removed even though the file was otherwise cleaned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Residual {
    /// A video track of sensor telemetry (GoPro `gpmd`, Google `camm`, Sony `rtmd`) that
    /// can carry a GPS track. It is not removed (that needs re-muxing the file).
    TelemetryTrack,
}

/// Why a file could not be cleaned.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScrubError {
    #[error("the file ends early")]
    Truncated,
    #[error("the file is malformed: {0}")]
    Malformed(&'static str),
    #[error("this kind of photo cannot be cleaned")]
    Unsupported,
}

/// A cleaned file.
#[derive(Debug, PartialEq, Eq)]
pub struct Cleaned {
    pub bytes: Vec<u8>,
    /// Metadata that is still in `bytes`. Empty when the file is fully clean.
    pub residuals: Vec<Residual>,
}

/// Sniff a file's format from its first bytes.
pub fn sniff(data: &[u8]) -> Format {
    let starts = |magic: &[u8]| data.starts_with(magic);
    if starts(&[0xFF, 0xD8, 0xFF]) {
        return Format::Jpeg;
    }
    if starts(b"\x89PNG\r\n\x1a\n") {
        return Format::Png;
    }
    if starts(b"RIFF") && data.get(8..12) == Some(b"WEBP") {
        return Format::Webp;
    }
    if starts(b"GIF87a") || starts(b"GIF89a") {
        return Format::Gif;
    }
    if starts(b"II*\0") || starts(b"MM\0*") || starts(&[0xFF, 0x0A]) || starts(b"\0\0\0\x0CJXL ") {
        // TIFF and every TIFF-based camera RAW (DNG, CR2, NEF, ARW...), JPEG XL.
        return Format::UnsupportedImage;
    }
    if let Some(brands) = bmff::brands(data) {
        let major = brands.first().copied().unwrap_or_default();
        let has = |b: &[u8; 4]| brands.iter().any(|x| x == b);
        let heic = [
            b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx", b"mif1", b"msf1",
        ];
        if major == *b"avif" || major == *b"avis" || (heic.contains(&&major) && has(b"avif")) {
            return Format::Avif;
        }
        if heic.contains(&&major) {
            return Format::Heic;
        }
        return Format::Movie;
    }
    Format::Other
}

/// Remove identifying metadata from `data`. `Format::Other` comes back unchanged;
/// [`Format::UnsupportedImage`] is an error.
pub fn scrub(data: &[u8]) -> Result<Cleaned, ScrubError> {
    let clean = |bytes| {
        Ok(Cleaned {
            bytes,
            residuals: Vec::new(),
        })
    };
    match sniff(data) {
        Format::Jpeg => clean(jpeg::scrub(data)?),
        Format::Png => clean(png::scrub(data)?),
        Format::Webp => clean(webp::scrub(data)?),
        Format::Gif => clean(gif::scrub(data)?),
        Format::Movie => {
            let mut bytes = data.to_vec();
            let residuals = bmff::scrub_movie(&mut bytes)?;
            Ok(Cleaned { bytes, residuals })
        }
        Format::Heic | Format::Avif => {
            let mut bytes = data.to_vec();
            let residuals = bmff::scrub_heif(&mut bytes)?;
            Ok(Cleaned { bytes, residuals })
        }
        Format::UnsupportedImage => Err(ScrubError::Unsupported),
        Format::Other => clean(data.to_vec()),
    }
}

/// [`scrub`], taking ownership so a large video is cleaned in place instead of copied.
/// On failure the bytes come back with the error (possibly with some metadata already
/// removed, never with anything added).
pub fn scrub_owned(mut data: Vec<u8>) -> Result<Cleaned, (ScrubError, Vec<u8>)> {
    let in_place = match sniff(&data) {
        Format::Movie => bmff::scrub_movie(&mut data),
        Format::Heic | Format::Avif => bmff::scrub_heif(&mut data),
        Format::Other => Ok(Vec::new()),
        _ => {
            return match scrub(&data) {
                Ok(clean) => Ok(clean),
                Err(e) => Err((e, data)),
            }
        }
    };
    match in_place {
        Ok(residuals) => Ok(Cleaned {
            bytes: data,
            residuals,
        }),
        Err(e) => Err((e, data)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_by_content_not_name() {
        assert_eq!(sniff(&jpeg::tests::camera_jpeg(1)), Format::Jpeg);
        assert_eq!(sniff(&png::tests::camera_png(1)), Format::Png);
        assert_eq!(sniff(&webp::tests::camera_webp()), Format::Webp);
        assert_eq!(sniff(&gif::tests::camera_gif()), Format::Gif);
        assert_eq!(sniff(&bmff::tests::camera_mov(false)), Format::Movie);
        assert_eq!(sniff(&bmff::tests::camera_heic()), Format::Heic);
        let avif = bmff::tests::bx(b"ftyp", b"avif\0\0\0\0mif1miaf");
        assert_eq!(sniff(&avif), Format::Avif);
        assert_eq!(sniff(b"II*\0rest of a DNG"), Format::UnsupportedImage);
        assert_eq!(sniff(b"%PDF-1.7"), Format::Other);
        assert_eq!(sniff(b""), Format::Other);
        assert!(!Format::Other.is_media());
        assert!(Format::UnsupportedImage.is_media());
    }

    #[test]
    fn dispatches_and_reports() {
        assert!(scrub(&jpeg::tests::camera_jpeg(6)).is_ok());
        assert_eq!(scrub(b"II*\0raw"), Err(ScrubError::Unsupported));
        assert_eq!(
            scrub(b"%PDF-1.7").expect("other").bytes,
            b"%PDF-1.7".to_vec()
        );
        assert_eq!(
            scrub(&bmff::tests::camera_mov(true))
                .expect("mov")
                .residuals,
            vec![Residual::TelemetryTrack]
        );
        // The owned form agrees with the borrowed one and hands back what it cannot clean.
        for input in [
            jpeg::tests::camera_jpeg(6),
            bmff::tests::camera_mov(true),
            bmff::tests::camera_heic(),
            b"%PDF".to_vec(),
        ] {
            assert_eq!(scrub_owned(input.clone()).ok(), scrub(&input).ok());
        }
        assert_eq!(
            scrub_owned(b"II*\0raw".to_vec()),
            Err((ScrubError::Unsupported, b"II*\0raw".to_vec()))
        );
    }
}
