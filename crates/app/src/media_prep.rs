//! Prepare a picked file for sending: remove identifying metadata from photos and
//! videos (location, device, times, owner) with `harmony-scrub`, and turn an HEIC photo
//! into a JPEG where the operating system can decode HEIC.
//!
//! Everything here runs on the SENDER before a byte leaves the device. A file that is
//! not a photo or video is sent unchanged. A photo or video that cannot be fully cleaned
//! comes back as [`Prepared::NeedsConsent`] with a plain reason, and the composer asks
//! the person before sending it (Send anyway / Cancel).
//!
//! HEIC conversion uses the OS decoder only, so no HEVC decoder ships with Harmony
//! (HEVC is patent-encumbered; macOS licenses it): on macOS through `sips`, the system
//! image tool built on ImageIO. Windows and Linux have no decoder we can rely on (on
//! Windows it is an optional Store extension), so there an HEIC photo is cleaned IN
//! PLACE and sent as HEIC; viewers whose webview cannot show HEIC get the Save card.

use harmony_runner::RawFile;
use harmony_scrub::{Format, Residual, ScrubError};

/// A picked file, ready to send or waiting for the person's say-so.
#[derive(Debug)]
pub(crate) enum Prepared {
    /// Cleaned (or not a photo or video): send it.
    Ready(RawFile),
    /// A photo or video that could not be fully cleaned. `file` is the best we have
    /// (partly cleaned where possible); `reason` says, in plain words, what may remain.
    NeedsConsent { file: RawFile, reason: String },
}

/// Prepare `bytes` named `name` for sending. CPU-bound (and on macOS it runs `sips`
/// for HEIC), so it runs on a blocking thread.
pub(crate) async fn prepare(bytes: Vec<u8>, name: String) -> Prepared {
    let fallback_name = name.clone();
    match tokio::task::spawn_blocking(move || prepare_blocking(bytes, name)).await {
        Ok(prepared) => prepared,
        // The task panicked or was cancelled: we no longer hold the bytes, so ask the
        // person to pick the file again rather than send anything.
        Err(_) => Prepared::NeedsConsent {
            file: RawFile {
                bytes: Vec::new(),
                name: fallback_name,
            },
            reason: "Something went wrong while preparing this file. Please attach it again."
                .to_owned(),
        },
    }
}

fn prepare_blocking(bytes: Vec<u8>, name: String) -> Prepared {
    let format = harmony_scrub::sniff(&bytes);
    if !format.is_media() {
        return Prepared::Ready(RawFile { bytes, name });
    }
    #[cfg(target_os = "macos")]
    if format == Format::Heic {
        match heic_to_jpeg(&bytes) {
            Ok(jpeg) => match harmony_scrub::scrub_owned(jpeg) {
                Ok(clean) if clean.residuals.is_empty() => {
                    return Prepared::Ready(RawFile {
                        bytes: clean.bytes,
                        name: with_extension(&name, "jpg"),
                    })
                }
                // Fall through and clean the HEIC itself.
                _ => tracing::warn!("converted HEIC could not be cleaned; sending HEIC"),
            },
            Err(e) => tracing::warn!("HEIC conversion failed ({e}); sending HEIC"),
        }
    }
    match harmony_scrub::scrub_owned(bytes) {
        Ok(clean) => match clean.residuals.first() {
            None => Prepared::Ready(RawFile {
                bytes: clean.bytes,
                name,
            }),
            Some(Residual::TelemetryTrack) => Prepared::NeedsConsent {
                file: RawFile {
                    bytes: clean.bytes,
                    name,
                },
                reason: "This video has a sensor track (from a GoPro, a drone or a similar \
                         camera) that can hold the GPS route it was filmed along. Harmony \
                         removed the other hidden details but can't remove that track."
                    .to_owned(),
            },
        },
        Err((error, bytes)) => Prepared::NeedsConsent {
            file: RawFile { bytes, name },
            reason: unclean_reason(format, &error),
        },
    }
}

/// Why a photo or video could not be cleaned, in plain words.
fn unclean_reason(format: Format, error: &ScrubError) -> String {
    let what = match format {
        Format::Movie => "video",
        _ => "photo",
    };
    match error {
        ScrubError::Unsupported => format!(
            "Harmony can't remove hidden details such as where and when it was taken from \
             this kind of {what} (TIFF, camera RAW or JPEG XL)."
        ),
        _ => format!(
            "Harmony couldn't read this {what} well enough to remove hidden details such as \
             where and when it was taken."
        ),
    }
}

/// `name` with its extension replaced (or added).
#[cfg(any(target_os = "macos", test))]
fn with_extension(name: &str, ext: &str) -> String {
    let stem = match name.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem,
        _ => name,
    };
    format!("{stem}.{ext}")
}

/// Decode an HEIC with the macOS system decoder and re-encode it as a JPEG (quality
/// 90), through `/usr/bin/sips` in a private temporary folder that is removed after.
/// The JPEG keeps the photo's metadata (sips copies it); the caller cleans it.
#[cfg(target_os = "macos")]
pub(crate) fn heic_to_jpeg(heic: &[u8]) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::DirBuilderExt as _;
    use std::process::Command;

    let mut tag = [0u8; 16];
    {
        use rand_core::RngCore as _;
        rand_core::OsRng
            .try_fill_bytes(&mut tag)
            .map_err(|e| e.to_string())?;
    }
    let tag: String = tag.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("harmony-heic-{tag}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| e.to_string())?;
    let result = (|| {
        let input = dir.join("in.heic");
        let output = dir.join("out.jpg");
        std::fs::write(&input, heic).map_err(|e| e.to_string())?;
        let status = Command::new("/usr/bin/sips")
            .args(["-s", "format", "jpeg", "-s", "formatOptions", "90"])
            .arg(&input)
            .arg("--out")
            .arg(&output)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(format!("sips exited with {status}"));
        }
        std::fs::read(&output).map_err(|e| e.to_string())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jpeg_with_exif() -> Vec<u8> {
        // SOI, APP1 Exif carrying "GPS", a minimal scan, EOI.
        let mut j = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x0F];
        j.extend_from_slice(b"Exif\0\0MM\0*GPS");
        j.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x02, 0x11, 0x22, 0xFF, 0xD9]);
        j
    }

    #[test]
    fn a_photo_is_cleaned_and_a_document_is_untouched() {
        match prepare_blocking(jpeg_with_exif(), "IMG_1.jpg".into()) {
            Prepared::Ready(f) => {
                assert_eq!(f.name, "IMG_1.jpg");
                assert!(!f.bytes.windows(3).any(|w| w == b"GPS"));
            }
            other => panic!("expected Ready, got {other:?}"),
        }
        let pdf = b"%PDF-1.7 GPS".to_vec();
        match prepare_blocking(pdf.clone(), "a.pdf".into()) {
            Prepared::Ready(f) => assert_eq!(f.bytes, pdf),
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn a_photo_that_cannot_be_cleaned_needs_consent() {
        let raw = b"II*\0camera raw with GPS".to_vec();
        match prepare_blocking(raw.clone(), "DSC_1.dng".into()) {
            Prepared::NeedsConsent { file, reason } => {
                assert_eq!(file.bytes, raw);
                assert!(reason.contains("camera RAW"));
            }
            other => panic!("expected NeedsConsent, got {other:?}"),
        }
        let broken = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00];
        assert!(matches!(
            prepare_blocking(broken, "x.jpg".into()),
            Prepared::NeedsConsent { .. }
        ));
    }

    #[test]
    fn extensions_are_replaced() {
        assert_eq!(with_extension("IMG_1234.HEIC", "jpg"), "IMG_1234.jpg");
        assert_eq!(with_extension("photo", "jpg"), "photo.jpg");
        assert_eq!(with_extension(".heic", "jpg"), ".heic.jpg");
    }
}
