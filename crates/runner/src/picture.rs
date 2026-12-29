//! Pictures people pick for a profile or a space: a PREVIEW the app shows in its
//! crop step, and the NORMALIZED square that is served and referenced.
//!
//! Both decode an untrusted file, so both sit behind the same guards: a cap on
//! the encoded bytes ([`MAX_AVATAR_SOURCE_BYTES`]) checked before the decoder sees
//! anything, and the decoder's own [`image::Limits`] (dimensions and allocation)
//! while it runs. The file's orientation tag is applied, so a phone photo taken
//! sideways is upright in both the preview and the result, and the crop the app
//! sends is in that upright frame.
//!
//! The result is always an 8-bit PNG (an alpha channel only when the picture has
//! transparency), re-encoded from pixels, so no metadata of the original file
//! travels. A 16-bit source used to stay 16-bit and come out near twice the
//! [`MAX_AVATAR_BYTES`] cap, which refused most pictures saved with a wide colour
//! range; the conversion to 8 bits fixes that, and a picture that is still over the
//! cap (noise compresses badly) is made smaller rather than refused.

use std::io::Cursor;

use harmony_core_types::{AvatarMime, AVATAR_TARGET_DIM, MAX_AVATAR_BYTES};
use image::codecs::png::{CompressionType, FilterType as PngFilter, PngEncoder};
use image::imageops::FilterType;
use image::{DynamicImage, ImageDecoder, ImageEncoder, ImageReader, Limits};

use crate::RunnerError;

/// Hard cap on the RAW (encoded) bytes of a picked picture we will even attempt
/// to decode, applied BEFORE the bytes reach the decoder. Large enough for a
/// full-resolution phone photo or a Retina screenshot; the decoder's
/// [`MAX_PICTURE_DIM`] / [`MAX_PICTURE_ALLOC`] limits bound the memory it may use.
pub const MAX_AVATAR_SOURCE_BYTES: usize = 64 * 1024 * 1024;
/// The widest or tallest picture the decoder accepts.
pub(crate) const MAX_PICTURE_DIM: u32 = 16_384;
/// The most memory the decoder may allocate for one picture.
pub(crate) const MAX_PICTURE_ALLOC: u64 = 512 * 1024 * 1024;
/// The longest side of the preview the crop step shows.
pub const PICTURE_PREVIEW_DIM: u32 = 1024;
/// Smaller squares tried, in order, when a normalized picture is over the cap.
const FALLBACK_DIMS: [u32; 2] = [192, 128];

/// A square part of a picture, in pixels of the UPRIGHT picture (orientation
/// applied), as the app's crop step chose it. Out-of-range values are clamped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SquareCrop {
    pub x: u32,
    pub y: u32,
    pub side: u32,
}

/// What the crop step shows: a small re-encoded copy of the picture and the size
/// of the upright original, which the crop is expressed in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PicturePreview {
    /// The preview's bytes (PNG when the picture has transparency, else JPEG).
    pub bytes: Vec<u8>,
    /// `image/png` or `image/jpeg`.
    pub mime: &'static str,
    /// Width of the upright original, in pixels.
    pub width: u32,
    /// Height of the upright original, in pixels.
    pub height: u32,
}

fn image_error(e: impl std::fmt::Display) -> RunnerError {
    RunnerError::Image(e.to_string())
}

/// Decode an untrusted picture behind the size guard and the decoder limits, and
/// turn it upright.
pub(crate) fn decode_picture(input: &[u8]) -> Result<DynamicImage, RunnerError> {
    if input.len() > MAX_AVATAR_SOURCE_BYTES {
        return Err(RunnerError::Image(format!(
            "too large: the file is {} MB, and a picture can be at most {} MB",
            input.len().div_ceil(1024 * 1024),
            MAX_AVATAR_SOURCE_BYTES / (1024 * 1024)
        )));
    }
    let reader = ImageReader::new(Cursor::new(input))
        .with_guessed_format()
        .map_err(|e| RunnerError::Image(format!("decode: {e}")))?;
    let mut decoder = reader
        .into_decoder()
        .map_err(|e| RunnerError::Image(format!("decode: {e}")))?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_PICTURE_DIM);
    limits.max_image_height = Some(MAX_PICTURE_DIM);
    limits.max_alloc = Some(MAX_PICTURE_ALLOC);
    decoder
        .set_limits(limits)
        .map_err(|e| RunnerError::Image(format!("decode: {e}")))?;
    // A missing or unreadable orientation tag means "as stored".
    let orientation = decoder.orientation().ok();
    let mut image = DynamicImage::from_decoder(decoder)
        .map_err(|e| RunnerError::Image(format!("decode: {e}")))?;
    if let Some(orientation) = orientation {
        image.apply_orientation(orientation);
    }
    Ok(image)
}

/// Whether any pixel of `image` is not fully opaque.
fn has_transparency(image: &DynamicImage) -> bool {
    if !image.color().has_alpha() {
        return false;
    }
    image.to_rgba8().pixels().any(|p| p.0[3] != u8::MAX)
}

/// `image` as 8 bits per channel: RGBA only when it has transparency, else RGB.
fn to_eight_bit(image: &DynamicImage) -> DynamicImage {
    if has_transparency(image) {
        DynamicImage::ImageRgba8(image.to_rgba8())
    } else {
        DynamicImage::ImageRgb8(image.to_rgb8())
    }
}

/// Encode an 8-bit `image` as a PNG, compressed as well as the encoder can.
fn encode_png(image: &DynamicImage) -> Result<Vec<u8>, RunnerError> {
    let mut out = Vec::new();
    let encoder =
        PngEncoder::new_with_quality(&mut out, CompressionType::Best, PngFilter::Adaptive);
    encoder
        .write_image(
            image.as_bytes(),
            image.width(),
            image.height(),
            image.color().into(),
        )
        .map_err(|e| RunnerError::Image(format!("encode: {e}")))?;
    Ok(out)
}

/// The square of `image` that `crop` names, clamped into the picture; the
/// centred largest square when `crop` is `None`. Pure.
pub(crate) fn crop_square(width: u32, height: u32, crop: Option<SquareCrop>) -> SquareCrop {
    let largest = width.min(height).max(1);
    match crop {
        None => SquareCrop {
            x: (width.saturating_sub(largest)) / 2,
            y: (height.saturating_sub(largest)) / 2,
            side: largest,
        },
        Some(crop) => {
            let side = crop.side.clamp(1, largest);
            SquareCrop {
                x: crop.x.min(width.saturating_sub(side)),
                y: crop.y.min(height.saturating_sub(side)),
                side,
            }
        }
    }
}

/// Decode an untrusted picture, cut out the square `crop` names (the centred
/// largest square when `None`), scale it to [`AVATAR_TARGET_DIM`] and re-encode it
/// as an 8-bit PNG, returning the bytes and their [`AvatarMime`].
///
/// This is where picked pictures are handled; it lives in the runner (the impure
/// shell), never the engine. CPU-bound and total: a malformed or oversize picture
/// yields a typed [`RunnerError::Image`], never a panic. A result over
/// [`MAX_AVATAR_BYTES`] is tried again at a smaller size before it is refused.
pub fn normalize_avatar_image(
    input: &[u8],
    crop: Option<SquareCrop>,
) -> Result<(Vec<u8>, AvatarMime), RunnerError> {
    let image = decode_picture(input)?;
    let square = crop_square(image.width(), image.height(), crop);
    let cut = image.crop_imm(square.x, square.y, square.side, square.side);
    let cut = to_eight_bit(&cut);
    let mut last = 0;
    for dim in std::iter::once(AVATAR_TARGET_DIM).chain(FALLBACK_DIMS) {
        let scaled = cut.resize_exact(dim, dim, FilterType::Lanczos3);
        let out = encode_png(&scaled)?;
        if out.len() as u64 <= u64::from(MAX_AVATAR_BYTES) {
            return Ok((out, AvatarMime::Png));
        }
        last = out.len();
    }
    Err(RunnerError::Image(format!(
        "encode: the picture is still {last} bytes after scaling, over the {MAX_AVATAR_BYTES}-byte cap"
    )))
}

/// A preview of an untrusted picture for the app's crop step: upright, at most
/// [`PICTURE_PREVIEW_DIM`] on its longer side, re-encoded (so the webview never
/// decodes the original file). CPU-bound: call it off the UI thread.
pub fn picture_preview(input: &[u8]) -> Result<PicturePreview, RunnerError> {
    let image = decode_picture(input)?;
    let (width, height) = (image.width(), image.height());
    let small = if width.max(height) > PICTURE_PREVIEW_DIM {
        image.resize(
            PICTURE_PREVIEW_DIM,
            PICTURE_PREVIEW_DIM,
            FilterType::Triangle,
        )
    } else {
        image
    };
    let small = to_eight_bit(&small);
    let (bytes, mime) = if small.color().has_alpha() {
        (encode_png(&small)?, "image/png")
    } else {
        let mut out = Vec::new();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 85)
            .encode_image(&small)
            .map_err(image_error)?;
        (out, "image/jpeg")
    };
    Ok(PicturePreview {
        bytes,
        mime,
        width,
        height,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, ImageFormat, Rgb, RgbImage, Rgba};

    fn encode(image: DynamicImage, format: ImageFormat) -> Vec<u8> {
        let mut bytes = Vec::new();
        image
            .write_to(&mut Cursor::new(&mut bytes), format)
            .expect("encode test image");
        bytes
    }

    /// A deterministic pseudo-random byte stream (noise compresses badly, which
    /// is the hard case for the size cap).
    fn noise(seed: u32) -> impl FnMut() -> u8 {
        let mut s = seed;
        move || {
            s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (s >> 24) as u8
        }
    }

    fn decoded(bytes: &[u8]) -> DynamicImage {
        image::load_from_memory(bytes).expect("re-decode normalized")
    }

    /// The reported bug: a picture saved with 16 bits per channel (common for
    /// screenshots and photos exported from a Mac) was refused as "could not be
    /// read" because its 256 px PNG stayed 16-bit and went over the cap.
    #[test]
    fn a_sixteen_bit_picture_is_accepted_as_a_space_picture() {
        let mut rnd = noise(7);
        let deep = ImageBuffer::<Rgba<u16>, _>::from_fn(1200, 900, |_, _| {
            let v = u16::from(rnd()) * 257;
            Rgba([v, v / 2, v / 3, u16::MAX])
        });
        let input = encode(DynamicImage::ImageRgba16(deep), ImageFormat::Png);
        let (bytes, mime) = normalize_avatar_image(&input, None).expect("16-bit picture");
        assert_eq!(mime, AvatarMime::Png);
        assert!(bytes.len() as u64 <= u64::from(MAX_AVATAR_BYTES));
        let out = decoded(&bytes);
        assert_eq!(
            (out.width(), out.height()),
            (AVATAR_TARGET_DIM, AVATAR_TARGET_DIM)
        );
        assert_eq!(out.color(), image::ColorType::Rgb8, "opaque: 8-bit RGB");
    }

    /// Worst case for the cap: transparent noise, which no PNG compresses. It is
    /// made smaller, never refused.
    #[test]
    fn transparent_noise_still_fits_the_cap() {
        let mut rnd = noise(11);
        let img = ImageBuffer::<Rgba<u8>, _>::from_fn(800, 800, |_, _| {
            Rgba([rnd(), rnd(), rnd(), rnd()])
        });
        let input = encode(DynamicImage::ImageRgba8(img), ImageFormat::Png);
        let (bytes, _) = normalize_avatar_image(&input, None).expect("noise picture");
        assert!(bytes.len() as u64 <= u64::from(MAX_AVATAR_BYTES));
        assert!(decoded(&bytes).color().has_alpha(), "transparency kept");
    }

    /// A file of more than the old 8 MB guard (a Retina screenshot is often
    /// bigger) is accepted.
    #[test]
    fn a_picture_file_over_eight_megabytes_is_accepted() {
        let mut rnd = noise(3);
        let img = RgbImage::from_fn(2400, 1600, |_, _| Rgb([rnd(), rnd(), rnd()]));
        let input = encode(DynamicImage::ImageRgb8(img), ImageFormat::Png);
        assert!(input.len() > 8 * 1024 * 1024, "test input is over 8 MB");
        normalize_avatar_image(&input, None).expect("big file");
    }

    #[test]
    fn a_file_over_the_source_cap_is_refused_before_decoding() {
        let huge = vec![0u8; MAX_AVATAR_SOURCE_BYTES + 1];
        let err = normalize_avatar_image(&huge, None).unwrap_err();
        assert!(err.to_string().contains("too large"), "{err}");
    }

    #[test]
    fn malformed_bytes_are_a_decode_error() {
        let err = normalize_avatar_image(b"definitely not an image", None).unwrap_err();
        assert!(matches!(err, RunnerError::Image(_)));
        assert!(err.to_string().contains("decode"), "{err}");
    }

    /// The crop the app sends picks exactly that part of the picture: a picture
    /// whose left half is red and right half blue, cropped to the right half,
    /// comes out blue.
    #[test]
    fn the_chosen_square_is_what_is_kept() {
        let img = RgbImage::from_fn(400, 200, |x, _| {
            if x < 200 {
                Rgb([255, 0, 0])
            } else {
                Rgb([0, 0, 255])
            }
        });
        let input = encode(DynamicImage::ImageRgb8(img), ImageFormat::Png);
        let crop = SquareCrop {
            x: 200,
            y: 0,
            side: 200,
        };
        let (bytes, _) = normalize_avatar_image(&input, Some(crop)).expect("crop");
        let out = decoded(&bytes).to_rgb8();
        let centre = out.get_pixel(AVATAR_TARGET_DIM / 2, AVATAR_TARGET_DIM / 2);
        assert_eq!(centre.0, [0, 0, 255]);
    }

    /// A crop outside the picture is pulled back in, never an error or a panic.
    #[test]
    fn an_out_of_range_crop_is_clamped() {
        assert_eq!(
            crop_square(
                400,
                200,
                Some(SquareCrop {
                    x: 390,
                    y: 150,
                    side: 999
                })
            ),
            SquareCrop {
                x: 200,
                y: 0,
                side: 200
            }
        );
        assert_eq!(
            crop_square(
                400,
                200,
                Some(SquareCrop {
                    x: 0,
                    y: 0,
                    side: 0
                })
            ),
            SquareCrop {
                x: 0,
                y: 0,
                side: 1
            }
        );
        assert_eq!(
            crop_square(400, 200, None),
            SquareCrop {
                x: 100,
                y: 0,
                side: 200
            }
        );
        assert_eq!(
            crop_square(0, 0, None),
            SquareCrop {
                x: 0,
                y: 0,
                side: 1
            }
        );
    }

    /// The preview is small, upright and reports the original's size, which the
    /// crop is expressed in.
    #[test]
    fn the_preview_is_small_and_reports_the_original_size() {
        let img = RgbImage::from_fn(3000, 2000, |x, y| {
            Rgb([(x % 256) as u8, (y % 256) as u8, 0])
        });
        let input = encode(DynamicImage::ImageRgb8(img), ImageFormat::Jpeg);
        let preview = picture_preview(&input).expect("preview");
        assert_eq!((preview.width, preview.height), (3000, 2000));
        assert_eq!(preview.mime, "image/jpeg");
        let small = decoded(&preview.bytes);
        assert_eq!(small.width().max(small.height()), PICTURE_PREVIEW_DIM);
    }
}
