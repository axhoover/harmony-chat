//! Drawing the mouse pointer into a captured BGRA frame. Pure, no platform types: the
//! Windows Desktop Duplication capture (`capture_dda.rs`) hands us the pointer's shape and
//! position separately from the desktop image (unlike Windows.Graphics.Capture and
//! ScreenCaptureKit, which draw it themselves), so a whole-screen share would otherwise show
//! no pointer. The three shape kinds and how each combines with the desktop follow
//! `DXGI_OUTDUPL_POINTER_SHAPE_TYPE` (Microsoft's Desktop Duplication sample does the same).

/// The kind of pointer image, as Desktop Duplication describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PointerKind {
    /// 1 bit per pixel, `height` rows of AND mask followed by `height` rows of XOR mask
    /// (the shape's reported height is twice the pointer's).
    Monochrome,
    /// 32-bit BGRA, alpha-blended onto the desktop.
    Color,
    /// 32-bit BGRA whose alpha byte is a mask: 0 = replace the desktop pixel with the
    /// colour, otherwise XOR the colour into it.
    MaskedColor,
}

/// A pointer image to draw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PointerShape {
    pub(crate) kind: PointerKind,
    /// Width in pixels.
    pub(crate) width: u32,
    /// Height in pixels as REPORTED (for [`PointerKind::Monochrome`], twice the pointer's).
    pub(crate) height: u32,
    /// Bytes per row of `data`.
    pub(crate) pitch: u32,
    pub(crate) data: Vec<u8>,
}

/// Draw `shape` into the tight BGRA `frame` (`frame_w` x `frame_h`) with its top-left corner
/// at (`x`, `y`) in frame pixels; the parts outside the frame are clipped. A shape whose
/// data is shorter than its size says is drawn only as far as the data goes. Never panics.
pub(crate) fn draw_pointer(
    frame: &mut [u8],
    frame_w: u32,
    frame_h: u32,
    shape: &PointerShape,
    x: i32,
    y: i32,
) {
    let rows = match shape.kind {
        PointerKind::Monochrome => shape.height / 2,
        PointerKind::Color | PointerKind::MaskedColor => shape.height,
    };
    for row in 0..rows {
        let fy = i64::from(y) + i64::from(row);
        if fy < 0 || fy >= i64::from(frame_h) {
            continue;
        }
        for col in 0..shape.width {
            let fx = i64::from(x) + i64::from(col);
            if fx < 0 || fx >= i64::from(frame_w) {
                continue;
            }
            let at = ((fy as usize) * frame_w as usize + fx as usize) * 4;
            let Some(dst) = frame.get_mut(at..at + 4) else {
                continue;
            };
            match shape.kind {
                PointerKind::Monochrome => {
                    let bit = |r: u32| -> Option<bool> {
                        let byte = shape
                            .data
                            .get((r * shape.pitch + col / 8) as usize)
                            .copied()?;
                        Some(byte & (0x80 >> (col % 8)) != 0)
                    };
                    let (Some(and), Some(xor)) = (bit(row), bit(row + rows)) else {
                        continue;
                    };
                    for c in dst.iter_mut().take(3) {
                        let kept = if and { *c } else { 0 };
                        *c = if xor { kept ^ 0xFF } else { kept };
                    }
                }
                PointerKind::Color | PointerKind::MaskedColor => {
                    let i = (row * shape.pitch + col * 4) as usize;
                    let Some(src) = shape.data.get(i..i + 4) else {
                        continue;
                    };
                    if shape.kind == PointerKind::Color {
                        let a = u32::from(src[3]);
                        for c in 0..3 {
                            let blended =
                                (u32::from(src[c]) * a + u32::from(dst[c]) * (255 - a) + 127) / 255;
                            dst[c] = blended as u8;
                        }
                    } else if src[3] == 0 {
                        dst[..3].copy_from_slice(&src[..3]);
                    } else {
                        for c in 0..3 {
                            dst[c] ^= src[c];
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn frame(w: u32, h: u32, v: u8) -> Vec<u8> {
        let mut f = vec![v; (w * h * 4) as usize];
        for px in f.chunks_mut(4) {
            px[3] = 255;
        }
        f
    }

    fn px(f: &[u8], w: u32, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * w + x) * 4) as usize;
        [f[i], f[i + 1], f[i + 2], f[i + 3]]
    }

    #[test]
    fn colour_pointer_blends_by_alpha_and_clips_at_the_edges() {
        let mut f = frame(4, 4, 100);
        // 2x2: opaque white, transparent, half red, opaque black.
        let shape = PointerShape {
            kind: PointerKind::Color,
            width: 2,
            height: 2,
            pitch: 8,
            data: vec![255, 255, 255, 255, 9, 9, 9, 0, 0, 0, 255, 128, 0, 0, 0, 255],
        };
        draw_pointer(&mut f, 4, 4, &shape, 1, 1);
        assert_eq!(px(&f, 4, 1, 1), [255, 255, 255, 255]);
        assert_eq!(px(&f, 4, 2, 1), [100, 100, 100, 255]);
        assert_eq!(px(&f, 4, 1, 2), [50, 50, 178, 255]);
        assert_eq!(px(&f, 4, 2, 2), [0, 0, 0, 255]);
        assert_eq!(px(&f, 4, 0, 0), [100, 100, 100, 255]);
        // Half off the frame on every side: no panic, only the inside is drawn.
        draw_pointer(&mut f, 4, 4, &shape, 3, -1);
        draw_pointer(&mut f, 4, 4, &shape, -1, 3);
        assert_eq!(px(&f, 4, 3, 0), [50, 50, 178, 255]);
    }

    #[test]
    fn monochrome_pointer_applies_and_then_xor() {
        let mut f = frame(8, 1, 0x40);
        // One row, 4 pixels: (AND, XOR) = (1,0) keep, (0,0) black, (0,1) white, (1,1) invert.
        let shape = PointerShape {
            kind: PointerKind::Monochrome,
            width: 4,
            height: 2,
            pitch: 1,
            data: vec![0b1001_0000, 0b0011_0000],
        };
        draw_pointer(&mut f, 8, 1, &shape, 0, 0);
        assert_eq!(px(&f, 8, 0, 0), [0x40, 0x40, 0x40, 255]);
        assert_eq!(px(&f, 8, 1, 0), [0, 0, 0, 255]);
        assert_eq!(px(&f, 8, 2, 0), [0xFF, 0xFF, 0xFF, 255]);
        assert_eq!(px(&f, 8, 3, 0), [0xBF, 0xBF, 0xBF, 255]);
    }

    #[test]
    fn masked_colour_pointer_replaces_or_xors() {
        let mut f = frame(2, 1, 0x0F);
        let shape = PointerShape {
            kind: PointerKind::MaskedColor,
            width: 2,
            height: 1,
            pitch: 8,
            data: vec![1, 2, 3, 0, 0xF0, 0xF0, 0xF0, 0xFF],
        };
        draw_pointer(&mut f, 2, 1, &shape, 0, 0);
        assert_eq!(px(&f, 2, 0, 0), [1, 2, 3, 255]);
        assert_eq!(px(&f, 2, 1, 0), [0xFF, 0xFF, 0xFF, 255]);
    }

    #[test]
    fn a_short_shape_buffer_draws_what_it_has() {
        let mut f = frame(4, 4, 7);
        let shape = PointerShape {
            kind: PointerKind::Color,
            width: 4,
            height: 4,
            pitch: 16,
            data: vec![255; 20],
        };
        draw_pointer(&mut f, 4, 4, &shape, 0, 0);
        assert_eq!(px(&f, 4, 0, 0), [255, 255, 255, 255]);
        assert_eq!(px(&f, 4, 1, 1), [7, 7, 7, 255]);
    }
}
