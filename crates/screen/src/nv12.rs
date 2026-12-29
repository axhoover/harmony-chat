//! BGRA → NV12 conversion for hardware encoders that take NV12 (Windows Media Foundation).
//! Pure, compiled everywhere so its tests run on every CI runner. BT.601 limited range, the
//! same colour matrix OpenH264's RGB source adapter uses, so a share looks the same whichever
//! encoder made it.

/// Convert a tight BGRA image (`w` x `h`, both even) to NV12: `w*h` bytes of luma, then
/// `w*h/2` bytes of interleaved U,V at half resolution (each the mean of a 2x2 block). A
/// buffer shorter than `w*h*4` yields a buffer of the right size with the missing part
/// black, never a panic.
pub(crate) fn bgra_to_nv12(bgra: &[u8], w: u32, h: u32) -> Vec<u8> {
    let (w, h) = (w as usize, h as usize);
    let mut out = vec![0u8; w * h + w * h / 2];
    let px = |x: usize, y: usize| -> (i32, i32, i32) {
        let i = (y * w + x) * 4;
        match bgra.get(i..i + 3) {
            Some(p) => (i32::from(p[2]), i32::from(p[1]), i32::from(p[0])),
            None => (0, 0, 0),
        }
    };
    let (luma, chroma) = out.split_at_mut(w * h);
    for y in 0..h {
        for x in 0..w {
            let (r, g, b) = px(x, y);
            luma[y * w + x] = (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16).clamp(0, 255) as u8;
        }
    }
    for cy in 0..h / 2 {
        for cx in 0..w / 2 {
            let (mut r, mut g, mut b) = (0, 0, 0);
            for (dx, dy) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
                let (pr, pg, pb) = px(cx * 2 + dx, cy * 2 + dy);
                r += pr;
                g += pg;
                b += pb;
            }
            let (r, g, b) = ((r + 2) / 4, (g + 2) / 4, (b + 2) / 4);
            let u = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
            let v = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
            let i = cy * w + cx * 2;
            if let Some(uv) = chroma.get_mut(i..i + 2) {
                uv[0] = u.clamp(0, 255) as u8;
                uv[1] = v.clamp(0, 255) as u8;
            }
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::bgra_to_nv12;

    fn solid(w: u32, h: u32, b: u8, g: u8, r: u8) -> Vec<u8> {
        (0..w * h).flat_map(|_| [b, g, r, 255]).collect()
    }

    #[test]
    /// Values from the integer BT.601 formulas Microsoft documents for RGB to YUV
    /// (<https://learn.microsoft.com/en-us/windows/win32/medfound/recommended-8-bit-yuv-formats-for-video-rendering>).
    fn known_colours_map_to_bt601_limited_range() {
        let cases = [
            ((0, 0, 0), (16, 128, 128)),
            ((255, 255, 255), (235, 128, 128)),
            ((255, 0, 0), (82, 90, 240)),
            ((0, 255, 0), (144, 54, 34)),
            ((0, 0, 255), (41, 240, 110)),
        ];
        for ((r, g, b), (y, u, v)) in cases {
            let nv12 = bgra_to_nv12(&solid(4, 2, b, g, r), 4, 2);
            assert_eq!(nv12.len(), 12);
            assert!(
                nv12[..8].iter().all(|&l| l == y),
                "luma of {r},{g},{b}: {nv12:?}"
            );
            assert_eq!(&nv12[8..], &[u, v, u, v], "chroma of {r},{g},{b}");
        }
    }

    #[test]
    fn chroma_is_the_mean_of_its_block_and_short_input_is_safe() {
        // Left 2x2 block: two white, two black pixels -> mid grey chroma (neutral).
        let mut img = solid(2, 2, 0, 0, 0);
        img[..8].copy_from_slice(&[255, 255, 255, 255, 255, 255, 255, 255]);
        let nv12 = bgra_to_nv12(&img, 2, 2);
        assert_eq!(&nv12[4..], &[128, 128]);
        assert_eq!(bgra_to_nv12(&[], 4, 4).len(), 24);
    }
}
