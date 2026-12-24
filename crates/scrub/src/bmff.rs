//! ISO base media files: MP4 / MOV / M4V / 3GP videos and HEIC / AVIF photos.
//!
//! Everything is done IN PLACE on a copy, keeping every box at its size and offset, so
//! no sample offset (`stco` / `co64` / `iloc`) needs rewriting and nothing is re-encoded:
//! - Metadata containers (`udta`, `meta` under `moov` / `trak`, and Adobe's XMP `uuid`
//!   box) are turned into `free` boxes with zeroed contents. That removes QuickTime and
//!   iTunes-style location (`©xyz`, `com.apple.quicktime.location.ISO6709`), make, model,
//!   software, creation date, author and XMP.
//! - The creation and modification times in `mvhd`, `tkhd` and `mdhd` are zeroed.
//! - In a HEIF/AVIF photo's top-level `meta`, the bytes of every `Exif` item are replaced
//!   by an empty Exif structure and every XMP item (`mime`, `application/rdf+xml`) by
//!   an empty XMP document padded with spaces. Orientation in these formats is the
//!   `irot` / `imir` properties, which stay.
//!
//! What it does NOT remove is reported: a timed-metadata track of a kind known to carry
//! GPS (GoPro `gpmd`, Google `camm`, Sony `rtmd`) cannot be emptied without rewriting the
//! file, so it becomes [`Residual::TelemetryTrack`] and the caller asks the sender.

use crate::bytes::{be_u16, be_u32, be_u64, be_uint, slice, slice_mut, to_usize, u8_at};
use crate::{Residual, ScrubError};

/// Adobe's XMP `uuid` box id.
const XMP_UUID: [u8; 16] = [
    0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8, 0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF, 0xAC,
];

/// What an XMP item becomes: an empty XMP document (then spaces).
const EMPTY_XMP: &[u8] = br#"<x:xmpmeta xmlns:x="adobe:ns:meta/"/>"#;

/// Sample-entry formats of timed metadata that carries location.
const TELEMETRY_FORMATS: &[&[u8; 4]] = &[b"gpmd", b"camm", b"rtmd"];

/// One box: where its header starts, where its payload starts and where it ends.
#[derive(Clone, Copy, Debug)]
struct BoxAt {
    kind: [u8; 4],
    start: usize,
    payload: usize,
    end: usize,
}

/// The boxes directly inside `[start, end)`.
fn boxes(data: &[u8], start: usize, end: usize) -> Result<Vec<BoxAt>, ScrubError> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        if end - pos < 8 {
            // A few trailing padding bytes inside a container are tolerated.
            if slice(data, pos, end - pos)?.iter().all(|b| *b == 0) {
                break;
            }
            return Err(ScrubError::Malformed("box header cut short"));
        }
        let size32 = be_u32(data, pos)?;
        let kind_bytes = slice(data, pos + 4, 4)?;
        let kind = [kind_bytes[0], kind_bytes[1], kind_bytes[2], kind_bytes[3]];
        let (size, mut payload) = match size32 {
            0 => (end - pos, pos + 8),
            1 => (to_usize(be_u64(data, pos + 8)?)?, pos + 16),
            n => (to_usize(u64::from(n))?, pos + 8),
        };
        if kind == *b"uuid" {
            payload += 16;
        }
        let box_end = pos.checked_add(size).ok_or(ScrubError::Truncated)?;
        if size < payload - pos || box_end > end {
            return Err(ScrubError::Malformed("box runs past its parent"));
        }
        out.push(BoxAt {
            kind,
            start: pos,
            payload,
            end: box_end,
        });
        pos = box_end;
    }
    Ok(out)
}

/// The brands of the leading `ftyp` box: (major, compatible...).
pub(crate) fn brands(data: &[u8]) -> Option<Vec<[u8; 4]>> {
    if slice(data, 4, 4).ok()? != b"ftyp" {
        return None;
    }
    let size = to_usize(u64::from(be_u32(data, 0).ok()?)).ok()?;
    let body = data.get(8..size)?;
    let mut out = Vec::new();
    let (major, _) = body.as_chunks::<4>();
    out.push(*major.first()?);
    let (compatible, _) = body.get(8..)?.as_chunks::<4>();
    out.extend_from_slice(compatible);
    Some(out)
}

/// Turn a box into a `free` box of the same size with zeroed contents.
fn blank(data: &mut [u8], b: BoxAt) -> Result<(), ScrubError> {
    // A 64-bit or uuid header keeps its size fields; only the type and the bytes after
    // the size fields change. Writing `free` over `uuid` drops the uuid meaning; its 16
    // id bytes are zeroed with the rest.
    slice_mut(data, b.start + 4, 4)?.copy_from_slice(b"free");
    let body_start = if be_u32(data, b.start)? == 1 {
        b.start + 16
    } else {
        b.start + 8
    };
    slice_mut(data, body_start, b.end - body_start)?.fill(0);
    Ok(())
}

/// Zero the creation and modification times of an `mvhd` / `tkhd` / `mdhd` full box.
fn zero_times(data: &mut [u8], b: BoxAt) -> Result<(), ScrubError> {
    let version = u8_at(data, b.payload)?;
    let width = if version == 1 { 8 } else { 4 };
    slice_mut(data, b.payload + 4, 2 * width)?.fill(0);
    Ok(())
}

/// Scrub the movie structure: every `moov` (and fragment `moof`) and any top-level
/// metadata box. Returns what could not be removed.
pub(crate) fn scrub_movie(data: &mut [u8]) -> Result<Vec<Residual>, ScrubError> {
    let mut residuals = Vec::new();
    let top = boxes(data, 0, data.len())?;
    for b in top {
        match &b.kind {
            b"moov" | b"moof" => walk(data, b, &mut residuals)?,
            b"udta" => blank(data, b)?,
            b"uuid" if slice(data, b.start + 8, 16)? == XMP_UUID => blank(data, b)?,
            _ => {}
        }
    }
    Ok(residuals)
}

fn walk(data: &mut [u8], parent: BoxAt, residuals: &mut Vec<Residual>) -> Result<(), ScrubError> {
    for b in boxes(data, parent.payload, parent.end)? {
        match &b.kind {
            b"udta" | b"meta" => blank(data, b)?,
            b"uuid" if slice(data, b.start + 8, 16)? == XMP_UUID => blank(data, b)?,
            b"mvhd" | b"tkhd" | b"mdhd" => zero_times(data, b)?,
            b"trak" | b"mdia" | b"minf" | b"stbl" | b"traf" => walk(data, b, residuals)?,
            b"stsd" => {
                // Full box header, entry count, then sample entries (each a box).
                let entries = boxes(data, b.payload + 8, b.end)?;
                if entries
                    .iter()
                    .any(|e| TELEMETRY_FORMATS.iter().any(|f| e.kind == **f))
                    && !residuals.contains(&Residual::TelemetryTrack)
                {
                    residuals.push(Residual::TelemetryTrack);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Scrub a HEIF / AVIF still image: empty its Exif and XMP items, and scrub any movie
/// structure it also carries (image sequences).
pub(crate) fn scrub_heif(data: &mut [u8]) -> Result<Vec<Residual>, ScrubError> {
    let top = boxes(data, 0, data.len())?;
    let meta = top
        .iter()
        .find(|b| b.kind == *b"meta")
        .copied()
        .ok_or(ScrubError::Malformed("HEIF file without a meta box"))?;
    // `meta` is a full box: 4 bytes of version and flags before its children.
    let children = boxes(data, meta.payload + 4, meta.end)?;
    let find = |kind: &[u8; 4]| children.iter().find(|b| b.kind == *kind).copied();
    let iinf = find(b"iinf").ok_or(ScrubError::Malformed("HEIF meta without iinf"))?;
    let iloc = find(b"iloc").ok_or(ScrubError::Malformed("HEIF meta without iloc"))?;
    let idat = find(b"idat");

    let (exif_items, xmp_items) = metadata_items(data, iinf)?;
    for (id, is_exif) in exif_items
        .iter()
        .map(|id| (*id, true))
        .chain(xmp_items.iter().map(|id| (*id, false)))
    {
        for (offset, len) in item_extents(data, iloc, idat, id)? {
            let bytes = slice_mut(data, offset, len)?;
            if is_exif {
                // A 4-byte offset of 0 to an empty TIFF structure, then zeros.
                bytes.fill(0);
                let empty = crate::exif::empty();
                if let Some(dst) = bytes.get_mut(4..4 + empty.len()) {
                    dst.copy_from_slice(&empty);
                }
            } else {
                // An empty but valid XMP document, padded with spaces.
                bytes.fill(b' ');
                if let Some(dst) = bytes.get_mut(..EMPTY_XMP.len()) {
                    dst.copy_from_slice(EMPTY_XMP);
                }
            }
        }
    }
    // Some HEIF files also carry a `moov` (sequences, Live Photos in one file).
    let mut residuals = Vec::new();
    for b in top {
        match &b.kind {
            b"moov" => walk(data, b, &mut residuals)?,
            b"udta" => blank(data, b)?,
            b"uuid" if slice(data, b.start + 8, 16)? == XMP_UUID => blank(data, b)?,
            _ => {}
        }
    }
    Ok(residuals)
}

/// The ids of the Exif items and of the XMP items listed in `iinf`.
fn metadata_items(data: &[u8], iinf: BoxAt) -> Result<(Vec<u32>, Vec<u32>), ScrubError> {
    let version = u8_at(data, iinf.payload)?;
    let first = iinf.payload + 4 + if version == 0 { 2 } else { 4 };
    let mut exif = Vec::new();
    let mut xmp = Vec::new();
    for infe in boxes(data, first, iinf.end)? {
        if infe.kind != *b"infe" {
            continue;
        }
        let v = u8_at(data, infe.payload)?;
        if v < 2 {
            continue; // versions 0 and 1 carry no item type
        }
        let mut p = infe.payload + 4;
        let id = if v == 2 {
            let id = u32::from(be_u16(data, p)?);
            p += 2;
            id
        } else {
            let id = be_u32(data, p)?;
            p += 4;
            id
        };
        p += 2; // protection index
        let item_type = slice(data, p, 4)?;
        p += 4;
        if item_type == b"Exif" {
            exif.push(id);
        } else if item_type == b"mime" {
            // item_name, then content_type: both NUL-terminated strings.
            let rest = slice(data, p, infe.end.saturating_sub(p))?;
            let mut strings = rest.split(|b| *b == 0);
            let _item_name = strings.next();
            let content_type = strings.next().unwrap_or_default();
            if content_type == b"application/rdf+xml" {
                xmp.push(id);
            }
        }
    }
    Ok((exif, xmp))
}

/// The absolute `(offset, len)` byte extents of item `id`, from `iloc`.
fn item_extents(
    data: &[u8],
    iloc: BoxAt,
    idat: Option<BoxAt>,
    id: u32,
) -> Result<Vec<(usize, usize)>, ScrubError> {
    let version = u8_at(data, iloc.payload)?;
    if version > 2 {
        return Err(ScrubError::Malformed("unknown iloc version"));
    }
    let mut p = iloc.payload + 4;
    let sizes = u8_at(data, p)?;
    let more = u8_at(data, p + 1)?;
    p += 2;
    let offset_size = usize::from(sizes >> 4);
    let length_size = usize::from(sizes & 0x0F);
    let base_offset_size = usize::from(more >> 4);
    let index_size = if version >= 1 {
        usize::from(more & 0x0F)
    } else {
        0
    };
    let count = if version < 2 {
        let c = be_u16(data, p)?;
        p += 2;
        u32::from(c)
    } else {
        let c = be_u32(data, p)?;
        p += 4;
        c
    };
    for _ in 0..count {
        let item = if version < 2 {
            let i = u32::from(be_u16(data, p)?);
            p += 2;
            i
        } else {
            let i = be_u32(data, p)?;
            p += 4;
            i
        };
        let method = if version >= 1 {
            let m = be_u16(data, p)? & 0x000F;
            p += 2;
            m
        } else {
            0
        };
        p += 2; // data reference index
        let base = be_uint(data, p, base_offset_size)?;
        p += base_offset_size;
        let extents = be_u16(data, p)?;
        p += 2;
        let mut found = Vec::new();
        for _ in 0..extents {
            p += index_size;
            let off = be_uint(data, p, offset_size)?;
            p += offset_size;
            let len = be_uint(data, p, length_size)?;
            p += length_size;
            found.push((off, len));
        }
        if item != id {
            continue;
        }
        let origin = match (method, idat) {
            (0, _) => 0usize,
            (1, Some(idat)) => idat.payload,
            _ => {
                return Err(ScrubError::Malformed(
                    "metadata item stored in a way we cannot locate",
                ))
            }
        };
        let mut out = Vec::new();
        for (off, len) in found {
            if len == 0 {
                return Err(ScrubError::Malformed("metadata item of unstated length"));
            }
            let start = origin
                .checked_add(to_usize(base)?)
                .and_then(|s| s.checked_add(to_usize(off).ok()?))
                .ok_or(ScrubError::Truncated)?;
            let len = to_usize(len)?;
            slice(data, start, len)?;
            out.push((start, len));
        }
        return Ok(out);
    }
    Err(ScrubError::Malformed("metadata item missing from iloc"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn bx(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut b = u32::try_from(body.len() + 8)
            .unwrap_or(0)
            .to_be_bytes()
            .to_vec();
        b.extend_from_slice(kind);
        b.extend_from_slice(body);
        b
    }

    fn full(kind: &[u8; 4], version: u8, body: &[u8]) -> Vec<u8> {
        let mut b = vec![version, 0, 0, 0];
        b.extend_from_slice(body);
        bx(kind, &b)
    }

    /// An iPhone-like movie: mvhd/tkhd/mdhd times, moov/meta with keys and a location,
    /// udta with ©xyz, a GoPro telemetry track optionally, then mdat.
    pub(crate) fn camera_mov(telemetry: bool) -> Vec<u8> {
        let mut out = bx(b"ftyp", b"qt  \0\0\0\0qt  ");
        let mvhd = full(b"mvhd", 0, &[0xAA; 96]);
        let tkhd = full(b"tkhd", 1, &[0xBB; 92]);
        let mdhd = full(b"mdhd", 0, &[0xCC; 20]);
        let entry = bx(if telemetry { b"gpmd" } else { b"avc1" }, &[0; 8]);
        let mut stsd_body = 1u32.to_be_bytes().to_vec();
        stsd_body.extend(entry);
        let stsd = full(b"stsd", 0, &stsd_body);
        let stbl = bx(b"stbl", &[stsd, bx(b"stco", &[0; 8])].concat());
        let minf = bx(b"minf", &stbl);
        let mdia = bx(b"mdia", &[mdhd, minf].concat());
        let trak_udta = bx(b"udta", b"track name: Alex's iPhone");
        let trak = bx(b"trak", &[tkhd, mdia, trak_udta].concat());
        let meta = full(
            b"meta",
            0,
            b"keys com.apple.quicktime.location.ISO6709 +40.7128-074.0060/ make Apple",
        );
        let udta = bx(b"udta", b"\xA9xyz+40.7128-074.0060/");
        let mut uuid = XMP_UUID.to_vec();
        uuid.extend_from_slice(b"<x:xmpmeta>CreatorTool</x:xmpmeta>");
        let xmp = bx(b"uuid", &uuid);
        out.extend(bx(b"moov", &[mvhd, trak, meta, udta, xmp].concat()));
        out.extend(bx(b"mdat", b"FRAMEDATA"));
        out
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn a_movie_keeps_its_size_and_media_and_loses_its_metadata() {
        let original = camera_mov(false);
        let mut data = original.clone();
        let residuals = scrub_movie(&mut data).expect("scrub");
        assert!(residuals.is_empty());
        assert_eq!(data.len(), original.len(), "every offset stays valid");
        for leak in [
            &b"40.7128"[..],
            b"Alex",
            b"Apple",
            b"CreatorTool",
            &XMP_UUID,
        ] {
            assert!(
                !contains(&data, leak),
                "{:?}",
                String::from_utf8_lossy(leak)
            );
        }
        assert!(data.ends_with(&bx(b"mdat", b"FRAMEDATA")));
        assert!(contains(&data, b"stco"));
        // mvhd v0: times at payload+4..+12 zeroed, the rest (timescale...) kept.
        let at = data.windows(4).position(|w| w == b"mvhd").expect("mvhd") + 4;
        assert_eq!(&data[at + 4..at + 12], &[0; 8]);
        assert_eq!(data[at + 12], 0xAA);
        // tkhd v1: 16 bytes of times zeroed.
        let at = data.windows(4).position(|w| w == b"tkhd").expect("tkhd") + 4;
        assert_eq!(&data[at + 4..at + 20], &[0; 16]);
        assert_eq!(data[at + 20], 0xBB);
        // Scrubbing again changes nothing.
        let mut again = data.clone();
        scrub_movie(&mut again).expect("again");
        assert_eq!(again, data);
    }

    #[test]
    fn a_telemetry_track_is_reported() {
        let mut data = camera_mov(true);
        assert_eq!(
            scrub_movie(&mut data).expect("scrub"),
            vec![Residual::TelemetryTrack]
        );
    }

    /// A HEIC-like file: ftyp heic, meta with iinf (image, Exif, XMP), iloc pointing
    /// into mdat (method 0) for the image and Exif and into idat (method 1) for XMP.
    pub(crate) fn camera_heic() -> Vec<u8> {
        let ftyp = bx(b"ftyp", b"heic\0\0\0\0mif1heic");
        let exif_payload = [&[0u8, 0, 0, 6][..], b"Exif\0\0", b"MM\0*GPS-40.7128-Pixel"].concat();
        let xmp_payload = b"<x:xmpmeta>owner</x:xmpmeta>".to_vec();
        let image = b"HEVCSLICE".to_vec();
        let infe = |id: u16, kind: &[u8; 4], extra: &[u8]| {
            let mut b = id.to_be_bytes().to_vec();
            b.extend_from_slice(&[0, 0]);
            b.extend_from_slice(kind);
            b.extend_from_slice(extra);
            full(b"infe", 2, &b)
        };
        let mut iinf_body = 3u16.to_be_bytes().to_vec();
        // Each infe: item_name (empty here), then for `mime` the content type.
        iinf_body.extend(infe(1, b"hvc1", b"\0"));
        iinf_body.extend(infe(2, b"Exif", b"\0"));
        iinf_body.extend(infe(3, b"mime", b"\0application/rdf+xml\0"));
        let iinf = full(b"iinf", 0, &iinf_body);
        let idat = bx(b"idat", &xmp_payload);
        // Layout: ftyp, meta (fixed size, computed below), mdat(image ‖ exif).
        let build = |mdat_payload_at: u32| {
            let mut iloc_body = vec![0x44, 0x00]; // offset 4, length 4, base 0, index 0
            iloc_body.extend_from_slice(&3u16.to_be_bytes());
            let mut item = |id: u16, method: u16, off: u32, len: u32| {
                iloc_body.extend_from_slice(&id.to_be_bytes());
                iloc_body.extend_from_slice(&method.to_be_bytes());
                iloc_body.extend_from_slice(&0u16.to_be_bytes());
                iloc_body.extend_from_slice(&1u16.to_be_bytes());
                iloc_body.extend_from_slice(&off.to_be_bytes());
                iloc_body.extend_from_slice(&len.to_be_bytes());
            };
            let image_len = u32::try_from(image.len()).unwrap_or(0);
            let exif_len = u32::try_from(exif_payload.len()).unwrap_or(0);
            let xmp_len = u32::try_from(xmp_payload.len()).unwrap_or(0);
            item(1, 0, mdat_payload_at, image_len);
            item(2, 0, mdat_payload_at + image_len, exif_len);
            item(3, 1, 0, xmp_len);
            let iloc = full(b"iloc", 1, &iloc_body);
            let hdlr = full(b"hdlr", 0, b"\0\0\0\0pict\0\0\0\0\0\0\0\0\0\0\0\0\0");
            full(
                b"meta",
                0,
                &[hdlr, iinf.clone(), iloc, idat.clone()].concat(),
            )
        };
        let meta_len = build(0).len();
        let mdat_payload_at = u32::try_from(ftyp.len() + meta_len + 8).unwrap_or(0);
        let meta = build(mdat_payload_at);
        let mdat = bx(b"mdat", &[image.clone(), exif_payload.clone()].concat());
        [ftyp, meta, mdat].concat()
    }

    #[test]
    fn a_heic_loses_exif_and_xmp_and_keeps_the_image() {
        let original = camera_heic();
        let mut data = original.clone();
        assert!(scrub_heif(&mut data).expect("scrub").is_empty());
        assert_eq!(data.len(), original.len());
        for leak in [&b"GPS"[..], b"Pixel", b"owner", b"40.7128"] {
            assert!(
                !contains(&data, leak),
                "{:?}",
                String::from_utf8_lossy(leak)
            );
        }
        assert!(contains(&data, b"HEVCSLICE"));
        // The Exif item is now offset 0 + an empty TIFF structure.
        assert!(contains(
            &data,
            &[[0u8, 0, 0, 0].as_slice(), &crate::exif::empty()].concat()
        ));
        let mut again = data.clone();
        scrub_heif(&mut again).expect("again");
        assert_eq!(again, data);
    }

    #[test]
    fn malformed_containers_are_errors_not_panics() {
        for good in [camera_mov(true), camera_heic()] {
            for cut in 0..good.len() {
                let mut d = good[..cut].to_vec();
                let _ = scrub_movie(&mut d);
                let mut d = good[..cut].to_vec();
                let _ = scrub_heif(&mut d);
            }
        }
        let mut lying = bx(b"moov", b"");
        lying[3] = 200; // size past the end
        assert!(scrub_movie(&mut lying).is_err());
    }
}
