#!/usr/bin/env python3
"""Generate Harmony's app icon files from one geometric design (the "chord ring").

Six peers on a ring, every pair linked: a full mesh with no server in the middle.
Outputs (into the directory given as argv[1]):
  icon.svg          full-tile master (Linux scalable icon)
  icon-macos.svg    the same tile inset on Apple's 1024 grid (824 px tile + shadow)
  icon-<n>.png      full-tile PNGs (Linux hicolor sizes + the window icon)
  icon.ico          Windows exe/installer icon (16..256, each size drawn at that size)
  icon.icns         macOS bundle icon (16..1024, inset, each size drawn at that size)
  icon-ios.svg      iPhone master: the square, full-bleed tile (iOS rounds the corners itself)
  icon-ios-1024.png iPhone icon, opaque, no alpha (scripts/ios/finish-app.sh puts it in the app)
Sizes up to 32 px use a "small" drawing (bigger dots, heavier links) so they stay legible.
Rasterised with Chromium through Playwright, so it needs Python 3 with Pillow, and Node with the
`playwright` package and its Chromium. Run from the repository root:
  python3 scripts/app-icon/generate.py crates/app/assets
The outputs are committed; rerun only when the design changes.
"""
import io, math, os, struct, subprocess, sys, json, tempfile
from PIL import Image

DOTS = ["#fbbf24", "#fb923c", "#34d399", "#38bdf8", "#a78bfa", "#fb7185"]  # clockwise from top

def tile(detail: str, square: bool = False) -> str:
    """The icon tile in a 100x100 box. detail: 'full' or 'small'. square: no rounded corners
    and no rim, for iOS, which masks the corners itself and wants an opaque square."""
    small = detail == "small"
    ring, dot_r = (26, 9.5) if small else (27, 7.5)
    link_w, link_op = (3.2, ".42") if small else (1.8, ".34")
    pts = [(50 + ring * math.cos(math.radians(-90 + 60 * k)),
            50 + ring * math.sin(math.radians(-90 + 60 * k))) for k in range(6)]
    links = "".join(f'<line x1="{a[0]:.2f}" y1="{a[1]:.2f}" x2="{b[0]:.2f}" y2="{b[1]:.2f}"/>'
                    for i, a in enumerate(pts) for b in pts[i + 1:])
    dots = "".join(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="{dot_r}" fill="{c}"/>' for (x, y), c in zip(pts, DOTS))
    edge = "" if small or square else ('<rect x=".4" y=".4" width="99.2" height="99.2" rx="22" fill="none" '
                             'stroke="#ffffff" stroke-opacity=".14" stroke-width=".8"/>')
    return ('<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">'
            '<stop offset="0" stop-color="#232326"/><stop offset="1" stop-color="#0a0a0b"/></linearGradient>'
            f'<rect width="100" height="100" rx="{0 if square else 22.4}" fill="url(#bg)"/>' + edge +
            f'<g stroke="#ffffff" stroke-opacity="{link_op}" stroke-width="{link_w}">{links}</g>{dots}')

def svg_full(detail="full", px=1024) -> str:
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" width="{px}" height="{px}">'
            f'<defs/>{tile(detail)}</svg>')

def svg_ios(px=1024) -> str:
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" width="{px}" height="{px}">'
            f'<defs/>{tile("full", square=True)}</svg>')

def svg_macos(detail="full", px=1024) -> str:
    # Apple's macOS icon grid: a 824x824 tile centred in a 1024 canvas, with a soft drop shadow.
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="{px}" height="{px}">'
            '<defs><filter id="sh" x="-20%" y="-20%" width="140%" height="140%">'
            '<feDropShadow dx="0" dy="10" stdDeviation="10" flood-color="#000" flood-opacity=".3"/></filter></defs>'
            f'<g filter="url(#sh)"><svg x="100" y="100" width="824" height="824" viewBox="0 0 100 100">{tile(detail)}</svg></g></svg>')

RENDER_JS = r"""
const { chromium } = require('playwright');
const jobs = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));
(async () => {
  const b = await chromium.launch();
  for (const j of jobs) {
    const p = await b.newPage({ viewport: { width: j.px, height: j.px }, deviceScaleFactor: 1 });
    await p.setContent(`<html><body style="margin:0;background:transparent">${j.svg.replace(/width="\d+" height="\d+"/, `width="${j.px}" height="${j.px}"`)}</body></html>`);
    await p.screenshot({ path: j.out, omitBackground: true, clip: { x: 0, y: 0, width: j.px, height: j.px } });
    await p.close();
  }
  await b.close();
})();
"""

def render(jobs, tmp):
    """jobs: list of (svg, px) -> list of PIL images, rendered by Chromium at exactly px."""
    spec = [{"svg": s, "px": px, "out": os.path.join(tmp, f"r{i}.png")} for i, (s, px) in enumerate(jobs)]
    jf, sf = os.path.join(tmp, "jobs.json"), os.path.join(tmp, "render.js")
    open(jf, "w").write(json.dumps(spec)); open(sf, "w").write(RENDER_JS)
    subprocess.run(["node", sf, jf], check=True)
    return [Image.open(j["out"]).convert("RGBA") for j in spec]

def png_bytes(im):
    b = io.BytesIO(); im.save(b, "PNG", optimize=True); return b.getvalue()

def ico_bytes(images):
    """ICO with 32-bit DIB entries below 256 px and a PNG entry at 256 (the classic, widest-compatible layout)."""
    entries = []
    for im in images:
        w, h = im.size
        if w >= 256:
            data = png_bytes(im)
        else:
            px = im.transpose(Image.FLIP_TOP_BOTTOM).tobytes("raw", "BGRA")
            mask_row = ((w + 31) // 32) * 4  # 1-bit AND mask, all zero (alpha does the work)
            data = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, len(px) + mask_row * h, 0, 0, 0, 0) + px + b"\0" * (mask_row * h)
        entries.append((w, h, data))
    out = struct.pack("<HHH", 0, 1, len(entries))
    off = 6 + 16 * len(entries)
    for w, h, data in entries:
        out += struct.pack("<BBBBHHII", w % 256, h % 256, 0, 0, 1, 32, len(data), off); off += len(data)
    return out + b"".join(d for _, _, d in entries)

ICNS_TYPES = [(b"icp4", 16), (b"ic11", 32), (b"icp5", 32), (b"ic12", 64), (b"ic07", 128),
              (b"ic13", 256), (b"ic08", 256), (b"ic14", 512), (b"ic09", 512), (b"ic10", 1024)]

def icns_bytes(by_px):
    body = b"".join(t + struct.pack(">I", 8 + len(d)) + d for t, d in ((t, png_bytes(by_px[px])) for t, px in ICNS_TYPES))
    return b"icns" + struct.pack(">I", 8 + len(body)) + body

def main(out):
    os.makedirs(out, exist_ok=True)
    detail = lambda px: "small" if px <= 32 else "full"
    open(os.path.join(out, "icon.svg"), "w").write(svg_full() + "\n")
    open(os.path.join(out, "icon-macos.svg"), "w").write(svg_macos() + "\n")
    open(os.path.join(out, "icon-ios.svg"), "w").write(svg_ios() + "\n")
    png_sizes = [32, 48, 64, 128, 256, 512, 1024]
    ico_sizes = [16, 24, 32, 48, 64, 128, 256]
    mac_sizes = sorted({px for _, px in ICNS_TYPES})
    with tempfile.TemporaryDirectory() as tmp:
        full_px = sorted(set(png_sizes + ico_sizes))
        full = dict(zip(full_px, render([(svg_full(detail(px)), px) for px in full_px], tmp)))
        mac = dict(zip(mac_sizes, render([(svg_macos(detail(px)), px) for px in mac_sizes], tmp)))
        ios = render([(svg_ios(), 1024)], tmp)[0]
    for px in png_sizes:
        full[px].save(os.path.join(out, f"icon-{px}.png"), "PNG", optimize=True)
    open(os.path.join(out, "icon.ico"), "wb").write(ico_bytes([full[px] for px in ico_sizes]))
    open(os.path.join(out, "icon.icns"), "wb").write(icns_bytes(mac))
    ios.convert("RGB").save(os.path.join(out, "icon-ios-1024.png"), "PNG", optimize=True)
    print("wrote", sorted(os.listdir(out)))

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
