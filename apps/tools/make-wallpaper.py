#!/usr/bin/env python3
"""Generate the Marock Linux default wallpaper reproducibly.

3840x2160, pure black background, huge white "ML" centered,
small "MAROCK LINUX" beneath. Uses PIL when available; falls back
to a pure-python PNG writer (block-letter ML) so it works anywhere.
Output is deterministic for a given environment/font.
"""
import os
import struct
import sys
import zlib

W, H = 3840, 2160
OUT_DEFAULT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..",
    "rootfs", "usr", "share", "backgrounds", "marock-ml.png")

FONT_CANDIDATES = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
]


def render_pil(path):
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGB", (W, H), (0, 0, 0))
    draw = ImageDraw.Draw(img)
    font_path = next((p for p in FONT_CANDIDATES if os.path.exists(p)), None)
    if font_path is None:
        return False
    # Huge ML: scale font so text width is ~55% of canvas.
    size = 100
    while True:
        font = ImageFont.truetype(font_path, size)
        bbox = draw.textbbox((0, 0), "ML", font=font)
        if bbox[2] - bbox[0] >= int(W * 0.55) or size > 3000:
            break
        size += 50
    bbox = draw.textbbox((0, 0), "ML", font=font)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    x = (W - tw) // 2 - bbox[0]
    y = (H - th) // 2 - bbox[1] - 140
    draw.text((x, y), "ML", font=font, fill=(255, 255, 255))
    small = ImageFont.truetype(font_path, 110)
    label = "M A R O C K   L I N U X"
    bbox = draw.textbbox((0, 0), label, font=small)
    tw = bbox[2] - bbox[0]
    draw.text(((W - tw) // 2 - bbox[0], y + th + 220), label,
              font=small, fill=(255, 255, 255))
    img.save(path, "PNG", optimize=True)
    return True


def _png_chunk(tag, data):
    chunk = struct.pack(">I", len(data)) + tag + data
    chunk += struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    return chunk


def render_fallback(path):
    """Pure-python: white block letters ML on black, no font needed."""
    # 5x7 block glyphs
    glyphs = {
        "M": ["10001", "11011", "10101", "10001", "10001", "10001", "10001"],
        "L": ["10000", "10000", "10000", "10000", "10000", "10000", "11111"],
    }
    scale = 190
    text = "ML"
    tw = sum(5 * scale for _ in text) + scale * (len(text) - 1)
    th = 7 * scale
    ox, oy = (W - tw) // 2, (H - th) // 2 - 140
    rows = [bytearray(W * 3) for _ in range(H)]
    cx = ox
    for ch in text:
        for gy, row in enumerate(glyphs[ch]):
            for gx, bit in enumerate(row):
                if bit != "1":
                    continue
                for yy in range(oy + gy * scale, oy + (gy + 1) * scale):
                    start = (cx + gx * scale) * 3
                    rows[yy][start:start + scale * 3] = b"\xff" * (scale * 3)
        cx += 6 * scale
    raw = b"".join(b"\x00" + bytes(r) for r in rows)
    png = (b"\x89PNG\r\n\x1a\n"
           + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0))
           + _png_chunk(b"IDAT", zlib.compress(raw, 9))
           + _png_chunk(b"IEND", b""))
    with open(path, "wb") as fh:
        fh.write(png)


def main(argv):
    out = os.path.abspath(argv[1]) if len(argv) > 1 else os.path.abspath(OUT_DEFAULT)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    try:
        if not render_pil(out):
            render_fallback(out)
    except ImportError:
        render_fallback(out)
    print("wrote %s (%d bytes)" % (out, os.path.getsize(out)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
