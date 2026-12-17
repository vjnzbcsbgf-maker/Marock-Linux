#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Generate the Marock Linux wallpapers reproducibly.

All variants are 3840x2160 and share the same ML identity.  The
default ``classic`` variant is the historical wallpaper: pure black
(#000), huge white "ML", a cyan (#00e5ff) accent line + dot, and
letterspaced "MAROCK LINUX" beneath.  Its bytes are intentionally
kept stable.  The other common, non-personalized variants are
``minimal`` (more black space), ``stealth`` (dim ML only, for discreet
use in public), ``architecture`` (subtle deterministic grid/frame),
and ``lockscreen`` (small dim ML low on the canvas, leaving the
clock/unlock area dark).  Variants are identical for every install:
no username, hostname, random seed, timestamp or other per-user data
is ever rendered, so choosing one does not create a unique image.

Use ``--variant NAME [OUTPUT]`` for one variant, ``--all DIRECTORY``
for the complete set, or ``--list-variants`` to inspect the catalog.
With no options the classic default is written to the rootfs path;
with one positional argument that path receives the classic variant,
exactly as the build scripts have always invoked this tool.

Determinism contract (product reproducibility, docs/product/
reproducibility.md): the output bytes must depend ONLY on this file,
never on the build host. An earlier version preferred PIL + a host
TrueType font (DejaVu/Liberation/Noto, whichever existed) and fell
back to block letters otherwise, so the same commit produced
different wallpaper bytes on a developer machine (PIL + DejaVu)
than in the Debian CI container (no PIL, no fonts) -- which changed
the overlay cpio, the initrd and therefore the ISO/.img hashes
cross-host. That path is gone.

This renderer is pure stdlib, single-path, with no font, library or
environment input:

  * Letterforms are stroke segments defined below (unit box, y up).
  * Each stroke becomes a capsule polygon (rectangle + polygonal
    round caps). Cap offsets use hardcoded cos/sin literals and
    IEEE-754 double arithmetic only -- no libm trig, whose last-ulp
    results can differ between platforms and flip boundary pixels.
  * Rasterization is scanline polygon fill at 2x supersampling over
    each text line's bounding box, then a fixed 2x2 box downsample
    (anti-aliased edges, identical arithmetic everywhere).
  * PNG is written by hand: IHDR + one IDAT (zlib level 9, filter 0
    on every row) + IEND. No tIME/text chunks, no host metadata.
    The only remaining toolchain variable is the zlib DEFLATE
    implementation itself, pinned by the build container (see
    docs/product/reproducibility.md).
  * If SOURCE_DATE_EPOCH is set, the output file mtime is pinned
    to it (build scripts also touch the staging tree).
"""
import argparse
import math
import os
import struct
import sys
import tempfile
import zlib

W, H = 3840, 2160
WHITE = (255, 255, 255)
BLACK = (0, 0, 0)
ACCENT = (0, 229, 255)  # #00e5ff, branding Marock
SS = 2  # supersampling factor per axis
OUT_DEFAULT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..",
    "rootfs", "usr", "share", "backgrounds", "marock-ml.png")

# Ordered catalog: --all writes in this order.  Filenames are part of
# the product surface; do not rename them casually.
VARIANTS = {
    "classic": {
        "filename": "marock-ml.png",
        "description": "ML blanco enorme sobre negro (default)",
    },
    "minimal": {
        "filename": "marock-ml-minimal.png",
        "description": "ML blanco mas pequeno, maximo espacio negro",
    },
    "stealth": {
        "filename": "marock-ml-stealth.png",
        "description": "Solo ML atenuado, sin texto ni acento",
    },
    "architecture": {
        "filename": "marock-ml-architecture.png",
        "description": "ML blanco con rejilla y marco tecnicos sutiles",
    },
    "lockscreen": {
        "filename": "marock-ml-lockscreen.png",
        "description": "ML atenuado abajo; reloj/desbloqueo sobre negro",
    },
}
DEFAULT_VARIANT = "classic"

# Stroke glyphs: unit box, x in [0, 0.72], y in [0, 1] (y up).
# Each glyph is a list of segments ((x1, y1), (x2, y2)).
def _arc(cx, cy, rx, ry, a0, a1, steps):
    """Ellipse arc as segments; angles in turns, hardcoded trig table."""
    if not isinstance(steps, int) or isinstance(steps, bool) \
            or steps <= 0:
        raise ValueError("arc steps must be a positive integer")
    if not all(math.isfinite(v) for v in (cx, cy, rx, ry, a0, a1)):
        raise ValueError("arc geometry must be finite")
    # cos/sin for k/24 turns, k = 0..24 (literals: no libm at runtime).
    table = [
        (1.0, 0.0), (0.9659258262890683, 0.25881904510252074),
        (0.8660254037844387, 0.5), (0.7071067811865476, 0.7071067811865475),
        (0.5, 0.8660254037844386), (0.25881904510252074, 0.9659258262890683),
        (0.0, 1.0), (-0.25881904510252074, 0.9659258262890683),
        (-0.5, 0.8660254037844387), (-0.7071067811865475, 0.7071067811865476),
        (-0.8660254037844387, 0.5), (-0.9659258262890683, 0.25881904510252074),
        (-1.0, 0.0), (-0.9659258262890683, -0.25881904510252074),
        (-0.8660254037844387, -0.5), (-0.7071067811865476, -0.7071067811865475),
        (-0.5, -0.8660254037844386), (-0.25881904510252074, -0.9659258262890683),
        (0.0, -1.0), (0.25881904510252074, -0.9659258262890683),
        (0.5, -0.8660254037844387), (0.7071067811865475, -0.7071067811865476),
        (0.8660254037844387, -0.5), (0.9659258262890683, -0.25881904510252074),
        (1.0, 0.0),
    ]
    pts = []
    for i in range(steps + 1):
        t = a0 + (a1 - a0) * i / steps
        k = int(round(t * 24)) % 24
        c, s = table[k]
        pts.append((cx + rx * c, cy + ry * s))
    return [(pts[i], pts[i + 1]) for i in range(len(pts) - 1)]


GLYPHS = {
    "M": [((0.0, 0.0), (0.0, 1.0)), ((0.0, 1.0), (0.36, 0.42)),
          ((0.36, 0.42), (0.72, 1.0)), ((0.72, 1.0), (0.72, 0.0))],
    "L": [((0.0, 1.0), (0.0, 0.0)), ((0.0, 0.0), (0.66, 0.0))],
    "A": [((0.0, 0.0), (0.36, 1.0)), ((0.36, 1.0), (0.72, 0.0)),
          ((0.15, 0.36), (0.57, 0.36))],
    "R": [((0.0, 0.0), (0.0, 1.0)), ((0.0, 1.0), (0.46, 1.0)),
          ((0.46, 1.0), (0.62, 0.82)), ((0.62, 0.82), (0.62, 0.68)),
          ((0.62, 0.68), (0.46, 0.52)), ((0.46, 0.52), (0.0, 0.52)),
          ((0.32, 0.52), (0.68, 0.0))],
    "O": _arc(0.36, 0.5, 0.36, 0.5, 0.0, 1.0, 24),
    "C": _arc(0.38, 0.5, 0.34, 0.5, 0.125, 0.875, 18),
    "K": [((0.0, 0.0), (0.0, 1.0)), ((0.66, 1.0), (0.06, 0.46)),
          ((0.18, 0.58), (0.68, 0.0))],
    "I": [((0.36, 0.0), (0.36, 1.0)), ((0.12, 1.0), (0.60, 1.0)),
          ((0.12, 0.0), (0.60, 0.0))],
    "N": [((0.0, 0.0), (0.0, 1.0)), ((0.0, 1.0), (0.72, 0.0)),
          ((0.72, 0.0), (0.72, 1.0))],
    "U": [((0.0, 1.0), (0.0, 0.30)), ((0.72, 0.30), (0.72, 1.0))]
         + _arc(0.36, 0.30, 0.36, 0.30, 0.5, 1.0, 12),
    "X": [((0.0, 0.0), (0.72, 1.0)), ((0.0, 1.0), (0.72, 0.0))],
    " ": [],
}
GLYPH_ADVANCE = 0.92  # unit-box advance per character (incl. spacing)

# cos/sin literals for capsule cap fans (multiples of 22.5 degrees).
_CAP = [
    (1.0, 0.0), (0.9238795325112867, 0.3826834323650898),
    (0.7071067811865476, 0.7071067811865475),
    (0.3826834323650898, 0.9238795325112867), (0.0, 1.0),
    (-0.3826834323650898, 0.9238795325112867),
    (-0.7071067811865475, 0.7071067811865476),
    (-0.9238795325112867, 0.3826834323650898), (-1.0, 0.0),
]


def _capsule(p1, p2, radius):
    """Polygon for a thick segment with round caps (pixel coords)."""
    dx, dy = p2[0] - p1[0], p2[1] - p1[1]
    # math.sqrt is IEEE-754 correctly rounded; float ** 0.5 may route
    # through libm pow(), whose last ulp is platform territory.
    length = math.sqrt(dx * dx + dy * dy)
    if length == 0.0:
        ux, uy = 1.0, 0.0
    else:
        ux, uy = dx / length, dy / length
    px, py = -uy, ux  # perpendicular
    poly = []
    # Cap around p2: from +perp through +dir to -perp.
    for c, s in _CAP:
        poly.append((p2[0] + radius * (s * ux + c * px),
                     p2[1] + radius * (s * uy + c * py)))
    # Cap around p1: from -perp through -dir to +perp.
    for c, s in _CAP:
        poly.append((p1[0] + radius * (-s * ux - c * px),
                     p1[1] + radius * (-s * uy - c * py)))
    return poly


def _fill_polygon(buf, buf_w, buf_h, poly):
    """Scanline even-odd fill of polygon into grayscale buf (0/255)."""
    if len(poly) < 3:
        return
    ys = [p[1] for p in poly]
    y0 = max(0, int(min(ys)))
    y1 = min(buf_h - 1, int(max(ys)) + 1)
    edges = list(zip(poly, poly[1:] + poly[:1]))
    for y in range(y0, y1 + 1):
        yc = y + 0.5
        xs = []
        for (x1, y1e), (x2, y2e) in edges:
            if (y1e <= yc < y2e) or (y2e <= yc < y1e):
                xs.append(x1 + (yc - y1e) * (x2 - x1) / (y2e - y1e))
        xs.sort()
        row = y * buf_w
        for i in range(0, len(xs) - 1, 2):
            xa = max(0, int(xs[i] + 0.5))
            xb = min(buf_w, int(xs[i + 1] + 0.5))
            if xb > xa:
                buf[row + xa:row + xb] = b"\xff" * (xb - xa)


# Exact 2x2 downsample tables.  The supersampled buffer only ever
# contains 0 or 255, so a 2x2 block has 0..4 covered samples and the
# historical coverage value is (255*count + 2) // 4.
_BIT_TABLE = bytes(1 if i == 255 else 0 for i in range(256))
_COVERAGE_TABLE = bytes(
    ((255 * i + 2) // 4 if i <= 4 else 0) for i in range(256))


def render_line(text, cap_height, stroke):
    """Render one text line; return (gray_rows, width, height).

    gray_rows is a list of bytes (0..255 coverage) at output scale.
    Geometry derives only from the arguments -- no host input.
    """
    if not isinstance(text, str) or not text:
        raise ValueError("text must be a non-empty string")
    unknown = sorted(set(text) - set(GLYPHS))
    if unknown:
        raise ValueError("unsupported glyph(s): %s" % "".join(unknown))
    for name, value, limit in (("cap_height", cap_height, 4096),
                               ("stroke", stroke, 1024)):
        if isinstance(value, bool) \
                or not isinstance(value, (int, float)) \
                or not math.isfinite(value) \
                or not 0 < value <= limit:
            raise ValueError(
                "%s must be finite and in (0, %d]" % (name, limit))
    units_w = GLYPH_ADVANCE * len(text) - (GLYPH_ADVANCE - 0.72)
    out_w = int(units_w * cap_height + stroke + 0.5)
    out_h = int(cap_height + stroke + 0.5)
    if out_w <= 0 or out_h <= 0 or out_w > 8192 or out_h > 8192:
        raise ValueError("rendered line dimensions out of range")
    buf_w, buf_h = out_w * SS, out_h * SS
    buf = bytearray(buf_w * buf_h)
    radius = stroke * SS / 2.0
    for ci, ch in enumerate(text):
        ox = (ci * GLYPH_ADVANCE * cap_height + stroke / 2.0) * SS
        for (x1, y1), (x2, y2) in GLYPHS[ch]:
            p1 = (ox + x1 * cap_height * SS,
                  (stroke / 2.0 + (1.0 - y1) * cap_height) * SS)
            p2 = (ox + x2 * cap_height * SS,
                  (stroke / 2.0 + (1.0 - y2) * cap_height) * SS)
            _fill_polygon(buf, buf_w, buf_h, _capsule(p1, p2, radius))
    # Fixed 2x2 box downsample (SS == 2), computed exactly with
    # big-integer byte fields instead of a per-pixel Python loop
    # (the loop dominated render time).  Each supersampled byte is
    # 0/255; translating to 0/1 and masking even/odd byte positions
    # lets one integer addition count all four samples of every
    # output pixel at once.  Counts are <= 4, so no byte field can
    # carry into its neighbour.  Output is byte-identical to the
    # historical (a + b + c + d + 2) // 4 formula.
    even_mask = int.from_bytes(b"\x01\x00" * out_w, "big")
    odd_mask = int.from_bytes(b"\x00\x01" * out_w, "big")
    rows = []
    for y in range(out_h):
        r0 = (2 * y) * buf_w
        top = int.from_bytes(
            bytes(buf[r0:r0 + buf_w]).translate(_BIT_TABLE), "big")
        bottom = int.from_bytes(
            bytes(buf[r0 + buf_w:r0 + 2 * buf_w]).translate(
                _BIT_TABLE), "big")
        counts = ((top & even_mask) + ((top & odd_mask) << 8)
                  + (bottom & even_mask)
                  + ((bottom & odd_mask) << 8))
        rows.append(counts.to_bytes(buf_w, "big")[::2].translate(
            _COVERAGE_TABLE))
    return rows, out_w, out_h


def _validate_variant(variant):
    if variant not in VARIANTS:
        raise ValueError(
            "unknown wallpaper variant %r (choose: %s)"
            % (variant, ", ".join(VARIANTS)))
    return variant


def _blend_table(background, foreground):
    """Coverage 0..255 -> channel value, integer arithmetic only."""
    return bytes(
        background + ((foreground - background) * i + 127) // 255
        if foreground >= background else
        background - ((background - foreground) * i + 127) // 255
        for i in range(256))


def _blit(canvas, background, text, cap_height, stroke, center_y,
          color=WHITE):
    rows, tw, th = render_line(text, cap_height, stroke)
    ox, oy = (W - tw) // 2, center_y - th // 2
    if ox < 0 or oy < 0 or ox + tw > W or oy + th > H:
        raise ValueError("text %r does not fit the canvas" % text)
    tables = [_blend_table(background[c], color[c]) for c in range(3)]
    for y, gray in enumerate(rows):
        row = canvas[oy + y]
        for c in range(3):
            row[ox * 3 + c:(ox + tw) * 3:3] = gray.translate(tables[c])


def _accent(canvas, line_y, line_w, line_h=10, dot_r=22):
    """Cyan line + center dot; integer geometry only."""
    if not (0 <= line_y and line_y + line_h <= H
            and 0 < line_w <= W and dot_r >= 0
            and line_y + line_h // 2 - dot_r >= 0
            and line_y + line_h // 2 + dot_r < H):
        raise ValueError("accent geometry out of range")
    line_x = (W - line_w) // 2
    accent_px = bytes(ACCENT)
    for yy in range(line_y, line_y + line_h):
        canvas[yy][line_x * 3:(line_x + line_w) * 3] = \
            accent_px * line_w
    cy = line_y + line_h // 2
    for dy in range(-dot_r, dot_r + 1):
        half = math.isqrt(dot_r * dot_r - dy * dy)
        canvas[cy + dy][(W // 2 - half) * 3:
                        (W // 2 + half + 1) * 3] = \
            accent_px * (2 * half + 1)


def _architecture_overlay(canvas):
    """Subtle grid + frame over the finished ML (integer slices)."""
    grid = bytes((10, 24, 28))
    for x in range(240, W, 240):
        for row in canvas:
            row[x * 3:(x + 2) * 3] = grid * 2
    for y in range(240, H, 240):
        canvas[y][:] = grid * W
        canvas[y + 1][:] = grid * W
    frame = bytes((0, 55, 64))
    inset, thick = 72, 3
    for yy in range(inset, inset + thick):
        canvas[yy][inset * 3:(W - inset) * 3] = \
            frame * (W - 2 * inset)
        canvas[H - inset - thick + yy - inset][
            inset * 3:(W - inset) * 3] = frame * (W - 2 * inset)
    for row in canvas[inset:H - inset]:
        row[inset * 3:(inset + thick) * 3] = frame * thick
        row[(W - inset - thick) * 3:(W - inset) * 3] = frame * thick


def _png_bytes(canvas):
    raw = bytearray()
    for row in canvas:
        raw.append(0)  # filter 0 on every row, always
        raw.extend(row)

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    # Explicit compressor parameters (the historical defaults) so a
    # future edit cannot silently change the byte stream.  Only
    # IHDR/IDAT/IEND are emitted: no tIME, text or host metadata.
    compressor = zlib.compressobj(
        9, zlib.DEFLATED, 15, 8, zlib.Z_DEFAULT_STRATEGY)
    idat = compressor.compress(bytes(raw)) + compressor.flush()
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR",
                    struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", idat)
            + chunk(b"IEND", b""))


def _source_date_epoch():
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch is None or epoch == "":
        return None
    if not epoch.isascii() or not epoch.isdigit():
        raise ValueError("SOURCE_DATE_EPOCH must be a Unix timestamp")
    value = int(epoch)
    if value > 253402300799:  # 9999-12-31T23:59:59Z
        raise ValueError("SOURCE_DATE_EPOCH out of range")
    return value


def _write_atomic(path, data):
    """Write via a same-directory temp file + os.replace.

    A crashed/interrupted build never leaves a truncated wallpaper
    at the final path, a pre-existing symlink at the final path is
    replaced itself (its target is never followed), and the mode is
    pinned to 0644 regardless of the build host's umask.
    """
    epoch = _source_date_epoch()  # fail before any side effect
    path = os.path.abspath(path)
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(
        dir=directory, prefix=".marock-wallpaper-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), 0o644)
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        tmp = None
        if epoch is not None:
            os.utime(path, (epoch, epoch))
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
    return path


def render(path, variant=DEFAULT_VARIANT):
    """Render one named variant to ``path``; return the final path."""
    _validate_variant(variant)
    _source_date_epoch()
    background = (2, 6, 8) if variant == "architecture" else BLACK
    canvas = [bytearray(bytes(background) * W) for _ in range(H)]

    if variant == "classic":
        # Historical layout, byte-stable: huge ML (~55% of canvas
        # width), accent, wordmark beneath.
        _blit(canvas, background, "ML", cap_height=1240, stroke=215,
              center_y=H // 2 - 170)
        _accent(canvas, line_y=H // 2 + 588, line_w=640)
        _blit(canvas, background, "M A R O C K   L I N U X",
              cap_height=78, stroke=13, center_y=H // 2 + 690)
    elif variant == "minimal":
        _blit(canvas, background, "ML", cap_height=820, stroke=142,
              center_y=H // 2 - 130)
        _accent(canvas, line_y=H // 2 + 390, line_w=420, dot_r=16)
        _blit(canvas, background, "M A R O C K   L I N U X",
              cap_height=58, stroke=10, center_y=H // 2 + 500)
    elif variant == "stealth":
        # Discreet in public: dim ML only, no wordmark/accent.  Still
        # the same image for every install (no personalization).
        _blit(canvas, background, "ML", cap_height=980, stroke=168,
              center_y=H // 2, color=(38, 38, 38))
    elif variant == "architecture":
        _blit(canvas, background, "ML", cap_height=1080, stroke=188,
              center_y=H // 2 - 150)
        _accent(canvas, line_y=H // 2 + 540, line_w=560)
        _blit(canvas, background, "M A R O C K   L I N U X",
              cap_height=72, stroke=12, center_y=H // 2 + 640)
        _architecture_overlay(canvas)
    elif variant == "lockscreen":
        # Small dim ML low on the canvas: the clock and unlock
        # prompt sit on plain black, and the shield reveals as
        # little branding/contrast as possible.
        _blit(canvas, background, "ML", cap_height=560, stroke=96,
              center_y=1660, color=(150, 150, 150))
        _accent(canvas, line_y=1960, line_w=300, line_h=8, dot_r=14)

    return _write_atomic(path, _png_bytes(canvas))


def render_all(directory):
    """Render every variant into ``directory``; return the paths."""
    directory = os.path.abspath(directory)
    os.makedirs(directory, exist_ok=True)
    return [render(os.path.join(directory, spec["filename"]), name)
            for name, spec in VARIANTS.items()]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Generate deterministic Marock ML wallpapers "
                    "(3840x2160 PNG, no metadata, no personalization).")
    parser.add_argument(
        "output", nargs="?",
        help="output PNG path (default: rootfs marock-ml.png)")
    parser.add_argument(
        "--variant", choices=tuple(VARIANTS), default=DEFAULT_VARIANT,
        help="wallpaper variant (default: %(default)s)")
    parser.add_argument(
        "--all", metavar="DIRECTORY",
        help="write every variant into DIRECTORY using catalog "
             "filenames")
    parser.add_argument(
        "--list-variants", action="store_true",
        help="list variants and exit")
    args = parser.parse_args(argv)

    if args.list_variants:
        for name, spec in VARIANTS.items():
            print("%s\t%s\t%s" % (name, spec["filename"],
                                  spec["description"]))
        return 0
    if args.all:
        if args.output:
            parser.error("--all cannot be combined with OUTPUT")
        if args.variant != DEFAULT_VARIANT:
            parser.error("--all cannot be combined with --variant")
        for name, path in zip(VARIANTS, render_all(args.all)):
            print("wrote %s (%d bytes, variant=%s)"
                  % (path, os.path.getsize(path), name))
        return 0

    out = render(args.output or OUT_DEFAULT, args.variant)
    print("wrote %s (%d bytes, variant=%s)"
          % (out, os.path.getsize(out), args.variant))
    return 0


if __name__ == "__main__":
    sys.exit(main())
