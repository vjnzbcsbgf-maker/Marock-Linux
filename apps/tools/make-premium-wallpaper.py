#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Generate the Marock Linux premium ML wallpaper (SVG and/or PNG).

Original, code-drawn artwork: a vault/keystone composition built only
from geometry defined in this file -- concentric broken rings with
dial ticks around the ML mark, a keystone diamond on the plumb line,
corner brackets, a sparse dot lattice and stroke-drawn lettering
("MAROCK LINUX" / "PRIVACY IS ARCHITECTURE").  No image generation,
no external assets, no fonts and no <text> elements, so rendering
never depends on what is installed on the build host.

Brand discipline (docs/product/brand.md): the ML mark itself stays
solid white on black -- never recolored, outlined, gradient-filled
or rotated.  The only colour is the established Marock cyan accent
(#00e5ff, as in make-wallpaper.py / make-icons.py) used sparingly
for hairlines and nodes, plus neutral grays.  The faint halo behind
the mark is background shading, not a treatment of the letters.

One scene, two renderers: the composition is a list of primitives in
a 3840x2160 design space.  The SVG renderer emits those primitives
as vector elements; the PNG renderer rasterizes the same primitives
with a pure-stdlib scanline rasterizer (2x supersampling, then a
fixed integer 2x2 downsample for anti-aliased edges).  Both outputs
therefore show the same artwork at any requested size; non-16:9
sizes centre the design on black instead of stretching it.

Determinism contract (same as make-wallpaper.py): output bytes depend
only on this file and the requested size/format.  No username,
hostname, random seed, timestamp or other per-user data is rendered,
so the wallpaper is identical for every install and choosing it does
not create a unique image.  Angles come from a hardcoded cos/sin
table (no libm trig), rasterization is integer/IEEE-754 arithmetic,
and the PNG is written by hand (IHDR + one IDAT, zlib level 9,
filter 0, no tIME/text chunks).  The only remaining toolchain
variable is the zlib DEFLATE implementation, pinned by the build
container.  If SOURCE_DATE_EPOCH is set, output mtimes are pinned
to it.

Usage:
  make-premium-wallpaper.py                 # PNG+SVG into rootfs
  make-premium-wallpaper.py OUT.png         # one format by extension
  make-premium-wallpaper.py --format svg OUT.svg
  make-premium-wallpaper.py --format both BASE   # BASE.png + BASE.svg
  make-premium-wallpaper.py --size 3440x1440 --format both BASE
  make-premium-wallpaper.py --check [--format both] [BASE]
"""
import argparse
import hashlib
import math
import os
import struct
import sys
import tempfile
import zlib

# Design space; every primitive below is expressed in these units.
DESIGN_W, DESIGN_H = 3840, 2160
DEFAULT_SIZE = (3840, 2160)
# Bounds keep the supersampled raster (and its alpha mask) sane:
# 4K at 2x is ~100 MiB of canvas; the pixel cap bounds the worst case.
MIN_DIM, MAX_DIM, MAX_PIXELS = 320, 7680, 16_777_216
SS_PIXEL_LIMIT = 10_000_000  # above this, rasterize at 1x (no SS)

BLACK = (0, 0, 0, 255)
WHITE = (255, 255, 255, 255)
CYAN = (0, 229, 255, 255)        # #00e5ff, branding Marock
GRAY = (154, 153, 150, 255)      # neutral gray, brand.md
HALO = (16, 36, 44)              # faint blue-gray background shading

OUT_DEFAULT_BASE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..",
    "rootfs", "usr", "share", "backgrounds", "marock-ml-premium")

# cos/sin for k*15 degrees, k = 0..23 (literals: no libm at runtime).
# Angle 0 is +x; with y down, increasing angle runs clockwise, so
# 90 is the bottom of a circle and 270 is the top.
_TRIG = [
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
]

# Stroke glyphs: unit box, x in [0, 0.72], y in [0, 1] (y up).
# Each glyph is a list of segments ((x1, y1), (x2, y2)).  Only the
# letters the artwork needs are defined; anything else is an error,
# never a silent fallback to a host font.
def _ellipse(cx, cy, rx, ry, k0, k1):
    """Ellipse arc segments between table indices k0..k1 (y up)."""
    pts = [(cx + rx * _TRIG[k % 24][0], cy + ry * _TRIG[k % 24][1])
           for k in range(k0, k1 + 1)]
    return [(pts[i], pts[i + 1]) for i in range(len(pts) - 1)]


def _poly(points):
    return [(points[i], points[i + 1]) for i in range(len(points) - 1)]


GLYPHS = {
    "M": _poly([(0.0, 0.0), (0.0, 1.0), (0.36, 0.40),
                (0.72, 1.0), (0.72, 0.0)]),
    "L": _poly([(0.0, 1.0), (0.0, 0.0), (0.64, 0.0)]),
    "A": [((0.0, 0.0), (0.36, 1.0)), ((0.36, 1.0), (0.72, 0.0)),
          ((0.16, 0.34), (0.56, 0.34))],
    "R": [((0.0, 0.0), (0.0, 1.0)), ((0.0, 1.0), (0.44, 1.0)),
          ((0.44, 1.0), (0.62, 0.84)), ((0.62, 0.84), (0.62, 0.68)),
          ((0.62, 0.68), (0.44, 0.52)), ((0.44, 0.52), (0.0, 0.52)),
          ((0.34, 0.52), (0.68, 0.0))],
    "O": _ellipse(0.36, 0.5, 0.36, 0.5, 0, 24),
    "C": _ellipse(0.38, 0.5, 0.34, 0.5, 3, 21),
    "K": [((0.0, 0.0), (0.0, 1.0)), ((0.66, 1.0), (0.08, 0.44)),
          ((0.20, 0.56), (0.68, 0.0))],
    "I": [((0.36, 0.0), (0.36, 1.0)), ((0.14, 1.0), (0.58, 1.0)),
          ((0.14, 0.0), (0.58, 0.0))],
    "N": _poly([(0.0, 0.0), (0.0, 1.0), (0.72, 0.0), (0.72, 1.0)]),
    "U": [((0.0, 1.0), (0.0, 0.30)), ((0.72, 0.30), (0.72, 1.0))]
         + _ellipse(0.36, 0.30, 0.36, 0.30, 12, 24),
    "X": [((0.0, 0.0), (0.72, 1.0)), ((0.0, 1.0), (0.72, 0.0))],
    "P": [((0.0, 0.0), (0.0, 1.0)), ((0.0, 1.0), (0.46, 1.0)),
          ((0.46, 1.0), (0.64, 0.84)), ((0.64, 0.84), (0.64, 0.66)),
          ((0.64, 0.66), (0.46, 0.50)), ((0.46, 0.50), (0.0, 0.50))],
    "V": _poly([(0.0, 1.0), (0.36, 0.0), (0.72, 1.0)]),
    "Y": [((0.0, 1.0), (0.36, 0.54)), ((0.72, 1.0), (0.36, 0.54)),
          ((0.36, 0.54), (0.36, 0.0))],
    "S": _poly([(0.62, 0.90), (0.46, 1.0), (0.24, 0.96), (0.10, 0.80),
                (0.14, 0.62), (0.34, 0.51), (0.56, 0.41), (0.63, 0.24),
                (0.52, 0.06), (0.29, 0.0), (0.11, 0.07)]),
    "H": [((0.0, 0.0), (0.0, 1.0)), ((0.72, 0.0), (0.72, 1.0)),
          ((0.0, 0.50), (0.72, 0.50))],
    "T": [((0.0, 1.0), (0.72, 1.0)), ((0.36, 1.0), (0.36, 0.0))],
    "E": [((0.64, 1.0), (0.0, 1.0)), ((0.0, 1.0), (0.0, 0.0)),
          ((0.0, 0.0), (0.64, 0.0)), ((0.0, 0.50), (0.52, 0.50))],
    " ": [],
}
GLYPH_ADVANCE = 0.92  # unit-box advance per character (incl. spacing)


def _alpha(color, alpha):
    return (color[0], color[1], color[2], alpha)


def _ring_point(cx, cy, r, degrees):
    """Point on a circle; degrees must be a multiple of 15."""
    if degrees % 15:
        raise ValueError("angle %r is not a multiple of 15" % degrees)
    c, s = _TRIG[(degrees // 15) % 24]
    return (cx + r * c, cy + r * s)


def _arc_points(cx, cy, r, start, end):
    """Arc polyline points every 5 degrees (PNG rasterization).

    The SVG renderer emits a true arc; the rasterizer needs chords
    short enough that faceting stays sub-pixel at 4K (5-degree
    chords sag under one design pixel at the vault radius).  Points
    come from rotating the start vector by literal cos/sin(5 deg)
    -- plain IEEE multiply/add, no libm -- re-anchored to the exact
    table vector every 15 degrees so drift cannot accumulate.
    """
    cos5, sin5 = 0.9961946980917455, 0.08715574274765817
    points = []
    deg = start
    while deg < end:
        c, s = _TRIG[(deg // 15) % 24]
        vx, vy = r * c, r * s
        for _ in range(3):
            points.append((cx + vx, cy + vy))
            vx, vy = vx * cos5 - vy * sin5, vx * sin5 + vy * cos5
        deg += 15
    points.append(_ring_point(cx, cy, r, end))
    return points


def scene():
    """The artwork as primitives in design coordinates, back to front.

    Primitive tuples (color is an (r, g, b, a) tuple):
      ("disc", cx, cy, r, color)
      ("discs", [(cx, cy, r), ...], color)      one alpha blend total
      ("ring", cx, cy, r, width, color)
      ("arc", cx, cy, r, start_deg, end_deg, width, color)  clockwise
      ("line", (x1, y1), (x2, y2), width, color)
      ("lines", [((x1, y1), (x2, y2)), ...], width, color)
      ("polyline", [(x, y), ...], width, color)
      ("polygon", [(x, y), ...], color)
      ("rect", x, y, w, h, line_width, color)   line_width 0 = filled
      ("text", string, cx, cy, cap_height, stroke, color[, tracking])
    Grouped primitives blend alpha once, so joints and overlaps never
    double-darken.
    """
    cx, cy = DESIGN_W // 2, 880  # vault centre
    prims = []

    # Depth: two very faint oversized circles clipped by the canvas.
    prims.append(("ring", cx, cy, 1140, 2, _alpha(CYAN, 10)))
    prims.append(("ring", cx, cy, 1020, 2, _alpha(WHITE, 14)))

    # Sparse dot lattice, kept clear of the vault so the centre
    # stays clean; identical on every install (fixed lattice).
    dots = []
    for gy in range(240, DESIGN_H, 240):
        for gx in range(240, DESIGN_W, 240):
            dx, dy = gx - cx, gy - cy
            if dx * dx + dy * dy >= 900 * 900:
                dots.append((gx, gy, 3))
    prims.append(("discs", dots, _alpha(WHITE, 30)))

    # Architectural diagonals from the frame corners toward the vault.
    prims.append(("lines",
                  [((64, 64), (1260, 290)), ((3776, 64), (2580, 290)),
                   ((64, 2096), (1260, 1870)), ((3776, 2096), (2580, 1870))],
                  2, _alpha(WHITE, 16)))

    # Vault rings: hairline inner/middle, broken cyan outer ring with
    # gaps at the keystone (top) and the accent (bottom).
    prims.append(("ring", cx, cy, 660, 2, _alpha(WHITE, 38)))
    prims.append(("ring", cx, cy, 712, 2, _alpha(WHITE, 92)))
    prims.append(("arc", cx, cy, 782, 285, 435, 3, _alpha(CYAN, 150)))
    prims.append(("arc", cx, cy, 782, 105, 255, 3, _alpha(CYAN, 150)))

    # Dial ticks every 15 degrees (never at top/bottom, where the
    # keystone and accent sit); every third tick is longer and cyan.
    short, long_ = [], []
    for deg in range(0, 360, 15):
        if deg in (90, 270):
            continue
        seg = (_ring_point(cx, cy, 782, deg),
               _ring_point(cx, cy, 812 if deg % 45 == 0 else 800, deg))
        (long_ if deg % 45 == 0 else short).append(seg)
    prims.append(("lines", short, 3, _alpha(WHITE, 70)))
    prims.append(("lines", long_, 4, _alpha(CYAN, 170)))

    # Orbit nodes on the middle ring: two upper diagonals, one bottom.
    for deg in (225, 315, 90):
        nx, ny = _ring_point(cx, cy, 712, deg)
        prims.append(("ring", nx, ny, 22, 2, _alpha(CYAN, 120)))
        prims.append(("disc", nx, ny, 9, CYAN))

    # Frame hairline + cyan corner brackets + side nodes.
    prims.append(("rect", 64, 64, DESIGN_W - 128, DESIGN_H - 128,
                  2, _alpha(WHITE, 30)))
    for pts in ([(64, 234), (64, 64), (234, 64)],
                [(3606, 64), (3776, 64), (3776, 234)],
                [(64, 1926), (64, 2096), (234, 2096)],
                [(3606, 2096), (3776, 2096), (3776, 1926)]):
        prims.append(("polyline", pts, 5, _alpha(CYAN, 215)))
    prims.append(("disc", 64, DESIGN_H // 2, 7, _alpha(CYAN, 200)))
    prims.append(("disc", DESIGN_W - 64, DESIGN_H // 2, 7,
                  _alpha(CYAN, 200)))

    # Keystone diamond straddling the outer ring gap, plumb line
    # dropping toward the mark, ending in a node.
    prims.append(("polygon",
                  [(cx, cy - 808), (cx + 28, cy - 782),
                   (cx, cy - 756), (cx - 28, cy - 782)], CYAN))
    prims.append(("polygon",
                  [(cx, cy - 795), (cx + 14, cy - 782),
                   (cx, cy - 769), (cx - 14, cy - 782)], BLACK))
    prims.append(("line", (cx, cy - 756), (cx, cy - 642), 3,
                  _alpha(CYAN, 130)))
    prims.append(("disc", cx, cy - 642, 6, _alpha(CYAN, 200)))

    # The ML mark: solid white, untouched by any effect.
    prims.append(("text", "ML", cx, cy - 20, 780, 142, WHITE, 1.10))

    # Cyan accent line + centre dot beneath the mark.
    prims.append(("rect", cx - 240, 1431, 480, 8, 0, CYAN))
    prims.append(("disc", cx, 1435, 17, CYAN))

    # Wordmark flanked by hairlines, tagline beneath, closing diamond.
    prims.append(("lines", [((820, 1815), (1240, 1815)),
                            ((2600, 1815), (3020, 1815))],
                  2, _alpha(CYAN, 95)))
    prims.append(("discs", [(1240, 1815, 5), (2600, 1815, 5)],
                  _alpha(CYAN, 160)))
    prims.append(("text", "M A R O C K  L I N U X", cx, 1815, 58, 10.5,
                  WHITE))
    prims.append(("text", "PRIVACY IS ARCHITECTURE", cx, 1935, 32, 5.5,
                  _alpha(GRAY, 225)))
    prims.append(("polygon",
                  [(cx, 2028), (cx + 11, 2040), (cx, 2052),
                   (cx - 11, 2040)], _alpha(CYAN, 170)))
    return prims


def _text_segments(text, cx, cy, cap_height, tracking=1.0):
    """Stroke segments for one centred line, in design coordinates.

    ``tracking`` scales the per-character advance (the ML mark uses
    1.10 so its two stems keep a clear gap at display size).
    """
    unknown = sorted(set(text) - set(GLYPHS))
    if unknown:
        raise ValueError("unsupported glyph(s): %s" % "".join(unknown))
    if not math.isfinite(tracking) or not 0.5 <= tracking <= 2.0:
        raise ValueError("tracking out of range")
    advance = GLYPH_ADVANCE * tracking
    units_w = advance * (len(text) - 1) + 0.72
    x0 = cx - units_w * cap_height / 2.0
    y0 = cy - cap_height / 2.0
    segments = []
    for ci, ch in enumerate(text):
        ox = x0 + ci * advance * cap_height
        for (gx1, gy1), (gx2, gy2) in GLYPHS[ch]:
            segments.append(((ox + gx1 * cap_height,
                              y0 + (1.0 - gy1) * cap_height),
                             (ox + gx2 * cap_height,
                              y0 + (1.0 - gy2) * cap_height)))
    return segments


def _check_color(color):
    if (len(color) != 4
            or any(isinstance(v, bool) or not isinstance(v, int)
                   or not 0 <= v <= 255 for v in color)):
        raise ValueError("bad color %r" % (color,))
    return color


def _transform(width, height):
    """Uniform design->output transform (centre, never stretch)."""
    scale = min(width / DESIGN_W, height / DESIGN_H)
    return scale, (width - DESIGN_W * scale) / 2.0, \
        (height - DESIGN_H * scale) / 2.0


# ---------------------------------------------------------------- SVG

def _num(value):
    if abs(value - round(value)) < 1e-9:
        return str(int(round(value)))
    return ("%.2f" % value).rstrip("0").rstrip(".")


def _num_precise(value):
    """Transform numbers need more digits than design coordinates:
    scale 0.33 instead of 1/3 would misplace the whole scene."""
    if abs(value - round(value)) < 1e-9:
        return str(int(round(value)))
    return ("%.6f" % value).rstrip("0").rstrip(".")


def _paint(color):
    """(hex, opacity-attribute) for an RGBA tuple."""
    _check_color(color)
    hexv = "#%02x%02x%02x" % color[:3]
    opacity = "" if color[3] == 255 else ' opacity="%.3f"' % (color[3] / 255)
    return hexv, opacity


def _path_d(segments):
    return "".join("M%s %sL%s %s" % (_num(x1), _num(y1), _num(x2), _num(y2))
                   for (x1, y1), (x2, y2) in segments)


def svg_bytes(width, height):
    """Render the scene as a standalone SVG (no external references)."""
    scale, ox, oy = _transform(width, height)
    cx, cy = DESIGN_W // 2, 880
    out = [
        "<!-- SPDX-License-Identifier: GPL-3.0-or-later -->",
        "<!-- Copyright (C) 2026 the Marock Linux contributors -->",
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" '
        'viewBox="0 0 %d %d">' % (width, height, width, height),
        "<title>Marock Linux premium wallpaper</title>",
        "<desc>Original code-drawn ML vault/keystone artwork; "
        "identical for every install.</desc>",
        "<defs>",
        '<radialGradient id="halo" gradientUnits="userSpaceOnUse" '
        'cx="%d" cy="%d" r="1150">' % (cx, cy),
        '<stop offset="0" stop-color="#%02x%02x%02x" '
        'stop-opacity="0.55"/>' % HALO,
        '<stop offset="1" stop-color="#%02x%02x%02x" '
        'stop-opacity="0"/>' % HALO,
        "</radialGradient>",
        "</defs>",
        '<rect x="0" y="0" width="%d" height="%d" fill="#000000"/>'
        % (width, height),
        '<g transform="translate(%s %s) scale(%s)">'
        % (_num_precise(ox), _num_precise(oy), _num_precise(scale)),
        '<circle cx="%d" cy="%d" r="1150" fill="url(#halo)"/>' % (cx, cy),
    ]
    for prim in scene():
        kind = prim[0]
        if kind == "disc":
            _, x, y, r, color = prim
            hexv, opacity = _paint(color)
            out.append('<circle cx="%s" cy="%s" r="%s" fill="%s"%s/>'
                       % (_num(x), _num(y), _num(r), hexv, opacity))
        elif kind == "discs":
            _, discs, color = prim
            hexv, opacity = _paint(color)
            out.append('<g fill="%s"%s>%s</g>' % (hexv, opacity, "".join(
                '<circle cx="%s" cy="%s" r="%s"/>' % (_num(x), _num(y),
                                                       _num(r))
                for x, y, r in discs)))
        elif kind == "ring":
            _, x, y, r, w, color = prim
            hexv, opacity = _paint(color)
            out.append('<circle cx="%s" cy="%s" r="%s" fill="none" '
                       'stroke="%s" stroke-width="%s"%s/>'
                       % (_num(x), _num(y), _num(r), hexv, _num(w), opacity))
        elif kind == "arc":
            _, x, y, r, start, end, w, color = prim
            hexv, opacity = _paint(color)
            x1, y1 = _ring_point(x, y, r, start)
            x2, y2 = _ring_point(x, y, r, end)
            large = 1 if end - start > 180 else 0
            out.append('<path d="M%s %sA%s %s 0 %d 1 %s %s" fill="none" '
                       'stroke="%s" stroke-width="%s" '
                       'stroke-linecap="round"%s/>'
                       % (_num(x1), _num(y1), _num(r), _num(r), large,
                          _num(x2), _num(y2), hexv, _num(w), opacity))
        elif kind in ("line", "lines", "polyline", "text"):
            if kind == "line":
                segments = [(prim[1], prim[2])]
                w, color = prim[3], prim[4]
            elif kind == "lines":
                segments, w, color = prim[1], prim[2], prim[3]
            elif kind == "polyline":
                segments = _poly(prim[1])
                w, color = prim[2], prim[3]
            else:
                segments = _text_segments(
                    prim[1], prim[2], prim[3], prim[4],
                    prim[7] if len(prim) > 7 else 1.0)
                w, color = prim[5], prim[6]
            hexv, opacity = _paint(color)
            out.append('<path d="%s" fill="none" stroke="%s" '
                       'stroke-width="%s" stroke-linecap="round" '
                       'stroke-linejoin="round"%s/>'
                       % (_path_d(segments), hexv, _num(w), opacity))
        elif kind == "polygon":
            _, points, color = prim
            hexv, opacity = _paint(color)
            out.append('<polygon points="%s" fill="%s"%s/>'
                       % (" ".join("%s,%s" % (_num(x), _num(y))
                                   for x, y in points), hexv, opacity))
        elif kind == "rect":
            _, x, y, w, h, line_w, color = prim
            hexv, opacity = _paint(color)
            if line_w:
                out.append('<rect x="%s" y="%s" width="%s" height="%s" '
                           'fill="none" stroke="%s" stroke-width="%s"%s/>'
                           % (_num(x), _num(y), _num(w), _num(h), hexv,
                              _num(line_w), opacity))
            else:
                out.append('<rect x="%s" y="%s" width="%s" height="%s" '
                           'fill="%s"%s/>'
                           % (_num(x), _num(y), _num(w), _num(h), hexv,
                              opacity))
        else:
            raise ValueError("unknown primitive %r" % (kind,))
    out.append("</g>")
    out.append("</svg>")
    return ("\n".join(out) + "\n").encode("utf-8")


# ---------------------------------------------------------------- PNG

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
    """Polygon for a thick segment with round caps (raster coords)."""
    dx, dy = p2[0] - p1[0], p2[1] - p1[1]
    # math.sqrt is IEEE-754 correctly rounded on every platform.
    length = math.sqrt(dx * dx + dy * dy)
    ux, uy = (1.0, 0.0) if length == 0.0 else (dx / length, dy / length)
    px, py = -uy, ux
    poly = [(p2[0] + radius * (s * ux + c * px),
             p2[1] + radius * (s * uy + c * py)) for c, s in _CAP]
    poly += [(p1[0] + radius * (-s * ux - c * px),
              p1[1] + radius * (-s * uy - c * py)) for c, s in _CAP]
    return poly


class _Raster:
    """Scanline rasterizer over an RGB canvas at supersampled size.

    Solid primitives write slice runs directly.  Translucent
    primitives first fill a binary mask, then blend once over their
    bounding box, so overlapping segments of one primitive (arc
    joints, bracket corners, glyph joins) never double-blend.
    Blending a run uses per-channel translate tables: for fixed
    source/alpha, dst -> (src*a + dst*(255-a) + 127) // 255.
    """

    def __init__(self, width, height):
        self.width, self.height = width, height
        self.ss = 2 if width * height <= SS_PIXEL_LIMIT else 1
        self.rw, self.rh = width * self.ss, height * self.ss
        scale, ox, oy = _transform(width, height)
        self.k = scale * self.ss          # design unit -> raster px
        self.ox, self.oy = ox * self.ss, oy * self.ss
        self.canvas = [bytearray(self.rw * 3) for _ in range(self.rh)]
        self.mask = None                  # allocated on first alpha use
        self._tables = {}

    def pt(self, x, y):
        return (self.ox + x * self.k, self.oy + y * self.k)

    # -- low-level span emission ------------------------------------
    def _blend_tables(self, color):
        key = color
        tables = self._tables.get(key)
        if tables is None:
            a = color[3]
            tables = tuple(
                bytes((color[c] * a + v * (255 - a) + 127) // 255
                      for v in range(256))
                for c in range(3))
            self._tables[key] = tables
        return tables

    def _blend_run(self, y, xa, xb, color):
        row = self.canvas[y]
        tables = self._blend_tables(color)
        for c in range(3):
            row[xa * 3 + c:xb * 3:3] = \
                row[xa * 3 + c:xb * 3:3].translate(tables[c])

    def _emit(self, spans, bbox, color):
        """spans: iterable of (y, xa, xb) in raster coords."""
        _check_color(color)
        if color[3] == 255:
            px = bytes(color[:3])
            for y, xa, xb in spans:
                if 0 <= y < self.rh:
                    xa, xb = max(0, xa), min(self.rw, xb)
                    if xb > xa:
                        self.canvas[y][xa * 3:xb * 3] = px * (xb - xa)
            return
        if color[3] == 0:
            return
        if self.mask is None:
            self.mask = bytearray(self.rw * self.rh)
        for y, xa, xb in spans:
            if 0 <= y < self.rh:
                xa, xb = max(0, xa), min(self.rw, xb)
                if xb > xa:
                    base = y * self.rw
                    self.mask[base + xa:base + xb] = b"\xff" * (xb - xa)
        self._flush_mask(bbox, color)

    def _flush_mask(self, bbox, color):
        x0 = max(0, int(bbox[0]))
        y0 = max(0, int(bbox[1]))
        x1 = min(self.rw, int(bbox[2]) + 1)
        y1 = min(self.rh, int(bbox[3]) + 1)
        if x1 <= x0 or y1 <= y0:
            return
        zeros = bytes(x1 - x0)
        for y in range(y0, y1):
            base = y * self.rw
            seg = bytes(self.mask[base + x0:base + x1])
            start = seg.find(b"\xff")
            while start != -1:
                end = seg.find(b"\x00", start)
                if end == -1:
                    end = len(seg)
                self._blend_run(y, x0 + start, x0 + end, color)
                start = seg.find(b"\xff", end)
            self.mask[base + x0:base + x1] = zeros

    # -- span generators --------------------------------------------
    def _polygon_spans(self, poly):
        ys = [p[1] for p in poly]
        y0 = max(0, int(min(ys)))
        y1 = min(self.rh - 1, int(max(ys)) + 1)
        edges = list(zip(poly, poly[1:] + poly[:1]))
        for y in range(y0, y1 + 1):
            yc = y + 0.5
            xs = []
            for (x1, y1e), (x2, y2e) in edges:
                if (y1e <= yc < y2e) or (y2e <= yc < y1e):
                    xs.append(x1 + (yc - y1e) * (x2 - x1) / (y2e - y1e))
            xs.sort()
            for i in range(0, len(xs) - 1, 2):
                yield y, int(xs[i] + 0.5), int(xs[i + 1] + 0.5)

    def _disc_spans(self, cx, cy, r):
        cxi, cyi, ri = int(round(cx)), int(round(cy)), int(round(r))
        for dy in range(-ri, ri + 1):
            half = math.isqrt(ri * ri - dy * dy)
            yield cyi + dy, cxi - half, cxi + half + 1

    def _ring_spans(self, cx, cy, r, width):
        cxi, cyi = int(round(cx)), int(round(cy))
        ro = int(round(r + width / 2.0))
        ri = max(0, int(round(r - width / 2.0)))
        for dy in range(-ro, ro + 1):
            outer = math.isqrt(ro * ro - dy * dy)
            if abs(dy) <= ri:
                inner = math.isqrt(ri * ri - dy * dy)
                yield cyi + dy, cxi - outer, cxi - inner
                yield cyi + dy, cxi + inner + 1, cxi + outer + 1
            else:
                yield cyi + dy, cxi - outer, cxi + outer + 1

    # -- primitives --------------------------------------------------
    def _bbox(self, points, pad=0.0):
        xs = [p[0] for p in points]
        ys = [p[1] for p in points]
        return (min(xs) - pad, min(ys) - pad,
                max(xs) + pad, max(ys) + pad)

    def draw_lines(self, segments, width, color):
        radius = width * self.k / 2.0
        polys, points = [], []
        for p1, p2 in segments:
            a, b = self.pt(*p1), self.pt(*p2)
            polys.append(_capsule(a, b, radius))
            points += [a, b]
        spans = (span for poly in polys
                 for span in self._polygon_spans(poly))
        self._emit(spans, self._bbox(points, radius + 1), color)

    def draw(self, prim):
        kind = prim[0]
        if kind == "disc":
            _, x, y, r, color = prim
            c = self.pt(x, y)
            rr = r * self.k
            self._emit(self._disc_spans(c[0], c[1], rr),
                       self._bbox([c], rr + 1), color)
        elif kind == "discs":
            _, discs, color = prim
            placed = [(self.pt(x, y), r * self.k) for x, y, r in discs]
            spans = (span for (c, rr) in placed
                     for span in self._disc_spans(c[0], c[1], rr))
            pad = max(rr for _, rr in placed) + 1
            self._emit(spans,
                       self._bbox([c for c, _ in placed], pad), color)
        elif kind == "ring":
            _, x, y, r, w, color = prim
            c = self.pt(x, y)
            rr, ww = r * self.k, w * self.k
            self._emit(self._ring_spans(c[0], c[1], rr, ww),
                       self._bbox([c], rr + ww / 2.0 + 1), color)
        elif kind == "arc":
            _, x, y, r, start, end, w, color = prim
            self.draw_lines(_poly(_arc_points(x, y, r, start, end)),
                            w, color)
        elif kind == "line":
            self.draw_lines([(prim[1], prim[2])], prim[3], prim[4])
        elif kind == "lines":
            self.draw_lines(prim[1], prim[2], prim[3])
        elif kind == "polyline":
            self.draw_lines(_poly(prim[1]), prim[2], prim[3])
        elif kind == "polygon":
            _, points, color = prim
            poly = [self.pt(x, y) for x, y in points]
            self._emit(self._polygon_spans(poly),
                       self._bbox(poly, 1), color)
        elif kind == "rect":
            _, x, y, w, h, line_w, color = prim
            x0, y0 = self.pt(x, y)
            x1, y1 = self.pt(x + w, y + h)
            xa, ya = int(round(x0)), int(round(y0))
            xb, yb = int(round(x1)), int(round(y1))
            if not line_w:
                spans = ((yy, xa, xb) for yy in range(ya, yb))
            else:
                t = max(1, int(round(line_w * self.k)))
                spans = self._rect_outline_spans(xa, ya, xb, yb, t)
            self._emit(spans, (xa, ya, xb, yb), color)
        elif kind == "text":
            segments = _text_segments(
                prim[1], prim[2], prim[3], prim[4],
                prim[7] if len(prim) > 7 else 1.0)
            self.draw_lines(segments, prim[5], prim[6])
        else:
            raise ValueError("unknown primitive %r" % (kind,))

    @staticmethod
    def _rect_outline_spans(xa, ya, xb, yb, t):
        for yy in range(ya, min(ya + t, yb)):
            yield yy, xa, xb
        for yy in range(max(yb - t, ya + t), yb):
            yield yy, xa, xb
        for yy in range(ya + t, yb - t):
            yield yy, xa, xa + t
            yield yy, xb - t, xb

    def draw_halo(self):
        """Background shading as 48 solid annulus steps.

        Equivalent to the SVG radial gradient (same centre, radius
        and peak colour, quadratic falloff); stepwise solid rings
        keep it slice-fast and free of alpha accumulation.  Adjacent
        steps differ by at most one level per channel.
        """
        cx, cy, radius, steps = DESIGN_W // 2, 880, 1150, 48
        centre = self.pt(cx, cy)
        for i in range(steps):
            r_mid = radius * (i + 0.5) / steps
            falloff = 1.0 - (r_mid / radius) ** 2
            color = tuple(int(round(HALO[c] * 0.55 * falloff))
                          for c in range(3)) + (255,)
            if color[:3] == (0, 0, 0):
                continue
            self._emit(
                self._ring_spans(centre[0], centre[1],
                                 r_mid * self.k,
                                 radius / steps * self.k + 1),
                self._bbox([centre], (r_mid + radius / steps) * self.k + 1),
                color)

    def rows(self):
        """Output rows (RGB bytes per row), downsampled if SS == 2."""
        if self.ss == 1:
            return [bytes(row) for row in self.canvas]
        # Exact 2x2 box average, (a+b+c+d+2)//4, computed with
        # big-integer 16-bit fields instead of a per-pixel loop:
        # expand each channel row to 16-bit fields, add the row to
        # itself shifted by one field (pairing even+odd samples) and
        # to the next row likewise; field sums stay below 1023, so
        # nothing carries between fields.  Masking keeps the even
        # fields, which hold exactly the four-sample sums.
        w = self.width
        mask_even = int.from_bytes(b"\xff\xff\x00\x00" * w, "big")
        mask_low = int.from_bytes(b"\x00\xff\x00\x00" * w, "big")
        rounding = int.from_bytes(b"\x00\x02\x00\x00" * w, "big")
        out = []
        for y in range(self.height):
            top, bottom = self.canvas[2 * y], self.canvas[2 * y + 1]
            row = bytearray(w * 3)
            for c in range(3):
                fields = []
                for src in (top, bottom):
                    expanded = bytearray(4 * w)
                    expanded[1::2] = src[c::3]
                    fields.append(int.from_bytes(expanded, "big"))
                total = (fields[0] + (fields[0] << 16)
                         + fields[1] + (fields[1] << 16) + rounding)
                averaged = ((total & mask_even) >> 2) & mask_low
                row[c::3] = averaged.to_bytes(4 * w, "big")[1::4]
            out.append(bytes(row))
        return out


def png_bytes(width, height):
    """Render the scene as a PNG (hand-written, no metadata chunks)."""
    raster = _Raster(width, height)
    raster.draw_halo()
    for prim in scene():
        raster.draw(prim)
    raw = bytearray()
    for row in raster.rows():
        raw.append(0)  # filter 0 on every row, always
        raw.extend(row)

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    compressor = zlib.compressobj(
        9, zlib.DEFLATED, 15, 8, zlib.Z_DEFAULT_STRATEGY)
    idat = compressor.compress(bytes(raw)) + compressor.flush()
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR",
                    struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", idat)
            + chunk(b"IEND", b""))


# ----------------------------------------------------------------- CLI

def _validate_size(width, height):
    for name, value in (("width", width), ("height", height)):
        if isinstance(value, bool) or not isinstance(value, int) \
                or not MIN_DIM <= value <= MAX_DIM:
            raise ValueError("%s must be an integer in [%d, %d]"
                             % (name, MIN_DIM, MAX_DIM))
    if width * height > MAX_PIXELS:
        raise ValueError("size %dx%d exceeds %d pixels"
                         % (width, height, MAX_PIXELS))
    if not 0.25 <= width / height <= 4.0:
        raise ValueError("aspect ratio %dx%d out of range" % (width, height))
    return width, height


def parse_size(text):
    parts = text.lower().split("x")
    if len(parts) != 2 or not all(p.isdigit() for p in parts):
        raise ValueError("size must look like 3840x2160, got %r" % text)
    return _validate_size(int(parts[0]), int(parts[1]))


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
    """Same-directory temp file + os.replace; mode pinned to 0644.

    A crashed build never leaves a truncated wallpaper at the final
    path, and a pre-existing symlink there is replaced itself rather
    than followed.
    """
    epoch = _source_date_epoch()  # fail before any side effect
    path = os.path.abspath(path)
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(
        dir=directory, prefix=".marock-premium-", suffix=".tmp")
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


def outputs_for(output, fmt):
    """Resolve (format, path) pairs from the CLI arguments."""
    if fmt == "both":
        base = output or OUT_DEFAULT_BASE
        for ext in (".png", ".svg"):
            if base.lower().endswith(ext):
                base = base[:-len(ext)]
                break
        return [("png", base + ".png"), ("svg", base + ".svg")]
    if output is None:
        return [(fmt, OUT_DEFAULT_BASE + "." + fmt)]
    return [(fmt, output)]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Generate the deterministic Marock premium ML "
                    "wallpaper (SVG/PNG, no metadata, no personalization).")
    parser.add_argument(
        "output", nargs="?",
        help="output path (default: rootfs marock-ml-premium.*); "
             "with --format both it is the base path")
    parser.add_argument(
        "--format", choices=("png", "svg", "both"), default=None,
        help="output format (default: both, or inferred from the "
             "OUTPUT extension)")
    parser.add_argument(
        "--size", default=None, metavar="WxH",
        help="output size, e.g. 3840x2160 (default), 3440x1440, "
             "2160x3840; the design is centred, never stretched")
    parser.add_argument(
        "--check", action="store_true",
        help="verify existing outputs match the generated bytes; "
             "write nothing, exit 1 if stale or missing")
    args = parser.parse_args(argv)

    try:
        width, height = parse_size(args.size) if args.size \
            else DEFAULT_SIZE
        _source_date_epoch()
    except ValueError as exc:
        parser.error(str(exc))

    fmt = args.format
    if fmt is None:
        lower = (args.output or "").lower()
        fmt = "png" if lower.endswith(".png") else \
            "svg" if lower.endswith(".svg") else "both"
    elif fmt in ("png", "svg") and args.output:
        if not args.output.lower().endswith("." + fmt):
            parser.error("OUTPUT must end in .%s with --format %s"
                         % (fmt, fmt))

    stale = []
    for kind, path in outputs_for(args.output, fmt):
        data = png_bytes(width, height) if kind == "png" \
            else svg_bytes(width, height)
        digest = hashlib.sha256(data).hexdigest()
        if args.check:
            try:
                with open(path, "rb") as fh:
                    current = fh.read()
            except OSError:
                current = None
            if current != data:
                stale.append(path)
                print("stale %s (expected %d bytes, sha256 %s)"
                      % (path, len(data), digest))
            else:
                print("ok %s (%d bytes, sha256 %s)"
                      % (path, len(data), digest))
        else:
            written = _write_atomic(path, data)
            print("wrote %s (%d bytes, %dx%d %s, sha256 %s)"
                  % (written, len(data), width, height, kind, digest))
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
