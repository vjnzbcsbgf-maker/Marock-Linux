#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Generate the Marock ML app icons reproducibly.

One SVG per Marock app, code-drawn (no image generation, no fonts, no
external assets): black tile, white geometric glyph, one signal accent
(cyan #00e5ff brand accent; signal red #E01B24 only for duress,
killswitch and anti-stingray, per docs/product/brand.md). The Control
Center icon is the ML mark itself. No <text> elements: letterforms are
stroke paths, so rendering never depends on installed fonts.

Determinism contract (same as make-wallpaper.py): output bytes depend
only on this file. Fixed template, fixed path data, sorted file order,
LF newlines, no timestamps or host metadata. The generated SVGs are
committed under apps/rootfs/usr/share/icons/hicolor/scalable/apps/ so
the image build needs no icon tooling; re-running this script must
reproduce them byte for byte (`--check` verifies, tests enforce it).

Icon lookup: files land in the hicolor theme's scalable/apps directory,
the freedesktop fallback every theme inherits, so `Icon=marock-tor`
etc. resolve without selecting a custom theme. If the base system
ships a stale icon-theme.cache, GTK invalidates it via directory
mtime; integrators may also run gtk-update-icon-cache at image build.
"""
import os
import sys

WHITE = "#ffffff"
BLACK = "#000000"
CYAN = "#00e5ff"
RED = "#e01b24"

OUT_DEFAULT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..",
    "rootfs", "usr", "share", "icons", "hicolor", "scalable", "apps")

# Glyph inner SVG per icon name (64x64 canvas, tile added by template).
# Stroke style is set on the wrapping <g>: white, width 4.5, round caps.
ICONS = {
    # ML mark: the Control Center is the brand tile.
    "marock-control":
        '<path d="M13 44V20l10 13 10-13v24M40 20v24h11" '
        'stroke-width="5.5"/>'
        '<rect x="13" y="50" width="38" height="3.5" fill="%s" '
        'stroke="none"/>' % CYAN,
    # Three nodes joined: per-app network routing.
    "marock-appnet":
        '<path d="M25 20h14M23 25l6 14M41 25l-6 14"/>'
        '<circle cx="20" cy="20" r="5"/><circle cx="44" cy="20" r="5"/>'
        '<circle cx="32" cy="44" r="5"/>'
        '<circle cx="32" cy="31" r="3" fill="%s" stroke="none"/>' % CYAN,
    # Warning triangle, red exclamation: duress PIN.
    "marock-duress":
        '<path d="M32 13 53 49H11Z"/>'
        '<path d="M32 27v11" stroke="%s" stroke-width="5.5"/>'
        '<circle cx="32" cy="43.5" r="2.8" fill="%s" stroke="none"/>'
        % (RED, RED),
    # Padlock with cyan keyhole: encryption.
    "marock-encryption":
        '<path d="M22 30v-6a10 10 0 0 1 20 0v6"/>'
        '<rect x="17" y="30" width="30" height="20" rx="3"/>'
        '<circle cx="32" cy="38" r="3" fill="%s" stroke="none"/>'
        '<path d="M32 40v5" stroke="%s"/>' % (CYAN, CYAN),
    # Brick wall, one cyan brick: firewall / Anti-Chupon.
    "marock-firewall":
        '<rect x="13" y="17" width="38" height="30"/>'
        '<path d="M13 27h38M13 37h38M25 17v10M39 17v10M32 27v10'
        'M25 37v10M39 37v10"/>'
        '<rect x="32.5" y="27.5" width="6" height="9" fill="%s" '
        'stroke="none"/>' % CYAN,
    # Power symbol, red stem: killswitch.
    "marock-killswitch":
        '<path d="M21 23a15 15 0 1 0 22 0"/>'
        '<path d="M32 13v17" stroke="%s" stroke-width="5.5"/>' % RED,
    # USB stick with cyan status dot: encrypted persistence.
    # (Also used by the org.boum.tails.PersistentStorage override.)
    "marock-persistence":
        '<rect x="24" y="11" width="16" height="14"/>'
        '<path d="M28.5 16h.01M35.5 16h.01" stroke-width="3.5"/>'
        '<rect x="19" y="25" width="26" height="27" rx="4"/>'
        '<circle cx="32" cy="38" r="3.5" fill="%s" stroke="none"/>' % CYAN,
    # Camera crossed out in cyan: camera/mic/GPS kill.
    "marock-privacy":
        '<rect x="12" y="22" width="40" height="25" rx="4"/>'
        '<path d="M23 22l4-6h10l4 6"/>'
        '<circle cx="32" cy="34.5" r="7"/>'
        '<path d="M15 51 49 15" stroke="%s" stroke-width="5.5"/>' % CYAN,
    # Two figures, second in cyan: profiles.
    "marock-profiles":
        '<circle cx="24" cy="23" r="6.5"/>'
        '<path d="M11 49c0-9 6-14 13-14s13 5 13 14"/>'
        '<circle cx="43" cy="25" r="5" stroke="%s"/>'
        '<path d="M36 49c1-7 5-11 10-11 4 0 7 3 7 11" stroke="%s"/>'
        % (CYAN, CYAN),
    # Antenna tower crossed out in red: anti-stingray / WWAN kill.
    "marock-stingray":
        '<path d="M32 18v32M23 27h18M26 37h12M32 50 21 55M32 50l11 5"/>'
        '<path d="M19 21a18 18 0 0 1 26 0M24 15a11 11 0 0 1 16 0" '
        'stroke="%s"/>'
        '<path d="M14 54 50 12" stroke="%s" stroke-width="5.5"/>'
        % (CYAN, RED),
    # Globe with meridians and a cyan relay dot: Tor relay map.
    # (No onion imagery, per brand rules.)
    "marock-tor":
        '<circle cx="32" cy="32" r="19"/>'
        '<path d="M32 13c-12 10-12 28 0 38 12-10 12-28 0-38"/>'
        '<path d="M13 32h38"/>'
        '<circle cx="43" cy="23" r="3.2" fill="%s" stroke="none"/>' % CYAN,
    # Price-tag shape with cyan eyelet: metadata cleaner.
    "marock-metadata":
        '<path d="M14 14h19l17 17-18 18-18-18Z"/>'
        '<circle cx="23" cy="23" r="3.2" fill="%s" stroke="none"/>' % CYAN,
    # Key with cyan center: diceware passphrase generator.
    "marock-passwords":
        '<circle cx="23" cy="32" r="10"/>'
        '<path d="M31 32h21M43 32v8M52 32v11"/>'
        '<circle cx="23" cy="32" r="3" fill="%s" stroke="none"/>' % CYAN,
    # Shield with cyan check: image verification.
    "marock-verify":
        '<path d="M32 11l18 6v15c0 12-8 18-18 22-10-4-18-10-18-22V17Z"/>'
        '<path d="M23 32l7 7 12-13" stroke="%s" stroke-width="5"/>' % CYAN,
    # Circular arrow with cyan head: signed updates.
    "marock-updates":
        '<path d="M46 22a15 15 0 1 0 3 11"/>'
        '<path d="M50 12v11H39" stroke="%s" stroke-width="5"/>' % CYAN,
    # Arch with cyan keystone dot: first-run welcome.
    "marock-welcome":
        '<path d="M16 52V34a16 16 0 0 1 32 0v18M11 52h42"/>'
        '<circle cx="32" cy="27" r="3.5" fill="%s" stroke="none"/>' % CYAN,
    # Shredder slot with strips, middle strip cyan: secure wipe.
    "marock-wipe":
        '<path d="M20 32l5-16M44 32l5-16"/>'
        '<path d="M32 32l5-16" stroke="%s"/>'
        '<rect x="13" y="36" width="38" height="15" rx="3"/>' % CYAN,
}

TEMPLATE = (
    "<!-- SPDX-License-Identifier: GPL-3.0-or-later -->\n"
    "<!-- Copyright (C) 2026 the Marock Linux contributors -->\n"
    '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" '
    'viewBox="0 0 64 64">\n'
    "<title>Marock Linux</title>\n"
    '<rect x="2" y="2" width="60" height="60" rx="13" fill="%s" '
    'stroke="%s" stroke-width="2.5"/>\n'
    '<g fill="none" stroke="%s" stroke-width="4.5" '
    'stroke-linecap="round" stroke-linejoin="round">%s</g>\n'
    "</svg>\n"
)


def render(name):
    return TEMPLATE % (BLACK, WHITE, WHITE, ICONS[name])


def main(argv):
    out_dir = OUT_DEFAULT
    check = False
    args = list(argv[1:])
    while args:
        arg = args.pop(0)
        if arg == "--check":
            check = True
        elif arg == "--out" and args:
            out_dir = args.pop(0)
        else:
            sys.stderr.write("usage: make-icons.py [--check] [--out DIR]\n")
            return 2
    stale = []
    for name in sorted(ICONS):
        path = os.path.join(out_dir, name + ".svg")
        data = render(name).encode("utf-8")
        if check:
            try:
                with open(path, "rb") as fh:
                    current = fh.read()
            except OSError:
                current = None
            if current != data:
                stale.append(path)
        else:
            os.makedirs(out_dir, exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(data)
    if check and stale:
        sys.stderr.write("stale/missing icons (rerun make-icons.py):\n")
        for path in stale:
            sys.stderr.write("  %s\n" % path)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
