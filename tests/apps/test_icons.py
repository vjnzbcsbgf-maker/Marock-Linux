# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""ML icon suite: every Marock desktop entry uses a shipped ML SVG.

Icons are code-drawn by apps/tools/make-icons.py (black tile, white
glyph, cyan/red signal accent, no fonts, no external refs) and shipped
in the hicolor scalable/apps directory so Icon=marock-* resolves in
any theme. These tests pin: desktop<->icon coverage, SVG validity and
brand palette, no <text>/external references, and byte-reproducibility
of the generator.
"""
import configparser
import os
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DESKTOP_DIR = os.path.join(
    ROOT, "apps", "rootfs", "usr", "share", "applications")
ICON_DIR = os.path.join(
    ROOT, "apps", "rootfs", "usr", "share", "icons",
    "hicolor", "scalable", "apps")
GENERATOR = os.path.join(ROOT, "apps", "tools", "make-icons.py")

# Brand palette (docs/product/brand.md): black tile, white glyph,
# cyan accent, signal red for danger apps only.
ALLOWED_COLORS = {"#000000", "#ffffff", "#00e5ff", "#e01b24"}
RED_ICONS = {"marock-duress", "marock-killswitch", "marock-stingray"}


def desktop_icons():
    icons = {}
    for fname in sorted(os.listdir(DESKTOP_DIR)):
        if not fname.endswith(".desktop"):
            continue
        parser = configparser.ConfigParser(interpolation=None)
        parser.optionxform = str
        with open(os.path.join(DESKTOP_DIR, fname), encoding="utf-8") as fh:
            parser.read_file(fh)
        icons[fname] = parser["Desktop Entry"]["Icon"]
    return icons


def shipped_icons():
    return {name[:-4] for name in os.listdir(ICON_DIR)
            if name.endswith(".svg")}


class TestIconCoverage(unittest.TestCase):
    def test_every_entry_uses_shipped_marock_icon(self):
        shipped = shipped_icons()
        for fname, icon in desktop_icons().items():
            with self.subTest(file=fname):
                # Theme name, not a path or filename (existing contract).
                self.assertNotIn("/", icon)
                self.assertNotIn(".", icon)
                self.assertTrue(icon.startswith("marock-"), icon)
                self.assertIn(icon, shipped)

    def test_no_orphan_icons(self):
        used = set(desktop_icons().values())
        self.assertEqual(shipped_icons(), used)

    def test_persistence_override_shares_persistence_icon(self):
        icons = desktop_icons()
        self.assertEqual(
            icons["org.boum.tails.PersistentStorage.desktop"],
            icons["marock-persistence.desktop"])


class TestIconArtwork(unittest.TestCase):
    def test_svg_valid_brand_palette_no_text_no_external(self):
        for name in sorted(shipped_icons()):
            path = os.path.join(ICON_DIR, name + ".svg")
            with self.subTest(icon=name):
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
                root = ET.fromstring(text)  # raises if malformed
                self.assertEqual(root.get("viewBox"), "0 0 64 64")
                self.assertLess(len(text), 2048, "icon stays tiny")
                colors = {c.lower() for c in
                          re.findall(r"#[0-9a-fA-F]{6}", text)}
                self.assertLessEqual(colors, ALLOWED_COLORS, colors)
                self.assertIn("#000000", colors)   # black tile
                self.assertIn("#ffffff", colors)   # white glyph
                # Signal red only where brand.md allows it.
                if name in RED_ICONS:
                    self.assertIn("#e01b24", colors)
                else:
                    self.assertNotIn("#e01b24", colors)
                    self.assertIn("#00e5ff", colors)  # cyan accent
                # Font independence + no external references/scripts.
                self.assertNotIn("<text", text)
                self.assertNotIn("<image", text)
                self.assertNotIn("<script", text)
                self.assertNotIn("href", text)
                self.assertNotIn("url(", text)

    def test_icons_are_distinct(self):
        bodies = {}
        for name in sorted(shipped_icons()):
            with open(os.path.join(ICON_DIR, name + ".svg"), "rb") as fh:
                bodies.setdefault(fh.read(), []).append(name)
        dupes = [v for v in bodies.values() if len(v) > 1]
        self.assertEqual(dupes, [])


class TestGeneratorReproducibility(unittest.TestCase):
    def test_check_mode_passes_on_shipped_tree(self):
        proc = subprocess.run(
            [sys.executable, GENERATOR, "--check"],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_regeneration_is_byte_identical(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, GENERATOR, "--out", tmp],
                capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                sorted(os.listdir(tmp)),
                sorted(n + ".svg" for n in shipped_icons()))
            for name in shipped_icons():
                with open(os.path.join(tmp, name + ".svg"), "rb") as fh:
                    regenerated = fh.read()
                with open(os.path.join(ICON_DIR, name + ".svg"),
                          "rb") as fh:
                    shipped = fh.read()
                self.assertEqual(regenerated, shipped, name)


if __name__ == "__main__":
    unittest.main()
