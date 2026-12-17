#!/usr/bin/env python3
"""Tests de las apps GNOME de Marock (solo stdlib)."""
import configparser
import os
import py_compile
import struct
import subprocess
import sys
import unittest
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
APPS = os.path.join(ROOT, "apps")
ROOTFS = os.path.join(APPS, "rootfs")
DESKTOP_DIR = os.path.join(ROOTFS, "usr", "share", "applications")
CONTROL = os.path.join(ROOTFS, "usr", "local", "bin", "marock-control")
WALLPAPER = os.path.join(ROOTFS, "usr", "share", "backgrounds", "marock-ml.png")
DCONF = os.path.join(ROOTFS, "etc", "dconf", "db", "local.d", "00-marock")

EXPECTED = {
    "marock-control.desktop": "dashboard",
    "marock-firewall.desktop": "firewall",
    "marock-appnet.desktop": "appnet",
    "marock-privacy.desktop": "privacy",
    "marock-encryption.desktop": "encryption",
    "marock-persistence.desktop": "persistence",
    "marock-duress.desktop": "duress",
    # Override de la app stock de Tails -> persistencia Marock
    "org.boum.tails.PersistentStorage.desktop": "persistence",
}


def read_desktop(path):
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    with open(path, encoding="utf-8") as fh:
        parser.read_file(fh)
    return parser["Desktop Entry"]


class TestDesktopFiles(unittest.TestCase):
    def test_expected_entries_exist_and_parse(self):
        for fname, page in EXPECTED.items():
            path = os.path.join(DESKTOP_DIR, fname)
            self.assertTrue(os.path.isfile(path), fname)
            entry = read_desktop(path)
            self.assertEqual(entry["Type"], "Application", fname)
            self.assertTrue(entry["Name"], fname)
            self.assertEqual(entry["Exec"], "marock-control --page %s" % page,
                             fname)
            self.assertIn("System;", entry["Categories"], fname)
            self.assertIn("Security;", entry["Categories"], fname)
            self.assertTrue(entry["Icon"], fname)

    def test_exec_target_exists(self):
        self.assertTrue(os.path.isfile(CONTROL))
        # Exec bit is restored at image build time (snapshot pushes land
        # 100644); only require it when running from a built tree.
        if os.environ.get("MAROCK_REQUIRE_EXEC_BITS"):
            self.assertTrue(os.access(CONTROL, os.X_OK), "marock-control +x")

    def test_stock_override_name(self):
        entry = read_desktop(os.path.join(
            DESKTOP_DIR, "org.boum.tails.PersistentStorage.desktop"))
        self.assertEqual(entry["Name"], "Espacio Persistente (Marock)")


class TestWallpaper(unittest.TestCase):
    def test_png_3840x2160_mostly_black_with_white(self):
        path = WALLPAPER
        if not os.path.isfile(path):
            # PNG is binary; snapshot pushes are text-only, so the image
            # build generates it. Generate to temp and test that output.
            import tempfile
            fd, path = tempfile.mkstemp(suffix=".png")
            os.close(fd)
            subprocess.run([sys.executable,
                            os.path.join(APPS, "tools", "make-wallpaper.py"),
                            path], check=True, capture_output=True)
        with open(path, "rb") as fh:
            data = fh.read()
        self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
        width, height = struct.unpack(">II", data[16:24])
        self.assertEqual((width, height), (3840, 2160))
        # Decodifica IDAT y muestrea píxeles (RGB 8-bit, sin entrelazado)
        idat = b""
        pos = 8
        while pos < len(data):
            length = struct.unpack(">I", data[pos:pos + 4])[0]
            tag = data[pos + 4:pos + 8]
            if tag == b"IDAT":
                idat += data[pos + 8:pos + 8 + length]
            pos += 12 + length
        raw = zlib.decompress(idat)
        stride = width * 3 + 1
        black = white = total = 0
        prev = bytearray(width * 3)
        for y in range(height):
            filt = raw[y * stride]
            row = bytearray(raw[y * stride + 1:(y + 1) * stride])
            if filt == 1:
                for i in range(3, len(row)):
                    row[i] = (row[i] + row[i - 3]) & 0xFF
            elif filt == 2:
                for i in range(len(row)):
                    row[i] = (row[i] + prev[i]) & 0xFF
            elif filt == 3:
                for i in range(len(row)):
                    left = row[i - 3] if i >= 3 else 0
                    row[i] = (row[i] + ((left + prev[i]) >> 1)) & 0xFF
            elif filt == 4:
                for i in range(len(row)):
                    a = row[i - 3] if i >= 3 else 0
                    b = prev[i]
                    c = prev[i - 3] if i >= 3 else 0
                    pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                    pred = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                    row[i] = (row[i] + pred) & 0xFF
            if y % 12 == 0:
                for x in range(0, width, 12):
                    px = bytes(row[x * 3:x * 3 + 3])
                    total += 1
                    if px == b"\x00\x00\x00":
                        black += 1
                    elif px == b"\xff\xff\xff":
                        white += 1
            prev = row
        self.assertGreater(black / total, 0.7, "fondo mayormente negro")
        self.assertGreater(white, 100, "letras ML blancas presentes")



class TestDconf(unittest.TestCase):
    def test_references_wallpaper_and_folder(self):
        with open(DCONF, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("/usr/share/backgrounds/marock-ml.png", text)
        self.assertIn("picture-uri-dark", text)
        self.assertIn("automount=false", text)
        for fname in EXPECTED:
            self.assertIn(fname, text, fname)

    def test_profile(self):
        path = os.path.join(ROOTFS, "etc", "dconf", "profile", "user")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("user-db:user", text)
        self.assertIn("system-db:local", text)


class TestControl(unittest.TestCase):
    def test_compiles(self):
        py_compile.compile(CONTROL, doraise=True)

    def test_help_without_gtk_or_display(self):
        env = dict(os.environ)
        env.pop("DISPLAY", None)
        out = subprocess.run([sys.executable, CONTROL, "--help"],
                             capture_output=True, text=True, env=env,
                             timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        for page in ("dashboard", "firewall", "appnet", "privacy",
                     "encryption", "persistence", "duress"):
            self.assertIn(page, out.stdout)

    def test_no_direct_partition_access(self):
        with open(CONTROL, encoding="utf-8") as fh:
            src = fh.read()
        for forbidden in ("cryptsetup", "/dev/mapper", "os.system",
                          "subprocess"):
            self.assertNotIn(forbidden, src, forbidden)
        self.assertIn("/run/marock/agent.sock", src)


if __name__ == "__main__":
    unittest.main()
