#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests del polish UX: desktop entries, dconf, wallpaper, killswitch.

Solo stdlib; sin Gtk ni display. El PNG del wallpaper se genera a un
temporal (el build lo genera en la imagen; no se exige en el árbol).
"""
import ast
import configparser
import importlib.machinery
import importlib.util
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
APPS = os.path.join(ROOT, "apps")
ROOTFS = os.path.join(APPS, "rootfs")
DESKTOP_DIR = os.path.join(ROOTFS, "usr", "share", "applications")
BIN_DIR = os.path.join(ROOTFS, "usr", "local", "bin")
DCONF = os.path.join(ROOTFS, "etc", "dconf", "db", "local.d", "00-marock")
WALLPAPER_TOOL = os.path.join(APPS, "tools", "make-wallpaper.py")
KILLSWITCH = os.path.join(BIN_DIR, "marock-killswitch")

EXPECTED_DESKTOP = {
    "marock-control.desktop", "marock-firewall.desktop",
    "marock-appnet.desktop", "marock-privacy.desktop",
    "marock-encryption.desktop", "marock-persistence.desktop",
    "marock-duress.desktop", "marock-tor.desktop",
    "marock-profiles.desktop", "marock-stingray.desktop",
    "marock-killswitch.desktop",
    "org.boum.tails.PersistentStorage.desktop",
}
BRAND = ("#000000", "#111111", "#333333", "#00e5ff", "#3ddc84",
         "#ffb300", "#ff5252", "#9e9e9e")


def read_desktop(fname):
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    with open(os.path.join(DESKTOP_DIR, fname), encoding="utf-8") as fh:
        parser.read_file(fh)
    return parser["Desktop Entry"]


def load_module(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestDesktopConsistency(unittest.TestCase):
    def test_expected_entries_present(self):
        # Las 12 de siempre; siblings pueden añadir más (p. ej.
        # marock-wipe) y también deben pasar la consistencia.
        self.assertTrue(EXPECTED_DESKTOP <=
                        set(os.listdir(DESKTOP_DIR)))

    def test_all_entries_complete_and_consistent(self):
        names = set()
        for fname in sorted(os.listdir(DESKTOP_DIR)):
            entry = read_desktop(fname)
            self.assertEqual(entry["Type"], "Application", fname)
            for key in ("Name", "GenericName", "Comment", "Exec",
                        "Icon", "Keywords", "StartupWMClass"):
                self.assertTrue(entry.get(key, "").strip(),
                                "%s sin %s" % (fname, key))
            self.assertNotIn(entry["Name"], names, fname)
            names.add(entry["Name"])
            self.assertEqual(entry["Terminal"], "false", fname)
            # Icono stock Adwaita: nombre, no ruta ni extensión.
            self.assertNotIn("/", entry["Icon"], fname)
            self.assertNotIn(".", entry["Icon"], fname)
            cats = [c for c in entry["Categories"].split(";") if c]
            self.assertEqual(cats[:2], ["System", "Security"], fname)
            self.assertTrue(set(cats[2:]) <= {"Network", "Utility"}, fname)
            self.assertTrue(entry["Keywords"].endswith(";"), fname)
            self.assertIn("marock", entry["Keywords"], fname)
            # El binario del Exec existe en el rootfs. Exec es
            # python3 -I /usr/local/bin/marock-* (modo aislado:
            # sin PYTHONPATH ni user-site que inyecte código).
            parts = entry["Exec"].split()
            self.assertEqual(parts[:2], ["/usr/bin/python3", "-I"],
                             fname)
            binary = os.path.basename(parts[2])
            self.assertTrue(
                os.path.isfile(os.path.join(BIN_DIR, binary)),
                "%s: Exec %s no existe" % (fname, binary))
            self.assertEqual(entry["StartupWMClass"], binary, fname)

    def test_persistent_storage_override_stays(self):
        entry = read_desktop(
            "org.boum.tails.PersistentStorage.desktop")
        self.assertEqual(entry["Name"], "Espacio Persistente (Marock)")
        self.assertEqual(entry["Exec"],
                         "/usr/bin/python3 -I "
                         "/usr/local/bin/marock-control "
                         "--page persistence")


class TestDconf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(DCONF, encoding="utf-8") as fh:
            cls.text = fh.read()

    def test_wallpaper_dark_and_accent(self):
        self.assertEqual(
            self.text.count(
                "file:///usr/share/backgrounds/marock-ml.png"), 3)
        self.assertIn("picture-uri-dark=", self.text)
        self.assertIn("color-scheme='prefer-dark'", self.text)
        self.assertIn("gtk-theme='Adwaita-dark'", self.text)
        self.assertIn("primary-color='#000000'", self.text)
        match = re.search(r"^accent-color='([a-z]+)'", self.text, re.M)
        self.assertIsNotNone(match, "accent-color presente")
        # Valores válidos de org.gnome.desktop.interface (GNOME >= 47);
        # 'teal' es el más cercano al cian #00e5ff de Marock.
        self.assertIn(match.group(1),
                      {"blue", "teal", "green", "yellow", "orange",
                       "red", "pink", "purple", "slate"})

    def test_folder_lists_all_entries(self):
        match = re.search(r"^apps=\[(.*)\]$", self.text, re.M)
        self.assertIsNotNone(match)
        listed = ast.literal_eval("[%s]" % match.group(1))
        self.assertTrue(EXPECTED_DESKTOP <= set(listed))
        self.assertEqual(set(listed),
                         set(os.listdir(DESKTOP_DIR)),
                         "carpeta Marock = entradas instaladas")


class TestWallpaperGenerator(unittest.TestCase):
    def _png_dims_and_idat(self, path):
        with open(path, "rb") as fh:
            data = fh.read()
        self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(struct.unpack(">II", data[16:24]),
                         (3840, 2160))
        idat, pos = b"", 8
        while pos < len(data):
            length = struct.unpack(">I", data[pos:pos + 4])[0]
            if data[pos + 4:pos + 8] == b"IDAT":
                idat += data[pos + 8:pos + 8 + length]
            pos += 12 + length
        return data, zlib.decompress(idat)

    def test_render_deterministic_black_white_cyan(self):
        tool = load_module("make_wallpaper", WALLPAPER_TOOL)
        with tempfile.TemporaryDirectory() as tmp:
            one, two = (os.path.join(tmp, n) for n in ("1.png", "2.png"))
            tool.render(one)
            tool.render(two)
            with open(one, "rb") as fh:
                first = fh.read()
            with open(two, "rb") as fh:
                self.assertEqual(first, fh.read(), "determinista")
            _data, raw = self._png_dims_and_idat(one)
        # Renderer puro: filtro 0 en cada fila, RGB directo.
        self.assertGreater(raw.count(b"\x00\x00\x00"), 1000000,
                           "fondo negro dominante")
        self.assertGreater(raw.count(b"\xff\xff\xff"), 10000,
                           "ML blanco presente")
        self.assertGreater(raw.count(bytes(tool.ACCENT)), 1000,
                           "acento cian #00e5ff presente")
        self.assertEqual(tool.ACCENT, (0, 229, 255))

    def test_script_output_dims(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "wp.png")
            subprocess.run([sys.executable, WALLPAPER_TOOL, out],
                           check=True, capture_output=True, timeout=120)
            self._png_dims_and_idat(out)


class TestKillswitchUx(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(KILLSWITCH, encoding="utf-8") as fh:
            cls.src = fh.read()
        cls.mod = load_module("marock_killswitch", KILLSWITCH)

    def test_state_colors_brand(self):
        self.assertEqual(self.mod.state_text({"triggered": True}),
                         ("ACTIVADO — RED CORTADA", "#ff5252"))
        self.assertEqual(self.mod.state_text({"enabled": True}),
                         ("ARMADO — vigilando Tor", "#ffb300"))
        self.assertEqual(
            self.mod.state_text({}),
            ("DESARMADO (opcional, apagado)", "#9e9e9e"))

    def test_brand_headerbar_async_mnemonics(self):
        for color in BRAND:
            self.assertIn(color, self.src, color)
        self.assertIn('header.set_title("ML · Marock Killswitch")',
                      self.src)
        self.assertIn("set_subtitle", self.src)
        self.assertIn("threading.Thread", self.src)
        self.assertIn("GLib.idle_add", self.src)
        self.assertIn("Gtk.Spinner", self.src)
        self.assertIn("set_sensitive(not busy)", self.src)
        # PANIC pinta antes de esperar al daemon.
        self.assertLess(self.src.index("Cortando red…"),
                        self.src.index('agent_call("killswitch_panic")'))
        for mnemonic in ("_PANIC", "_Restaurar", "_Probar",
                         "_Desbloquear", "_Actualizar", "_Armar"):
            self.assertIn(mnemonic, self.src, mnemonic)

    def test_help_without_gtk(self):
        env = dict(os.environ)
        env.pop("DISPLAY", None)
        proc = subprocess.run([sys.executable, KILLSWITCH, "--help"],
                              capture_output=True, text=True, env=env,
                              timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("killswitch", proc.stdout.lower())
        self.assertIn("PANIC", proc.stdout)


if __name__ == "__main__":
    unittest.main()
