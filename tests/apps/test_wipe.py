#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests de marock-wipe (borrado seguro + advertencias SSD)."""
import configparser
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.path.join(ROOT, "apps", "rootfs", "usr", "local", "bin",
                   "marock-wipe")
DESKTOP = os.path.join(ROOT, "apps", "rootfs", "usr", "share",
                       "applications", "marock-wipe.desktop")

spec = importlib.util.spec_from_loader(
    "marock_wipe",
    importlib.machinery.SourceFileLoader("marock_wipe", BIN))
wipe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wipe)


class WipeFile(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)

    def make(self, name="secreto.txt", data=b"datos sensibles" * 100):
        path = os.path.join(self.td.name, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_wipe_removes_file_and_returns_size(self):
        path = self.make()
        size = os.path.getsize(path)
        self.assertEqual(wipe.wipe_file(path), size)
        self.assertFalse(os.path.exists(path))
        self.assertEqual(os.listdir(self.td.name), [])

    def test_zeros_verify_passes(self):
        path = self.make(data=b"x" * 5000)
        wipe.wipe_file(path, passes=2, mode="zeros", verify=True)
        self.assertFalse(os.path.exists(path))

    def test_empty_file(self):
        path = self.make(data=b"")
        self.assertEqual(wipe.wipe_file(path), 0)
        self.assertFalse(os.path.exists(path))

    def test_symlink_refused_target_untouched(self):
        target = self.make()
        link = os.path.join(self.td.name, "enlace")
        os.symlink(target, link)
        with self.assertRaises(wipe.WipeError):
            wipe.wipe_file(link)
        with open(target, "rb") as fh:
            self.assertIn(b"sensibles", fh.read())

    def test_protected_paths_refused(self):
        for path in ("/", "/etc", "/etc/passwd", "/usr/bin",
                     "/home", "/tmp"):
            self.assertTrue(wipe.is_protected(path), path)
        self.assertFalse(wipe.is_protected(
            os.path.join(self.td.name, "x")))
        self.assertFalse(wipe.is_protected("/home/amnesia/Documentos"))

    def test_bad_params(self):
        path = self.make()
        with self.assertRaises(wipe.WipeError):
            wipe.wipe_file(path, passes=0)
        with self.assertRaises(wipe.WipeError):
            wipe.wipe_file(path, mode="gutmann")
        self.assertTrue(os.path.exists(path))

    def test_wipe_directory_recursive(self):
        sub = os.path.join(self.td.name, "carpeta", "sub")
        os.makedirs(sub)
        self.make(os.path.join("carpeta", "a.txt"))
        with open(os.path.join(sub, "b.txt"), "wb") as fh:
            fh.write(b"b" * 10)
        files, total, errors = wipe.wipe_path(
            os.path.join(self.td.name, "carpeta"))
        self.assertEqual((files, errors), (2, []))
        self.assertGreater(total, 0)
        self.assertFalse(os.path.exists(
            os.path.join(self.td.name, "carpeta")))

    def test_collect_targets_warns_hardlink_and_symlink(self):
        path = self.make()
        os.link(path, os.path.join(self.td.name, "otro-nombre"))
        os.symlink(path, os.path.join(self.td.name, "enlace"))
        files, _total, warnings = wipe.collect_targets(
            [path, os.path.join(self.td.name, "enlace"),
             "/etc/passwd", os.path.join(self.td.name, "no-existe")])
        self.assertEqual(files, 1)
        joined = " ".join(warnings)
        self.assertIn("hardlinks", joined)
        self.assertIn("enlace simbólico", joined)
        self.assertIn("protegida", joined)


class WipeFreeSpace(unittest.TestCase):
    def test_free_space_capped_and_filler_removed(self):
        with tempfile.TemporaryDirectory() as td:
            written = wipe.wipe_free_space(
                td, mode="zeros", max_bytes=3 * 1024 * 1024,
                reserve=0)
            self.assertEqual(written, 3 * 1024 * 1024)
            self.assertEqual(os.listdir(td), [])

    def test_free_space_refuses_protected_and_file(self):
        with self.assertRaises(wipe.WipeError):
            wipe.wipe_free_space("/etc")
        with tempfile.NamedTemporaryFile() as fh:
            with self.assertRaises(wipe.WipeError):
                wipe.wipe_free_space(fh.name)


class HonestyAndCli(unittest.TestCase):
    def test_ssd_warning_is_honest(self):
        text = wipe.SSD_WARNING.lower()
        for needle in ("ssd", "wear-leveling", "no garantice",
                       "crypto-erase", "no es garantía"):
            self.assertIn(needle, text)

    def test_help_without_gtk_shows_warning(self):
        out = subprocess.run([sys.executable, BIN, "--help"],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0)
        self.assertIn("wear-leveling", out.stdout)

    def test_cli_dry_run_and_cancel_keep_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "x.txt")
            with open(path, "w") as fh:
                fh.write("hola")
            out = subprocess.run(
                [sys.executable, BIN, "--dry-run", path],
                capture_output=True, text=True)
            self.assertEqual(out.returncode, 0)
            self.assertTrue(os.path.exists(path))
            out = subprocess.run(
                [sys.executable, BIN, path], input="no\n",
                capture_output=True, text=True)
            self.assertEqual(out.returncode, 1)
            self.assertTrue(os.path.exists(path))

    def test_cli_yes_wipes(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "x.txt")
            with open(path, "wb") as fh:
                fh.write(b"secreto" * 100)
            out = subprocess.run(
                [sys.executable, BIN, "--yes", "--zeros", "--verify",
                 path], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertFalse(os.path.exists(path))

    def test_desktop_entry(self):
        parser = configparser.ConfigParser(interpolation=None)
        parser.optionxform = str
        parser.read(DESKTOP)
        entry = parser["Desktop Entry"]
        self.assertEqual(entry["Exec"], "/usr/bin/python3 -I "
                         "/usr/local/bin/marock-wipe --gui")
        self.assertIn("Security", entry["Categories"])
        self.assertIn("SSD", entry["Comment"])
        self.assertIn("Name[en]", entry)

    def test_in_gnome_marock_folder(self):
        dconf = os.path.join(
            ROOT, "apps", "rootfs", "etc", "dconf", "db", "local.d",
            "00-marock")
        with open(dconf) as fh:
            self.assertIn("marock-wipe.desktop", fh.read())


if __name__ == "__main__":
    unittest.main()
