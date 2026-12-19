# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests del generador diceware marock-passwords (entropía honesta)."""
import configparser
import importlib.machinery
import importlib.util
import math
import os
import subprocess
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__),
                                    "..", ".."))
BIN = os.path.join(ROOT, "apps/rootfs/usr/local/bin/marock-passwords")
DESKTOP = os.path.join(
    ROOT, "apps/rootfs/usr/share/applications/marock-passwords.desktop")
DCONF = os.path.join(ROOT, "apps/rootfs/etc/dconf/db/local.d/00-marock")


def load():
    loader = importlib.machinery.SourceFileLoader("marock_passwords", BIN)
    spec = importlib.util.spec_from_loader("marock_passwords", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestWordlist(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()

    def test_list_is_4096_unique_ascii_lowercase(self):
        words = self.mod.WORDS
        self.assertEqual(len(words), 4096)
        self.assertEqual(len(set(words)), 4096)
        for w in words:
            self.assertTrue(w.isascii() and w.islower() and w.isalpha(), w)
            self.assertEqual(len(w), 4, w)

    def test_bits_per_word_exactly_12(self):
        self.assertEqual(self.mod.BITS_PER_WORD, 12.0)


class TestEntropyHonesty(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()

    def test_entropy_formula(self):
        m = self.mod
        self.assertEqual(m.entropy_bits(6), 72.0)
        self.assertEqual(m.entropy_bits(7), 84.0)
        self.assertEqual(m.entropy_bits(6, random_caps=True), 78.0)
        self.assertAlmostEqual(m.entropy_bits(6, append_digit=True),
                               72.0 + math.log2(10))

    def test_separator_adds_no_entropy(self):
        # Mismo choice determinista: solo cambia el separador, no bits.
        seq = iter(self.mod.WORDS[i] for i in (0, 100, 200, 300, 400, 500))
        phrase_dash, bits_dash = self.mod.generate(
            6, "-", choice=lambda seq_: next(seq))
        seq = iter(self.mod.WORDS[i] for i in (0, 100, 200, 300, 400, 500))
        phrase_dot, bits_dot = self.mod.generate(
            6, ".", choice=lambda seq_: next(seq))
        self.assertEqual(bits_dash, bits_dot)
        self.assertEqual(phrase_dash.replace("-", "."),
                         phrase_dot)

    def test_strength_labels_conservative(self):
        m = self.mod
        self.assertEqual(m.strength_label(48 - 0.1)[0], "débil")
        self.assertEqual(m.strength_label(72)[0], "fuerte")
        self.assertEqual(m.strength_label(84)[0], "fuerte")


class TestGenerate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()

    def test_words_come_from_list(self):
        phrase, bits = self.mod.generate(7)
        parts = phrase.split("-")
        self.assertEqual(len(parts), 7)
        for p in parts:
            self.assertIn(p, self.mod.WORDS)
        self.assertEqual(bits, 84.0)

    def test_random_caps_and_digit(self):
        # choice determinista: palabra fija, caps alterna, dígito 7.
        calls = []

        def fake_choice(seq):
            calls.append(seq)
            if seq is self.mod.WORDS:
                return "baco"
            if isinstance(seq, tuple):      # (False, True)
                return True
            return 7                        # range(10)

        phrase, bits = self.mod.generate(
            4, "-", random_caps=True, append_digit=True,
            choice=fake_choice)
        self.assertEqual(phrase, "Baco-Baco-Baco-Baco7")
        self.assertAlmostEqual(bits, 48 + 4 + math.log2(10))

    def test_bounds_validated(self):
        with self.assertRaises(ValueError):
            self.mod.generate(3)
        with self.assertRaises(ValueError):
            self.mod.generate(13)
        with self.assertRaises(ValueError):
            self.mod.generate(6, separator="*")

    def test_uses_secrets_not_random(self):
        with open(BIN, encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("secrets.choice", src)
        self.assertNotIn("import random", src)
        # Offline de verdad: sin red ni daemon ni escritura a disco.
        for forbidden in ("socket", "urllib", "requests", "agent.sock",
                          "open("):
            self.assertNotIn(forbidden, src, forbidden)


class TestCliAndDesktop(unittest.TestCase):
    def test_help_without_gtk(self):
        out = subprocess.run([sys.executable, BIN, "--help"],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("4096", out.stdout)

    def test_cli_phrase_and_entropy_on_stderr(self):
        out = subprocess.run([sys.executable, BIN, "--cli",
                              "--words", "6"],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(len(out.stdout.strip().split("-")), 6)
        self.assertIn("72.0 bits", out.stderr)

    def test_desktop_entry_and_folder(self):
        parser = configparser.ConfigParser(interpolation=None)
        parser.optionxform = str
        with open(DESKTOP, encoding="utf-8") as fh:
            parser.read_file(fh)
        entry = parser["Desktop Entry"]
        self.assertEqual(entry["Exec"], "/usr/bin/python3 -I "
                         "/usr/local/bin/marock-passwords")
        self.assertIn("Name[en]", entry)
        with open(DCONF, encoding="utf-8") as fh:
            self.assertIn("marock-passwords.desktop", fh.read())


if __name__ == "__main__":
    unittest.main()
