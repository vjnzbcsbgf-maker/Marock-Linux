#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Default boot entry must be Marock Normal Mode (GRUB + isolinux).

Mario's requirement: the generated menus preselect
"Marock Linux (Normal Mode)" -- not stock Tails, not Secure Mode -- with a
10 s timeout so Secure Mode / First-Boot Setup remain choosable.

Black-box tests: feed sample upstream configs (mirroring Tails 7.19:
grub.cfg with `set timeout=4`, no `set default`, `--id` entries; live64.cfg
including menu.cfg, which upstream sets `timeout 40` deciseconds) through
build/scripts/make-grub-entries.py and make-isolinux-entries.py and assert
the effective (last-assignment-wins) default/timeout, and that the upstream
text survives byte-for-byte as a prefix.

Run: python3 tests/test-grub-default.py -v
"""

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GRUB_SCRIPT = REPO / "build" / "scripts" / "make-grub-entries.py"
ISOLINUX_SCRIPT = REPO / "build" / "scripts" / "make-isolinux-entries.py"

UPSTREAM_GRUB = """\
set timeout=4

probe --set rootuuid --fs-uuid ($root)

menuentry 'Tails 7.19' --id 'live' {
\t  linux /live/vmlinuz initrd=/live/initrd.img boot=live config quiet
\t  initrd /live/initrd.img
}

menuentry 'Tails 7.19 (Troubleshooting Mode)' --id 'livefailsafe' {
\t  linux /live/vmlinuz initrd=/live/initrd.img boot=live config nomodeset
\t  initrd /live/initrd.img
}
"""

UPSTREAM_ISOLINUX = """\
include menu.cfg

label live
\tmenu label Tails 7.19
\tkernel /live/vmlinuz
\tappend initrd=/live/initrd.img boot=live config quiet
\tsysappend 0x40000

label livefailsafe
\tmenu label Tails (Troubleshooting Mode)
\tkernel /live/vmlinuz
\tappend initrd=/live/initrd.img boot=live config nomodeset
\tsysappend 0x40000
"""


def run_script(script: Path, upstream: str, extra_args=()) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "upstream.cfg"
        dst = Path(tmp) / "patched.cfg"
        src.write_text(upstream, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(script), str(src), str(dst), *extra_args],
            capture_output=True, text=True)
        if proc.returncode != 0:
            raise AssertionError(
                f"{script.name} failed ({proc.returncode}):\n{proc.stderr}")
        return dst.read_text(encoding="utf-8")


def last_grub_assignment(cfg: str, var: str) -> str:
    """Effective value of `set <var>=...`: GRUB runs the whole config
    before showing the menu, so the last assignment wins."""
    values = re.findall(rf"(?m)^set {var}=(.+?)\s*$", cfg)
    if not values:
        raise AssertionError(f"no 'set {var}=' in generated grub.cfg")
    return values[-1].strip("\"'")


def grub_entry_block(cfg: str, entry_id: str) -> str:
    m = re.search(
        rf"(?ms)^menuentry .*--id ['\"]?{re.escape(entry_id)}['\"]? .*?\{{(.*?)^\}}",
        cfg)
    if not m:
        raise AssertionError(f"no menuentry with --id {entry_id}")
    return m.group(0)


def isolinux_label_block(cfg: str, label: str) -> str:
    m = re.search(
        rf"(?ms)^label {re.escape(label)}\s*$(.*?)(?=^label |\Z)", cfg)
    if not m:
        raise AssertionError(f"no isolinux label {label}")
    return m.group(1)


class GrubDefaultTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = run_script(GRUB_SCRIPT, UPSTREAM_GRUB)

    def test_default_is_marock_normal(self):
        self.assertEqual(last_grub_assignment(self.cfg, "default"),
                         "marock-normal")

    def test_default_entry_is_normal_mode_not_secure(self):
        block = grub_entry_block(self.cfg, "marock-normal")
        self.assertIn("Marock Linux (Normal Mode", block)
        self.assertIn("marock.mode=normal", block)
        self.assertNotIn("marock.mode=secure", block)

    def test_timeout_is_10_seconds(self):
        self.assertEqual(last_grub_assignment(self.cfg, "timeout"), "10")

    def test_secure_and_setup_still_choosable(self):
        self.assertIn("marock.mode=secure",
                      grub_entry_block(self.cfg, "marock-secure"))
        self.assertIn("marock.mode=setup",
                      grub_entry_block(self.cfg, "marock-setup"))

    def test_upstream_entries_untouched(self):
        self.assertTrue(self.cfg.startswith(UPSTREAM_GRUB.rstrip("\n")))

    def test_fragment_cannot_override_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            frag = Path(tmp) / "evil.fragment.cfg"
            frag.write_text('set default=0\nset timeout=1\n',
                            encoding="utf-8")
            cfg = run_script(GRUB_SCRIPT, UPSTREAM_GRUB,
                             extra_args=("--fragment", str(frag)))
        self.assertEqual(last_grub_assignment(cfg, "default"),
                         "marock-normal")
        self.assertEqual(last_grub_assignment(cfg, "timeout"), "10")


class IsolinuxDefaultTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = run_script(ISOLINUX_SCRIPT, UPSTREAM_ISOLINUX)

    def test_default_directive_is_marock_normal(self):
        values = re.findall(r"(?mi)^default\s+(\S+)\s*$", self.cfg)
        self.assertTrue(values, "no DEFAULT directive generated")
        self.assertEqual(values[-1], "marock-normal")

    def test_menu_default_on_normal_label_only(self):
        self.assertRegex(isolinux_label_block(self.cfg, "marock-normal"),
                         r"(?m)^\s*menu default\s*$")
        for other in ("live", "marock-secure", "marock-setup"):
            self.assertNotRegex(isolinux_label_block(self.cfg, other),
                                r"(?m)^\s*menu default\s*$")

    def test_timeout_is_10_seconds(self):
        # SYSLINUX timeout unit is deciseconds: 100 == 10 s, overriding
        # menu.cfg's upstream `timeout 40` (4 s) via last-directive-wins.
        values = re.findall(r"(?mi)^timeout\s+(\d+)\s*$", self.cfg)
        self.assertTrue(values, "no TIMEOUT directive generated")
        self.assertEqual(int(values[-1]), 100)

    def test_normal_label_boots_normal_mode(self):
        block = isolinux_label_block(self.cfg, "marock-normal")
        self.assertIn("Marock Linux (Normal Mode", block)
        self.assertIn("marock.mode=normal", block)
        self.assertNotIn("marock.mode=secure", block)

    def test_secure_and_setup_still_choosable(self):
        self.assertIn("marock.mode=secure",
                      isolinux_label_block(self.cfg, "marock-secure"))
        self.assertIn("marock.mode=setup",
                      isolinux_label_block(self.cfg, "marock-setup"))

    def test_upstream_labels_untouched(self):
        self.assertTrue(self.cfg.startswith(UPSTREAM_ISOLINUX.rstrip("\n")))


if __name__ == "__main__":
    unittest.main()
