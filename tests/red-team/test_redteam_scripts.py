# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Regression tests for the red-team harness/scripts themselves.

The harness must never report a case as passed when it did not run
(RT-13 used to count netlink/unshare-denied as a pass), the guest
probe must not call Tor-redirected success a bypass, and the QEMU
script must not call an early QEMU exit a clean boot.
"""
import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def run_script(name, *args):
    return subprocess.run(["bash", str(HERE / name), *args],
                          capture_output=True, text=True, timeout=60)


class TestSkipSemantics(unittest.TestCase):
    def load_redteam(self):
        spec = importlib.util.spec_from_file_location(
            "redteam", HERE / "redteam.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.RESULTS.clear()
        return mod

    def test_skip_is_not_a_pass(self):
        mod = self.load_redteam()
        mod.record_skip("RT-XX example", "tool missing")
        self.assertEqual(mod.RESULTS, [("RT-XX example", None)])
        self.assertEqual(
            sum(1 for _, ok in mod.RESULTS if ok is True), 0)

    def test_missing_tools_helper(self):
        mod = self.load_redteam()
        self.assertEqual(mod.missing_tools("definitely-not-a-tool-xyz"),
                         ["definitely-not-a-tool-xyz"])


class TestGuestProbe(unittest.TestCase):
    def test_dry_run_exit_2_and_mentions_inconclusive(self):
        proc = run_script("net_bypass_guest.sh")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("inconclusive", proc.stdout.lower())
        self.assertIn("65534", proc.stdout)

    def test_unknown_arg_exit_2(self):
        proc = run_script("net_bypass_guest.sh", "--bogus")
        self.assertEqual(proc.returncode, 2)


class TestQemuScript(unittest.TestCase):
    def test_dry_run_with_iso_does_not_boot(self):
        proc = run_script("qemu_boot_recovery.sh", "--dry-run",
                          "--iso", "/tmp/whatever.iso")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("DRY-RUN", proc.stdout)

    def test_bad_timeout_rejected_even_in_dry_run(self):
        for args in (("--dry-run", "--timeout", "abc"),
                     ("--dry-run", "--timeout", "0"),
                     ("--iso", "/tmp/x.iso", "--timeout", "-5")):
            proc = run_script("qemu_boot_recovery.sh", *args)
            self.assertEqual(proc.returncode, 2, args)

    def test_invalid_expect_regex_rejected(self):
        proc = run_script("qemu_boot_recovery.sh", "--dry-run",
                          "--expect", "[")
        self.assertEqual(proc.returncode, 2)

    def test_early_qemu_exit_is_not_a_pass(self):
        # Structural: no-expect success requires rc 124 (still
        # running at timeout); any other rc is a failed boot.
        text = (HERE / "qemu_boot_recovery.sh").read_text()
        self.assertIn('"$rc" -eq 124', text)
        self.assertIn("exited early", text)
        # Comma-escaped drive path (option injection via ISO name).
        self.assertIn("iso_escaped", text)


if __name__ == "__main__":
    unittest.main()
