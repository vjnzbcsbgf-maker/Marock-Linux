#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Version unification contract: one current Marock version everywhere.

`MAROCK_VERSION` in build/config.env is the single source of truth.
The installer must default to it (never hardcode its own version),
and the daemon/update defaults, README status, CHANGELOG head and
os-release example must agree with it. Historical changelog entries
(0.1.0-prototype, 0.2.0-experimental) stay untouched.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def config_version():
    text = (ROOT / "build/config.env").read_text()
    m = re.search(r'^MAROCK_VERSION="([^"]+)"', text, re.M)
    assert m, "MAROCK_VERSION missing from build/config.env"
    return m.group(1)


class TestVersionUnification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.version = config_version()

    def test_current_version_is_030_experimental(self):
        self.assertEqual(self.version, "0.3.0-experimental")

    def test_installer_defaults_to_config_version(self):
        src = (ROOT / "build/scripts/make-installer-image.sh").read_text()
        self.assertIn('VERSION="${MAROCK_VERSION}"', src)
        # No hardcoded Marock version anywhere in the installer script.
        self.assertIsNone(
            re.search(r'VERSION="\d+\.\d+\.\d+', src),
            "installer must not hardcode a version")
        self.assertNotIn("0.2.0-experimental", src)

    def test_daemon_and_updates_agree(self):
        agentd = (ROOT / "apps/rootfs/usr/local/sbin/marock-agentd").read_text()
        self.assertIn('VERSION = "%s"' % self.version, agentd)
        updates = (ROOT / "apps/rootfs/usr/local/lib/marock/updates.py").read_text()
        self.assertIn('CURRENT_VERSION = "%s"' % self.version, updates)

    def test_readme_and_changelog_head_agree(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn("Status: %s" % self.version, readme)
        self.assertIn("marock-linux-%s-installer-amd64.img" % self.version,
                      readme)
        changelog = (ROOT / "CHANGELOG.md").read_text()
        heads = re.findall(r"^## \[([^\]]+)\]", changelog, re.M)
        self.assertTrue(heads)
        # An [Unreleased] section may sit above the current version;
        # the first versioned head must be the current version.
        versioned = [h for h in heads if h != "Unreleased"]
        self.assertTrue(versioned)
        self.assertEqual(versioned[0], self.version)

    def test_osrel_example_agrees(self):
        osrel = (ROOT / "boot/uefi/osrel.example").read_text()
        self.assertIn("VERSION_ID=%s" % self.version, osrel)

    def test_installer_dry_run_names_current_image(self):
        import subprocess
        r = subprocess.run(
            ["bash", str(ROOT / "build/scripts/make-installer-image.sh"),
             "--dry-run"],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("marock-linux-%s-installer-amd64.img" % self.version,
                      r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
