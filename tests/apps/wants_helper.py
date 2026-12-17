# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Shared assertion: a Marock systemd unit is enabled at boot.

Enablement does NOT rely on wants symlinks shipped in the repo:
snapshot uploads to GitHub cannot carry symlinks, so a fresh CI
checkout has no ``multi-user.target.wants`` links at all (this broke
CI run 14). Instead the init-bottom hook creates the links in the
live rootfs for every unit declaring ``WantedBy=multi-user.target``.
This helper therefore checks the unit declaration + the hook, and
only validates the symlink itself when one happens to be present
(e.g. a developer tree).
"""
import os

HOOK = os.path.join(
    "build", "installer", "initramfs-overlay", "scripts",
    "init-bottom", "0060-marock-apps")
UNITS = os.path.join("apps", "rootfs", "lib", "systemd", "system")


def assert_unit_enabled(testcase, repo_root, unit_name):
    unit = os.path.join(repo_root, UNITS, unit_name)
    testcase.assertTrue(os.path.isfile(unit), unit)
    with open(unit, encoding="utf-8") as fh:
        text = fh.read()
    testcase.assertIn("WantedBy=multi-user.target", text,
                      f"{unit_name} must declare WantedBy so the "
                      "init-bottom hook enables it")
    hook = os.path.join(repo_root, HOOK)
    with open(hook, encoding="utf-8") as fh:
        hook_text = fh.read()
    testcase.assertIn("multi-user.target.wants", hook_text)
    testcase.assertIn("WantedBy=multi-user.target", hook_text,
                      "hook must enable only WantedBy=multi-user units")
    testcase.assertIn("ln -sf", hook_text)
    link = os.path.join(repo_root, UNITS,
                        "multi-user.target.wants", unit_name)
    if os.path.islink(link):
        testcase.assertEqual(os.readlink(link), f"../{unit_name}")
        testcase.assertTrue(os.path.exists(link), link)
