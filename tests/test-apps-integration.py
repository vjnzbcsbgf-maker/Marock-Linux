#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock apps integration: apps/rootfs embedded in the initrd of BOTH
the installer .img and the remastered ISO, copied into the live rootfs
at boot (init-bottom) in Normal and Secure modes, without ever touching
LUKS in Normal Mode.

Black-box/static tests (no root, no ISO needed):
  * init-bottom hook exists, is POSIX-sh syntax-clean, fail-soft, and
    never calls cryptsetup/mount on encrypted partitions.
  * init-bottom ORDER preserves every upstream Tails 7.19.1 entry
    (verified against the real initrd) and appends 0060-marock-apps.
  * make-installer-image.sh --dry-run mentions the apps overlay.
  * remaster.sh --dry-run appends the overlay BY DEFAULT.
  * GRUB cmdline hardening is present for Secure/Setup, absent from the
    Marock Normal entry (upstream-identical + marock.mode marker), and
    the default entry stays marock-normal with timeout 10.
  * make-overlay-cpio.py preserves symlinks/modes deterministically.

Run: python3 tests/test-apps-integration.py -v
"""

import gzip
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HOOK = (REPO / "build/installer/initramfs-overlay/scripts/init-bottom"
        / "0060-marock-apps")
ORDER = HOOK.parent / "ORDER"
INSTALLER = REPO / "build/scripts/make-installer-image.sh"
REMASTER = REPO / "build/scripts/remaster.sh"
OVERLAY_CPIO = REPO / "build/scripts/make-overlay-cpio.py"

# Upstream Tails 7.19.1 scripts/init-bottom/ORDER, read from the real
# initrd.img of the pinned ISO. Our ORDER replaces it in the appended
# cpio, so dropping any of these would break upstream boot.
UPSTREAM_INIT_BOTTOM = [
    "copy_repartitioning_error_flag_file",
    "early_patch",
    "udev",
    "plymouth",
]

HARDENING_TOKENS = [
    "lockdown=integrity", "iommu=force", "init_on_free=1", "slab_nomerge",
    "pti=on", "vsyscall=none", "debugfs=off",
]


def run(argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True,
                          cwd=REPO, timeout=60, **kw)


class TestInitBottomHook(unittest.TestCase):
    def test_hook_exists_and_syntax_clean(self):
        self.assertTrue(HOOK.is_file(), f"missing {HOOK}")
        proc = run(["sh", "-n", str(HOOK)])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(HOOK.read_text().startswith("#!/bin/sh"))

    def test_hook_never_touches_luks(self):
        text = HOOK.read_text()
        for forbidden in ("cryptsetup", "cryptomount", "luksOpen",
                          "dmsetup"):
            self.assertNotIn(forbidden, text,
                             f"hook must never touch LUKS ({forbidden})")
        # No mount command (tmp.mount unit names for amnesia tmpfs are
        # symlink enablement only, not mounting anything here).
        self.assertNotRegex(text, r"(?m)^\s*mount\s")

    def test_hook_fail_soft_and_rootmnt(self):
        text = HOOK.read_text()
        self.assertIn("rootmnt=${rootmnt:-/root}", text)
        self.assertIn("/marock-rootfs", text)
        self.assertIn("dconf update", text)
        # Every exit path is success: a broken apps tree must not stop boot.
        self.assertNotRegex(text, r"exit [1-9]")
        self.assertIn("prereqs", text)

    def test_order_preserves_upstream_and_appends_marock(self):
        lines = [ln.strip() for ln in ORDER.read_text().splitlines()
                 if ln.strip()]
        scripts = []
        for i, line in enumerate(lines):
            m = re.match(r'^/scripts/init-bottom/(\S+) "\$@"$', line)
            if m:
                scripts.append(m.group(1))
                # initramfs-tools ORDER format: param.conf re-sourced
                # after every script.
                self.assertEqual(
                    lines[i + 1],
                    '[ -e /conf/param.conf ] && . /conf/param.conf')
        self.assertEqual(scripts[:len(UPSTREAM_INIT_BOTTOM)],
                         UPSTREAM_INIT_BOTTOM)
        self.assertEqual(scripts[-1], "0060-marock-apps")


class TestHookMergeCopy(unittest.TestCase):
    """Boot-speed merge copy: one cp -a per top-level entry, usrmerge
    safe, functionally verified against a simulated live rootfs."""

    def test_no_per_file_recursion_or_tar(self):
        text = HOOK.read_text()
        self.assertNotIn("copy_tree", text)
        # tar extraction would replace lib -> usr/lib with a real dir.
        self.assertNotRegex(text, r"(?m)^\s*tar\s")
        self.assertIn('cp -a "${entry}" "${rootmnt}/"', text)
        self.assertIn('cp -a "${entry}/." "${rootmnt}/${name}/"', text)

    def test_staging_normalizes_usrmerge(self):
        for script in (INSTALLER, REMASTER):
            text = script.read_text()
            self.assertIn("for merged in lib bin sbin", text, script.name)
            self.assertIn("marock-rootfs/usr/${merged}", text, script.name)

    def _run_hook(self, tmp, normalized):
        src = Path(tmp) / "marock-rootfs"
        dest = Path(tmp) / "rootmnt"
        unit_dir = (src / "usr/lib/systemd/system" if normalized
                    else src / "lib/systemd/system")
        unit_dir.mkdir(parents=True)
        (unit_dir / "marock-agentd.service").write_text(
            "[Unit]\n[Install]\nWantedBy=multi-user.target\n")
        # Timer-driven oneshot without WantedBy: hook must NOT
        # boot-enable it (marock-tor-rotate.service shape).
        (unit_dir / "marock-tor-rotate.service").write_text("[Unit]\n")
        (src / "etc").mkdir(parents=True)
        (src / "etc/marock.conf").write_text("marock\n")
        (src / "usr/local/bin").mkdir(parents=True)
        tool = src / "usr/local/bin/marock-control"
        tool.write_text("#!/bin/sh\n")
        tool.chmod(0o755)
        # Simulated live rootfs: usrmerge symlinks + stock files.
        (dest / "usr/lib").mkdir(parents=True)
        (dest / "usr/bin").mkdir(parents=True)
        (dest / "etc").mkdir(parents=True)
        (dest / "lib").symlink_to("usr/lib")
        (dest / "bin").symlink_to("usr/bin")
        (dest / "etc/hostname").write_text("stock\n")
        (dest / "etc/marock.conf").write_text("stock\n")
        hook = Path(tmp) / "0060-marock-apps"
        hook.write_text(HOOK.read_text().replace(
            "src=/marock-rootfs", f"src={src}"))
        proc = subprocess.run(
            ["sh", str(hook)], capture_output=True, text=True,
            env={"PATH": "/usr/bin:/bin", "rootmnt": str(dest)},
            timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # usrmerge symlink intact, unit landed through it either way.
        self.assertTrue((dest / "lib").is_symlink())
        self.assertEqual((dest / "lib").readlink(), Path("usr/lib"))
        self.assertTrue(
            (dest / "usr/lib/systemd/system/marock-agentd.service")
            .is_file())
        wants = (dest / "usr/lib/systemd/system"
                 / "multi-user.target.wants/marock-agentd.service")
        self.assertTrue(wants.is_symlink())
        self.assertEqual(wants.readlink(),
                         Path("../marock-agentd.service"))
        self.assertFalse(
            (wants.parent / "marock-tor-rotate.service").is_symlink())
        self.assertEqual((dest / "etc/marock.conf").read_text(), "marock\n")
        self.assertEqual((dest / "etc/hostname").read_text(), "stock\n")
        self.assertTrue(
            (dest / "usr/local/bin/marock-control").stat().st_mode & 0o111)

    def test_hook_normalized_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._run_hook(tmp, normalized=True)

    def test_hook_unnormalized_tree_merges_through_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._run_hook(tmp, normalized=False)

    def test_hook_missing_src_fail_soft(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "rootmnt"
            dest.mkdir()
            hook = Path(tmp) / "0060-marock-apps"
            hook.write_text(HOOK.read_text().replace(
                "src=/marock-rootfs", f"src={tmp}/absent"))
            proc = subprocess.run(
                ["sh", str(hook)], capture_output=True, text=True,
                env={"PATH": "/usr/bin:/bin", "rootmnt": str(dest)},
                timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)


class TestDryRuns(unittest.TestCase):
    def test_installer_dry_run_mentions_apps_overlay(self):
        proc = run(["bash", str(INSTALLER), "--dry-run"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("apps rootfs overlay", proc.stdout)
        self.assertIn("/marock-rootfs", proc.stdout)
        self.assertIn("default=marock-normal timeout=10", proc.stdout)

    def test_remaster_dry_run_overlay_by_default(self):
        # No --append-initramfs-overlay flag: overlay must be default.
        proc = run(["bash", str(REMASTER), "--dry-run"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("initramfs overlay by default", proc.stdout)
        self.assertIn("0060-marock-apps", proc.stdout)


class TestGrubHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = INSTALLER.read_text()

    def _menuentry(self, entry_id):
        m = re.search(
            rf'menuentry "[^"]*" --id {entry_id} [^{{]*\{{(.*?)\n\}}',
            self.text, re.S)
        self.assertIsNotNone(m, f"menuentry {entry_id} not found")
        return m.group(1)

    def test_hardening_defined(self):
        m = re.search(r'HARDENING_PARAMS="([^"]+)"', self.text)
        self.assertIsNotNone(m)
        for token in HARDENING_TOKENS:
            self.assertIn(token, m.group(1))

    def test_normal_entry_upstream_only(self):
        body = self._menuentry("marock-normal")
        self.assertIn("marock.mode=normal", body)
        self.assertNotIn("HARDENING_PARAMS", body)
        for token in HARDENING_TOKENS:
            self.assertNotIn(token, body)

    def test_setup_entry_hardened(self):
        body = self._menuentry("marock-setup")
        self.assertIn("${HARDENING_PARAMS}", body)
        self.assertIn("marock.mode=setup", body)

    def test_secure_entry_exports_hardening(self):
        body = self._menuentry("marock-secure")
        self.assertIn('set marock_hardening="${HARDENING_PARAMS}"', body)
        self.assertIn("cryptomount", body)

    def test_default_normal_timeout_10(self):
        self.assertIn('set default="marock-normal"', self.text)
        self.assertIn("set timeout=10", self.text)


class TestOverlayCpio(unittest.TestCase):
    def test_symlinks_modes_determinism(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "overlay"
            (src / "scripts/init-bottom").mkdir(parents=True)
            (src / "marock-rootfs/usr/local/bin").mkdir(parents=True)
            wants = (src / "marock-rootfs/lib/systemd/system"
                     / "multi-user.target.wants")
            wants.mkdir(parents=True)
            hook = src / "scripts/init-bottom/0060-marock-apps"
            hook.write_text("#!/bin/sh\nexit 0\n")
            hook.chmod(0o755)
            (src / "scripts/init-bottom/ORDER").write_text(
                '/scripts/init-bottom/0060-marock-apps "$@"\n')
            tool = src / "marock-rootfs/usr/local/bin/marock-control"
            tool.write_text("#!/bin/sh\n")
            tool.chmod(0o755)
            (wants / "marock-agentd.service").symlink_to(
                "../marock-agentd.service")
            outs = []
            for i in range(2):
                out = Path(tmp) / f"overlay{i}.cpio.gz"
                proc = run([sys.executable, str(OVERLAY_CPIO), str(src),
                            str(out), "--prefix", "",
                            "--epoch", "1797465600"])
                self.assertEqual(proc.returncode, 0, proc.stderr)
                outs.append(out.read_bytes())
            self.assertEqual(outs[0], outs[1], "cpio not deterministic")
            raw = gzip.decompress(outs[0])
            self.assertIn(b"scripts/init-bottom/0060-marock-apps", raw)
            self.assertIn(b"marock-rootfs/usr/local/bin/marock-control",
                          raw)
            # Symlink stored as symlink with its target as data.
            self.assertIn(b"multi-user.target.wants/marock-agentd.service",
                          raw)
            self.assertIn(b"../marock-agentd.service", raw)
            # A hook that lost its exec bit (snapshot upload) must fail
            # the build, not boot silently without Marock apps.
            hook.chmod(0o644)
            proc = run([sys.executable, str(OVERLAY_CPIO), str(src),
                        str(Path(tmp) / "bad.cpio.gz"), "--prefix", "",
                        "--epoch", "1797465600"])
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("expected 0o100755", proc.stderr)


if __name__ == "__main__":
    unittest.main()
