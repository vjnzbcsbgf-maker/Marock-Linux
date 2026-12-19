#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock apps integration: apps/rootfs embedded in the initrd of BOTH
the installer .img and the remastered ISO, copied into the live rootfs
at boot (init-bottom) in Normal and Secure modes, without ever touching
LUKS in Normal Mode.

Black-box/static tests (no root, no ISO needed):
  * init-bottom hook exists, is POSIX-sh syntax-clean, and never
    calls cryptsetup/mount on encrypted partitions. Failure policy:
    Secure Mode fail-closed (poweroff, never a session without
    armor), Normal Mode fail-soft with a session-persistent
    /etc/marock/ARMOR-DEGRADED marker.
  * init-bottom ORDER preserves every upstream Tails 7.19.1 entry
    (verified against the real initrd) and appends 0060-marock-apps.
  * make-installer-image.sh --dry-run mentions the apps overlay.
  * remaster.sh --dry-run appends the overlay BY DEFAULT.
  * GRUB cmdline hardening (incl. panic=0, never panic=10) is present
    for Secure/Setup in every shipped entry generator, absent from the
    Marock Normal entry (upstream-identical + marock.mode marker), and
    the default entry stays marock-normal with timeout 10.
  * marock.mode is counted first in init-top/init-premount/init-bottom:
    duplicate, unknown, empty or bare token powers off (fail-closed);
    no token at all stays Normal/upstream.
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
HOOK_TOP = (REPO / "build/installer/initramfs-overlay/scripts/init-top"
            / "0050-marock-guard")
HOOK_PREMOUNT = (REPO / "build/installer/initramfs-overlay/scripts"
                / "init-premount/0050-marock")
# Every shipped generator of Secure/Setup boot entries.
SHIPPED_ENTRY_GENERATORS = [
    INSTALLER,
    REPO / "build/installer/initramfs-overlay/usr/bin/marock-wizard",
    REPO / "build/scripts/make-grub-entries.py",
    REPO / "build/scripts/make-isolinux-entries.py",
    REPO / "build/installer/provision-installed-usb.sh",
]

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
    "pti=on", "vsyscall=none", "debugfs=off", "panic=0",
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
        # initramfs-tools ignores init-bottom exit codes, so Secure
        # fail-closed must block in a poweroff loop, not exit nonzero.
        self.assertNotRegex(text, r"exit [1-9]")
        self.assertIn("poweroff -f", text)
        self.assertIn("ARMOR-DEGRADED", text)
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


class TestHookFailClosed(unittest.TestCase):
    """Secure: overlay/armor failure powers off, never boots silently
    without armor. Normal: same failure boots with a session marker."""

    def _hook_list(self, name):
        m = re.search(rf'^{name}="([^"]+)"', HOOK.read_text(), re.M)
        self.assertIsNotNone(m, f"{name} list not found in hook")
        return m.group(1).split()

    def test_critical_lists_exist_in_apps_tree(self):
        # Drift guard: a renamed/removed guard must update the hook.
        units = REPO / "apps/rootfs/lib/systemd/system"
        for unit in self._hook_list("critical_units"):
            self.assertTrue((units / unit).is_file(), unit)
            self.assertIn("WantedBy=multi-user.target",
                          (units / unit).read_text(), unit)
        for rel in self._hook_list("critical_files"):
            self.assertTrue((REPO / "apps/rootfs" / rel).is_file(), rel)

    def _run(self, tmp, mode, build="complete", omit_unit=None,
             block_wants=False, cmdline_text=None):
        src = Path(tmp) / "marock-rootfs"
        dest = Path(tmp) / "rootmnt"
        (dest / "usr/lib").mkdir(parents=True)
        (dest / "usr/bin").mkdir(parents=True)
        (dest / "etc").mkdir(parents=True)
        (dest / "lib").symlink_to("usr/lib")
        (dest / "bin").symlink_to("usr/bin")
        if block_wants:
            # wants path pre-exists as a regular file: mkdir/ln fail.
            wants = dest / "usr/lib/systemd/system"
            wants.mkdir(parents=True)
            (wants / "multi-user.target.wants").write_text("blocked\n")
        if build == "complete":
            unit_dir = src / "usr/lib/systemd/system"
            unit_dir.mkdir(parents=True)
            for unit in self._hook_list("critical_units"):
                if unit == omit_unit:
                    continue
                (unit_dir / unit).write_text(
                    "[Unit]\n[Install]\nWantedBy=multi-user.target\n")
            for rel in self._hook_list("critical_files"):
                path = src / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("policy\n")
            mounts = src / "etc/systemd/system"
            mounts.mkdir(parents=True, exist_ok=True)
            for unit in ("tmp.mount", "var-tmp.mount"):
                (mounts / unit).write_text("[Mount]\n")
        cmdline = Path(tmp) / "cmdline"
        cmdline.write_text(
            cmdline_text if cmdline_text is not None
            else f"quiet marock.mode={mode} splash\n")
        # Stub poweroff/halt/sleep: record the poweroff attempt, then
        # terminate the hook shell the way a real poweroff would end
        # the boot (the hook itself must never return to switch_root).
        stub = Path(tmp) / "stub-bin"
        stub.mkdir()
        for name in ("poweroff", "halt"):
            script = stub / name
            script.write_text(
                '#!/bin/sh\n'
                'echo called >> "$MAROCK_TEST_POWEROFF"\n'
                'kill -TERM "$PPID"\n')
            script.chmod(0o755)
        (stub / "sleep").write_text("#!/bin/sh\nexit 0\n")
        (stub / "sleep").chmod(0o755)
        hook = Path(tmp) / "0060-marock-apps"
        hook.write_text(HOOK.read_text()
                        .replace("src=/marock-rootfs", f"src={src}")
                        .replace("cmdline_file=/proc/cmdline",
                                 f"cmdline_file={cmdline}"))
        poweroff_marker = Path(tmp) / "poweroff-called"
        proc = subprocess.run(
            ["sh", str(hook)], capture_output=True, text=True,
            env={"PATH": f"{stub}:/usr/bin:/bin",
                 "rootmnt": str(dest),
                 "MAROCK_TEST_POWEROFF": str(poweroff_marker)},
            timeout=30)
        return proc, dest, poweroff_marker

    def _assert_fail_closed(self, proc, dest, poweroff_marker):
        self.assertTrue(poweroff_marker.is_file(),
                        f"no poweroff attempted: {proc.stderr}")
        self.assertNotEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ARMOR FAILURE", proc.stderr)
        self.assertIn("FAIL-CLOSED", proc.stderr)
        marker = dest / "etc/marock/ARMOR-DEGRADED"
        self.assertTrue(marker.is_file())
        self.assertIn("mode=secure", marker.read_text())

    def test_secure_complete_tree_boots(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, dest, poweroff = self._run(tmp, "secure")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(poweroff.exists())
            self.assertFalse(
                (dest / "etc/marock/ARMOR-DEGRADED").exists())
            wants = (dest / "usr/lib/systemd/system"
                     / "multi-user.target.wants")
            for unit in self._hook_list("critical_units"):
                self.assertTrue((wants / unit).is_symlink(), unit)

    def test_secure_missing_overlay_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, dest, poweroff = self._run(tmp, "secure",
                                             build="absent")
            self._assert_fail_closed(proc, dest, poweroff)

    def test_secure_missing_critical_unit_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, dest, poweroff = self._run(
                tmp, "secure", omit_unit="marock-firewall.service")
            self._assert_fail_closed(proc, dest, poweroff)
            self.assertIn("marock-firewall.service", proc.stderr)

    def test_secure_enablement_failure_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, dest, poweroff = self._run(tmp, "secure",
                                             block_wants=True)
            self._assert_fail_closed(proc, dest, poweroff)

    def test_normal_missing_overlay_boots_with_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, dest, poweroff = self._run(tmp, "normal",
                                             build="absent")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(poweroff.exists())
            marker = dest / "etc/marock/ARMOR-DEGRADED"
            self.assertTrue(marker.is_file())
            self.assertIn("mode=normal", marker.read_text())
            self.assertIn("ARMOR FAILURE", proc.stderr)

    def test_normal_incomplete_tree_boots_with_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, dest, poweroff = self._run(
                tmp, "normal", omit_unit="marock-firewall.service")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(poweroff.exists())
            self.assertTrue(
                (dest / "etc/marock/ARMOR-DEGRADED").is_file())
            # Rest of the armor still installed/enabled.
            wants = (dest / "usr/lib/systemd/system"
                     / "multi-user.target.wants")
            self.assertTrue(
                (wants / "marock-dns-guard.service").is_symlink())

    def test_normal_complete_tree_no_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, dest, poweroff = self._run(tmp, "normal")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(poweroff.exists())
            self.assertFalse(
                (dest / "etc/marock/ARMOR-DEGRADED").exists())

    def _assert_invalid_mode_fail_closed(self, proc, dest, poweroff):
        self.assertTrue(poweroff.is_file(),
                        f"no poweroff attempted: {proc.stderr}")
        self.assertNotEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("marock.mode", proc.stderr)
        self.assertIn("FAIL-CLOSED", proc.stderr)
        marker = dest / "etc/marock/ARMOR-DEGRADED"
        self.assertTrue(marker.is_file())
        self.assertIn("mode=invalid", marker.read_text())
        # Validation runs before any copy: no armor was installed.
        self.assertFalse(
            (dest / "usr/lib/systemd/system/marock-firewall.service")
            .exists())

    def test_unknown_duplicate_empty_mode_fail_closed(self):
        # A tampered cmdline must never degrade to Normal fail-soft:
        # unknown lookalike, downgrade duplicate, same-value
        # duplicate, empty value and bare token all power off, even
        # with a complete armor tree present.
        cases = [
            "quiet marock.mode=securex splash\n",
            "quiet marock.mode=secure marock.mode=normal splash\n",
            "quiet marock.mode=normal marock.mode=secure splash\n",
            "quiet marock.mode=normal marock.mode=normal splash\n",
            "quiet marock.mode= splash\n",
            "quiet marock.mode splash\n",
        ]
        for cmdline_text in cases:
            with self.subTest(cmdline=cmdline_text.strip()):
                with tempfile.TemporaryDirectory() as tmp:
                    proc, dest, poweroff = self._run(
                        tmp, "unused", cmdline_text=cmdline_text)
                    self._assert_invalid_mode_fail_closed(
                        proc, dest, poweroff)

    def test_no_mode_token_is_normal_upstream(self):
        # No token at all: Normal/upstream fail-soft, marker says
        # mode=normal, boot continues.
        with tempfile.TemporaryDirectory() as tmp:
            proc, dest, poweroff = self._run(
                tmp, "unused", build="absent",
                cmdline_text="quiet splash\n")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(poweroff.exists())
            marker = dest / "etc/marock/ARMOR-DEGRADED"
            self.assertTrue(marker.is_file())
            self.assertIn("mode=normal", marker.read_text())


class TestModeValidationHooks(unittest.TestCase):
    """init-top guard + init-premount dispatcher: marock.mode is
    counted first. Duplicate/unknown/empty/bare token powers off;
    no token or a single normal stays inert (upstream). Single
    setup/secure is not run here: on the host the wizard/unlock
    binaries are absent, so those paths power off by design."""

    INVALID = [
        "quiet marock.mode=securex splash\n",
        "quiet marock.mode=foo splash\n",
        "quiet marock.mode=secure marock.mode=normal splash\n",
        "quiet marock.mode=normal marock.mode=secure splash\n",
        "quiet marock.mode=normal marock.mode=normal splash\n",
        "quiet marock.mode=setup marock.mode=setup splash\n",
        "quiet marock.mode= splash\n",
        "quiet marock.mode splash\n",
    ]
    INERT = [
        "quiet splash\n",                    # no token: upstream
        "quiet marock.mode=normal splash\n",
    ]

    def _run_hook(self, tmp, hook_path, cmdline_text, argv=()):
        cmdline = Path(tmp) / "cmdline"
        cmdline.write_text(cmdline_text)
        stub = Path(tmp) / "stub-bin"
        stub.mkdir(exist_ok=True)
        for name in ("poweroff", "halt"):
            script = stub / name
            script.write_text(
                '#!/bin/sh\n'
                'echo called >> "$MAROCK_TEST_POWEROFF"\n'
                'kill -TERM "$PPID"\n')
            script.chmod(0o755)
        (stub / "sleep").write_text("#!/bin/sh\nexit 0\n")
        (stub / "sleep").chmod(0o755)
        hook = Path(tmp) / hook_path.name
        text = hook_path.read_text()
        self.assertIn("cmdline_file=/proc/cmdline", text, hook_path)
        hook.write_text(text.replace(
            "cmdline_file=/proc/cmdline", f"cmdline_file={cmdline}"))
        poweroff_marker = Path(tmp) / "poweroff-called"
        proc = subprocess.run(
            ["sh", str(hook), *argv], capture_output=True, text=True,
            env={"PATH": f"{stub}:/usr/bin:/bin",
                 "MAROCK_TEST_POWEROFF": str(poweroff_marker)},
            timeout=30)
        return proc, poweroff_marker

    def test_invalid_mode_powers_off(self):
        for hook_path in (HOOK_TOP, HOOK_PREMOUNT):
            for cmdline_text in self.INVALID:
                with self.subTest(hook=hook_path.name,
                                  cmdline=cmdline_text.strip()):
                    with tempfile.TemporaryDirectory() as tmp:
                        proc, poweroff = self._run_hook(
                            tmp, hook_path, cmdline_text)
                        self.assertTrue(
                            poweroff.is_file(),
                            f"no poweroff: rc={proc.returncode} "
                            f"{proc.stdout} {proc.stderr}")
                        self.assertNotEqual(proc.returncode, 0)

    def test_no_token_or_normal_is_inert(self):
        for hook_path in (HOOK_TOP, HOOK_PREMOUNT):
            for cmdline_text in self.INERT:
                with self.subTest(hook=hook_path.name,
                                  cmdline=cmdline_text.strip()):
                    with tempfile.TemporaryDirectory() as tmp:
                        proc, poweroff = self._run_hook(
                            tmp, hook_path, cmdline_text)
                        self.assertEqual(proc.returncode, 0,
                                         proc.stderr)
                        self.assertFalse(poweroff.exists())

    def test_prereqs_never_powers_off(self):
        # initramfs-tools prereq phase must stay side-effect free
        # even on a tampered cmdline.
        for hook_path in (HOOK_TOP, HOOK_PREMOUNT, HOOK):
            with self.subTest(hook=hook_path.name):
                with tempfile.TemporaryDirectory() as tmp:
                    if hook_path is HOOK:
                        proc = run(["sh", str(hook_path), "prereqs"])
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                    else:
                        proc, poweroff = self._run_hook(
                            tmp, hook_path,
                            "marock.mode=secure marock.mode=normal\n",
                            argv=("prereqs",))
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                        self.assertFalse(poweroff.exists())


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

    def test_panic0_in_all_shipped_secure_setup_generators(self):
        # panic=0 (never auto-reboot on kernel panic) in every
        # shipped Secure/Setup entry; panic=10 nowhere shipped.
        for path in SHIPPED_ENTRY_GENERATORS:
            with self.subTest(generator=path.name):
                text = path.read_text()
                self.assertIn("panic=0", text, path)
                self.assertNotIn("panic=10", text, path)
        # Wizard + provision write the Secure kernel line literally:
        # panic=0 must be a token on that line, and provision's
        # Normal line must stay upstream (no panic= token added).
        wizard, provision = (SHIPPED_ENTRY_GENERATORS[1],
                             SHIPPED_ENTRY_GENERATORS[4])
        for path in (wizard, provision):
            secure = [ln for ln in path.read_text().splitlines()
                      if ln.strip().startswith("linux ")
                      and "marock.mode=secure" in ln]
            self.assertTrue(secure, path)
            for line in secure:
                self.assertIn("panic=0", line.split(), path)
        normal = [ln for ln in provision.read_text().splitlines()
                  if ln.strip().startswith("linux ")
                  and "marock.mode=normal" in ln]
        self.assertTrue(normal)
        for line in normal:
            self.assertNotIn("panic=0", line.split())
        # GRUB/isolinux ISO entries: panic=0 rides HARDENING_PARAMS,
        # which only the Secure/Setup entries append.
        for path in SHIPPED_ENTRY_GENERATORS[2:4]:
            text = path.read_text()
            m = re.search(r'HARDENING_PARAMS = \(([^)]+)\)', text)
            self.assertIsNotNone(m, path)
            self.assertIn("panic=0", m.group(1), path)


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
            # Sentinels: make-overlay-cpio refuses a partial apps
            # overlay (CI26/27 session where every tool failed), so
            # the fixture must ship the complete sentinel set.
            for rel, mode in (
                ("marock-rootfs/etc/marock/.keep", 0o644),
                ("marock-rootfs/etc/apparmor.d/"
                 "usr.local.sbin.marock-agentd", 0o644),
                ("marock-rootfs/etc/dconf/db/local.d/00-marock", 0o644),
                ("marock-rootfs/usr/lib/systemd/system/"
                 "marock-agentd.service", 0o644),
                ("marock-rootfs/usr/lib/systemd/system/"
                 "marock-firewall.service", 0o644),
                ("marock-rootfs/usr/lib/systemd/system/"
                 "marock-antichupon.service", 0o644),
                ("marock-rootfs/usr/local/sbin/marock-agentd", 0o755),
                ("marock-rootfs/usr/local/lib/marock/identities.py",
                 0o644),
                ("marock-rootfs/usr/local/bin/marock-identities", 0o755),
                ("marock-rootfs/usr/share/applications/"
                 "marock-identities.desktop", 0o644),
            ):
                f = src / rel
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text("sentinel\n")
                f.chmod(mode)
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
