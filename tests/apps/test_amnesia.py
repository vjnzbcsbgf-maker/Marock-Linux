#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Static tests for Marock memory/amnesia policy (agent 42/80).

Gates the claims in docs/product/amnesia.md: swap/zram off, no
hibernate/suspend, no core dumps, volatile journal, tmpfs /tmp +
/var/tmp, shutdown RAM wipe unit ordering, and no conflicting sysctl
values between the amnesia and hardening files. Stdlib only, no root.

Run: python3 -m unittest tests.apps.test_amnesia -v
"""
import importlib.util
import os
import unittest
from importlib.machinery import SourceFileLoader

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ROOTFS = os.path.join(REPO, "apps", "rootfs")
SCRIPT = os.path.join(ROOTFS, "usr", "local", "sbin", "marock-amnesia")
UNIT = os.path.join(ROOTFS, "lib", "systemd", "system",
                    "marock-amnesia.service")
INIT_BOTTOM = os.path.join(
    REPO, "build", "installer", "initramfs-overlay", "scripts",
    "init-bottom", "0060-marock-apps")
DOC = os.path.join(REPO, "docs", "product", "amnesia.md")

_spec = importlib.util.spec_from_loader(
    "marock_amnesia", SourceFileLoader("marock_amnesia", SCRIPT))
amnesia = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(amnesia)


def read(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def rootfs(*parts):
    return os.path.join(ROOTFS, *parts)


def parse_sysctl(path):
    values = {}
    for line in read(path).splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    return values


class ScriptHelperTests(unittest.TestCase):
    def test_parse_meminfo(self):
        text = "MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\n"
        self.assertEqual(amnesia.parse_meminfo(text), 8192000 * 1024)
        self.assertIsNone(amnesia.parse_meminfo("MemTotal: 1 kB\n"))
        self.assertIsNone(amnesia.parse_meminfo(""))

    def test_parse_swaps(self):
        header = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
        self.assertEqual(amnesia.parse_swaps_active(header), [])
        active = header + "/dev/sda2 partition 8388604 0 -2\n"
        self.assertEqual(amnesia.parse_swaps_active(active), ["/dev/sda2"])

    def test_wipe_target_math(self):
        gib = 1024 ** 3
        self.assertEqual(amnesia.wipe_target_bytes(8 * gib),
                         8 * gib - 512 * 1024 ** 2)
        self.assertEqual(amnesia.wipe_target_bytes(256 * 1024 ** 2), 0)
        self.assertEqual(amnesia.wipe_target_bytes(None), 0)
        self.assertEqual(amnesia.wipe_target_bytes(0), 0)
        self.assertLessEqual(amnesia.wipe_target_bytes(1024 * gib),
                             amnesia.WIPE_MAX_BYTES)

    def test_mask_list_covers_surfaces(self):
        for unit in ("swap.target", "hibernate.target", "suspend.target",
                     "hybrid-sleep.target", "suspend-then-hibernate.target",
                     "systemd-coredump.socket"):
            self.assertIn(unit, amnesia.MASK_UNITS)

    def test_script_no_shell_and_holds_mappings(self):
        src = read(SCRIPT)
        self.assertNotIn("shell=True", src)
        self.assertNotIn("os.system", src)
        # Regression: releasing each chunk early would reuse the same
        # zeroed pages; mappings must be held until the fill ends.
        self.assertIn("held.append(buf)", src)
        self.assertIn("drop_caches", src)
        self.assertIn("swapoff", src)


class ConfigTests(unittest.TestCase):
    def test_sysctl_amnesia_values(self):
        values = parse_sysctl(rootfs("etc", "sysctl.d",
                                     "99-marock-amnesia.conf"))
        self.assertEqual(values["vm.swappiness"], "0")
        self.assertEqual(values["kernel.core_pattern"], "|/bin/false")
        self.assertEqual(values["fs.suid_dumpable"], "0")
        self.assertEqual(values["vm.oom_dump_tasks"], "0")

    def test_sysctl_no_conflict_with_hardening(self):
        amn = parse_sysctl(rootfs("etc", "sysctl.d",
                                  "99-marock-amnesia.conf"))
        hard = parse_sysctl(rootfs("etc", "sysctl.d",
                                   "99-marock-hardening.conf"))
        for key in set(amn) & set(hard):
            self.assertEqual(amn[key], hard[key],
                             f"conflicting sysctl {key}")

    def test_zram_blocked_three_ways(self):
        modprobe = read(rootfs("etc", "modprobe.d", "marock-amnesia.conf"))
        self.assertIn("blacklist zram", modprobe)
        self.assertIn("install zram /bin/false", modprobe)
        gen = read(rootfs("etc", "systemd", "zram-generator.conf"))
        gen_active = "\n".join(
            l for l in gen.splitlines() if not l.strip().startswith("#"))
        self.assertNotIn("[zram", gen_active)
        self.assertIn("systemd-zram-setup@.service", amnesia.MASK_UNITS)

    def test_core_dumps_blocked_everywhere(self):
        for conf in ("system.conf.d", "user.conf.d"):
            text = read(rootfs("etc", "systemd", conf,
                               "99-marock-amnesia.conf"))
            self.assertIn("DefaultLimitCORE=0", text, conf)
        coredump = read(rootfs("etc", "systemd", "coredump.conf.d",
                               "99-marock-amnesia.conf"))
        self.assertIn("Storage=none", coredump)
        self.assertIn("ProcessSizeMax=0", coredump)
        limits = read(rootfs("etc", "security", "limits.d",
                             "99-marock-amnesia.conf"))
        self.assertIn("* hard core 0", limits)
        self.assertIn("root hard core 0", limits)

    def test_journal_volatile_capped(self):
        text = read(rootfs("etc", "systemd", "journald.conf.d",
                           "99-marock-amnesia.conf"))
        self.assertIn("Storage=volatile", text)
        self.assertIn("RuntimeMaxUse=", text)
        self.assertIn("ForwardToSyslog=no", text)

    def test_logind_lid_locks_never_suspends(self):
        text = read(rootfs("etc", "systemd", "logind.conf.d",
                           "99-marock-amnesia.conf"))
        self.assertIn("HandleLidSwitch=lock", text)
        self.assertIn("HandleSuspendKey=ignore", text)
        self.assertIn("HandleHibernateKey=ignore", text)
        self.assertNotIn("HandleLidSwitch=suspend", text)
        self.assertNotIn("HandleLidSwitch=hibernate", text)

    def test_tmp_mounts_tmpfs_hardened(self):
        for name, where in (("tmp.mount", "/tmp"),
                            ("var-tmp.mount", "/var/tmp")):
            text = read(rootfs("etc", "systemd", "system", name))
            self.assertIn("What=tmpfs", text, name)
            self.assertIn(f"Where={where}", text, name)
            self.assertIn("Type=tmpfs", text, name)
            for opt in ("nosuid", "nodev", "noexec", "mode=1777", "size="):
                self.assertIn(opt, text, (name, opt))
            self.assertIn("WantedBy=local-fs.target", text, name)

    def test_init_bottom_enables_mounts(self):
        # Snapshot uploads cannot carry symlinks; init-bottom must
        # create the local-fs.target.wants links or the mounts are
        # dead config.
        text = read(INIT_BOTTOM)
        self.assertIn("local-fs.target.wants", text)
        self.assertIn("tmp.mount", text)
        self.assertIn("var-tmp.mount", text)


class UnitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.unit = read(UNIT)

    def test_apply_and_wipe_wired(self):
        self.assertIn("ExecStart=/usr/local/sbin/marock-amnesia apply",
                      self.unit)
        self.assertIn("ExecStop=/usr/local/sbin/marock-amnesia wipe",
                      self.unit)
        self.assertIn("Type=oneshot", self.unit)
        self.assertIn("RemainAfterExit=yes", self.unit)
        self.assertIn("WantedBy=multi-user.target", self.unit)

    def test_shutdown_ordering(self):
        for target in ("shutdown.target", "reboot.target", "halt.target"):
            self.assertIn(target, self.unit)
        self.assertIn("DefaultDependencies=no", self.unit)
        self.assertIn("TimeoutStopSec=", self.unit)

    def test_hardening_baseline(self):
        for key in ("ProtectHome=yes", "PrivateTmp=yes",
                    "LockPersonality=yes", "MemoryDenyWriteExecute=yes",
                    "ProtectSystem=strict",
                    "CapabilityBoundingSet=CAP_SYS_ADMIN"):
            self.assertIn(key, self.unit, key)
        # Deliberate, documented exception for drop_caches/sys-power.
        self.assertIn("ProtectKernelTunables=no", self.unit)


class DocTests(unittest.TestCase):
    def test_doc_exists_with_honest_limits(self):
        text = read(DOC).lower()
        for phrase in ("cold-boot", "init_on_free", "swapoff",
                       "hibernación", "suspensión", "core dump",
                       "no es una prueba", "lenovo"):
            self.assertIn(phrase, text, phrase)


if __name__ == "__main__":
    unittest.main()
