#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests for marock persistence backend. No real devices: fake runner."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), "..", "..",
    "apps", "rootfs", "usr", "local", "lib", "marock"))
import persistence as P  # noqa: E402

PASS = "correct horse battery staple"
NEWPASS = "another strong passphrase!!"


def lsblk_json(devices):
    return json.dumps({"blockdevices": devices})


def disk_with(parts):
    return [{"name": "sdb", "path": "/dev/sdb", "pkname": None,
             "type": "disk", "size": 64 * 1024 ** 3, "fstype": None,
             "label": None, "partlabel": None, "mountpoint": None,
             "children": parts}]


def part(name, partlabel=None, label=None, fstype=None, size=2 * 1024 ** 3):
    return {"name": name, "path": "/dev/" + name, "pkname": "sdb",
            "type": "part", "size": size, "fstype": fstype,
            "label": label, "partlabel": partlabel, "mountpoint": None}


ESP = part("sdb1", partlabel="MAROCK-ESP", label="MAROCKESP",
           fstype="vfat", size=256 * 1024 ** 2)
LIVE = part("sdb2", partlabel="MAROCK-LIVE", label="MAROCKLIVE",
            fstype="vfat")
PERSIST = part("sdb5", partlabel="MAROCK-PERSIST",
               label="marock-persistence", fstype="crypto_LUKS")
LEGACY = part("sdc1", label="TailsData", fstype="crypto_LUKS")


class FakeRunner:
    """Scripted runner: handler(argv, input) -> (rc, out, err)."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []          # (argv, input_bytes)

    def __call__(self, argv, input_bytes=None):
        self.calls.append((list(argv), input_bytes))
        return self.handler(argv, input_bytes)

    def argv_list(self):
        return [c[0] for c in self.calls]

    def assert_no_secret_in_argv(self, testcase, *secrets):
        for argv, _ in self.calls:
            for arg in argv:
                for secret in secrets:
                    testcase.assertNotIn(secret, arg)


def blkid_ok(argv):
    """blkid label queries for the persistence device."""
    if argv[0] == "blkid" and "export" in argv:
        return 0, ("DEVNAME=%s\nTYPE=crypto_LUKS\n"
                   "LABEL=marock-persistence\n"
                   "PARTLABEL=MAROCK-PERSIST\n"
                   "PARTUUID=11111111-2222-3333-4444-555555555555\n"
                   % argv[-1]), ""
    if argv[0] == "blkid" and "PARTLABEL" in argv:
        return 0, "MAROCK-PERSIST\n", ""
    if argv[0] == "blkid" and "LABEL" in argv:
        return 0, "marock-persistence\n", ""
    return None


class TempEnv(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.mountpoint = os.path.join(self.tmp.name, "mnt")
        self.home = os.path.join(self.tmp.name, "home")
        os.makedirs(self.home)
        self.mapper = os.path.join(self.tmp.name, "mapper")
        self.mounts = os.path.join(self.tmp.name, "mounts")
        open(self.mounts, "w").close()
        self.mountinfo = os.path.join(self.tmp.name, "mountinfo")
        open(self.mountinfo, "w").close()
        self.backup = os.path.join(self.tmp.name, "etc-marock")

    def write_mounts(self, lines):
        with open(self.mounts, "w") as fh:
            fh.write("".join(lines))

    def write_mountinfo(self, entries):
        """entries: (root, mountpoint, source) in REAL mountinfo
        format: id parent major:minor root mountpoint options
        [optional] - fstype source super-options. A bind mount's
        source is the underlying device, root is the bound path."""
        with open(self.mountinfo, "w") as fh:
            for i, (root, mp, src) in enumerate(entries):
                fh.write(
                    "%d 1 254:0 %s %s rw,nosuid,nodev,relatime "
                    "shared:%d - ext4 %s rw,seclabel\n"
                    % (40 + i, root, mp, 20 + i, src))


class TestStatus(TempEnv):
    def test_status_with_persist_and_legacy(self):
        runner = FakeRunner(lambda a, i: (
            0, lsblk_json(disk_with([ESP, LIVE, PERSIST]) + [LEGACY]), ""))
        st = P.status(runner=runner, mapper=self.mapper,
                      mountpoint=self.mountpoint, mounts_path=self.mounts)
        self.assertTrue(st["exists"])
        self.assertEqual(st["device"], "/dev/sdb5")
        self.assertTrue(st["is_luks"])
        self.assertFalse(st["unlocked"])
        self.assertFalse(st["mounted"])
        self.assertTrue(st["legacy_detected"])

    def test_status_none(self):
        runner = FakeRunner(lambda a, i: (
            0, lsblk_json(disk_with([ESP, LIVE])), ""))
        st = P.status(runner=runner, mapper=self.mapper,
                      mountpoint=self.mountpoint, mounts_path=self.mounts)
        self.assertFalse(st["exists"])
        self.assertFalse(st["legacy_detected"])


class TestCreate(TempEnv):
    def make_runner(self, free_sectors=40 * 1024 ** 3 // 512,
                    persist_after=True):
        state = {"appended": False}

        def handler(argv, inp):
            if argv[0] == "lsblk":
                parts = [ESP, LIVE]
                if state["appended"] and persist_after:
                    parts.append(PERSIST)
                return 0, lsblk_json(disk_with(parts)), ""
            if argv[:3] == ["sfdisk", "-J", "-F"]:
                return 0, json.dumps({"freespace": [
                    {"start": 6000000, "size": free_sectors}]}), ""
            if argv[:2] == ["sfdisk", "-J"]:
                return 0, json.dumps({"partitiontable": {
                    "sectorsize": 512}}), ""
            if argv[:2] == ["sfdisk", "--dump"]:
                return 0, "label: gpt\n", ""
            if argv[:2] == ["sfdisk", "--append"]:
                state["appended"] = True
                return 0, "", ""
            hit = blkid_ok(argv)
            if hit:
                return hit
            return 0, "", ""
        return FakeRunner(handler)

    def create(self, runner, passphrase=PASS, size=2):
        return P.create(passphrase, size, runner=runner,
                        mountpoint=self.mountpoint, mapper=self.mapper,
                        backup_dir=self.backup)

    def test_create_happy_path(self):
        runner = self.make_runner()
        result = self.create(runner)
        self.assertTrue(result["ok"])
        self.assertEqual(result["device"], "/dev/sdb5")
        self.assertTrue(os.path.isfile(result["backup"]))
        argv_list = runner.argv_list()
        # append spec names the partition, never rewrites the table
        append = next(c for c in runner.calls
                      if c[0][:2] == ["sfdisk", "--append"])
        self.assertIn(b'name="MAROCK-PERSIST"', append[1])
        fmt = next(a for a in argv_list if a[:2] ==
                   ["cryptsetup", "luksFormat"])
        self.assertIn("argon2id", fmt)
        self.assertIn("marock-persistence", fmt)
        self.assertIn("/dev/sdb5", fmt)
        self.assertTrue(any(a[:2] == ["mkfs.ext4", "-L"]
                            for a in argv_list))
        self.assertTrue(any(a[:2] == ["cryptsetup", "close"]
                            for a in argv_list))
        for sub in ("Persistent", "dotfiles", "marock"):
            self.assertTrue(os.path.isdir(
                os.path.join(self.mountpoint, sub)))
        runner.assert_no_secret_in_argv(self, PASS)

    def test_create_refuses_weak_passphrase(self):
        runner = self.make_runner()
        with self.assertRaises(ValueError):
            self.create(runner, passphrase="short")
        self.assertEqual(runner.calls, [])

    def test_create_refuses_existing(self):
        runner = FakeRunner(lambda a, i: (
            0, lsblk_json(disk_with([ESP, LIVE, PERSIST])), ""))
        with self.assertRaises(ValueError):
            self.create(runner)

    def test_create_refuses_insufficient_free(self):
        runner = self.make_runner(free_sectors=1000)
        with self.assertRaises(ValueError):
            self.create(runner, size=8)
        self.assertFalse(any(a[:2] == ["sfdisk", "--append"]
                             for a in runner.argv_list()))

    def test_create_no_marock_disk(self):
        runner = FakeRunner(lambda a, i: (0, lsblk_json([]), ""))
        with self.assertRaises(ValueError):
            self.create(runner)


class TestUnlockLock(TempEnv):
    def make_runner(self, inner_fstype="ext4"):
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(disk_with([ESP, LIVE, PERSIST])), ""
            if argv[0] == "blkid" and "TYPE" in argv:
                if inner_fstype:
                    return 0, inner_fstype + "\n", ""
                return 2, "", ""
            hit = blkid_ok(argv)
            if hit:
                return hit
            return 0, "", ""
        return FakeRunner(handler)

    def unlock(self, runner):
        return P.unlock(PASS, runner=runner, mountpoint=self.mountpoint,
                        mapper=self.mapper, home=self.home,
                        mounts_path=self.mounts)

    def test_unlock_binds_home(self):
        runner = self.make_runner()
        result = self.unlock(runner)
        self.assertTrue(result["bound_home_persistent"])
        argv_list = runner.argv_list()
        self.assertTrue(any(a[:2] == ["cryptsetup", "open"]
                            for a in argv_list))
        mount = next(a for a in argv_list
                     if a[0] == "mount" and "--bind" not in a)
        self.assertIn("nosuid,nodev", mount)
        self.assertTrue(any(a[:2] == ["mount", "--bind"]
                            for a in argv_list))
        runner.assert_no_secret_in_argv(self, PASS)

    def test_unlock_first_use_mkfs(self):
        # wizard-formatted partition: LUKS ok, inner fs missing
        runner = self.make_runner(inner_fstype=None)
        self.unlock(runner)
        self.assertTrue(any(a[0] == "mkfs.ext4"
                            for a in runner.argv_list()))

    def test_unlock_already_mounted(self):
        self.write_mounts(["%s %s ext4 rw 0 0\n"
                           % (self.mapper, self.mountpoint)])
        runner = self.make_runner()
        result = self.unlock(runner)
        self.assertTrue(result["already_unlocked"])
        self.assertFalse(any(a[:2] == ["cryptsetup", "open"]
                             for a in runner.argv_list()))

    def test_unlock_wrong_label_refused(self):
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(disk_with([ESP, LIVE, PERSIST])), ""
            if argv[0] == "blkid":
                return 0, "SOMETHING-ELSE\n", ""
            return 0, "", ""
        runner = FakeRunner(handler)
        with self.assertRaises(ValueError):
            self.unlock(runner)
        self.assertFalse(any(a[0] == "cryptsetup"
                             for a in runner.argv_list()))

    def test_lock_unmounts_and_closes(self):
        open(self.mapper, "w").close()
        # Real mountinfo: BOTH mounts report the mapper device as
        # source; only root ("/" vs "/Persistent") tells the bind
        # apart. The old /proc/mounts source check never matched.
        self.write_mountinfo([
            ("/", self.mountpoint, self.mapper),
            ("/Persistent", os.path.join(self.home, "Persistent"),
             self.mapper)])
        def handler(argv, inp):
            if argv[:2] == ["cryptsetup", "status"]:
                return 0, "device:  /dev/sdb5\n", ""
            if argv[0] == "lsblk":
                return 0, lsblk_json(disk_with([ESP, LIVE, PERSIST])), ""
            return 0, "", ""
        runner = FakeRunner(handler)
        result = P.lock(runner=runner, mountpoint=self.mountpoint,
                        mapper=self.mapper, home=self.home,
                        mounts_path=self.mounts,
                        mountinfo_path=self.mountinfo)
        self.assertTrue(result["locked"])
        umounts = [a for a in runner.argv_list() if a[0] == "umount"]
        # bind first, then main mount, then close
        self.assertEqual(umounts, [
            ["umount", os.path.join(self.home, "Persistent")],
            ["umount", self.mountpoint]])
        self.assertTrue(any(a[:2] == ["cryptsetup", "close"]
                            for a in runner.argv_list()))


class TestChangeAndErase(TempEnv):
    def make_runner(self):
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(disk_with([ESP, LIVE, PERSIST])), ""
            if argv[:2] == ["cryptsetup", "luksDump"]:
                return 0, json.dumps({"keyslots": {"0": {"kdf": {
                    "type": "argon2id", "memory": 524288, "cpus": 4,
                    "time": 3}}}}), ""
            hit = blkid_ok(argv)
            if hit:
                return hit
            return 0, "", ""
        return FakeRunner(handler)

    def test_change_passphrase(self):
        runner = self.make_runner()
        result = P.change_passphrase(PASS, NEWPASS, runner=runner)
        self.assertTrue(result["ok"])
        change = next(a for a in runner.argv_list()
                      if a[:2] == ["cryptsetup", "luksChangeKey"])
        self.assertIn("/dev/sdb5", change)
        runner.assert_no_secret_in_argv(self, PASS, NEWPASS)

    def test_change_refuses_weak_new(self):
        runner = self.make_runner()
        with self.assertRaises(ValueError):
            P.change_passphrase(PASS, "short", runner=runner)

    def test_erase_requires_confirm(self):
        runner = self.make_runner()
        with self.assertRaises(ValueError):
            P.erase("yes", runner=runner, mountpoint=self.mountpoint,
                    mapper=self.mapper, home=self.home,
                    mounts_path=self.mounts)
        self.assertFalse(any(a[:2] == ["cryptsetup", "erase"]
                             for a in runner.argv_list()))

    def test_erase_happy_path(self):
        runner = self.make_runner()
        result = P.erase("BORRAR", runner=runner,
                         mountpoint=self.mountpoint, mapper=self.mapper,
                         home=self.home, mounts_path=self.mounts,
                         mountinfo_path=self.mountinfo)
        self.assertTrue(result["erased"])
        erase = next(a for a in runner.argv_list()
                     if a[:2] == ["cryptsetup", "erase"])
        self.assertIn("/dev/sdb5", erase)


class TestAuditFixes(TempEnv):
    def test_create_rejects_bool_and_nan_size(self):
        runner = FakeRunner(lambda a, i: (0, lsblk_json([]), ""))
        for bad in (True, float("nan"), float("inf"), 0, 99999):
            with self.assertRaises(ValueError):
                P.create(PASS, bad, runner=runner,
                         mountpoint=self.mountpoint, mapper=self.mapper,
                         backup_dir=self.backup)

    def test_create_reuses_erased_partition(self):
        erased = part("sdb5", partlabel="MAROCK-PERSIST", fstype=None,
                      size=4 * 1024 ** 3)
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(disk_with([ESP, LIVE, erased])), ""
            hit = blkid_ok(argv)
            if hit:
                return hit
            return 0, "", ""
        runner = FakeRunner(handler)
        result = P.create(PASS, 2, runner=runner,
                          mountpoint=self.mountpoint, mapper=self.mapper,
                          backup_dir=self.backup)
        self.assertTrue(result["ok"])
        self.assertFalse(any(a[:2] == ["sfdisk", "--append"]
                             for a in runner.argv_list()))

    def test_create_refuses_open_mapper(self):
        open(self.mapper, "w").close()
        def handler(argv, inp):
            if argv[:2] == ["cryptsetup", "status"]:
                return 0, "device:  /dev/sdb5\n", ""
            return 0, lsblk_json(disk_with([ESP, LIVE])), ""
        with self.assertRaises(ValueError):
            P.create(PASS, 2, runner=FakeRunner(handler),
                     mountpoint=self.mountpoint, mapper=self.mapper,
                     backup_dir=self.backup)

    def test_create_requires_esp_and_live_same_disk(self):
        runner = FakeRunner(lambda a, i: (
            0, lsblk_json(disk_with([LIVE])), ""))
        with self.assertRaises(ValueError):
            P.create(PASS, 2, runner=runner,
                     mountpoint=self.mountpoint, mapper=self.mapper,
                     backup_dir=self.backup)

    def test_unlock_refuses_foreign_mapper(self):
        open(self.mapper, "w").close()
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(disk_with([ESP, LIVE, PERSIST])), ""
            if argv[:2] == ["cryptsetup", "status"]:
                return 0, "device:  /dev/sdz9\n", ""
            hit = blkid_ok(argv)
            return hit or (0, "", "")
        runner = FakeRunner(handler)
        with self.assertRaises(ValueError):
            P.unlock(PASS, runner=runner, mountpoint=self.mountpoint,
                     mapper=self.mapper, home=self.home,
                     mounts_path=self.mounts)
        self.assertFalse(any(a[0] == "mount"
                             for a in runner.argv_list()))

    def test_unlock_refuses_mkfs_over_unknown_signature(self):
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(disk_with([ESP, LIVE, PERSIST])), ""
            if argv[0] == "blkid" and "TYPE" in argv:
                return 2, "", ""
            if argv[0] == "wipefs":
                return 0, ("DEVICE OFFSET TYPE UUID LABEL\n"
                           "x 0x0 swap uuid -\n"), ""
            hit = blkid_ok(argv)
            return hit or (0, "", "")
        runner = FakeRunner(handler)
        with self.assertRaises(RuntimeError):
            P.unlock(PASS, runner=runner, mountpoint=self.mountpoint,
                     mapper=self.mapper, home=self.home,
                     mounts_path=self.mounts)
        self.assertFalse(any(a[0] == "mkfs.ext4"
                             for a in runner.argv_list()))
        # cleanup closed the mapper we opened
        self.assertTrue(any(a[:2] == ["cryptsetup", "close"]
                            for a in runner.argv_list()))

    def test_unlock_refuses_foreign_mount(self):
        self.write_mounts(["/dev/sdz1 %s ext4 rw 0 0\n"
                           % self.mountpoint])
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(disk_with([ESP, LIVE, PERSIST])), ""
            hit = blkid_ok(argv)
            return hit or (0, "", "")
        with self.assertRaises(ValueError):
            P.unlock(PASS, runner=FakeRunner(handler),
                     mountpoint=self.mountpoint, mapper=self.mapper,
                     home=self.home, mounts_path=self.mounts)

    def test_lock_ignores_unrelated_mounts(self):
        self.write_mountinfo([
            ("/", self.mountpoint, "/dev/sdz1"),
            ("/Persistent", os.path.join(self.home, "Persistent"),
             "/dev/sdz1")])
        runner = FakeRunner(lambda a, i: (0, "", ""))
        P.lock(runner=runner, mountpoint=self.mountpoint,
               mapper=self.mapper, home=self.home,
               mounts_path=self.mounts,
               mountinfo_path=self.mountinfo)
        self.assertFalse(any(a[0] == "umount"
                             for a in runner.argv_list()))

    def test_lock_bind_requires_mapper_and_persistent_root(self):
        # Negative: same mountpoint but wrong in-filesystem root
        # (bind of /dotfiles) or wrong mapper must NOT be unmounted
        # as if it were our ~/Persistent bind.
        target = os.path.join(self.home, "Persistent")
        for root, src in (("/dotfiles", self.mapper),
                          ("/Persistent", "/dev/mapper/other"),
                          ("/Persistent-evil", self.mapper)):
            self.write_mountinfo([(root, target, src)])
            runner = FakeRunner(lambda a, i: (0, "", ""))
            P.lock(runner=runner, mountpoint=self.mountpoint,
                   mapper=self.mapper, home=self.home,
                   mounts_path=self.mounts,
                   mountinfo_path=self.mountinfo)
            self.assertFalse(
                any(a[0] == "umount" for a in runner.argv_list()),
                (root, src))

    def test_lock_foreign_mount_stacked_on_bind_not_unmounted(self):
        # Ours below, foreign on top: umount would remove the
        # foreign mount, so lock must not umount the target at all.
        target = os.path.join(self.home, "Persistent")
        self.write_mountinfo([
            ("/Persistent", target, self.mapper),
            ("/", target, "/dev/sdz1")])
        runner = FakeRunner(lambda a, i: (0, "", ""))
        P.lock(runner=runner, mountpoint=self.mountpoint,
               mapper=self.mapper, home=self.home,
               mounts_path=self.mounts,
               mountinfo_path=self.mountinfo)
        self.assertFalse(any(a == ["umount", target]
                             for a in runner.argv_list()))

    def test_lock_unreadable_mountinfo_fails_closed(self):
        open(self.mapper, "w").close()
        runner = FakeRunner(lambda a, i: (0, "", ""))
        with self.assertRaises(RuntimeError):
            P.lock(runner=runner, mountpoint=self.mountpoint,
                   mapper=self.mapper, home=self.home,
                   mounts_path=self.mounts,
                   mountinfo_path=os.path.join(self.tmp.name,
                                               "absent"))
        self.assertFalse(any(a[:2] == ["cryptsetup", "close"]
                             for a in runner.argv_list()))

    def test_mountinfo_parser_real_format_escapes(self):
        with open(self.mountinfo, "w") as fh:
            fh.write("36 35 254:0 /Persistent "
                     "/home/amnesia/Persistent rw,nosuid,nodev "
                     "shared:12 master:3 - ext4 "
                     "/dev/mapper/marock-persistence rw\n")
            fh.write("37 35 254:0 / /live/persistence/marock "
                     "rw,nosuid,nodev shared:13 - ext4 "
                     "/dev/mapper/marock-persistence rw\n")
            fh.write("38 35 0:5 / /media/My\\040Disk rw shared:14 "
                     "- vfat /dev/sdz1 rw\n")
            fh.write("garbage line\n")
        self.assertEqual(P._mountinfo(self.mountinfo), [
            ("/Persistent", "/home/amnesia/Persistent",
             "/dev/mapper/marock-persistence"),
            ("/", "/live/persistence/marock",
             "/dev/mapper/marock-persistence"),
            ("/", "/media/My Disk", "/dev/sdz1")])

    def test_change_refuses_same_passphrase(self):
        runner = FakeRunner(lambda a, i: (0, "", ""))
        with self.assertRaises(ValueError):
            P.change_passphrase(PASS, PASS, runner=runner)


if __name__ == "__main__":
    unittest.main()


class TestAuditRegressions(TempEnv):
    def test_erase_refuses_multiple_persist_partitions(self):
        other = dict(PERSIST, name="sdc5", path="/dev/sdc5",
                     pkname="sdc")
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(
                    disk_with([ESP, LIVE, PERSIST, other])), ""
            hit = blkid_ok(argv)
            return hit or (0, "", "")
        runner = FakeRunner(handler)
        with self.assertRaises(ValueError):
            P.erase("BORRAR", runner=runner,
                    mountpoint=self.mountpoint, mapper=self.mapper,
                    home=self.home, mounts_path=self.mounts)
        self.assertFalse(any(a[:2] == ["cryptsetup", "erase"]
                             for a in runner.argv_list()))

    def test_verify_requires_both_labels(self):
        # LUKS label matches but GPT PARTLABEL is foreign: refuse.
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(disk_with([ESP, LIVE, PERSIST])), ""
            if argv[0] == "blkid" and "export" in argv:
                return 0, ("TYPE=crypto_LUKS\n"
                           "LABEL=marock-persistence\n"
                           "PARTLABEL=SOMEONE-ELSE\n"), ""
            return 0, "", ""
        runner = FakeRunner(handler)
        with self.assertRaises(ValueError):
            P.erase("BORRAR", runner=runner,
                    mountpoint=self.mountpoint, mapper=self.mapper,
                    home=self.home, mounts_path=self.mounts)
        self.assertFalse(any(a[0] == "cryptsetup"
                             for a in runner.argv_list()))

    def test_verify_requires_partuuid(self):
        # Labels match but blkid reports no PARTUUID: identity /
        # continuity is unprovable (None == None), refuse erase.
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(disk_with([ESP, LIVE, PERSIST])), ""
            if argv[0] == "blkid" and "export" in argv:
                return 0, ("TYPE=crypto_LUKS\n"
                           "LABEL=marock-persistence\n"
                           "PARTLABEL=MAROCK-PERSIST\n"), ""
            return 0, "", ""
        runner = FakeRunner(handler)
        with self.assertRaises(ValueError):
            P.erase("BORRAR", runner=runner,
                    mountpoint=self.mountpoint, mapper=self.mapper,
                    home=self.home, mounts_path=self.mounts,
                    mountinfo_path=self.mountinfo)
        self.assertFalse(any(a[0] == "cryptsetup"
                             for a in runner.argv_list()))

    def test_create_reuse_refuses_wrong_disk(self):
        erased = dict(part("sdc5", partlabel="MAROCK-PERSIST",
                           fstype=None, size=4 * 1024 ** 3),
                      pkname="sdc")
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(
                    disk_with([ESP, LIVE, erased])), ""
            hit = blkid_ok(argv)
            return hit or (0, "", "")
        runner = FakeRunner(handler)
        with self.assertRaises(ValueError):
            P.create(PASS, 2, runner=runner,
                     mountpoint=self.mountpoint, mapper=self.mapper,
                     backup_dir=self.backup)
        self.assertFalse(any(a[:2] == ["cryptsetup", "luksFormat"]
                             for a in runner.argv_list()))

    def test_unlock_refuses_symlinked_subdir(self):
        os.makedirs(self.mountpoint)
        victim = os.path.join(self.tmp.name, "victim")
        os.makedirs(victim)
        os.symlink(victim, os.path.join(self.mountpoint,
                                        "Persistent"))
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(disk_with([ESP, LIVE, PERSIST])), ""
            if argv[0] == "blkid" and "TYPE" in argv \
                    and "export" not in argv:
                return 0, "ext4\n", ""
            hit = blkid_ok(argv)
            return hit or (0, "", "")
        runner = FakeRunner(handler)
        with self.assertRaises(ValueError):
            P.unlock(PASS, runner=runner,
                     mountpoint=self.mountpoint, mapper=self.mapper,
                     home=self.home, mounts_path=self.mounts)
        self.assertFalse(any(a[:2] == ["mount", "--bind"]
                             for a in runner.argv_list()))

    def test_change_unknown_kdf_preflight_changes_nothing(self):
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(disk_with([ESP, LIVE, PERSIST])), ""
            if argv[:2] == ["cryptsetup", "luksDump"]:
                return 0, json.dumps({"keyslots": {
                    "0": {"kdf": {"type": "argon2id",
                                  "memory": 524288, "cpus": 4,
                                  "time": 4}},
                    "1": {"kdf": {"type": "scrypt-9000"}}}}), ""
            hit = blkid_ok(argv)
            return hit or (0, "", "")
        runner = FakeRunner(handler)
        with self.assertRaises(RuntimeError):
            P.change_passphrase(PASS, NEWPASS, runner=runner)
        self.assertFalse(any(a[:2] == ["cryptsetup",
                                        "luksChangeKey"]
                             for a in runner.argv_list()))
