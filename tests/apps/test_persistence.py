#!/usr/bin/env python3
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
        self.backup = os.path.join(self.tmp.name, "etc-marock")

    def write_mounts(self, lines):
        with open(self.mounts, "w") as fh:
            fh.write("".join(lines))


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
        self.write_mounts([
            "%s %s ext4 rw 0 0\n" % (self.mapper, self.mountpoint),
            "%s/Persistent %s/Persistent ext4 rw 0 0\n"
            % (self.mountpoint, self.home)])
        runner = FakeRunner(lambda a, i: (0, "", ""))
        result = P.lock(runner=runner, mountpoint=self.mountpoint,
                        mapper=self.mapper, home=self.home,
                        mounts_path=self.mounts)
        self.assertTrue(result["locked"])
        umounts = [a for a in runner.argv_list() if a[0] == "umount"]
        self.assertEqual(len(umounts), 2)
        self.assertTrue(any(a[:2] == ["cryptsetup", "close"]
                            for a in runner.argv_list()))


class TestChangeAndErase(TempEnv):
    def make_runner(self):
        def handler(argv, inp):
            if argv[0] == "lsblk":
                return 0, lsblk_json(disk_with([ESP, LIVE, PERSIST])), ""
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
                         home=self.home, mounts_path=self.mounts)
        self.assertTrue(result["erased"])
        erase = next(a for a in runner.argv_list()
                     if a[:2] == ["cryptsetup", "erase"])
        self.assertIn("/dev/sdb5", erase)


if __name__ == "__main__":
    unittest.main()
