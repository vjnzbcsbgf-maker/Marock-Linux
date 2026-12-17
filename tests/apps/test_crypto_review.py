#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Crypto-review regression tests (productization 08/30).

Covers the bugs found experimentally with real cryptsetup:
  * plain luksChangeKey changes ONE slot, converts it to Argon2id
    (breaking GRUB cryptodisk) and leaves the old passphrase valid
    on the other BOOT slot;
  * BOOT recovery slot must be PBKDF2 (GRUB cannot do Argon2id);
  * persistence mkfs-on-unlock must refuse unknown signatures;
  * duress PIN replacement requires the current PIN, trivial PINs
    refused, KDF iterations floor;
  * killswitch log MAC covers the header, strict envelope validation.
Stdlib only, fake runners, no real devices.
"""
import base64
import importlib.util
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LIB = os.path.join(ROOT, "apps", "rootfs", "usr", "local", "lib", "marock")
sys.path.insert(0, LIB)


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(LIB, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


encryption = load("encryption")
persistence = load("persistence")
duress = load("duress")
killswitch = load("killswitch")

BOOT_DUMP = json.dumps({"keyslots": {
    "0": {"kdf": {"type": "pbkdf2", "hash": "sha512",
                  "iterations": 1234567}},
    "1": {"kdf": {"type": "argon2id", "time": 4,
                  "memory": 524288, "cpus": 4}},
    "2": {"kdf": {"type": "pbkdf2", "hash": "sha512",
                  "iterations": 999999}},
}})


class FakeBootRunner:
    """Simulates BOOT: slots 0+1 open with old, slot 2 = recovery."""

    def __init__(self):
        self.calls = []
        self.changed = {}

    def __call__(self, cmd, input_bytes=None):
        self.calls.append(cmd)
        joined = " ".join(cmd)
        if "blkid" in cmd and "LABEL=marock-boot" in joined:
            return 0, "/dev/sdb3\n", ""
        if "blkid" in cmd and "export" in cmd:
            return 0, ("TYPE=crypto_LUKS\nLABEL=marock-boot\n"
                       "PARTLABEL=MAROCK-BOOT\n"
                       "PARTUUID=11111111-2222-3333-4444-555555555555\n"), ""
        if "luksDump" in cmd:
            return 0, BOOT_DUMP, ""
        if "open" in cmd and "--test-passphrase" in cmd:
            key = open(cmd[cmd.index("--key-file") + 1]).read()
            if "--key-slot" in cmd:
                slot = cmd[cmd.index("--key-slot") + 1]
                if slot in self.changed:
                    return (0, "", "") if key == "New-Passphrase-456!" \
                        else (2, "", "no")
                return (0, "", "") if key == "Old-Passphrase-123!" \
                    and slot in ("0", "1") else (2, "", "no")
            # whole-volume: new opens if any slot changed; old opens
            # only if some matching slot remains unchanged
            if key == "New-Passphrase-456!":
                return (0, "", "") if self.changed else (2, "", "no")
            return (0, "", "") if len(self.changed) < 2 else (2, "", "no")
        if "luksChangeKey" in cmd:
            slot = cmd[cmd.index("--key-slot") + 1]
            self.changed[slot] = cmd
            return 0, "", ""
        if "luksAddKey" in cmd:
            self.added = cmd
            return 0, "", ""
        return 0, "", ""


class ChangeBootPasswordTests(unittest.TestCase):
    def test_changes_both_slots_preserving_kdf(self):
        runner = FakeBootRunner()
        result = encryption.change_boot_password(
            "Old-Passphrase-123!", "New-Passphrase-456!", runner=runner)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["slots_changed"], ["0", "1"])
        slot0 = " ".join(runner.changed["0"])
        self.assertIn("--pbkdf pbkdf2", slot0)
        self.assertIn("--pbkdf-force-iterations 1234567", slot0)
        slot1 = " ".join(runner.changed["1"])
        self.assertIn("--pbkdf argon2id", slot1)
        self.assertIn("--pbkdf-memory 524288", slot1)
        self.assertNotIn("2", runner.changed)  # recovery untouched

    def test_recovery_slot_is_grub_usable_pbkdf2(self):
        runner = FakeBootRunner()
        result = encryption.add_recovery(
            "Old-Passphrase-123!", "Recovery-Pass-789!", runner=runner)
        self.assertTrue(result["ok"], result)
        self.assertIn("--pbkdf", runner.added)
        self.assertIn("pbkdf2", runner.added)
        self.assertNotIn("argon2id", runner.added)

    def test_passphrase_policy_denylist_case_insensitive(self):
        for bad in ("PASSWORD-1234567!", "MyMarockKey-12345!",
                    "aaaaaaaaaaaaaaa1", "QWERTYuiop-123456"):
            self.assertIsNotNone(encryption._check_passphrase(bad), bad)
        self.assertIsNone(
            encryption._check_passphrase("correct-Horse-9-Battery!"))


class PersistenceCryptoTests(unittest.TestCase):
    def test_policy_parity(self):
        for bad in ("onlylowercasex", "PASSWORD-1234567!",
                    "aaaaaaaaaaaaaaa1"):
            with self.assertRaises(ValueError):
                persistence._check_passphrase(bad)
        persistence._check_passphrase("correct-Horse-9-Battery!")

    def test_explicit_cipher_args(self):
        self.assertIn("aes-xts-plain64", persistence.LUKS_ARGS)
        self.assertIn("512", persistence.LUKS_ARGS)

    def test_unlock_refuses_mkfs_over_unknown_signature(self):
        calls = []

        def runner(cmd, input_bytes=None):
            calls.append(cmd)
            joined = " ".join(cmd)
            if "lsblk" in cmd:
                return 0, json.dumps({"blockdevices": [{
                    "name": "sdb5", "path": "/dev/sdb5", "pkname": "sdb",
                    "type": "part", "size": 1, "fstype": "crypto_LUKS",
                    "label": "marock-persistence",
                    "partlabel": "MAROCK-PERSIST",
                    "mountpoint": None}]}), ""
            if "blkid" in cmd and "export" in cmd:
                return 0, ("TYPE=crypto_LUKS\nLABEL=marock-persistence\n"
                           "PARTLABEL=MAROCK-PERSIST\n"
                           "PARTUUID=11111111-2222-3333-4444-555555555555\n"), ""
            if "blkid" in cmd and "TYPE" in joined:
                return 2, "", ""
            if "wipefs" in cmd:
                return 0, "/dev/mapper/marock-persistence: ext4\n", ""
            return 0, "", ""

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                persistence.unlock(
                    "whatever-pass", runner=runner,
                    mountpoint=os.path.join(tmp, "mnt"),
                    mapper=os.path.join(tmp, "mapper"),
                    home=tmp, mounts_path=os.path.join(tmp, "mounts"))
        self.assertFalse(any("mkfs.ext4" in c for c in calls))


class DuressCryptoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config = os.path.join(self.tmp.name, "duress.json")
        self.absent = os.path.join(self.tmp.name, "absent")

    def tearDown(self):
        self.tmp.cleanup()

    def test_trivial_pins_refused(self):
        for pin in ("123456", "654321", "000000", "1234567", "121212"):
            result = duress.setup(pin, config_path=self.config,
                                  persistence_dir=self.absent)
            self.assertFalse(result["ok"], pin)

    def test_replace_requires_current_pin(self):
        self.assertTrue(duress.setup(
            "correct-pin-9", config_path=self.config,
            persistence_dir=self.absent)["ok"])
        refused = duress.setup("new-pin-12345", config_path=self.config,
                               persistence_dir=self.absent)
        self.assertFalse(refused["ok"])
        refused2 = duress.setup(
            "new-pin-12345", config_path=self.config,
            persistence_dir=self.absent, current_pin="wrong-pin-9")
        self.assertFalse(refused2["ok"])
        ok = duress.setup("new-pin-12345", config_path=self.config,
                          persistence_dir=self.absent,
                          current_pin="correct-pin-9")
        self.assertTrue(ok["ok"], ok)


class KillswitchLogCryptoTests(unittest.TestCase):
    PASS = "log-passphrase-123!"

    def test_roundtrip_and_header_tamper_fails(self):
        env = killswitch.encrypt_log({"events": [], "x": 1}, self.PASS)
        data, _keys, _salt = killswitch.decrypt_log(env, self.PASS)
        self.assertEqual(data["x"], 1)
        for field, value in (("iters", 600001), ("v", 2),
                             ("cipher", "aes"), ("kdf", "scrypt")):
            tampered = dict(env)
            tampered[field] = value
            with self.assertRaises(ValueError, msg=field):
                killswitch.decrypt_log(tampered, self.PASS)

    def test_strict_envelope_validation(self):
        env = killswitch.encrypt_log({"x": 1}, self.PASS)
        for field, value in (
                ("salt", base64.b64encode(b"short").decode()),
                ("nonce", base64.b64encode(b"short").decode()),
                ("mac", base64.b64encode(b"short").decode()),
                ("ct", "!!!not-base64!!!"),
                ("iters", 1000)):
            tampered = dict(env)
            tampered[field] = value
            with self.assertRaises(ValueError, msg=field):
                killswitch.decrypt_log(tampered, self.PASS)

    def test_wrong_passphrase_and_ct_tamper(self):
        env = killswitch.encrypt_log({"x": 1}, self.PASS)
        with self.assertRaises(ValueError):
            killswitch.decrypt_log(env, "wrong-passphrase-1!")
        tampered = dict(env)
        raw = bytearray(base64.b64decode(env["ct"]))
        raw[0] ^= 1
        tampered["ct"] = base64.b64encode(bytes(raw)).decode()
        with self.assertRaises(ValueError):
            killswitch.decrypt_log(tampered, self.PASS)

    def test_chacha20_rfc8439_vector(self):
        # RFC 8439 section 2.3.2 block-function example.
        key = bytes(range(32))
        nonce = bytes.fromhex("000000090000004a00000000")
        block = killswitch._chacha20_block(key, 1, nonce)
        self.assertEqual(
            block[:16].hex(), "10f1e7e4d13b5915500fdd1fa32071c4")


if __name__ == "__main__":
    unittest.main()
