#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Mock tests for encryption.py slot rotation + recovery (75/80).

Stateful fake cryptsetup/blkid/lsblk: slots map slot-id ->
(passphrase, kdf-dict). test-passphrase returns rc 2 for a wrong
passphrase (cryptsetup's definitive "does not open") and can be
forced to operational errors to prove inconclusive != dead.
No root, no hardware, no real devices.
Run: python3 -m unittest tests.apps.test_encryption_slots -v
"""
import json
import os
import stat
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LIB = os.path.join(ROOT, "apps", "rootfs", "usr", "local", "lib", "marock")
sys.path.insert(0, LIB)

import encryption  # noqa: E402

OLD = "Old-Passphrase-123!"
NEW = "New-Passphrase-456!"
REC = "Recovery-Pass-789!"
PBKDF2 = {"type": "pbkdf2", "hash": "sha512", "iterations": 1234567}
ARGON = {"type": "argon2id", "time": 4, "memory": 524288, "cpus": 4}


def canonical_slots():
    return {"0": (OLD, dict(PBKDF2)), "1": (OLD, dict(ARGON)),
            "2": (REC, dict(PBKDF2, iterations=999999))}


class FakeBoot:
    """Simulates one MAROCK-BOOT LUKS2 volume + blkid/lsblk."""

    def __init__(self, slots=None, partlabel="MAROCK-BOOT",
                 devices=("/dev/sdb3",)):
        self.slots = slots if slots is not None else canonical_slots()
        self.partlabel = partlabel
        self.devices = devices
        self.calls = []
        self.keyfile_modes = []
        self.fail_change_slots = set()   # slot ids whose change fails
        self.fail_change_once = set()    # fail first attempt only
        self.test_rc_override = {}       # (slot|None, passphrase)->rc
        self.add_verify_fails = False

    # -- helpers -----------------------------------------------------
    def _key(self, cmd, flag="--key-file"):
        path = cmd[cmd.index(flag) + 1]
        self.keyfile_modes.append(stat.S_IMODE(os.stat(path).st_mode))
        with open(path) as fh:
            return fh.read()

    def passphrases(self):
        return {slot: pw for slot, (pw, _) in self.slots.items()}

    # -- runner ------------------------------------------------------
    def __call__(self, cmd, input_bytes=None):
        self.calls.append(list(cmd))
        joined = " ".join(cmd)
        if cmd[0] == "lsblk":
            children = [{
                "name": "sdb3", "path": "/dev/sdb3", "type": "part",
                "fstype": "crypto_LUKS", "label": "marock-boot",
                "partlabel": "MAROCK-BOOT", "mountpoints": [None]}]
            return 0, json.dumps({"blockdevices": [
                {"name": "sdb", "path": "/dev/sdb", "type": "disk",
                 "children": children}]}), ""
        if cmd[0] == "blkid" and "LABEL=marock-boot" in joined:
            return 0, "".join(d + "\n" for d in self.devices), ""
        if cmd[0] == "blkid" and "LABEL=MAROCK-BOOT" in joined:
            return 2, "", ""
        if cmd[0] == "blkid" and "export" in cmd:
            out = "TYPE=crypto_LUKS\nLABEL=marock-boot\n"
            if self.partlabel is not None:
                out += "PARTLABEL=%s\n" % self.partlabel
            return 0, out, ""
        if "luksDump" in cmd:
            keyslots = {}
            for slot, (_, kdf) in self.slots.items():
                keyslots[slot] = {
                    "type": "luks2", "kdf": kdf,
                    "salt": "c2VjcmV0LXNhbHQ=", "key_size": 64,
                    "area": {"type": "raw", "offset": "SECRET-OFFSET",
                             "size": "258048",
                             "encryption": "aes-xts-plain64",
                             "key_size": 64}}
            return 0, json.dumps({
                "keyslots": keyslots,
                "digests": {"0": {"type": "pbkdf2",
                                  "salt": "c2VjcmV0LXNhbHQ=",
                                  "digest": "SECRET-DIGEST"}},
                "segments": {"0": {"type": "crypt",
                                   "offset": "SECRET-SEGMENT",
                                   "iv_offset": "0"}},
                "config": {"json_size": "12288"}}), ""
        if "open" in cmd and "--test-passphrase" in cmd:
            key = self._key(cmd)
            slot = cmd[cmd.index("--key-slot") + 1] \
                if "--key-slot" in cmd else None
            override = self.test_rc_override.get((slot, key))
            if override is not None:
                return override, "", "forced"
            if self.add_verify_fails and key not in (OLD, NEW):
                return 2, "", "no"
            if slot is not None:
                ok = slot in self.slots and self.slots[slot][0] == key
            else:
                ok = any(pw == key for pw, _ in self.slots.values())
            return (0, "", "") if ok else (2, "", "no")
        if "luksChangeKey" in cmd:
            slot = cmd[cmd.index("--key-slot") + 1]
            old_key = self._key(cmd)
            with open(cmd[-1]) as fh:
                new_key = fh.read()
            if slot in self.fail_change_once:
                self.fail_change_once.discard(slot)
                return 5, "", "device busy"
            if slot in self.fail_change_slots:
                return 5, "", "device busy"
            if self.slots.get(slot, (None,))[0] != old_key:
                return 2, "", "no"
            self.slots[slot] = (new_key, self.slots[slot][1])
            return 0, "", ""
        if "luksAddKey" in cmd:
            current = self._key(cmd)
            with open(cmd[-1]) as fh:
                recovery = fh.read()
            if not any(pw == current for pw, _ in self.slots.values()):
                return 2, "", "no"
            free = [str(i) for i in range(32) if str(i) not in self.slots]
            if not free:
                return 5, "", "no free slot"
            self.slots[free[0]] = (recovery, dict(PBKDF2))
            return 0, "", ""
        if "luksKillSlot" in cmd:
            current = self._key(cmd)
            slot = cmd[-1]
            if not any(pw == current for slot_id, (pw, _)
                       in self.slots.items() if slot_id != slot):
                return 2, "", "no"
            self.slots.pop(slot, None)
            return 0, "", ""
        return 0, "", ""

    def commands(self, verb):
        return [c for c in self.calls if verb in c]


class RotationTests(unittest.TestCase):
    def test_rotates_both_slots_preserving_kdf(self):
        fake = FakeBoot()
        result = encryption.change_boot_password(OLD, NEW, runner=fake)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["slots_changed"], ["0", "1"])
        self.assertEqual(result["warnings"], [])
        self.assertEqual(fake.passphrases(),
                         {"0": NEW, "1": NEW, "2": REC})
        change0 = " ".join(fake.commands("luksChangeKey")[0])
        self.assertIn("--pbkdf pbkdf2", change0)
        self.assertIn("--pbkdf-force-iterations 1234567", change0)
        change1 = " ".join(fake.commands("luksChangeKey")[1])
        self.assertIn("--pbkdf argon2id", change1)
        self.assertIn("--pbkdf-memory 524288", change1)

    def test_no_passphrase_in_argv_and_keyfiles_0600_shredded(self):
        fake = FakeBoot()
        result = encryption.change_boot_password(OLD, NEW, runner=fake)
        self.assertTrue(result["ok"], result)
        for cmd in fake.calls:
            joined = " ".join(cmd)
            self.assertNotIn(OLD, joined)
            self.assertNotIn(NEW, joined)
            for arg in cmd:
                if "marock-key-" in arg:
                    self.assertFalse(os.path.exists(arg), arg)
        self.assertTrue(fake.keyfile_modes)
        self.assertTrue(all(m == 0o600 for m in fake.keyfile_modes))

    def test_new_equal_recovery_refused_without_mutation(self):
        fake = FakeBoot()
        result = encryption.change_boot_password(OLD, REC, runner=fake)
        self.assertFalse(result["ok"])
        self.assertIn("already opens", result["errors"][0])
        self.assertEqual(fake.commands("luksChangeKey"), [])
        self.assertEqual(fake.passphrases()["0"], OLD)

    def test_weak_or_unknown_kdf_preflight_no_mutation(self):
        for bad_kdf in ({"type": "pbkdf2", "hash": "sha512",
                         "iterations": 1000},          # below floor
                        {"type": "pbkdf2", "hash": "sha1",
                         "iterations": 1234567},       # weak hash
                        {"type": "argon2id", "time": 4,
                         "memory": 1024, "cpus": 4},   # below floor
                        {"type": "scrypt"},            # unknown
                        {"type": "pbkdf2", "hash": "sha512"},  # malformed
                        {"type": "pbkdf2", "hash": "sha512",
                         "iterations": True}):         # bool is not int
            slots = canonical_slots()
            slots["1"] = (OLD, bad_kdf)
            fake = FakeBoot(slots)
            result = encryption.change_boot_password(OLD, NEW,
                                                     runner=fake)
            self.assertFalse(result["ok"], bad_kdf)
            # Slot 0 must NOT have been changed before discovering
            # slot 1's bad KDF.
            self.assertEqual(fake.commands("luksChangeKey"), [], bad_kdf)
            self.assertEqual(fake.passphrases()["0"], OLD)

    def test_partial_failure_rolls_back(self):
        fake = FakeBoot()
        fake.fail_change_once = {"1"}
        result = encryption.change_boot_password(OLD, NEW, runner=fake)
        self.assertFalse(result["ok"])
        self.assertEqual(result["rolled_back"], ["0"])
        self.assertEqual(result["rollback_failed"], [])
        # Volume back to single-passphrase state.
        self.assertEqual(fake.passphrases(),
                         {"0": OLD, "1": OLD, "2": REC})

    def test_partial_failure_rollback_failure_reports_split(self):
        fake = FakeBoot()
        fake.fail_change_slots = {"1"}
        # Rollback of slot 0 (new->old) also fails once it is tried:
        # fail slot 0 changes after the first successful one.
        orig = fake.__call__
        state = {"slot0_changes": 0}

        def runner(cmd, input_bytes=None):
            if "luksChangeKey" in cmd and \
                    cmd[cmd.index("--key-slot") + 1] == "0":
                state["slot0_changes"] += 1
                if state["slot0_changes"] > 1:
                    fake.calls.append(list(cmd))
                    return 5, "", "device busy"
            return orig(cmd, input_bytes)

        result = encryption.change_boot_password(OLD, NEW, runner=runner)
        self.assertFalse(result["ok"])
        self.assertEqual(result["rollback_failed"], ["0"])
        self.assertIn("split", result["errors"][0])
        self.assertIn("Retry", result["errors"][0])
        self.assertEqual(fake.passphrases()["0"], NEW)
        self.assertEqual(fake.passphrases()["1"], OLD)

    def test_inconclusive_slot_test_aborts_before_mutation(self):
        fake = FakeBoot()
        fake.test_rc_override = {("1", OLD): 5}  # device busy, not "no"
        result = encryption.change_boot_password(OLD, NEW, runner=fake)
        self.assertFalse(result["ok"])
        self.assertIn("refusing to guess", result["errors"][0])
        self.assertEqual(fake.commands("luksChangeKey"), [])

    def test_inconclusive_post_verify_is_not_success(self):
        fake = FakeBoot()
        # Whole-volume old-passphrase check errors operationally:
        # must not be read as "old is dead".
        fake.test_rc_override = {(None, OLD): 127}
        result = encryption.change_boot_password(OLD, NEW, runner=fake)
        self.assertFalse(result["ok"])
        self.assertIn("inconclusive", result["errors"][0])

    def test_wrong_old_and_recovery_only_rotation_warns(self):
        fake = FakeBoot()
        result = encryption.change_boot_password(
            "Wrong-Passphrase-1!", NEW, runner=fake)
        self.assertFalse(result["ok"])
        self.assertEqual(fake.commands("luksChangeKey"), [])
        # Presenting the recovery passphrase rotates only slot 2 and
        # must warn that the main boot password is unchanged.
        fake = FakeBoot()
        result = encryption.change_boot_password(
            REC, "New-Recovery-000!", runner=fake)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["slots_changed"], ["2"])
        self.assertTrue(result["warnings"])
        self.assertEqual(fake.passphrases()["0"], OLD)


class RecoveryTests(unittest.TestCase):
    def test_add_recovery_verified_with_slot_id(self):
        fake = FakeBoot({"0": (OLD, dict(PBKDF2)),
                         "1": (OLD, dict(ARGON))})
        result = encryption.add_recovery(OLD, REC, runner=fake)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["slot_added"], "2")
        self.assertEqual(result["slots_used"], 3)
        add = fake.commands("luksAddKey")[0]
        self.assertIn("pbkdf2", add)       # GRUB-usable
        self.assertNotIn("argon2id", add)
        self.assertIn("does not open SYSTEM directly", result["note"])

    def test_duplicate_recovery_refused(self):
        fake = FakeBoot()  # REC already on slot 2
        result = encryption.add_recovery(OLD, REC, runner=fake)
        self.assertFalse(result["ok"])
        self.assertIn("duplicate", result["errors"][0])
        self.assertEqual(fake.commands("luksAddKey"), [])

    def test_wrong_current_never_calls_luksaddkey(self):
        fake = FakeBoot()
        result = encryption.add_recovery(
            "Wrong-Passphrase-1!", "Another-Recovery-1!", runner=fake)
        self.assertFalse(result["ok"])
        self.assertEqual(fake.commands("luksAddKey"), [])

    def test_full_header_refused(self):
        slots = {str(i): ("Pass-%02d-xxxxxx!" % i, dict(PBKDF2))
                 for i in range(32)}
        slots["0"] = (OLD, dict(PBKDF2))
        fake = FakeBoot(slots)
        result = encryption.add_recovery(OLD, REC, runner=fake)
        self.assertFalse(result["ok"])
        self.assertIn("all 32", result["errors"][0])
        self.assertEqual(fake.commands("luksAddKey"), [])

    def test_unverifiable_new_slot_is_killed_again(self):
        fake = FakeBoot({"0": (OLD, dict(PBKDF2)),
                         "1": (OLD, dict(ARGON))})
        fake.add_verify_fails = True
        result = encryption.add_recovery(OLD, REC, runner=fake)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rolled_back"])
        self.assertEqual(sorted(fake.slots), ["0", "1"])
        self.assertEqual(len(fake.commands("luksKillSlot")), 1)


class PolicyAndDiscoveryTests(unittest.TestCase):
    def test_new_passphrase_ascii_and_shape_policy(self):
        for bad in ("Contraseña-Fuerte-123!",   # ñ untypeable in GRUB
                    "Has\tTab-1234567!x",        # control char
                    " Leading-Space-123!",       # invisible at prompt
                    "Trailing-Space-123! ",
                    "Abcdefgh123456!x",          # sequence
                    "x" * 300):                  # absurd length
            self.assertIsNotNone(encryption._check_passphrase(bad), bad)
        self.assertIsNone(
            encryption._check_passphrase("correct-Horse-9-Battery!"))
        self.assertIsNone(encryption._check_passphrase(
            "four word passphrase here ok"))

    def test_existing_passphrase_validation(self):
        fake = FakeBoot()
        for bad_old in ("", None, "x" * 2000, "has\x00nul"):
            result = encryption.change_boot_password(
                bad_old, NEW, runner=fake)
            self.assertFalse(result["ok"], repr(bad_old))
        self.assertEqual(fake.commands("luksChangeKey"), [])

    def test_partlabel_spoof_and_duplicates_refused(self):
        fake = FakeBoot(partlabel="SOMETHING-ELSE")
        result = encryption.change_boot_password(OLD, NEW, runner=fake)
        self.assertFalse(result["ok"])
        self.assertIn("partition label", result["errors"][0])
        fake = FakeBoot(devices=("/dev/sdb3", "/dev/sdc3"))
        result = encryption.add_recovery(OLD, REC, runner=fake)
        self.assertFalse(result["ok"])
        self.assertIn("found 2", result["errors"][0])
        fake = FakeBoot(devices=("not-a-device",))
        result = encryption.change_boot_password(OLD, NEW, runner=fake)
        self.assertFalse(result["ok"])


class StatusAndSlotsTests(unittest.TestCase):
    def test_status_duplicates_reported_not_silently_overwritten(self):
        payload = {"blockdevices": [{"name": "sdb", "children": [
            {"path": "/dev/sdb3", "fstype": "crypto_LUKS",
             "label": "marock-boot", "partlabel": "MAROCK-BOOT",
             "mountpoints": [None]},
            {"path": "/dev/sdc3", "fstype": "crypto_LUKS",
             "label": "marock-boot", "partlabel": "MAROCK-BOOT",
             "mountpoints": []},
        ]}]}
        result = encryption.status(
            runner=lambda cmd, input_bytes=None:
            (0, json.dumps(payload), ""))
        self.assertTrue(result["ok"])
        self.assertEqual(result["partitions"]["boot"]["path"],
                         "/dev/sdb3")
        self.assertEqual(len(result["duplicates"]), 1)
        self.assertTrue(result["warnings"])

    def test_status_malformed_lsblk_never_crashes(self):
        for payload in ("not json", "[]", '{"blockdevices": "x"}',
                        '{"blockdevices": [42, {"children": "y"}]}',
                        '{"blockdevices": [{"label": "marock-boot",'
                        ' "mountpoints": "/boot"}]}'):
            result = encryption.status(
                runner=lambda cmd, input_bytes=None, p=payload:
                (0, p, ""))
            self.assertIn("ok", result)

    def test_boot_slots_sanitized_with_warnings(self):
        fake = FakeBoot()
        result = encryption.boot_slots(runner=fake)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["slots_used"], 3)
        self.assertEqual(result["slots_free"], 29)
        self.assertEqual([s["kdf"] for s in result["slots"]],
                         ["pbkdf2", "argon2id", "pbkdf2"])
        for secret in ("salt", "c2VjcmV0", "SECRET-DIGEST",
                       "SECRET-OFFSET", "SECRET-SEGMENT", "digest",
                       "offset", "key_size", "area", "segments"):
            self.assertNotIn(secret, json.dumps(result))
        # No PBKDF2 slot -> GRUB warning; single slot -> recovery warning.
        fake = FakeBoot({"0": (OLD, dict(ARGON))})
        result = encryption.boot_slots(runner=fake)
        joined = " ".join(result["warnings"])
        self.assertIn("GRUB", joined)
        self.assertIn("no recovery", joined)
        self.assertFalse(result["has_pbkdf2_slot"])
        self.assertTrue(result["has_argon2id_slot"])

    def test_boot_slots_exact_gui_shape(self):
        result = encryption.boot_slots(runner=FakeBoot())
        self.assertEqual(
            set(result), {"ok", "device", "slots", "slots_used",
                          "slots_free", "has_pbkdf2_slot",
                          "has_argon2id_slot", "warnings", "note"})
        self.assertEqual(result["device"], "/dev/sdb3")
        self.assertTrue(result["has_pbkdf2_slot"])
        self.assertTrue(result["has_argon2id_slot"])
        self.assertEqual(result["warnings"], [])
        entry_keys = {"slot", "kdf", "kdf_ok", "hash", "iterations",
                      "memory_kib", "time", "cpus"}
        for entry in result["slots"]:
            self.assertEqual(set(entry), entry_keys)
            self.assertIsInstance(entry["slot"], str)
        self.assertEqual(result["slots"][0],
                         {"slot": "0", "kdf": "pbkdf2", "kdf_ok": True,
                          "hash": "sha512", "iterations": 1234567,
                          "memory_kib": None, "time": None,
                          "cpus": None})
        self.assertEqual(result["slots"][1],
                         {"slot": "1", "kdf": "argon2id",
                          "kdf_ok": True, "hash": None,
                          "iterations": None, "memory_kib": 524288,
                          "time": 4, "cpus": 4})
        json.dumps(result)  # GUI-bound: must stay JSON-serializable

    def test_boot_slots_normal_safe_commands_only(self):
        # Metadata-only: blkid discovery + one luksDump of the
        # plaintext header. Never unlock/mount/test a passphrase.
        fake = FakeBoot()
        result = encryption.boot_slots(runner=fake)
        self.assertTrue(result["ok"], result)
        for cmd in fake.calls:
            self.assertIn(cmd[0], ("blkid", "cryptsetup"), cmd)
        self.assertEqual(
            fake.commands("cryptsetup"),
            [["cryptsetup", "luksDump", "--dump-json-metadata",
              "/dev/sdb3"]])
        joined = " ".join(" ".join(c) for c in fake.calls)
        for verb in ("open", "--test-passphrase", "mount",
                      "luksAddKey", "luksChangeKey", "luksKillSlot",
                      "luksFormat", OLD, NEW, REC):
            self.assertNotIn(verb, joined)

    @staticmethod
    def _metadata_runner(metadata, dump_rc=0):
        def runner(cmd, input_bytes=None):
            joined = " ".join(cmd)
            if "LABEL=marock-boot" in joined:
                return 0, "/dev/sdb3\n", ""
            if "LABEL=MAROCK-BOOT" in joined:
                return 2, "", ""
            if "export" in cmd:
                return 0, ("TYPE=crypto_LUKS\nLABEL=marock-boot\n"
                           "PARTLABEL=MAROCK-BOOT\n"), ""
            if "luksDump" in cmd:
                payload = metadata if isinstance(metadata, str) \
                    else json.dumps(metadata)
                return dump_rc, payload, "dump exploded"
            return 0, "", ""
        return runner

    def test_boot_slots_hostile_metadata_never_crashes_or_leaks(self):
        # Structural damage -> ok=False, raw header strings not echoed.
        for metadata in ({}, {"keyslots": None},
                         {"keyslots": []}, "not json", "[]",
                         {"keyslots": {"²": {"kdf": dict(PBKDF2)}}},
                         {"keyslots": {"01": {"kdf": dict(PBKDF2)},
                                       "1": {"kdf": dict(PBKDF2)}}},
                         {"keyslots": {"32": {"kdf": dict(PBKDF2)}}},
                         {"keyslots": {"SECRET-SLOT-ID": {}}},
                         {"keyslots": {"0": "not-a-dict"}}):
            result = encryption.boot_slots(
                runner=self._metadata_runner(metadata))
            self.assertFalse(result["ok"], metadata)
            self.assertEqual(set(result), {"ok", "errors"})
            self.assertNotIn("SECRET", json.dumps(result))
        # Per-slot KDF damage -> sanitized entry, kdf_ok=False.
        for kdf in ("pbkdf2", [], None, 42,
                    {"type": {"x": "SECRET-TYPE"}},
                    {"type": "SECRET-TYPE"},
                    {"type": "pbkdf2", "hash": "SECRET-HASH",
                     "iterations": 2000000},
                    {"type": "pbkdf2", "hash": "sha512",
                     "iterations": 10 ** 30},
                    {"type": "pbkdf2", "hash": "sha512",
                     "iterations": -5},
                    {"type": "argon2id", "memory": True,
                     "time": 4, "cpus": 4}):
            result = encryption.boot_slots(runner=self._metadata_runner(
                {"keyslots": {"0": {"kdf": kdf,
                                    "salt": "SECRET-SALT"}}}))
            self.assertTrue(result["ok"], kdf)
            self.assertFalse(result["slots"][0]["kdf_ok"], kdf)
            self.assertNotIn("SECRET", json.dumps(result))
            json.dumps(result)
        # Unknown KDF type collapses to None, never the raw string.
        result = encryption.boot_slots(runner=self._metadata_runner(
            {"keyslots": {"0": {"kdf": {"type": "scrypt"}}}}))
        self.assertIsNone(result["slots"][0]["kdf"])

    def test_boot_slots_discovery_and_dump_errors(self):
        # No device / cloned duplicate / PARTLABEL spoof: refused
        # before any luksDump touches a header.
        for fake in (FakeBoot(devices=()),
                     FakeBoot(devices=("/dev/sdb3", "/dev/sdc3")),
                     FakeBoot(partlabel="SOMETHING-ELSE"),
                     FakeBoot(partlabel=None)):
            result = encryption.boot_slots(runner=fake)
            self.assertFalse(result["ok"], result)
            self.assertEqual(fake.commands("luksDump"), [])
        result = encryption.boot_slots(
            runner=self._metadata_runner({}, dump_rc=5))
        self.assertFalse(result["ok"])
        self.assertIn("luksDump failed", result["errors"][0])

    def test_boot_slots_warnings_matrix(self):
        # Empty header: one clear warning, counts still exact.
        result = encryption.boot_slots(runner=FakeBoot({}))
        self.assertTrue(result["ok"], result)
        self.assertEqual((result["slots_used"], result["slots_free"]),
                         (0, 32))
        self.assertIn("no key slots", " ".join(result["warnings"]))
        # PBKDF2-only pair: GRUB fine, Argon2id absence flagged.
        result = encryption.boot_slots(runner=FakeBoot(
            {"0": (OLD, dict(PBKDF2)), "2": (REC, dict(PBKDF2))}))
        self.assertTrue(result["has_pbkdf2_slot"])
        self.assertFalse(result["has_argon2id_slot"])
        self.assertIn("no Argon2id", " ".join(result["warnings"]))
        self.assertNotIn("GRUB", " ".join(result["warnings"]))
        # Below-floor PBKDF2: present for GRUB, but kdf_ok=False and
        # the weak value is shown so the GUI can explain.
        weak = dict(PBKDF2, iterations=1000)
        result = encryption.boot_slots(runner=FakeBoot(
            {"0": (OLD, weak), "1": (OLD, dict(ARGON))}))
        self.assertTrue(result["has_pbkdf2_slot"])
        self.assertFalse(result["slots"][0]["kdf_ok"])
        self.assertEqual(result["slots"][0]["iterations"], 1000)
        self.assertIn("below-floor", " ".join(result["warnings"]))


if __name__ == "__main__":
    unittest.main()
