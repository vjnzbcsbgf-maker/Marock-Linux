# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""LUKS2 parameter floors (docs/product/luks.md).

Production KDF parameters must be deterministic floors, never
--iter-time calibration: a slow/cold provisioning CPU must not be
able to silently mint a weak key slot.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]

WIZARD = ROOT / "build/installer/initramfs-overlay/usr/bin/marock-wizard"
UNLOCK = ROOT / "build/installer/initramfs-overlay/usr/bin/marock-secure-unlock"
PROVISION = ROOT / "build/installer/provision-installed-usb.sh"
ENCRYPTION = ROOT / "apps/rootfs/usr/local/lib/marock/encryption.py"
PERSISTENCE = ROOT / "apps/rootfs/usr/local/lib/marock/persistence.py"
PERSIST_SH = ROOT / "persistence/marock-persistence-provision.sh"


def _code(path):
    """File text with comment-only lines removed."""
    return "\n".join(
        ln for ln in path.read_text().splitlines()
        if not ln.lstrip().startswith("#"))


class TestLuksFloors(unittest.TestCase):
    def test_wizard_deterministic_floors(self):
        code = _code(WIZARD)
        self.assertIn("--pbkdf-force-iterations 2000000", code)
        self.assertIn("--pbkdf-memory 524288", code)
        self.assertIn("--pbkdf-parallel 4", code)
        self.assertIn("--pbkdf-force-iterations 4", code)
        self.assertNotIn("--iter-time", code)

    def test_wizard_explicit_cipher_hash_sector(self):
        code = _code(WIZARD)
        self.assertIn("--cipher aes-xts-plain64", code)
        self.assertIn("--key-size 512", code)
        self.assertIn("--hash sha512", code)
        self.assertIn("--sector-size 512", code)    # BOOT (GRUB)
        self.assertIn("--sector-size 4096", code)   # SYSTEM/persist

    def test_wizard_entropy_gate_and_keyfile_size(self):
        code = _code(WIZARD)
        self.assertIn("head -c 1 /dev/random", code)
        self.assertIn("head -c 64 /dev/urandom", code)
        self.assertIn("--keyfile-size 64", code)
        self.assertIn("--keyfile-size 64", _code(UNLOCK))

    def test_provision_production_floors(self):
        code = _code(PROVISION)
        self.assertIn("--pbkdf-force-iterations 2000000", code)
        self.assertIn("--pbkdf-force-iterations 4", code)
        # Only the fenced TEST branch may calibrate/weaken.
        self.assertEqual(code.count("--iter-time"), 1)
        self.assertIn("--iter-time 100", code)

    def test_recovery_slot_floor(self):
        code = _code(ENCRYPTION)
        self.assertIn('"--pbkdf-force-iterations", "2000000"', code)
        self.assertNotIn('"--iter-time"', code)

    def test_persistence_floors(self):
        code = _code(PERSISTENCE)
        self.assertIn('"--pbkdf-force-iterations", "4"', code)
        self.assertIn('"--sector-size", "4096"', code)
        self.assertNotIn('"--iter-time"', code)
        sh = _code(PERSIST_SH)
        self.assertIn("--pbkdf-memory 524288", sh)
        self.assertIn("--pbkdf-force-iterations 4", sh)
        self.assertNotIn("--iter-time", sh)


if __name__ == "__main__":
    unittest.main()
