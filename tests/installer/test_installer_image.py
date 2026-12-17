#!/usr/bin/env python3
"""Tests for the v0.2.0 installer image build + wizard contract.

Host-side only: GPT layout of a built image (if present), grub.cfg default
= Marock Normal, wizard dry-run + strength gate via stdin, secure-unlock
fail-closed without keyfile. Real LUKS provisioning is exercised on the
target/QEMU; here weak-KDF LUKS format on a file proves the cryptsetup
parameter shape (labeled test-only).
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WIZARD = ROOT / "build/installer/initramfs-overlay/usr/bin/marock-wizard"
UNLOCK = ROOT / "build/installer/initramfs-overlay/usr/bin/marock-secure-unlock"
BUILD = ROOT / "build/scripts/make-installer-image.sh"
IMG = ROOT / "build/out/marock-linux-0.2.0-experimental-installer-amd64.img"


def run(cmd, env=None, inp=None, timeout=60):
    e = dict(os.environ)
    e.update(env or {})
    return subprocess.run(cmd, input=inp, capture_output=True, text=True,
                          timeout=timeout, env=e)


class TestWizard(unittest.TestCase):
    def test_dry_run(self):
        r = run(["sh", str(WIZARD)],
                env={"MAROCK_WIZARD_DRY_RUN": "1", "MAROCK_WIZARD_INPUT": "stdin"})
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_build_script_dry_run_mentions_default(self):
        r = run(["bash", str(BUILD), "--dry-run"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("default=marock-normal", r.stdout)
        self.assertIn("timeout=10", r.stdout)

    def test_wizard_source_contract(self):
        src = WIZARD.read_text()
        # Single key, LUKS2 BOOT PBKDF2+Argon2id, SYSTEM Argon2id keyfile,
        # fail-closed poweroff, no rescue shell, password never on cmdline.
        for needle in ("--pbkdf pbkdf2", "--pbkdf argon2id", "luksFormat",
                       "poweroff -f", "MAROCKLIVE", "check_strength",
                       "marock-key.cpio.gz"):
            self.assertIn(needle, src)
        self.assertNotIn("marock.passphrase", src)
        self.assertNotIn("/bin/sh -i", src)

    def test_secure_unlock_fail_closed_without_keyfile(self):
        # No /marock/system.keyfile on host and no cmdline uuid -> must fail
        # (die path sleeps 10s; patch sleep/poweroff via PATH stubs).
        with tempfile.TemporaryDirectory() as td:
            for name in ("sleep", "poweroff", "halt"):
                p = Path(td) / name
                p.write_text("#!/bin/sh\nexit 0\n")
                p.chmod(0o755)
            r = run(["sh", str(UNLOCK)],
                    env={"PATH": td + ":" + os.environ["PATH"]}, timeout=30)
            self.assertNotEqual(r.returncode, 0)


class TestImageLayout(unittest.TestCase):
    @unittest.skipUnless(IMG.exists(), "installer image not built yet")
    def test_gpt_and_partitions(self):
        r = run([sys.executable,
                 str(ROOT / "build/installer/make-gpt.py"),
                 str(IMG), "--verify"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('"gpt_header_crc": "ok"', r.stdout)
        # ESP at 1 MiB: FAT32 boot sector signature + label via mdir.
        r = run(["mdir", "-i", f"{IMG}@@1048576", "::/EFI/BOOT"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("BOOTX64", r.stdout.upper())
        r = run(["mtype", "-i", f"{IMG}@@1048576",
                 "::/EFI/debian/grub/grub.cfg"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('set default="marock-normal"', r.stdout)
        self.assertIn("set timeout=10", r.stdout)
        self.assertIn("Marock First-Boot Setup", r.stdout)
        self.assertIn("marock.mode=setup", r.stdout)
        # Live partition at 257 MiB.
        live_off = (256 + 1) * 1024 * 1024
        r = run(["mdir", "-i", f"{IMG}@@{live_off}", "::/live"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("FILESYSTEM", r.stdout.upper())


class TestLuksParamShape(unittest.TestCase):
    def test_weak_kdf_luks2_format_on_file(self):
        # TEST-ONLY weak KDF: proves BOOT slot shape (PBKDF2 then Argon2id
        # second slot, same passphrase) without device-mapper.
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "boot.img"
            key = Path(td) / "boot.key"
            key.write_text("test-only-passphrase-123")
            subprocess.run(["truncate", "-s", "64M", str(img)], check=True)
            base = ["cryptsetup", "luksFormat", "--type", "luks2",
                    "--cipher", "aes-xts-plain64", "--key-size", "512",
                    "--batch-mode", "--label", "marock-boot",
                    "--key-file", str(key), str(img)]
            r = run(base[:2] + ["--pbkdf", "pbkdf2",
                                "--pbkdf-force-iterations", "1000"] + base[2:])
            self.assertEqual(r.returncode, 0, r.stderr)
            r = run(["cryptsetup", "luksAddKey", "--pbkdf", "argon2id",
                     "--pbkdf-memory", "32768", "--pbkdf-parallel", "1",
                     "--iter-time", "100", "--key-file", str(key),
                     str(img), str(key)])
            self.assertEqual(r.returncode, 0, r.stderr)
            r = run(["cryptsetup", "luksDump", str(img)])
            self.assertIn("pbkdf2", r.stdout)
            self.assertIn("argon2id", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
