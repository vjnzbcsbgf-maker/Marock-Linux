#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests for the installer image build + wizard contract.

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
IMG = ROOT / "build/out/marock-linux-0.3.0-experimental-installer-amd64.img"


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
            for name in ("sleep", "halt"):
                p = Path(td) / name
                p.write_text("#!/bin/sh\nexit 0\n")
                p.chmod(0o755)
            # die() now loops poweroff forever (never returns to init);
            # the stub simulates a real poweroff by killing its parent.
            p = Path(td) / "poweroff"
            p.write_text("#!/bin/sh\nkill -9 $PPID\n")
            p.chmod(0o755)
            r = run(["sh", str(UNLOCK)],
                    env={"PATH": td + ":" + os.environ["PATH"]}, timeout=30)
            self.assertNotEqual(r.returncode, 0)


class TestWizardRedTeam(unittest.TestCase):
    """Wrong-disk / interruption / symlink / injection regressions.

    Behavioural tests source the wizard with MAROCK_WIZARD_SOURCE_ONLY
    (honoured only off a real setup boot) and exercise its guards;
    destructive-path invariants that need real block devices are
    pinned as source contracts.
    """

    def source_run(self, script, inp=None, timeout=30):
        return run(
            ["sh", "-c", '. "$1"; ' + script, "sh", str(WIZARD)],
            env={"MAROCK_WIZARD_SOURCE_ONLY": "1",
                 "MAROCK_WIZARD_INPUT": "stdin"},
            inp=inp, timeout=timeout)

    def test_source_only_defines_functions_without_running_main(self):
        r = self.source_run("command -v find_installer >/dev/null && echo ok")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ok", r.stdout)
        self.assertNotIn("MAROCK LINUX", r.stdout)

    def test_ask_answer_is_never_executed(self):
        with tempfile.TemporaryDirectory() as td:
            pwn = Path(td) / "pwned"
            payload = f"$(touch {pwn})`touch {pwn}`;touch {pwn}"
            r = self.source_run(
                'ask "x: " confirm; printf "%s" "$confirm"',
                inp=payload + "\n")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(payload, r.stdout)
            self.assertFalse(pwn.exists())

    def test_ask_eof_fails_closed_instead_of_looping(self):
        with tempfile.TemporaryDirectory() as td:
            for name in ("sleep", "poweroff", "halt"):
                p = Path(td) / name
                p.write_text("#!/bin/sh\nexit 0\n")
                p.chmod(0o755)
            r = self.source_run(
                f'PATH="{td}:$PATH"; ask "x: " confirm; echo SHOULD_NOT_REACH',
                inp="", timeout=20)
            self.assertNotEqual(r.returncode, 0)
            self.assertNotIn("SHOULD_NOT_REACH", r.stdout)

    def test_parent_disk_and_partition_dev(self):
        r = self.source_run(
            "parent_disk /dev/sda2; parent_disk /dev/nvme0n1p2; "
            "parent_disk /dev/mmcblk0p2; parent_disk /dev/vdb10; "
            "partition_dev /dev/sda 3; partition_dev /dev/nvme0n1 4; "
            "parent_disk /dev/loop0p1 && echo BAD-LOOP; "
            "parent_disk /dev/dm-0 && echo BAD-DM; "
            "parent_disk /dev/sda && echo BAD-WHOLE; echo done")
        self.assertEqual(r.returncode, 0, r.stderr)
        for line in ("/dev/sda", "/dev/nvme0n1", "/dev/mmcblk0",
                     "/dev/vdb", "/dev/sda3", "/dev/nvme0n1p4", "done"):
            self.assertIn(line, r.stdout)
        self.assertNotIn("BAD-", r.stdout)

    def test_numeric_and_uuid_injection_guards(self):
        r = self.source_run(
            "is_uint 2048 && echo uint-ok; "
            "is_uint 99999999999999999999 || echo uint-overflow-rejected; "
            "is_uint '2048;rm' || echo uint-injection-rejected; "
            "is_uint '' || echo uint-empty-rejected; "
            "valid_uuid 123e4567-e89b-12d3-a456-426614174000 && echo uuid-ok; "
            "valid_uuid 'x/y&z;rm -rf' || echo uuid-injection-rejected; "
            "valid_uuid '123e4567-e89b-12d3-a456-42661417400' "
            "|| echo uuid-short-rejected")
        self.assertEqual(r.returncode, 0, r.stderr)
        for needle in ("uint-ok", "uint-overflow-rejected",
                       "uint-injection-rejected", "uint-empty-rejected",
                       "uuid-ok", "uuid-injection-rejected",
                       "uuid-short-rejected"):
            self.assertIn(needle, r.stdout)

    def test_symlink_guards(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            target = td / "target"
            target.mkdir()
            link = td / "link"
            link.symlink_to(target, target_is_directory=True)
            secret_link = td / "secret-link"
            secret_link.symlink_to(td / "victim")
            src = td / "src.bin"
            src.write_bytes(b"x" * 100)
            src_link = td / "src-link"
            src_link.symlink_to(src)
            script = (
                f'private_dir "{link}" && echo BAD-DIR-LINK; '
                f'printf secret | write_secret_file "{secret_link}" '
                "&& echo BAD-SECRET-LINK; "
                f'copy_verified "{src_link}" "{td}/out1" 1 '
                "&& echo BAD-COPY-LINK; "
                f'copy_verified "{src}" "{td}/out2" 0 '
                "&& echo BAD-COPY-OVERSIZE; "
                f'copy_verified "{src}" "{td}/out3" 1 && echo copy-ok; '
                f'printf secret | write_secret_file "{td}/s1" '
                "&& echo secret-ok; "
                f'printf again | write_secret_file "{td}/s1" '
                "&& echo BAD-SECRET-EXISTS; echo done")
            r = self.source_run(script)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("BAD-", r.stdout)
            self.assertIn("copy-ok", r.stdout)
            self.assertIn("secret-ok", r.stdout)
            self.assertFalse((td / "victim").exists())
            self.assertEqual((td / "s1").stat().st_mode & 0o777, 0o600)

    def test_strength_rejects_printed_example(self):
        r = self.source_run(
            "check_strength 'rio-taza-orbita-47-limon' && echo BAD-EXAMPLE; "
            "check_strength 'correct horse battery staple 9' "
            "&& echo strong-ok")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("BAD-", r.stdout)
        self.assertIn("strong-ok", r.stdout)

    def test_strength_rejects_non_ascii_and_edge_spaces(self):
        # TTY/GRUB keyboard is US: an accent/ene accepted at setup
        # would lock the user out at the cryptodisk prompt.
        r = self.source_run(
            "check_strength 'contrasena-segura-12345' && echo ascii-ok; "
            "check_strength 'contrase\303\261a-segura-12345' "
            "&& echo BAD-ENE; "
            "check_strength ' leading-space-pass-123' && echo BAD-LEAD; "
            "check_strength 'trailing-space-pass-123 ' && echo BAD-TRAIL; "
            "echo done")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ascii-ok", r.stdout)
        self.assertNotIn("BAD-", r.stdout)

    def test_wipe_signatures_behaviour_with_stubs(self):
        # Stale LUKS surviving the wipe must fail; clean (isLuks rc=1)
        # must pass; isLuks error rc!=0,1 must fail closed.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            for name, body in (
                ("dd", "#!/bin/sh\nexit 0\n"),
                ("blockdev", "#!/bin/sh\nexit 0\n"),
                ("wipefs", "#!/bin/sh\nexit 0\n"),
                ("cryptsetup", "#!/bin/sh\nexit ${STUB_ISLUKS_RC:-1}\n"),
            ):
                f = td / name
                f.write_text(body)
                f.chmod(0o755)
            script = (
                f'PATH="{td}:$PATH"; '
                "verify_new_partition() { return 0; }; "
                "STUB_ISLUKS_RC=1; export STUB_ISLUKS_RC; "
                "wipe_partition_signatures /dev/sdb4 MAROCK-SYSTEM 4096 "
                "&& echo clean-ok; "
                "STUB_ISLUKS_RC=0; "
                "wipe_partition_signatures /dev/sdb4 MAROCK-SYSTEM 4096 "
                "|| echo stale-rejected-$VERIFY_REASON; "
                "STUB_ISLUKS_RC=2; "
                "wipe_partition_signatures /dev/sdb4 MAROCK-SYSTEM 4096 "
                "|| echo error-rejected-$VERIFY_REASON; echo done")
            r = self.source_run(script)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("clean-ok", r.stdout)
            self.assertIn("stale-rejected-stale-luks-survived-wipe",
                          r.stdout)
            self.assertIn("error-rejected-isluks-check-failed-2", r.stdout)

    def test_destructive_source_contract(self):
        src = WIZARD.read_text()
        # No global label resolution for destructive targets: devices
        # are derived from the one validated disk.
        self.assertNotIn("blkid -t PARTLABEL", src)
        self.assertNotIn("blkid -L", src)
        self.assertIn('partition_dev "${disk}" 3', src)
        self.assertIn("mas de una particion MAROCKLIVE", src)
        self.assertIn("MAROCK-ESP", src)
        self.assertIn("MAROCK-LIVE", src)
        # No eval, no password on argv, no test hooks on setup boot.
        self.assertNotIn("eval ", src)
        self.assertNotIn("pass:${boot_pass}", src)
        self.assertIn("marock.mode=setup", src)
        self.assertIn("TEST_MODE", src)
        # Interruption cannot drop back into init.
        self.assertIn("trap '' INT QUIT TSTP HUP TERM", src)
        self.assertIn("poweroff_forever", src)
        # Identity re-checked after CREATE, before partitioning.
        self.assertLess(src.index("revalidate_installer\n"),
                        src.index('provision_partitions "${disk}"'))
        # Every luksFormat target verified immediately beforehand.
        self.assertGreaterEqual(src.count("verify_new_partition"), 6)
        self.assertIn("cryptsetup isLuks", src)
        # Keycpio copy of the SYSTEM keyfile is shredded too.
        self.assertIn("keycpio/marock/system.keyfile", src)
        self.assertIn("cleanup_secrets", src)
        # ESP update failure is fatal, never a silent SETUP COMPLETE.
        self.assertIn("_cfg_updated", src)
        self.assertLess(src.index("_cfg_updated"),
                        src.rindex("SETUP COMPLETE"))
        # Partial-state honesty.
        self.assertIn("PHASE=partitioning", src)
        # Stale LUKS header at reused offset must be wiped, not fail
        # identity (Lenovo 2026-12-17: sectors exact, SETUP FAILED).
        self.assertIn("wipe_partition_signatures", src)
        self.assertIn("stale-luks-survived-wipe", src)
        self.assertIn("VERIFY_REASON", src)
        # Interrupted install can be cleaned in place with BORRAR.
        self.assertIn("offer_interrupted_cleanup", src)
        self.assertIn('"BORRAR"', src)
        self.assertIn("marock-provisioned.txt", src)
        # All three partitions wiped, before the first luksFormat:
        # deleting a call must break this test (Lenovo regression).
        self.assertEqual(
            src.count('wipe_partition_signatures "${'), 3)
        self.assertLess(src.rindex('wipe_partition_signatures "${'),
                        src.index("cryptsetup luksFormat"))
        # Marker check fail-closed (rc 2 = unreadable ESP), interrupted
        # finalizing retry replaces a previous cryptomount UUID,
        # persistence size rejects octal-looking leading zeros,
        # key-cpio content verified (no masked pipeline).
        self.assertIn("_marker_rc", src)
        self.assertIn("cryptomount -u [0-9a-fA-F-]", src)
        self.assertIn("Sin ceros a la izquierda", src)
        self.assertIn("grep -qx 'marock/system.keyfile'", src)
        self.assertIn("CLEANED_INTERRUPTED", src)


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
