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
import shutil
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
        # No keyfile and no cmdline uuid -> must fail closed. The script
        # pins PATH in production, so stubs go through the test hook
        # (honoured only off a real marock.mode=secure boot).
        with tempfile.TemporaryDirectory() as td:
            for name in ("sleep", "halt"):
                p = Path(td) / name
                p.write_text("#!/bin/sh\nexit 0\n")
                p.chmod(0o755)
            # die() loops poweroff forever (never returns to init);
            # the stub simulates a real poweroff by killing its parent.
            p = Path(td) / "poweroff"
            p.write_text("#!/bin/sh\nkill -9 $PPID\n")
            p.chmod(0o755)
            cmdline = Path(td) / "cmdline"
            cmdline.write_text("boot=live marock.mode=secure\n")
            r = run(["sh", str(UNLOCK)],
                    env={"MAROCK_SECURE_UNLOCK_TEST": "1",
                         "MAROCK_TEST_BIN": td,
                         "MAROCK_TEST_CMDLINE_FILE": str(cmdline),
                         "MAROCK_TEST_KEYFILE": str(Path(td) / "absent")},
                    timeout=30)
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
            "check_strength 'frase-segura-12345-x' && echo ascii-ok; "
            "check_strength 'contrase\303\261a-segura-12345' "
            "&& echo BAD-ENE; "
            "check_strength ' leading-space-pass-123' && echo BAD-LEAD; "
            "check_strength 'trailing-space-pass-123 ' && echo BAD-TRAIL; "
            "echo done")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ascii-ok", r.stdout)
        self.assertNotIn("BAD-", r.stdout)

    def test_strength_rejects_patterns_and_repetition(self):
        r = self.source_run(
            "check_strength 'abcabcabcabcabcabcab' && echo BAD-REPEAT; "
            "check_strength 'aaaaaaaaaaaaaa1!A' && echo BAD-DOMINANT; "
            "check_strength 'abcdefghijklmnop1!' && echo BAD-SEQUENCE; "
            "check_strength 'p4ssw0rd-segura-12345' && echo BAD-LEET; "
            "check_strength 'luna luna luna luna luna' "
            "&& echo BAD-SAME-WORD; "
            "check_strength 'zorro-niebla-cobre-7391-luna' "
            "&& echo phrase-ok; echo done")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("BAD-", r.stdout)
        self.assertIn("phrase-ok", r.stdout)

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
                "cat() { echo 8388608; }; "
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

    def test_wipe_overwrites_whole_partition_interior(self):
        # Regression (audit 300, P1): zeroing only first/last 16MiB
        # left old plaintext readable raw in the interior of
        # BOOT/SYSTEM/PERSIST, because luksFormat does not encrypt
        # unwritten sectors. Seed a pattern across a 64MiB stand-in
        # (middle included) and require every byte gone after wipe.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            for name, body in (
                ("blockdev", "#!/bin/sh\nexit 0\n"),
                ("wipefs", "#!/bin/sh\nexit 0\n"),
                ("cryptsetup", "#!/bin/sh\nexit 1\n"),
            ):
                f = td / name
                f.write_text(body)
                f.chmod(0o755)
            part = td / "part.bin"
            part.write_bytes(b"MAROCK-OLD-PLAINTEXT" * (64 * 1024 * 1024 // 20))
            script = (
                f'PATH="{td}:$PATH"; '
                "cat() { echo 131072; }; "  # 64MiB in 512B sectors
                "verify_new_partition() { return 0; }; "
                "blkid_value() { printf ''; }; "
                f'wipe_partition_signatures "{part}" MAROCK-SYSTEM 64 '
                "&& echo wipe-ok || echo wipe-failed-$VERIFY_REASON")
            r = self.source_run(script, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("wipe-ok", r.stdout)
            data = part.read_bytes()
            self.assertEqual(len(data), 64 * 1024 * 1024)
            self.assertNotIn(b"MAROCK-OLD-PLAINTEXT", data)
            self.assertEqual(data.count(0), len(data))
        # The summary must keep the honest flash limit, not promise
        # physical erasure of a reused stick.
        src = WIZARD.read_text()
        self.assertIn("wear-leveling", src)
        self.assertNotIn("count=16", src)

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


class TestWizardInterruptedCleanup(unittest.TestCase):
    """Behavioural BORRAR / validate / find / revalidate / provision.

    Audit 300 (P1): these paths only had source-text asserts; the
    Lenovo 2026-12-17 recovery route never ran in the suite. The
    wizard is sourced (source-only hook, off a setup boot) with
    is_block_dev/blkid_value/esp_has_marker/disk_identity overridden
    and parted & friends stubbed on PATH logging every call, so a
    refusal can be proven to issue ZERO `parted rm` and the happy
    path to delete exactly p5,p4,p3 in that order. No real device
    is ever named: the fake disk is /dev/sdz and parted is a stub.
    """

    DEFAULT_BLKID = {
        ("/dev/sdz1", "PARTLABEL"): "MAROCK-ESP",
        ("/dev/sdz1", "LABEL"): "MAROCKESP",
        ("/dev/sdz1", "TYPE"): "vfat",
        ("/dev/sdz1", "UUID"): "1111-2222",
        ("/dev/sdz2", "PARTLABEL"): "MAROCK-LIVE",
        ("/dev/sdz2", "LABEL"): "MAROCKLIVE",
        ("/dev/sdz2", "TYPE"): "vfat",
        # Real FAT serial shape (mformat -N 4d41524c), not a UUID.
        ("/dev/sdz2", "UUID"): "4D41-524C",
        ("/dev/sdz3", "PARTLABEL"): "MAROCK-BOOT",
        ("/dev/sdz4", "PARTLABEL"): "MAROCK-SYSTEM",
        ("/dev/sdz5", "PARTLABEL"): "MAROCK-PERSIST",
    }
    PARTED_FREE = (
        "BYT;\n"
        "/dev/sdz:15259MiB:scsi:512:512:gpt:Fake:;\n"
        "1:1MiB:257MiB:256MiB:fat32:MAROCK-ESP:;\n"
        "2:257MiB:2817MiB:2560MiB:fat32:MAROCK-LIVE:;\n"
        ":2817MiB:15259MiB:12442MiB:free;\n")

    def run_case(self, body, inp=None, parts="1 2 3 4 5",
                 blkid=None, marker_rc=1, identity="SERIAL1",
                 live_list="/dev/sdz2", esp_list="/dev/sdz1",
                 parted_free=None, flip_identity_on_rm=None):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        td = Path(td.name)
        log = td / "calls.log"
        log.write_text("")
        parts_file = td / "parts"
        parts_file.write_text(parts + "\n")
        ident_file = td / "identity"
        ident_file.write_text(identity)
        free_file = td / "parted-free"
        free_file.write_text(parted_free or self.PARTED_FREE)
        stub = td / "bin"
        stub.mkdir()
        parted = stub / "parted"
        parted.write_text(
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "args = sys.argv[1:]\n"
            "with open(os.environ['LOG'], 'a') as fh:\n"
            "    fh.write('parted ' + ' '.join(args) + '\\n')\n"
            "if 'print' in args:\n"
            "    sys.stdout.write(open(os.environ['FREE_FILE']).read())\n"
            "elif 'rm' in args:\n"
            "    n = args[args.index('rm') + 1]\n"
            "    pf = os.environ['PARTS_FILE']\n"
            "    left = [p for p in open(pf).read().split() if p != n]\n"
            "    open(pf, 'w').write(' '.join(left) + '\\n')\n"
            "    if os.environ.get('FLIP_ON_RM') == n:\n"
            "        open(os.environ['IDENT_FILE'], 'w').write('CHANGED')\n")
        parted.chmod(0o755)
        for name in ("sgdisk", "fdisk", "partprobe", "blockdev",
                     "udevadm", "sleep"):
            f = stub / name
            f.write_text("#!/bin/sh\nexit 0\n")
            f.chmod(0o755)
        values = dict(self.DEFAULT_BLKID)
        values.update(blkid or {})
        cases = "".join(
            f'        "{dev}:{tag}") printf %s "{val}" ;;\n'
            for (dev, tag), val in sorted(values.items()))
        script = (
            f'PATH="{stub}:$PATH"; export PATH\n'
            f'LOG="{log}"; PARTS_FILE="{parts_file}"\n'
            f'IDENT_FILE="{ident_file}"; FREE_FILE="{free_file}"\n'
            f'FLIP_ON_RM="{flip_identity_on_rm or ""}"\n'
            "export LOG PARTS_FILE IDENT_FILE FREE_FILE FLIP_ON_RM\n"
            'die() { printf "DIE:%s\\n" "$*"; exit 99; }\n'
            'say() { printf "%s\\n" "$*"; }\n'
            "TARGET_DISK=/dev/sdz; ESP_DEV=/dev/sdz1; LIVE_DEV=/dev/sdz2\n"
            "is_block_dev() {\n"
            '    [ "$1" = /dev/sdz ] && return 0\n'
            '    case "$1" in /dev/sdz[0-9])\n'
            "        _want=\"${1#/dev/sdz}\"\n"
            '        grep -qw "$_want" "$PARTS_FILE" ;;\n'
            "    *) return 1 ;;\n    esac\n}\n"
            "blkid_value() {\n    case \"$1:$2\" in\n"
            + cases +
            '        *) printf "" ;;\n    esac\n}\n'
            f"esp_has_marker() {{ return {marker_rc}; }}\n"
            "disk_identity() { printf 'sectors=31264768 removable=1 "
            "model=Fake serial=%s esp_uuid=1111-2222 "
            "live_uuid=4D41-524C\\n' \"$(cat \"$IDENT_FILE\")\"; }\n"
            "label_devices() {\n    case \"$1\" in\n"
            f'        MAROCKLIVE) printf "%s\\n" {live_list} ;;\n'
            f'        MAROCKESP) printf "%s\\n" {esp_list} ;;\n'
            "    esac\n}\n"
            + body)
        r = run(["sh", "-c", '. "$1"; ' + script, "sh", str(WIZARD)],
                env={"MAROCK_WIZARD_SOURCE_ONLY": "1",
                     "MAROCK_WIZARD_INPUT": "stdin"},
                inp=inp, timeout=30)
        return r, log.read_text()

    def test_borrar_happy_deletes_5_4_3_in_order(self):
        r, log = self.run_case(
            'offer_interrupted_cleanup; echo "rc=$? cleaned=$CLEANED_INTERRUPTED"',
            inp="BORRAR\n")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("rc=0 cleaned=1", r.stdout)
        self.assertEqual(
            [l for l in log.splitlines() if " rm " in l],
            ["parted -s /dev/sdz rm 5",
             "parted -s /dev/sdz rm 4",
             "parted -s /dev/sdz rm 3"])

    def test_borrar_refusals_issue_no_parted_rm(self):
        cases = [
            # (kwargs, body, inp, expected marker)
            (dict(), "offer_interrupted_cleanup", "borrar\n",
             "DIE:cancelado"),
            (dict(), "offer_interrupted_cleanup", "\n",
             "DIE:cancelado"),
            (dict(marker_rc=0), "offer_interrupted_cleanup", "BORRAR\n",
             "ya esta aprovisionada"),
            (dict(marker_rc=2), "offer_interrupted_cleanup", "BORRAR\n",
             "no se pudo leer la ESP"),
            (dict(blkid={("/dev/sdz4", "PARTLABEL"): "OTRA-COSA"}),
             'offer_interrupted_cleanup; echo "rc=$?"', "",
             "rc=1"),
            (dict(parts="1 2 3 4 5 6"),
             'offer_interrupted_cleanup; echo "rc=$?"', "",
             "rc=1"),
            (dict(parts="1 2"),
             'offer_interrupted_cleanup; echo "rc=$?"', "",
             "rc=1"),
        ]
        for kwargs, body, inp, marker in cases:
            with self.subTest(marker=marker, kwargs=str(kwargs)):
                r, log = self.run_case(body, inp=inp, **kwargs)
                self.assertIn(marker, r.stdout)
                self.assertNotIn(" rm ", log)

    def test_borrar_identity_swap_mid_loop_stops(self):
        # Stick swapped after p5 was removed: p4/p3 must survive.
        r, log = self.run_case(
            "offer_interrupted_cleanup", inp="BORRAR\n",
            flip_identity_on_rm="5")
        self.assertEqual(r.returncode, 99, r.stdout)
        self.assertIn("la identidad de la USB cambio", r.stdout)
        self.assertEqual(
            [l for l in log.splitlines() if " rm " in l],
            ["parted -s /dev/sdz rm 5"])

    def test_find_installer_rejects_duplicate_labels(self):
        for kwargs, marker in (
                (dict(live_list="/dev/sdz2 /dev/sdy2"),
                 "mas de una particion MAROCKLIVE"),
                (dict(esp_list="/dev/sdz1 /dev/sdy1"),
                 "mas de una particion MAROCKESP")):
            with self.subTest(marker=marker):
                r, log = self.run_case("find_installer", **kwargs)
                self.assertEqual(r.returncode, 99, r.stdout)
                self.assertIn(marker, r.stdout)
                self.assertNotIn(" rm ", log)

    def test_find_installer_clean_and_interrupted(self):
        r, log = self.run_case(
            'find_installer; echo "disk=$TARGET_DISK id=$DISK_IDENTITY"',
            parts="1 2")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("disk=/dev/sdz", r.stdout)
        self.assertIn("serial=SERIAL1", r.stdout)
        self.assertNotIn(" rm ", log)
        # Interrupted stick, BORRAR typed: cleanup then re-validate
        # with ALLOW_INTERRUPTED=0 must pass on the 2-partition disk.
        r, log = self.run_case(
            'find_installer; echo "ok cleaned=$CLEANED_INTERRUPTED"',
            inp="BORRAR\n")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("ok cleaned=1", r.stdout)
        self.assertEqual(log.count(" rm "), 3)

    def test_validate_installer_rejects_foreign_layout(self):
        cases = [
            (dict(parts="1 2 3"), "ya existe la particion 3"),
            (dict(blkid={("/dev/sdz1", "PARTLABEL"): "EFI"}),
             "no tiene PARTLABEL MAROCK-ESP"),
            (dict(blkid={("/dev/sdz2", "LABEL"): "TAILS"}),
             "no tiene LABEL MAROCKLIVE"),
            (dict(blkid={("/dev/sdz2", "TYPE"): "ext4"}),
             "MAROCKLIVE no es vfat"),
        ]
        for kwargs, marker in cases:
            with self.subTest(marker=marker):
                r, _ = self.run_case(
                    "ALLOW_INTERRUPTED=0 validate_installer", **kwargs)
                self.assertEqual(r.returncode, 99, r.stdout)
                self.assertIn(marker, r.stdout)

    def test_revalidate_installer_identity_change(self):
        body = ('DISK_IDENTITY="$(disk_identity)"; '
                'printf CHANGED > "$IDENT_FILE"; revalidate_installer')
        r, _ = self.run_case(body, parts="1 2")
        self.assertEqual(r.returncode, 99, r.stdout)
        self.assertIn("la identidad de la USB cambio durante", r.stdout)
        body = ('DISK_IDENTITY="$(disk_identity)"; revalidate_installer; '
                'echo revalidated')
        r, _ = self.run_case(body, parts="1 2")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("revalidated", r.stdout)

    def test_free_mib_and_provision_partitions_plan(self):
        r, log = self.run_case(
            'free_mib /dev/sdz; provision_partitions /dev/sdz 2048; '
            'echo "rc=$?"', parts="1 2")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("12442", r.stdout)
        self.assertIn("rc=0", r.stdout)
        mkparts = [l for l in log.splitlines() if "mkpart" in l]
        self.assertEqual(mkparts, [
            "parted -s /dev/sdz mkpart MAROCK-BOOT 2817MiB 3329MiB",
            "parted -s /dev/sdz mkpart MAROCK-SYSTEM 3329MiB 7425MiB",
            "parted -s /dev/sdz mkpart MAROCK-PERSIST 7425MiB 9473MiB"])

    def test_provision_partitions_refuses_before_first_mkpart(self):
        small = self.PARTED_FREE.replace(
            ":2817MiB:15259MiB:12442MiB:free;",
            ":2817MiB:6000MiB:3183MiB:free;")
        cases = [
            dict(parts="1 2", parted_free=small),   # plan does not fit
            dict(parts="1 2 3"),                    # p3 already exists
        ]
        for kwargs in cases:
            with self.subTest(kwargs=str(kwargs)):
                r, log = self.run_case(
                    'provision_partitions /dev/sdz 2048; echo "rc=$?"',
                    **kwargs)
                self.assertIn("rc=1", r.stdout)
                self.assertNotIn("mkpart", log)
        r, log = self.run_case(
            'provision_partitions /dev/sdy 0; echo "rc=$?"', parts="1 2")
        self.assertIn("rc=1", r.stdout)
        self.assertNotIn("mkpart", log)

    def test_summary_warns_unassigned_space_not_wiped(self):
        # G-32 honesty: full-partition overwrite must not imply the
        # unassigned remainder of a reused stick was erased.
        src = WIZARD.read_text()
        self.assertIn("puede conservar datos viejos recuperables", src)
        self.assertIn("no se promete su borrado", src)


VERITY_STUB = """#!/usr/bin/env python3
# Test-only veritysetup stand-in: deterministic root hash over
# salt+data, tree = root hash repeated. Proves the wizard's contract
# (params, padding, manifest, signing, fail-closed); real veritysetup
# is exercised by encryption/authenticated-boot/tests.
import hashlib
import os
import sys

args = sys.argv[1:]
cmd, opts, pos = args[0], {}, []
for a in args[1:]:
    if a.startswith("--") and "=" in a:
        k, v = a[2:].split("=", 1)
        opts[k] = v
    elif a.startswith("--"):
        opts[a[2:]] = "1"
    else:
        pos.append(a)
if os.environ.get("STUB_VERITY_FAIL") == cmd:
    sys.exit(1)
assert opts.get("hash") == "sha256", opts
assert opts.get("no-superblock") == "1", opts
assert opts.get("data-block-size") == "4096", opts
assert opts.get("hash-block-size") == "4096", opts
data = open(pos[0], "rb").read()
assert len(data) == int(opts["data-blocks"]) * 4096, len(data)
root = hashlib.sha256(bytes.fromhex(opts["salt"]) + data).hexdigest()
if cmd == "format":
    assert opts.get("format") == "1", opts
    open(pos[1], "wb").write(bytes.fromhex(root) * 4)
    print("Root hash:\\t" + root)
elif cmd == "verify":
    ok = pos[2] == root and open(pos[1], "rb").read() == \\
        bytes.fromhex(root) * 4
    sys.exit(0 if ok else 1)
else:
    sys.exit(2)
"""


class TestWizardVerity(unittest.TestCase):
    """dm-verity tree + signed manifest v2 generated by the wizard.

    Per-install Ed25519 key: generated on BOOT, private half only
    there (0600), public half also in the key cpio. Real OpenSSL
    signing; veritysetup stubbed (absent on the test host).
    """

    def source_run(self, script, timeout=60):
        return run(
            ["sh", "-c", '. "$1"; ' + script, "sh", str(WIZARD)],
            env={"MAROCK_WIZARD_SOURCE_ONLY": "1",
                 "MAROCK_WIZARD_INPUT": "stdin"},
            timeout=timeout)

    def fixture(self, td):
        td = Path(td)
        stub = td / "bin"
        stub.mkdir()
        vs = stub / "veritysetup"
        vs.write_text(VERITY_STUB)
        vs.chmod(0o755)
        system = td / "system"
        (system / "live").mkdir(parents=True)
        # Non-multiple of 4096: wizard must pad before covering it.
        (system / "live" / "filesystem.squashfs").write_bytes(
            b"marock-squashfs" * 1000)
        boot = td / "boot"
        boot.mkdir()
        return stub, system, boot

    def provision(self, stub, system, boot, extra=""):
        return self.source_run(
            f'PATH="{stub}:$PATH"; {extra} '
            f'verity_provision "{system}" "{boot}" '
            "&& echo provision-ok || echo provision-failed; "
            'echo "root=$VERITY_ROOT_HASH"')

    def test_provision_pads_signs_and_key_only_in_boot(self):
        import hashlib
        with tempfile.TemporaryDirectory() as td:
            stub, system, boot = self.fixture(td)
            r = self.provision(stub, system, boot)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("provision-ok", r.stdout)
            squashfs = system / "live" / "filesystem.squashfs"
            tree = system / "live" / "filesystem.verity"
            manifest = system / "manifest"
            sig = system / "manifest.sig"
            priv = boot / "marock-verity-signing.key"
            pub = boot / "marock-verity.pubkey.pem"
            for p in (tree, manifest, sig, priv, pub):
                self.assertTrue(p.is_file(), p)
            # Private key exists ONLY in BOOT, 0600; nothing key-like
            # anywhere in SYSTEM.
            self.assertEqual(priv.stat().st_mode & 0o777, 0o600)
            self.assertEqual(
                [str(p) for p in Path(td).rglob("*.key")], [str(priv)])
            # Padded to whole blocks; manifest v2 exact contract.
            size = squashfs.stat().st_size
            self.assertEqual(size % 4096, 0)
            fields = dict(line.split("=", 1) for line in
                          manifest.read_text().splitlines())
            self.assertEqual(set(fields), {
                "MAROCK_MANIFEST_VERSION", "RELEASE", "SECURITY_VERSION",
                "SQUASHFS_PATH", "VERITY_PATH", "VERITY_ROOT_HASH",
                "VERITY_SALT_HEX", "VERITY_DATA_BLOCKS",
                "VERITY_DATA_BLOCK_SIZE", "VERITY_HASH_BLOCK_SIZE",
                "VERITY_SUPERBLOCK", "SQUASHFS_SIZE", "VERITY_SIZE",
                "SQUASHFS_SHA256"})
            self.assertEqual(fields["MAROCK_MANIFEST_VERSION"], "2")
            self.assertEqual(fields["RELEASE"], "per-install-1")
            self.assertEqual(fields["SECURITY_VERSION"], "1")
            self.assertEqual(fields["VERITY_SUPERBLOCK"], "0")
            self.assertEqual(int(fields["SQUASHFS_SIZE"]), size)
            self.assertEqual(int(fields["VERITY_DATA_BLOCKS"]) * 4096,
                             size)
            self.assertEqual(int(fields["VERITY_SIZE"]),
                             tree.stat().st_size)
            self.assertEqual(
                fields["SQUASHFS_SHA256"],
                hashlib.sha256(squashfs.read_bytes()).hexdigest())
            self.assertIn("root=" + fields["VERITY_ROOT_HASH"], r.stdout)
            # Raw Ed25519 signature, verifiable with the BOOT pubkey.
            self.assertEqual(sig.stat().st_size, 64)
            ok = run(["openssl", "pkeyutl", "-verify", "-pubin",
                      "-inkey", str(pub), "-rawin", "-in", str(manifest),
                      "-sigfile", str(sig)])
            self.assertEqual(ok.returncode, 0, ok.stderr)
            # Tampered manifest: signature must fail.
            manifest.write_bytes(manifest.read_bytes() + b"#x\n")
            bad = run(["openssl", "pkeyutl", "-verify", "-pubin",
                       "-inkey", str(pub), "-rawin", "-in", str(manifest),
                       "-sigfile", str(sig)])
            self.assertNotEqual(bad.returncode, 0)
            # Tampered squashfs byte: verity verify must fail.
            data = bytearray(squashfs.read_bytes())
            data[0] ^= 0xFF
            squashfs.write_bytes(bytes(data))
            tampered = run(
                [str(stub / "veritysetup"), "verify", "--hash=sha256",
                 "--data-block-size=4096", "--hash-block-size=4096",
                 "--data-blocks=" + fields["VERITY_DATA_BLOCKS"],
                 "--salt=" + fields["VERITY_SALT_HEX"], "--no-superblock",
                 str(squashfs), str(tree), fields["VERITY_ROOT_HASH"]])
            self.assertNotEqual(tampered.returncode, 0)

    def test_format_or_verify_failure_is_fail_closed(self):
        for fail_at in ("format", "verify"):
            with tempfile.TemporaryDirectory() as td:
                stub, system, boot = self.fixture(td)
                r = self.provision(
                    stub, system, boot,
                    extra=f"STUB_VERITY_FAIL={fail_at}; "
                          "export STUB_VERITY_FAIL;")
                self.assertIn("provision-failed", r.stdout)
                self.assertNotIn("provision-ok", r.stdout)
                # Nothing signed, no key minted for an unverified tree.
                self.assertFalse((system / "manifest").exists())
                self.assertFalse((system / "manifest.sig").exists())
                self.assertFalse(
                    (boot / "marock-verity-signing.key").exists())
                self.assertFalse(
                    (boot / "marock-verity.pubkey.pem").exists())

    def test_preflight_and_planted_output_refusal(self):
        with tempfile.TemporaryDirectory() as td:
            stub, system, boot = self.fixture(td)
            r = self.source_run(
                f'PATH="{stub}:$PATH"; verity_preflight '
                "&& echo preflight-ok; "
                "PATH=/nonexistent; verity_preflight "
                "&& echo BAD-PREFLIGHT || echo preflight-fail-closed")
            self.assertIn("preflight-ok", r.stdout)
            self.assertIn("preflight-fail-closed", r.stdout)
            self.assertNotIn("BAD-", r.stdout)
            # Planted manifest symlink: refuse, never follow it.
            victim = Path(td) / "victim"
            (system / "manifest").symlink_to(victim)
            r = self.provision(stub, system, boot)
            self.assertIn("provision-failed", r.stdout)
            self.assertFalse(victim.exists())
            self.assertFalse(
                (boot / "marock-verity-signing.key").exists())

    def test_planted_key_and_wrong_key_refused(self):
        # Planted private-key symlink in BOOT: refuse, never follow it
        # (the signing key must be minted by the wizard, only in BOOT).
        with tempfile.TemporaryDirectory() as td:
            stub, system, boot = self.fixture(td)
            victim = Path(td) / "victim-key"
            (boot / "marock-verity-signing.key").symlink_to(victim)
            r = self.provision(stub, system, boot)
            self.assertIn("provision-failed", r.stdout)
            self.assertFalse(victim.exists())
            self.assertFalse((system / "manifest.sig").exists())
        # Stale private key from another install: refuse, untouched.
        with tempfile.TemporaryDirectory() as td:
            stub, system, boot = self.fixture(td)
            stale = boot / "marock-verity-signing.key"
            stale.write_text("stale-key-from-another-install")
            r = self.provision(stub, system, boot)
            self.assertIn("provision-failed", r.stdout)
            self.assertEqual(stale.read_text(),
                             "stale-key-from-another-install")
            self.assertFalse((system / "manifest.sig").exists())
        # Symlinked squashfs input: refuse, no key minted.
        with tempfile.TemporaryDirectory() as td:
            stub, system, boot = self.fixture(td)
            real = Path(td) / "real.squashfs"
            real.write_bytes(b"x" * 5000)
            squashfs = system / "live" / "filesystem.squashfs"
            squashfs.unlink()
            squashfs.symlink_to(real)
            r = self.provision(stub, system, boot)
            self.assertIn("provision-failed", r.stdout)
            self.assertFalse(
                (boot / "marock-verity-signing.key").exists())
        # A manifest re-signed with any other key must not verify
        # against the BOOT public key (and vice versa).
        with tempfile.TemporaryDirectory() as td:
            stub, system, boot = self.fixture(td)
            r = self.provision(stub, system, boot)
            self.assertIn("provision-ok", r.stdout)
            manifest = system / "manifest"
            sig = system / "manifest.sig"
            pub = boot / "marock-verity.pubkey.pem"
            other_priv = Path(td) / "other.key"
            other_pub = Path(td) / "other.pub"
            other_sig = Path(td) / "other.sig"
            for cmd in (
                    ["openssl", "genpkey", "-algorithm", "ED25519",
                     "-out", str(other_priv)],
                    ["openssl", "pkey", "-in", str(other_priv),
                     "-pubout", "-out", str(other_pub)],
                    ["openssl", "pkeyutl", "-sign", "-inkey",
                     str(other_priv), "-rawin", "-in", str(manifest),
                     "-out", str(other_sig)]):
                self.assertEqual(run(cmd).returncode, 0, cmd)
            for inkey, sigfile in ((pub, other_sig), (other_pub, sig)):
                bad = run(["openssl", "pkeyutl", "-verify", "-pubin",
                           "-inkey", str(inkey), "-rawin",
                           "-in", str(manifest),
                           "-sigfile", str(sigfile)])
                self.assertNotEqual(bad.returncode, 0)
            # Cross-contract: the real initramfs gate parser accepts
            # the wizard manifest with the BOOT pubkey, and refuses it
            # after a one-byte tamper (fail-closed, return action).
            gate_lib = ROOT / "initramfs/lib/marock-common.sh"
            gate_env = {
                "MAROCK_SYSTEM_MOUNT": str(system),
                "MAROCK_PUBKEY_PATH": str(pub),
                "MAROCK_FAIL_ACTION": "return",
                "MAROCK_STATE_DIR": td,
            }
            ok = run(["sh", "-c",
                      '. "$1"; marock_verify_manifest '
                      '&& echo gate-ok || echo gate-failed',
                      "sh", str(gate_lib)], env=gate_env)
            self.assertIn("gate-ok", ok.stdout, ok.stdout + ok.stderr)
            manifest.write_bytes(manifest.read_bytes() + b"#x\n")
            bad = run(["sh", "-c",
                       '. "$1"; marock_verify_manifest '
                       '&& echo gate-ok || echo gate-failed',
                       "sh", str(gate_lib)], env=gate_env)
            self.assertIn("gate-failed", bad.stdout)
            self.assertNotIn("gate-ok", bad.stdout)

    def test_wiring_source_contract(self):
        src = WIZARD.read_text()
        # Preflight before the destructive partitioning; provision
        # before the ESP marker and SETUP COMPLETE (fail-closed).
        self.assertLess(src.index("verity_preflight \\\n"),
                        src.index('provision_partitions "${disk}"'))
        self.assertLess(src.index("verity_provision /run/marock-system"),
                        src.rindex("marock-provisioned.txt"))
        self.assertLess(src.index("verity_provision /run/marock-system"),
                        src.rindex("SETUP COMPLETE"))
        # BOOT grub entry demands verity+manifest; pubkey rides the
        # key cpio, private key never does.
        self.assertIn("marock.require_verity=1 "
                      "marock.require_manifest=1", src)
        self.assertIn("marock/verity.pubkey.pem", src)
        self.assertNotIn("marock/marock-verity-signing.key", src)
        self.assertNotIn("--ignore-corruption", src)
        self.assertIn("--no-superblock", src)
        r = self.source_run(
            "boot_pass='test-only-passphrase-123'; "
            "write_boot_grub_cfg "
            "123e4567-e89b-12d3-a456-426614174000")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("marock.require_verity=1 "
                      "marock.require_manifest=1", r.stdout)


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


class TestLenovoCi25Patches(unittest.TestCase):
    """Regression: Lenovo CI25 Secure dm-verity + Normal partitioning."""

    def test_reed_solomon_bundled_and_loaded_before_dm_verity(self):
        build = (ROOT / "build/scripts/make-installer-image.sh").read_text()
        self.assertIn("kernel/lib/reed_solomon/reed_solomon.ko.xz", build)
        self.assertIn("kernel/lib/reed_solomon/reed_solomon.ko", build)
        unlock = (ROOT / "build/installer/initramfs-overlay/usr/bin"
                  "/marock-secure-unlock").read_text()
        self.assertLess(unlock.index("reed_solomon.ko"),
                        unlock.index("dm-verity.ko"))
        self.assertIn("/sys/module/dm_verity", unlock)

    def test_normal_cmdline_drops_fsuuid(self):
        build = (ROOT / "build/scripts/make-installer-image.sh").read_text()
        self.assertIn("sed 's/ FSUUID=[^ ]*//g'", build)


class TestLuksParamShape(unittest.TestCase):
    def test_weak_kdf_luks2_format_on_file(self):
        if not shutil.which("cryptsetup"):
            self.skipTest("cryptsetup not installed on this host")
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


class TestSecureUnlockVerity(unittest.TestCase):
    """dm-verity gate in marock-secure-unlock (init-premount, before
    live-boot): signed manifest verified with the BOOT public key,
    full veritysetup verify, panic-on-corruption open, dm-linear
    remap of the squashfs blocks so live-boot reads through verity.
    Any mismatch powers off; live-boot never sees an unverified image.
    """

    def source_run(self, script, env=None, timeout=60):
        e = {"MAROCK_SECURE_UNLOCK_SOURCE_ONLY": "1"}
        e.update(env or {})
        return run(["sh", "-c", '. "$1"; ' + script, "sh", str(UNLOCK)],
                   env=e, timeout=timeout)

    def manifest_fixture(self, td, overrides=None, sign=True):
        import hashlib
        td = Path(td)
        system = td / "system"
        (system / "live").mkdir(parents=True, exist_ok=True)
        squashfs = system / "live" / "filesystem.squashfs"
        # Non-zero payload: a zero-filled file becomes sparse (holes)
        # on ext2/ext4, and the gate rightly rejects holes/unwritten
        # extents (they have no physical block to remap to dm-verity).
        squashfs.write_bytes(b"hsqs" + b"\x5a" * (3 * 4096 - 4))
        (system / "live" / "filesystem.verity").write_bytes(b"\x01" * 4096)
        priv, pub = td / "priv.key", td / "pub.pem"
        if not priv.exists():
            self.assertEqual(run(["openssl", "genpkey", "-algorithm",
                                  "ED25519", "-out", str(priv)]).returncode, 0)
            self.assertEqual(run(["openssl", "pkey", "-in", str(priv),
                                  "-pubout", "-out", str(pub)]).returncode, 0)
        fields = [
            ("MAROCK_MANIFEST_VERSION", "2"),
            ("RELEASE", "per-install-1"),
            ("SECURITY_VERSION", "1"),
            ("SQUASHFS_PATH", "live/filesystem.squashfs"),
            ("VERITY_PATH", "live/filesystem.verity"),
            ("VERITY_ROOT_HASH", "ab" * 32),
            ("VERITY_SALT_HEX", "cd" * 32),
            ("VERITY_DATA_BLOCKS", "3"),
            ("VERITY_DATA_BLOCK_SIZE", "4096"),
            ("VERITY_HASH_BLOCK_SIZE", "4096"),
            ("VERITY_SUPERBLOCK", "0"),
            ("SQUASHFS_SIZE", str(3 * 4096)),
            ("VERITY_SIZE", "4096"),
            ("SQUASHFS_SHA256",
             hashlib.sha256(squashfs.read_bytes()).hexdigest()),
        ]
        fields = [(k, (overrides or {}).get(k, v)) for k, v in fields]
        extra = (overrides or {}).get("_extra_lines", [])
        manifest = system / "manifest"
        manifest.write_text("".join(f"{k}={v}\n" for k, v in fields)
                            + "".join(extra))
        if sign:
            self.assertEqual(run(["openssl", "pkeyutl", "-sign", "-inkey",
                                  str(priv), "-rawin", "-in", str(manifest),
                                  "-out", str(system / "manifest.sig")]
                                 ).returncode, 0)
        return system, pub

    def parse(self, system, pub):
        return self.source_run(
            f'parse_manifest "{system}/manifest" "{system}/manifest.sig" '
            f'"{pub}" "{system}" && echo parse-ok || echo parse-failed; '
            'echo "root=$M_ROOT_HASH blocks=$M_DATA_BLOCKS"')

    def test_source_contract(self):
        src = UNLOCK.read_text()
        self.assertIn("--panic-on-corruption", src)
        self.assertNotIn("--ignore-corruption", src)
        self.assertNotIn("--check-at-most-once", src)
        self.assertLess(src.index("veritysetup verify"),
                        src.index("veritysetup open"))
        for needle in ("/marock/system.keyfile",
                       "/marock/verity.pubkey.pem",
                       "marock.require_verity",
                       "marock.require_manifest",
                       "dmsetup rename marock-system marock-system-raw",
                       "dmsetup create --readonly marock-system",
                       "LABEL=MAROCKLIVE",
                       "poweroff -f"):
            self.assertIn(needle, src)

    def test_manifest_parser_accepts_signed_and_rejects_tamper(self):
        import shutil
        if not shutil.which("openssl"):
            self.skipTest("openssl absent")
        with tempfile.TemporaryDirectory() as td:
            system, pub = self.manifest_fixture(td)
            r = self.parse(system, pub)
            self.assertIn("parse-ok", r.stdout, r.stdout + r.stderr)
            self.assertIn("root=" + "ab" * 32 + " blocks=3", r.stdout)
            # One-byte tamper after signing: signature must fail.
            with open(system / "manifest", "ab") as fh:
                fh.write(b"#x\n")
            r = self.parse(system, pub)
            self.assertIn("parse-failed", r.stdout)
        # Duplicate / unknown keys are rejected even when validly signed.
        for overrides in ({"_extra_lines": ["RELEASE=again\n"]},
                          {"_extra_lines": ["EVIL=1\n"]},
                          {"VERITY_SUPERBLOCK": "1"},
                          {"VERITY_DATA_BLOCKS": "4"},
                          {"SQUASHFS_PATH": "../etc/passwd"}):
            with tempfile.TemporaryDirectory() as td:
                system, pub = self.manifest_fixture(td, overrides)
                r = self.parse(system, pub)
                self.assertIn("parse-failed", r.stdout, overrides)
        # Signed size that does not match the tree on disk: rejected.
        with tempfile.TemporaryDirectory() as td:
            system, pub = self.manifest_fixture(
                td, {"VERITY_SIZE": "8192"})
            r = self.parse(system, pub)
            self.assertIn("parse-failed", r.stdout)

    def test_ext_block_runs_ext2_indirect_and_ext4_extents(self):
        import shutil
        if not (shutil.which("mke2fs") and shutil.which("debugfs")):
            self.skipTest("e2fsprogs absent")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            # 3000 blocks: ext2 needs double-indirect; ext4 with small
            # block groups fragments into a depth>=1 extent tree.
            blocks = 3000
            payload = (b"hsqs" + bytes(range(256)) * 50000)[:blocks * 4096]
            (td / "squashfs.bin").write_bytes(payload)
            for fs, extra in (("ext2", []), ("ext4", ["-g", "2048"])):
                img = td / f"{fs}.img"
                subprocess.run(["truncate", "-s", "128M", str(img)],
                               check=True)
                subprocess.run(["mke2fs", "-q", "-t", fs, "-b", "4096",
                                "-F"] + extra + [str(img)], check=True)
                subprocess.run(
                    ["debugfs", "-w", str(img)],
                    input="mkdir live\nwrite squashfs.bin "
                          "live/filesystem.squashfs\n",
                    capture_output=True, text=True, cwd=td, check=True)
                stat = run(["debugfs", "-R", "stat live/filesystem.squashfs",
                            str(img)]).stdout
                inode = int(stat.split("Inode:")[1].split()[0])
                runs = td / f"{fs}.runs"
                r = self.source_run(
                    f'ext_block_runs "{img}" {inode} {blocks} '
                    f'{blocks * 4096} "{runs}" && echo runs-ok')
                self.assertIn("runs-ok", r.stdout, fs + r.stderr)
                parsed = [list(map(int, line.split()))
                          for line in runs.read_text().splitlines()]
                self.assertEqual(sum(n for _, n, _ in parsed), blocks)
                image = img.read_bytes()
                rebuilt = b"".join(
                    image[p * 4096:(p + n) * 4096]
                    for p, n, _ in sorted(parsed, key=lambda x: x[2]))
                self.assertEqual(rebuilt, payload, fs)
                # Wrong expected size / block count must fail closed.
                r = self.source_run(
                    f'ext_block_runs "{img}" {inode} {blocks} 4096 '
                    f'"{runs}" && echo BAD || echo rejected')
                self.assertIn("rejected", r.stdout, fs)

    def test_linear_table_exact_and_overlap_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            runs = Path(td) / "runs"
            runs.write_text("20 3 7\n5 7 0\n")  # unsorted on purpose
            r = self.source_run(
                'M_DATA_BLOCKS=10; '
                f'build_linear_table "{runs}" 320 RAW VERITY')
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, (
                "0 40 linear RAW 0\n"
                "40 56 linear VERITY 0\n"
                "96 64 linear RAW 96\n"
                "160 24 linear VERITY 56\n"
                "184 136 linear RAW 184\n"))
            runs.write_text("5 7 0\n10 3 7\n")  # overlapping physical
            r = self.source_run(
                'M_DATA_BLOCKS=10; '
                f'build_linear_table "{runs}" 320 RAW VERITY '
                '&& echo BAD || echo rejected')
            self.assertIn("rejected", r.stdout)
            runs.write_text("5 7 0\n")  # total != M_DATA_BLOCKS
            r = self.source_run(
                'M_DATA_BLOCKS=10; '
                f'build_linear_table "{runs}" 320 RAW VERITY '
                '&& echo BAD || echo rejected')
            self.assertIn("rejected", r.stdout)

    def test_main_mocked_success_and_verify_failure_poweroff(self):
        import shutil
        if not (shutil.which("mke2fs") and shutil.which("debugfs")
                and shutil.which("openssl")):
            self.skipTest("e2fsprogs/openssl absent")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            system, pub = self.manifest_fixture(td)
            # Real ext2 image as the decrypted SYSTEM device.
            img = td / "system.img"
            subprocess.run(["truncate", "-s", "64M", str(img)], check=True)
            subprocess.run(["mke2fs", "-q", "-t", "ext2", "-b", "4096",
                            "-F", str(img)], check=True)
            subprocess.run(
                ["debugfs", "-w", str(img)],
                input="mkdir live\nwrite system/live/filesystem.squashfs "
                      "live/filesystem.squashfs\n",
                capture_output=True, text=True, cwd=td, check=True)
            stat = run(["debugfs", "-R", "stat live/filesystem.squashfs",
                        str(img)]).stdout
            inode = stat.split("Inode:")[1].split()[0]
            stub = td / "bin"
            stub.mkdir()
            mapper = td / "mapper"
            mapper.mkdir()
            log = td / "stub.log"
            stubs = {
                "cryptsetup": 'cp "$MAROCK_STUB_EXTIMG" '
                              '"$MAROCK_STUB_MAPPER/marock-system"',
                "veritysetup": 'if [ "$MAROCK_STUB_FAIL" = "verify" ] '
                               '&& [ "$1" = "verify" ]; then exit 1; fi\n'
                               'if [ "$1" = "open" ]; then '
                               ': > "$MAROCK_STUB_MAPPER/marock-verity"; fi',
                "dmsetup": 'if [ "$1" = "rename" ]; then '
                           'mv "$MAROCK_STUB_MAPPER/marock-system" '
                           '"$MAROCK_STUB_MAPPER/marock-system-raw"; fi\n'
                           'if [ "$1" = "create" ]; then '
                           ': > "$MAROCK_STUB_MAPPER/marock-system"; fi',
                "losetup": 'case "$*" in *verity*) echo /dev/loop8;; '
                           '*) echo /dev/loop7;; esac',
                "mount": 'for last; do :; done\n'
                         'cp -a "$MAROCK_STUB_SYSTEM/." "$last/"',
                "umount": "exit 0",
                "blkid": 'case "$*" in\n'
                         ' *LABEL=MAROCKLIVE*) echo /dev/fake-live;;\n'
                         ' *UUID=*) echo /dev/fake-system;;\n'
                         ' *"-s TYPE"*) echo ext2;;\n'
                         ' *fake-live*) echo '
                         '11111111-2222-3333-4444-555555555555;;\n'
                         ' *) echo 123e4567-e89b-12d3-a456-426614174000;;\n'
                         'esac',
                "blockdev": "echo 67108864",
                "stat": 'if [ "$1" = "-c" ] && [ "$2" = "%i" ]; then '
                        'echo "$MAROCK_STUB_INODE"; '
                        'else exec /usr/bin/stat "$@"; fi',
                "modprobe": "exit 0",
                "insmod": "exit 0",
                "udevadm": "exit 0",
                "sleep": "exit 0",
                "halt": "exit 0",
                "poweroff": "kill -9 $PPID",
            }
            for name, body in stubs.items():
                p = stub / name
                p.write_text('#!/bin/sh\nprintf "%s\\n" '
                             f'"{name} $*" >> "$MAROCK_STUB_LOG"\n'
                             + body + "\n")
                p.chmod(0o755)
            keyfile = td / "system.keyfile"
            cmdline = td / "cmdline"
            uuid = "123e4567-e89b-12d3-a456-426614174000"
            env = {
                "MAROCK_SECURE_UNLOCK_TEST": "1",
                "MAROCK_TEST_BIN": str(stub),
                "MAROCK_TEST_CMDLINE_FILE": str(cmdline),
                "MAROCK_TEST_KEYFILE": str(keyfile),
                "MAROCK_TEST_PUBKEY": str(pub),
                "MAROCK_TEST_MAPPER_DIR": str(mapper),
                "MAROCK_TEST_SYSTEM_MOUNT": str(td / "mnt-system"),
                "MAROCK_TEST_CHECK_MOUNT": str(td / "mnt-check"),
                "MAROCK_TEST_STATE_DIR": str(td / "state"),
                "MAROCK_TEST_TRIED_FILE": str(td / "tried"),
                "MAROCK_STUB_LOG": str(log),
                "MAROCK_STUB_SYSTEM": str(system),
                "MAROCK_STUB_MAPPER": str(mapper),
                "MAROCK_STUB_EXTIMG": str(img),
                "MAROCK_STUB_INODE": inode,
                "MAROCK_STUB_FAIL": "",
            }

            def attempt(cmdline_text, fail=""):
                keyfile.write_bytes(b"K" * 64)
                cmdline.write_text(cmdline_text)
                log.write_text("")
                for stale in mapper.iterdir():
                    stale.unlink()
                e = dict(env, MAROCK_STUB_FAIL=fail)
                return run(["sh", str(UNLOCK)], env=e, timeout=30)

            good = (f"boot=live marock.mode=secure "
                    f"marock.system_uuid={uuid} "
                    "marock.require_verity=1 marock.require_manifest=1")
            r = attempt(good)
            self.assertEqual(r.returncode, 0,
                             r.stdout + r.stderr + log.read_text())
            calls = log.read_text()
            order = [calls.index(s) for s in (
                "cryptsetup open", "veritysetup verify",
                "veritysetup open", "dmsetup rename", "dmsetup create")]
            self.assertEqual(order, sorted(order), calls)
            self.assertIn("--panic-on-corruption", calls)
            self.assertIn("linear", calls)
            self.assertIn("marock-verity", calls)
            self.assertFalse(keyfile.exists())  # shredded after unlock
            self.assertIn("verity=dm-verity",
                          (td / "state" / "state").read_text())
            self.assertIn("11111111-2222-3333-4444-555555555555",
                          (td / "tried").read_text())
            # Mismatch at full verify: poweroff, never rename/create the
            # live-media device, never reach live-boot.
            r = attempt(good, fail="verify")
            self.assertNotEqual(r.returncode, 0)
            calls = log.read_text()
            self.assertIn("veritysetup verify", calls)
            self.assertNotIn("dmsetup rename", calls)
            self.assertNotIn("dmsetup create", calls)
            # Verification flags missing: refuse before unlocking.
            r = attempt(f"boot=live marock.mode=secure "
                        f"marock.system_uuid={uuid}")
            self.assertNotEqual(r.returncode, 0)
            self.assertNotIn("cryptsetup open", log.read_text())


if __name__ == "__main__":
    unittest.main(verbosity=2)
