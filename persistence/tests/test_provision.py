# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Standalone persistence provisioner: remanence + label regressions.

G-32 in this slice: the wizard learned to overwrite the whole
partition before luksFormat, but this standalone provisioner still
did luksFormat+mkfs only, leaving old plaintext readable raw inside
the new LUKS container. It also labelled the volume "MarockData",
which neither the wizard nor apps/.../persistence.py recognises
(LUKS label marock-persistence / ext4 MAROCK-PERSIST), so a volume
provisioned here was invisible to the backend.

Later audit of this slice found three more gaps, covered below:
(1) it never checked the GPT PARTLABEL, but the backend's destructive
operations require PARTLABEL + LUKS label together, so it could mint
a half-recognised volume; (2) the passphrase came from cryptsetup's
own prompt AFTER the zero overwrite with no strength floor, bypassing
the wizard/backend >=14 rule and leaving a wiped partition on abort;
(3) inspection was fail-open (`blkid ... || true`, lsblk failure read
as "not mounted", empty identity fields comparing equal).
"""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "persistence/marock-persistence-provision.sh"
PERSISTENCE_PY = ROOT / "apps/rootfs/usr/local/lib/marock/persistence.py"


def _code():
    return "\n".join(
        ln for ln in SCRIPT.read_text().splitlines()
        if not ln.lstrip().startswith("#"))


class TestProvisioner(unittest.TestCase):
    def test_labels_match_backend(self):
        code = _code()
        backend = PERSISTENCE_PY.read_text()
        self.assertIn('LUKS_LABEL = "marock-persistence"', backend)
        self.assertIn('FS_LABEL = "MAROCK-PERSIST"', backend)
        self.assertIn('LUKS_LABEL="marock-persistence"', code)
        self.assertIn('FS_LABEL="MAROCK-PERSIST"', code)
        self.assertNotIn("MarockData", code)

    def test_full_wipe_before_luksformat(self):
        code = _code()
        wipe = code.index('wipe_partition "$DEVICE"')
        fmt = code.index("cryptsetup luksFormat")
        self.assertLess(wipe, fmt)
        # Interior readback + fail-closed signature checks, not just dd.
        self.assertIn("iflag=direct", code)
        self.assertIn("cryptsetup isLuks", code)
        self.assertNotIn("--iter-time", code)

    def test_mount_check_covers_descendants_and_holders(self):
        code = _code()
        # All rows (partition + descendants), not head -n1 of its own.
        self.assertIn('lsblk -rno MOUNTPOINT "$dev"', code)
        self.assertIn("/holders/", code)
        # Identity re-check + leftover-mapper refusal before writing.
        self.assertIn("device_identity", code)
        self.assertIn('/dev/mapper/$MAPPER', code)

    def test_wipe_overwrites_whole_file_interior(self):
        # Functional: seed a pattern in the interior (where the old
        # header-only format left plaintext), source the script and
        # run wipe_partition on a regular file.
        size = 8 * 1024 * 1024 + 12345  # exercise the sub-MiB tail
        with tempfile.TemporaryDirectory() as td:
            img = pathlib.Path(td) / "persist.img"
            data = bytearray(size)
            for off in (0, size // 2, size - 4096):
                data[off:off + 64] = b"MAROCK-OLD-PLAINTEXT" * 3 + b"XXXX"
            img.write_bytes(bytes(data))
            proc = subprocess.run(
                ["bash", "-c",
                 f'source "$1"; wipe_partition "$2" "$3"',
                 "bash", str(SCRIPT), str(img), str(size)],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            after = img.read_bytes()
            self.assertEqual(len(after), size)
            self.assertNotIn(b"MAROCK-OLD-PLAINTEXT", after)
            self.assertTrue(all(b == 0 for b in after))

    def test_partlabel_required_before_wipe(self):
        code = _code()
        backend = PERSISTENCE_PY.read_text()
        # Backend destructive ops require BOTH labels (see
        # _verify_persist_device); the provisioner must refuse a
        # partition without the PARTLABEL before writing anything.
        self.assertIn("fields.get(\"PARTLABEL\") != PARTLABEL", backend)
        self.assertIn('PARTLABEL="MAROCK-PERSIST"', code)
        gate = code.index('"$partlabel" == "$PARTLABEL"')
        wipe = code.index('wipe_partition "$DEVICE"')
        self.assertLess(gate, wipe)
        # PARTLABEL is part of the re-checked identity tuple too.
        self.assertIn('"$partlabel" == "$PARTLABEL" ]] || return 1', code)

    def test_passphrase_floor_and_prompt_before_wipe(self):
        code = _code()
        # Prompted (and strength-checked) before the overwrite, fed
        # on stdin, never as an argument to cryptsetup.
        prompt = code.index("prompt_new_passphrase\n")
        wipe = code.index('wipe_partition "$DEVICE"')
        self.assertLess(prompt, wipe)
        self.assertEqual(code.count("--key-file -"), 2)
        self.assertIn("MIN_PASSPHRASE=14", code)
        self.assertIn("</dev/tty", code)
        for ln in code.splitlines():
            if "cryptsetup" in ln:
                # Passphrase may only appear on the printf/stdin side
                # of the pipe, never in cryptsetup's own argv.
                self.assertNotIn("PERSIST_PASS", ln.split("cryptsetup", 1)[1])

    def test_passphrase_acceptable_cases(self):
        def check(pw):
            proc = subprocess.run(
                ["bash", "-c",
                 'source "$1"; passphrase_acceptable "$2"',
                 "bash", str(SCRIPT), pw],
                capture_output=True, text=True, timeout=60)
            return proc.returncode
        self.assertEqual(check("velvet-harbor-92-cactus"), 0)
        self.assertEqual(check("correct horse battery staple"), 0)
        self.assertNotEqual(check("short-1A!"), 0)               # < 14
        self.assertNotEqual(check("p4ssw0rd-is-bad-99"), 0)      # leet denylist
        self.assertNotEqual(check("marock-persist-2026!"), 0)    # denylist
        self.assertNotEqual(check("contraseña-larga-47!"), 0)    # non-ASCII
        self.assertNotEqual(check(" velvet-harbor-92"), 0)       # leading space
        self.assertNotEqual(check("aaaaaaaaaaaaaaaaaaaa"), 0)    # repetitive
        self.assertNotEqual(check("abcdefghijklmnop"), 0)        # 1 class, <20... 16
        self.assertNotEqual(check("rio-taza-orbita-47-limon"), 0)  # wizard example

    def test_inspection_fail_closed(self):
        code = _code()
        # No fail-open probes left: blkid via existing_type with rc
        # discrimination, lsblk failures die, identity probes return 1.
        self.assertNotIn("blkid -o value -s TYPE \"$DEVICE\" 2>/dev/null || true", code)
        self.assertIn("existing_type()", code)
        self.assertIn("cannot inspect mount state", code)
        self.assertIn("cannot re-establish identity", code)
        # Interrupted-after-format guidance instead of force-wipe bait.
        self.assertIn("Do NOT re-run with --force-wipe", code)
        self.assertIn("plaintext mapper may still be open", code)

    def test_wipe_refuses_implausible_size(self):
        with tempfile.TemporaryDirectory() as td:
            img = pathlib.Path(td) / "small.img"
            img.write_bytes(b"\x01" * 1024)
            proc = subprocess.run(
                ["bash", "-c",
                 'source "$1"; wipe_partition "$2" "$3"',
                 "bash", str(SCRIPT), str(img), "1024"],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(img.read_bytes(), b"\x01" * 1024)


if __name__ == "__main__":
    unittest.main()
