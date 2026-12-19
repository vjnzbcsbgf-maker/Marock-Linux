#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""CI regression contracts (run 19 post-mortem, workflow v3).

Cheap source/behaviour contracts for failures that dry-runs cannot see:
  * xorriso -alter_date needs its "--" list terminator or it swallows
    the following options as ISO paths (run 19 remaster failure).
  * ISO filename must not duplicate the channel suffix already present
    in MAROCK_VERSION ("...-experimental-experimental-...").
  * fetch-verify must abort stalled mirrors, stay HTTPS-only, recover
    from a corrupt/oversized .part, and bind VALIDSIG to the pinned
    primary fingerprint in a fresh GNUPGHOME.
  * workflow v3 caches exactly the pinned Tails ISO file (exact key,
    no restore-keys), saves it right after fetch+verify, and never
    offers the stable channel while the auditor NO-GO stands.
"""
import importlib.util
import json
import os
import shutil
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REMASTER = ROOT / "build/scripts/remaster.sh"
WRAPPER = ROOT / "build/remaster.sh"
FETCH = ROOT / "build/scripts/fetch-verify.sh"
COMMON = ROOT / "build/scripts/common.sh"
WORKFLOW = ROOT / "docs/product/build-marock-v3.yml.proposed"


def config_value(name):
    text = (ROOT / "build/config.env").read_text()
    m = re.search(r'^%s="([^"]+)"' % name, text, re.M)
    assert m, name
    return m.group(1)


class TestRemasterContracts(unittest.TestCase):
    def test_alter_date_has_list_terminator(self):
        src = REMASTER.read_text()
        self.assertIn(
            'alter_args+=(-alter_date b "${date_fmt}" "${iso_path}" --)', src)
        # No unterminated -alter_date append may creep back in.
        for line in src.splitlines():
            if "alter_args+=(-alter_date" in line:
                self.assertTrue(line.rstrip().endswith("--)"), line)

    def test_xorriso_find_paths_fails_closed(self):
        src = COMMON.read_text()
        self.assertIn("|| return 1", src)
        remaster = REMASTER.read_text()
        self.assertIn("xorriso failed while locating grub.cfg", remaster)
        self.assertIn("refusing silent BIOS-menu degradation", remaster)

    def test_payload_hash_validated(self):
        src = REMASTER.read_text()
        self.assertIn("payload_sha256=", src)
        self.assertIn("^[0-9a-f]{64}$", src)

    def test_iso_name_no_duplicate_channel(self):
        version = config_value("MAROCK_VERSION")
        proc = subprocess.run(
            ["bash", str(WRAPPER), "--dry-run", "--channel", "experimental"],
            capture_output=True, text=True, cwd=ROOT, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("marock-linux-%s-amd64.iso" % version, proc.stdout)
        self.assertNotIn("experimental-experimental", proc.stdout)


class TestFetchContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = FETCH.read_text()

    def test_https_only_and_stall_abort(self):
        self.assertIn("--proto '=https'", self.src)
        self.assertIn("--proto-redir '=https'", self.src)
        self.assertIn("--speed-limit 262144", self.src)
        self.assertIn("--speed-time 30", self.src)
        self.assertIn("--connect-timeout 15", self.src)
        self.assertIn("--max-filesize", self.src)

    def test_corrupt_part_recovery(self):
        self.assertIn("complete .part has wrong SHA-256; discarding", self.src)
        self.assertIn(".part oversized", self.src)

    def test_validsig_bound_to_pin_fresh_keyring(self):
        self.assertIn('mktemp -d "${MAROCK_CACHE_DIR}/.gnupg.XXXXXX"', self.src)
        self.assertIn('$2 == "VALIDSIG" {print $NF', self.src)
        self.assertIn(
            '[ "${valid_primary}" != "${TAILS_SIGNING_KEY_FPR}" ]', self.src)
        # Persistent shared keyring must not come back.
        self.assertNotIn('gnupg_home="${MAROCK_CACHE_DIR}/gnupg"', self.src)

    def test_retry_wait_capped(self):
        # Retry-After: 3600 must not sleep an hour; fixed --retry-delay
        # would disable exponential backoff.
        self.assertIn("--retry-max-time 90", self.src)
        self.assertNotRegex(self.src, r"(?m)^\s*--retry-delay")

    def test_atomic_small_downloads(self):
        self.assertIn("download_small()", self.src)
        self.assertIn('mv -- "${tmp}" "${dest}"', self.src)


class TestWorkflowV3Contracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = WORKFLOW.read_text()
        # Contracts apply to executable YAML, not header comments.
        cls.src = "\n".join(
            line for line in raw.splitlines()
            if not line.lstrip().startswith("#"))

    def test_cache_exact_iso_exact_key_no_restore_keys(self):
        self.assertIn("actions/cache/restore@v4", self.src)
        self.assertIn("actions/cache/save@v4", self.src)
        self.assertIn("path: .cache/${{ env.TAILS_ISO_FILENAME }}", self.src)
        self.assertIn(
            "key: tails-iso-v1-${{ env.TAILS_ARCH }}-"
            "${{ env.TAILS_VERSION }}-${{ env.TAILS_ISO_SHA256 }}",
            self.src)
        self.assertNotIn("restore-keys", self.src)
        # Save only on miss, after fetch+verify (implicit success()).
        self.assertIn(
            "if: steps.tails-cache.outputs.cache-hit != 'true'", self.src)
        self.assertLess(self.src.index("Fetch and verify official Tails ISO"),
                        self.src.index("Save Tails ISO to cache"))
        self.assertLess(self.src.index("Save Tails ISO to cache"),
                        self.src.index("Remaster Marock ISO"))

    def test_no_stable_channel_offered(self):
        self.assertNotIn("- stable", self.src)
        self.assertIn("channel must be experimental or testing", self.src)

    def test_timeouts_and_concurrency(self):
        self.assertIn("timeout-minutes: 20", self.src)  # fetch step
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'push'",
                      self.src)

    def test_exec_bits_fail_closed(self):
        self.assertIn("initramfs/hooks/marock", self.src)
        self.assertIn("apps/rootfs/usr/local/bin/marock-*", self.src)
        self.assertIn("not executable:", self.src)

    def test_unit_tests_not_masked(self):
        self.assertNotIn("pytest", self.src)
        self.assertIn(
            "python3 -m unittest discover -s firewall/anti-chupon/tests",
            self.src)
        self.assertIn("python3 tests/test-ci-contracts.py", self.src)

    def test_boot_uefi_suite_gates_and_no_double_verify(self):
        self.assertIn("boot/uefi/tests/run-tests.sh", self.src)
        self.assertIn("binutils sbsigntool systemd-boot-efi", self.src)
        # fetch already verifies once completely; no duplicate hashing.
        self.assertNotIn("verify-tails.sh --version", self.src)

    def test_checksums_explicit_and_self_verified(self):
        self.assertIn("sha256sum -c SHA256SUMS", self.src)
        self.assertIn("SHA256SUMS.tmp", self.src)
        self.assertNotIn("sha256sum ./*.iso", self.src)


class TestBuildScriptHardeningContracts(unittest.TestCase):
    def test_marocklive_fat_serial_short_uuid_documented(self):
        # G-31: FAT blkid UUID is XXXX-XXXX (4D41-524C), not long form.
        src = (ROOT / "build/scripts/make-installer-image.sh").read_text()
        self.assertIn("-v MAROCKLIVE -N 4d41524c", src)
        self.assertIn("4D41-524C", src)

    def test_fetch_small_downloads_capped_and_mktemp(self):
        src = FETCH.read_text()
        self.assertIn("--max-filesize 16777216", src)
        self.assertIn('mktemp "${dest}.tmp.XXXXXX"', src)
        self.assertNotIn('.tmp.$$', src)

    def test_isolinux_hardening_parity_with_grub(self):
        grub = (ROOT / "build/scripts/make-grub-entries.py").read_text()
        iso = (ROOT / "build/scripts/make-isolinux-entries.py").read_text()
        for params in (grub, iso):
            self.assertIn("lockdown=integrity iommu=force", params)
        self.assertIn("marock.secure=1 {HARDENING_PARAMS}", iso)
        self.assertIn("marock.mode=setup {HARDENING_PARAMS}", iso)
        self.assertNotIn("marock.mode=normal {HARDENING_PARAMS}", iso)

    def test_common_absolutizes_env_dirs(self):
        proc = subprocess.run(
            ["bash", "-c",
             'MAROCK_OUT_DIR=rel/out; source build/scripts/common.sh; '
             'printf %s "$MAROCK_OUT_DIR"'],
            capture_output=True, text=True, cwd=ROOT, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, str(ROOT) + "/rel/out")

    def test_sbom_lists_every_shipped_file_once(self):
        proc = subprocess.run(
            ["python3", "build/scripts/make-sbom.py", "--strict"],
            capture_output=True, text=True, cwd=ROOT, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(proc.stdout)
        ids = [x["SPDXID"] for x in doc["packages"] + doc["files"]]
        self.assertEqual(len(ids), len(set(ids)))
        listed = {f["fileName"][2:] for f in doc["files"]}
        shipped = set()
        for base in ("apps/rootfs", "build/installer/initramfs-overlay",
                     "build/scripts"):
            for dirpath, dirnames, filenames in os.walk(ROOT / base):
                dirnames[:] = [d for d in dirnames if d != "__pycache__"]
                for name in filenames:
                    if not name.endswith((".pyc", ".pyo")):
                        shipped.add(os.path.relpath(
                            os.path.join(dirpath, name), ROOT))
        self.assertEqual(listed, shipped)
        # Snapshot pushes cannot carry symlinks, so a CI checkout may
        # legitimately ship none (the wants links are recreated at
        # image build). Require the symlink comment only when the
        # tree actually contains a symlink; the fixture test below
        # covers symlink listing unconditionally.
        if any(os.path.islink(ROOT / rel) for rel in shipped):
            self.assertTrue(any(f.get("comment", "").startswith("symlink")
                                for f in doc["files"]))

    def test_overlay_cpio_rejects_unsafe_prefix(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "src"); os.mkdir(src)
            with open(os.path.join(src, "f"), "w") as fh:
                fh.write("x")
            for prefix in ("a/../b", "a/./b", "a//b"):
                proc = subprocess.run(
                    ["python3", "build/scripts/make-overlay-cpio.py", src,
                     os.path.join(td, "o.gz"), "--prefix", prefix],
                    capture_output=True, text=True, cwd=ROOT, timeout=30)
                self.assertNotEqual(proc.returncode, 0, prefix)



class TestUnsafeEscapeHatchDualGates(unittest.TestCase):
    """G-19 pattern: a lone flag must not drop a verification."""

    def run_script(self, argv, extra_env=None):
        env = {k: v for k, v in os.environ.items()
               if k not in ("MAROCK_ALLOW_SKIP_PGP",
                            "MAROCK_ALLOW_UNVERIFIED_INPUT")}
        env.update(extra_env or {})
        return subprocess.run(argv, capture_output=True, text=True,
                              cwd=ROOT, timeout=60, env=env)

    def test_skip_pgp_needs_env_too(self):
        proc = self.run_script(
            ["bash", "build/scripts/fetch-verify.sh",
             "--dry-run", "--skip-pgp"])
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("MAROCK_ALLOW_SKIP_PGP=1", proc.stderr)
        proc = self.run_script(
            ["bash", "build/scripts/fetch-verify.sh",
             "--dry-run", "--skip-pgp"],
            {"MAROCK_ALLOW_SKIP_PGP": "1"})
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_allow_unverified_input_needs_env_too(self):
        proc = self.run_script(
            ["bash", "build/scripts/remaster.sh",
             "--dry-run", "--allow-unverified-input"])
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("MAROCK_ALLOW_UNVERIFIED_INPUT=1", proc.stderr)
        proc = self.run_script(
            ["bash", "build/scripts/remaster.sh",
             "--dry-run", "--allow-unverified-input"],
            {"MAROCK_ALLOW_UNVERIFIED_INPUT": "1"})
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_fetch_part_symlink_refused(self):
        # curl -o follows symlinks; the .part must never be one.
        self.assertIn("refusing symlinked .part", FETCH.read_text())


class TestDestructiveOutputGuards(unittest.TestCase):
    def test_output_must_not_be_input_or_directory(self):
        with tempfile.TemporaryDirectory() as td:
            iso = os.path.join(td, "in.iso")
            with open(iso, "w") as fh:
                fh.write("fake-iso")
            for script in ("build/scripts/remaster.sh",
                           "build/scripts/make-installer-image.sh"):
                proc = subprocess.run(
                    ["bash", script, "--force",
                     "--input", iso, "--output", iso],
                    capture_output=True, text=True, cwd=ROOT, timeout=60)
                self.assertNotEqual(proc.returncode, 0, script)
                self.assertIn("input ISO itself", proc.stderr)
                with open(iso) as fh:
                    self.assertEqual(fh.read(), "fake-iso")
                proc = subprocess.run(
                    ["bash", script, "--force",
                     "--input", iso, "--output", td],
                    capture_output=True, text=True, cwd=ROOT, timeout=60)
                self.assertNotEqual(proc.returncode, 0, script)
                self.assertIn("output is a directory", proc.stderr)

    def test_installer_version_is_plain_token(self):
        # VERSION reaches a grub.cfg comment + output filename:
        # newline = config injection, slash = path traversal.
        for bad in ("../evil", "x\nmenuentry evil {}", "-leading",
                    "a..b", "has space"):
            proc = subprocess.run(
                ["bash", "build/scripts/make-installer-image.sh",
                 "--dry-run", "--version", bad],
                capture_output=True, text=True, cwd=ROOT, timeout=60)
            self.assertNotEqual(proc.returncode, 0, bad)
        proc = subprocess.run(
            ["bash", "build/scripts/make-installer-image.sh",
             "--dry-run", "--version", "0.3.0-experimental"],
            capture_output=True, text=True, cwd=ROOT, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_remaster_patches_every_distinct_initrd(self):
        src = REMASTER.read_text()
        self.assertIn("initrd_iso_paths", src)
        self.assertIn("no grub.cfg found in input ISO", src)
        # The old first-initrd-only variable must not come back.
        self.assertNotIn('initrd_iso_path=""', src)


class TestOverlayAndSbomContracts(unittest.TestCase):
    def test_overlay_prefix_strict_and_output_outside_src(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "src"); os.mkdir(src)
            with open(os.path.join(src, "f"), "w") as fh:
                fh.write("x")
            for prefix in ("/etc", "etc/", "/", "a\\b"):
                proc = subprocess.run(
                    ["python3", "build/scripts/make-overlay-cpio.py", src,
                     os.path.join(td, "o.gz"), "--prefix", prefix],
                    capture_output=True, text=True, cwd=ROOT, timeout=30)
                self.assertNotEqual(proc.returncode, 0, prefix)
            proc = subprocess.run(
                ["python3", "build/scripts/make-overlay-cpio.py", src,
                 os.path.join(src, "o.gz"), "--prefix", ""],
                capture_output=True, text=True, cwd=ROOT, timeout=30)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("inside source tree", proc.stderr)

    def _sbom_fixture(self, td, filename):
        os.makedirs(os.path.join(td, "build"))
        os.makedirs(os.path.join(td, "apps/rootfs/usr/local/bin"))
        os.makedirs(os.path.join(td, "apps/rootfs/opt/realdir"))
        shutil.copy(ROOT / "build/config.env",
                    os.path.join(td, "build/config.env"))
        with open(os.path.join(
                td, "apps/rootfs/usr/local/bin", filename), "w") as fh:
            fh.write("#!/bin/sh\necho x\n")
        with open(os.path.join(
                td, "apps/rootfs/opt/realdir/data"), "w") as fh:
            fh.write("data\n")
        os.symlink("../../opt/realdir",
                   os.path.join(td, "apps/rootfs/usr/local/bin/linkdir"))
        spec = importlib.util.spec_from_file_location(
            "make_sbom", ROOT / "build/scripts/make-sbom.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.build_sbom(td)

    def test_sbom_lists_symlinked_dir_once(self):
        with tempfile.TemporaryDirectory() as td:
            doc = self._sbom_fixture(td, "marock-x")
            names = [f["fileName"] for f in doc["files"]]
            self.assertEqual(
                names.count("./apps/rootfs/usr/local/bin/linkdir"), 1)
            entry = [f for f in doc["files"]
                     if f["fileName"].endswith("linkdir")][0]
            self.assertTrue(entry["comment"].startswith("symlink"))

    def test_sbom_namespace_changes_on_rename(self):
        with tempfile.TemporaryDirectory() as td1, \
                tempfile.TemporaryDirectory() as td2:
            a = self._sbom_fixture(td1, "marock-x")
            b = self._sbom_fixture(td2, "marock-y")
            self.assertNotEqual(a["documentNamespace"],
                                b["documentNamespace"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
