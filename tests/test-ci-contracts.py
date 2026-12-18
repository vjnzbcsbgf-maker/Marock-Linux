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
import re
import subprocess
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
            '[ "${valid_primary}" = "${TAILS_SIGNING_KEY_FPR}" ]', self.src)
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
