#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Preflight fixtures for boot/uefi/enroll-mok.sh (the real queue path).

boot/uefi/tests/run-tests.sh only exercises --dry-run/--status, and
tests/apps/test_mok.py covers the Python backend. The shell script's
queue path (root + UEFI + Secure Boot state + typed confirmation +
post-queue evidence) was never executed by a test, because it hard-codes
/sys/firmware/efi and `id -u`. These fixtures close that gap without
touching real EFI variables or a real mokutil:

  * a throwaway EC cert generated in a temp dir (never a Marock key);
  * a stub `mokutil` first in PATH that logs every invocation and whose
    --sb-state/--test-key/--list-*/write behaviour is env-driven, so a
    test can prove exactly which calls happened -- and, for every
    refusal, that no --import/--delete was ever issued;
  * a stub `id` for the non-root case;
  * a private mount namespace (unshare -rm) with a tmpfs over /sys, so
    /sys/firmware/efi exists (or not) only inside the fixture. The host
    /sys is never modified. If namespaces are unavailable the queue-path
    tests skip rather than run against the host's real EFI state.

Fail-closed contract under test: fingerprint proof, root, UEFI and an
unambiguously enabled Secure Boot (not disabled, not "not enabled", not
Setup Mode, not unparseable, not unreadable) all precede any queueing;
the typed ENROLL/DELETE confirmation follows the BitLocker/LUKS
preflight warnings; and mokutil exiting 0 is not success unless the
cert fingerprint is evidenced on a Fingerprint line of the re-read
queue -- hex elsewhere in the dump does not count.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCRIPT = os.path.join(ROOT, "boot", "uefi", "enroll-mok.sh")

MOKUTIL_STUB = """#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$MOK_LOG"
case "$1" in
    --sb-state)  printf '%s\\n' "$MOK_SB_TEXT"; exit "${MOK_SB_RC:-0}" ;;
    --test-key)  exit "${MOK_TESTKEY_RC:-1}" ;;
    --import|--delete) exit "${MOK_WRITE_RC:-0}" ;;
    --list-new|--list-delete)
        printf '%s\\n' "$MOK_QUEUE_TEXT"; exit "${MOK_QUEUE_RC:-0}" ;;
    *) echo "stub mokutil: unexpected $*" >&2; exit 99 ;;
esac
"""


def _namespace_ok():
    """True iff we can give the script a private /sys (see module doc)."""
    if not shutil.which("unshare"):
        return False
    try:
        proc = subprocess.run(
            ["unshare", "-rm", "bash", "-c",
             "mount -t tmpfs tmpfs /sys && mkdir -p /sys/firmware/efi "
             "&& test -d /sys/firmware/efi"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


NAMESPACE_OK = _namespace_ok()


@unittest.skipUnless(shutil.which("openssl"), "openssl not available")
class MokPreflightCase(unittest.TestCase):
    """Fixtures: throwaway cert + stub mokutil/id + call log."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        cls.cer = os.path.join(d, "throwaway-mok.cer")
        pem = os.path.join(d, "throwaway-mok.pem")
        subprocess.run(
            ["openssl", "req", "-new", "-x509", "-newkey", "ec",
             "-pkeyopt", "ec_paramgen_curve:P-256", "-sha256", "-nodes",
             "-keyout", os.path.join(d, "throwaway-mok.key"),
             "-out", pem, "-days", "3650",
             "-subj", "/CN=Marock THROWAWAY TEST ONLY - DO NOT ENROLL/"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(
            ["openssl", "x509", "-in", pem, "-outform", "DER",
             "-out", cls.cer],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(cls.cer, "rb") as fh:
            der = fh.read()
        cls.sha256 = hashlib.sha256(der).hexdigest().upper()
        cls.sha1 = hashlib.sha1(der).hexdigest().upper()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @staticmethod
    def colon(hexstr):
        return ":".join(hexstr[i:i + 2] for i in range(0, len(hexstr), 2))

    def run_enroll(self, args=(), stdin="", uefi=True, namespace=True,
                   uid=None, sb_text="SecureBoot enabled", sb_rc=0,
                   testkey_rc=1, queue_text=None, queue_rc=0, write_rc=0,
                   fingerprint="correct"):
        """Run enroll-mok.sh against the fixtures; return (proc, calls).

        calls is the stub mokutil's invocation log, one "flag args" per
        line -- the evidence for what was (not) queued.
        """
        work = tempfile.mkdtemp(dir=self.tmp.name)
        stubbin = os.path.join(work, "bin")
        os.makedirs(stubbin)
        with open(os.path.join(stubbin, "mokutil"), "w") as fh:
            fh.write(MOKUTIL_STUB)
        os.chmod(os.path.join(stubbin, "mokutil"), 0o755)
        if uid is not None:
            with open(os.path.join(stubbin, "id"), "w") as fh:
                fh.write("#!/usr/bin/env bash\n"
                         "[[ $1 == -u ]] && echo %d\n" % uid)
            os.chmod(os.path.join(stubbin, "id"), 0o755)
        log = os.path.join(work, "mokutil.log")
        if queue_text is None:
            queue_text = "[key 1]\nSHA1 Fingerprint: %s" % self.colon(
                self.sha1)
        env = dict(os.environ)
        env.update({
            "PATH": stubbin + os.pathsep + env.get("PATH", ""),
            "MOK_LOG": log,
            "MOK_SB_TEXT": sb_text,
            "MOK_SB_RC": str(sb_rc),
            "MOK_TESTKEY_RC": str(testkey_rc),
            "MOK_QUEUE_TEXT": queue_text,
            "MOK_QUEUE_RC": str(queue_rc),
            "MOK_WRITE_RC": str(write_rc),
        })
        cmd = [SCRIPT, "--cer", self.cer]
        if fingerprint == "correct":
            cmd += ["--expected-fingerprint", self.sha256]
        elif fingerprint == "wrong":
            cmd += ["--expected-fingerprint", "A" * 64]
        cmd += list(args)
        if namespace:
            # Private /sys: efi dir present iff uefi. The && chain means
            # the script only ever runs once the fixture mount is up;
            # if unshare/mount fails, nothing runs at all.
            setup = "mount -t tmpfs tmpfs /sys"
            if uefi:
                setup += " && mkdir -p /sys/firmware/efi"
            cmd = ["unshare", "-rm", "bash", "-c",
                   setup + ' && exec "$@"', "mok-fixture"] + cmd
        proc = subprocess.run(cmd, input=stdin, env=env, text=True,
                              stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=60)
        calls = []
        if os.path.exists(log):
            with open(log) as fh:
                calls = [line.strip() for line in fh if line.strip()]
        return proc, calls

    def assert_nothing_queued(self, calls):
        writes = [c for c in calls
                  if c.split(" ")[0] in ("--import", "--delete")]
        self.assertEqual(writes, [], "mokutil writes issued: %r" % (calls,))


class TestPreflightGatesBeforeMokutil(MokPreflightCase):
    """Refusals that must happen before mokutil is touched at all."""

    def test_fingerprint_mismatch_queues_nothing_even_with_yes(self):
        proc, calls = self.run_enroll(args=["--yes"], fingerprint="wrong",
                                      namespace=False)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("FINGERPRINT MISMATCH", proc.stderr)
        self.assertEqual(calls, [])

    def test_no_fingerprint_no_tty_refuses_even_with_yes(self):
        # --yes skips only the typed confirmation, never the proof.
        proc, calls = self.run_enroll(args=["--yes"], fingerprint=None,
                                      namespace=False)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("refusing to queue an unverified certificate",
                      proc.stderr)
        self.assertEqual(calls, [])

    def test_dry_run_never_calls_mokutil(self):
        proc, calls = self.run_enroll(args=["--dry-run"], namespace=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("DRY-RUN", proc.stdout)
        self.assertIn("BitLocker", proc.stdout)
        self.assertEqual(calls, [])

    def test_missing_mokutil_refuses(self):
        # Minimal PATH: symlinks to everything the script needs before
        # the mokutil check, deliberately without mokutil itself.
        work = tempfile.mkdtemp(dir=self.tmp.name)
        for tool in ("bash", "openssl", "sed", "tr", "grep", "date", "cut"):
            src = shutil.which(tool)
            self.assertIsNotNone(src, tool)
            os.symlink(src, os.path.join(work, tool))
        env = dict(os.environ, PATH=work)
        proc = subprocess.run(
            [SCRIPT, "--cer", self.cer, "--expected-fingerprint",
             self.sha256, "--yes"],
            env=env, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=60)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("mokutil not installed", proc.stderr)


@unittest.skipUnless(NAMESPACE_OK,
                     "no private mount namespace; refusing to run the "
                     "queue path against host EFI state")
class TestQueuePreflight(MokPreflightCase):
    """The real queue path, inside the /sys fixture namespace."""

    def test_import_happy_path_warns_confirms_queues_evidences(self):
        proc, calls = self.run_enroll(stdin="ENROLL\n")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual([c.split(" ")[0] for c in calls],
                         ["--sb-state", "--test-key", "--import",
                          "--list-new"])
        # Preflight warnings precede the confirmation prompt.
        self.assertLess(proc.stdout.index("48-digit"),
                        proc.stdout.index("Type ENROLL"))
        self.assertIn("NOT the", proc.stdout)  # LUKS passphrase warning
        self.assertIn("LUKS/boot passphrase", proc.stdout)
        self.assertIn("queued, NOT yet enrolled", proc.stdout)
        self.assertIn("MokManager", proc.stdout)

    def test_delete_happy_path_is_rollback(self):
        proc, calls = self.run_enroll(
            args=["--delete"], stdin="DELETE\n", testkey_rc=0,
            queue_text="[key 1]\nSHA256 Fingerprint: %s"
                       % self.colon(self.sha256))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual([c.split(" ")[0] for c in calls],
                         ["--sb-state", "--test-key", "--delete",
                          "--list-delete"])
        self.assertIn("REJECTED", proc.stdout)

    def test_yes_skips_confirmation_not_fingerprint(self):
        proc, calls = self.run_enroll(args=["--yes"], stdin="")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("Type ENROLL", proc.stdout)
        self.assertIn("--import", [c.split(" ")[0] for c in calls])

    def test_wrong_confirmation_queues_nothing(self):
        # Note: "ENROLL " is accepted -- bash `read` strips trailing
        # IFS whitespace; the typed word is what matters.
        for answer in ("yes\n", "enroll\n", "ENROLL NOW\n", "\n"):
            with self.subTest(answer=answer):
                proc, calls = self.run_enroll(stdin=answer)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("confirmation not given", proc.stderr)
                self.assertIn("BitLocker", proc.stdout)
                self.assert_nothing_queued(calls)

    def test_secure_boot_state_refusals_queue_nothing(self):
        cases = [
            ("SecureBoot disabled", 0, "not enabled"),
            # Substring trap: contains "enabled", means the opposite.
            ("SecureBoot not enabled", 0, "not enabled"),
            ("SecureBoot enabled (Setup Mode)", 0, "Setup Mode"),
            ("SetupMode enabled", 0, "Setup Mode"),
            ("SecureBoot state unknown", 0, "cannot confirm"),
            ("EFI variables are not supported", 1, "cannot read"),
        ]
        for sb_text, sb_rc, needle in cases:
            with self.subTest(sb_text=sb_text):
                proc, calls = self.run_enroll(
                    args=["--yes"], sb_text=sb_text, sb_rc=sb_rc)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(needle, proc.stderr)
                self.assert_nothing_queued(calls)

    def test_allow_unverified_still_needs_secure_boot(self):
        proc, calls = self.run_enroll(
            args=["--yes", "--allow-unverified-fingerprint"],
            fingerprint=None, sb_text="SecureBoot disabled")
        self.assertNotEqual(proc.returncode, 0)
        self.assert_nothing_queued(calls)

    def test_non_root_refuses_before_mokutil(self):
        proc, calls = self.run_enroll(args=["--yes"], uid=1000)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("must run as root", proc.stderr)
        self.assertEqual(calls, [])

    def test_no_uefi_refuses_before_mokutil(self):
        proc, calls = self.run_enroll(args=["--yes"], uefi=False)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not booted via UEFI", proc.stderr)
        self.assertEqual(calls, [])

    def test_already_enrolled_import_is_noop(self):
        proc, calls = self.run_enroll(args=["--yes"], testkey_rc=0)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("already enrolled", proc.stdout)
        self.assert_nothing_queued(calls)

    def test_delete_when_not_enrolled_refuses(self):
        proc, calls = self.run_enroll(args=["--delete", "--yes"],
                                      testkey_rc=1)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not enrolled", proc.stderr)
        self.assert_nothing_queued(calls)

    def test_queue_evidence_absent_is_failure_not_success(self):
        # mokutil --import exits 0 but the re-read queue shows another
        # cert: success must not be reported.
        proc, calls = self.run_enroll(
            args=["--yes"],
            queue_text="[key 1]\nSHA1 Fingerprint: %s"
                       % self.colon("00" * 20))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("NOT evidenced", proc.stderr)
        self.assertNotIn("Queue evidence", proc.stdout)
        self.assertIn("--import", [c.split(" ")[0] for c in calls])

    def test_fingerprint_hex_off_fingerprint_line_does_not_count(self):
        # Our SHA-256 planted in a subject line, another cert's
        # fingerprint on the Fingerprint line: still not evidenced.
        proc, _calls = self.run_enroll(
            args=["--yes"],
            queue_text="[key 1]\nSubject: CN=%s\n"
                       "SHA256 Fingerprint: %s"
                       % (self.sha256, self.colon("B" * 64)))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("NOT evidenced", proc.stderr)

    def test_queue_reread_failure_is_failure(self):
        proc, _calls = self.run_enroll(args=["--yes"], queue_rc=1)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("NOT evidenced", proc.stderr)

    def test_mokutil_write_failure_reports_no_evidence(self):
        proc, calls = self.run_enroll(args=["--yes"], write_rc=1)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("Queue evidence", proc.stdout)
        self.assertNotIn("--list-new", [c.split(" ")[0] for c in calls])


if __name__ == "__main__":
    unittest.main()
