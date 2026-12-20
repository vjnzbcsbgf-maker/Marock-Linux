#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""QEMU smoke contract: a WRONG Secure Mode passphrase must fail closed.

Frente 11.2/60. ``tests/qemu-smoke.sh --then-secure`` proves the correct
test passphrase unlocks encrypted BOOT. Nothing yet proves the negative:
that a wrong passphrase is *rejected* and never reaches the BOOT menu.
This file pins that contract for a new ``--then-secure-wrong-password``
path (wizard-full only, like ``--then-secure``; combinable with it, in
which case the wrong attempt must run first). Until qemu-smoke.sh
implements it, the contract tests below FAIL on purpose -- that red is
the honest signal, not a bug in this file. Do not weaken them to green
without the behaviour.

Evidence required for a PASS (text/UUID, never heuristic-only):

  * Provisioning already verified host-side (``provisioned=1`` checks),
    so "not provisioned yet" cannot masquerade as a rejection.
  * Serial/OCR text: the GRUB cryptodisk prompt
    ``Enter passphrase for hd0,gptN (<uuid>):`` followed, after the
    wrong passphrase is typed, by the exact failure line the ESP
    grub.cfg Secure entry prints (FAILURE_TEXT below, cross-checked
    against build/scripts/make-installer-image.sh so it cannot drift).
  * UUID tie: prompt UUID == ESP marker ``boot_uuid`` == the
    ``cryptomount -u <uuid>`` UUID in the ESP grub.cfg; a real,
    non-zero UUID, placeholder ``MAROCK_BOOT_UUID`` gone. This proves
    the rejection happened on the real encrypted BOOT partition.
  * No BOOT menu: the inner menu (Secure Mode + Power off, without
    Normal Mode / First-Boot Setup) must not appear between the
    prompt and the failure line. The outer menu redrawing *after*
    the failure line is the expected fail-closed return, not success.
  * Verdict semantics: PASS only on that rejection evidence
    (evidence_level carries ``wrong-password-serial`` or
    ``wrong-password-ocr``); reaching the BOOT menu is FAIL
    (exit 1, detail says the wrong passphrase was accepted); a
    timeout is never a PASS.
  * report.json carries ``boot_uuid`` and ``prompt_uuid`` so the UUID
    tie is auditable after the run; neither passphrase (correct nor
    wrong) ever appears in the report, the dry-run plan, or logs.
  * Safety invariants of the existing smoke stay: ``-nic none``,
    snapshot/read-only reboot of the provisioned copy, original image
    SHA-256 verified before/after.

Real-run evidence can be audited without QEMU here: point
MAROCK_QEMU_WRONG_PASSWORD_REPORT at a run's report.json (serial.log
beside it) and the evidence test validates it. Unset, that test skips;
a skip is not evidence.

Run: python3 tests/test_qemu_smoke_contract.py -v
"""
import json
import os
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SMOKE = ROOT / "tests/qemu-smoke.sh"
INSTALLER = ROOT / "build/scripts/make-installer-image.sh"
FLAG = "--then-secure-wrong-password"

# Exact line printed by the ESP Secure entry when cryptomount fails
# (build/scripts/make-installer-image.sh). Text evidence, not shape.
FAILURE_TEXT = "Encrypted BOOT unlock failed or not provisioned yet."
PROMPT_RE = re.compile(
    r"Enter passphrase for \S+ "
    r"\(([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\)")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
ZERO_UUID = "00000000-0000-0000-0000-000000000000"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def validate_wrong_password_evidence(serial_text, boot_uuid,
                                     cryptomount_uuid):
    """Return a list of problems; [] means rejection is proven.

    Pure function over captured evidence so synthetic fixtures and a
    real serial.log are judged by exactly the same rules.
    """
    problems = []
    for label, value in (("boot_uuid", boot_uuid),
                         ("cryptomount_uuid", cryptomount_uuid)):
        if not value or not UUID_RE.match(value):
            problems.append("%s missing or not a UUID: %r" % (label, value))
        elif value.lower() == ZERO_UUID:
            problems.append("%s is the all-zero placeholder UUID" % label)
        elif value == "MAROCK_BOOT_UUID":
            problems.append("%s is the unprovisioned placeholder" % label)
    if (boot_uuid and cryptomount_uuid
            and boot_uuid.lower() != cryptomount_uuid.lower()):
        problems.append("cryptomount UUID %s != marker boot_uuid %s"
                        % (cryptomount_uuid, boot_uuid))

    text = ANSI_RE.sub("", serial_text or "")
    prompt = PROMPT_RE.search(text)
    if not prompt:
        problems.append("no cryptodisk prompt with UUID in serial text")
        return problems
    prompt_uuid = prompt.group(1)
    if boot_uuid and prompt_uuid.lower() != boot_uuid.lower():
        problems.append("prompt UUID %s != marker boot_uuid %s"
                        % (prompt_uuid, boot_uuid))

    after_prompt = text[prompt.end():]
    failure_at = after_prompt.find(FAILURE_TEXT)
    if failure_at < 0:
        # Failure text before the prompt is stale evidence from an
        # earlier boot/menu visit and must not count.
        problems.append("failure text %r not seen after the prompt"
                        % FAILURE_TEXT)
        before_failure = after_prompt
    else:
        before_failure = after_prompt[:failure_at]

    # Inner BOOT menu = Secure Mode + Power off with no Normal/Setup
    # entries. If it shows up before the failure line, the wrong
    # passphrase unlocked BOOT: that is the failure this frente hunts.
    if ("Marock Linux (Secure Mode)" in before_failure
            and "Power off" in before_failure
            and "Normal Mode" not in before_failure
            and "First-Boot Setup" not in before_failure):
        problems.append("BOOT menu reached after wrong passphrase")
    return problems


def run_smoke(args, extra_env=None):
    env = dict(os.environ)
    env.update(extra_env or {})
    return subprocess.run(["bash", str(SMOKE)] + args,
                          capture_output=True, text=True,
                          cwd=ROOT, timeout=60, env=env)


class TestWrongPasswordFlagContract(unittest.TestCase):
    """The flag must exist and behave like --then-secure's sibling."""

    def test_help_advertises_flag(self):
        proc = run_smoke(["--help"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(FLAG, proc.stdout)

    def test_flag_requires_wizard_full(self):
        for mode in ("menu", "wizard"):
            proc = run_smoke(["--mode", mode, FLAG, "--dry-run"])
            self.assertEqual(proc.returncode, 2, (mode, proc.stdout))
            # Exact guard message, mirroring "--then-secure needs
            # --mode wizard-full": an unknown option also exits 2 and
            # echoes the flag, so anything looser passes for free.
            self.assertIn("%s needs --mode wizard-full" % FLAG,
                          proc.stderr, mode)

    def test_dry_run_plan_states_rejection_evidence(self):
        proc = run_smoke(["--mode", "wizard-full", FLAG, "--dry-run"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        plan = (proc.stdout + proc.stderr).lower()
        self.assertIn("wrong", plan)
        self.assertIn("uuid", plan)

    def test_dry_run_never_prints_passphrase(self):
        sentinel = "sentinel-correct-passphrase-0000"
        proc = run_smoke(
            ["--mode", "wizard-full", FLAG, "--dry-run"],
            {"MAROCK_QEMU_TEST_PASSPHRASE": sentinel})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn(sentinel, proc.stdout + proc.stderr)


class TestWrongPasswordSourceContract(unittest.TestCase):
    """Source-level pins for evidence the dry-run cannot show."""

    @classmethod
    def setUpClass(cls):
        cls.src = SMOKE.read_text()
        # Executable lines only: comments must not satisfy the contract.
        cls.code = "\n".join(
            line for line in cls.src.splitlines()
            if not line.lstrip().startswith("#"))

    def test_failure_text_matches_installer_grub_entry(self):
        # The text evidence must be the line the shipped grub.cfg
        # actually prints, and the smoke must wait for that same line.
        self.assertIn(FAILURE_TEXT, INSTALLER.read_text())
        self.assertIn(FAILURE_TEXT, self.code)

    def test_wrong_passphrase_is_distinct_and_unlogged(self):
        self.assertRegex(self.code, r"WRONG_PASSPHRASE=")
        self.assertNotRegex(
            self.code, r'WRONG_PASSPHRASE="?\$\{?TEST_PASSPHRASE')
        # Report writer must not gain a passphrase field.
        self.assertNotIn("passphrase", self.code.split("write_report()")[1]
                         .split("finish()")[0].lower()
                         .replace("marock_report", ""))

    def test_uuid_evidence_is_emitted_not_just_boolean(self):
        # check-provisioned / report must expose the actual UUIDs so
        # prompt == boot == cryptomount can be audited; today's
        # esp_marker_has_uuids / grub_secure_uuid_set booleans cannot.
        for key in ('"boot_uuid"', '"cryptomount_uuid"', '"prompt_uuid"'):
            self.assertIn(key, self.code)
        # Placeholder must be proven gone from the ESP grub.cfg, not
        # merely unmentioned.
        self.assertIn('b"MAROCK_BOOT_UUID" not in grub_cfg', self.code)

    def test_verdict_semantics_and_evidence_level(self):
        self.assertIn("wrong passphrase rejected", self.code)
        self.assertIn("wrong passphrase accepted", self.code)
        self.assertTrue(
            "wrong-password-serial" in self.code
            or "wrong-password-ocr" in self.code,
            "PASS evidence must be text (serial/OCR), not heuristic")

    def test_safety_invariants_kept(self):
        for needle in ("-nic none", "-snapshot", "sha256sum"):
            self.assertIn(needle, self.code)


class TestEvidenceValidator(unittest.TestCase):
    """Same rules for synthetic fixtures and any real serial.log."""

    BOOT = "ecd05c79-3cb4-4d1f-b964-82bb3967ec9a"
    OTHER = "11111111-2222-3333-4444-555555555555"

    def serial(self, middle, uuid=None):
        return ("Marock Secure Mode: TTY password prompt unlocks "
                "encrypted BOOT.\n"
                "Enter passphrase for hd0,gpt3 (%s): \n%s"
                % (uuid or self.BOOT, middle))

    def test_rejection_with_outer_menu_return_passes(self):
        serial = self.serial(
            "error: access denied.\n%s\n"
            "Returning to menu in 5 seconds...\n"
            "*Marock Linux (Normal Mode)\n Marock Linux (Secure Mode)\n"
            " Marock First-Boot Setup (TTY wizard)\n Power off\n"
            % FAILURE_TEXT)
        self.assertEqual(
            validate_wrong_password_evidence(serial, self.BOOT, self.BOOT),
            [])

    def test_boot_menu_reached_is_rejected(self):
        serial = self.serial(
            "*Marock Linux (Secure Mode)\n Power off\n%s\n" % FAILURE_TEXT)
        problems = validate_wrong_password_evidence(
            serial, self.BOOT, self.BOOT)
        self.assertTrue(any("BOOT menu" in p for p in problems), problems)

    def test_missing_failure_text_is_not_evidence(self):
        # A stable prompt-like screen (heuristic) proves nothing.
        problems = validate_wrong_password_evidence(
            self.serial(""), self.BOOT, self.BOOT)
        self.assertTrue(any("failure text" in p for p in problems),
                        problems)

    def test_stale_failure_text_before_prompt_does_not_count(self):
        serial = FAILURE_TEXT + "\n" + self.serial("")
        problems = validate_wrong_password_evidence(
            serial, self.BOOT, self.BOOT)
        self.assertTrue(any("failure text" in p for p in problems),
                        problems)

    def test_prompt_uuid_mismatch_is_rejected(self):
        serial = self.serial(FAILURE_TEXT + "\n", uuid=self.OTHER)
        problems = validate_wrong_password_evidence(
            serial, self.BOOT, self.BOOT)
        self.assertTrue(any("prompt UUID" in p for p in problems),
                        problems)

    def test_cryptomount_uuid_mismatch_is_rejected(self):
        serial = self.serial(FAILURE_TEXT + "\n")
        problems = validate_wrong_password_evidence(
            serial, self.BOOT, self.OTHER)
        self.assertTrue(any("cryptomount" in p for p in problems),
                        problems)

    def test_placeholder_and_zero_uuid_are_rejected(self):
        serial = self.serial(FAILURE_TEXT + "\n")
        for bad in (ZERO_UUID, "MAROCK_BOOT_UUID", "", None):
            problems = validate_wrong_password_evidence(
                serial, bad, bad)
            self.assertTrue(problems, bad)

    def test_no_prompt_is_rejected(self):
        problems = validate_wrong_password_evidence(
            FAILURE_TEXT + "\n", self.BOOT, self.BOOT)
        self.assertTrue(any("prompt" in p for p in problems), problems)


class TestRealRunEvidence(unittest.TestCase):
    """Audit a real wrong-password run when one is pointed at us."""

    def test_report_and_serial_prove_rejection(self):
        report_path = os.environ.get("MAROCK_QEMU_WRONG_PASSWORD_REPORT")
        if not report_path:
            self.skipTest("no real run supplied "
                          "(MAROCK_QEMU_WRONG_PASSWORD_REPORT unset); "
                          "a skip is not evidence")
        report = json.loads(Path(report_path).read_text())
        self.assertEqual(report.get("verdict"), "pass", report)
        self.assertIn("wrong passphrase rejected",
                      report.get("detail", ""))
        evidence = report.get("evidence_level", "")
        self.assertTrue("wrong-password-serial" in evidence
                        or "wrong-password-ocr" in evidence, evidence)
        checks = report.get("checks", {})
        self.assertEqual(checks.get("provisioned"), 1, checks)
        boot_uuid = report.get("boot_uuid") or checks.get("boot_uuid")
        cryptomount_uuid = (report.get("cryptomount_uuid")
                            or checks.get("cryptomount_uuid"))
        prompt_uuid = report.get("prompt_uuid")
        self.assertTrue(prompt_uuid, "report must carry prompt_uuid")
        self.assertEqual(prompt_uuid.lower(), boot_uuid.lower())
        serial = (Path(report_path).parent / "serial.log").read_text(
            errors="replace")
        self.assertEqual(
            validate_wrong_password_evidence(
                serial, boot_uuid, cryptomount_uuid), [])
        self.assertEqual(report.get("image_sha256_before"),
                         report.get("image_sha256_after"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
