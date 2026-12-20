#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""QEMU evidence checker: no false PASS, no false FAIL (Frente 11.5).

``tests/qemu-smoke.sh`` writes ``report.json`` + PPM screenshots +
``serial.log`` per run (see ``docs/qemu-smoke.md``).  A report that merely
*says* ``"verdict": "pass"`` is not evidence: it can be stale (old image),
inflated (``serial``/``ocr``/``marker`` claimed without the corroborating
artifact), mismatched (a ``menu`` pass presented as provisioning proof),
or internally contradictory (hash changed, a host-side check at 0, the
guest had a network).  This module re-derives the verdict from the report
*and* its artifacts, fail-closed, and its unit tests pin both directions:

* false PASS guards -- inflated/stale/contradictory pass claims are
  rejected, and a reported ``fail``/``inconclusive`` is never upgraded
  (e.g. marker checks at 1 do not override "guest did not power off");
* false FAIL guards -- every report shape ``qemu-smoke.sh`` legitimately
  emits still passes: heuristic evidence, ``--no-hash-original`` (both
  hashes null), empty ``checks`` for menu/wizard, ``ocr_text_found``
  null for serial/heuristic, extra fields/screenshots, trimmed bundles
  without the optional ``provisioned-check.txt``/``ocr-*.txt``
  corroborators (when present, though, they must agree).

Verdict taxonomy (mirrors qemu-smoke exit codes):

* ``pass``         (0) claim corroborated;
* ``fail``         (1) present evidence contradicts the claim, or a
  caller requirement (expected mode / Secure / no-heuristic / expected
  image hash) is not met;
* ``inconclusive`` (3) required evidence is absent or unparseable, so
  the claim can neither be corroborated nor refuted -- still non-zero,
  never a pass;
* usage error      (2) CLI only.

Honest limits: the report carries no timestamp, so this checker cannot
prove recency; pass ``--expect-image-sha256`` to bind a pass to the
image under test.  ``heuristic`` remains framebuffer-shape evidence, not
text proof -- ``--no-heuristic`` gates on serial/OCR/marker only.
Report-only mode (no artifacts dir) validates internal consistency and
warns that serial/OCR/screenshot claims are uncorroborated.

Run the tests:   python3 tests/test_qemu_evidence_check.py
Check evidence:  python3 tests/test_qemu_evidence_check.py \
                     build/out/qemu-smoke/<run-dir> [--expect-mode MODE]
                     [--require-secure] [--no-heuristic]
                     [--expect-image-sha256 HEX] [--report-only]
"""
import argparse
import contextlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from dataclasses import dataclass, field

MODES = ("menu", "wizard", "wizard-full")
VERDICTS = ("pass", "fail", "inconclusive")
ACCELS = ("kvm", "tcg")
NETWORK_NONE = "none (-nic none)"
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# Evidence grammar exactly as qemu-smoke.sh emits it.  wizard-full:
# COMPLETE_EVIDENCE is marker|marker+ocr, then "+secure-<level>" is
# appended for --then-secure, so marker+ocr+secure-serial is legal and
# e.g. plain "heuristic" or "secure-serial" alone never is.
EVIDENCE_RE = {
    "menu": re.compile(r"^(serial|ocr|heuristic)$"),
    "wizard": re.compile(r"^(serial|ocr|heuristic)$"),
    "wizard-full": re.compile(
        r"^marker(\+ocr)?(\+secure-(heuristic|serial|ocr))?$"),
}
# Host-side checks that must all be exactly int 1 for a wizard-full
# (marker) pass; esp_found is checked when present (older bundles).
MARKER_CHECKS = (
    "marock_boot_present", "marock_boot_luks_magic",
    "marock_system_present", "marock_system_luks_magic",
    "esp_marker", "esp_marker_has_uuids", "grub_secure_uuid_set",
    "provisioned",
)
REQUIRED_SHOTS = {
    "menu": ("menu.ppm", "menu-final.ppm"),
    "wizard": ("menu.ppm", "wizard.ppm"),
    "wizard-full": ("menu.ppm", "wizard.ppm", "setup-complete.ppm"),
}
# OCR label (as recorded in ocr_text_found / ocr-<label>.txt) and the
# text that label must have matched, per evidence component.
OCR_EXPECT = {
    "menu": re.compile(r"Marock Linux|First-Boot Setup"),
    "wizard": re.compile(r"MAROCK LINUX|Contrasena de arranque"
                         r"|Instalacion inicial"),
    "setup-complete": re.compile(r"SETUP COMPLETE"),
    "secure-menu": re.compile(r"Secure Mode|Marock"),
}
SERIAL_MENU = "Marock Linux (Normal Mode)"
SERIAL_WIZARD_RE = re.compile(r"Contrasena de arranque|MAROCK LINUX")
SERIAL_SECURE = "Marock Linux (Secure Mode)"
SERIAL_PROMPT = "Enter passphrase"


@dataclass
class Result:
    verdict: str                      # pass | fail | inconclusive
    reasons: tuple = ()               # why not pass (or preserved verdict)
    warnings: tuple = ()              # pass, but weaker than it looks

    @property
    def exit_code(self):
        return {"pass": 0, "fail": 1, "inconclusive": 3}[self.verdict]


@dataclass
class _Acc:
    fails: list = field(default_factory=list)
    gaps: list = field(default_factory=list)      # -> inconclusive
    warnings: list = field(default_factory=list)


def _is_int(value):
    return type(value) is int          # bool is not int evidence


def _ocr_labels(mode, evidence):
    """OCR labels the claimed evidence components require."""
    labels = []
    if evidence == "ocr":
        labels.append(mode)            # menu | wizard
    if "+ocr" in evidence.split("+secure-")[0]:
        labels.append("setup-complete")
    if evidence.endswith("+secure-ocr"):
        labels.append("secure-menu")
    return labels


def _has_heuristic(evidence):
    return evidence == "heuristic" or evidence.endswith(
        "+secure-heuristic")


def _has_serial(evidence):
    return evidence == "serial" or evidence.endswith("+secure-serial")


# ------------------------------------------------------------ PPM analysis
def ppm_stats(path):
    """Framebuffer stats mirroring qemu-smoke.sh's analyse_ppm.

    Raises ValueError on a corrupt/truncated/non-P6 file.  Trailing
    bytes past the raster are tolerated (no false FAIL on padding).
    """
    with open(path, "rb") as fh:
        data = fh.read()
    tokens, idx = [], 0
    while len(tokens) < 4:
        while idx < len(data) and chr(data[idx]) in " \t\r\n":
            idx += 1
        if idx < len(data) and data[idx:idx + 1] == b"#":
            while idx < len(data) and data[idx:idx + 1] != b"\n":
                idx += 1
            continue
        start = idx
        while idx < len(data) and chr(data[idx]) not in " \t\r\n":
            idx += 1
        if start == idx:
            raise ValueError("truncated PPM header")
        tokens.append(data[start:idx].decode("ascii", "replace"))
    # Single whitespace before the raster (CRLF counts as one).
    idx += 2 if data[idx:idx + 2] == b"\r\n" else 1
    if tokens[0] != "P6":
        raise ValueError("not a P6 PPM: %r" % tokens[0])
    try:
        width, height, maxval = (int(tokens[1]), int(tokens[2]),
                                 int(tokens[3]))
    except ValueError:
        raise ValueError("non-numeric PPM header: %r" % (tokens,))
    if width <= 0 or height <= 0 or maxval <= 0:
        raise ValueError("degenerate PPM header: %r" % (tokens,))
    if maxval > 255:
        raise ValueError("unsupported PPM maxval %d" % maxval)
    pixels = data[idx:idx + width * height * 3]
    if len(pixels) < width * height * 3:
        raise ValueError("truncated PPM raster: %d of %d bytes"
                         % (len(pixels), width * height * 3))
    counts, nonblack, sampled = {}, 0, 0
    for i in range(0, len(pixels) - 2, 9):     # every 3rd pixel
        rgb = (pixels[i], pixels[i + 1], pixels[i + 2])
        counts[rgb] = counts.get(rgb, 0) + 1
        sampled += 1
        if rgb != (0, 0, 0):
            nonblack += 1
    if not sampled:
        raise ValueError("empty PPM raster")
    background = max(counts, key=counts.get)
    nonbg = sampled - counts.get(background, 0)
    nonbg_frac = nonbg / sampled
    coloured = sum(n for (r, g, b), n in counts.items()
                   if (r, g, b) != background
                   and max(r, g, b) - min(r, g, b) > 24)
    col_frac = coloured / nonbg if nonbg else 0.0
    return {
        "width": width, "height": height, "colours": len(counts),
        "nonbg_frac": nonbg_frac, "coloured_frac": col_frac,
        "placeholder": (width <= 640 and len(counts) <= 2
                        and nonblack / sampled < 0.01),
        "menu_like": (width >= 800 and 0.008 <= nonbg_frac <= 0.09
                      and col_frac < 0.05 and len(counts) >= 2),
        "text_like": (width >= 800 and nonbg_frac >= 0.008
                      and col_frac < 0.05 and len(counts) >= 2),
    }


# ------------------------------------------------------------- report load
class EvidenceError(Exception):
    def __init__(self, verdict, message):
        super().__init__(message)
        self.verdict = verdict


def load_report(path):
    """Parse report.json strictly: duplicate keys are contradictory
    evidence (fail), NaN/Infinity/unparseable JSON is inconclusive."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise EvidenceError("inconclusive", "cannot read report: %s" % exc)

    def no_dupes(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise EvidenceError(
                    "fail", "duplicate key %r in report.json" % key)
            obj[key] = value
        return obj

    def no_constants(name):
        raise EvidenceError("inconclusive",
                            "non-JSON constant %s in report" % name)

    try:
        return json.loads(text, object_pairs_hook=no_dupes,
                          parse_constant=no_constants)
    except EvidenceError:
        raise
    except ValueError as exc:
        raise EvidenceError("inconclusive",
                            "report.json is not valid JSON: %s" % exc)


# ------------------------------------------------------------------ checks
def _check_hashes(report, expected_sha, acc):
    before = report.get("image_sha256_before")
    after = report.get("image_sha256_after")
    for name, value in (("before", before), ("after", after)):
        if value is not None and not (isinstance(value, str)
                                      and SHA256_RE.match(value)):
            acc.fails.append("image_sha256_%s is not a SHA-256 hex "
                             "digest: %r" % (name, value))
    if before is None and after is None:
        acc.warnings.append("original image hash not verified "
                            "(--no-hash-original run)")
        if expected_sha:
            acc.gaps.append("cannot bind pass to expected image: "
                            "report carries no image hash")
        return
    if before is None or after is None:
        acc.gaps.append("only one of image_sha256_before/after present")
        return
    if isinstance(before, str) and isinstance(after, str):
        if before.lower() != after.lower():
            acc.fails.append("original image changed during run "
                             "(hash before != after)")
        if expected_sha and before.lower() != expected_sha.lower():
            acc.fails.append("pass is for a different image than "
                             "expected (stale evidence): %s != %s"
                             % (before.lower(), expected_sha.lower()))


def _check_checks(report, mode, acc):
    checks = report.get("checks")
    if checks is None:
        acc.gaps.append("checks field missing")
        return
    if not isinstance(checks, dict):
        acc.fails.append("checks is not an object: %r" % (checks,))
        return
    for key, value in checks.items():
        if key == "partitions":
            if not isinstance(value, str):
                acc.fails.append("checks.partitions is not a string")
            continue
        # Producer emits int 0/1.  "1"/true/1.0 are truthy in a naive
        # all(checks.values()) gate -- exactly a false PASS vector.
        if not _is_int(value) or value not in (0, 1):
            acc.fails.append("checks.%s is not int 0/1: %r" % (key, value))
        elif value == 0:
            acc.fails.append("checks.%s == 0 but verdict is pass" % key)
    if mode != "wizard-full":
        return
    missing = [k for k in MARKER_CHECKS if k not in checks]
    if missing:
        acc.gaps.append("marker evidence incomplete, missing checks: "
                        + ", ".join(missing))
    partitions = checks.get("partitions")
    if partitions is None:
        acc.gaps.append("checks.partitions missing")
    elif isinstance(partitions, str):
        labels = {p.strip() for p in partitions.split(",") if p.strip()}
        for needed in ("MAROCK-BOOT", "MAROCK-SYSTEM"):
            if needed not in labels:
                acc.fails.append("partition %s absent from checks."
                                 "partitions %r" % (needed, partitions))
        if not any("ESP" in label.upper() for label in labels):
            acc.fails.append("no ESP partition in checks.partitions %r"
                             % partitions)


def _check_screenshots(report, mode, evidence, artifacts, acc):
    shots = report.get("screenshots")
    if shots is None:
        acc.gaps.append("screenshots field missing")
        return
    if not isinstance(shots, list) or not all(
            isinstance(s, str) for s in shots):
        acc.fails.append("screenshots is not a list of names: %r"
                         % (shots,))
        return
    for name in shots:
        if name != os.path.basename(name) or not name.endswith(".ppm"):
            acc.fails.append("screenshot name escapes the bundle or is "
                             "not a .ppm: %r" % name)
    required = list(REQUIRED_SHOTS[mode])
    if "+secure-" in evidence:
        required.append("secure-menu.ppm")
    missing = [s for s in required if s not in shots]
    if missing:
        acc.gaps.append("required screenshots not listed: "
                        + ", ".join(missing))
    if artifacts is None:
        return
    # Heuristic claims must match the framebuffer bands the producer
    # itself required; serial/OCR/marker frames need only be valid
    # PPMs (their detection was not framebuffer-shape based).
    band = {}
    if evidence == "heuristic" and mode == "menu":
        band = {"menu.ppm": "menu_like", "menu-final.ppm": "menu_like"}
    elif evidence == "heuristic" and mode == "wizard":
        band = {"wizard.ppm": "text_like"}
    if evidence.endswith("+secure-heuristic"):
        band["secure-menu.ppm"] = "menu_like"
    root = os.path.realpath(artifacts)
    for name in dict.fromkeys(shots):          # dedupe, keep order
        if name != os.path.basename(name):
            continue                           # already failed above
        path = os.path.join(artifacts, name)
        if not os.path.exists(path):
            acc.gaps.append("listed screenshot missing from bundle: "
                            + name)
            continue
        if os.path.commonpath([root, os.path.realpath(path)]) != root:
            acc.fails.append("screenshot resolves outside the bundle: "
                             + name)
            continue
        try:
            stats = ppm_stats(path)
        except (OSError, ValueError) as exc:
            acc.fails.append("screenshot %s is not valid evidence: %s"
                             % (name, exc))
            continue
        if stats["placeholder"]:
            acc.fails.append("screenshot %s is the QEMU 'display not "
                             "initialized' placeholder" % name)
        elif name in band and not stats[band[name]]:
            acc.fails.append(
                "heuristic claim contradicted by %s: not %s "
                "(%dx%d nonbg=%.4f coloured=%.4f)"
                % (name, band[name], stats["width"], stats["height"],
                   stats["nonbg_frac"], stats["coloured_frac"]))


def _check_serial(mode, evidence, artifacts, acc):
    if not _has_serial(evidence):
        return
    if artifacts is None:
        acc.warnings.append("serial claim uncorroborated "
                            "(report-only check)")
        return
    path = os.path.join(artifacts, "serial.log")
    if not os.path.exists(path):
        acc.gaps.append("serial evidence claimed but serial.log "
                        "missing from bundle")
        return
    with open(path, "rb") as fh:
        text = fh.read().decode("utf-8", "replace")
    if evidence == "serial" and mode == "menu":
        if SERIAL_MENU not in text:
            acc.fails.append("serial claim contradicted: %r not in "
                             "serial.log" % SERIAL_MENU)
    elif evidence == "serial" and mode == "wizard":
        if not SERIAL_WIZARD_RE.search(text):
            acc.fails.append("serial claim contradicted: no wizard "
                             "text in serial.log")
    if evidence.endswith("+secure-serial"):
        # The installer menu itself lists "Marock Linux (Secure
        # Mode)", so its mere presence proves nothing.  Require the
        # cryptodisk prompt, then a BOOT menu after it -- one without
        # the installer-only Normal/First-Boot entries.
        prompt_at = text.rfind(SERIAL_PROMPT)
        if prompt_at < 0:
            acc.fails.append("secure-serial claim contradicted: no "
                             "cryptodisk prompt in serial.log")
            return
        after = text[prompt_at:]
        if SERIAL_SECURE not in after:
            acc.fails.append("secure-serial claim contradicted: no "
                             "BOOT menu after the cryptodisk prompt")
        if SERIAL_MENU in after or "First-Boot Setup" in after:
            acc.fails.append("secure-serial claim contradicted: menu "
                             "after prompt is the installer menu, not "
                             "the encrypted-BOOT menu")


def _check_ocr(mode, evidence, report, artifacts, acc):
    labels = _ocr_labels(mode, evidence)
    if not labels:
        return
    found = report.get("ocr_text_found")
    if found is None:
        acc.gaps.append("ocr evidence claimed but ocr_text_found "
                        "is null")
        found_tokens = set()
    elif not isinstance(found, str):
        acc.fails.append("ocr_text_found is not a string/null: %r"
                         % (found,))
        found_tokens = set()
    else:
        found_tokens = set(found.split())
    for label in labels:
        if found is not None and label not in found_tokens:
            acc.fails.append("ocr claim for %r not in ocr_text_found "
                             "%r" % (label, found))
        if artifacts is None:
            continue
        path = os.path.join(artifacts, "ocr-%s.txt" % label)
        if not os.path.exists(path):
            continue       # optional corroborator; absence tolerated
        with open(path, encoding="utf-8", errors="replace") as fh:
            if not OCR_EXPECT[label].search(fh.read()):
                acc.fails.append("ocr-%s.txt does not contain the "
                                 "claimed text" % label)
    if artifacts is None:
        acc.warnings.append("ocr claim uncorroborated "
                            "(report-only check)")


def _check_provisioned_txt(report, mode, artifacts, acc):
    if mode != "wizard-full" or artifacts is None:
        return
    path = os.path.join(artifacts, "provisioned-check.txt")
    if not os.path.exists(path):
        return           # optional corroborator; absence tolerated
    on_disk = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if "=" in line:
                key, value = line.strip().split("=", 1)
                on_disk[key] = int(value) if value.isdigit() else value
    checks = report.get("checks") or {}
    for key, value in on_disk.items():
        if key in checks and checks[key] != value:
            acc.fails.append("report checks.%s=%r disagrees with "
                             "provisioned-check.txt %r (stale/mixed "
                             "bundle)" % (key, checks[key], value))


def check_report(report, artifacts_dir=None, expected_mode=None,
                 require_secure=False, allow_heuristic=True,
                 expected_image_sha256=None):
    """Re-derive the verdict for one qemu-smoke report dict."""
    if not isinstance(report, dict):
        return Result("inconclusive", ("report is not a JSON object",))
    mode, verdict = report.get("mode"), report.get("verdict")
    evidence = report.get("evidence_level")
    if report.get("test") != "qemu-smoke":
        return Result("inconclusive",
                      ("not a qemu-smoke report: test=%r"
                       % (report.get("test"),),))
    if mode not in MODES or verdict not in VERDICTS:
        return Result("inconclusive",
                      ("unknown mode/verdict: %r/%r" % (mode, verdict),))
    if verdict != "pass":
        # Never upgrade: marker checks at 1 do not override a reported
        # fail/inconclusive (power-off, timeout, environment, ...).
        return Result(verdict,
                      ("reported %s preserved, not upgraded: %s"
                       % (verdict, report.get("detail") or "no detail"),))

    acc = _Acc()
    if expected_mode and mode != expected_mode:
        acc.fails.append("%s pass presented where %s evidence is "
                         "required" % (mode, expected_mode))
    if not isinstance(evidence, str) or not EVIDENCE_RE[mode].match(
            evidence or ""):
        acc.fails.append("evidence_level %r is not a level %s mode "
                         "can produce" % (evidence, mode))
        evidence = evidence if isinstance(evidence, str) else ""
    if require_secure and "+secure-" not in evidence:
        acc.fails.append("Secure Mode reboot evidence required but "
                         "evidence_level is %r" % evidence)
    if not allow_heuristic and _has_heuristic(evidence):
        acc.fails.append("heuristic evidence not accepted by caller "
                         "(evidence_level %r)" % evidence)
    if _has_heuristic(evidence):
        acc.warnings.append("heuristic framebuffer evidence, not "
                            "exact-text proof")

    detail = report.get("detail")
    if not isinstance(detail, str) or not detail.strip():
        acc.gaps.append("detail missing/empty")
    elif "ORIGINAL IMAGE CHANGED" in detail:
        acc.fails.append("detail says the original image changed but "
                         "verdict is pass")
    if not isinstance(report.get("image"), str) \
            or not report["image"].strip():
        acc.gaps.append("image path missing")
    if not isinstance(report.get("ovmf_code"), str) \
            or not report["ovmf_code"].strip():
        acc.gaps.append("ovmf_code missing")
    accel = report.get("accel")
    if accel is None:
        acc.gaps.append("accel missing")
    elif accel not in ACCELS:
        acc.fails.append("unknown accel %r" % (accel,))
    network = report.get("network")
    if network is None:
        acc.gaps.append("network field missing")
    elif network != NETWORK_NONE:
        acc.fails.append("guest was not network-isolated: network=%r"
                         % (network,))
    duration = report.get("duration_seconds")
    if duration is None:
        acc.gaps.append("duration_seconds missing")
    elif not _is_int(duration) or duration < 0:
        acc.fails.append("duration_seconds is not an int >= 0: %r"
                         % (duration,))

    _check_hashes(report, expected_image_sha256, acc)
    _check_checks(report, mode, acc)
    _check_screenshots(report, mode, evidence, artifacts_dir, acc)
    _check_serial(mode, evidence, artifacts_dir, acc)
    _check_ocr(mode, evidence, report, artifacts_dir, acc)
    _check_provisioned_txt(report, mode, artifacts_dir, acc)
    if artifacts_dir is None and not _has_serial(evidence) \
            and not _ocr_labels(mode, evidence):
        acc.warnings.append("screenshots uncorroborated "
                            "(report-only check)")

    if acc.fails:
        return Result("fail", tuple(acc.fails + acc.gaps),
                      tuple(acc.warnings))
    if acc.gaps:
        return Result("inconclusive", tuple(acc.gaps),
                      tuple(acc.warnings))
    return Result("pass", (), tuple(acc.warnings))


def check_path(path, report_only=False, **kwargs):
    """Check a run dir (report.json + artifacts) or a report file."""
    if os.path.isdir(path):
        report_file = os.path.join(path, "report.json")
        artifacts = None if report_only else path
    else:
        report_file = path
        artifacts = None if report_only else os.path.dirname(
            os.path.abspath(path))
    try:
        report = load_report(report_file)
    except EvidenceError as exc:
        return Result(exc.verdict, (str(exc),))
    return check_report(report, artifacts_dir=artifacts, **kwargs)


# --------------------------------------------------------------------- CLI
def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Verify qemu-smoke evidence bundles "
                    "(no paths: run unit tests).")
    parser.add_argument("paths", nargs="*",
                        help="run dir(s) or report.json file(s)")
    parser.add_argument("--expect-mode", choices=MODES)
    parser.add_argument("--require-secure", action="store_true")
    parser.add_argument("--no-heuristic", action="store_true")
    parser.add_argument("--expect-image-sha256")
    parser.add_argument("--report-only", action="store_true",
                        help="skip artifact corroboration")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    if not args.paths:
        unittest.main(argv=[sys.argv[0]],
                      verbosity=2 if args.verbose else 1)
        return 0
    if args.expect_image_sha256 and not SHA256_RE.match(
            args.expect_image_sha256):
        parser.error("--expect-image-sha256 must be 64 hex chars")
    worst = 0
    for path in args.paths:
        if not os.path.exists(path):
            print("%s: no such path" % path, file=sys.stderr)
            return 2
        result = check_path(
            path, report_only=args.report_only,
            expected_mode=args.expect_mode,
            require_secure=args.require_secure,
            allow_heuristic=not args.no_heuristic,
            expected_image_sha256=args.expect_image_sha256)
        print("%s: %s" % (path, result.verdict.upper()))
        for reason in result.reasons:
            print("  - %s" % reason)
        for warning in result.warnings:
            print("  ! %s" % warning)
        # fail (1) dominates inconclusive (3) dominates pass (0)
        if result.exit_code == 1 or worst == 0:
            worst = result.exit_code
    return worst


# ------------------------------------------------------------------- tests
HASH = "6df3797a15d53816008252739d2fd9f691dfaa995265764420bbbe1b2a53ca41"
MARKER_OK = {
    "esp_found": 1, "esp_marker": 1, "esp_marker_has_uuids": 1,
    "grub_secure_uuid_set": 1, "marock_boot_luks_magic": 1,
    "marock_boot_present": 1, "marock_system_luks_magic": 1,
    "marock_system_present": 1,
    "partitions": "MAROCK-BOOT,MAROCK-ESP,MAROCK-LIVE,MAROCK-SYSTEM",
    "provisioned": 1,
}
INSTALLER_MENU = ("*Marock Linux (Normal Mode)\n"
                  " Marock Linux (Secure Mode)\n"
                  " Marock First-Boot Setup (TTY wizard)\n Power off\n")
BOOT_MENU = ("*Marock Linux (Secure Mode)\n Power off\n")


def make_report(mode="menu", evidence="serial", **over):
    report = {
        "test": "qemu-smoke", "mode": mode, "verdict": "pass",
        "evidence_level": evidence, "detail": "ok",
        "image": "/build/out/marock-installer.img",
        "image_sha256_before": HASH, "image_sha256_after": HASH,
        "accel": "tcg", "ovmf_code": "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "duration_seconds": 56, "ocr_text_found": None,
        "checks": {}, "network": NETWORK_NONE,
        "screenshots": list(REQUIRED_SHOTS[mode]),
    }
    if mode == "wizard-full":
        report["checks"] = dict(MARKER_OK)
        report["duration_seconds"] = 369
    if "+secure-" in evidence:
        report["screenshots"] = report["screenshots"] + [
            "secure-prompt.ppm", "secure-menu.ppm"]
    labels = _ocr_labels(mode, evidence)
    if labels:
        report["ocr_text_found"] = " " + " ".join(labels)
    report.update(over)
    return report


def write_ppm(path, width=800, height=200, white_rows=4,
              colour=None):
    """Grayscale text-like frame: white_rows/height = nonbg fraction
    (4/200 = 0.02, inside the menu_like band; width 800 is the
    producer's minimum for a text screen)."""
    rows = []
    for y in range(height):
        if y < white_rows:
            px = bytes(colour) if colour else b"\xff\xff\xff"
        else:
            px = b"\x00\x00\x00"
        rows.append(px * width)
    with open(path, "wb") as fh:
        fh.write(b"P6\n%d %d\n255\n" % (width, height))
        fh.write(b"".join(rows))


class Bundle:
    """Temp evidence bundle with legit artifacts; mutate per test."""

    def __init__(self, test, mode="menu", evidence="serial", **over):
        self.dir = tempfile.mkdtemp()
        test.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.report = make_report(mode, evidence, **over)
        for name in self.report["screenshots"]:
            write_ppm(os.path.join(self.dir, name))
        serial = INSTALLER_MENU
        if mode == "wizard" and evidence == "serial":
            serial += "MAROCK LINUX\nContrasena de arranque: "
        if evidence.endswith("+secure-serial"):
            serial += ("Enter passphrase for hd0,gpt3 (uuid): \n"
                       + BOOT_MENU)
        self.write("serial.log", serial)
        if mode == "wizard-full":
            self.write("provisioned-check.txt", "".join(
                "%s=%s\n" % kv for kv in sorted(MARKER_OK.items())))
        for label in _ocr_labels(mode, evidence):
            self.write("ocr-%s.txt" % label,
                       {"menu": "Marock Linux (Normal Mode)",
                        "wizard": "MAROCK LINUX",
                        "setup-complete": "SETUP COMPLETE",
                        "secure-menu": "Marock Linux (Secure Mode)",
                        }[label])

    def write(self, name, text):
        with open(os.path.join(self.dir, name), "w") as fh:
            fh.write(text)

    def check(self, **kwargs):
        return check_report(self.report, artifacts_dir=self.dir,
                            **kwargs)


class LegitPassTests(unittest.TestCase):
    """False-FAIL guards: every shape qemu-smoke.sh legitimately emits."""

    def test_all_legit_mode_evidence_combos_pass(self):
        combos = [("menu", "serial"), ("menu", "ocr"),
                  ("menu", "heuristic"), ("wizard", "serial"),
                  ("wizard", "ocr"), ("wizard", "heuristic"),
                  ("wizard-full", "marker"),
                  ("wizard-full", "marker+ocr"),
                  ("wizard-full", "marker+secure-heuristic"),
                  ("wizard-full", "marker+secure-serial"),
                  ("wizard-full", "marker+secure-ocr"),
                  ("wizard-full", "marker+ocr+secure-serial")]
        for mode, evidence in combos:
            with self.subTest(mode=mode, evidence=evidence):
                bundle = Bundle(self, mode, evidence)
                result = bundle.check()
                self.assertEqual(result.verdict, "pass", result.reasons)

    def test_no_hash_original_passes_with_warning(self):
        bundle = Bundle(self, image_sha256_before=None,
                        image_sha256_after=None)
        result = bundle.check()
        self.assertEqual(result.verdict, "pass")
        self.assertTrue(any("hash not verified" in w
                            for w in result.warnings))

    def test_uppercase_hash_and_extra_fields_tolerated(self):
        bundle = Bundle(self, image_sha256_before=HASH.upper(),
                        image_sha256_after=HASH,
                        future_field={"anything": 1},
                        screenshots=["menu.ppm", "menu-final.ppm",
                                     "poll.ppm", "menu.ppm"])
        write_ppm(os.path.join(bundle.dir, "poll.ppm"))
        self.assertEqual(bundle.check().verdict, "pass")

    def test_trimmed_bundle_without_optional_corroborators(self):
        bundle = Bundle(self, "wizard-full", "marker+ocr")
        os.remove(os.path.join(bundle.dir, "provisioned-check.txt"))
        os.remove(os.path.join(bundle.dir, "ocr-setup-complete.txt"))
        self.assertEqual(bundle.check().verdict, "pass")

    def test_report_only_passes_with_uncorroborated_warning(self):
        result = check_report(make_report("menu", "serial"))
        self.assertEqual(result.verdict, "pass")
        self.assertTrue(any("uncorroborated" in w
                            for w in result.warnings))

    def test_ppm_crlf_header_tolerated(self):
        bundle = Bundle(self, "menu", "heuristic")
        path = os.path.join(bundle.dir, "menu.ppm")
        with open(path, "rb") as fh:
            raster = fh.read().split(b"255\n", 1)[1]
        with open(path, "wb") as fh:
            fh.write(b"P6\r\n800 200\r\n255\r\n" + raster)
        self.assertEqual(bundle.check().verdict, "pass")

    def test_duration_zero_and_kvm_tolerated(self):
        bundle = Bundle(self, duration_seconds=0, accel="kvm")
        self.assertEqual(bundle.check().verdict, "pass")

    def test_expected_mode_secure_and_hash_satisfied(self):
        bundle = Bundle(self, "wizard-full", "marker+secure-serial")
        result = bundle.check(expected_mode="wizard-full",
                              require_secure=True,
                              expected_image_sha256=HASH.upper())
        self.assertEqual(result.verdict, "pass", result.reasons)


class FalsePassTests(unittest.TestCase):
    """Inflated / stale / contradictory pass claims must not pass."""

    def assert_not_pass(self, result, verdict=None):
        self.assertNotEqual(result.verdict, "pass", result.reasons)
        if verdict:
            self.assertEqual(result.verdict, verdict, result.reasons)

    def test_hash_changed_is_fail(self):
        bundle = Bundle(self, image_sha256_after="0" * 64)
        self.assert_not_pass(bundle.check(), "fail")

    def test_stale_image_hash_is_fail(self):
        bundle = Bundle(self)
        self.assert_not_pass(
            bundle.check(expected_image_sha256="0" * 64), "fail")

    def test_menu_pass_is_not_wizard_full_evidence(self):
        bundle = Bundle(self, "menu", "serial")
        self.assert_not_pass(
            bundle.check(expected_mode="wizard-full"), "fail")

    def test_require_secure_and_no_heuristic_gates(self):
        bundle = Bundle(self, "wizard-full", "marker")
        self.assert_not_pass(bundle.check(require_secure=True), "fail")
        bundle = Bundle(self, "menu", "heuristic")
        self.assert_not_pass(bundle.check(allow_heuristic=False),
                             "fail")

    def test_impossible_evidence_levels(self):
        for mode, evidence in [("menu", "marker"), ("menu", "none"),
                               ("wizard", "marker+secure-serial"),
                               ("wizard-full", "heuristic"),
                               ("wizard-full", "serial"),
                               ("wizard-full", "secure-serial"),
                               ("wizard-full", "marker+secure"),
                               ("menu", "SERIAL"), ("menu", "")]:
            with self.subTest(mode=mode, evidence=evidence):
                bundle = Bundle(self, mode, "serial"
                                if mode != "wizard-full" else "marker")
                bundle.report["evidence_level"] = evidence
                self.assert_not_pass(bundle.check(), "fail")

    def test_marker_check_zero_string_bool_float(self):
        for bad in (0, "1", True, 1.0, 2):
            with self.subTest(bad=bad):
                bundle = Bundle(self, "wizard-full", "marker")
                bundle.report["checks"]["esp_marker"] = bad
                self.assert_not_pass(bundle.check(), "fail")

    def test_marker_checks_missing_is_inconclusive_not_pass(self):
        bundle = Bundle(self, "wizard-full", "marker", checks={})
        self.assert_not_pass(bundle.check(), "inconclusive")

    def test_partitions_missing_label_is_fail(self):
        bundle = Bundle(self, "wizard-full", "marker")
        bundle.report["checks"]["partitions"] = "MAROCK-ESP,MAROCK-LIVE"
        self.assert_not_pass(bundle.check(), "fail")

    def test_network_and_bad_accel_and_negative_duration(self):
        for over in ({"network": "user"},
                     {"accel": "xen"},
                     {"duration_seconds": -1},
                     {"duration_seconds": True}):
            with self.subTest(over=over):
                self.assert_not_pass(Bundle(self, **over).check(),
                                     "fail")

    def test_serial_claim_without_serial_text(self):
        bundle = Bundle(self, "menu", "serial")
        bundle.write("serial.log", "BdsDxe: loading boot option\n")
        self.assert_not_pass(bundle.check(), "fail")
        bundle = Bundle(self, "wizard", "serial")
        bundle.write("serial.log", INSTALLER_MENU)
        self.assert_not_pass(bundle.check(), "fail")

    def test_serial_claim_without_serial_log_is_inconclusive(self):
        bundle = Bundle(self, "menu", "serial")
        os.remove(os.path.join(bundle.dir, "serial.log"))
        self.assert_not_pass(bundle.check(), "inconclusive")

    def test_secure_serial_needs_prompt_then_boot_menu(self):
        # Installer menu alone lists Secure Mode: not unlock evidence.
        bundle = Bundle(self, "wizard-full", "marker+secure-serial")
        bundle.write("serial.log", INSTALLER_MENU)
        self.assert_not_pass(bundle.check(), "fail")
        # Prompt, then back to the installer menu (wrong passphrase).
        bundle.write("serial.log", INSTALLER_MENU
                     + "Enter passphrase for hd0,gpt3: \n"
                     + INSTALLER_MENU)
        self.assert_not_pass(bundle.check(), "fail")
        # Prompt but no menu after it.
        bundle.write("serial.log", INSTALLER_MENU
                     + "Enter passphrase for hd0,gpt3: \n")
        self.assert_not_pass(bundle.check(), "fail")

    def test_ocr_claim_without_label_or_text(self):
        bundle = Bundle(self, "wizard-full", "marker+ocr",
                        ocr_text_found=" menu")
        self.assert_not_pass(bundle.check(), "fail")
        bundle = Bundle(self, "menu", "ocr", ocr_text_found=None)
        self.assert_not_pass(bundle.check(), "inconclusive")
        bundle = Bundle(self, "menu", "ocr")
        bundle.write("ocr-menu.txt", "TianoCore firmware setup")
        self.assert_not_pass(bundle.check(), "fail")

    def test_missing_screenshot_is_inconclusive(self):
        bundle = Bundle(self)
        os.remove(os.path.join(bundle.dir, "menu-final.ppm"))
        self.assert_not_pass(bundle.check(), "inconclusive")
        bundle = Bundle(self, screenshots=["menu.ppm"])
        self.assert_not_pass(bundle.check(), "inconclusive")

    def test_truncated_and_placeholder_screenshots_are_fail(self):
        bundle = Bundle(self)
        with open(os.path.join(bundle.dir, "menu.ppm"), "r+b") as fh:
            fh.truncate(1000)
        self.assert_not_pass(bundle.check(), "fail")
        bundle = Bundle(self, "menu", "heuristic")
        write_ppm(os.path.join(bundle.dir, "menu.ppm"),
                  width=640, height=480, white_rows=2)
        self.assert_not_pass(bundle.check(), "fail")

    def test_heuristic_claim_contradicted_by_frame(self):
        # Blank frame, coloured logo frame, sparse prompt frame:
        # none is a menu_like screen.
        for kwargs in ({"white_rows": 0},
                       {"white_rows": 10, "colour": (200, 30, 30)},
                       {"white_rows": 1}):
            with self.subTest(kwargs=kwargs):
                bundle = Bundle(self, "menu", "heuristic")
                write_ppm(os.path.join(bundle.dir, "menu.ppm"),
                          **kwargs)
                self.assert_not_pass(bundle.check(), "fail")

    def test_screenshot_traversal_and_symlink_escape(self):
        bundle = Bundle(self, screenshots=["menu.ppm", "../menu.ppm",
                                           "menu-final.ppm"])
        self.assert_not_pass(bundle.check(), "fail")
        bundle = Bundle(self)
        outside = os.path.join(tempfile.mkdtemp(), "stale.ppm")
        write_ppm(outside)
        os.remove(os.path.join(bundle.dir, "menu.ppm"))
        os.symlink(outside, os.path.join(bundle.dir, "menu.ppm"))
        self.assert_not_pass(bundle.check(), "fail")

    def test_provisioned_txt_disagreement_is_fail(self):
        bundle = Bundle(self, "wizard-full", "marker")
        bundle.write("provisioned-check.txt",
                     "esp_marker=0\nprovisioned=0\n")
        self.assert_not_pass(bundle.check(), "fail")

    def test_detail_admitting_hash_change_is_fail(self):
        bundle = Bundle(
            self, detail="ok | ORIGINAL IMAGE CHANGED (hash mismatch)")
        self.assert_not_pass(bundle.check(), "fail")

    def test_one_sided_hash_is_inconclusive(self):
        bundle = Bundle(self, image_sha256_after=None)
        self.assert_not_pass(bundle.check(), "inconclusive")
        bundle = Bundle(self, image_sha256_before="not-a-hash")
        self.assert_not_pass(bundle.check(), "fail")

    def test_unknown_schema_is_inconclusive(self):
        for report in ({}, {"test": "other"}, [], None,
                       dict(make_report(), mode="secure"),
                       make_report(verdict="passed")):
            with self.subTest(report=report):
                self.assert_not_pass(check_report(report),
                                     "inconclusive")


class PreservedVerdictTests(unittest.TestCase):
    """Reported fail/inconclusive is never upgraded to pass."""

    def test_fail_with_perfect_marker_checks_stays_fail(self):
        report = make_report("wizard-full", "marker", verdict="fail",
                             detail="guest did not power off")
        self.assertEqual(check_report(report).verdict, "fail")

    def test_inconclusive_stays_inconclusive(self):
        report = make_report("wizard-full", "marker",
                             verdict="inconclusive",
                             detail="marker not seen in timeout")
        result = check_report(report)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(result.exit_code, 3)


class CliTests(unittest.TestCase):
    def run_main(self, argv):
        with contextlib.redirect_stdout(io.StringIO()):
            return main(argv)

    def _write_bundle(self, bundle):
        with open(os.path.join(bundle.dir, "report.json"), "w") as fh:
            json.dump(bundle.report, fh)
        return bundle.dir

    def test_exit_codes(self):
        good = self._write_bundle(Bundle(self))
        self.assertEqual(self.run_main([good]), 0)
        bad = Bundle(self, image_sha256_after="0" * 64)
        self.assertEqual(self.run_main([self._write_bundle(bad)]), 1)
        gap = Bundle(self)
        os.remove(os.path.join(gap.dir, "serial.log"))
        self.assertEqual(self.run_main([self._write_bundle(gap)]), 3)
        self.assertEqual(self.run_main(["/nonexistent/qemu-evidence"]), 2)
        # fail dominates inconclusive when checking several bundles
        self.assertEqual(self.run_main([gap.dir, bad.dir]), 1)

    def test_report_file_and_report_only(self):
        bundle = Bundle(self)
        path = os.path.join(self._write_bundle(bundle), "report.json")
        self.assertEqual(self.run_main([path]), 0)
        os.remove(os.path.join(bundle.dir, "serial.log"))
        self.assertEqual(self.run_main([path]), 3)
        self.assertEqual(self.run_main([path, "--report-only"]), 0)

    def test_missing_report_in_dir_is_inconclusive(self):
        empty = tempfile.mkdtemp()
        self.assertEqual(self.run_main([empty]), 3)

    def test_duplicate_keys_and_nan_rejected(self):
        bundle = Bundle(self)
        path = os.path.join(bundle.dir, "report.json")
        with open(path, "w") as fh:
            fh.write('{"test": "qemu-smoke", "verdict": "fail",'
                     ' "verdict": "pass"}')
        self.assertEqual(check_path(bundle.dir).verdict, "fail")
        with open(path, "w") as fh:
            fh.write('{"test": "qemu-smoke", "duration_seconds": NaN}')
        self.assertEqual(check_path(bundle.dir).verdict,
                         "inconclusive")


if __name__ == "__main__":
    sys.exit(main())
