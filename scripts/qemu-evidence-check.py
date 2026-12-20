#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Validate QEMU smoke-test evidence without running QEMU.

``tests/qemu-smoke.sh`` leaves an evidence directory per run:
``report.json`` + PPM screenshots + ``serial.log`` (and, for
``wizard-full``, ``provisioned-check.txt``).  This checker re-validates
that bundle after the fact -- in CI, on another machine, or before
citing a run as evidence -- using only the Python standard library.
It never boots anything, never writes to the evidence directory, and
never inflates what the evidence proves: a ``heuristic`` PASS stays
heuristic, it is only checked for internal consistency.

What is checked
---------------
Report (``report.json``):
  * valid JSON object, no duplicate keys, required fields with exact
    types (bools are not ints), known mode/verdict/accel values;
  * ``evidence_level`` grammar (``serial``/``ocr``/``heuristic``/
    ``marker``, ``+``-combinations, ``secure-*`` suffixes) and its
    consistency with mode + verdict: e.g. a ``wizard-full`` PASS must
    claim ``marker`` evidence, a ``menu`` PASS must list
    ``menu.ppm`` + ``menu-final.ppm``;
  * ``checks`` for a ``wizard-full`` PASS: every provisioning check
    (GPT labels, LUKS magic, ESP marker/UUIDs, Secure grub.cfg) is 1,
    cross-checked against ``provisioned-check.txt`` when present;
  * claimed evidence is actually present: ``serial`` evidence needs
    the expected menu text in ``serial.log``, ``ocr`` evidence needs
    ``ocr_text_found`` (and warns without the ``ocr-*.txt`` dump).

Screenshots (every name listed in the report):
  * plain basename inside the evidence dir (no ``../``, no absolute
    paths, no symlinks escaping the bundle);
  * strict binary PPM (P6, maxval 255, sane dimensions, file size
    exactly header + width*height*3 -- truncated or padded files
    fail), SHA-256 computed and reported;
  * for a PASS: no screenshot may be the QEMU "display not
    initialized" placeholder or a blank/single-colour frame.
  * warnings: duplicate frame content under two names, mixed
    resolutions, unlisted PPMs (known scratch frames such as
    ``poll.ppm`` excluded), screenshots newer than the report
    (possible post-run replacement; copying a bundle can also do
    this, hence only a warning).

Image hash:
  * ``image_sha256_before``/``after`` must be well-formed SHA-256
    (or both null when the run used ``--no-hash-original``, which
    warns: the original-untouched claim is then unverified);
  * before != after is an error: the original image changed;
  * ``--expect-sha256 HEX`` pins the expected image hash;
  * ``--image PATH`` re-hashes a local copy of the image (streamed)
    and compares; ``--check-report-image`` does the same with the
    path recorded in the report.  Neither is on by default: an old
    report legitimately points at an image that has since been
    rebuilt, and re-hashing ~3 GiB should be opt-in.

Exit codes (same convention as ``tests/qemu-smoke.sh``):
  0  evidence valid and verdict is pass
     (or, with ``--allow-nonpass``, evidence is internally
     consistent whatever the verdict -- for archiving a FAIL run)
  1  evidence invalid/inconsistent, or verdict is fail
  2  usage/environment error (missing input, bad option value)
  3  evidence consistent but verdict is inconclusive

``--strict`` promotes every warning to an error.  ``--json`` prints a
machine-readable result (including per-screenshot SHA-256) instead of
the human summary.  ``--self-test`` runs synthetic fixtures in a
temporary directory (no QEMU, no repo files touched).

Usage:
    scripts/qemu-evidence-check.py build/out/qemu-smoke/<run-dir> [...]
    scripts/qemu-evidence-check.py --image build/out/<installer>.img DIR
    scripts/qemu-evidence-check.py --expect-sha256 <hex> --json DIR
    scripts/qemu-evidence-check.py --self-test
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

MODES = ("menu", "wizard", "wizard-full")
VERDICTS = ("pass", "fail", "inconclusive")
ACCELS = ("kvm", "tcg")
EVIDENCE_PARTS = ("serial", "ocr", "heuristic", "marker", "none",
                  "secure-serial", "secure-ocr", "secure-heuristic")
NETWORK = "none (-nic none)"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# Provisioning checks a wizard-full PASS must report as 1; mirrors
# check_provisioned() in tests/qemu-smoke.sh.
REQUIRED_CHECKS = ("marock_boot_present", "marock_boot_luks_magic",
                   "marock_system_present", "marock_system_luks_magic",
                   "esp_found", "esp_marker", "esp_marker_has_uuids",
                   "grub_secure_uuid_set", "provisioned")
KNOWN_CHECKS = frozenset(REQUIRED_CHECKS) | {"partitions"}
# Screenshots a PASS of each mode must list (see finish() call sites
# in tests/qemu-smoke.sh).
REQUIRED_SHOTS = {
    "menu": ("menu.ppm", "menu-final.ppm"),
    "wizard": ("menu.ppm", "wizard.ppm"),
    "wizard-full": ("menu.ppm", "wizard.ppm", "setup-complete.ppm"),
}
SECURE_SHOTS = ("secure-prompt.ppm", "secure-menu.ppm")
# Frames the smoke script probes but never lists in the report.
SCRATCH_SHOTS = frozenset({"poll.ppm", "wizard-before-type.ppm",
                           "wizard-after-type.ppm", "after-exit.ppm"})
REPORT_FIELDS = frozenset({
    "test", "mode", "verdict", "evidence_level", "detail", "image",
    "image_sha256_before", "image_sha256_after", "accel", "ovmf_code",
    "duration_seconds", "ocr_text_found", "checks", "screenshots",
    "network",
})
MAX_REPORT_BYTES = 1 << 20          # report.json is ~1 KiB in practice
MAX_SCREENSHOT_BYTES = 64 << 20     # 1280x800 P6 is ~3 MiB
MAX_SERIAL_BYTES = 16 << 20
MAX_DIMENSION = 4096


@dataclass
class Options:
    allow_nonpass: bool = False
    strict: bool = False
    image: Path | None = None
    check_report_image: bool = False
    expect_sha256: str | None = None


@dataclass
class Findings:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def error(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


# --------------------------------------------------------------------- PPM
def analyse_ppm(data: bytes) -> dict:
    """Strict P6 parse + framebuffer summary.

    Thresholds mirror analyse_ppm() in tests/qemu-smoke.sh so a frame
    the smoke test called menu/text/prompt-like is classified the
    same way here.  Raises ValueError on any structural problem.
    """
    tokens: list[bytes] = []
    idx = 0
    while len(tokens) < 4:  # magic, width, height, maxval; # comments ok
        while idx < len(data) and data[idx:idx + 1] in b" \t\r\n":
            idx += 1
        if idx >= len(data):
            raise ValueError("truncated PPM header")
        if data[idx:idx + 1] == b"#":
            while idx < len(data) and data[idx:idx + 1] != b"\n":
                idx += 1
            continue
        start = idx
        while idx < len(data) and data[idx:idx + 1] not in b" \t\r\n":
            idx += 1
        tokens.append(data[start:idx])
    if idx >= len(data):
        raise ValueError("PPM header not terminated")
    idx += 1  # exactly one whitespace byte after maxval
    if tokens[0] != b"P6":
        raise ValueError(f"not a P6 PPM: {tokens[0]!r}")
    try:
        width, height, maxval = (int(tokens[1]), int(tokens[2]),
                                 int(tokens[3]))
    except ValueError:
        raise ValueError(f"non-numeric PPM header: {tokens[1:]!r}") from None
    if not (1 <= width <= MAX_DIMENSION and 1 <= height <= MAX_DIMENSION):
        raise ValueError(f"implausible PPM dimensions {width}x{height}")
    if maxval != 255:
        raise ValueError(f"unsupported PPM maxval {maxval} (want 255)")
    expected = idx + width * height * 3
    if len(data) != expected:
        raise ValueError(
            f"PPM size {len(data)} != header+{width}x{height}x3 "
            f"({expected}): truncated or padded screenshot")
    pixels = data[idx:]
    counts: dict[bytes, int] = {}
    nonblack = sampled = 0
    for i in range(0, len(pixels) - 2, 9):  # every 3rd pixel, as upstream
        rgb = pixels[i:i + 3]
        counts[rgb] = counts.get(rgb, 0) + 1
        sampled += 1
        if rgb != b"\x00\x00\x00":
            nonblack += 1
    background = max(counts, key=counts.get) if counts else b"\x00" * 3
    nonbg = sampled - counts.get(background, 0)
    nonbg_frac = nonbg / sampled if sampled else 0.0
    coloured = sum(n for rgb, n in counts.items()
                   if rgb != background
                   and max(rgb) - min(rgb) > 24)
    col_frac = coloured / nonbg if nonbg else 0.0
    nb_frac = nonblack / sampled if sampled else 0.0
    return {
        "width": width,
        "height": height,
        "colours_sampled": len(counts),
        "nonblack_frac": round(nb_frac, 4),
        "nonbg_frac": round(nonbg_frac, 4),
        "coloured_frac": round(col_frac, 4),
        # QEMU placeholder before the guest initialises the display.
        "placeholder": bool(width <= 640 and len(counts) <= 2
                            and nb_frac < 0.01),
        "menu_like": bool(width >= 800 and 0.008 <= nonbg_frac <= 0.09
                          and col_frac < 0.05 and len(counts) >= 2),
        "text_like": bool(width >= 800 and nonbg_frac >= 0.008
                          and col_frac < 0.05 and len(counts) >= 2),
        "prompt_like": bool(width >= 800 and 0.004 <= nonbg_frac <= 0.02
                            and col_frac < 0.05 and len(counts) >= 2),
    }


# ------------------------------------------------------------------ report
def load_report(path: Path, f: Findings) -> dict | None:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        f.error(f"cannot read report: {exc}")
        return None
    if len(raw) > MAX_REPORT_BYTES:
        f.error(f"report is {len(raw)} bytes (> {MAX_REPORT_BYTES}); "
                "not a qemu-smoke report.json")
        return None

    def no_duplicates(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON key {key!r}")
            obj[key] = value
        return obj

    try:
        report = json.loads(raw.decode("utf-8"),
                            object_pairs_hook=no_duplicates)
    except (UnicodeDecodeError, ValueError) as exc:
        f.error(f"report is not valid JSON: {exc}")
        return None
    if not isinstance(report, dict):
        f.error("report JSON is not an object")
        return None
    return report


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def check_report_schema(report: dict, f: Findings) -> bool:
    """Field/type validation.  Returns False if too broken to continue."""
    ok = True
    for name in sorted(REPORT_FIELDS - report.keys()):
        f.error(f"report missing field {name!r}")
        ok = False
    for name in sorted(report.keys() - REPORT_FIELDS):
        f.warn(f"report has unknown field {name!r} "
               "(newer qemu-smoke.sh?)")
    if not ok:
        return False

    def bad(field_name, want):
        nonlocal ok
        f.error(f"report field {field_name!r} must be {want}, "
                f"got {report[field_name]!r}")
        ok = False

    if report["test"] != "qemu-smoke":
        bad("test", "'qemu-smoke'")
    if report["mode"] not in MODES:
        bad("mode", f"one of {MODES}")
    if report["verdict"] not in VERDICTS:
        bad("verdict", f"one of {VERDICTS}")
    if report["accel"] not in ACCELS:
        bad("accel", f"one of {ACCELS}")
    if report["network"] != NETWORK:
        bad("network", f"{NETWORK!r} (evidence must come from a "
                       "network-less run)")
    for name in ("evidence_level", "detail", "image", "ovmf_code"):
        if not isinstance(report[name], str) or not report[name]:
            bad(name, "a non-empty string")
    if not _is_int(report["duration_seconds"]) \
            or report["duration_seconds"] < 0:
        bad("duration_seconds", "an integer >= 0")
    if report["ocr_text_found"] is not None \
            and not isinstance(report["ocr_text_found"], str):
        bad("ocr_text_found", "a string or null")
    if not isinstance(report["checks"], dict):
        bad("checks", "an object")
    shots = report["screenshots"]
    if not isinstance(shots, list) \
            or not all(isinstance(s, str) and s for s in shots):
        bad("screenshots", "a list of non-empty strings")
    elif len(set(shots)) != len(shots):
        f.error("report lists a screenshot more than once")
        ok = False
    return ok


def check_evidence_level(report: dict, f: Findings) -> list[str]:
    parts = report["evidence_level"].split("+")
    for part in parts:
        if part not in EVIDENCE_PARTS:
            f.error(f"unknown evidence_level component {part!r} "
                    f"in {report['evidence_level']!r}")
    if len(set(parts)) != len(parts):
        f.error(f"evidence_level {report['evidence_level']!r} "
                "repeats a component")
    if "none" in parts and len(parts) > 1:
        f.error("evidence_level 'none' cannot be combined with "
                "other components")
    secure = [p for p in parts if p.startswith("secure-")]
    if secure and "marker" not in parts:
        f.error(f"evidence_level {report['evidence_level']!r}: "
                "secure-* evidence only exists after wizard-full "
                "provisioning (marker)")
    if report["verdict"] == "pass":
        if "none" in parts:
            f.error("verdict is pass but evidence_level is 'none'")
        mode = report["mode"]
        if mode == "wizard-full" and "marker" not in parts:
            f.error("wizard-full pass without 'marker' evidence: "
                    "provisioning was not host-side verified")
        if mode in ("menu", "wizard") and "marker" in parts:
            f.error(f"{mode} pass claims 'marker' evidence, which "
                    "only wizard-full produces")
        if secure and mode != "wizard-full":
            f.error(f"{mode} pass claims secure-* evidence")
    return parts


def check_checks(report: dict, evidence_dir: Path, f: Findings) -> None:
    checks = report["checks"]
    for key, value in checks.items():
        if key not in KNOWN_CHECKS:
            f.warn(f"unknown provisioning check {key!r}")
        elif key == "partitions":
            if not isinstance(value, str):
                f.error("checks.partitions must be a string")
        elif not _is_int(value) or value not in (0, 1):
            f.error(f"checks.{key} must be 0 or 1, got {value!r}")
    if report["mode"] != "wizard-full" and checks:
        f.warn(f"{report['mode']} report carries provisioning checks; "
               "only wizard-full produces them")
    if report["mode"] == "wizard-full" and report["verdict"] == "pass":
        for key in REQUIRED_CHECKS:
            if checks.get(key) != 1:
                f.error(f"wizard-full pass but checks.{key} is "
                        f"{checks.get(key)!r}, want 1")
        partitions = checks.get("partitions", "")
        for label in ("MAROCK-BOOT", "MAROCK-SYSTEM"):
            if label not in str(partitions).split(","):
                f.error(f"wizard-full pass but checks.partitions "
                        f"{partitions!r} lacks {label}")
    # Cross-check the raw helper output the run left behind.
    raw_path = evidence_dir / "provisioned-check.txt"
    if report["mode"] == "wizard-full" and report["verdict"] == "pass" \
            and not raw_path.is_file():
        f.warn("provisioned-check.txt missing from evidence dir; "
               "checks taken from report.json only")
    if raw_path.is_file() and checks:
        try:
            lines = raw_path.read_text(errors="replace").splitlines()
        except OSError as exc:
            f.warn(f"cannot read provisioned-check.txt: {exc}")
            return
        for line in lines:
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip()
            if key not in checks:
                continue
            expected = str(checks[key])
            if value != expected:
                f.error(f"provisioned-check.txt {key}={value} "
                        f"disagrees with report checks.{key}={expected}")


def check_screenshots(report: dict, evidence_dir: Path,
                      f: Findings) -> list[dict]:
    infos: list[dict] = []
    listed = report["screenshots"]
    if report["verdict"] == "pass":
        for name in REQUIRED_SHOTS[report["mode"]]:
            if name not in listed:
                f.error(f"{report['mode']} pass does not list "
                        f"required screenshot {name!r}")
        if any(p.startswith("secure-")
               for p in report["evidence_level"].split("+")):
            for name in SECURE_SHOTS:
                if name not in listed:
                    f.error(f"secure-* evidence does not list "
                            f"required screenshot {name!r}")
    if not listed:
        if report["verdict"] == "pass":
            f.error("pass verdict with no screenshots listed")
        else:
            f.warn("no screenshots listed in report")

    by_hash: dict[str, str] = {}
    dimensions: set[tuple[int, int]] = set()
    report_mtime = None
    try:
        report_mtime = (evidence_dir / "report.json").stat().st_mtime
    except OSError:
        pass
    for name in listed:
        # Screenshots are basenames written next to report.json; any
        # path component means the bundle points outside itself.
        if Path(name).name != name or name in (".", "..") \
                or not name.endswith(".ppm"):
            f.error(f"screenshot {name!r} is not a plain .ppm "
                    "basename inside the evidence dir")
            continue
        path = evidence_dir / name
        if path.is_symlink():
            f.error(f"screenshot {name!r} is a symlink; evidence "
                    "must be self-contained")
            continue
        if not path.is_file():
            f.error(f"listed screenshot {name!r} missing from "
                    "evidence dir")
            continue
        size = path.stat().st_size
        if size == 0 or size > MAX_SCREENSHOT_BYTES:
            f.error(f"screenshot {name!r} has implausible size {size}")
            continue
        try:
            data = path.read_bytes()
            info = analyse_ppm(data)
        except (OSError, ValueError) as exc:
            f.error(f"screenshot {name!r}: {exc}")
            continue
        info = {"name": name, "bytes": size,
                "sha256": hashlib.sha256(data).hexdigest(), **info}
        infos.append(info)
        dimensions.add((info["width"], info["height"]))
        if info["sha256"] in by_hash:
            f.warn(f"screenshots {by_hash[info['sha256']]!r} and "
                   f"{name!r} are byte-identical frames")
        else:
            by_hash[info["sha256"]] = name
        if report["verdict"] == "pass":
            if info["placeholder"]:
                f.error(f"screenshot {name!r} is the QEMU "
                        "'display not initialized' placeholder, "
                        "not guest evidence")
            elif info["colours_sampled"] < 2 \
                    or info["nonbg_frac"] < 0.001:
                f.error(f"screenshot {name!r} is blank/single-colour "
                        f"(colours={info['colours_sampled']}, "
                        f"nonbg_frac={info['nonbg_frac']})")
        if report_mtime is not None \
                and path.stat().st_mtime > report_mtime + 2:
            f.warn(f"screenshot {name!r} is newer than report.json "
                   "(replaced after the run, or bundle copied "
                   "without preserving mtimes)")

    if len(dimensions) > 1:
        f.warn(f"screenshots have mixed resolutions {sorted(dimensions)}")
    try:
        on_disk = {p.name for p in evidence_dir.glob("*.ppm")}
    except OSError:
        on_disk = set()
    unlisted = sorted(on_disk - set(listed) - SCRATCH_SHOTS)
    if unlisted:
        f.warn(f"unlisted .ppm files in evidence dir: "
               f"{', '.join(unlisted)}")
    return infos


def check_serial_and_ocr(report: dict, parts: list[str],
                         evidence_dir: Path, f: Findings) -> None:
    serial_path = evidence_dir / "serial.log"
    serial_text = None
    if serial_path.is_file():
        try:
            with serial_path.open("rb") as fh:
                serial_text = fh.read(MAX_SERIAL_BYTES) \
                    .decode("utf-8", "replace")
        except OSError as exc:
            f.warn(f"cannot read serial.log: {exc}")
    expectations = []
    if "serial" in parts:
        expectations.append("Marock Linux (Normal Mode)")
    if "secure-serial" in parts:
        expectations.append("Marock Linux (Secure Mode)")
    # Claimed evidence must be present for a PASS.  On a FAIL the
    # level records what was attempted (e.g. --ocr require failing
    # writes evidence_level=ocr with ocr_text_found=null), so a
    # missing artifact there is consistent, not invalid.
    claimed = f.error if report["verdict"] == "pass" else f.warn
    for needle in expectations:
        if serial_text is None:
            claimed(f"evidence_level claims serial evidence "
                    f"({needle!r}) but serial.log is missing")
        elif needle not in serial_text:
            claimed(f"serial.log does not contain {needle!r} "
                    "claimed by evidence_level")
    if not expectations and serial_text is None \
            and report["verdict"] == "pass":
        f.warn("serial.log missing from evidence dir")
    elif serial_text is not None and not serial_text.strip() \
            and report["verdict"] == "pass":
        f.warn("serial.log is empty")

    ocr_claimed = "ocr" in parts or "secure-ocr" in parts
    if ocr_claimed and not report["ocr_text_found"]:
        claimed("evidence_level claims OCR but ocr_text_found "
                "is empty/null")
    if report["ocr_text_found"] and not ocr_claimed:
        f.warn(f"ocr_text_found={report['ocr_text_found']!r} but "
               f"evidence_level {report['evidence_level']!r} does "
               "not claim OCR")
    if ocr_claimed and not list(evidence_dir.glob("ocr-*.txt")):
        f.warn("OCR evidence claimed but no ocr-*.txt dump in "
               "evidence dir")


def check_hashes(report: dict, opts: Options, f: Findings) -> dict:
    before = report["image_sha256_before"]
    after = report["image_sha256_after"]
    for name, value in (("image_sha256_before", before),
                        ("image_sha256_after", after)):
        if value is not None and not (isinstance(value, str)
                                      and SHA256_RE.match(value)):
            f.error(f"{name} is not a lowercase SHA-256 hex digest: "
                    f"{value!r}")
    result = {"before": before, "after": after, "recomputed": None}
    if (before is None) != (after is None):
        f.error("only one of image_sha256_before/after is set; "
                "the original-untouched check is half-recorded")
        return result
    if before is None:
        f.warn("image hashes are null (--no-hash-original run): "
               "original-untouched claim is unverified")
        if opts.expect_sha256 or opts.image or opts.check_report_image:
            f.error("cannot verify image hash: report recorded none")
        return result
    if before != after:
        msg = ("original image changed during the run: "
               f"before={before} after={after}")
        if opts.allow_nonpass and report["verdict"] == "fail":
            f.warn(msg + " (consistent with the fail verdict)")
        else:
            f.error(msg)
    if "ORIGINAL IMAGE CHANGED" in report["detail"] \
            and report["verdict"] == "pass":
        f.error("detail says the original image changed but "
                "verdict is pass")
    if opts.expect_sha256 and opts.expect_sha256 != before:
        f.error(f"image hash {before} != --expect-sha256 "
                f"{opts.expect_sha256}")

    image_path = opts.image
    if image_path is None and opts.check_report_image:
        image_path = Path(report["image"])
    if image_path is not None:
        if not image_path.is_file():
            f.error(f"image to re-hash not found: {image_path}")
        else:
            try:
                recomputed = sha256_file(image_path)
            except OSError as exc:
                f.error(f"cannot hash image {image_path}: {exc}")
            else:
                result["recomputed"] = recomputed
                result["recomputed_path"] = str(image_path)
                if recomputed != before:
                    f.error(f"recomputed SHA-256 of {image_path} "
                            f"({recomputed}) != report hash ({before})")
    return result


def check_evidence(target: Path, opts: Options) -> tuple[int, dict]:
    """Validate one evidence dir (or report.json path).

    Returns (exit_code, result_dict).  Exit 2 is reserved for a
    target that does not exist at all; a present-but-broken bundle
    is exit 1.
    """
    f = Findings()
    if target.is_dir():
        evidence_dir = target
        report_path = target / "report.json"
    elif target.is_file():
        report_path = target
        evidence_dir = target.parent
    else:
        return 2, {"target": str(target), "valid": False,
                   "errors": [f"no such evidence dir/report: {target}"],
                   "warnings": []}
    result: dict = {"target": str(target),
                    "evidence_dir": str(evidence_dir)}
    if not report_path.is_file():
        f.error(f"report.json missing in {evidence_dir}")
        result.update(valid=False, errors=f.errors, warnings=f.warnings)
        return 1, result

    report = load_report(report_path, f)
    if report is None or not check_report_schema(report, f):
        result.update(valid=False, errors=f.errors, warnings=f.warnings)
        return 1, result

    parts = check_evidence_level(report, f)
    check_checks(report, evidence_dir, f)
    screenshots = check_screenshots(report, evidence_dir, f)
    check_serial_and_ocr(report, parts, evidence_dir, f)
    hashes = check_hashes(report, opts, f)
    if report["verdict"] == "pass" and report["duration_seconds"] == 0:
        f.warn("pass verdict with duration_seconds=0")

    if opts.strict and f.warnings:
        f.errors.extend(f"strict: {w}" for w in f.warnings)
        f.warnings = []
    valid = not f.errors
    result.update(
        valid=valid,
        mode=report["mode"], verdict=report["verdict"],
        evidence_level=report["evidence_level"],
        detail=report["detail"], image=report["image"],
        duration_seconds=report["duration_seconds"],
        image_sha256=hashes, screenshots=screenshots,
        errors=f.errors, warnings=f.warnings)
    if not valid:
        return 1, result
    if opts.allow_nonpass or report["verdict"] == "pass":
        return 0, result
    return (3 if report["verdict"] == "inconclusive" else 1), result


# ---------------------------------------------------------------- self-test
def _synthetic_ppm(width=400, height=300, shift=0) -> bytes:
    """White frame with black text-like bars (~5% non-background).

    Small on purpose: the self-test builds dozens of these, and the
    checker only needs non-blank, non-placeholder frames from them.
    """
    pixels = bytearray(b"\xff\xff\xff" * (width * height))
    for row in range(20 + shift, height - 20, 12):
        for col in range(20, width - 100, 8):
            off = (row * width + col) * 3
            pixels[off:off + 12] = b"\x00\x00\x00" * 4
    return f"P6\n{width} {height}\n255\n".encode() + bytes(pixels)


def _write_bundle(root: Path, report_overrides=None, shots=None,
                  serial="Marock Linux (Normal Mode)\n",
                  extra_files=None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    digest = "a" * 64
    report = {
        "test": "qemu-smoke", "mode": "menu", "verdict": "pass",
        "evidence_level": "serial", "detail": "menu reached",
        "image": "/nonexistent/installer.img",
        "image_sha256_before": digest, "image_sha256_after": digest,
        "accel": "tcg", "ovmf_code": "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "duration_seconds": 56, "ocr_text_found": None, "checks": {},
        "screenshots": ["menu.ppm", "menu-final.ppm"],
        "network": NETWORK,
    }
    if report_overrides:
        report.update(report_overrides)
    if shots is None:
        shots = {"menu.ppm": _synthetic_ppm(),
                 "menu-final.ppm": _synthetic_ppm(shift=3)}
    for name, data in shots.items():
        (root / name).write_bytes(data)
    if serial is not None:
        (root / "serial.log").write_text(serial)
    for name, data in (extra_files or {}).items():
        (root / name).write_text(data)
    (root / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    return root


def self_test() -> int:
    failures: list[str] = []

    def expect(label, code_want, got, needle=None):
        code, result = got
        problems = result.get("errors", []) + result.get("warnings", [])
        if code != code_want:
            failures.append(f"{label}: exit {code}, want {code_want} "
                            f"({problems})")
        elif needle and not any(needle in p for p in problems):
            failures.append(f"{label}: no finding containing "
                            f"{needle!r} ({problems})")
        else:
            print(f"  ok {label}")

    with tempfile.TemporaryDirectory(prefix="qemu-evidence-") as tmp:
        base = Path(tmp)
        n = [0]

        def bundle(**kw):
            n[0] += 1
            return _write_bundle(base / f"case{n[0]}", **kw)

        print("[self-test] synthetic evidence bundles (no QEMU)")
        good = bundle()
        expect("valid menu pass", 0, check_evidence(good, Options()))
        expect("report.json path accepted", 0,
               check_evidence(good / "report.json", Options()))
        expect("missing target is usage error", 2,
               check_evidence(base / "nope", Options()))
        empty = base / "empty"
        empty.mkdir()
        expect("missing report.json", 1,
               check_evidence(empty, Options()), "report.json missing")

        expect("hash before != after", 1, check_evidence(bundle(
            report_overrides={"image_sha256_after": "b" * 64}),
            Options()), "original image changed")
        expect("null hashes warn, strict fails", 0, check_evidence(
            bundle(report_overrides={"image_sha256_before": None,
                                     "image_sha256_after": None}),
            Options()), "unverified")
        expect("null hashes under --strict", 1, check_evidence(
            bundle(report_overrides={"image_sha256_before": None,
                                     "image_sha256_after": None}),
            Options(strict=True)), "strict:")
        expect("expect-sha256 mismatch", 1,
               check_evidence(good, Options(expect_sha256="c" * 64)),
               "--expect-sha256")
        expect("expect-sha256 match", 0,
               check_evidence(good, Options(expect_sha256="a" * 64)))

        image = base / "installer.img"
        image.write_bytes(b"fake image bytes")
        real = hashlib.sha256(b"fake image bytes").hexdigest()
        img_bundle = bundle(report_overrides={
            "image": str(image), "image_sha256_before": real,
            "image_sha256_after": real})
        expect("--image re-hash match", 0,
               check_evidence(img_bundle, Options(image=image)))
        expect("--check-report-image match", 0, check_evidence(
            img_bundle, Options(check_report_image=True)))
        image.write_bytes(b"tampered")
        expect("--image re-hash mismatch", 1,
               check_evidence(img_bundle, Options(image=image)),
               "recomputed SHA-256")

        expect("missing screenshot", 1, check_evidence(bundle(
            shots={"menu.ppm": _synthetic_ppm()}), Options()),
            "menu-final.ppm")
        expect("truncated screenshot", 1, check_evidence(bundle(
            shots={"menu.ppm": _synthetic_ppm()[:-100],
                   "menu-final.ppm": _synthetic_ppm(shift=3)}),
            Options()), "truncated or padded")
        blank = b"P6\n800 600\n255\n" + b"\x00\x00\x00" * (800 * 600)
        expect("blank screenshot in pass", 1, check_evidence(bundle(
            shots={"menu.ppm": blank,
                   "menu-final.ppm": _synthetic_ppm(shift=3)}),
            Options()), "blank")
        placeholder = b"P6\n640 480\n255\n" + \
            b"\x00\x00\x00" * (640 * 480 - 10) + b"\xff\xff\xff" * 10
        expect("placeholder screenshot in pass", 1,
               check_evidence(bundle(shots={
                   "menu.ppm": placeholder,
                   "menu-final.ppm": _synthetic_ppm(shift=3)}),
                   Options()), "placeholder")
        expect("path traversal screenshot name", 1,
               check_evidence(bundle(report_overrides={
                   "screenshots": ["../menu.ppm", "menu-final.ppm"]}),
                   Options()), "basename")

        expect("serial claimed, log lacks menu text", 1,
               check_evidence(bundle(serial="OVMF starting\n"),
                              Options()), "serial.log does not contain")
        expect("serial claimed, log missing", 1,
               check_evidence(bundle(serial=None), Options()),
               "serial.log is missing")
        expect("pass with evidence none", 1, check_evidence(bundle(
            report_overrides={"evidence_level": "none"}), Options()),
            "evidence_level is 'none'")
        expect("unknown verdict", 1, check_evidence(bundle(
            report_overrides={"verdict": "passed"}), Options()),
            "verdict")
        expect("network not none", 1, check_evidence(bundle(
            report_overrides={"network": "user"}), Options()),
            "network")

        fail_bundle = bundle(report_overrides={
            "verdict": "fail", "evidence_level": "heuristic",
            "detail": "menu not detected"})
        expect("consistent fail verdict exits 1", 1,
               check_evidence(fail_bundle, Options()))
        expect("consistent fail with --allow-nonpass exits 0", 0,
               check_evidence(fail_bundle, Options(allow_nonpass=True)))
        # --ocr require failure shape: level=ocr, no text found.
        # Consistent FAIL evidence, not an invalid bundle.
        ocr_fail = bundle(report_overrides={
            "verdict": "fail", "evidence_level": "ocr",
            "detail": "menu-like screen but OCR found no text"})
        expect("ocr-require fail is consistent evidence", 0,
               check_evidence(ocr_fail, Options(allow_nonpass=True)))
        inconclusive = bundle(report_overrides={
            "verdict": "inconclusive", "evidence_level": "marker",
            "mode": "wizard-full", "detail": "marker not seen"})
        expect("consistent inconclusive exits 3", 3,
               check_evidence(inconclusive, Options()))

        checks = {key: 1 for key in REQUIRED_CHECKS}
        checks["partitions"] = \
            "MAROCK-BOOT,MAROCK-ESP,MAROCK-LIVE,MAROCK-SYSTEM"
        wf_shots = {name: _synthetic_ppm(shift=i)
                    for i, name in enumerate(
                        ("menu.ppm", "setup-selected.ppm", "wizard.ppm",
                         "wizard-summary.ppm", "setup-complete.ppm",
                         "secure-prompt.ppm", "secure-menu.ppm"))}
        wf = bundle(
            report_overrides={
                "mode": "wizard-full", "verdict": "pass",
                "evidence_level": "marker+secure-serial",
                "detail": "provisioned + secure menu",
                "checks": checks, "screenshots": sorted(wf_shots)},
            shots=wf_shots,
            serial="Marock Linux (Normal Mode)\n"
                   "Marock Linux (Secure Mode)\n",
            extra_files={"provisioned-check.txt": "\n".join(
                f"{k}={v}" for k, v in checks.items()) + "\n"})
        expect("valid wizard-full + secure pass", 0,
               check_evidence(wf, Options()))
        bad_checks = dict(checks, provisioned=0)
        expect("wizard-full pass with provisioned=0", 1,
               check_evidence(bundle(
                   report_overrides={
                       "mode": "wizard-full",
                       "evidence_level": "marker",
                       "checks": bad_checks,
                       "screenshots": ["menu.ppm", "wizard.ppm",
                                       "setup-complete.ppm"]},
                   shots={name: wf_shots[name] for name in
                          ("menu.ppm", "wizard.ppm",
                           "setup-complete.ppm")}),
                   Options()), "checks.provisioned")
        expect("provisioned-check.txt disagrees with report", 1,
               check_evidence(bundle(
                   report_overrides={
                       "mode": "wizard-full",
                       "evidence_level": "marker",
                       "checks": checks,
                       "screenshots": ["menu.ppm", "wizard.ppm",
                                       "setup-complete.ppm"]},
                   shots={name: wf_shots[name] for name in
                          ("menu.ppm", "wizard.ppm",
                           "setup-complete.ppm")},
                   extra_files={"provisioned-check.txt":
                                "provisioned=0\n"}),
                   Options()), "disagrees")

        dup = bundle()
        (dup / "report.json").write_text(
            '{"test": "qemu-smoke", "test": "qemu-smoke"}')
        expect("duplicate JSON keys", 1,
               check_evidence(dup, Options()), "duplicate JSON key")

    if failures:
        for failure in failures:
            print(f"[self-test] FAIL {failure}", file=sys.stderr)
        return 1
    print("[self-test] all cases pass")
    return 0


# ---------------------------------------------------------------------- CLI
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate qemu-smoke evidence bundles "
                    "(report.json + screenshots + image hash) "
                    "without running QEMU.")
    parser.add_argument("targets", nargs="*", type=Path,
                        metavar="EVIDENCE_DIR|report.json",
                        help="evidence dir(s) from tests/qemu-smoke.sh")
    parser.add_argument("--image", type=Path,
                        help="re-hash this image file and compare "
                             "with the report")
    parser.add_argument("--check-report-image", action="store_true",
                        help="re-hash the image path recorded in "
                             "the report")
    parser.add_argument("--expect-sha256", metavar="HEX",
                        help="require this image SHA-256")
    parser.add_argument("--allow-nonpass", action="store_true",
                        help="exit 0 for internally consistent "
                             "fail/inconclusive evidence too")
    parser.add_argument("--strict", action="store_true",
                        help="promote warnings to errors")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable output on stdout")
    parser.add_argument("--self-test", action="store_true",
                        help="run synthetic fixtures, no QEMU")
    args = parser.parse_args(argv)

    if args.self_test:
        if args.targets:
            parser.error("--self-test takes no evidence targets")
        return self_test()
    if not args.targets:
        parser.error("give at least one evidence dir (or --self-test)")
    if args.expect_sha256 and not SHA256_RE.match(args.expect_sha256):
        parser.error("--expect-sha256 must be 64 lowercase hex chars")
    if args.image and args.check_report_image:
        parser.error("--image and --check-report-image are exclusive")

    opts = Options(allow_nonpass=args.allow_nonpass,
                   strict=args.strict, image=args.image,
                   check_report_image=args.check_report_image,
                   expect_sha256=args.expect_sha256)
    results = []
    worst = 0
    for target in args.targets:
        code, result = check_evidence(target, opts)
        results.append(result)
        # Precedence: usage (2) > invalid/fail (1) > inconclusive (3).
        rank = {0: 0, 3: 1, 1: 2, 2: 3}
        if rank[code] > rank[worst]:
            worst = code

    if args.json:
        print(json.dumps({"exit_code": worst, "results": results},
                         indent=2))
        return worst
    for result in results:
        if result.get("valid") and result.get("verdict"):
            print(f"[OK]   {result['target']}: {result['mode']} "
                  f"{result['verdict']} "
                  f"(evidence: {result['evidence_level']}, "
                  f"{len(result['screenshots'])} screenshots, "
                  f"image sha256 "
                  f"{(result['image_sha256']['before'] or 'unrecorded')[:12]}…)")
        else:
            print(f"[FAIL] {result['target']}")
        for warning in result.get("warnings", []):
            print(f"  warn: {warning}")
        for error in result.get("errors", []):
            print(f"  error: {error}")
    return worst


if __name__ == "__main__":
    sys.exit(main())
