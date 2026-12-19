#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Validate Marock package-delta policy (Agent 03).

Fails if: a removal/version-change sneaks in, an addition lacks
justification/condition/source/verify, or a forbidden category is added.
Stdlib only (no PyYAML dependency): checks the controlled file format.

Checks are per-addition-block, not global field counts, and every
top-level key must appear exactly once: YAML duplicate keys resolve
last-wins in most parsers, so a second "remove:"/"add:" block would
otherwise smuggle entries past a checker that only saw the first.
Package names are recognised quoted (single/double) or bare.

Usage: check_delta.py [packages.delta.yaml [filesystem.yaml]]
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
FORBIDDEN = ["vpn", "browser", "telemetry", "sshd", "openssh", "analytics",
             "vnc", "rdp", "telnet", "wireguard", "openvpn"]
REQUIRED_FIELDS = ("condition", "justification", "source", "verify")
TOP_KEYS = ("base", "add", "remove", "change_versions",
            "explicitly_not_added")
PKG_RE = re.compile(
    r"""^\s+- package:\s*(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9][A-Za-z0-9+._-]*))\s*(?:#.*)?$""",
    re.M)


def check(text, fs_text):
    errors = []
    for key in TOP_KEYS:
        count = len(re.findall(rf"^{key}:", text, re.M))
        if count != 1:
            errors.append(f"top-level '{key}:' must appear exactly once "
                          f"(found {count})")
    # YAML also accepts quoted keys and "key :" spacing, and duplicate
    # keys resolve last-wins: '"remove": ["tor"]' or 'remove : ["tor"]'
    # appended after the canonical empty list smuggled removals past the
    # exact-match checks above. Any non-canonical spelling of a top key
    # at column 0 is an error, never silently ignored.
    for line in text.splitlines():
        m = re.match(r"""^["']?([A-Za-z_]+)["']?\s+:""", line) or \
            re.match(r"""^["']([A-Za-z_]+)["']\s*:""", line)
        if m and m.group(1) in TOP_KEYS:
            errors.append(f"non-canonical top-level key spelling: "
                          f"{line.strip()!r}")
    # Flow-style add: would hide entries from the block parser below.
    if re.search(r"^add:[ \t]*\S", text, re.M):
        errors.append("add: must be a block mapping, not flow style")
    if not re.search(r"^remove: \[\]\s*(?:#.*)?$", text, re.M):
        errors.append("remove: must stay empty in phase 1-3 (see policy)")
    if not re.search(r"^change_versions: \[\]\s*(?:#.*)?$", text, re.M):
        errors.append("change_versions: must stay empty (no version drift)")

    # The add: section runs until the next top-level key.
    add_match = re.search(r"^add:\s*$", text, re.M)
    section = ""
    if add_match:
        rest = text[add_match.end():]
        nxt = re.search(r"^[A-Za-z_]+:", rest, re.M)
        section = rest[:nxt.start()] if nxt else rest
    # Any "- package:" outside add: (or unparseable inside it) is an error,
    # never silently ignored.
    declared = len(re.findall(r"^\s+- package:", text, re.M))
    blocks = re.split(r"(?=^\s+- package:)", section, flags=re.M)
    blocks = [b for b in blocks if re.match(r"\s+- package:", b)]
    if declared != len(blocks):
        errors.append(f"{declared} '- package:' entries but {len(blocks)} "
                      "inside add: (entries elsewhere are not allowed)")

    adds = []
    for block in blocks:
        pkg_match = PKG_RE.match(block)
        if not pkg_match:
            errors.append(f"unparseable package entry: "
                          f"{block.splitlines()[0].strip()!r}")
            continue
        pkg = next(g for g in pkg_match.groups() if g)
        adds.append(pkg)
        if any(f in pkg.lower() for f in FORBIDDEN):
            errors.append(f"forbidden addition: {pkg}")
        for field in REQUIRED_FIELDS:
            # A bare \S check accepted 'verify: ""' and 'verify: # x' as
            # filled: require a real value, not empty quotes or a comment.
            m = re.search(rf"^\s+{field}:[ \t]*(\S.*)?$", block, re.M)
            val = (m.group(1) or "").strip() if m else ""
            if (not val or val.startswith("#")
                    or re.fullmatch(r'(""|' + "''" + r')(\s+#.*)?', val)):
                errors.append(f"addition {pkg} lacks non-empty {field}:")
    if len(adds) != len(set(adds)):
        errors.append(f"duplicate package additions: {adds}")
    # Anchored + exactly once: the pin string inside a comment used to
    # satisfy this while base.version said something else entirely.
    if len(re.findall(r'^\s+version: "7\.19\.1"\s*(?:#.*)?$',
                      text, re.M)) != 1:
        errors.append("base must pin Tails 7.19.1 (baseline)")
    for needle in ("read-only", "tmpfs", "LUKS2", "machine_id"):
        if needle not in fs_text:
            errors.append(f"filesystem.yaml missing: {needle}")
    return adds, errors


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) > 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    delta = pathlib.Path(argv[0]) if argv else HERE / "packages.delta.yaml"
    fs_path = (pathlib.Path(argv[1]) if len(argv) > 1
               else HERE / "filesystem.yaml")
    try:
        text = delta.read_text(encoding="utf-8")
        fs_text = fs_path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"FAIL: cannot read input: {exc}")
        return 1
    adds, errors = check(text, fs_text)
    if errors:
        print("FAIL: " + "; ".join(errors))
        return 1
    print(f"OK: {len(adds)} conditional additions {adds}, 0 removals, "
          "0 version changes, base Tails 7.19.1")
    return 0


if __name__ == "__main__":
    sys.exit(main())
