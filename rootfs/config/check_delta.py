#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Validate Marock package-delta policy (Agent 03).

Fails if: a removal/version-change sneaks in, an addition lacks
justification/condition/source/verify, or a forbidden category is added.
Stdlib only (no PyYAML dependency): checks the controlled file format.
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
FORBIDDEN = ["vpn", "browser", "telemetry", "sshd", "analytics"]


def main() -> int:
    text = (HERE / "packages.delta.yaml").read_text(encoding="utf-8")
    errors = []
    if not re.search(r"^remove: \[\]$", text, re.M):
        errors.append("remove: must stay empty in phase 1-3 (see policy)")
    if not re.search(r"^change_versions: \[\]$", text, re.M):
        errors.append("change_versions: must stay empty (no version drift)")
    adds = re.findall(r'^\s+- package: "([^"]+)"', text, re.M)
    for pkg in adds:
        if any(f in pkg.lower() for f in FORBIDDEN):
            errors.append(f"forbidden addition: {pkg}")
    for field in ("condition:", "justification:", "source:", "verify:"):
        if text.count(field) < len(adds):
            errors.append(f"each addition needs {field} ({len(adds)} adds)")
    if 'version: "7.19.1"' not in text:
        errors.append("base must pin Tails 7.19.1 (baseline)")
    fs = (HERE / "filesystem.yaml").read_text(encoding="utf-8")
    for needle in ("read-only", "tmpfs", "LUKS2", "machine_id"):
        if needle not in fs:
            errors.append(f"filesystem.yaml missing: {needle}")
    if errors:
        print("FAIL: " + "; ".join(errors))
        return 1
    print(f"OK: {len(adds)} conditional additions {adds}, 0 removals, "
          "0 version changes, base Tails 7.19.1")
    return 0


if __name__ == "__main__":
    sys.exit(main())
