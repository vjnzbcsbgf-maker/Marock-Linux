#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Static checks for Marock AppArmor delta profiles (Agent 21).

Runs anywhere; does NOT replace apparmor_parser on the target image.
Fails on: unbalanced braces, capability grants, broad /** write rules,
missing network/home denies in enforce profiles.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent / "apparmor.d"
ENFORCE = [
    "usr.local.lib.marock.marock-anti-chupon",
    "usr.local.lib.marock.marock-verify",
]
REQUIRED_DENIES = ["deny network inet", "deny network inet6", "deny /home/**"]


def main() -> int:
    failures = []
    for name in ENFORCE:
        path = ROOT / name
        text = path.read_text()
        body = "\n".join(
            line for line in text.splitlines() if not line.strip().startswith("#")
        )
        if body.count("{") != body.count("}"):
            failures.append(f"{name}: unbalanced braces")
        if "flags=(enforce)" not in body:
            failures.append(f"{name}: missing flags=(enforce)")
        if re.search(r"^\s*capability\b", body, re.M):
            failures.append(f"{name}: capability grant not allowed")
        if re.search(r"^\s*/\*\*\s+[rwl]*w", body, re.M):
            failures.append(f"{name}: broad /** write rule not allowed")
        for deny in REQUIRED_DENIES:
            if deny not in body:
                failures.append(f"{name}: missing '{deny}'")
        # every non-comment, non-include rule line must end with , or }
        for line in body.splitlines():
            s = line.strip()
            if s and not s.startswith("#include") and not s.endswith((",", "{", "}")):
                failures.append(f"{name}: rule missing comma: {s!r}")
    if failures:
        print("\n".join(f"FAIL: {f}" for f in failures))
        return 1
    print(f"OK: {len(ENFORCE)} enforce profiles pass static checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
