#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# verify-release.sh — verify an ISO against SHA256SUMS + release-metadata.json
# exactly as a user would, plus GPG signatures when present.
# Agent 29 (Release Engineer). Exit 0 only if every present check passes;
# a missing signature is reported loudly, never silently OK'd as "signed".
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: verify-release.sh --iso PATH --dir DIR [--require-signatures]

  --iso PATH             Downloaded ISO to verify
  --dir DIR              Directory with SHA256SUMS + release-metadata.json
                         (and .asc signatures, if signed)
  --require-signatures   Fail if .asc signatures are missing or invalid
                         (default: warn loudly but still verify hashes)
EOF
}

iso="" dir="" require_sigs=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --iso) iso="${2:?--iso needs a value}"; shift 2 ;;
        --dir) dir="${2:?--dir needs a value}"; shift 2 ;;
        --require-signatures) require_sigs=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ -n "$iso" && -n "$dir" ]] || { echo "error: --iso and --dir are required" >&2; usage >&2; exit 2; }
[[ -f "$iso" ]] || { echo "error: ISO not found: $iso" >&2; exit 1; }
for f in SHA256SUMS release-metadata.json; do
    [[ -f "${dir}/${f}" ]] || { echo "error: missing ${dir}/${f}" >&2; exit 1; }
done

fail=0
iso_name="$(basename -- "$iso")"
actual_sha="$(sha256sum -- "$iso" | awk '{print $1}')"
actual_size="$(stat -c %s -- "$iso")"

# 1. SHA256SUMS entry for this filename.
sums_sha="$(awk -v n="$iso_name" '$2 == n {print $1}' "${dir}/SHA256SUMS")"
if [[ -z "$sums_sha" ]]; then
    echo "FAIL: no SHA256SUMS entry for $iso_name" >&2; fail=1
elif [[ "$sums_sha" == "$actual_sha" ]]; then
    echo "OK: SHA256SUMS matches ($actual_sha)"
else
    echo "FAIL: SHA256SUMS mismatch: expected $sums_sha, got $actual_sha" >&2; fail=1
fi

# 2. Metadata cross-check (filename, size, hash must all agree).
if python3 - "${dir}/release-metadata.json" "$iso_name" "$actual_size" "$actual_sha" <<'PYEOF'
import json, sys
path, name, size, sha = sys.argv[1:5]
with open(path, encoding="utf-8") as fh:
    meta = json.load(fh)
art = meta.get("artifact", {})
problems = []
if art.get("filename") != name:
    problems.append(f"filename: metadata={art.get('filename')!r} actual={name!r}")
if art.get("size_bytes") != int(size):
    problems.append(f"size_bytes: metadata={art.get('size_bytes')} actual={size}")
if art.get("sha256") != sha:
    problems.append(f"sha256: metadata={art.get('sha256')} actual={sha}")
for p in problems:
    print(f"FAIL: metadata mismatch: {p}", file=sys.stderr)
sys.exit(1 if problems else 0)
PYEOF
then
    echo "OK: release-metadata.json matches ISO (filename, size, sha256)"
else
    fail=1
fi

# 3. Signatures: verify if present; missing is loud, fatal only if required.
for f in SHA256SUMS release-metadata.json; do
    if [[ -f "${dir}/${f}.asc" ]]; then
        if gpg --verify "${dir}/${f}.asc" "${dir}/${f}" 2>/dev/null; then
            echo "OK: gpg signature valid for $f"
        else
            echo "FAIL: gpg signature invalid/unverifiable for $f" >&2; fail=1
        fi
    elif [[ "$require_sigs" -eq 1 ]]; then
        echo "FAIL: missing signature ${dir}/${f}.asc (--require-signatures)" >&2; fail=1
    else
        echo "WARNING: no signature for $f — hash check only, NOT authenticated" >&2
    fi
done

if [[ "$fail" -ne 0 ]]; then
    echo "RESULT: VERIFICATION FAILED — do not boot this image" >&2
    exit 1
fi
echo "RESULT: verification passed"
