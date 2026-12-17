#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Real dm-verity tamper test on plain files (Agent 09). No root needed:
# `veritysetup format/verify` operate on files; only opening the device
# (kernel dm-verity) needs privileges and is out of scope here.
set -euo pipefail

command -v veritysetup >/dev/null || { echo "SKIP: veritysetup not installed"; exit 0; }
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Deterministic 1 MiB stand-in for the squashfs image.
python3 -c "import sys; sys.stdout.buffer.write(bytes(range(256)) * 4096)" > "$WORK/data.img"
cp "$WORK/data.img" "$WORK/data.good"

ROOT_HASH="$(veritysetup format "$WORK/data.img" "$WORK/hash.img" \
    | awk '/^Root hash:/ {print $3}')"
cp "$WORK/hash.img" "$WORK/hash.good"
echo "root hash: $ROOT_HASH"
[ "${#ROOT_HASH}" = 64 ]

PASS=0; FAIL=0
expect() { # $1=label $2=expected-exit $3..=command
    local label="$1" want="$2"; shift 2
    set +e; "$@" >"$WORK/out.log" 2>&1; local rc=$?; set -e
    if { [ "$want" = 0 ] && [ "$rc" = 0 ]; } || { [ "$want" != 0 ] && [ "$rc" != 0 ]; }; then
        echo "PASS: $label (exit $rc)"; PASS=$((PASS+1))
    else
        echo "FAIL: $label (exit $rc, wanted $want)"; cat "$WORK/out.log"; FAIL=$((FAIL+1))
    fi
}
flip_byte() { # $1=file $2=offset
    python3 - "$1" "$2" <<'PYEOF'
import sys
p, off = sys.argv[1], int(sys.argv[2])
with open(p, "r+b") as fh:
    fh.seek(off); b = fh.read(1)
    fh.seek(off); fh.write(bytes([b[0] ^ 0xFF]))
PYEOF
}

expect "untouched data+hash verify" 0 \
    veritysetup verify "$WORK/data.img" "$WORK/hash.img" "$ROOT_HASH"

flip_byte "$WORK/data.img" 500000
expect "one flipped byte in data rejected" 1 \
    veritysetup verify "$WORK/data.img" "$WORK/hash.img" "$ROOT_HASH"
cp "$WORK/data.good" "$WORK/data.img"

flip_byte "$WORK/hash.img" 8192
expect "one flipped byte in hash tree rejected" 1 \
    veritysetup verify "$WORK/data.img" "$WORK/hash.img" "$ROOT_HASH"
cp "$WORK/hash.good" "$WORK/hash.img"

WRONG="$(printf 'attacker-root' | sha256sum | cut -d' ' -f1)"
expect "wrong root hash rejected" 1 \
    veritysetup verify "$WORK/data.img" "$WORK/hash.img" "$WRONG"

echo "----"
echo "verity tests: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
