#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Real dm-verity tamper test on plain files (Agent 09). No root needed:
# `veritysetup format/verify` operate on files; only opening the device
# (kernel dm-verity) needs privileges and is out of scope here.
#
# Parameters mirror production exactly (marock-wizard verity_provision /
# marock-secure-unlock): format 1, SHA-256, 4096/4096 blocks, explicit
# --data-blocks, random per-install salt, --no-superblock (every parameter
# comes from the signed manifest, never from unsigned on-disk metadata).
# The previous version used veritysetup defaults (superblock, implicit
# salt/blocks), i.e. it proved a configuration Secure Mode never uses.
set -euo pipefail

command -v veritysetup >/dev/null || { echo "SKIP: veritysetup not installed"; exit 0; }
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Deterministic 1 MiB stand-in for the squashfs image (256 x 4096 blocks,
# already block-aligned like the wizard's padded squashfs).
python3 -c "import sys; sys.stdout.buffer.write(bytes(range(256)) * 4096)" > "$WORK/data.img"
cp "$WORK/data.img" "$WORK/data.good"
DATA_BLOCKS=256
# Fixed test salt (production: 32 random bytes, recorded in the manifest).
SALT="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
WRONG_SALT="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

verity_args() { # $1=salt $2=data-blocks
    printf '%s\n' --hash=sha256 --data-block-size=4096 \
        --hash-block-size=4096 --data-blocks="$2" --salt="$1" --no-superblock
}
# shellcheck disable=SC2046 # verity_args emits one flag per line, no spaces
ROOT_HASH="$(veritysetup format --format=1 $(verity_args "$SALT" "$DATA_BLOCKS") \
    "$WORK/data.img" "$WORK/hash.img" | awk '/^Root hash:/ {print $3}')"
cp "$WORK/hash.img" "$WORK/hash.good"
echo "root hash: $ROOT_HASH"
[ "${#ROOT_HASH}" = 64 ]
HASH_SIZE="$(wc -c < "$WORK/hash.img" | tr -d ' ')"
echo "hash tree bytes: $HASH_SIZE (no superblock)"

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
# verify with production parameters; $1=salt $2=data-blocks
verify_prod() {
    # shellcheck disable=SC2046
    veritysetup verify $(verity_args "$1" "$2") \
        "$WORK/data.img" "$WORK/hash.img" "$ROOT_HASH"
}

expect "untouched data+hash verify (production params)" 0 \
    verify_prod "$SALT" "$DATA_BLOCKS"

flip_byte "$WORK/data.img" 500000
expect "one flipped byte in data rejected" 1 \
    verify_prod "$SALT" "$DATA_BLOCKS"
cp "$WORK/data.good" "$WORK/data.img"

# Tail coverage: the last byte of the last block is inside the tree
# (the wizard pads the squashfs to a block multiple for exactly this).
flip_byte "$WORK/data.img" 1048575
expect "flipped last data byte rejected" 1 \
    verify_prod "$SALT" "$DATA_BLOCKS"
cp "$WORK/data.good" "$WORK/data.img"

flip_byte "$WORK/hash.img" 4096
expect "one flipped byte in hash tree rejected" 1 \
    verify_prod "$SALT" "$DATA_BLOCKS"
cp "$WORK/hash.good" "$WORK/hash.img"

WRONG="$(printf 'attacker-root' | sha256sum | cut -d' ' -f1)"
expect "wrong root hash rejected" 1 \
    veritysetup verify --hash=sha256 --data-block-size=4096 \
        --hash-block-size=4096 --data-blocks="$DATA_BLOCKS" \
        --salt="$SALT" --no-superblock \
        "$WORK/data.img" "$WORK/hash.img" "$WRONG"

# A manifest that lies about salt or data-blocks must not verify: these
# parameters are authenticated by the signature, so a mismatch is tamper.
expect "wrong salt rejected" 1 verify_prod "$WRONG_SALT" "$DATA_BLOCKS"
expect "wrong data-blocks rejected" 1 verify_prod "$SALT" 255

# Truncated hash tree / truncated data (partial write, swapped partition).
head -c $((HASH_SIZE - 4096)) "$WORK/hash.good" > "$WORK/hash.img"
expect "truncated hash tree rejected" 1 \
    verify_prod "$SALT" "$DATA_BLOCKS"
cp "$WORK/hash.good" "$WORK/hash.img"
head -c 1044480 "$WORK/data.good" > "$WORK/data.img"
expect "truncated data rejected" 1 \
    verify_prod "$SALT" "$DATA_BLOCKS"
cp "$WORK/data.good" "$WORK/data.img"

expect "restored data+hash verify again" 0 \
    verify_prod "$SALT" "$DATA_BLOCKS"

echo "----"
echo "verity tests: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
