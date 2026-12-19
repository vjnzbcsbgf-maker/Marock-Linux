#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Verify a padded squashfs image against its dm-verity hash tree and an
# EXPECTED root hash obtained from the SIGNED manifest (never from the same
# untrusted medium alone). Exit 0 only if every data block verifies.
# This is the userspace full check (veritysetup verify); at boot, dm-verity
# in the kernel verifies each block on read against the same root hash.
set -euo pipefail

usage() {
    echo "Usage: $0 PADDED_SQUASHFS HASH_TREE EXPECTED_ROOT_HASH_HEX" >&2
    exit 2
}
[ $# -eq 3 ] || usage
DATA=$1
HASHDEV=$2
EXPECTED=$3
[ -f "$DATA" ] || { echo "data image not found: $DATA" >&2; exit 1; }
[ -f "$HASHDEV" ] || { echo "hash tree not found: $HASHDEV" >&2; exit 1; }
case "$EXPECTED" in *[!0-9a-fA-F]*|'') echo "root hash must be hex" >&2; exit 1 ;; esac
[ "${#EXPECTED}" -eq 64 ] || { echo "SHA-256 root hash must be 64 hex chars" >&2; exit 1; }
command -v veritysetup >/dev/null || { echo "veritysetup not found (cryptsetup package)" >&2; exit 1; }

if [ "$(realpath -m -- "$DATA")" = "$(realpath -m -- "$HASHDEV")" ]; then
    echo "data image and hash tree are the same file" >&2; exit 1
fi
SIZE=$(stat -c %s "$DATA")
# Zero blocks would "verify" vacuously; an empty rootfs is never valid.
if [ "$SIZE" -eq 0 ] || [ ! -s "$HASHDEV" ]; then
    echo "empty data image or hash tree: nothing to verify" >&2; exit 1
fi
if [ $(( SIZE % 4096 )) -ne 0 ]; then
    echo "data image size $SIZE is not a multiple of 4096 (use the padded image)" >&2
    exit 1
fi

# Fail closed: any mismatch, truncation or corrupted hash block -> nonzero.
veritysetup verify \
    --format=1 --hash=sha256 \
    --data-block-size=4096 --hash-block-size=4096 \
    --data-blocks=$(( SIZE / 4096 )) \
    "$DATA" "$HASHDEV" "$EXPECTED"
echo "OK: all $(( SIZE / 4096 )) data blocks verify against root hash $EXPECTED"
