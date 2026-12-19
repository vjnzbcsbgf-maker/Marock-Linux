#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Build a dm-verity hash tree for a (padded copy of a) squashfs image.
# The input image is never modified. Outputs in OUTDIR:
#   filesystem.squashfs.padded  data image, zero-padded to 4096-byte blocks
#   filesystem.verity           hash tree (veritysetup format 1, SHA-256)
#   root-hash.txt               hex root hash (MUST be signed in the manifest)
#   manifest-fragment.json      parameters for the signed release manifest
set -euo pipefail

DATA_BLOCK=4096
HASH_BLOCK=4096
HASH_ALGO=sha256
# Fixed zero salt by default: the salt is public (stored in the verity
# superblock), it is not a secret. A recorded fixed salt makes the hash tree
# and root hash bit-for-bit reproducible from the same squashfs. Pass --salt
# with 64 hex chars to use a release-specific salt; record it in the manifest.
SALT=$(printf '00%.0s' $(seq 32))
DRY_RUN=0
INPUT=""
OUTDIR=""

usage() {
    echo "Usage: $0 [--salt HEX64] [--dry-run] INPUT.squashfs OUTDIR" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --salt) SALT=${2:?--salt needs 64 hex chars}; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage ;;
        --*) echo "unknown option: $1" >&2; usage ;;
        *) if [ -z "$INPUT" ]; then INPUT=$1; elif [ -z "$OUTDIR" ]; then OUTDIR=$1; else usage; fi; shift ;;
    esac
done
if [ -z "$INPUT" ] || [ -z "$OUTDIR" ]; then usage; fi
[ -f "$INPUT" ] || { echo "input not found: $INPUT" >&2; exit 1; }
case "$SALT" in *[!0-9a-fA-F]*|'') echo "salt must be hex" >&2; exit 1 ;; esac
[ "${#SALT}" -eq 64 ] || { echo "salt must be 64 hex chars (32 bytes)" >&2; exit 1; }

INPUT_SIZE=$(stat -c %s "$INPUT")
# An empty image would pin data_blocks=0: nothing covered, nothing verified.
[ "$INPUT_SIZE" -gt 0 ] || { echo "input is empty: $INPUT" >&2; exit 1; }
# "Input never modified" must hold even when OUTDIR is the input's own
# directory: refuse if any output path resolves to the input itself
# (e.g. INPUT=OUTDIR/filesystem.verity would be rm -f'ed below).
INPUT_REAL=$(realpath -m -- "$INPUT")
for out in filesystem.squashfs.padded filesystem.verity \
           root-hash.txt manifest-fragment.json; do
    if [ "$(realpath -m -- "$OUTDIR/$out")" = "$INPUT_REAL" ]; then
        echo "refusing: output $OUTDIR/$out is the input image" >&2; exit 1
    fi
done
PADDED_SIZE=$(( (INPUT_SIZE + DATA_BLOCK - 1) / DATA_BLOCK * DATA_BLOCK ))
DATA_BLOCKS=$(( PADDED_SIZE / DATA_BLOCK ))

if [ "$DRY_RUN" -eq 1 ]; then
    echo "dry-run: input=$INPUT size=$INPUT_SIZE padded=$PADDED_SIZE data_blocks=$DATA_BLOCKS"
    echo "dry-run: would write $OUTDIR/filesystem.squashfs.padded, filesystem.verity, root-hash.txt, manifest-fragment.json"
    exit 0
fi
command -v veritysetup >/dev/null || { echo "veritysetup not found (cryptsetup package)" >&2; exit 1; }

mkdir -p "$OUTDIR"
PADDED="$OUTDIR/filesystem.squashfs.padded"
HASHDEV="$OUTDIR/filesystem.verity"
# Remove every output name first: a pre-planted symlink (or hardlink to
# the input / another file) at an output path would make cp / cat >
# truncate and overwrite the link target. rm -f unlinks the name itself;
# a directory at an output path makes rm fail and aborts before any write.
rm -f -- "$PADDED" "$HASHDEV" "$OUTDIR/root-hash.txt" \
    "$OUTDIR/manifest-fragment.json"
cp -- "$INPUT" "$PADDED"
truncate -s "$PADDED_SIZE" "$PADDED"   # zero-pad tail to a whole data block

# Deterministic superblock UUID derived from the padded image hash, so the
# hash tree is byte-for-byte reproducible (veritysetup would randomize it).
PADDED_SHA256=$(sha256sum "$PADDED" | awk '{print $1}')
UUID=$(printf '%s' "$PADDED_SHA256" | cut -c1-32 | \
    sed -E 's/(.{8})(.{4})(.{4})(.{4})(.{12})/\1-\2-\3-\4-\5/')

# --data-blocks pins the covered length so trailing truncation is detected.
FORMAT_OUT=$(veritysetup format \
    --format=1 --hash="$HASH_ALGO" --uuid="$UUID" \
    --data-block-size="$DATA_BLOCK" --hash-block-size="$HASH_BLOCK" \
    --data-blocks="$DATA_BLOCKS" --salt="$SALT" \
    "$PADDED" "$HASHDEV")
echo "$FORMAT_OUT"

ROOT_HASH=$(printf '%s\n' "$FORMAT_OUT" | awk -F':[[:space:]]*' '/^Root hash:/{print $2}')
[ -n "$ROOT_HASH" ] || { echo "could not parse root hash" >&2; exit 1; }
printf '%s\n' "$ROOT_HASH" > "$OUTDIR/root-hash.txt"

SQUASHFS_SHA256=$(sha256sum "$INPUT" | awk '{print $1}')
HASHDEV_SIZE=$(stat -c %s "$HASHDEV")
cat > "$OUTDIR/manifest-fragment.json" <<EOF
{
  "rootfs": {
    "format": "squashfs+dm-verity",
    "squashfs_sha256": "$SQUASHFS_SHA256",
    "squashfs_size": $INPUT_SIZE,
    "padded_size": $PADDED_SIZE,
    "padded_sha256": "$PADDED_SHA256",
    "verity": {
      "format": 1,
      "hash": "$HASH_ALGO",
      "data_block_size": $DATA_BLOCK,
      "hash_block_size": $HASH_BLOCK,
      "data_blocks": $DATA_BLOCKS,
      "salt_hex": "$SALT",
      "hash_device_size": $HASHDEV_SIZE,
      "root_hash": "$ROOT_HASH"
    }
  }
}
EOF
echo "root hash: $ROOT_HASH"
echo "wrote: $PADDED $HASHDEV $OUTDIR/root-hash.txt $OUTDIR/manifest-fragment.json"
echo "NEXT: sign manifest-fragment.json into the release manifest; the root"
echo "hash is only trustworthy via that signature (pinned key in initramfs/UKI)."
