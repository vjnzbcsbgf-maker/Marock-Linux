#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — provision the OPTIONAL, separate LUKS2 persistence partition.
# Dry-run by default. Destructive work requires --apply + typed confirmation.
# The passphrase is read ONLY by cryptsetup's own prompt: never argv/env/file.
# This tool formats an existing dedicated partition; GPT layout of the whole
# USB belongs to the installer (Agents 03/10). See persistence/README.md.
set -euo pipefail

DEVICE=""
APPLY=0
FORCE_WIPE=0
MAPPER="marock-persist-provision"
MIN_BYTES=$((512 * 1024 * 1024))   # refuse partitions smaller than 512 MiB
FS_LABEL="MarockData"

usage() {
    cat <<'EOF'
Usage: marock-persistence-provision.sh --device /dev/sdXN [--apply] [--force-wipe]

  --device PATH   Existing dedicated partition for Marock persistence.
  --apply         Actually format (default: dry-run, print plan only).
  --force-wipe    Allow formatting a device that already has a filesystem
                  or LUKS header. Without it, such devices are refused.

The persistence passphrase MUST differ from the system passphrase.
It is prompted for by cryptsetup itself; never pass it as an argument.
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --device)     [[ $# -ge 2 ]] || die "--device needs a path"; DEVICE="$2"; shift 2 ;;
        --apply)      APPLY=1; shift ;;
        --force-wipe) FORCE_WIPE=1; shift ;;
        -h|--help)    usage; exit 0 ;;
        *)            die "unknown argument: $1 (see --help)" ;;
    esac
done

[[ -n "$DEVICE" ]] || { usage >&2; die "--device is required"; }
[[ "$DEVICE" == /dev/* ]] || die "device must be a /dev/ path: $DEVICE"
# A passphrase must never travel via argv; reject anything that looks like one.
case "$DEVICE" in *pass*|*key*) die "refusing suspicious device path" ;; esac

for tool in cryptsetup lsblk blkid blockdev mkfs.ext4; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done

# --- Inspect (read-only) -----------------------------------------------------
[[ -b "$DEVICE" ]] || die "not a block device: $DEVICE"

TYPE="$(lsblk -ndo TYPE "$DEVICE")"
[[ "$TYPE" == "part" ]] || die "expected a partition, got TYPE=$TYPE ($DEVICE); refusing whole-disk format"

SIZE_BYTES="$(blockdev --getsize64 "$DEVICE")"
[[ "$SIZE_BYTES" -ge "$MIN_BYTES" ]] || die "partition too small: $SIZE_BYTES bytes (< 512 MiB)"

MOUNTPOINT="$(lsblk -ndo MOUNTPOINT "$DEVICE" | head -n1)"
[[ -z "${MOUNTPOINT// }" ]] || die "device is mounted at $MOUNTPOINT; unmount first"

EXISTING="$(blkid -o value -s TYPE "$DEVICE" 2>/dev/null || true)"
if [[ -n "$EXISTING" && "$FORCE_WIPE" -ne 1 ]]; then
    die "device already contains '$EXISTING'; refusing without --force-wipe"
fi

SIZE_HUMAN="$(lsblk -ndo SIZE "$DEVICE")"
cat <<EOF
Marock persistence provisioning plan
  device        : $DEVICE ($SIZE_HUMAN, partition)
  existing data : ${EXISTING:-none detected}
  action        : LUKS2 format (Argon2id, aes-xts-plain64, 512-bit key,
                  SHA-512, Argon2id 512 MiB/t=4/p=4), then ext4 '$FS_LABEL'
  passphrase    : prompted by cryptsetup; MUST differ from system passphrase
  mode          : $([[ "$APPLY" -eq 1 ]] && echo APPLY || echo "DRY-RUN (nothing will be written)")
EOF

if [[ "$APPLY" -ne 1 ]]; then
    echo "Dry-run only. Re-run with --apply (as root) to format $DEVICE."
    exit 0
fi

# --- Apply (destructive) -----------------------------------------------------
[[ "$(id -u)" -eq 0 ]] || die "--apply must run as root"

printf 'Type the exact device path to confirm formatting %s: ' "$DEVICE"
read -r CONFIRM
[[ "$CONFIRM" == "$DEVICE" ]] || die "confirmation mismatch; aborted, nothing written"

# Re-check mount state immediately before writing (TOCTOU guard).
MOUNTPOINT="$(lsblk -ndo MOUNTPOINT "$DEVICE" | head -n1)"
[[ -z "${MOUNTPOINT// }" ]] || die "device became mounted at $MOUNTPOINT; aborted"

# Explicit Argon2id params: cryptsetup defaults (1 GiB ceiling,
# calibrated) vary by version/machine and can exceed initramfs RAM.
cryptsetup luksFormat --type luks2 --pbkdf argon2id \
    --pbkdf-memory 524288 --pbkdf-parallel 4 --pbkdf-force-iterations 4 \
    --key-size 512 --cipher aes-xts-plain64 --hash sha512 --sector-size 4096 \
    --label "$FS_LABEL" "$DEVICE"

cryptsetup open "$DEVICE" "$MAPPER"
trap 'cryptsetup close "$MAPPER" 2>/dev/null || true' EXIT
mkfs.ext4 -L "$FS_LABEL" -m 0 "/dev/mapper/$MAPPER"
cryptsetup close "$MAPPER"
trap - EXIT

cat <<EOF
Done. Persistence partition created on $DEVICE (LUKS2 + ext4 '$FS_LABEL').
Next: back up the LUKS header somewhere safe (it + passphrase = full access):
  cryptsetup luksHeaderBackup $DEVICE --header-backup-file <safe-place>
Marock keeps no recovery key. Forgotten passphrase = unrecoverable data.
EOF
