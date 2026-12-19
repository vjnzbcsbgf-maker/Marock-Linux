#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — provision the LUKS2 system partition (Agent 10).
#
# DESTRUCTIVE when executed: luksFormat destroys all data on the target.
# Default mode is --dry-run: validates the target and prints the exact
# command without writing anything. Execution requires BOTH --execute and
# --confirm-destroy=<exact target path>.
#
# The passphrase is never taken from argv (visible in /proc/*/cmdline):
# cryptsetup prompts interactively, or --key-file reads a 0600 file.
set -euo pipefail

# Fixed production parameters — see docs/encryption.md for justification.
CIPHER="aes-xts-plain64"
KEY_SIZE_BITS=512
HASH="sha512"
SECTOR_SIZE=4096
PBKDF="argon2id"
PBKDF_MEMORY_KIB=524288        # 512 MiB
PBKDF_PARALLEL=4
ITER_TIME_MS=3000
LABEL="marock-system"
SUBSYSTEM="marock-secure-v1"
MIN_SIZE_MIB=64

target=""
execute=0
confirm_destroy=""
allow_file=0
allow_weak_test_params=0
key_file=""
header_backup=""

usage() {
    cat <<'EOF'
Usage: provision-system-partition.sh --target <device|file> [options]

  --target PATH                 Partition (block device) to format as LUKS2.
  --dry-run                     Default. Validate and print, write nothing.
  --execute                     Actually format. Requires --confirm-destroy.
  --confirm-destroy=PATH        Must exactly equal --target. Acknowledges
                                that ALL data on the target is destroyed.
  --key-file PATH               Read passphrase from a 0600 file instead of
                                prompting (automation/tests only).
  --header-backup PATH          After formatting, write a LUKS header backup
                                here (must not exist; created 0600). Treat
                                as secret: backup + passphrase = full access.
  --allow-file                  Permit a regular file as target (tests).
  --pbkdf-memory-kib N          Override Argon2id memory (KiB).
  --iter-time-ms N              Override Argon2id time target (ms).
  --allow-weak-test-params      Permit sub-production KDF params; only with
                                --allow-file. Never for a real installation.
EOF
}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)            target="${2:?--target needs a value}"; shift 2 ;;
        --dry-run)           execute=0; shift ;;
        --execute)           execute=1; shift ;;
        --confirm-destroy=*) confirm_destroy="${1#*=}"; shift ;;
        --key-file)          key_file="${2:?--key-file needs a value}"; shift 2 ;;
        --header-backup)     header_backup="${2:?--header-backup needs a value}"; shift 2 ;;
        --allow-file)        allow_file=1; shift ;;
        --pbkdf-memory-kib)  PBKDF_MEMORY_KIB="${2:?needs a value}"; shift 2 ;;
        --iter-time-ms)      ITER_TIME_MS="${2:?needs a value}"; shift 2 ;;
        --allow-weak-test-params) allow_weak_test_params=1; shift ;;
        -h|--help)           usage; exit 0 ;;
        *)                   usage >&2; die "unknown argument: $1" ;;
    esac
done

[[ -n "$target" ]] || { usage >&2; die "--target is required"; }
command -v cryptsetup >/dev/null || die "cryptsetup not found"

# KDF overrides must be canonical decimal integers before any arithmetic
# comparison: bash [[ abc -lt N ]] / [[ 08 -lt N ]] abort with an
# arithmetic error (unbound variable / bad octal) instead of a clean
# refusal, and an absurd memory request would only fail inside
# cryptsetup after the operator confirmed destruction.
for _kdf_val in "$PBKDF_MEMORY_KIB" "$ITER_TIME_MS"; do
    [[ "$_kdf_val" =~ ^(0|[1-9][0-9]*)$ ]] \
        || die "KDF parameters must be canonical decimal integers: $_kdf_val"
done
[[ "$PBKDF_MEMORY_KIB" -le 16777216 ]] \
    || die "--pbkdf-memory-kib too large (max 16777216 KiB = 16 GiB)"
[[ "$ITER_TIME_MS" -le 600000 ]] \
    || die "--iter-time-ms too large (max 600000 ms)"

# --- Validate target -------------------------------------------------------
[[ -e "$target" ]] || die "target does not exist: $target"
if [[ -b "$target" ]]; then
    size_bytes=$(blockdev --getsize64 "$target")
elif [[ -f "$target" && "$allow_file" -eq 1 ]]; then
    size_bytes=$(stat -c %s "$target")
else
    die "target is not a block device (use --allow-file for a regular file): $target"
fi
size_mib=$(( size_bytes / 1024 / 1024 ))
[[ "$size_mib" -ge "$MIN_SIZE_MIB" ]] || die "target too small: ${size_mib} MiB < ${MIN_SIZE_MIB} MiB"
if [[ "$size_mib" -lt 2048 ]]; then
    printf 'WARNING: target is %s MiB; a real Marock system partition should be >= 2048 MiB.\n' "$size_mib" >&2
fi

# Refuse anything mounted, and the root device in particular. Check
# the canonical path too: --target /dev/disk/by-id/... (a symlink) must
# not slip past the mounted/root checks that compare literal paths.
target_canonical=$(readlink -f "$target" 2>/dev/null || printf '%s' "$target")
if command -v findmnt >/dev/null; then
    for _cand in "$target" "$target_canonical"; do
        if findmnt -n --source "$_cand" >/dev/null 2>&1; then
            die "target is mounted: $target (unmount it first)"
        fi
    done
    root_src=$(findmnt -n -o SOURCE / 2>/dev/null || true)
    root_canonical=$(readlink -f "$root_src" 2>/dev/null || printf '%s' "$root_src")
    if [[ -n "$root_src" ]] && { [[ "$root_src" == "$target" ]] \
        || [[ "$root_canonical" == "$target_canonical" ]]; }; then
        die "target is the root filesystem device"
    fi
fi
for _cand in "$target" "$target_canonical"; do
    if awk -v dev="$_cand" '$1 == dev { found = 1 } END { exit !found }' \
        /proc/mounts 2>/dev/null; then
        die "target appears in /proc/mounts: $target"
    fi
done

# --- Validate KDF strength --------------------------------------------------
if [[ "$PBKDF_MEMORY_KIB" -lt 524288 || "$ITER_TIME_MS" -lt 3000 ]]; then
    [[ "$allow_weak_test_params" -eq 1 && "$allow_file" -eq 1 ]] \
        || die "sub-production Argon2id params require --allow-weak-test-params AND --allow-file (tests only)"
    printf 'WARNING: weak TEST Argon2id params (memory=%s KiB, iter-time=%s ms). Never for a real install.\n' \
        "$PBKDF_MEMORY_KIB" "$ITER_TIME_MS" >&2
fi

# --- Validate key file / header backup path --------------------------------
if [[ -n "$key_file" ]]; then
    # No symlinks: stat/cryptsetup would follow one, so the 0600 check
    # could be satisfied by a different file than the operator named.
    [[ -f "$key_file" && ! -L "$key_file" ]] \
        || die "key file not found or is a symlink: $key_file"
    perms=$(stat -c %a "$key_file")
    [[ "$perms" == "600" ]] || die "key file must be mode 600 (is $perms): $key_file"
fi
if [[ -n "$header_backup" ]]; then
    # -L catches a dangling symlink too (-e is false for those), which
    # cryptsetup would otherwise follow and write the header backup
    # (secret material) to the link target.
    [[ ! -e "$header_backup" && ! -L "$header_backup" ]] \
        || die "header backup already exists, refusing to overwrite: $header_backup"
fi

# --- Build the exact command ------------------------------------------------
cmd=(cryptsetup luksFormat
     --type luks2
     --cipher "$CIPHER"
     --key-size "$KEY_SIZE_BITS"
     --hash "$HASH"
     --sector-size "$SECTOR_SIZE"
     --pbkdf "$PBKDF"
     --pbkdf-memory "$PBKDF_MEMORY_KIB"
     --pbkdf-parallel "$PBKDF_PARALLEL"
     --iter-time "$ITER_TIME_MS"
     --label "$LABEL"
     --subsystem "$SUBSYSTEM"
     --batch-mode)
[[ -n "$key_file" ]] && cmd+=(--key-file "$key_file")
cmd+=("$target")

printf 'Target:      %s (%s MiB)\n' "$target" "$size_mib"
printf 'Cipher:      %s, %s-bit key, sector %s, hash %s\n' "$CIPHER" "$KEY_SIZE_BITS" "$SECTOR_SIZE" "$HASH"
printf 'KDF:         %s, memory %s KiB, parallel %s, iter-time %s ms\n' \
    "$PBKDF" "$PBKDF_MEMORY_KIB" "$PBKDF_PARALLEL" "$ITER_TIME_MS"
printf 'Command:     %s\n' "${cmd[*]}"
[[ -n "$header_backup" ]] && printf 'Header bkup: %s (0600, treat as secret)\n' "$header_backup"

if [[ "$execute" -eq 0 ]]; then
    printf 'DRY-RUN: nothing written. Re-run with --execute --confirm-destroy=%s to format.\n' "$target"
    exit 0
fi

[[ "$confirm_destroy" == "$target" ]] \
    || die "refusing: --execute requires --confirm-destroy=$target (exact target path)"

printf 'Formatting %s as LUKS2 — all existing data is destroyed.\n' "$target"
"${cmd[@]}"

# --- Verify what was actually created ---------------------------------------
cryptsetup isLuks "$target" || die "post-format check failed: not a LUKS device"
printf '\n--- cryptsetup luksDump %s ---\n' "$target"
cryptsetup luksDump "$target" | grep -E '^(Version|UUID|Label|Subsystem)|cipher:|sector:' || true
cryptsetup luksDump "$target" | grep -E 'PBKDF:|Memory:|Time cost:|Threads:' || true
# --pbkdf-memory is a ceiling: cryptsetup calibrates actual Argon2id memory
# down to hit --iter-time on slow CPUs. Warn if it fell far below design.
actual_mem_kib=$(cryptsetup luksDump "$target" | awk '/Memory:/ {print $2; exit}')
if [[ -n "${actual_mem_kib:-}" && "$actual_mem_kib" -lt 262144 ]]; then
    printf 'WARNING: actual Argon2id memory is %s KiB (< 256 MiB design floor) — this machine is slow; consider provisioning on the target hardware.\n' \
        "$actual_mem_kib" >&2
fi

if [[ -n "$header_backup" ]]; then
    ( umask 077; cryptsetup luksHeaderBackup "$target" --header-backup-file "$header_backup" )
    chmod 600 "$header_backup"
    printf 'Header backup written: %s (store offline/encrypted; fresh backup after any slot change)\n' "$header_backup"
fi
printf 'Done. Next: add a recovery passphrase slot (see docs/encryption.md), then install the verified image.\n'
