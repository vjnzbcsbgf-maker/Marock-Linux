#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — volatile tmpfs OverlayFS helper (Agent 12).
# Secure Mode only. Normal Mode keeps upstream Tails/live-boot untouched.
# Subcommands: plan | mount | teardown | check. See README.md in this dir.
set -eu

# Policy defaults (override via environment or flags; see marock-overlay.conf)
PERCENT="${MAROCK_OVERLAY_PERCENT:-40}"      # % of MemTotal for upper tmpfs
MIN_MIB="${MAROCK_OVERLAY_MIN_MIB:-512}"
MAX_MIB="${MAROCK_OVERLAY_MAX_MIB:-4096}"
HARD_CAP_PERCENT=50                          # never exceed upstream's 50%
NR_INODES="${MAROCK_OVERLAY_NR_INODES:-262144}"
WARN_PERCENT=70
CRIT_PERCENT=90

DRY_RUN=0
LOWER=""; MERGED=""; RUN_DIR="/run/marock/overlay"
MEMTOTAL_KIB=""; SIZE_MIB=""

usage() {
    cat >&2 <<'EOF'
Usage:
  marock-overlay.sh plan [--memtotal-kib N] [--percent N]
  marock-overlay.sh mount --lower DIR --merged DIR [--run-dir DIR]
                          [--size-mib N] [--dry-run]
  marock-overlay.sh teardown --merged DIR [--run-dir DIR] [--dry-run]
  marock-overlay.sh check [--run-dir DIR]   # exit 0 ok, 1 warn, 2 critical
EOF
    exit 64
}

run() {
    if [ "$DRY_RUN" = 1 ]; then printf 'DRY-RUN:'; printf ' %s' "$@"; printf '\n';
    else "$@"; fi
}

memtotal_kib() {
    if [ -n "$MEMTOTAL_KIB" ]; then printf '%s\n' "$MEMTOTAL_KIB"; return; fi
    awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo
}

# Echo planned upper-tmpfs size in MiB.
planned_mib() {
    total_kib=$(memtotal_kib)
    [ -n "$total_kib" ] || { echo "cannot read MemTotal" >&2; exit 1; }
    pct=$PERCENT
    [ "$pct" -gt "$HARD_CAP_PERCENT" ] && pct=$HARD_CAP_PERCENT
    mib=$(( total_kib * pct / 102400 ))
    # Low-RAM machines (<2 GiB): shrink floor so the OS itself still fits.
    min=$MIN_MIB
    [ "$total_kib" -lt 2097152 ] && min=256
    [ "$mib" -lt "$min" ] && mib=$min
    [ "$mib" -gt "$MAX_MIB" ] && mib=$MAX_MIB
    # Absolute guard: never plan more than the hard cap of RAM.
    hard=$(( total_kib * HARD_CAP_PERCENT / 102400 ))
    [ "$mib" -gt "$hard" ] && mib=$hard
    printf '%s\n' "$mib"
}

cmd_plan() {
    mib=$(planned_mib)
    printf 'memtotal_kib=%s\n' "$(memtotal_kib)"
    printf 'overlay_size_mib=%s\n' "$mib"
    printf 'overlay_size_bootparam=%sm\n' "$mib"
    printf 'nr_inodes=%s\n' "$NR_INODES"
    printf 'tmpfs_options=size=%sm,nr_inodes=%s,mode=0700,nosuid,nodev\n' \
        "$mib" "$NR_INODES"
}

guard_path() { # refuse catastrophic targets
    case "$1" in
        ""|"/"|"/usr"|"/etc"|"/home"|"/run"|"/proc"|"/sys"|"/dev")
            echo "refusing dangerous path: '$1'" >&2; exit 64 ;;
    esac
}

cmd_mount() {
    if [ -z "$LOWER" ] || [ -z "$MERGED" ]; then usage; fi
    guard_path "$MERGED"; guard_path "$RUN_DIR"
    [ -d "$LOWER" ] || { echo "lower dir missing: $LOWER" >&2; exit 1; }
    mib=${SIZE_MIB:-$(planned_mib)}
    # upperdir and workdir MUST be on the same filesystem (kernel rule):
    # both live inside the one tmpfs mounted at RUN_DIR.
    run mkdir -p "$RUN_DIR" "$MERGED"
    run mount -t tmpfs -o "size=${mib}m,nr_inodes=${NR_INODES},mode=0700,nosuid,nodev" \
        marock-overlay "$RUN_DIR"
    run mkdir -p "$RUN_DIR/upper" "$RUN_DIR/work"
    # metacopy/index off: upper is fresh tmpfs each boot; no need, less xattr
    # surface. No 'volatile': pointless on tmpfs. No noexec on the tmpfs:
    # copied-up system binaries/scripts must remain executable via merged.
    run mount -t overlay marock-root \
        -o "lowerdir=${LOWER},upperdir=${RUN_DIR}/upper,workdir=${RUN_DIR}/work,metacopy=off,index=off" \
        "$MERGED"
    echo "overlay mounted: lower=$LOWER merged=$MERGED upper_tmpfs=${mib}MiB"
}

cmd_teardown() {
    [ -n "$MERGED" ] || usage
    guard_path "$MERGED"; guard_path "$RUN_DIR"
    # Caller must unmount persistence bind-mounts inside MERGED first.
    run umount "$MERGED"
    run umount "$RUN_DIR"
    run rmdir "$RUN_DIR" 2>/dev/null || true
    echo "overlay torn down: $MERGED (volatile upper discarded with tmpfs)"
}

cmd_check() {
    # % used of the upper tmpfs; for a systemd timer / desktop notifier.
    used=$(df -P "$RUN_DIR" | awk 'NR==2 {gsub(/%/,"",$5); print $5}')
    [ -n "$used" ] || { echo "cannot stat $RUN_DIR" >&2; exit 1; }
    echo "overlay_used_percent=$used"
    if [ "$used" -ge "$CRIT_PERCENT" ]; then
        echo "CRITICAL: volatile overlay nearly full; writes will fail with ENOSPC." >&2
        echo "Save work to encrypted persistence, delete files, or reboot (clean session)." >&2
        exit 2
    elif [ "$used" -ge "$WARN_PERCENT" ]; then
        echo "WARNING: volatile overlay filling up." >&2
        exit 1
    fi
}

cmd=${1:-}; if [ $# -ge 1 ]; then shift; else usage; fi
while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --lower) LOWER=$2; shift ;;
        --merged) MERGED=$2; shift ;;
        --run-dir) RUN_DIR=$2; shift ;;
        --memtotal-kib) MEMTOTAL_KIB=$2; shift ;;
        --size-mib) SIZE_MIB=$2; shift ;;
        --percent) PERCENT=$2; shift ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
    shift
done

case "$cmd" in
    plan) cmd_plan ;;
    mount) cmd_mount ;;
    teardown) cmd_teardown ;;
    check) cmd_check ;;
    *) usage ;;
esac
