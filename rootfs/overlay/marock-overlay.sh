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

# Every numeric policy value is interpolated into mount options or shell
# arithmetic: accept plain unsigned decimals only (no signs, commas or
# option-injection payloads such as "1m,exec,dev,suid,size=2").
require_uint() { # require_uint NAME VALUE [MIN]
    case "$2" in
        ''|*[!0-9]*)
            echo "invalid $1: '$2' (unsigned integer expected)" >&2; exit 64 ;;
    esac
    # Cap digits: a 20-digit value overflowed shell arithmetic / [ -lt ]
    # ("Illegal number", exit 2) instead of a clean policy refusal, and a
    # wrapping multiply could plan a size under the hard cap on paper.
    if [ "${#2}" -gt 15 ]; then
        echo "invalid $1: '$2' (too large)" >&2; exit 64
    fi
    if [ -n "${3:-}" ] && [ "$2" -lt "$3" ]; then
        echo "invalid $1: '$2' (minimum $3)" >&2; exit 64
    fi
}

validate_policy() {
    require_uint percent "$PERCENT"
    require_uint min-mib "$MIN_MIB" 1
    require_uint max-mib "$MAX_MIB" 1
    require_uint nr-inodes "$NR_INODES" 1
    [ -z "$MEMTOTAL_KIB" ] || require_uint memtotal-kib "$MEMTOTAL_KIB" 1
    [ -z "$SIZE_MIB" ] || require_uint size-mib "$SIZE_MIB" 1
    if [ "$MIN_MIB" -gt "$MAX_MIB" ]; then
        echo "invalid policy: min-mib $MIN_MIB > max-mib $MAX_MIB" >&2; exit 64
    fi
}

run() {
    if [ "$DRY_RUN" = 1 ]; then printf 'DRY-RUN:'; printf ' %s' "$@"; printf '\n';
    else "$@"; fi
}

memtotal_kib() {
    if [ -n "$MEMTOTAL_KIB" ]; then printf '%s\n' "$MEMTOTAL_KIB"; return; fi
    awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo
}

# Hard cap in MiB: HARD_CAP_PERCENT of RAM, regardless of flags/env.
hard_cap_mib() {
    total_kib=$(memtotal_kib)
    require_uint memtotal-kib "$total_kib" 1
    printf '%s\n' $(( total_kib * HARD_CAP_PERCENT / 102400 ))
}

# Echo planned upper-tmpfs size in MiB.
planned_mib() {
    total_kib=$(memtotal_kib)
    require_uint memtotal-kib "$total_kib" 1
    pct=$PERCENT
    [ "$pct" -gt "$HARD_CAP_PERCENT" ] && pct=$HARD_CAP_PERCENT
    mib=$(( total_kib * pct / 102400 ))
    # Low-RAM machines (<2 GiB): shrink floor so the OS itself still fits.
    min=$MIN_MIB
    [ "$total_kib" -lt 2097152 ] && min=256
    [ "$mib" -lt "$min" ] && mib=$min
    [ "$mib" -gt "$MAX_MIB" ] && mib=$MAX_MIB
    # Absolute guard: never plan more than the hard cap of RAM.
    hard=$(hard_cap_mib)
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

guard_path() { # refuse catastrophic targets, incl. trailing-slash spellings
    p=$1
    while [ "$p" != "/" ] && [ "${p%/}" != "$p" ]; do p=${p%/}; done
    case "$p" in
        ""|"/"|"/usr"|"/etc"|"/home"|"/run"|"/proc"|"/sys"|"/dev"|\
        "/bin"|"/sbin"|"/lib"|"/lib64"|"/boot"|"/var"|"/opt"|"/root")
            echo "refusing dangerous path: '$1'" >&2; exit 64 ;;
        /*) ;;
        *) echo "path must be absolute: '$1'" >&2; exit 64 ;;
    esac
    # Paths are interpolated into the comma-separated overlay option string
    # (lowerdir=...,upperdir=...,workdir=...): a comma or colon would inject
    # extra options / extra lowerdirs, a newline would corrupt logs/parsers.
    case "$1" in
        *,*|*:*|*"
"*)
            echo "refusing path with comma/colon/newline: '$1'" >&2; exit 64 ;;
    esac
    # "/run/../etc" is not literally "/etc" but resolves to it: the exact
    # -match deny list above was bypassable with .. components, and a
    # symlinked merged/run-dir would mount over (or unmount) its target.
    case "/$p/" in
        */../*|*/./*)
            echo "refusing path with . or .. component: '$1'" >&2; exit 64 ;;
    esac
    if [ -L "$p" ]; then
        echo "refusing symlinked path: '$1'" >&2; exit 64
    fi
}

is_mountpoint() {
    command -v mountpoint >/dev/null 2>&1 && mountpoint -q -- "$1"
}

guard_lower() { # lower is only read: absolute + option-injection checks
    case "$1" in
        /*) ;;
        *) echo "path must be absolute: '$1'" >&2; exit 64 ;;
    esac
    case "$1" in
        *,*|*:*|*"
"*)
            echo "refusing path with comma/colon/newline: '$1'" >&2; exit 64 ;;
    esac
    case "/$1/" in
        */../*|*/./*)
            echo "refusing path with . or .. component: '$1'" >&2; exit 64 ;;
    esac
}

# fstype of the mount at $1, empty if not a mountpoint / findmnt absent.
mount_fstype() {
    # --target alone reports the containing mount for a plain subdir, so
    # gate on mountpoint first: empty means "not itself a mountpoint".
    is_mountpoint "$1" || return 0
    command -v findmnt >/dev/null 2>&1 || return 0
    findmnt -no FSTYPE --target "$1" 2>/dev/null | head -n 1
}

cmd_mount() {
    if [ -z "$LOWER" ] || [ -z "$MERGED" ]; then usage; fi
    guard_lower "$LOWER"; guard_path "$MERGED"; guard_path "$RUN_DIR"
    [ -d "$LOWER" ] || { echo "lower dir missing: $LOWER" >&2; exit 1; }
    if [ -n "$SIZE_MIB" ]; then
        mib=$SIZE_MIB
        # An explicit --size-mib must not bypass the hard rules either:
        # never more than MAX_MIB, never more than 50% of RAM.
        hard=$(hard_cap_mib)
        if [ "$mib" -gt "$MAX_MIB" ] || [ "$mib" -gt "$hard" ]; then
            echo "refusing size-mib $mib: exceeds cap (max $MAX_MIB MiB, hard 50% RAM = $hard MiB)" >&2
            exit 64
        fi
    else
        mib=$(planned_mib)
    fi
    if [ "$DRY_RUN" != 1 ]; then
        # Stacking a second tmpfs/overlay over a live one would hide the
        # first upper layer (session writes silently unreachable).
        if is_mountpoint "$RUN_DIR" || is_mountpoint "$MERGED"; then
            echo "refusing: $RUN_DIR or $MERGED is already a mountpoint" >&2
            exit 1
        fi
    fi
    # upperdir and workdir MUST be on the same filesystem (kernel rule):
    # both live inside the one tmpfs mounted at RUN_DIR.
    run mkdir -p "$RUN_DIR" "$MERGED"
    run mount -t tmpfs -o "size=${mib}m,nr_inodes=${NR_INODES},mode=0700,nosuid,nodev" \
        marock-overlay "$RUN_DIR"
    # From here on, any failure must roll the tmpfs back instead of leaving
    # a half-mounted state a retry would stack over.
    if ! run mkdir -p "$RUN_DIR/upper" "$RUN_DIR/work"; then
        [ "$DRY_RUN" = 1 ] || umount "$RUN_DIR" 2>/dev/null || true
        echo "failed to create upper/work in $RUN_DIR; tmpfs rolled back" >&2
        exit 1
    fi
    # metacopy/index off: upper is fresh tmpfs each boot; no need, less xattr
    # surface. No 'volatile': pointless on tmpfs. No noexec on the tmpfs:
    # copied-up system binaries/scripts must remain executable via merged.
    if ! run mount -t overlay marock-root \
        -o "lowerdir=${LOWER},upperdir=${RUN_DIR}/upper,workdir=${RUN_DIR}/work,metacopy=off,index=off" \
        "$MERGED"; then
        [ "$DRY_RUN" = 1 ] || umount "$RUN_DIR" 2>/dev/null || true
        echo "overlay mount failed; tmpfs rolled back" >&2
        exit 1
    fi
    echo "overlay mounted: lower=$LOWER merged=$MERGED upper_tmpfs=${mib}MiB"
}

cmd_teardown() {
    [ -n "$MERGED" ] || usage
    guard_path "$MERGED"; guard_path "$RUN_DIR"
    if [ "$DRY_RUN" != 1 ]; then
        # Never umount whatever happens to be mounted at these paths
        # (e.g. a persistence bind passed by mistake): merged must be the
        # overlay and run-dir its tmpfs. A half-torn-down state (one of
        # the two already unmounted) still cleans up the other.
        merged_fs=$(mount_fstype "$MERGED"); run_fs=$(mount_fstype "$RUN_DIR")
        if [ -n "$merged_fs" ] && [ "$merged_fs" != overlay ]; then
            echo "refusing teardown: $MERGED is $merged_fs, not overlay" >&2; exit 1
        fi
        if [ -n "$run_fs" ] && [ "$run_fs" != tmpfs ]; then
            echo "refusing teardown: $RUN_DIR is $run_fs, not tmpfs" >&2; exit 1
        fi
        if [ -z "$merged_fs" ] && [ -z "$run_fs" ]; then
            echo "refusing teardown: neither $MERGED nor $RUN_DIR is mounted" >&2; exit 1
        fi
        [ -z "$merged_fs" ] || run umount "$MERGED"
        [ -z "$run_fs" ] || run umount "$RUN_DIR"
    else
        # Caller must unmount persistence bind-mounts inside MERGED first.
        run umount "$MERGED"
        run umount "$RUN_DIR"
    fi
    run rmdir "$RUN_DIR" 2>/dev/null || true
    echo "overlay torn down: $MERGED (volatile upper discarded with tmpfs)"
}

cmd_check() {
    guard_path "$RUN_DIR"
    # df on a non-mountpoint reports the parent filesystem: a missing upper
    # tmpfs would read as some other fs's usage (false OK / false CRITICAL).
    if ! is_mountpoint "$RUN_DIR" || [ "$(mount_fstype "$RUN_DIR")" != tmpfs ]; then
        echo "overlay upper tmpfs not mounted at $RUN_DIR" >&2
        exit 2
    fi
    # % used of the upper tmpfs; for a systemd timer / desktop notifier.
    used=$(df -P "$RUN_DIR" | awk 'NR==2 {gsub(/%/,"",$5); print $5}')
    require_uint overlay-used-percent "$used"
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
        --lower|--merged|--run-dir|--memtotal-kib|--size-mib|--percent)
            [ $# -ge 2 ] || { echo "missing value for $1" >&2; usage; }
            case "$1" in
                --lower) LOWER=$2 ;;
                --merged) MERGED=$2 ;;
                --run-dir) RUN_DIR=$2 ;;
                --memtotal-kib) MEMTOTAL_KIB=$2 ;;
                --size-mib) SIZE_MIB=$2 ;;
                --percent) PERCENT=$2 ;;
            esac
            shift ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
    shift
done

validate_policy
case "$cmd" in
    plan) cmd_plan ;;
    mount) cmd_mount ;;
    teardown) cmd_teardown ;;
    check) cmd_check ;;
    *) usage ;;
esac
