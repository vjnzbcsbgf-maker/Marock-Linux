#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — live memory-security checker (Agent 13).
# Read-only: inspects swap/zram, hibernation, core dumps and kernel
# memory-hardening flags on the running system. No root required;
# checks that cannot be read degrade to WARN.
# Exit: 0 = pass, 1 = FAIL (or WARN with --strict), 2 = warnings only.
set -euo pipefail

strict=0
for arg in "$@"; do
    case "$arg" in
        --strict) strict=1 ;;
        --dry-run) ;; # accepted for baseline consistency; script is read-only
        -h|--help)
            echo "Usage: $0 [--strict] [--dry-run]"
            echo "Read-only memory-security check. Exit 0 pass / 1 fail / 2 warn."
            exit 0
            ;;
        *) echo "unknown argument: $arg" >&2; exit 64 ;;
    esac
done

fails=0
warns=0
pass() { printf 'PASS  %s\n' "$1"; }
warn() { printf 'WARN  %s\n' "$1"; warns=$((warns + 1)); }
fail() { printf 'FAIL  %s\n' "$1"; fails=$((fails + 1)); }

# --- Swap -----------------------------------------------------------------
if [[ ! -r /proc/swaps ]]; then
    warn "cannot read /proc/swaps; swap state unknown (not a pass)"
    swap_entries=""
else
    swap_entries="$(tail -n +2 /proc/swaps 2>/dev/null || true)"
fi
if [[ -r /proc/swaps && -z "$swap_entries" ]]; then
    pass "no active swap"
else
    while read -r dev _type _size _used _prio; do
        [[ -n "${dev:-}" ]] || continue
        case "$dev" in
            /dev/zram*)
                warn "zram swap active: $dev (RAM-only, allowed trade-off; default should be off)"
                backing="/sys/block/$(basename "$dev")/backing_dev"
                if [[ -r "$backing" ]] && [[ "$(cat "$backing")" != "none" ]]; then
                    fail "zram $dev has a backing device (persistent plaintext spill)"
                fi
                ;;
            *)
                fail "persistent swap active: $dev (plaintext session pages leave RAM)"
                ;;
        esac
    done <<< "$swap_entries"
fi

# --- Kernel cmdline --------------------------------------------------------
cmdline="$(cat /proc/cmdline 2>/dev/null || true)"
init_on_free="" resume_seen=0
for tok in $cmdline; do
    case "$tok" in
        init_on_free) init_on_free="1" ;;  # bare bool param = on
        init_on_free=on|init_on_free=y) init_on_free="1" ;;
        init_on_free=*) init_on_free="${tok#init_on_free=}" ;;
        resume=?*) resume_seen=1 ;;  # resume= (empty) disables resume
        resume_offset=?*) resume_seen=1 ;;
    esac
done
if [[ "$init_on_free" == "1" ]]; then
    pass "init_on_free=1 (zero-on-free erasure active)"
else
    fail "init_on_free effective value is '${init_on_free:-unset}', expected 1 (shutdown erasure weakened)"
fi
if (( resume_seen )); then
    fail "resume= on cmdline (hibernation image would be restored)"
else
    pass "no resume= on kernel cmdline"
fi

# --- Hibernation -----------------------------------------------------------
if [[ -r /sys/power/state ]]; then
    if grep -qw disk /sys/power/state; then
        warn "hibernation supported by kernel (/sys/power/state has 'disk'); must stay masked in systemd"
    else
        pass "hibernation not offered by kernel"
    fi
else
    warn "cannot read /sys/power/state"
fi
if command -v systemctl >/dev/null 2>&1; then
    state="$(systemctl is-enabled systemd-hibernate.service 2>/dev/null || true)"
    case "$state" in
        masked) pass "systemd-hibernate.service masked" ;;
        "") warn "systemd-hibernate.service state unknown (no systemd session?)" ;;
        *) warn "systemd-hibernate.service is '$state', expected 'masked'" ;;
    esac
fi

# --- Core dumps ------------------------------------------------------------
core_pattern="$(cat /proc/sys/kernel/core_pattern 2>/dev/null || true)"
case "$core_pattern" in
    "|/bin/false"|"|/bin/false "*|"|/usr/bin/false"|"|/usr/bin/false "*)
        pass "core dumps discarded (core_pattern=$core_pattern)" ;;
    "|"*) warn "core_pattern pipes to a handler: $core_pattern (verify Storage=none)" ;;
    *) fail "core_pattern writes core files to disk: ${core_pattern:-unknown}" ;;
esac
suid_dumpable="$(cat /proc/sys/fs/suid_dumpable 2>/dev/null || echo '?')"
if [[ "$suid_dumpable" == "0" ]]; then
    pass "fs.suid_dumpable=0"
else
    warn "fs.suid_dumpable=$suid_dumpable, expected 0"
fi

# --- Kernel hardening sysctls ----------------------------------------------
check_sysctl() { # path expected label
    local val
    val="$(cat "$1" 2>/dev/null || echo '?')"
    if [[ "$val" == "$2" ]]; then
        pass "$3=$val"
    elif [[ "$val" == '?' ]]; then
        warn "$3 unreadable"
    else
        warn "$3=$val, expected $2"
    fi
}
check_sysctl /proc/sys/kernel/kexec_load_disabled 1 kernel.kexec_load_disabled
check_sysctl /proc/sys/kernel/randomize_va_space 2 kernel.randomize_va_space
check_sysctl /proc/sys/kernel/kptr_restrict 2 kernel.kptr_restrict
check_sysctl /proc/sys/kernel/dmesg_restrict 1 kernel.dmesg_restrict

# --- tmpfs / overlay --------------------------------------------------------
# Any tmpfs (e.g. /run on a disk-installed system) proves nothing:
# the ROOT mount itself must be overlay/tmpfs for session writes to
# stay in RAM.
if awk '$2 == "/" && ($3 == "overlay" || $3 == "tmpfs") {f=1} END {exit !f}' \
        /proc/mounts 2>/dev/null; then
    pass "root mount is overlay/tmpfs (session writes stay in RAM)"
else
    warn "root mount is not overlay/tmpfs (expected on Marock live session)"
fi

# --- Summary ----------------------------------------------------------------
printf -- '---\n%d fail, %d warn\n' "$fails" "$warns"
if (( fails > 0 )); then exit 1; fi
if (( warns > 0 )); then
    if (( strict )); then exit 1; fi
    exit 2
fi
exit 0
