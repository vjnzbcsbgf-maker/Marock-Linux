#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — hardware security verification (Agent 23).
# Read-only: inspects IOMMU, kernel cmdline, USBGuard, module blacklist,
# lockdown and USB authorization state. Changes nothing.
# Usage: check-hardware-security.sh [--strict] [--help]
#   default : missing Secure-Mode features are WARN (e.g. dev VM, Normal Mode)
#   --strict: missing Secure-Mode features are FAIL (release gate on target)
# Exit: 0 = no FAIL, 1 = FAIL present, 2 = usage error.
set -euo pipefail

strict=0
for arg in "$@"; do
    case "$arg" in
        --strict) strict=1 ;;
        --help|-h)
            echo "Usage: $0 [--strict]  # read-only hardware security checks"
            exit 0 ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done

fails=0
pass() { printf 'PASS  %s\n' "$*"; }
info() { printf 'INFO  %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; fails=$((fails + 1)); }
# Feature required in Secure Mode: FAIL under --strict, WARN otherwise.
require() {
    if [ "$strict" -eq 1 ]; then fail "$*"; else warn "$* (required in Secure Mode)"; fi
}

# --- IOMMU -----------------------------------------------------------------
if [ -d /sys/class/iommu ] && [ -n "$(ls -A /sys/class/iommu 2>/dev/null)" ]; then
    pass "IOMMU present: $(find /sys/class/iommu -mindepth 1 -maxdepth 1 -printf '%f ')"
else
    require "no IOMMU in /sys/class/iommu (AMD-Vi disabled or VM without IOMMU)"
fi

groups=0
if [ -d /sys/kernel/iommu_groups ]; then
    groups=$(find /sys/kernel/iommu_groups -mindepth 1 -maxdepth 1 -type d | wc -l)
fi
if [ "$groups" -gt 0 ]; then
    pass "IOMMU groups populated: $groups"
else
    require "no IOMMU groups (DMA isolation not active)"
fi

# --- Kernel command line ----------------------------------------------------
cmdline=$(cat /proc/cmdline 2>/dev/null || echo "")
info "kernel cmdline: $cmdline"
case " $cmdline " in
    *" iommu=pt "*) fail "iommu=pt present: DMA passthrough weakens isolation (see docs/hardware-security.md §3.2)" ;;
    *" iommu=off "*|*" amd_iommu=off "*) fail "IOMMU disabled on kernel cmdline" ;;
    *" iommu=on "*) pass "iommu=on on kernel cmdline" ;;
    *) require "iommu=on not on kernel cmdline" ;;
esac
case " $cmdline " in
    *" usbcore.authorized_default=0 "*) info "usbcore.authorized_default=0 (kernel USB fallback active)" ;;
esac

# --- USBGuard ---------------------------------------------------------------
if command -v usbguard >/dev/null 2>&1; then
    pass "usbguard CLI present"
    if usbguard list-devices >/dev/null 2>&1; then
        pass "usbguard daemon reachable"
        usbguard list-devices 2>/dev/null | sed 's/^/INFO  usbguard: /' || true
    else
        require "usbguard daemon not reachable (not running or no IPC permission)"
    fi
else
    require "usbguard not installed (Secure Mode requires it; prototype ISO may lack it)"
fi

conf=/etc/usbguard/usbguard-daemon.conf
if [ -r "$conf" ]; then
    if grep -Eq '^[[:space:]]*InsertedDevicePolicy[[:space:]]*=[[:space:]]*block' "$conf"; then
        pass "USBGuard InsertedDevicePolicy=block"
    else
        fail "USBGuard config present but InsertedDevicePolicy is not block"
    fi
    if grep -Eq '^[[:space:]]*ImplicitPolicyTarget[[:space:]]*=[[:space:]]*block' "$conf"; then
        pass "USBGuard ImplicitPolicyTarget=block"
    else
        fail "USBGuard config present but ImplicitPolicyTarget is not block"
    fi
else
    info "no readable $conf (expected outside Secure Mode)"
fi

# --- Dangerous-bus modules --------------------------------------------------
for mod in thunderbolt firewire_core firewire_ohci firewire_sbp2; do
    if [ -d "/sys/module/$mod" ]; then
        fail "module $mod is loaded (must be blacklisted in Secure Mode)"
    else
        pass "module $mod not loaded"
    fi
done

# --- Kernel lockdown ---------------------------------------------------------
if [ -r /sys/kernel/security/lockdown ]; then
    lockdown=$(cat /sys/kernel/security/lockdown)
    info "lockdown: $lockdown"
    case "$lockdown" in
        *"[none]"*) require "kernel lockdown is [none]" ;;
        *) pass "kernel lockdown active" ;;
    esac
else
    info "lockdown state not readable (securityfs not mounted or no permission)"
fi

# --- USB devices and authorization state ------------------------------------
if [ -d /sys/bus/usb/devices ]; then
    found=0
    for dev in /sys/bus/usb/devices/*; do
        [ -e "$dev/idVendor" ] || continue
        found=1
        vid=$(cat "$dev/idVendor" 2>/dev/null || echo "????")
        pid=$(cat "$dev/idProduct" 2>/dev/null || echo "????")
        auth=$(cat "$dev/authorized" 2>/dev/null || echo "?")
        name=$(cat "$dev/product" 2>/dev/null || echo "")
        info "usb $(basename "$dev") $vid:$pid authorized=$auth $name"
    done
    [ "$found" -eq 1 ] || info "no USB devices enumerated (VM or no controllers)"
else
    info "/sys/bus/usb/devices absent"
fi

# --- Verdict -----------------------------------------------------------------
if [ "$fails" -gt 0 ]; then
    echo "RESULT: $fails FAIL(s)"
    exit 1
fi
echo "RESULT: no FAILs (strict=$strict)"
exit 0
