#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux QEMU boot / failed-boot recovery validation (Agent 25).
# Boots an ISO under OVMF (UEFI), captures serial output, and optionally
# asserts an expected marker. Used for: normal boot, Secure Mode entry,
# and recovery boots (e.g. after restoring a manifest/header backup).
# Read-only with respect to the ISO; OVMF vars are copied to a temp file.
#
# Usage: qemu_boot_recovery.sh --iso PATH [--timeout SECONDS]
#          [--expect REGEX] [--secure-boot] [--dry-run]
# Exit: 0 marker seen (or, with no --expect, the guest was still
#       running at timeout -- a live system that stays up), 1 marker
#       absent or QEMU exited early/crashed, 2 usage / prerequisite.
# An early QEMU exit is never a pass: the old script exited 0 for
# any rc when no --expect was given, including QEMU rejecting the
# ISO in the first second.
set -euo pipefail

iso=""
timeout_s=120
expect=""
secure_boot=0
dry_run=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --iso) iso="${2:?--iso needs a path}"; shift 2 ;;
    --timeout) timeout_s="${2:?--timeout needs seconds}"; shift 2 ;;
    --expect) expect="${2:?--expect needs a regex}"; shift 2 ;;
    --secure-boot) secure_boot=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

ovmf_code=/usr/share/OVMF/OVMF_CODE_4M.fd
ovmf_vars=/usr/share/OVMF/OVMF_VARS_4M.fd
if [[ "$secure_boot" -eq 1 ]]; then
  ovmf_code=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd
  ovmf_vars=/usr/share/OVMF/OVMF_VARS_4M.ms.fd
fi

case "$timeout_s" in
  ''|*[!0-9]*) echo "error: --timeout must be a positive integer" >&2; exit 2 ;;
esac
if [[ "$timeout_s" -lt 1 || "$timeout_s" -gt 86400 ]]; then
  echo "error: --timeout must be between 1 and 86400 seconds" >&2; exit 2
fi
if [[ -n "$expect" ]]; then
  # Reject an invalid regex up front instead of grep rc=2 later
  # masquerading as "marker absent".
  [[ "" =~ $expect ]] 2>/dev/null; _rc=$?
  [[ $_rc -eq 0 || $_rc -eq 1 ]] || {
    echo "error: --expect is not a valid regex: $expect" >&2; exit 2; }
fi
if [[ "$dry_run" -eq 1 ]]; then
  echo "DRY-RUN: would boot '${iso:-<no iso given>}' under OVMF"
  echo "  code=$ovmf_code vars=$ovmf_vars secure_boot=$secure_boot"
  echo "  timeout=${timeout_s}s expect='${expect}'"
  echo "  qemu-system-x86_64 -machine q35 -m 2048 -drive media=cdrom,...,file=<iso> -serial file:<log>"
  echo "  note: no /dev/kvm in this VM -> TCG emulation, slow; Secure Boot"
  echo "  only proves anything with an enrolled Marock MOK (see BASELINE.md)."
  exit 0
fi

[[ -n "$iso" ]] || { echo "error: --iso is required (or use --dry-run)" >&2; exit 2; }
[[ -f "$iso" ]] || { echo "error: ISO not found: $iso" >&2; exit 2; }
command -v qemu-system-x86_64 >/dev/null || { echo "error: qemu missing" >&2; exit 2; }
[[ -f "$ovmf_code" && -f "$ovmf_vars" ]] || { echo "error: OVMF firmware missing" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp "$ovmf_vars" "$work/vars.fd"
log="$work/serial.log"

# Escape commas in the ISO path: QEMU drive options are comma-
# separated, so an unescaped path like "x.iso,file=/dev/sda" would
# inject extra drive options. -drive with media=cdrom replaces the
# -cdrom shorthand for the same reason.
iso_escaped="${iso//,/,\,}"
set +e
timeout "$timeout_s" qemu-system-x86_64 \
  -machine q35 -m 2048 -smp 2 \
  -drive "if=pflash,format=raw,readonly=on,file=$ovmf_code" \
  -drive "if=pflash,format=raw,file=$work/vars.fd" \
  -drive "media=cdrom,format=raw,readonly=on,file=$iso_escaped" -boot d \
  -serial "file:$log" -display none -no-reboot
rc=$?
set -e
echo "# qemu exit=$rc (124 = timeout, expected for a live system that stays up)"
echo "# serial log tail:"
tail -n 20 "$log" 2>/dev/null || echo "(no serial output)"

if [[ -n "$expect" ]]; then
  if grep -Eq "$expect" "$log"; then
    echo "ok - expected marker matched: $expect"
    exit 0
  fi
  echo "not ok - expected marker absent: $expect (qemu rc=$rc)"
  exit 1
fi
if [[ "$rc" -eq 124 ]]; then
  echo "ok - guest still running at ${timeout_s}s timeout (no --expect given)"
  exit 0
fi
echo "not ok - QEMU exited early with rc=$rc before the ${timeout_s}s timeout;" \
     "that is a failed/crashed boot, not a clean live system"
exit 1
