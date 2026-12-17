#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Structural validation for a rendered Marock grub.cfg.
# Uses grub-script-check when available; otherwise falls back to structural
# checks (required entries, balanced braces, forbidden secret parameters)
# and says so plainly — a fallback pass is NOT a full GRUB parse.
set -euo pipefail

[[ $# -eq 1 ]] || { printf 'usage: check-grub-cfg.sh GRUB_CFG\n' >&2; exit 2; }
cfg="$1"
[[ -f "$cfg" ]] || { printf 'check-grub-cfg.sh: no such file: %s\n' "$cfg" >&2; exit 1; }

fail=0
check() { # check DESCRIPTION PATTERN
	if grep -qE "$2" "$cfg"; then
		printf 'ok   %s\n' "$1"
	else
		printf 'FAIL %s (pattern not found: %s)\n' "$1" "$2"
		fail=1
	fi
}
check_absent() { # check_absent DESCRIPTION PATTERN
	if grep -qiE "$2" "$cfg"; then
		printf 'FAIL %s (forbidden pattern present: %s)\n' "$1" "$2"
		fail=1
	else
		printf 'ok   %s\n' "$1"
	fi
}

check "Secure Mode UKI entry"        'chainloader /EFI/marock/marock\.efi'
check "Normal Mode entry"            'Normal Mode \(Tails-compatible'
check "upstream live-boot params"    'boot=live config live-media=removable nopersistence noprompt'
check "upstream module=Tails"        'module=Tails'
check "runtime FSUUID probe"         'probe --fs-uuid --set=rootuuid'
check "Secure initramfs contract"    'marock\.mode=secure .*marock\.require_verity=1 .*marock\.require_manifest=1'
check "menu timeout set"             '^set timeout=[0-9]+$'
check "default entry set"            '^set default=[0-9]+$'
check_absent "no secret parameters"  'passphrase=|password=|keyfile=|cryptkey=|marock\.pass'
check_absent "no unresolved placeholders" '@[A-Z_]+@'
check_absent "GRUB never unlocks LUKS" 'cryptomount|insmod luks|insmod cryptodisk'

open_braces="$(tr -cd '{' <"$cfg" | wc -c)"
close_braces="$(tr -cd '}' <"$cfg" | wc -c)"
if [[ "$open_braces" -eq "$close_braces" ]]; then
	printf 'ok   balanced braces (%s pairs)\n' "$open_braces"
else
	printf 'FAIL unbalanced braces: %s open, %s close\n' "$open_braces" "$close_braces"
	fail=1
fi

if command -v grub-script-check >/dev/null 2>&1; then
	if grub-script-check "$cfg"; then
		printf 'ok   grub-script-check (full GRUB parse)\n'
	else
		printf 'FAIL grub-script-check\n'
		fail=1
	fi
elif command -v grub2-script-check >/dev/null 2>&1; then
	if grub2-script-check "$cfg"; then
		printf 'ok   grub2-script-check (full GRUB parse)\n'
	else
		printf 'FAIL grub2-script-check\n'
		fail=1
	fi
else
	printf 'SKIP grub-script-check not installed here; structural checks only\n'
fi

exit "$fail"
