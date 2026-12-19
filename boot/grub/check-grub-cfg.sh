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
# Required-entry checks run on non-comment lines only: a commented-out
# Secure entry is not a Secure entry, but plain grep cannot tell.
# Forbidden-pattern checks still scan the whole file (a secret in a
# comment still sits on the plaintext ESP).
active="$(grep -vE '^[[:space:]]*#' "$cfg" || true)"
check() { # check DESCRIPTION PATTERN
	if grep -qE "$2" <<<"$active"; then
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

check "Secure Mode UKI entry"        'chainloader /EFI/marock/marock-secure\.efi'
check "Normal Mode entry"            'Normal Mode \(Tails-compatible'
check "upstream live-boot params"    'boot=live config live-media=removable nopersistence noprompt'
check "upstream module=Tails"        'module=Tails'
check "runtime FSUUID probe"         'probe --fs-uuid --set=rootuuid'
check "Secure initramfs contract"    'marock\.mode=secure .*marock\.require_verity=1 .*marock\.require_manifest=1'
check "menu timeout set"             '^set timeout=[0-9]+$'
check "default entry set"            '^set default=[0-9]+$'
check "Secure system_uuid present"   'marock\.system_uuid=[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'

# Exactly one assignment each: GRUB applies the LAST 'set', so a second
# appended line would silently override the value validated here.
count_check() { # count_check DESCRIPTION PATTERN EXPECTED
	local n
	# Count occurrences, not lines: two marock.mode= on one linux line
	# is exactly the duplicate the initramfs rejects.
	n="$(grep -oE "$2" <<<"$active" | wc -l || true)"
	n="${n//[[:space:]]/}"
	if [[ "$n" -eq "$3" ]]; then
		printf 'ok   %s (%s)\n' "$1" "$n"
	else
		printf 'FAIL %s (found %s, expected %s)\n' "$1" "$n" "$3"
		fail=1
	fi
}
count_check "single timeout assignment" '^set timeout=' 1
count_check "single default assignment" '^set default=' 1
# The initramfs dies on duplicated marock.* parameters; catch it here.
count_check "single marock.mode"             'marock\.mode=' 1
count_check "single marock.system_uuid"      'marock\.system_uuid=' 1
count_check "single marock.require_verity"   'marock\.require_verity=' 1
count_check "single marock.require_manifest" 'marock\.require_manifest=' 1
# Exact template shape: an appended menuentry/linux/chainloader/set line
# is how a tampered ESP config would add a boot path this checker never
# validated (extra entry, debug cmdline, superusers override). Required
# entries being present is not enough; nothing extra may be present.
count_check "exact menuentry count"  '^[[:space:]]*menuentry ' 7
count_check "exact submenu count"    '^[[:space:]]*submenu ' 1
count_check "exact chainloader count" '^[[:space:]]*chainloader ' 1
count_check "exact linux count"      '^[[:space:]]*linux ' 3
count_check "exact initrd count"     '^[[:space:]]*initrd ' 3
count_check "exact set count"        '^set ' 3

timeout_val="$(sed -n 's/^set timeout=\([0-9]\{1,9\}\)$/\1/p' <<<"$active" | head -n1)"
if [[ -n "$timeout_val" ]] && (( 10#$timeout_val <= 60 )); then
	printf 'ok   menu timeout in range 0-60 (%s)\n' "$timeout_val"
else
	printf 'FAIL menu timeout out of range 0-60 (%s)\n' "${timeout_val:-unparseable}"
	fail=1
fi
# Top level has exactly two bootable entries (0=Secure, 1=Normal);
# default=2 would select the submenu, anything higher selects nothing.
default_val="$(sed -n 's/^set default=\([0-9]\{1,9\}\)$/\1/p' <<<"$active" | head -n1)"
if [[ -n "$default_val" ]] && (( 10#$default_val <= 1 )); then
	printf 'ok   default entry is Secure or Normal (%s)\n' "$default_val"
else
	printf 'FAIL default entry out of range 0-1 (%s)\n' "${default_val:-unparseable}"
	fail=1
fi
check_absent "no secret parameters"  'passphrase=|password=|keyfile=|cryptkey=|marock\.pass'
check_absent "no unresolved placeholders" '@[A-Z_]+@'
check_absent "GRUB never unlocks LUKS" 'cryptomount|insmod luks|insmod cryptodisk'
# Debug/rescue overrides on an active line (comments excluded: prose
# about them is fine, booting with them is not).
if grep -qE '(^|[[:space:]])(break|rd\.break|rd\.shell|init|single|rescue|emergency)(=|[[:space:]]|$)|systemd\.(unit=(rescue|emergency)|debug_shell)' <<<"$active"; then
	printf 'FAIL no debug/rescue overrides (forbidden pattern present)\n'
	fail=1
else
	printf 'ok   no debug/rescue overrides\n'
fi

open_braces="$(tr -cd '{' <<<"$active" | wc -c)"
close_braces="$(tr -cd '}' <<<"$active" | wc -c)"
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
