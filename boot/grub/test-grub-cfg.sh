#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Tests for generate-grub-cfg.sh + check-grub-cfg.sh regressions:
# decimal timeout parsing (no octal, no 64-bit wrap), all-zero UUID
# refused for installed, output must be a plain file path, checker
# ignores commented-out entries and validates ranges/duplicates.
# Run: ./test-grub-cfg.sh
set -uo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
gen="$script_dir/generate-grub-cfg.sh"
check="$script_dir/check-grub-cfg.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

pass=0; fail=0
ok()   { printf 'ok   %s\n' "$1"; pass=$((pass+1)); }
bad()  { printf 'FAIL %s\n' "$1"; fail=$((fail+1)); }
expect_ok()   { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n (expected success)"; fi; }
expect_fail() { local n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n (expected failure)"; else ok "$n"; fi; }

uuid="11111111-2222-3333-4444-555555555555"

expect_ok "iso profile renders and checks" \
	bash -c "'$gen' --output '$work/iso.cfg' && '$check' '$work/iso.cfg'"
expect_ok "installed profile renders and checks" \
	bash -c "'$gen' --profile installed --system-uuid $uuid --output '$work/inst.cfg' && '$check' '$work/inst.cfg'"
if grep -q '^set default=0$' "$work/inst.cfg" ; then ok "installed defaults to Secure (0)"; else bad "installed defaults to Secure (0)"; fi
if grep -q '^set default=1$' "$work/iso.cfg" ; then ok "iso defaults to Normal (1)"; else bad "iso defaults to Normal (1)"; fi

# Timeout is decimal: 010 means ten, 08 is valid, huge values cannot
# wrap 64-bit arithmetic into the accepted range.
"$gen" --timeout 010 --dry-run >"$work/t010.cfg" 2>/dev/null
if grep -q '^set timeout=10$' "$work/t010.cfg" ; then ok "timeout 010 renders as decimal 10"; else bad "timeout 010 renders as decimal 10"; fi
expect_ok "timeout 08 accepted as decimal 8" "$gen" --timeout 08 --dry-run
expect_fail "timeout 61 refused" "$gen" --timeout 61 --dry-run
expect_fail "huge timeout cannot wrap into range" \
	"$gen" --timeout 18446744073709551676 --dry-run

expect_fail "installed with all-zero UUID refused" \
	"$gen" --profile installed \
	--system-uuid 00000000-0000-0000-0000-000000000000 --dry-run
expect_fail "installed without UUID refused" \
	"$gen" --profile installed --dry-run

mkdir "$work/outdir"
expect_fail "output that is a directory refused" \
	"$gen" --output "$work/outdir" --force
ln -s "$work/iso.cfg" "$work/link.cfg"
expect_fail "output that is a symlink refused" \
	"$gen" --output "$work/link.cfg" --force
expect_fail "output in missing directory refused" \
	"$gen" --output "$work/nope/grub.cfg"

# A secret-like argument must be refused without echoing it back.
out="$("$gen" --password=hunter2 2>&1 || true)"
if grep -q 'hunter2' <<<"$out"; then
	bad "secret-like argument not echoed"
else
	ok "secret-like argument not echoed"
fi

# Checker: commented-out Secure entry must not satisfy the checks.
python3 - "$work/iso.cfg" "$work/commented.cfg" <<'PY'
import sys
lines = open(sys.argv[1]).read().splitlines()
start = next(i for i, l in enumerate(lines) if l.startswith('menuentry') and 'Secure Mode (installed USB' in l)
for i in range(start, start + 5):
    lines[i] = '#' + lines[i]
open(sys.argv[2], 'w').write('\n'.join(lines) + '\n')
PY
expect_fail "commented-out Secure entry fails check" \
	"$check" "$work/commented.cfg"

sed 's/^set timeout=10$/set timeout=999/' "$work/iso.cfg" >"$work/range.cfg"
expect_fail "timeout 999 fails check" "$check" "$work/range.cfg"
sed 's/^set default=1$/set default=99/' "$work/iso.cfg" >"$work/range2.cfg"
expect_fail "default 99 fails check" "$check" "$work/range2.cfg"
{ cat "$work/iso.cfg"; printf 'set default=0\n'; } >"$work/dup.cfg"
expect_fail "appended second default fails check" "$check" "$work/dup.cfg"
sed 's/marock.mode=secure/marock.mode=secure marock.mode=normal/' \
	"$work/iso.cfg" >"$work/dup2.cfg"
expect_fail "duplicate marock.mode on one line fails check" \
	"$check" "$work/dup2.cfg"

# Secure entry must chainload the UKI name make-stage0.sh installs
# (marock-secure.efi); marock.efi never exists on the stage-0 ESP.
if grep -q 'chainloader /EFI/marock/marock-secure\.efi' "$work/iso.cfg"; then
	ok "Secure chainloads marock-secure.efi (stage0 name)"
else
	bad "Secure chainloads marock-secure.efi (stage0 name)"
fi
{ cat "$work/iso.cfg"; printf 'menuentry "evil" { linux /evil break=premount }\n'; } >"$work/extra.cfg"
expect_fail "appended extra menuentry fails check" "$check" "$work/extra.cfg"
sed 's/ quiet$/ break=premount quiet/' "$work/iso.cfg" >"$work/break.cfg"
expect_fail "break= override on a linux line fails check" "$check" "$work/break.cfg"
{ cat "$work/iso.cfg"; printf 'set superusers="evil"\n'; } >"$work/extraset.cfg"
expect_fail "appended extra set fails check" "$check" "$work/extraset.cfg"

printf '%s passed, %s failed\n' "$pass" "$fail"
[[ "$fail" -eq 0 ]]
