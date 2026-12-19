#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Tests for esp-manifest.sh: tamper detection must fail closed on
# modified, missing and EXTRA files; self-stored manifests are refused;
# generation is deterministic. Run: ./test-esp-manifest.sh
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
tool="$script_dir/esp-manifest.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

pass=0; fail=0
ok()   { printf 'ok   %s\n' "$1"; pass=$((pass+1)); }
bad()  { printf 'FAIL %s\n' "$1"; fail=$((fail+1)); }
expect_ok()   { if "$@" >/dev/null 2>&1; then ok "$1 $2"; else bad "$1 $2 (expected success)"; fi; }
expect_fail() { if "$@" >/dev/null 2>&1; then bad "$1 $2 (expected failure)"; else ok "$1 $2"; fi; }

# Fake ESP tree resembling the shipped installer layout.
esp="$work/esp"
mkdir -p "$esp/EFI/BOOT" "$esp/boot/grub"
printf 'shim-bytes'  >"$esp/EFI/BOOT/BOOTX64.EFI"
printf 'grub-bytes'  >"$esp/EFI/BOOT/grubx64.efi"
printf 'set default="marock-normal"\n' >"$esp/boot/grub/grub.cfg"

manifest="$work/esp.sha256"
expect_ok "$tool" generate "$esp" "$manifest"
expect_ok "$tool" verify "$esp" "$manifest"

# Deterministic: regenerating yields byte-identical output.
"$tool" generate "$esp" "$work/esp2.sha256" 2>/dev/null
if cmp -s "$manifest" "$work/esp2.sha256"; then ok "generate deterministic"; else bad "generate deterministic"; fi

# Modified grub.cfg (the classic evil-maid edit) must fail.
printf 'set default="marock-normal"\nlinux /evil\n' >"$esp/boot/grub/grub.cfg"
expect_fail "$tool" verify "$esp" "$manifest"
printf 'set default="marock-normal"\n' >"$esp/boot/grub/grub.cfg"
expect_ok "$tool" verify "$esp" "$manifest"

# Extra file (passphrase-capture stub) must fail.
printf 'evil' >"$esp/EFI/BOOT/evil.efi"
expect_fail "$tool" verify "$esp" "$manifest"
rm "$esp/EFI/BOOT/evil.efi"

# Missing file must fail.
mv "$esp/EFI/BOOT/grubx64.efi" "$work/grubx64.bak"
expect_fail "$tool" verify "$esp" "$manifest"
mv "$work/grubx64.bak" "$esp/EFI/BOOT/grubx64.efi"

# Renamed file (same content, new path) must fail.
mv "$esp/boot/grub/grub.cfg" "$esp/boot/grub/grub.cfg.bak"
expect_fail "$tool" verify "$esp" "$manifest"
mv "$esp/boot/grub/grub.cfg.bak" "$esp/boot/grub/grub.cfg"

# Manifest inside the ESP: generate and verify both refuse.
expect_fail "$tool" generate "$esp" "$esp/manifest.sha256"
cp "$manifest" "$esp/manifest.sha256"
expect_fail "$tool" verify "$esp" "$esp/manifest.sha256"
rm "$esp/manifest.sha256"

# Symlink in tree refuses (FAT ESP has none).
ln -s /etc/hostname "$esp/EFI/BOOT/link.efi"
expect_fail "$tool" generate "$esp" "$work/x.sha256"
rm "$esp/EFI/BOOT/link.efi"

# Malformed manifests refuse: bad hash, .. path, duplicate, unsorted.
printf 'zzzz  boot/grub/grub.cfg\n' >"$work/bad1"
expect_fail "$tool" verify "$esp" "$work/bad1"
printf '%s  ../escape\n' "$(printf 'a%.0s' {1..64})" >"$work/bad2"
expect_fail "$tool" verify "$esp" "$work/bad2"
{ cat "$manifest"; head -1 "$manifest"; } >"$work/bad3"
expect_fail "$tool" verify "$esp" "$work/bad3"
tac "$manifest" >"$work/bad4"
expect_fail "$tool" verify "$esp" "$work/bad4"

# Empty ESP / empty manifest must FAIL closed: a wiped ESP plus a
# truncated manifest must never report ok to someone about to type the
# boot passphrase.
mkdir "$work/empty"
expect_fail "$tool" generate "$work/empty" "$work/empty.sha256"
: >"$work/empty.sha256"
expect_fail "$tool" verify "$work/empty" "$work/empty.sha256"
expect_fail "$tool" verify "$esp" "$work/empty.sha256"

# Non-regular entry (fifo) is not a faithful FAT ESP tree.
mkfifo "$esp/EFI/BOOT/evilfifo"
expect_fail "$tool" verify "$esp" "$manifest"
expect_fail "$tool" generate "$esp" "$work/fifo.sha256"
rm "$esp/EFI/BOOT/evilfifo"
expect_ok "$tool" verify "$esp" "$manifest"

# A manifest symlink pointing inside the ESP is still self-stored.
cp "$manifest" "$esp/inside.sha256"
ln -s "$esp/inside.sha256" "$work/link.sha256"
expect_fail "$tool" verify "$esp" "$work/link.sha256"
rm "$esp/inside.sha256" "$work/link.sha256"

# A filename starting with a space is representable and must round-trip:
# generate used to emit manifests its own verify rejected.
printf 'spaced' >"$esp/EFI/BOOT/ leading.txt"
expect_ok "$tool" generate "$esp" "$work/spaced.sha256"
expect_ok "$tool" verify "$esp" "$work/spaced.sha256"
rm "$esp/EFI/BOOT/ leading.txt"

# Case-insensitive duplicates cannot exist on a FAT ESP.
printf 'upper' >"$esp/EFI/BOOT/CASE.txt"
printf 'lower' >"$esp/EFI/BOOT/case.txt"
expect_fail "$tool" generate "$esp" "$work/case.sha256"
rm "$esp/EFI/BOOT/CASE.txt" "$esp/EFI/BOOT/case.txt"
expect_ok "$tool" verify "$esp" "$manifest"

printf '%s passed, %s failed\n' "$pass" "$fail"
[[ "$fail" -eq 0 ]]
