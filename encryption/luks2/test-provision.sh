#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — disposable-image test for provision-system-partition.sh.
# Creates a throwaway file image in /tmp, formats it LUKS2 with a random
# passphrase that is never printed, and verifies: dry-run writes nothing,
# execute requires explicit confirmation, correct passphrase accepted, wrong
# passphrase rejected, header backup + restore on a corrupted copy works.
# Uses reduced Argon2id params (this VM has little free RAM); production
# params are exercised only if MAROCK_TEST_PROD_PARAMS=1 and RAM allows.
# No device-mapper needed: --test-passphrase validates without opening.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
provision="$here/provision-system-partition.sh"
work="$(mktemp -d /tmp/marock-luks2-test.XXXXXX)"
img="$work/system.img"
key="$work/passphrase.key"
wrong="$work/wrong.key"
backup="$work/header-backup.img"
copy="$work/system-copy.img"

cleanup() {
    # Overwrite key material before removing the scratch dir.
    for f in "$key" "$wrong"; do
        if [[ -f "$f" ]]; then head -c 64 /dev/zero > "$f" 2>/dev/null || true; fi
    done
    rm -rf "$work"
}
trap cleanup EXIT

pass=0; fail=0
ok()   { printf 'PASS: %s\n' "$1"; pass=$((pass+1)); }
bad()  { printf 'FAIL: %s\n' "$1"; fail=$((fail+1)); }
check() { # check <description> <expected-exit:0|nonzero> <cmd...>
    local desc="$1" want="$2"; shift 2
    local rc=0; "$@" >/dev/null 2>&1 || rc=$?
    if [[ "$want" == "0" && "$rc" -eq 0 ]] || [[ "$want" != "0" && "$rc" -ne 0 ]]; then
        ok "$desc"
    else
        bad "$desc (exit=$rc)"
    fi
}

# Random passphrase in a 0600 file; never echoed.
( umask 077; head -c 48 /dev/urandom | base64 -w0 > "$key" )
( umask 077; head -c 48 /dev/urandom | base64 -w0 > "$wrong" )
chmod 600 "$key" "$wrong"
truncate -s 128M "$img"

kdf_args=(--allow-file --allow-weak-test-params
          --pbkdf-memory-kib 65536 --iter-time-ms 500)
if [[ "${MAROCK_TEST_PROD_PARAMS:-0}" == "1" ]]; then
    kdf_args=(--allow-file)   # production Argon2id: 512 MiB / 4 / 3000 ms
    printf 'NOTE: using PRODUCTION Argon2id parameters.\n'
else
    printf 'NOTE: reduced TEST Argon2id params (64 MiB / 500 ms) — VM RAM constraint.\n'
fi

# 0. Malformed KDF params and symlinked secret paths refuse cleanly
# (bash arithmetic on "abc"/"08" used to abort; a dangling header-backup
# symlink would have been followed with secret material).
check "non-numeric KDF memory refuses" nonzero \
    "$provision" --target "$img" --allow-file --allow-weak-test-params \
    --pbkdf-memory-kib abc --iter-time-ms 500 --key-file "$key"
check "leading-zero KDF memory refuses" nonzero \
    "$provision" --target "$img" --allow-file --allow-weak-test-params \
    --pbkdf-memory-kib 065536 --iter-time-ms 500 --key-file "$key"
check "absurd KDF memory refuses" nonzero \
    "$provision" --target "$img" --allow-file \
    --pbkdf-memory-kib 999999999 --iter-time-ms 3000 --key-file "$key"
ln -s "$key" "$work/key-link"
check "symlinked key file refuses" nonzero \
    "$provision" --target "$img" "${kdf_args[@]}" --key-file "$work/key-link"
ln -s "$work/victim" "$work/backup-link"
check "dangling header-backup symlink refuses" nonzero \
    "$provision" --target "$img" "${kdf_args[@]}" --key-file "$key" \
    --header-backup "$work/backup-link"

# 1. Dry-run (default) must not modify the image.
before=$(sha256sum "$img" | cut -d' ' -f1)
"$provision" --target "$img" "${kdf_args[@]}" --key-file "$key" > "$work/dryrun.log"
after=$(sha256sum "$img" | cut -d' ' -f1)
if [[ "$before" == "$after" ]]; then ok "dry-run leaves image untouched"; else bad "dry-run modified image"; fi
if grep -q 'DRY-RUN' "$work/dryrun.log"; then ok "dry-run announces itself"; else bad "dry-run output missing"; fi

# 2. Execute without explicit confirmation must refuse.
check "execute without --confirm-destroy refuses" nonzero \
    "$provision" --target "$img" "${kdf_args[@]}" --key-file "$key" --execute
check "execute with wrong --confirm-destroy refuses" nonzero \
    "$provision" --target "$img" "${kdf_args[@]}" --key-file "$key" \
    --execute --confirm-destroy=/tmp/not-the-target

# 3. Real format with explicit confirmation + header backup.
"$provision" --target "$img" "${kdf_args[@]}" --key-file "$key" \
    --header-backup "$backup" \
    --execute --confirm-destroy="$img" > "$work/format.log"
ok "provisioning executed"
check "isLuks on formatted image" 0 cryptsetup isLuks "$img"
if [[ "$(stat -c %a "$backup")" == "600" ]]; then ok "header backup mode 600"; else bad "header backup perms"; fi

# 4. Dump shows the designed parameters.
dump=$(cryptsetup luksDump "$img")
for needle in 'Version:' 'cipher: aes-xts-plain64' 'sector: 4096' 'Key:        512 bits' \
              'marock-system' 'marock-secure-v1' 'argon2id' 'AF hash:    sha512'; do
    if grep -q -- "$needle" <<<"$dump"; then ok "luksDump contains: $needle"; else bad "luksDump missing: $needle"; fi
done
printf '%s\n' "$dump" | grep -E '^(Version|UUID|Label|Cipher|Hash|Sector|Keyslot 0)' || true
printf '%s\n' "$dump" | grep -E 'PBKDF:|Memory:|Time cost:|Threads:' || true

# 5. Correct passphrase accepted, wrong rejected (no dm needed).
check "correct passphrase accepted (--test-passphrase)" 0 \
    cryptsetup open --test-passphrase --key-file "$key" "$img"
check "wrong passphrase rejected" nonzero \
    cryptsetup open --test-passphrase --key-file "$wrong" "$img"

# 6. Header restore: corrupt a copy's header, restore from backup, re-test.
cp "$img" "$copy"
dd if=/dev/urandom of="$copy" bs=1M count=4 conv=notrunc status=none
check "corrupted-header copy rejects passphrase" nonzero \
    cryptsetup open --test-passphrase --key-file "$key" "$copy"
cryptsetup luksHeaderRestore "$copy" --header-backup-file "$backup" --batch-mode
check "restored-header copy accepts passphrase" 0 \
    cryptsetup open --test-passphrase --key-file "$key" "$copy"

printf '\nResult: %d passed, %d failed\n' "$pass" "$fail"
[[ "$fail" -eq 0 ]]
