#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# run-tests.sh — boot/uefi test suite. Uses a THROWAWAY key/cert in a temp
# dir (deleted on exit); never enrolls anything, never touches EFI
# variables (enroll-mok.sh is exercised only in --dry-run / mismatch
# paths, which queue nothing). Set SHELLCHECK=/path/to/shellcheck to pin
# the linter (CI uses 0.10; older versions miss findings).
set -uo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
SHELLCHECK=${SHELLCHECK:-shellcheck}
PASS=0 FAIL=0
ok()   { PASS=$((PASS+1)); echo "ok   - $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL - $1" >&2; }
# expect_ok NAME CMD... / expect_fail NAME CMD...
expect_ok()   { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
expect_fail() { local n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n (expected failure)"; else ok "$n"; fi; }
expect_grep() { # NAME PATTERN CMD...
    local n=$1 pat=$2; shift 2
    # Capture first: the command may legitimately exit nonzero (e.g.
    # fingerprint mismatch) while still printing the expected text, and
    # grep -q in a pipe would SIGPIPE the producer.
    local out
    out=$("$@" 2>&1 || true)
    if grep -qi -- "$pat" <<<"$out"; then
        ok "$n"
    else
        bad "$n (pattern '$pat' not in output)"
    fi
}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/marock-uefi-tests.XXXXXX") || exit 1
trap 'rm -rf "$WORK"' EXIT
export TMPDIR="$WORK"

# objcopy/objdump only needed by the conditional UKI section below;
# CI (debian:trixie, no binutils) must not fail the whole suite for them.
for tool in openssl sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || { echo "missing tool: $tool" >&2; exit 1; }
done

# --- shellcheck (all scripts incl. this one) --------------------------------
if command -v "$SHELLCHECK" >/dev/null 2>&1; then
    expect_ok "shellcheck clean ($($SHELLCHECK --version | sed -n 's/^version: //p'))" \
        "$SHELLCHECK" "$HERE"/*.sh "$HERE"/tests/*.sh
else
    echo "skip - shellcheck not found (set SHELLCHECK=...)"
fi
for s in "$HERE"/*.sh; do
    expect_ok "bash -n $(basename "$s")" bash -n "$s"
    expect_ok "--help $(basename "$s")" "$s" --help
done

# --- generate-mok-key ---------------------------------------------------------
expect_ok "generate throwaway key set" \
    "$HERE/generate-mok-key.sh" --out-prefix "$WORK/marock-mok" \
    --cn "Marock THROWAWAY TEST ONLY - DO NOT ENROLL" --days 365
if [[ $(stat -c '%a' "$WORK/marock-mok.key") == "600" ]]; then
    ok "private key mode 0600"
else
    bad "private key mode 0600"
fi
expect_ok "fingerprint card written" test -s "$WORK/marock-mok.fingerprint.txt"
expect_fail "refuses overwrite" \
    "$HERE/generate-mok-key.sh" --out-prefix "$WORK/marock-mok"
expect_fail "refuses short validity" \
    "$HERE/generate-mok-key.sh" --out-prefix "$WORK/short" --days 30
expect_fail "refuses slash in CN" \
    "$HERE/generate-mok-key.sh" --out-prefix "$WORK/badcn" --cn "a/b"
if command -v git >/dev/null 2>&1; then
    mkdir -p "$WORK/repo" && git -C "$WORK/repo" init -q
    expect_fail "refuses key inside git work tree" \
        "$HERE/generate-mok-key.sh" --out-prefix "$WORK/repo/marock-mok"
    expect_ok "no partial key left in repo" test ! -e "$WORK/repo/marock-mok.key"
fi

FP=$(openssl x509 -in "$WORK/marock-mok.pem" -fingerprint -sha256 -noout)
FP=${FP##*=}
FP_PLAIN=$(printf '%s' "$FP" | tr -d ':')
WRONG_FP=$(printf 'A%.0s' $(seq 64))

# --- enroll-mok fingerprint gate (dry-run / mismatch only; queues nothing) ---
expect_ok "enroll dry-run, correct fingerprint (colons)" \
    "$HERE/enroll-mok.sh" --cer "$WORK/marock-mok.cer" --dry-run \
    --expected-fingerprint "$FP"
expect_ok "enroll dry-run, correct fingerprint (lowercase, no colons)" \
    "$HERE/enroll-mok.sh" --cer "$WORK/marock-mok.cer" --dry-run \
    --expected-fingerprint "$(printf '%s' "$FP_PLAIN" | tr 'A-F' 'a-f')"
expect_fail "enroll dry-run, WRONG fingerprint aborts" \
    "$HERE/enroll-mok.sh" --cer "$WORK/marock-mok.cer" --dry-run \
    --expected-fingerprint "$WRONG_FP"
expect_grep "mismatch message is explicit" "FINGERPRINT MISMATCH" \
    "$HERE/enroll-mok.sh" --cer "$WORK/marock-mok.cer" --dry-run \
    --expected-fingerprint "$WRONG_FP"
expect_fail "malformed fingerprint aborts" \
    "$HERE/enroll-mok.sh" --cer "$WORK/marock-mok.cer" --dry-run \
    --expected-fingerprint "xyz"
expect_fail "non-cert file aborts" \
    "$HERE/enroll-mok.sh" --cer "$HERE/README.md" --dry-run
expect_grep "dry-run shows BitLocker warning" "BitLocker" \
    "$HERE/enroll-mok.sh" --cer "$WORK/marock-mok.cer" --dry-run \
    --expected-fingerprint "$FP"
expect_ok "delete (rollback) dry-run with fingerprint" \
    "$HERE/enroll-mok.sh" --cer "$WORK/marock-mok.cer" --delete --dry-run \
    --expected-fingerprint "$FP"
expect_grep "delete dry-run explains rollback effect" "REJECTED" \
    "$HERE/enroll-mok.sh" --cer "$WORK/marock-mok.cer" --delete --dry-run \
    --expected-fingerprint "$FP"
expect_fail "delete dry-run, wrong fingerprint aborts" \
    "$HERE/enroll-mok.sh" --cer "$WORK/marock-mok.cer" --delete --dry-run \
    --expected-fingerprint "$WRONG_FP"
# Real (non-dry-run) without fingerprint proof and without a TTY must
# refuse before touching mokutil/NVRAM.
expect_fail "real run without fingerprint proof refuses (no TTY)" \
    "$HERE/enroll-mok.sh" --cer "$WORK/marock-mok.cer" --yes </dev/null

# --- build-uki / verify-uki ---------------------------------------------------
printf 'dummy kernel\n'  > "$WORK/vmlinuz"
printf 'dummy initrd\n'  > "$WORK/initrd.img"
printf 'marock.mode=secure quiet\n' > "$WORK/cmdline.txt"
printf 'ID=marock\nNAME="Marock Linux"\n' > "$WORK/os-release"
STUB=/usr/lib/systemd/boot/efi/linuxx64.efi.stub
if [[ -f $STUB ]] && command -v sbsign >/dev/null 2>&1 && command -v sbverify >/dev/null 2>&1 && command -v objcopy >/dev/null 2>&1; then
    expect_ok "build+sign dummy UKI" \
        "$HERE/build-uki.sh" --kernel "$WORK/vmlinuz" --initrd "$WORK/initrd.img" \
        --cmdline-file "$WORK/cmdline.txt" --osrel-file "$WORK/os-release" \
        --stub "$STUB" --uname 0.0.0-test --output "$WORK/marock-secure.efi" \
        --sign-key "$WORK/marock-mok.key" --sign-cert "$WORK/marock-mok.pem"
    expect_ok "no unsigned intermediate left" test ! -e "$WORK/marock-secure.efi.unsigned"
    expect_fail "refuses overwrite without --force" \
        "$HERE/build-uki.sh" --kernel "$WORK/vmlinuz" --initrd "$WORK/initrd.img" \
        --cmdline-file "$WORK/cmdline.txt" --osrel-file "$WORK/os-release" \
        --stub "$STUB" --uname 0.0.0-test --output "$WORK/marock-secure.efi" \
        --sign-key "$WORK/marock-mok.key" --sign-cert "$WORK/marock-mok.pem"
    expect_ok "verify signed UKI + fingerprint" \
        "$HERE/verify-uki.sh" --uki "$WORK/marock-secure.efi" \
        --cert "$WORK/marock-mok.pem" --expected-fingerprint "$FP" \
        --require-signature
    expect_fail "verify with wrong expected fingerprint fails" \
        "$HERE/verify-uki.sh" --uki "$WORK/marock-secure.efi" \
        --cert "$WORK/marock-mok.pem" --expected-fingerprint "$WRONG_FP"
    cp "$WORK/marock-secure.efi" "$WORK/tampered.efi"
    printf 'X' | dd of="$WORK/tampered.efi" bs=1 seek=4096 conv=notrunc status=none
    expect_fail "tampered UKI fails verification" \
        "$HERE/verify-uki.sh" --uki "$WORK/tampered.efi" \
        --cert "$WORK/marock-mok.pem" --require-signature
    expect_fail "--require-signature without cert fails" \
        "$HERE/verify-uki.sh" --uki "$WORK/marock-secure.efi" --require-signature
    printf 'marock.mode=secure passphrase=hunter2\n' > "$WORK/cmdline-secret.txt"
    expect_fail "secret in cmdline refused at build" \
        "$HERE/build-uki.sh" --kernel "$WORK/vmlinuz" --initrd "$WORK/initrd.img" \
        --cmdline-file "$WORK/cmdline-secret.txt" --osrel-file "$WORK/os-release" \
        --stub "$STUB" --uname 0.0.0-test --output "$WORK/secret.efi" \
        --sign-key "$WORK/marock-mok.key" --sign-cert "$WORK/marock-mok.pem"
    chmod 644 "$WORK/marock-mok.key"
    expect_fail "world-readable signing key refused" \
        "$HERE/build-uki.sh" --kernel "$WORK/vmlinuz" --initrd "$WORK/initrd.img" \
        --cmdline-file "$WORK/cmdline.txt" --osrel-file "$WORK/os-release" \
        --stub "$STUB" --uname 0.0.0-test --output "$WORK/perm.efi" --force \
        --sign-key "$WORK/marock-mok.key" --sign-cert "$WORK/marock-mok.pem"
    chmod 600 "$WORK/marock-mok.key"

    # --- make-stage0 ------------------------------------------------------
    SHIM=/usr/lib/shim/shimx64.efi.signed
    MM=/usr/lib/shim/mmx64.efi
    if [[ -f $SHIM && -f $MM ]]; then
        # GRUB stand-in: sign a copy of shim with the throwaway key. This
        # proves PE signing/verification plumbing only, not a Marock GRUB.
        expect_ok "sign GRUB stand-in" \
            sbsign --key "$WORK/marock-mok.key" --cert "$WORK/marock-mok.pem" \
            --output "$WORK/grubx64.efi" "$SHIM"
        expect_ok "make-stage0 happy path" \
            "$HERE/make-stage0.sh" --out "$WORK/stage0" --shim "$SHIM" --mm "$MM" \
            --grub "$WORK/grubx64.efi" --uki "$WORK/marock-secure.efi" \
            --cert "$WORK/marock-mok.pem" --cer "$WORK/marock-mok.cer"
        expect_ok "stage0 fingerprint card present" \
            test -s "$WORK/stage0/marock-mok-fingerprint.txt"
        expect_ok "stage0 hashes present" test -s "$WORK/stage0/stage0-sha256.txt"
        expect_ok "no staging temp left" \
            bash -c "compgen -G '$WORK/.stage0-tmp.*' >/dev/null && exit 1 || exit 0"
        # Mismatched .cer (different key) must be refused.
        "$HERE/generate-mok-key.sh" --out-prefix "$WORK/other" --days 365 >/dev/null 2>&1
        expect_fail "stage0 refuses mismatched --cer" \
            "$HERE/make-stage0.sh" --out "$WORK/stage0-bad" --shim "$SHIM" --mm "$MM" \
            --grub "$WORK/grubx64.efi" --uki "$WORK/marock-secure.efi" \
            --cert "$WORK/marock-mok.pem" --cer "$WORK/other.cer"
        expect_ok "refused stage0 left no tree" test ! -e "$WORK/stage0-bad"
        expect_fail "stage0 refuses unsigned UKI" \
            "$HERE/make-stage0.sh" --out "$WORK/stage0-unsigned" --shim "$SHIM" --mm "$MM" \
            --grub "$WORK/grubx64.efi" --uki "$WORK/tampered.efi" \
            --cert "$WORK/marock-mok.pem" --cer "$WORK/marock-mok.cer"
    else
        echo "skip - shim/mmx64.efi absent; stage0 tests skipped"
    fi
else
    echo "skip - stub/sbsign/sbverify absent; UKI tests skipped"
fi

echo
echo "boot/uefi tests: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
