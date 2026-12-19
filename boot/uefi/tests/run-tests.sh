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

# --- regressions: key generation + enroll gates -----------------------------
expect_ok "days 0365 is decimal 365" \
    "$HERE/generate-mok-key.sh" --out-prefix "$WORK/days365" --days 0365
expect_fail "huge days cannot wrap into range" \
    "$HERE/generate-mok-key.sh" --out-prefix "$WORK/dayshuge" \
    --days 18446744073709551676
expect_fail "CN with DN injection refused" \
    "$HERE/generate-mok-key.sh" --out-prefix "$WORK/badcn2" --cn "x,O=evil"
ln -s "$WORK/elsewhere.key" "$WORK/dangle.key"
expect_fail "dangling symlink key output refused" \
    "$HERE/generate-mok-key.sh" --out-prefix "$WORK/dangle" --days 365
expect_ok "no key written through dangling symlink" \
    test ! -e "$WORK/elsewhere.key"
expect_fail "status with --dry-run refused" \
    "$HERE/enroll-mok.sh" --cer "$WORK/marock-mok.cer" --status --dry-run
# Not-yet-valid cert: stub `date +%s` two days into the past relative to
# the cert start (the script allows 1 h skew, not 2 days).
mkdir -p "$WORK/fakebin"
cat > "$WORK/fakebin/date" <<'FAKE'
#!/usr/bin/env bash
if [[ $1 == "+%s" ]]; then
    echo $(( $(/usr/bin/date +%s) - 172800 ))
else
    exec /usr/bin/date "$@"
fi
FAKE
chmod +x "$WORK/fakebin/date"
expect_fail "not-yet-valid cert refused at enroll" \
    env PATH="$WORK/fakebin:$PATH" "$HERE/enroll-mok.sh" \
    --cer "$WORK/marock-mok.cer" --dry-run --expected-fingerprint "$FP"

# --- enroll-mok --status evidence (stub mokutil; queues nothing) -------------
# --test-key positive alone must not be reported as enrolled; only the
# fingerprint in --list-enrolled counts (mokutil lists SHA1 fingerprints).
SHA1_FP=$(openssl x509 -inform DER -in "$WORK/marock-mok.cer" -noout -fingerprint -sha1)
SHA1_FP=${SHA1_FP##*=}
mkdir -p "$WORK/mokbin-yes" "$WORK/mokbin-no"
cat > "$WORK/mokbin-yes/mokutil" <<FAKE
#!/usr/bin/env bash
case "\$1" in
    --sb-state) echo "SecureBoot enabled" ;;
    --list-enrolled) echo "[key 1]"; echo "SHA1 Fingerprint: $SHA1_FP" ;;
    --list-new|--list-delete) echo "MokList is empty" ;;
    --test-key) exit 0 ;;
esac
FAKE
cat > "$WORK/mokbin-no/mokutil" <<'FAKE'
#!/usr/bin/env bash
case "$1" in
    --sb-state) echo "SecureBoot enabled" ;;
    --list-enrolled) echo "[key 1]"; echo "SHA1 Fingerprint: 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33" ;;
    --list-new|--list-delete) echo "MokList is empty" ;;
    --test-key) exit 0 ;;
esac
FAKE
chmod +x "$WORK/mokbin-yes/mokutil" "$WORK/mokbin-no/mokutil"
expect_grep "status: fingerprint in list-enrolled is enrollment evidence" \
    "fingerprint IS present" \
    env PATH="$WORK/mokbin-yes:$PATH" "$HERE/enroll-mok.sh" \
    --cer "$WORK/marock-mok.cer" --status --expected-fingerprint "$FP"
expect_grep "status: test-key positive without list evidence is not enrolled" \
    "NOT present" \
    env PATH="$WORK/mokbin-no:$PATH" "$HERE/enroll-mok.sh" \
    --cer "$WORK/marock-mok.cer" --status --expected-fingerprint "$FP"

# --- build-uki / verify-uki ---------------------------------------------------
printf 'dummy kernel\n'  > "$WORK/vmlinuz"
printf 'dummy initrd\n'  > "$WORK/initrd.img"
printf 'boot=live config live-media=/dev/mapper/marock-system nopersistence noprompt module=Tails marock.mode=secure marock.system_uuid=11111111-2222-3333-4444-555555555555 marock.require_verity=1 marock.require_manifest=1 quiet\n' > "$WORK/cmdline.txt"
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
    printf 'marock.mode=secure marock.system_uuid=11111111-2222-3333-4444-555555555555 marock.require_verity=1 marock.require_manifest=1 passphrase=hunter2\n' > "$WORK/cmdline-secret.txt"
    expect_fail "secret in cmdline refused at build" \
        "$HERE/build-uki.sh" --kernel "$WORK/vmlinuz" --initrd "$WORK/initrd.img" \
        --cmdline-file "$WORK/cmdline-secret.txt" --osrel-file "$WORK/os-release" \
        --stub "$STUB" --uname 0.0.0-test --output "$WORK/secret.efi" \
        --sign-key "$WORK/marock-mok.key" --sign-cert "$WORK/marock-mok.pem"
    printf 'marock.mode=secure quiet\n' > "$WORK/cmdline-nocontract.txt"
    expect_fail "cmdline without Secure contract refused at build" \
        "$HERE/build-uki.sh" --kernel "$WORK/vmlinuz" --initrd "$WORK/initrd.img" \
        --cmdline-file "$WORK/cmdline-nocontract.txt" --osrel-file "$WORK/os-release" \
        --stub "$STUB" --uname 0.0.0-test --output "$WORK/nocontract.efi" \
        --sign-key "$WORK/marock-mok.key" --sign-cert "$WORK/marock-mok.pem"
    sed 's/11111111-2222-3333-4444-555555555555/00000000-0000-0000-0000-000000000000/' \
        "$WORK/cmdline.txt" > "$WORK/cmdline-zerouuid.txt"
    expect_fail "cmdline with all-zero system_uuid refused" \
        "$HERE/build-uki.sh" --kernel "$WORK/vmlinuz" --initrd "$WORK/initrd.img" \
        --cmdline-file "$WORK/cmdline-zerouuid.txt" --osrel-file "$WORK/os-release" \
        --stub "$STUB" --uname 0.0.0-test --output "$WORK/zerouuid.efi" \
        --sign-key "$WORK/marock-mok.key" --sign-cert "$WORK/marock-mok.pem"
    printf 'marock.mode=secure marock.mode=normal marock.system_uuid=11111111-2222-3333-4444-555555555555 marock.require_verity=1 marock.require_manifest=1\n' \
        > "$WORK/cmdline-dup.txt"
    expect_fail "cmdline with duplicate marock.mode refused" \
        "$HERE/build-uki.sh" --kernel "$WORK/vmlinuz" --initrd "$WORK/initrd.img" \
        --cmdline-file "$WORK/cmdline-dup.txt" --osrel-file "$WORK/os-release" \
        --stub "$STUB" --uname 0.0.0-test --output "$WORK/dup.efi" \
        --sign-key "$WORK/marock-mok.key" --sign-cert "$WORK/marock-mok.pem"
    expect_fail "verify fingerprint without cert refused" \
        "$HERE/verify-uki.sh" --uki "$WORK/marock-secure.efi" \
        --expected-fingerprint "$FP"
    : > "$WORK/empty-kernel"
    expect_fail "empty kernel input refused" \
        "$HERE/build-uki.sh" --kernel "$WORK/empty-kernel" --initrd "$WORK/initrd.img" \
        --cmdline-file "$WORK/cmdline.txt" --osrel-file "$WORK/os-release" \
        --stub "$STUB" --uname 0.0.0-test --output "$WORK/emptyk.efi" \
        --sign-key "$WORK/marock-mok.key" --sign-cert "$WORK/marock-mok.pem"
    chmod 644 "$WORK/marock-mok.key"
    expect_fail "world-readable signing key refused" \
        "$HERE/build-uki.sh" --kernel "$WORK/vmlinuz" --initrd "$WORK/initrd.img" \
        --cmdline-file "$WORK/cmdline.txt" --osrel-file "$WORK/os-release" \
        --stub "$STUB" --uname 0.0.0-test --output "$WORK/perm.efi" --force \
        --sign-key "$WORK/marock-mok.key" --sign-cert "$WORK/marock-mok.pem"
    chmod 600 "$WORK/marock-mok.key"

    # verify-uki must reject duplicate/conflicting contract parameters,
    # not just count the good value (build-uki refuses to make these, so
    # craft one with objcopy the way a foreign builder could).
    printf 'marock.mode=secure marock.mode=normal marock.system_uuid=11111111-2222-3333-4444-555555555555 marock.require_verity=1 marock.require_manifest=1\n' > "$WORK/cmdline-conflict.txt"
    objcopy --add-section .osrel="$WORK/os-release" --change-section-vma .osrel=0x20000 \
        --add-section .cmdline="$WORK/cmdline-conflict.txt" --change-section-vma .cmdline=0x30000 \
        --add-section .linux="$WORK/vmlinuz" --change-section-vma .linux=0x2000000 \
        --add-section .initrd="$WORK/initrd.img" --change-section-vma .initrd=0x3000000 \
        "$STUB" "$WORK/conflict.efi"
    expect_fail "verify rejects duplicate marock.mode (secure+normal)" \
        "$HERE/verify-uki.sh" --uki "$WORK/conflict.efi"
    printf 'marock.mode=secure marock.system_uuid=11111111-2222-3333-4444-555555555555 marock.require_verity=1 marock.require_manifest=1 rd.shell\n' > "$WORK/cmdline-rdshell.txt"
    expect_fail "rd.shell in cmdline refused at build" \
        "$HERE/build-uki.sh" --kernel "$WORK/vmlinuz" --initrd "$WORK/initrd.img" \
        --cmdline-file "$WORK/cmdline-rdshell.txt" --osrel-file "$WORK/os-release" \
        --stub "$STUB" --uname 0.0.0-test --output "$WORK/rdshell.efi" \
        --sign-key "$WORK/marock-mok.key" --sign-cert "$WORK/marock-mok.pem"
    # Signing/verifying without openssl must fail closed, not skip the
    # cert expiry + key-match checks. PATH with every needed tool except
    # openssl (bash included: scripts use #!/usr/bin/env bash).
    mkdir -p "$WORK/noopenssl"
    for t in bash env ukify systemd-ukify objcopy objdump sbsign sbverify \
             sha256sum stat date grep sed wc cat rm mktemp cp tr awk \
             dirname basename python3; do
        src=$(command -v "$t" 2>/dev/null || true)
        [[ -n $src ]] && ln -sf "$src" "$WORK/noopenssl/$t"
    done
    expect_grep "signing without openssl refused" "openssl not installed" \
        env PATH="$WORK/noopenssl" "$HERE/build-uki.sh" \
        --kernel "$WORK/vmlinuz" --initrd "$WORK/initrd.img" \
        --cmdline-file "$WORK/cmdline.txt" --osrel-file "$WORK/os-release" \
        --stub "$STUB" --uname 0.0.0-test --output "$WORK/noopenssl.efi" \
        --sign-key "$WORK/marock-mok.key" --sign-cert "$WORK/marock-mok.pem"
    expect_fail "verify with cert but no openssl fails (validity unverified)" \
        env PATH="$WORK/noopenssl" "$HERE/verify-uki.sh" \
        --uki "$WORK/marock-secure.efi" --cert "$WORK/marock-mok.pem" \
        --require-signature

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
        expect_ok "stage0 hashes cover fingerprint card" \
            grep -q 'marock-mok-fingerprint.txt' "$WORK/stage0/stage0-sha256.txt"
        expect_ok "no staging temp left" \
            bash -c "compgen -G '$WORK/.stage0-tmp.*' >/dev/null && exit 1 || exit 0"
        # Mismatched .cer (different key) must be refused.
        "$HERE/generate-mok-key.sh" --out-prefix "$WORK/other" --days 365 >/dev/null 2>&1
        expect_fail "stage0 refuses mismatched --cer" \
            "$HERE/make-stage0.sh" --out "$WORK/stage0-bad" --shim "$SHIM" --mm "$MM" \
            --grub "$WORK/grubx64.efi" --uki "$WORK/marock-secure.efi" \
            --cert "$WORK/marock-mok.pem" --cer "$WORK/other.cer"
        expect_ok "refused stage0 left no tree" test ! -e "$WORK/stage0-bad"
        # Signed but wrong-contract UKI: sbverify passes, stage0 must not.
        sbsign --key "$WORK/marock-mok.key" --cert "$WORK/marock-mok.pem" \
            --output "$WORK/conflict-signed.efi" "$WORK/conflict.efi" >/dev/null 2>&1
        expect_fail "stage0 refuses signed UKI with conflicting cmdline" \
            "$HERE/make-stage0.sh" --out "$WORK/stage0-conflict" --shim "$SHIM" --mm "$MM" \
            --grub "$WORK/grubx64.efi" --uki "$WORK/conflict-signed.efi" \
            --cert "$WORK/marock-mok.pem" --cer "$WORK/marock-mok.cer"
        expect_ok "refused conflict stage0 left no tree" test ! -e "$WORK/stage0-conflict"
        printf 'not a dir\n' > "$WORK/stage0-file"
        expect_fail "stage0 refuses --out that is a regular file" \
            "$HERE/make-stage0.sh" --out "$WORK/stage0-file" --shim "$SHIM" --mm "$MM" \
            --grub "$WORK/grubx64.efi" --uki "$WORK/marock-secure.efi" \
            --cert "$WORK/marock-mok.pem" --cer "$WORK/marock-mok.cer"
        expect_fail "stage0 refuses unsigned UKI" \\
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
