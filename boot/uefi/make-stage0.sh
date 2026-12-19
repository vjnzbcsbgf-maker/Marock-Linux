#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# make-stage0.sh — assemble + verify the signed stage-0 ESP tree that
# build/installer/provision-installed-usb.sh consumes via --stage0-dir.
#
# Layout produced (see esp-layout.txt):
#   EFI/BOOT/BOOTX64.EFI        copy of shim (removable-media fallback)
#   EFI/marock/shimx64.efi      Microsoft-signed shim (distro package)
#   EFI/marock/mmx64.efi        MokManager (distro package, vendor-signed)
#   EFI/marock/grubx64.efi      GRUB standalone, embedded config, signed
#                               with the Marock key (built by boot/grub
#                               tooling; this script does NOT build GRUB)
#   EFI/marock/marock-secure.efi  Marock-signed UKI (build-uki.sh)
#   EFI/marock/marock-mok.cer   public cert only (convenience copy)
#   stage0-sha256.txt           SHA-256 of every file above
#
# Fail-closed: GRUB and UKI must verify against --cert with sbverify, and
# shim must carry a signature, unless --allow-unsigned is given explicitly
# (test images only; writes UNSIGNED-WARNING.txt and still prints the
# warning). A distro grubx64.efi.signed is Canonical/vendor-signed and has
# NO embedded Marock config or cryptodisk menu: passing it here does not
# make it a Marock stage-0, even if an extra Marock signature verifies.
#
# Signing proves nothing on a machine until the matching certificate is
# enrolled there (MOK/db); see enroll-mok.sh and README.md.
set -euo pipefail

OUT="" SHIM="" MM="" GRUB="" UKI="" CERT="" CER=""
ALLOW_UNSIGNED=0 DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: make-stage0.sh --out DIR --shim FILE --mm FILE --grub FILE \
                      --uki FILE --cert PEM [--cer FILE] \
                      [--allow-unsigned] [--dry-run]

  --out             stage-0 tree directory to create (must not be non-empty)
  --shim            Microsoft-signed shimx64.efi (e.g. /usr/lib/shim/shimx64.efi.signed)
  --mm              MokManager mmx64.efi (e.g. /usr/lib/shim/mmx64.efi)
  --grub            Marock-signed GRUB standalone (embedded config)
  --uki             Marock-signed UKI from build-uki.sh
  --cert            Marock signing certificate (PEM) GRUB/UKI must verify against
  --cer             DER certificate copy for the ESP (default: derived from --cert)
  --allow-unsigned  TEST ONLY: proceed despite failed/absent signatures
  --dry-run         verify and print the plan, write nothing
EOF
}
die() { echo "error: $*" >&2; exit 1; }
need_value() { [[ $# -ge 2 && -n $2 ]] || die "$1 requires a value"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out)            need_value "$@"; OUT=$2; shift 2 ;;
        --shim)           need_value "$@"; SHIM=$2; shift 2 ;;
        --mm)             need_value "$@"; MM=$2; shift 2 ;;
        --grub)           need_value "$@"; GRUB=$2; shift 2 ;;
        --uki)            need_value "$@"; UKI=$2; shift 2 ;;
        --cert)           need_value "$@"; CERT=$2; shift 2 ;;
        --cer)            need_value "$@"; CER=$2; shift 2 ;;
        --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
        --dry-run)        DRY_RUN=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *) die "unknown argument (see --help)" ;;
    esac
done

[[ -n $OUT && -n $SHIM && -n $MM && -n $GRUB && -n $UKI && -n $CERT ]] \
    || { usage >&2; die "missing required arguments"; }
for f in "$SHIM" "$MM" "$GRUB" "$UKI" "$CERT"; do
    [[ -f $f ]] || die "input not found: $f"
    [[ -s $f ]] || die "input is empty: $f"
done
OUT=${OUT%/}
[[ -n $OUT ]] || die "--out must not be the filesystem root"
[[ ! -L $OUT ]] || die "--out is a symlink: $OUT (refusing to assemble through it)"
if [[ -e $OUT && ! -d $OUT ]]; then
    die "--out exists and is not a directory: $OUT"
fi
[[ -z $CER || -f $CER ]] || die "input not found: $CER"
command -v sbverify >/dev/null 2>&1 || die "sbverify not installed (package: sbsigntool)"
command -v openssl >/dev/null 2>&1 || die "openssl not installed"
if [[ -d $OUT ]] && [[ -n $(ls -A "$OUT" 2>/dev/null) ]]; then
    die "output directory exists and is not empty: $OUT"
fi

# The .cer shipped on the ESP is what the user enrolls; if it does not
# match the cert GRUB/UKI were verified against, enrollment succeeds and
# boot still fails (or worse, enrolls the wrong trust anchor). Fail closed.
CERT_FP=$(openssl x509 -in "$CERT" -fingerprint -sha256 -noout 2>/dev/null) \
    || die "--cert is not a readable PEM X.509 certificate: $CERT"
echo "Marock cert $CERT_FP"
if [[ -n $CER ]]; then
    CER_FP=$(openssl x509 -inform DER -in "$CER" -fingerprint -sha256 -noout 2>/dev/null) \
        || die "--cer is not a readable DER X.509 certificate: $CER"
    [[ ${CER_FP##*=} == "${CERT_FP##*=}" ]] \
        || die "--cer fingerprint does not match --cert; refusing to ship a stage-0 whose enrollment cert differs from its signing cert"
    echo "  ok      --cer matches --cert fingerprint"
fi
if openssl x509 -in "$CERT" -noout -checkend 0 >/dev/null 2>&1; then :; else
    die "signing certificate is expired; re-sign with a current cert"
fi
cert_start=$(openssl x509 -in "$CERT" -noout -startdate 2>/dev/null | cut -d= -f2-)
cert_start_epoch=$(date -d "$cert_start" +%s 2>/dev/null) \
    || die "cannot parse signing certificate start date"
if (( cert_start_epoch > $(date +%s) + 3600 )); then
    die "signing certificate is not yet valid (starts $cert_start); re-sign with a current cert"
fi

fail=0
check_signed() { # label file [cert]
    local label=$1 file=$2 cert=${3:-}
    if [[ -n $cert ]]; then
        if sbverify --cert "$cert" "$file" >/dev/null 2>&1; then
            echo "  ok      $label verifies against $cert"
        else
            echo "  FAILED  $label does NOT verify against $cert" >&2
            fail=1
        fi
    else
        if sbverify --list "$file" 2>/dev/null | grep -q '^signature '; then
            echo "  ok      $label carries a PE signature (signer not checked here)"
        else
            echo "  FAILED  $label has no PE signature" >&2
            fail=1
        fi
    fi
}

echo "Verifying stage-0 inputs:"
check_signed "shim" "$SHIM"
check_signed "mmx64 (MokManager)" "$MM"
# Report signers for the record. NOTE: shim (Microsoft-signed) and
# MokManager (vendor-signed) normally have DIFFERENT signers; what
# matters is that mmx64.efi comes from the same vendor package as shim,
# because shim only launches binaries signed by its embedded vendor
# cert, MOK, or db. That pairing cannot be proven from signatures alone.
for pair in "shim:$SHIM" "mmx64:$MM"; do
    signer=$(sbverify --list "${pair#*:}" 2>/dev/null | sed -n 's/.*subject: //p' | head -n1)
    [[ -n $signer ]] && echo "  signer  ${pair%%:*}: $signer"
done
echo "  note    shim+mmx64.efi must come from the same vendor package"
check_signed "grub" "$GRUB" "$CERT"
check_signed "uki" "$UKI" "$CERT"

if [[ $fail -eq 0 ]]; then
    # A correctly signed UKI can still be the wrong UKI (no Secure
    # contract, zero/duplicate system_uuid, secret or debug override in
    # .cmdline): sbverify cannot see that. Gate on verify-uki too; a
    # contract failure is a hard refusal, not covered by --allow-unsigned
    # (which only excuses signature failure on test trees).
    script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
    if ! "$script_dir/verify-uki.sh" --uki "$UKI" --cert "$CERT" \
            --require-signature; then
        die "UKI verifies against the cert but fails the Secure cmdline/section contract (see verify-uki output above); refusing to assemble stage-0"
    fi
    echo "  ok      uki Secure cmdline contract (verify-uki)"
fi

if [[ $fail -eq 1 ]]; then
    if [[ $ALLOW_UNSIGNED -eq 1 ]]; then
        echo "WARNING: --allow-unsigned given; proceeding with UNVERIFIED" >&2
        echo "WARNING: binaries. This tree has NO Secure Boot protection" >&2
        echo "WARNING: and must never be described as signed stage-0." >&2
    else
        die "signature verification failed; refusing to assemble stage-0 (see --allow-unsigned for test images only)"
    fi
fi

if [[ $DRY_RUN -eq 1 ]]; then
    echo "DRY-RUN: would create $OUT/{EFI/BOOT/BOOTX64.EFI,EFI/marock/{shimx64.efi,mmx64.efi,grubx64.efi,marock-secure.efi,marock-mok.cer},stage0-sha256.txt}"
    exit 0
fi

# Assemble in a staging sibling and rename into place only when complete:
# a half-copied stage-0 tree must never be mistaken for a finished one
# (rollback = the staging dir is removed, $OUT is never created).
OUT_PARENT=$(dirname -- "$OUT")
mkdir -p "$OUT_PARENT"
STAGE_TMP=$(mktemp -d "$OUT_PARENT/.stage0-tmp.XXXXXX")
trap 'rm -rf "$STAGE_TMP"' EXIT
mkdir -p "$STAGE_TMP/EFI/BOOT" "$STAGE_TMP/EFI/marock"
install -m 0644 "$SHIM" "$STAGE_TMP/EFI/BOOT/BOOTX64.EFI"
install -m 0644 "$SHIM" "$STAGE_TMP/EFI/marock/shimx64.efi"
install -m 0644 "$MM"   "$STAGE_TMP/EFI/marock/mmx64.efi"
install -m 0644 "$GRUB" "$STAGE_TMP/EFI/marock/grubx64.efi"
install -m 0644 "$UKI"  "$STAGE_TMP/EFI/marock/marock-secure.efi"
if [[ -n $CER ]]; then
    install -m 0644 "$CER" "$STAGE_TMP/EFI/marock/marock-mok.cer"
else
    openssl x509 -in "$CERT" -outform DER -out "$STAGE_TMP/EFI/marock/marock-mok.cer"
    chmod 0644 "$STAGE_TMP/EFI/marock/marock-mok.cer"
fi
# Public fingerprint card next to the hashes. NOT a trust anchor (it sits
# on the same medium); it exists so support can ask "what fingerprint
# does your stick claim?" and compare with the out-of-band value.
{
    echo "Marock Linux Secure Boot certificate (claimed by this medium;"
    echo "verify against the out-of-band published fingerprint)"
    echo "$CERT_FP"
    openssl x509 -in "$CERT" -noout -subject -dates
} > "$STAGE_TMP/marock-mok-fingerprint.txt"
if [[ $fail -eq 1 ]]; then
    cat > "$STAGE_TMP/UNSIGNED-WARNING.txt" <<'EOF'
WARNING: this stage-0 tree was assembled with --allow-unsigned.
One or more binaries failed signature verification. It provides NO
Secure Boot protection and must not be shipped as signed stage-0.
EOF
fi
# Hash every shipped file except the hash list itself, including the
# fingerprint card and any UNSIGNED-WARNING: removing the warning must
# be as detectable as swapping a binary.
( cd "$STAGE_TMP" && find . -type f ! -name stage0-sha256.txt -print0 \
    | sort -z | xargs -0 sha256sum | sed 's|  \./|  |' ) \
    > "$STAGE_TMP/stage0-sha256.txt"
# $OUT was verified absent-or-empty above; remove the empty shell, rename.
rmdir "$OUT" 2>/dev/null || true
mv "$STAGE_TMP" "$OUT"
trap - EXIT

echo "Stage-0 tree: $OUT"
cat "$OUT/stage0-sha256.txt"
echo "Reminder: boots under Secure Boot only after the Marock certificate"
echo "is enrolled (MOK/db) on the target machine — see enroll-mok.sh."
