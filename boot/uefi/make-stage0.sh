#!/usr/bin/env bash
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

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out)            OUT=$2; shift 2 ;;
        --shim)           SHIM=$2; shift 2 ;;
        --mm)             MM=$2; shift 2 ;;
        --grub)           GRUB=$2; shift 2 ;;
        --uki)            UKI=$2; shift 2 ;;
        --cert)           CERT=$2; shift 2 ;;
        --cer)            CER=$2; shift 2 ;;
        --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
        --dry-run)        DRY_RUN=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
done

[[ -n $OUT && -n $SHIM && -n $MM && -n $GRUB && -n $UKI && -n $CERT ]] \
    || { usage >&2; die "missing required arguments"; }
for f in "$SHIM" "$MM" "$GRUB" "$UKI" "$CERT"; do
    [[ -f $f ]] || die "input not found: $f"
done
[[ -z $CER || -f $CER ]] || die "input not found: $CER"
command -v sbverify >/dev/null 2>&1 || die "sbverify not installed (package: sbsigntool)"
command -v openssl >/dev/null 2>&1 || die "openssl not installed"
if [[ -d $OUT ]] && [[ -n $(ls -A "$OUT" 2>/dev/null) ]]; then
    die "output directory exists and is not empty: $OUT"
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
check_signed "grub" "$GRUB" "$CERT"
check_signed "uki" "$UKI" "$CERT"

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

mkdir -p "$OUT/EFI/BOOT" "$OUT/EFI/marock"
install -m 0644 "$SHIM" "$OUT/EFI/BOOT/BOOTX64.EFI"
install -m 0644 "$SHIM" "$OUT/EFI/marock/shimx64.efi"
install -m 0644 "$MM"   "$OUT/EFI/marock/mmx64.efi"
install -m 0644 "$GRUB" "$OUT/EFI/marock/grubx64.efi"
install -m 0644 "$UKI"  "$OUT/EFI/marock/marock-secure.efi"
if [[ -n $CER ]]; then
    install -m 0644 "$CER" "$OUT/EFI/marock/marock-mok.cer"
else
    openssl x509 -in "$CERT" -outform DER -out "$OUT/EFI/marock/marock-mok.cer"
    chmod 0644 "$OUT/EFI/marock/marock-mok.cer"
fi
if [[ $fail -eq 1 ]]; then
    cat > "$OUT/UNSIGNED-WARNING.txt" <<'EOF'
WARNING: this stage-0 tree was assembled with --allow-unsigned.
One or more binaries failed signature verification. It provides NO
Secure Boot protection and must not be shipped as signed stage-0.
EOF
fi
( cd "$OUT" && find EFI -type f -print0 | sort -z | xargs -0 sha256sum ) \
    > "$OUT/stage0-sha256.txt"

echo "Stage-0 tree: $OUT"
cat "$OUT/stage0-sha256.txt"
echo "Reminder: boots under Secure Boot only after the Marock certificate"
echo "is enrolled (MOK/db) on the target machine — see enroll-mok.sh."
