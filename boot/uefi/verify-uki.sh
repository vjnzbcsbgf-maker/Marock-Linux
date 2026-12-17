#!/usr/bin/env bash
# verify-uki.sh — inspect a Marock UKI: required sections, SHA-256, and
# Secure Boot signature (only if sbverify + a certificate are available).
# Absence of sbverify is reported as UNVERIFIED, never as success.
set -euo pipefail

UKI="" CERT=""
usage() { echo "Usage: verify-uki.sh --uki FILE [--cert PEM]"; }
die() { echo "error: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --uki)  UKI=$2; shift 2 ;;
        --cert) CERT=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ -n $UKI ]] || { usage >&2; die "--uki is required"; }
[[ -f $UKI ]] || die "UKI not found: $UKI"
command -v objdump >/dev/null 2>&1 || die "objdump not installed"

echo "UKI: $UKI"
sha256sum "$UKI"

fail=0
sections=$(objdump -h "$UKI" 2>/dev/null || true)
for s in .osrel .cmdline .linux .initrd; do
    if grep -qw -- "$s" <<<"$sections"; then
        echo "  section present: $s"
    else
        echo "  section MISSING: $s"; fail=1
    fi
done

if [[ -n $CERT ]]; then
    [[ -f $CERT ]] || die "cert not found: $CERT"
    if command -v sbverify >/dev/null 2>&1; then
        if sbverify --cert "$CERT" "$UKI"; then
            echo "Signature: OK against $CERT"
        else
            echo "Signature: FAILED against $CERT"; fail=1
        fi
    else
        echo "Signature: UNVERIFIED (sbverify not installed) — do not claim Secure Boot readiness"
        fail=1
    fi
else
    echo "Signature: not checked (no --cert given)"
fi

exit $fail
