#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# verify-uki.sh — inspect a Marock UKI: required sections, SHA-256, and
# Secure Boot signature (only if sbverify + a certificate are available).
# Absence of sbverify is reported as UNVERIFIED, never as success.
set -euo pipefail

UKI="" CERT="" EXPECTED_FP="" REQUIRE_SIG=0
usage() {
    cat <<'EOF'
Usage: verify-uki.sh --uki FILE [--cert PEM]
                     [--expected-fingerprint HEX] [--require-signature]
  --expected-fingerprint  out-of-band SHA-256 fingerprint the --cert
                          must match (colons/spaces/case ignored)
  --require-signature     fail unless the signature verifies against
                          --cert (release gates; default only reports)
EOF
}
die() { echo "error: $*" >&2; exit 1; }
need_value() { [[ $# -ge 2 && -n $2 ]] || die "$1 requires a value"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --uki)  need_value "$@"; UKI=$2; shift 2 ;;
        --cert) need_value "$@"; CERT=$2; shift 2 ;;
        --expected-fingerprint) need_value "$@"; EXPECTED_FP=$2; shift 2 ;;
        --require-signature) REQUIRE_SIG=1; shift ;;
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

# The embedded .cmdline is world-readable on the ESP: scan it for secrets
# even in a UKI someone else built.
if command -v objcopy >/dev/null 2>&1; then
    tmp_cmdline=$(mktemp)
    tmp_copy=$(mktemp)
    trap 'rm -f "$tmp_cmdline" "$tmp_copy"' EXIT
    cp "$UKI" "$tmp_copy"
    if objcopy --dump-section .cmdline="$tmp_cmdline" "$tmp_copy" 2>/dev/null; then
        if grep -Eiq '(passphrase|password|passwd|secret|token|private[_-]?key|cryptkey|keyfile)=' "$tmp_cmdline"; then
            echo "  .cmdline appears to contain a SECRET - do not ship this UKI"
            fail=1
        else
            echo "  .cmdline: no secret-looking parameters"
        fi
    fi
fi

if [[ -n $CERT ]]; then
    [[ -f $CERT ]] || die "cert not found: $CERT"
    if command -v openssl >/dev/null 2>&1; then
        cert_fp=$(openssl x509 -in "$CERT" -fingerprint -sha256 -noout 2>/dev/null) \
            || die "cert is not a readable PEM X.509 certificate: $CERT"
        echo "Cert $cert_fp"
        if [[ -n $EXPECTED_FP ]]; then
            actual=$(printf '%s' "${cert_fp##*=}" | tr -d ':[:space:]' | tr 'a-f' 'A-F')
            expected=$(printf '%s' "$EXPECTED_FP" | tr -d ':[:space:]-' | tr 'a-f' 'A-F')
            if [[ $actual == "$expected" ]]; then
                echo "Cert fingerprint matches the out-of-band value. OK."
            else
                echo "Cert FINGERPRINT MISMATCH vs out-of-band value - do not trust signatures checked against it."
                fail=1
            fi
        fi
    elif [[ -n $EXPECTED_FP ]]; then
        echo "Signature: UNVERIFIED (openssl absent, cannot check fingerprint)"
        fail=1
    fi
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
    if [[ $REQUIRE_SIG -eq 1 ]]; then
        echo "Signature: REQUIRED but no --cert given - failing (release gate)"
        fail=1
    fi
fi

exit $fail
