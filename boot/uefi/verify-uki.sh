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
        *) die "unknown argument (see --help)" ;;
    esac
done
[[ -n $UKI ]] || { usage >&2; die "--uki is required"; }
# A fingerprint with no cert to pin would otherwise be silently ignored
# and the run could still exit 0.
[[ -z $EXPECTED_FP || -n $CERT ]] \
    || die "--expected-fingerprint requires --cert (nothing to pin it against)"
[[ -f $UKI ]] || die "UKI not found: $UKI"
command -v objdump >/dev/null 2>&1 || die "objdump not installed"

echo "UKI: $UKI"
sha256sum "$UKI"

fail=0
sections=$(objdump -h "$UKI" 2>/dev/null || true)
for s in .osrel .cmdline .linux .initrd; do
    # Presence is not enough: an empty .linux/.initrd section is a UKI
    # that cannot boot. objdump -h columns: Idx Name Size VMA ...
    size_hex=$(awk -v s="$s" '$2 == s { print $3; exit }' <<<"$sections")
    if [[ -z $size_hex ]]; then
        echo "  section MISSING: $s"; fail=1
    elif [[ $size_hex =~ ^0+$ ]]; then
        echo "  section EMPTY: $s"; fail=1
    else
        echo "  section present: $s (0x$size_hex bytes)"
    fi
done

# The embedded .cmdline is world-readable on the ESP: scan it for secrets
# even in a UKI someone else built, and check the Secure initramfs
# contract (marock-secure-unlock dies without it). If the section cannot
# be dumped, that is a failure, not a skipped check.
if ! command -v objcopy >/dev/null 2>&1; then
    echo "  .cmdline: UNVERIFIED (objcopy absent, cannot scan)"; fail=1
else
    tmp_cmdline=$(mktemp)
    tmp_copy=$(mktemp)
    trap 'rm -f "$tmp_cmdline" "$tmp_copy"' EXIT
    cp "$UKI" "$tmp_copy"
    if ! objcopy --dump-section .cmdline="$tmp_cmdline" "$tmp_copy" 2>/dev/null \
            || [[ ! -s $tmp_cmdline ]]; then
        echo "  .cmdline: cannot dump section (missing or empty)"; fail=1
    else
        if grep -Eiq '(passphrase|password|passwd|secret|token|private[_-]?key|cryptkey|keyfile|luks[^ ]*key|marock\.[^ ]*key)=' "$tmp_cmdline"; then
            echo "  .cmdline appears to contain a SECRET - do not ship this UKI"
            fail=1
        else
            echo "  .cmdline: no secret-looking parameters"
        fi
        cmdline_text=$(tr '\0' ' ' <"$tmp_cmdline")
        # Exactly one of each contract parameter NAME: counting only the
        # good value let "marock.mode=secure marock.mode=normal" (or a
        # second system_uuid) pass, which the initramfs rejects and a
        # last-wins parser would read as the attacker's value.
        for param in marock.mode marock.system_uuid marock.require_verity marock.require_manifest; do
            n=$(grep -oE "(^|[[:space:]])${param//./\\.}=" <<<"$cmdline_text" | wc -l || true)
            if [[ ${n//[[:space:]]/} -ne 1 ]]; then
                echo "  .cmdline contract DUPLICATE/MISSING parameter: $param (found ${n//[[:space:]]/})"
                fail=1
            fi
        done
        for param in marock.mode=secure marock.require_verity=1 marock.require_manifest=1; do
            n=$(grep -oE "(^|[[:space:]])${param//./\\.}([[:space:]]|$)" <<<"$cmdline_text" | wc -l || true)
            if [[ ${n//[[:space:]]/} -eq 1 ]]; then
                echo "  .cmdline contract: $param"
            else
                echo "  .cmdline contract MISSING/DUPLICATE: $param (found ${n//[[:space:]]/})"
                fail=1
            fi
        done
        system_uuid=$(sed -n 's/.*marock\.system_uuid=\([^[:space:]]*\).*/\1/p' <<<"$cmdline_text")
        if [[ $system_uuid =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ \
                && $system_uuid != "00000000-0000-0000-0000-000000000000" ]]; then
            echo "  .cmdline contract: marock.system_uuid=$system_uuid"
        else
            echo "  .cmdline contract MISSING/INVALID: marock.system_uuid (Secure would fail closed)"
            fail=1
        fi
        if grep -qE '(^|[[:space:]])(break|rd\.break|rd\.shell|init|single|rescue|emergency)(=|[[:space:]]|$)|systemd\.(unit=(rescue|emergency)|debug_shell)' <<<"$cmdline_text"; then
            echo "  .cmdline contains a debug/rescue override - do not ship this UKI"
            fail=1
        fi
    fi
fi

if [[ -n $CERT ]]; then
    [[ -f $CERT ]] || die "cert not found: $CERT"
    if command -v openssl >/dev/null 2>&1; then
        cert_fp=$(openssl x509 -in "$CERT" -fingerprint -sha256 -noout 2>/dev/null) \
            || die "cert is not a readable PEM X.509 certificate: $CERT"
        echo "Cert $cert_fp"
        if ! openssl x509 -in "$CERT" -noout -checkend 0 >/dev/null 2>&1; then
            echo "Cert is EXPIRED - signatures against it must not be trusted"
            fail=1
        fi
        cert_start=$(openssl x509 -in "$CERT" -noout -startdate 2>/dev/null | cut -d= -f2-)
        cert_start_epoch=$(date -d "$cert_start" +%s 2>/dev/null || echo "")
        if [[ -z $cert_start_epoch ]]; then
            echo "Cert start date unparseable - validity UNVERIFIED"; fail=1
        elif (( cert_start_epoch > $(date +%s) + 3600 )); then
            echo "Cert is NOT YET VALID (starts $cert_start)"; fail=1
        fi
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
    else
        # sbverify alone does not check cert expiry/validity window or
        # the out-of-band fingerprint; without openssl those are
        # UNVERIFIED, never a pass.
        echo "Cert validity/fingerprint: UNVERIFIED (openssl absent)"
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
