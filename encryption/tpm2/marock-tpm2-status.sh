#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — TPM2 sealing status (read-only).
#
# Exit codes: 0 = TPM present and TPM2 token enrolled on target
#             2 = TPM present, no TPM2 token enrolled
#             3 = no TPM device (sealing unavailable; fail-closed signal)
#             1 = usage/target error
# Test hooks: MAROCK_TPM2_DEV, MAROCK_TPM2_CRYPTSETUP.
set -euo pipefail

CRYPTSETUP="${MAROCK_TPM2_CRYPTSETUP:-cryptsetup}"
target=""
allow_file=0

usage() {
    cat <<'EOF'
Usage: marock-tpm2-status.sh --target <device> [--allow-file]
EOF
}
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)     target="${2:?--target needs a value}"; shift 2 ;;
        --allow-file) allow_file=1; shift ;;
        -h|--help)    usage; exit 0 ;;
        *)            usage >&2; die "unknown argument: $1" ;;
    esac
done
[[ -n "$target" ]] || { usage >&2; die "--target is required"; }
command -v "$CRYPTSETUP" >/dev/null || die "cryptsetup not found: $CRYPTSETUP"
[[ -e "$target" ]] || die "target does not exist: $target"
if [[ ! -b "$target" && ! ( -f "$target" && "$allow_file" -eq 1 ) ]]; then
    die "target is not a block device (use --allow-file for a regular file): $target"
fi
"$CRYPTSETUP" isLuks --type luks2 "$target" || die "target is not LUKS2: $target"
dump=$("$CRYPTSETUP" luksDump "$target")
label=$(printf '%s\n' "$dump" | awk -F':[[:space:]]*' '/^Label:/ {print $2; exit}')
slot_count=$(printf '%s\n' "$dump" | grep -cE '^[[:space:]]+[0-9]+: luks2' || true)

tpm_dev=""
if [[ -n "${MAROCK_TPM2_DEV:-}" ]]; then
    tpm_dev="$MAROCK_TPM2_DEV"
elif [[ -e /dev/tpmrm0 ]]; then
    tpm_dev="/dev/tpmrm0"
elif [[ -e /dev/tpm0 ]]; then
    tpm_dev="/dev/tpm0"
fi

printf 'target=%s\n' "$target"
printf 'label=%s\n' "${label:-<none>}"
printf 'keyslots=%s\n' "$slot_count"
if [[ -z "$tpm_dev" || ! -e "$tpm_dev" ]]; then
    printf 'tpm=absent\n'
    printf 'tpm2_token=%s\n' "$(printf '%s\n' "$dump" | grep -qi 'systemd-tpm2' && echo present || echo absent)"
    printf 'state=unavailable-no-tpm\n'
    exit 3
fi
printf 'tpm=%s\n' "$tpm_dev"
if printf '%s\n' "$dump" | grep -qi 'systemd-tpm2'; then
    printf 'tpm2_token=present\n'
    printf 'state=enrolled\n'
    exit 0
fi
printf 'tpm2_token=absent\n'
printf 'state=not-enrolled\n'
exit 2
