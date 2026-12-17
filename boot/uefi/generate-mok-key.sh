#!/usr/bin/env bash
# generate-mok-key.sh — create the Marock Secure Boot signing key/cert.
#
# Run ONLY on an offline release machine. The private key must never enter
# the repo, the ISO, or the ESP. Outputs:
#   <prefix>.key  PEM private key (mode 0600)
#   <prefix>.pem  PEM certificate (for sbsign/sbverify)
#   <prefix>.cer  DER certificate (for mokutil --import)
# Enrollment procedure: docs/boot-security.md §4.2.
set -euo pipefail
umask 077

PREFIX="" CN="Marock Linux Secure Boot" DAYS=3650 DRY_RUN=0
usage() {
    echo "Usage: generate-mok-key.sh --out-prefix PATH [--cn NAME] [--days N] [--dry-run]"
}
die() { echo "error: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-prefix) PREFIX=$2; shift 2 ;;
        --cn)         CN=$2; shift 2 ;;
        --days)       DAYS=$2; shift 2 ;;
        --dry-run)    DRY_RUN=1; shift ;;
        -h|--help)    usage; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ -n $PREFIX ]] || { usage >&2; die "--out-prefix is required"; }
command -v openssl >/dev/null 2>&1 || die "openssl not installed"

for ext in key pem cer; do
    [[ ! -e "${PREFIX}.${ext}" ]] || die "refusing to overwrite ${PREFIX}.${ext}"
done

run() {
    if [[ $DRY_RUN -eq 1 ]]; then
        printf 'DRY-RUN:'; printf ' %q' "$@"; printf '\n'
    else
        "$@"
    fi
}

run openssl req -new -x509 -newkey rsa:3072 -sha256 -nodes \
    -keyout "${PREFIX}.key" -out "${PREFIX}.pem" \
    -days "$DAYS" -subj "/CN=${CN}/" \
    -addext "extendedKeyUsage=codeSigning" \
    -addext "basicConstraints=critical,CA:FALSE"
run openssl x509 -in "${PREFIX}.pem" -outform DER -out "${PREFIX}.cer"
run chmod 600 "${PREFIX}.key"

if [[ $DRY_RUN -eq 0 ]]; then
    echo "Created: ${PREFIX}.key (0600, keep offline) ${PREFIX}.pem ${PREFIX}.cer"
    echo "Certificate fingerprint (publish out-of-band for enrollment checks):"
    openssl x509 -in "${PREFIX}.pem" -fingerprint -sha256 -noout
fi
