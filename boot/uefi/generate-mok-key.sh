#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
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
need_value() { [[ $# -ge 2 && -n $2 ]] || die "$1 requires a value"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-prefix) need_value "$@"; PREFIX=$2; shift 2 ;;
        --cn)         need_value "$@"; CN=$2; shift 2 ;;
        --days)       need_value "$@"; DAYS=$2; shift 2 ;;
        --dry-run)    DRY_RUN=1; shift ;;
        -h|--help)    usage; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ -n $PREFIX ]] || { usage >&2; die "--out-prefix is required"; }
command -v openssl >/dev/null 2>&1 || die "openssl not installed"
if ! [[ $DAYS =~ ^[0-9]+$ ]] || (( DAYS < 365 || DAYS > 36500 )); then
    die "--days must be 365..36500 (a MOK is long-lived; short certs force re-enrollment everywhere)"
fi
case "$CN" in
    */*|"") die "--cn must be non-empty and contain no '/'" ;;
esac
PREFIX_DIR=$(dirname -- "$PREFIX")
[[ -d $PREFIX_DIR ]] || die "output directory does not exist: $PREFIX_DIR"
# The private key must never land in a git work tree (one `git add -A`
# from publication) or a world-writable directory.
if git -C "$PREFIX_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    die "refusing to write a signing key inside a git work tree: $PREFIX_DIR (use an offline directory outside any repo)"
fi
if find "$PREFIX_DIR" -maxdepth 0 -perm -0002 | grep -q .; then
    die "output directory is world-writable: $PREFIX_DIR"
fi

for ext in key pem cer fingerprint.txt; do
    [[ ! -e "${PREFIX}.${ext}" ]] || die "refusing to overwrite ${PREFIX}.${ext}"
done
# Rollback: a half-generated key set is worse than none (a .cer whose .key
# was never written invites enrolling a cert nobody can sign with).
cleanup_partial() {
    if [[ $DRY_RUN -eq 0 ]]; then
        rm -f "${PREFIX}.key" "${PREFIX}.pem" "${PREFIX}.cer" "${PREFIX}.fingerprint.txt"
    fi
}
trap 'cleanup_partial' ERR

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
    # Prove the three files are one key set before anyone enrolls anything.
    key_mod=$(openssl rsa -in "${PREFIX}.key" -noout -modulus 2>/dev/null) \
        || die "generated key is unreadable; partial files removed"
    cert_mod=$(openssl x509 -in "${PREFIX}.pem" -noout -modulus 2>/dev/null) \
        || die "generated cert is unreadable; partial files removed"
    [[ $key_mod == "$cert_mod" ]] || die "key/cert modulus mismatch; partial files removed"
    pem_fp=$(openssl x509 -in "${PREFIX}.pem" -fingerprint -sha256 -noout)
    cer_fp=$(openssl x509 -inform DER -in "${PREFIX}.cer" -fingerprint -sha256 -noout)
    [[ $pem_fp == "$cer_fp" ]] || die ".pem/.cer fingerprint mismatch; partial files removed"
    trap - ERR
    # Public fingerprint card: this (not the .cer) is what gets published
    # out-of-band and passed to enroll-mok.sh --expected-fingerprint.
    {
        echo "Marock Linux Secure Boot certificate"
        echo "Subject: CN=${CN}"
        echo "$pem_fp"
        openssl x509 -in "${PREFIX}.pem" -noout -dates
        echo "Verify before enrolling: enroll-mok.sh --cer marock-mok.cer --expected-fingerprint <value above>"
    } > "${PREFIX}.fingerprint.txt"
    chmod 644 "${PREFIX}.pem" "${PREFIX}.cer" "${PREFIX}.fingerprint.txt"
    echo "Created: ${PREFIX}.key (0600, keep OFFLINE, never in repo/CI/USB image)"
    echo "         ${PREFIX}.pem ${PREFIX}.cer ${PREFIX}.fingerprint.txt (public)"
    echo "Certificate fingerprint (publish out-of-band for enrollment checks):"
    echo "$pem_fp"
    echo "Back up the .key offline in two places. Losing it = re-enroll a"
    echo "new cert on every machine. Leaking it = anyone can sign boot code"
    echo "your machines trust; rollback is enroll-mok.sh --delete + new key."
fi
