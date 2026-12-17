#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Download the official Tails ISO and verify it two independent ways:
#   1. SHA-256 + size against the official IDF on tails.net (HTTPS), and
#      against the pins in build/config.env (live IDF must match the pins).
#   2. OpenPGP detached signature (.iso.sig) against the Tails signing key,
#      whose primary fingerprint must match the pin in build/config.env.
# The verified ISO lands in .cache/ (gitignored). Idempotent: an existing
# ISO that still verifies is not re-downloaded.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: fetch-verify.sh [--dry-run] [--force] [--skip-pgp]

  --dry-run   print what would happen, download nothing
  --force     re-download even if a verified ISO is already cached
  --skip-pgp  skip the OpenPGP check (SHA-256/IDF check still enforced);
              the skip is recorded in the verification manifest
EOF
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

FORCE=0
SKIP_PGP=0
VERIFY_ONLY=0
parse_common_flags "$@"
for arg in "${REMAINING_ARGS[@]}"; do
    case "${arg}" in
        --force) FORCE=1 ;;
        --skip-pgp) SKIP_PGP=1 ;;
        --verify-only) VERIFY_ONLY=1 ;;
        *) die "unknown argument: ${arg} (see --help)" ;;
    esac
done

require_cmd curl jq sha256sum gpg awk

ISO_PATH="${MAROCK_CACHE_DIR}/${TAILS_ISO_FILENAME}"
IDF_PATH="${MAROCK_CACHE_DIR}/tails-${TAILS_VERSION}-idf.json"
SIG_PATH="${ISO_PATH}.sig"
KEY_PATH="${MAROCK_CACHE_DIR}/tails-signing.key"
MANIFEST_PATH="${MAROCK_CACHE_DIR}/tails-${TAILS_VERSION}-verification.json"

if [ "${DRY_RUN}" = "1" ] && [ "${VERIFY_ONLY}" = "1" ]; then
    log "would verify cached ISO offline: ${ISO_PATH}"
    log "would check SHA-256 == ${TAILS_ISO_SHA256} and OpenPGP vs key ${TAILS_SIGNING_KEY_FPR}"
    exit 0
fi
if [ "${DRY_RUN}" = "1" ]; then
    log "would fetch IDF: ${TAILS_IDF_URL}"
    log "would assert IDF version=${TAILS_VERSION} sha256=${TAILS_ISO_SHA256} size=${TAILS_ISO_SIZE}"
    log "would download ISO to ${ISO_PATH} (resume via .part) unless already verified"
    log "would verify SHA-256 and OpenPGP signature (key fpr ${TAILS_SIGNING_KEY_FPR})"
    log "would write ${MANIFEST_PATH}"
    exit 0
fi

mkdir -p "${MAROCK_CACHE_DIR}"

# --- Verify-only mode (CI contract: build/verify-tails.sh) ------------------
# No network: ISO + .sig + signing key must already be in the cache dir.
# Checks SHA-256/size against pins and OpenPGP against pinned fingerprint.
if [ "${VERIFY_ONLY}" = "1" ]; then
    [ -f "${ISO_PATH}" ] || die "verify-only: ISO not in cache: ${ISO_PATH}"
    [ "$(stat -c %s -- "${ISO_PATH}")" = "${TAILS_ISO_SIZE}" ] \
        || die "verify-only: size mismatch for ${ISO_PATH}"
    actual_sha="$(sha256_of "${ISO_PATH}")"
    [ "${actual_sha}" = "${TAILS_ISO_SHA256}" ] \
        || die "verify-only: SHA-256 ${actual_sha} != pin ${TAILS_ISO_SHA256}"
    log "verify-only: SHA-256 matches pin ${actual_sha}"
    [ -f "${SIG_PATH}" ] || die "verify-only: signature missing: ${SIG_PATH}"
    [ -f "${KEY_PATH}" ] || die "verify-only: signing key missing: ${KEY_PATH}"
    key_fpr="$(gpg --batch --show-keys --with-colons "${KEY_PATH}" \
        | awk -F: '$1 == "fpr" {print $10; exit}')"
    [ "${key_fpr}" = "${TAILS_SIGNING_KEY_FPR}" ] \
        || die "verify-only: key fingerprint mismatch"
    gnupg_home="${MAROCK_CACHE_DIR}/gnupg"
    mkdir -p "${gnupg_home}"; chmod 700 "${gnupg_home}"
    GNUPGHOME="${gnupg_home}" gpg --batch --quiet --import "${KEY_PATH}"
    GNUPGHOME="${gnupg_home}" gpg --batch --status-fd 1 \
        --verify "${SIG_PATH}" "${ISO_PATH}" >"${MAROCK_CACHE_DIR}/gpg-verify.log" 2>&1 \
        || die "verify-only: OpenPGP verification FAILED"
    grep -q '^\[GNUPG:\] VALIDSIG' "${MAROCK_CACHE_DIR}/gpg-verify.log" \
        || die "verify-only: no VALIDSIG in gpg status"
    log "verify-only: OpenPGP signature VALID (key ${TAILS_SIGNING_KEY_FPR})"
    exit 0
fi

# --- 1. Fetch and cross-check the IDF -------------------------------------
log "fetching IDF ${TAILS_IDF_URL}"
curl -fsSL --retry 3 --max-time 120 -o "${IDF_PATH}.tmp" "${TAILS_IDF_URL}"
mv -- "${IDF_PATH}.tmp" "${IDF_PATH}"

idf_version="$(jq -er '.installations[0].version' "${IDF_PATH}")"
idf_iso="$(jq -er '
    .installations[0]."installation-paths"[]
    | select(.type == "iso") | ."target-files"[0]
    | "\(.sha256) \(.size) \(.url)"' "${IDF_PATH}")"
read -r idf_sha256 idf_size idf_url <<<"${idf_iso}"

[ "${idf_version}" = "${TAILS_VERSION}" ] \
    || die "IDF version '${idf_version}' != pinned '${TAILS_VERSION}'; bump build/config.env deliberately"
[ "${idf_sha256}" = "${TAILS_ISO_SHA256}" ] \
    || die "IDF sha256 '${idf_sha256}' != pinned '${TAILS_ISO_SHA256}'; refusing (possible upstream re-release)"
[ "${idf_size}" = "${TAILS_ISO_SIZE}" ] \
    || die "IDF size '${idf_size}' != pinned '${TAILS_ISO_SIZE}'; refusing"
log "IDF matches pins: Tails ${idf_version} iso sha256=${idf_sha256} size=${idf_size}"

# --- 2. Download the ISO (resumable, atomic) ------------------------------
iso_ok() {
    [ -f "${ISO_PATH}" ] || return 1
    [ "$(stat -c %s -- "${ISO_PATH}")" = "${TAILS_ISO_SIZE}" ] || return 1
    [ "$(sha256_of "${ISO_PATH}")" = "${TAILS_ISO_SHA256}" ]
}

if [ "${FORCE}" = "0" ] && iso_ok; then
    log "cached ISO already verifies, skipping download: ${ISO_PATH}"
else
    log "downloading ${idf_url}"
    # -C - resumes a previous .part; the .part is only promoted after the
    # size and SHA-256 checks below pass.
    curl -fL --retry 3 -C - -o "${ISO_PATH}.part" "${idf_url}"
    part_size="$(stat -c %s -- "${ISO_PATH}.part")"
    [ "${part_size}" = "${TAILS_ISO_SIZE}" ] \
        || die "downloaded size ${part_size} != expected ${TAILS_ISO_SIZE} (kept .part for resume)"
    part_sha256="$(sha256_of "${ISO_PATH}.part")"
    [ "${part_sha256}" = "${TAILS_ISO_SHA256}" ] \
        || die "SHA-256 mismatch: got ${part_sha256}, expected ${TAILS_ISO_SHA256}; NOT promoting .part"
    mv -- "${ISO_PATH}.part" "${ISO_PATH}"
    log "SHA-256 verified: ${part_sha256}"
fi

# --- 3. OpenPGP detached signature ----------------------------------------
pgp_status="skipped"
if [ "${SKIP_PGP}" = "1" ]; then
    warn "OpenPGP verification skipped by --skip-pgp (recorded in manifest)"
else
    log "fetching signature and signing key"
    curl -fsSL --retry 3 --max-time 120 -o "${SIG_PATH}" "${idf_url}.sig"
    curl -fsSL --retry 3 --max-time 120 -o "${KEY_PATH}" "${TAILS_SIGNING_KEY_URL}"

    key_fpr="$(gpg --batch --show-keys --with-colons "${KEY_PATH}" \
        | awk -F: '$1 == "fpr" {print $10; exit}')"
    [ "${key_fpr}" = "${TAILS_SIGNING_KEY_FPR}" ] \
        || die "signing key fingerprint '${key_fpr}' != pinned '${TAILS_SIGNING_KEY_FPR}'; refusing"

    gnupg_home="${MAROCK_CACHE_DIR}/gnupg"
    mkdir -p "${gnupg_home}"
    chmod 700 "${gnupg_home}"
    GNUPGHOME="${gnupg_home}" gpg --batch --quiet --import "${KEY_PATH}"
    if GNUPGHOME="${gnupg_home}" gpg --batch --status-fd 1 \
            --verify "${SIG_PATH}" "${ISO_PATH}" >"${MAROCK_CACHE_DIR}/gpg-verify.log" 2>&1; then
        grep -q '^\[GNUPG:\] VALIDSIG' "${MAROCK_CACHE_DIR}/gpg-verify.log" \
            || die "gpg exited 0 but no VALIDSIG in status output; see .cache/gpg-verify.log"
        pgp_status="valid"
        log "OpenPGP signature VALID (key ${TAILS_SIGNING_KEY_FPR})"
    else
        cat "${MAROCK_CACHE_DIR}/gpg-verify.log" >&2
        die "OpenPGP signature verification FAILED"
    fi
fi

# --- 4. Verification manifest ---------------------------------------------
jq -n \
    --arg product "Tails" \
    --arg version "${TAILS_VERSION}" \
    --arg arch "${TAILS_ARCH}" \
    --arg iso_filename "${TAILS_ISO_FILENAME}" \
    --arg iso_sha256 "${TAILS_ISO_SHA256}" \
    --argjson iso_size "${TAILS_ISO_SIZE}" \
    --arg idf_url "${TAILS_IDF_URL}" \
    --arg iso_url "${idf_url}" \
    --arg pgp_status "${pgp_status}" \
    --arg pgp_key_fpr "${TAILS_SIGNING_KEY_FPR}" \
    '{product:$product, version:$version, arch:$arch,
      iso:{filename:$iso_filename, sha256:$iso_sha256, size:$iso_size, url:$iso_url},
      idf_url:$idf_url, sha256_matches_idf:true, sha256_matches_pin:true,
      openpgp:{status:$pgp_status, signing_key_fingerprint:$pgp_key_fpr}}' \
    >"${MANIFEST_PATH}"

printf '%s  %s\n' "${TAILS_ISO_SHA256}" "${TAILS_ISO_FILENAME}" \
    >"${ISO_PATH}.sha256"
log "verified ISO ready: ${ISO_PATH}"
log "manifest: ${MANIFEST_PATH}"
