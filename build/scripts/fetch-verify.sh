#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Download the official Tails ISO and verify it two independent ways:
#   1. SHA-256 + size against the official IDF on tails.net (HTTPS), and
#      against the pins in build/config.env (live IDF must match the pins).
#   2. OpenPGP detached signature (.iso.sig) against the Tails signing key,
#      whose primary fingerprint must match the pin in build/config.env.
# The verified ISO lands in .cache/ (gitignored). Idempotent: an existing
# ISO that still verifies is not re-downloaded. CI restores that single
# ISO file from actions/cache; IDF/sig/key are always re-fetched and the
# ISO is always re-verified, cache hit or not.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: fetch-verify.sh [--dry-run] [--force] [--skip-pgp]

  --dry-run   print what would happen, download nothing
  --force     re-download even if a verified ISO is already cached
  --skip-pgp  skip the OpenPGP check (SHA-256/IDF check still enforced);
              the skip is recorded in the verification manifest.
              Dual gate (grietas G-19): also requires
              MAROCK_ALLOW_SKIP_PGP=1 in the environment, so a stray
              flag copied into CI/a release command cannot silently
              drop the signature check. Never for release builds.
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

# G-19 dual gate, checked before any network/download work.
if [ "${SKIP_PGP}" = "1" ] && [ "${MAROCK_ALLOW_SKIP_PGP:-0}" != "1" ]; then
    die "--skip-pgp requires MAROCK_ALLOW_SKIP_PGP=1 as well (dual gate, grietas G-19); refusing to skip OpenPGP"
fi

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
    log "would download ISO to ${ISO_PATH} (resume via .part, stall-abort + mirror retry) unless already verified"
    log "would verify SHA-256 and OpenPGP signature (key fpr ${TAILS_SIGNING_KEY_FPR})"
    log "would write ${MANIFEST_PATH}"
    exit 0
fi

mkdir -p "${MAROCK_CACHE_DIR}"

# HTTPS only, including redirects: a mirror must never downgrade us.
CURL_HTTPS=(--proto '=https' --proto-redir '=https'
            --connect-timeout 15 --retry-connrefused --retry-all-errors)

# download_small URL DEST — atomic (tmp + mv): an interrupted or failed
# fetch never destroys a previously good copy.
download_small() {
    local url="$1" dest="$2" tmp
    # mktemp (not predictable $$): a planted symlink at a guessed tmp
    # path must not redirect the write. Cap size: IDF/sig/key are all
    # well under 16 MiB; an unbounded "small" download is a disk-fill.
    tmp="$(mktemp "${dest}.tmp.XXXXXX")"
    # --retry-max-time caps total retry wait: a hostile/broken server
    # answering 503 + Retry-After: 3600 must not sleep an hour.
    # No --retry-delay: it would disable curl's exponential backoff.
    if ! curl -fsSL "${CURL_HTTPS[@]}" --retry 4 --retry-max-time 90 \
            --max-time 60 --max-filesize 16777216 -o "${tmp}" "${url}"; then
        rm -f -- "${tmp}"
        die "download failed: ${url}"
    fi
    [ -s "${tmp}" ] || { rm -f -- "${tmp}"; die "downloaded empty file: ${url}"; }
    mv -- "${tmp}" "${dest}"
}

# verify_pgp SIG ISO KEY — fresh isolated GNUPGHOME every time (a stale
# or poisoned persistent keyring must never produce a false VALID), and
# the VALIDSIG primary-key fingerprint (last field; the signing subkey
# fingerprint differs) must equal the pin.
verify_pgp() {
    local sig="$1" iso="$2" key="$3"
    local key_fpr gnupg_home status_log valid_primary
    key_fpr="$(gpg --batch --show-keys --with-colons "${key}" \
        | awk -F: '$1 == "fpr" {print $10; exit}')"
    [ "${key_fpr}" = "${TAILS_SIGNING_KEY_FPR}" ] \
        || die "signing key fingerprint '${key_fpr}' != pinned '${TAILS_SIGNING_KEY_FPR}'; refusing"
    gnupg_home="$(mktemp -d "${MAROCK_CACHE_DIR}/.gnupg.XXXXXX")"
    chmod 700 "${gnupg_home}"
    status_log="$(mktemp "${MAROCK_CACHE_DIR}/.gpg-verify.XXXXXX.log")"
    GNUPGHOME="${gnupg_home}" gpg --batch --quiet --import "${key}" \
        || { rm -rf -- "${gnupg_home}"; rm -f -- "${status_log}";
             die "gpg import of signing key failed"; }
    if ! GNUPGHOME="${gnupg_home}" gpg --batch --status-fd 1 \
            --verify "${sig}" "${iso}" >"${status_log}" 2>&1; then
        cat "${status_log}" >&2
        rm -rf -- "${gnupg_home}"
        die "OpenPGP signature verification FAILED"
    fi
    rm -rf -- "${gnupg_home}"
    valid_primary="$(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" {print $NF; exit}' \
        "${status_log}")"
    if [ -z "${valid_primary}" ]; then
        cat "${status_log}" >&2; rm -f -- "${status_log}"
        die "gpg exited 0 but no VALIDSIG in status output"
    fi
    if [ "${valid_primary}" != "${TAILS_SIGNING_KEY_FPR}" ]; then
        cat "${status_log}" >&2; rm -f -- "${status_log}"
        die "VALIDSIG primary key '${valid_primary}' != pinned '${TAILS_SIGNING_KEY_FPR}'; refusing"
    fi
    rm -f -- "${status_log}"
    log "OpenPGP signature VALID (primary key ${TAILS_SIGNING_KEY_FPR})"
}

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
    verify_pgp "${SIG_PATH}" "${ISO_PATH}" "${KEY_PATH}"
    exit 0
fi

# --- 1. Fetch and cross-check the IDF -------------------------------------
log "fetching IDF ${TAILS_IDF_URL}"
download_small "${TAILS_IDF_URL}" "${IDF_PATH}"

idf_version="$(jq -er '.installations[0].version' "${IDF_PATH}")"
idf_iso="$(jq -er '
    .installations[0]."installation-paths"[]
    | select(.type == "iso") | ."target-files"[0]
    | "\(.sha256) \(.size) \(.url)"' "${IDF_PATH}")"
read -r idf_sha256 idf_size idf_url <<<"${idf_iso}"
case "${idf_url}" in
    https://*) ;;
    *) die "IDF ISO URL is not HTTPS: ${idf_url}; refusing" ;;
esac

[ "${idf_version}" = "${TAILS_VERSION}" ] \
    || die "IDF version '${idf_version}' != pinned '${TAILS_VERSION}'; bump build/config.env deliberately"
[ "${idf_sha256}" = "${TAILS_ISO_SHA256}" ] \
    || die "IDF sha256 '${idf_sha256}' != pinned '${TAILS_ISO_SHA256}'; refusing (possible upstream re-release)"
[ "${idf_size}" = "${TAILS_ISO_SIZE}" ] \
    || die "IDF size '${idf_size}' != pinned '${TAILS_ISO_SIZE}'; refusing"
log "IDF matches pins: Tails ${idf_version} iso sha256=${idf_sha256} size=${idf_size}"

# --- 2. Download the ISO (resumable, stall-aborting, atomic) --------------
iso_ok() {
    [ -f "${ISO_PATH}" ] || return 1
    [ "$(stat -c %s -- "${ISO_PATH}")" = "${TAILS_ISO_SIZE}" ] || return 1
    [ "$(sha256_of "${ISO_PATH}")" = "${TAILS_ISO_SHA256}" ]
}

if [ "${FORCE}" = "0" ] && iso_ok; then
    log "cached ISO already verifies, skipping download: ${ISO_PATH}"
else
    part="${ISO_PATH}.part"
    attempt=1
    max_attempts=5
    while :; do
        # curl -o follows symlinks: a planted .part symlink would make
        # the download overwrite its target. Refuse, never follow.
        [ ! -L "${part}" ] \
            || die "refusing symlinked .part download file: ${part}"
        # A complete-but-corrupt or oversized .part can never heal by
        # resuming; drop it and start fresh instead of looping forever.
        if [ -f "${part}" ]; then
            part_size="$(stat -c %s -- "${part}")"
            if [ "${part_size}" -gt "${TAILS_ISO_SIZE}" ]; then
                warn ".part oversized (${part_size} > ${TAILS_ISO_SIZE}); discarding"
                rm -f -- "${part}"
            elif [ "${part_size}" = "${TAILS_ISO_SIZE}" ]; then
                if [ "$(sha256_of "${part}")" = "${TAILS_ISO_SHA256}" ]; then
                    mv -- "${part}" "${ISO_PATH}"
                    log "complete .part verified, promoted: ${ISO_PATH}"
                    break
                fi
                warn "complete .part has wrong SHA-256; discarding and re-downloading"
                rm -f -- "${part}"
            fi
        fi
        log "downloading ${idf_url} (attempt ${attempt}/${max_attempts})"
        # Stall detection: below 256 KiB/s for 30 s aborts the attempt so
        # the next one can land on a different mirror (CI run 19 spent
        # 1h16m on a crawling mirror with no stall abort). No --max-time:
        # a healthy slow download may legitimately take a while; the CI
        # step timeout is the backstop. -C - resumes the .part.
        if curl -fL "${CURL_HTTPS[@]}" --retry 0 \
                --speed-limit 262144 --speed-time 30 \
                --max-filesize "${TAILS_ISO_SIZE}" \
                -C - -o "${part}" \
                -w '\n[marock-build] download http=%{http_code} speed=%{speed_download} B/s time=%{time_total}s url=%{url_effective}\n' \
                "${idf_url}"; then
            part_size="$(stat -c %s -- "${part}")"
            if [ "${part_size}" = "${TAILS_ISO_SIZE}" ] \
                && [ "$(sha256_of "${part}")" = "${TAILS_ISO_SHA256}" ]; then
                mv -- "${part}" "${ISO_PATH}"
                log "SHA-256 verified: ${TAILS_ISO_SHA256}"
                break
            fi
            warn "downloaded .part failed size/SHA-256 check (size=${part_size}); discarding"
            rm -f -- "${part}"
        else
            warn "download attempt ${attempt} failed or stalled; .part kept for resume"
        fi
        attempt=$((attempt + 1))
        [ "${attempt}" -le "${max_attempts}" ] \
            || die "ISO download failed after ${max_attempts} attempts (kept .part for resume)"
        sleep $((attempt * 5))
    done
fi

# --- 3. OpenPGP detached signature ----------------------------------------
pgp_status="skipped"
if [ "${SKIP_PGP}" = "1" ]; then
    warn "OpenPGP verification skipped by --skip-pgp (recorded in manifest)"
else
    log "fetching signature and signing key"
    download_small "${idf_url}.sig" "${SIG_PATH}"
    download_small "${TAILS_SIGNING_KEY_URL}" "${KEY_PATH}"
    verify_pgp "${SIG_PATH}" "${ISO_PATH}" "${KEY_PATH}"
    pgp_status="valid"
fi

# --- 4. Verification manifest ---------------------------------------------
manifest_tmp="$(mktemp "${MANIFEST_PATH}.tmp.XXXXXX")"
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
    >"${manifest_tmp}"
mv -- "${manifest_tmp}" "${MANIFEST_PATH}"

[ ! -L "${ISO_PATH}.sha256" ] \
    || die "refusing symlinked checksum sidecar: ${ISO_PATH}.sha256"
printf '%s  %s\n' "${TAILS_ISO_SHA256}" "${TAILS_ISO_FILENAME}" \
    >"${ISO_PATH}.sha256"
log "verified ISO ready: ${ISO_PATH}"
log "manifest: ${MANIFEST_PATH}"
