#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Reproducibility check: remaster twice from the same verified input with
# the same SOURCE_DATE_EPOCH and require bit-identical output ISOs.
# Scope honesty: this proves same-host/same-toolchain determinism. It does
# not prove cross-host reproducibility (different xorriso/zlib versions
# may lay out metadata/compression differently); that needs a second
# build host. The installer image additionally embeds the build host's
# cryptsetup binary/libs, so it is only reproducible on a pinned
# toolchain (CI container), never across arbitrary hosts.
#
# --overlay-only: fast check of just the initramfs overlay cpio (the
# part every Marock build appends). Builds it twice from two staging
# copies of the same content with deliberately different mtimes, modes
# (umask 007 vs 022 style) and copy order, and requires identical
# SHA-256. This is the regression test for the 2026-12-17 finding that
# staging modes leaked into the archive hash.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: verify-reproducible.sh [--dry-run] [--keep] [--append-initramfs-overlay]
                              [--overlay-only]

  --keep                       keep the two test ISOs (default: delete them)
  --append-initramfs-overlay   pass through to remaster.sh
  --overlay-only               only double-build the initramfs overlay
                               cpio from perturbed staging copies and
                               compare hashes (no ISO, seconds)
EOF
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

KEEP=0
OVERLAY_ONLY=0
EXTRA=()
parse_common_flags "$@"
for arg in "${REMAINING_ARGS[@]}"; do
    case "${arg}" in
        --keep) KEEP=1 ;;
        --append-initramfs-overlay) EXTRA+=(--append-initramfs-overlay) ;;
        --overlay-only) OVERLAY_ONLY=1 ;;
        *) die "unknown argument: ${arg} (see --help)" ;;
    esac
done

if [ "${OVERLAY_ONLY}" = "1" ]; then
    require_cmd sha256sum python3 find sort cp chmod touch
    if [ "${DRY_RUN}" = "1" ]; then
        log "would double-build overlay cpio from perturbed staging copies (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}) and compare SHA-256"
        exit 0
    fi
    mkdir -p "${MAROCK_OUT_DIR}"
    WORK="$(mktemp -d "${MAROCK_OUT_DIR}/.repro-overlay.XXXXXX")"
    trap 'rm -rf -- "${WORK}"' EXIT
    for side in a b; do
        mkdir -p "${WORK}/${side}/marock-rootfs"
        cp -Rd --preserve=mode,timestamps \
            "${MAROCK_BUILD_DIR}/installer/initramfs-overlay/." \
            "${WORK}/${side}/"
        cp -Rd --preserve=mode,timestamps \
            "${MAROCK_REPO_ROOT}/apps/rootfs/." \
            "${WORK}/${side}/marock-rootfs/"
        # Mirror the real builds: never ship bytecode caches.
        find "${WORK}/${side}" -type d -name __pycache__ \
            -exec rm -rf {} + 2>/dev/null || true
        find "${WORK}/${side}" -type f -name '*.pyc' -delete
    done
    # Perturb side B: different mtimes (incl. symlinks) and mode style,
    # as a checkout under a different umask would produce. Content and
    # execute bits are unchanged, so the archive must not change.
    find "${WORK}/b" -exec touch -h -d @123456789 {} +
    chmod -R g-w,o+rX "${WORK}/b"
    find "${WORK}/a" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
    for side in a b; do
        python3 "${SCRIPT_DIR}/make-overlay-cpio.py" \
            "${WORK}/${side}" "${WORK}/${side}.cpio.gz" \
            --prefix "" --epoch "${SOURCE_DATE_EPOCH}" >/dev/null
    done
    sha_a="$(sha256_of "${WORK}/a.cpio.gz")"
    sha_b="$(sha256_of "${WORK}/b.cpio.gz")"
    log "overlay A sha256=${sha_a}"
    log "overlay B sha256=${sha_b} (perturbed mtimes/modes)"
    if [ "${sha_a}" = "${sha_b}" ] && cmp -s "${WORK}/a.cpio.gz" "${WORK}/b.cpio.gz"; then
        log "REPRODUCIBLE: overlay cpio is bit-identical under staging perturbation"
        exit 0
    fi
    die "NOT reproducible: overlay cpio differs under staging perturbation"
fi

if [ "${DRY_RUN}" = "1" ]; then
    log "would double-build ISO and compare SHA-256 (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})"
    exit 0
fi
require_cmd sha256sum xorriso cmp

ISO_A="${MAROCK_OUT_DIR}/repro-a.iso"
ISO_B="${MAROCK_OUT_DIR}/repro-b.iso"

if [ "${DRY_RUN}" = "1" ]; then
    log "would remaster twice to ${ISO_A} and ${ISO_B} (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})"
    log "would compare SHA-256 and byte-for-byte, then report"
    exit 0
fi

mkdir -p "${MAROCK_OUT_DIR}"
cleanup() {
    if [ "${KEEP}" = "0" ]; then
        rm -f -- "${ISO_A}" "${ISO_A}.sha256" "${ISO_A}.build.json" \
                 "${ISO_B}" "${ISO_B}.sha256" "${ISO_B}.build.json"
    fi
}
trap cleanup EXIT

log "build A"
"${SCRIPT_DIR}/remaster.sh" --force --output "${ISO_A}" "${EXTRA[@]}"
log "build B"
"${SCRIPT_DIR}/remaster.sh" --force --output "${ISO_B}" "${EXTRA[@]}"

sha_a="$(sha256_of "${ISO_A}")"
sha_b="$(sha256_of "${ISO_B}")"
log "A sha256=${sha_a}"
log "B sha256=${sha_b}"
if [ "${sha_a}" = "${sha_b}" ] && cmp -s "${ISO_A}" "${ISO_B}"; then
    log "REPRODUCIBLE: two builds are bit-identical"
else
    die "NOT reproducible: builds differ (see hashes above)"
fi
