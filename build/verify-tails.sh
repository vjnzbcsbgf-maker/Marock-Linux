#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# CI contract wrapper (.github/workflows/build-marock.yml):
#   build/verify-tails.sh --version "$TAILS_VERSION" --dir .cache/
# Offline verification of the cached ISO: SHA-256/size against pins in
# build/config.env + OpenPGP signature against pinned key fingerprint.
# Implementation: build/scripts/fetch-verify.sh --verify-only
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=config.env
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/config.env"
VERSION="" DIR="" EXTRA=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
        --dir) DIR="${2:?--dir needs a directory}"; shift 2 ;;
        --dry-run) EXTRA+=("$1"); shift ;;
        -h|--help) echo "Usage: verify-tails.sh --version X.Y --dir DIR [--dry-run]"; exit 0 ;;
        *) echo "ERROR: unknown argument: $1" >&2; exit 1 ;;
    esac
done
for a in "${EXTRA[@]}"; do
    if [ "${a}" = "--dry-run" ]; then
        VERSION="${VERSION:-$TAILS_VERSION}"; DIR="${DIR:-.cache/}"
    fi
done
[ -n "${VERSION}" ] || { echo "ERROR: --version is required" >&2; exit 1; }
[ -n "${DIR}" ] || { echo "ERROR: --dir is required" >&2; exit 1; }
if [ "${#EXTRA[@]}" -eq 0 ]; then
    [ -d "${DIR}" ] || { echo "ERROR: --dir not found: ${DIR}" >&2; exit 1; }
fi

[ "${VERSION}" = "${TAILS_VERSION}" ] || {
    echo "ERROR: --version ${VERSION} != pinned TAILS_VERSION ${TAILS_VERSION} (build/config.env)" >&2
    exit 1
}
MAROCK_CACHE_DIR="$(cd -- "${DIR}" 2>/dev/null && pwd || printf '%s' "${DIR}")" \
    exec "${SCRIPT_DIR}/scripts/fetch-verify.sh" --verify-only "${EXTRA[@]}"
