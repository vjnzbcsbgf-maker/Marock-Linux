#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# CI contract wrapper (.github/workflows/build-marock.yml):
#   build/fetch-tails.sh --version "$TAILS_VERSION" --out .cache/
# Downloads the official Tails ISO into --out and verifies SHA-256
# against the official IDF + pins and the OpenPGP signature.
# Implementation: build/scripts/fetch-verify.sh
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=config.env
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/config.env"
VERSION="" OUT="" EXTRA=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
        --out) OUT="${2:?--out needs a directory}"; shift 2 ;;
        --dry-run|--force|--skip-pgp) EXTRA+=("$1"); shift ;;
        -h|--help) echo "Usage: fetch-tails.sh --version X.Y --out DIR [--dry-run]"; exit 0 ;;
        *) echo "ERROR: unknown argument: $1" >&2; exit 1 ;;
    esac
done
# Bare --dry-run (CI harness) uses defaults; real runs require the flags.
for a in "${EXTRA[@]}"; do
    if [ "${a}" = "--dry-run" ]; then
        VERSION="${VERSION:-$TAILS_VERSION}"; OUT="${OUT:-.cache/}"
    fi
done
[ -n "${VERSION}" ] || { echo "ERROR: --version is required" >&2; exit 1; }
[ -n "${OUT}" ] || { echo "ERROR: --out is required" >&2; exit 1; }

# Version must match the pin in build/config.env; bumping Tails is a
# deliberate pin change, never a silent CI parameter change.
[ "${VERSION}" = "${TAILS_VERSION}" ] || {
    echo "ERROR: --version ${VERSION} != pinned TAILS_VERSION ${TAILS_VERSION} (build/config.env)" >&2
    exit 1
}
case " ${EXTRA[*]} " in *" --dry-run "*) ;; *) mkdir -p "${OUT}" ;; esac
MAROCK_CACHE_DIR="$(cd -- "${OUT}" && pwd)" \
    exec "${SCRIPT_DIR}/scripts/fetch-verify.sh" "${EXTRA[@]}"
