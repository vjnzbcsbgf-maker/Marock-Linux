#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# CI contract wrapper (.github/workflows/build-marock.yml):
#   build/remaster.sh --tails-iso .cache/$TAILS_ISO_FILENAME \
#                     --channel experimental --out build/out/
# Produces <out>/marock-linux-<version>[-<channel>]-amd64.iso (+ .sha256
# + .build.json). Implementation: build/scripts/remaster.sh
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=config.env
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/config.env"
TAILS_ISO="" CHANNEL="experimental" OUT="" EXTRA=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --tails-iso) TAILS_ISO="${2:?--tails-iso needs a path}"; shift 2 ;;
        --channel) CHANNEL="${2:?--channel needs a value}"; shift 2 ;;
        --out) OUT="${2:?--out needs a directory}"; shift 2 ;;
        --dry-run|--append-initramfs-overlay) EXTRA+=("$1"); shift ;;
        -h|--help) echo "Usage: remaster.sh --tails-iso ISO --channel NAME --out DIR [--dry-run]"; exit 0 ;;
        *) echo "ERROR: unknown argument: $1" >&2; exit 1 ;;
    esac
done
for a in "${EXTRA[@]}"; do
    if [ "${a}" = "--dry-run" ]; then
        TAILS_ISO="${TAILS_ISO:-.cache/$TAILS_ISO_FILENAME}"
        OUT="${OUT:-build/out/}"
    fi
done
[ -n "${TAILS_ISO}" ] || { echo "ERROR: --tails-iso is required" >&2; exit 1; }
[ -n "${OUT}" ] || { echo "ERROR: --out is required" >&2; exit 1; }
case "${CHANNEL}" in
    experimental|testing) ;;
    *) echo "ERROR: --channel must be experimental or testing" >&2; exit 1 ;;
esac

case " ${EXTRA[*]} " in *" --dry-run "*) ;; *) mkdir -p "${OUT}" ;; esac
OUT_ABS="$(cd -- "${OUT}" 2>/dev/null && pwd || printf '%s' "${OUT}")"
# MAROCK_VERSION already carries the channel suffix for experimental
# (0.3.0-experimental); do not emit "...-experimental-experimental-...".
case "${MAROCK_VERSION}" in
    *-"${CHANNEL}") ISO_NAME="marock-linux-${MAROCK_VERSION}-amd64.iso" ;;
    *) ISO_NAME="marock-linux-${MAROCK_VERSION}-${CHANNEL}-amd64.iso" ;;
esac
MAROCK_CHANNEL="${CHANNEL}" exec "${SCRIPT_DIR}/scripts/remaster.sh" \
    --input "${TAILS_ISO}" \
    --output "${OUT_ABS}/${ISO_NAME}" \
    --force "${EXTRA[@]}"
