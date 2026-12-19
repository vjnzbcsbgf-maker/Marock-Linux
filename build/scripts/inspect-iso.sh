#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Inspect an ISO: volume/El Torito boot info and the injected /marock tree.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: inspect-iso.sh [--dry-run] [ISO]

Default ISO: build/out/marock-linux-<ver>-amd64.iso
EOF
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

parse_common_flags "$@"
[ "${#REMAINING_ARGS[@]}" -le 1 ] || die "expected at most one ISO argument (see --help)"
ISO="${REMAINING_ARGS[0]:-${MAROCK_OUT_DIR}/marock-linux-${MAROCK_VERSION}-amd64.iso}"

if [ "${DRY_RUN}" = "1" ]; then
    log "would inspect ${ISO} (toc, El Torito, /marock listing, sha256)"
    exit 0
fi
require_cmd xorriso sha256sum

[ -f "${ISO}" ] || die "ISO not found: ${ISO}"
log "file: ${ISO} size=$(stat -c %s -- "${ISO}") sha256=$(sha256_of "${ISO}")"
xorriso -indev "${ISO}" -toc -report_el_torito plain 2>/dev/null \
    | grep -E 'Volume id|El Torito|Boot record|Media summary' || true
log "/marock tree:"
marock_files="$(xorriso_find_paths "${ISO}" /marock -type f)"
if [ -n "${marock_files}" ]; then
    printf '%s\n' "${marock_files}"
else
    warn "no /marock tree (upstream ISO?)"
fi
log "grub.cfg files:"
xorriso_find_paths "${ISO}" / -name 'grub.cfg' || true
