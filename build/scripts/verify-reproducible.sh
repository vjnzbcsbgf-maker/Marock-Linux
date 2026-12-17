#!/usr/bin/env bash
# Reproducibility check: remaster twice from the same verified input with
# the same SOURCE_DATE_EPOCH and require bit-identical output ISOs.
# Scope honesty: this proves same-host/same-toolchain determinism. It does
# not prove cross-host reproducibility (different xorriso versions may lay
# out ISO metadata differently); that needs a second build host.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: verify-reproducible.sh [--dry-run] [--keep] [--append-initramfs-overlay]

  --keep                       keep the two test ISOs (default: delete them)
  --append-initramfs-overlay   pass through to remaster.sh
EOF
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

KEEP=0
EXTRA=()
parse_common_flags "$@"
for arg in "${REMAINING_ARGS[@]}"; do
    case "${arg}" in
        --keep) KEEP=1 ;;
        --append-initramfs-overlay) EXTRA+=(--append-initramfs-overlay) ;;
        *) die "unknown argument: ${arg} (see --help)" ;;
    esac
done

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
