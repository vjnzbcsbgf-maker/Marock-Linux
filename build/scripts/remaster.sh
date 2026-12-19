#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Remaster the verified official Tails ISO into the Marock prototype ISO.
#
# What changes vs upstream (and nothing else):
#   * /marock/ tree injected: build manifest, README, early-hook payload,
#     plus a verbatim copy of initramfs/ (Agent 07) when present.
#   * Initramfs overlay appended to the upstream initrd BY DEFAULT
#     (Mario: apps in the ISO too): scripts/init-bottom/0060-marock-apps
#     + /marock-rootfs (apps/rootfs: GNOME menu apps, ML wallpaper,
#     privacy/encryption tools) + /marock payload. At boot the hook
#     copies the apps tree into the live rootfs in Normal and Secure
#     modes; it never mounts/unlocks LUKS. The TTY wizard / Secure
#     unlock hooks are installer-image only: on the ISO, Secure/Setup
#     entries stay markers and must not power off or provision.
#   * Marock Normal/Secure menuentries appended to every grub.cfg in the
#     ISO (upstream entries untouched; see make-grub-entries.py), plus any
#     boot/grub/*.fragment.cfg fragments (Agent 06) appended verbatim.
#     Agent 06's full rendered boot/grub/grub.cfg is deliberately NOT
#     appended (it is a complete config with its own defaults and a
#     placeholder system UUID in the fallback entry) and NOT substituted
#     for upstream until the Chief Architect resolves that integration;
#     appending it would duplicate entries and override upstream defaults.
#   * Volume modification date + injected-file timestamps pinned to
#     SOURCE_DATE_EPOCH for reproducibility.
# Boot structure is replayed from the upstream ISO by xorriso. Note the
# upstream Tails ISO is NOT isohybrid: no MBR/GPT system area, El Torito
# BIOS (isolinux) plus EFI binaries in the ISO9660 tree. Replay preserves
# exactly that; converting to isohybrid+GPT ESP is a separate, boot-tested
# change (see build/README.md), not silently bundled into the remaster.
# BIOS entries therefore go into isolinux live64.cfg, UEFI entries into
# every grub.cfg.
#
# Honesty notes (docs/BASELINE.md):
#   * Remastering breaks upstream Secure Boot signatures. Secure Boot needs
#     a signed UKI + enrolled Marock MOK key; this prototype does not claim it.
#   * The ISO itself is not (and cannot be) LUKS-encrypted and still boot.
#     Secure Mode lives on the installed USB layout, not on this ISO.
#   * The volume ID is deliberately left as upstream: live-boot may locate
#     the medium by label, and renaming it is an untested boot risk.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: remaster.sh [--dry-run] [--force] [--input ISO] [--output ISO]
                   [--append-initramfs-overlay] [--allow-unverified-input]

  --input ISO                  upstream ISO (default: .cache/<pinned Tails ISO>)
  --output ISO                 output (default: build/out/marock-linux-<ver>-amd64.iso)
  --force                      overwrite an existing output
  --append-initramfs-overlay   append the Marock initramfs overlay
                               (apps rootfs + init-bottom hook + /marock
                               payload) to the upstream initrd.
                               This is now the DEFAULT; flag kept harmless
                               for existing callers.
  --allow-unverified-input     remaster even if input SHA-256 != pin
                               (recorded in the manifest; never for
                               release). Dual gate like fetch-verify
                               G-19: also requires
                               MAROCK_ALLOW_UNVERIFIED_INPUT=1.
EOF
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

INPUT="${MAROCK_CACHE_DIR}/${TAILS_ISO_FILENAME}"
OUTPUT=""
FORCE=0
APPEND_OVERLAY=1
ALLOW_UNVERIFIED=0
APPS_EMBEDDED=false
parse_common_flags "$@"
args=("${REMAINING_ARGS[@]}")
i=0
while [ "${i}" -lt "${#args[@]}" ]; do
    case "${args[${i}]}" in
        --force) FORCE=1 ;;
        --append-initramfs-overlay) APPEND_OVERLAY=1 ;;
        --allow-unverified-input) ALLOW_UNVERIFIED=1 ;;
        --input) i=$((i + 1)); INPUT="${args[${i}]:?--input needs a path}" ;;
        --output) i=$((i + 1)); OUTPUT="${args[${i}]:?--output needs a path}" ;;
        *) die "unknown argument: ${args[${i}]} (see --help)" ;;
    esac
    i=$((i + 1))
done
[ -n "${OUTPUT}" ] || OUTPUT="${MAROCK_OUT_DIR}/marock-linux-${MAROCK_VERSION}-amd64.iso"
if [ "${ALLOW_UNVERIFIED}" = "1" ] \
    && [ "${MAROCK_ALLOW_UNVERIFIED_INPUT:-0}" != "1" ]; then
    die "--allow-unverified-input requires MAROCK_ALLOW_UNVERIFIED_INPUT=1 as well (dual gate); refusing unverified input"
fi

if [ "${DRY_RUN}" = "1" ]; then
    log "would verify input SHA-256 == ${TAILS_ISO_SHA256}: ${INPUT}"
    log "would stage /marock payload (manifest, README, hooks, initramfs/ copy if present)"
    log "would append Marock entries to each grub.cfg found in the ISO"
    log "would append initramfs overlay by default (apps rootfs /marock-rootfs + init-bottom 0060-marock-apps + /marock payload) to upstream initrd"
    log "would run xorriso -boot_image any replay with SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"
    log "would write ${OUTPUT} (+ .sha256 + .build.json)"
    exit 0
fi

[ -f "${INPUT}" ] || die "input ISO not found: ${INPUT} (run fetch-verify.sh first)"
# Destructive-output guards, before any tool runs: --force must never
# let the output replace the verified input ISO itself, land inside a
# directory via mv, or write checksum/manifest sidecars through a
# planted symlink (same rule as the OUTPUT.tmp symlink refusal).
[ ! -d "${OUTPUT}" ] || die "output is a directory: ${OUTPUT}"
if [ -e "${OUTPUT}" ] && [ "${OUTPUT}" -ef "${INPUT}" ]; then
    die "output is the input ISO itself: ${OUTPUT}; refusing to destroy the verified input"
fi
for sidecar in "${OUTPUT}.sha256" "${OUTPUT}.build.json"; do
    [ ! -L "${sidecar}" ] || die "refusing symlinked sidecar: ${sidecar}"
done
if [ -e "${OUTPUT}" ] && [ "${FORCE}" = "0" ]; then
    die "output exists: ${OUTPUT} (use --force to overwrite)"
fi
require_cmd xorriso jq sha256sum python3 date find sort

input_sha256="$(sha256_of "${INPUT}")"
input_verified=true
if [ "${input_sha256}" != "${TAILS_ISO_SHA256}" ]; then
    input_verified=false
    if [ "${ALLOW_UNVERIFIED}" = "1" ]; then
        warn "input SHA-256 ${input_sha256} != pin; proceeding only because of --allow-unverified-input"
    else
        die "input SHA-256 ${input_sha256} != pinned ${TAILS_ISO_SHA256}; refusing to remaster unverified input"
    fi
fi
log "input verified: ${INPUT} sha256=${input_sha256}"

mkdir -p "${MAROCK_OUT_DIR}" "$(dirname -- "${OUTPUT}")"
STAGING="${MAROCK_OUT_DIR}/.staging"
case "${STAGING}" in
    "${MAROCK_OUT_DIR}"/.staging) rm -rf -- "${STAGING}" ;;
    *) die "refusing to clean unexpected staging path: ${STAGING}" ;;
esac
mkdir -p "${STAGING}/marock/hooks"
trap 'rm -rf -- "${STAGING}"' EXIT

# --- Stage /marock payload -------------------------------------------------
cat >"${STAGING}/marock/README.marock" <<EOF
MAROCK LINUX ${MAROCK_VERSION} (prototype remaster of Tails ${TAILS_VERSION})
========================================================================
Normal Mode preserves upstream Tails behavior and boot parameters.
Marock apps (GNOME menu tools + ML wallpaper) are embedded in the initrd
and installed into the live session in both modes; Normal Mode never
unlocks encrypted partitions, so encrypted data stays sealed there.
Secure Mode on this ISO is an EXPERIMENTAL prototype entry only: real
Secure Mode boots from the installed Marock USB layout (ESP + LUKS2 system
partition + dm-verity + signed manifest). An ISO cannot itself be
LUKS-encrypted and still boot.

Remastering breaks upstream Secure Boot signatures; Secure Boot requires a
signed UKI and an enrolled Marock MOK key. This image does not claim it.

Source ISO: ${TAILS_ISO_FILENAME} sha256=${TAILS_ISO_SHA256}
Build manifest: /marock/manifest.json
EOF

cat >"${STAGING}/marock/hooks/marock-early-hook.sh" <<'EOF'
#!/bin/sh
# Marock early-boot hook payload (prototype stub, Agent 04 build staging).
# Inert by design: it only reports the requested mode. Real initramfs
# integration (LUKS2 unlock, dm-verity check, signed manifest) is Agent 07 /
# source-path work and must not be simulated here. No secrets, no network.
set -eu
mode="normal"
for param in $(cat /proc/cmdline 2>/dev/null || echo ""); do
    case "${param}" in
        marock.mode=*) mode="${param#marock.mode=}" ;;
    esac
done
echo "marock: early hook payload present, requested mode=${mode}" >&2
exit 0
EOF
chmod 755 "${STAGING}/marock/hooks/marock-early-hook.sh"

# Ship the first-boot wizard + installed-USB provisioning (v3-v5) in the
# ISO payload so the installer medium carries its own setup tooling.
if [ -d "${MAROCK_BUILD_DIR}/installer" ]; then
    mkdir -p "${STAGING}/marock/installer"
    cp -R --preserve=mode "${MAROCK_BUILD_DIR}/installer/." \
        "${STAGING}/marock/installer/"
    log "copied build/installer/ into /marock/installer/"
fi

# Copy Agent 07 initramfs work verbatim when present (read-only consumption).
if [ -d "${MAROCK_REPO_ROOT}/initramfs" ] \
    && [ -n "$(find "${MAROCK_REPO_ROOT}/initramfs" -type f ! -name '.gitkeep' -print -quit)" ]; then
    mkdir -p "${STAGING}/marock/initramfs-hooks"
    # --preserve=mode only: ownership/timestamps are normalized below, and
    # cp -a fails for non-root builders when sources are root-owned.
    cp -R --preserve=mode "${MAROCK_REPO_ROOT}/initramfs/." \
        "${STAGING}/marock/initramfs-hooks/"
    find "${STAGING}/marock/initramfs-hooks" -name '.gitkeep' -delete
    log "copied initramfs/ into /marock/initramfs-hooks/"
else
    log "no initramfs/ payload yet; shipping stub hook only"
fi

# --- Patch grub.cfg copies --------------------------------------------------
# Sorted: xorriso -find order is layout-dependent; -map order must not be.
grub_paths_raw="$(xorriso_find_paths "${INPUT}" / -name 'grub.cfg' | LC_ALL=C sort)" \
    || die "xorriso failed while locating grub.cfg in input ISO"
# mapfile on an empty here-string yields one empty element, so test
# the raw text: no grub.cfg must die here with a clear message, not
# as a silent xorriso extraction failure on an empty path.
[ -n "${grub_paths_raw}" ] \
    || die "no grub.cfg found in input ISO; layout changed upstream?"
mapfile -t grub_paths <<<"${grub_paths_raw}"

fragment_args=()
if [ -d "${MAROCK_REPO_ROOT}/boot/grub" ]; then
    frag_list="$(mktemp)"
    find "${MAROCK_REPO_ROOT}/boot/grub" -maxdepth 1 \
        -name '*.fragment.cfg' -type f | sort > "${frag_list}"
    while IFS= read -r frag; do
        fragment_args+=(--fragment "${frag}")
    done < "${frag_list}"
    rm -f "${frag_list}"
fi
[ "${#fragment_args[@]}" -gt 0 ] \
    && log "appending ${#fragment_args[@]} boot/grub fragment argument(s) (Agent 06)"

declare -a map_args=()
declare -a patched_iso_paths=()
declare -a initrd_iso_paths=()
for grub_path in "${grub_paths[@]}"; do
    safe_name="$(printf '%s' "${grub_path}" | tr '/' '_')"
    orig="${STAGING}/orig${safe_name}"
    patched="${STAGING}/patched${safe_name}"
    xorriso -osirrox on -indev "${INPUT}" -extract "${grub_path}" "${orig}" \
        >/dev/null 2>&1
    chmod u+w "${orig}"
    python3 "${SCRIPT_DIR}/make-grub-entries.py" "${orig}" "${patched}" \
        "${fragment_args[@]}"
    map_args+=(-map "${patched}" "${grub_path}")
    patched_iso_paths+=("${grub_path}")
    # Collect EVERY distinct initrd the grub.cfg copies reference:
    # patching only the first would leave another boot path without
    # the overlay (apps + init-top guard), so its Secure/Setup marker
    # entries could boot a Normal session dressed as Secure.
    this_initrd="$(awk '$1 == "initrd" || $1 == "initrdefi" {print $2; exit}' "${orig}")"
    [ -n "${this_initrd}" ] \
        || die "no initrd line in ${grub_path}; refusing to guess"
    case "${this_initrd}" in
        /*) ;;
        *) die "initrd path in ${grub_path} is not absolute: ${this_initrd}" ;;
    esac
    case "/${this_initrd}/" in
        */../*) die "initrd path in ${grub_path} escapes the ISO root: ${this_initrd}" ;;
    esac
    already=0
    for seen_initrd in "${initrd_iso_paths[@]}"; do
        [ "${seen_initrd}" = "${this_initrd}" ] && already=1
    done
    [ "${already}" = "1" ] || initrd_iso_paths+=("${this_initrd}")
    log "patched boot entries: ${grub_path}"
done

# --- Patch isolinux BIOS menu (when present) --------------------------------
isolinux_paths="$(xorriso_find_paths "${INPUT}" /isolinux/live64.cfg)" \
    || die "xorriso failed while locating /isolinux/live64.cfg in input ISO"
if grep -qx '/isolinux/live64.cfg' <<<"${isolinux_paths}"; then
    xorriso -osirrox on -indev "${INPUT}" -extract /isolinux/live64.cfg \
        "${STAGING}/orig_live64.cfg" >/dev/null 2>&1
    chmod u+w "${STAGING}/orig_live64.cfg"
    python3 "${SCRIPT_DIR}/make-isolinux-entries.py" \
        "${STAGING}/orig_live64.cfg" "${STAGING}/patched_live64.cfg"
    map_args+=(-map "${STAGING}/patched_live64.cfg" /isolinux/live64.cfg)
    patched_iso_paths+=(/isolinux/live64.cfg)
    log "patched boot entries: /isolinux/live64.cfg"
else
    die "no /isolinux/live64.cfg in pinned input ISO; upstream layout changed, refusing silent BIOS-menu degradation"
fi

# --- Initramfs overlay (default: Marock apps in the ISO too) ----------------
# Same apps overlay as the installer image: init-bottom hook + ORDER +
# /marock-rootfs + /marock payload. Deliberately NOT the wizard /
# secure-unlock binaries: ISO Secure/Setup entries are markers. The
# init-top guard IS included so those marker entries fail closed
# (poweroff with an explanation) instead of booting a Normal live
# session dressed as Secure, and `break=` gets no rescue shell.
if [ "${APPEND_OVERLAY}" = "1" ]; then
    [ "${#initrd_iso_paths[@]}" -gt 0 ] \
        || die "could not determine initrd path from grub.cfg"
    log "appending initramfs overlay (apps rootfs + init-top guard + init-bottom hook) to ${initrd_iso_paths[*]}"
    OVERLAY_DIR="${STAGING}/initrd-overlay"
    mkdir -p "${OVERLAY_DIR}/scripts/init-bottom" \
        "${OVERLAY_DIR}/scripts/init-top"
    cp "${MAROCK_BUILD_DIR}/installer/initramfs-overlay/scripts/init-bottom/0060-marock-apps" \
       "${MAROCK_BUILD_DIR}/installer/initramfs-overlay/scripts/init-bottom/ORDER" \
       "${OVERLAY_DIR}/scripts/init-bottom/"
    cp "${MAROCK_BUILD_DIR}/installer/initramfs-overlay/scripts/init-top/0050-marock-guard" \
       "${MAROCK_BUILD_DIR}/installer/initramfs-overlay/scripts/init-top/ORDER" \
       "${OVERLAY_DIR}/scripts/init-top/"
    chmod 755 "${OVERLAY_DIR}/scripts/init-bottom/0060-marock-apps" \
        "${OVERLAY_DIR}/scripts/init-top/0050-marock-guard"
    # Apps tree: missing/empty is not fatal (hook logs, stock session).
    APPS_ROOTFS="${MAROCK_REPO_ROOT}/apps/rootfs"
    if [ -d "${APPS_ROOTFS}" ] \
        && [ -n "$(find "${APPS_ROOTFS}" -type f -print -quit)" ]; then
        mkdir -p "${OVERLAY_DIR}/marock-rootfs"
        cp -Rd --preserve=mode,timestamps "${APPS_ROOTFS}/." "${OVERLAY_DIR}/marock-rootfs/"
        # Normalize to the usrmerge layout (lib/ -> usr/lib/, bin/ ->
        # usr/bin/, sbin/ -> usr/sbin/) so the init-bottom hook installs
        # the tree with one recursive cp -a per top-level entry instead
        # of a per-file shell recursion at every boot (boot-speed; hook
        # still merges through a destination symlink if an unnormalized
        # tree ever slips through).
        for merged in lib bin sbin; do
            if [ -d "${OVERLAY_DIR}/marock-rootfs/${merged}" ] \
                && [ ! -L "${OVERLAY_DIR}/marock-rootfs/${merged}" ]; then
                mkdir -p "${OVERLAY_DIR}/marock-rootfs/usr/${merged}"
                cp -a "${OVERLAY_DIR}/marock-rootfs/${merged}/." \
                    "${OVERLAY_DIR}/marock-rootfs/usr/${merged}/"
                rm -rf "${OVERLAY_DIR}/marock-rootfs/${merged}"
            fi
        done
        # Wallpaper PNG is binary (snapshot pushes are text-only):
        # generate it deterministically at build time.
        mkdir -p "${OVERLAY_DIR}/marock-rootfs/usr/share/backgrounds"
        python3 "${MAROCK_REPO_ROOT}/apps/tools/make-wallpaper.py" \
            "${OVERLAY_DIR}/marock-rootfs/usr/share/backgrounds/marock-ml.png" >/dev/null
        find "${OVERLAY_DIR}/marock-rootfs" -type d -name __pycache__ \
            -exec rm -rf {} + 2>/dev/null || true
        find "${OVERLAY_DIR}/marock-rootfs" -type f -name '*.pyc' -delete
        # Snapshot pushes lose exec bits; restore for apps executables.
        for bindir in usr/local/bin usr/local/sbin usr/bin usr/sbin; do
            if [ -d "${OVERLAY_DIR}/marock-rootfs/${bindir}" ]; then
                find "${OVERLAY_DIR}/marock-rootfs/${bindir}" -type f \
                    -exec chmod 755 {} +
            fi
        done
        APPS_EMBEDDED=true
        log "embedded apps/rootfs overlay: $(find "${OVERLAY_DIR}/marock-rootfs" -type f | wc -l) file(s) at /marock-rootfs"
    else
        die "apps/rootfs missing or empty; refusing to build ISO without Marock apps overlay"
    fi
    cp -Rd --preserve=mode,timestamps "${STAGING}/marock" "${OVERLAY_DIR}/marock"
    find "${OVERLAY_DIR}" -type d -exec chmod 755 {} +
    find "${OVERLAY_DIR}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
    python3 "${SCRIPT_DIR}/make-overlay-cpio.py" \
        "${OVERLAY_DIR}" "${STAGING}/overlay.cpio.gz" \
        --prefix "" --epoch "${SOURCE_DATE_EPOCH}"
    initrd_index=0
    for initrd_iso_path in "${initrd_iso_paths[@]}"; do
        xorriso -osirrox on -indev "${INPUT}" -extract "${initrd_iso_path}" \
            "${STAGING}/initrd.orig.${initrd_index}" >/dev/null 2>&1
        chmod u+w "${STAGING}/initrd.orig.${initrd_index}"
        cat "${STAGING}/initrd.orig.${initrd_index}" \
            "${STAGING}/overlay.cpio.gz" \
            >"${STAGING}/initrd.patched.${initrd_index}"
        map_args+=(-map "${STAGING}/initrd.patched.${initrd_index}" \
            "${initrd_iso_path}")
        patched_iso_paths+=("${initrd_iso_path}")
        initrd_index=$((initrd_index + 1))
    done
fi

# --- SBOM (SPDX-JSON, deterministic; provenance for product claims) ---------
python3 "${SCRIPT_DIR}/make-sbom.py" --strict --root "${MAROCK_REPO_ROOT}" \
    --out "${STAGING}/marock/sbom.json"
log "SBOM written to /marock/sbom.json"

# --- Manifest (inside ISO; cannot contain the output ISO hash) --------------
payload_json="$(
    cd "${STAGING}" && find marock -type f -print0 | LC_ALL=C sort -z | while IFS= read -r -d '' f; do
        payload_sha256="$(sha256_of "${f}")" || exit 1
        [[ "${payload_sha256}" =~ ^[0-9a-f]{64}$ ]] || exit 1
        jq -n --arg path "/${f}" --arg sha256 "${payload_sha256}" \
            '{path:$path, sha256:$sha256}'
    done | jq -s '.'
)"
jq -n -S \
    --arg marock_version "${MAROCK_VERSION}" \
    --arg channel "${MAROCK_CHANNEL:-experimental}" \
    --arg tails_version "${TAILS_VERSION}" \
    --arg source_iso "${TAILS_ISO_FILENAME}" \
    --arg source_sha256 "${input_sha256}" \
    --argjson source_verified "${input_verified}" \
    --argjson source_date_epoch "${SOURCE_DATE_EPOCH}" \
    --argjson initramfs_overlay_appended "$([ "${APPEND_OVERLAY}" = "1" ] && echo true || echo false)" \
    --argjson apps_embedded "${APPS_EMBEDDED}" \
    --argjson payload_files "${payload_json}" \
    '{marock_version:$marock_version, channel:$channel, base:{product:"Tails", version:$tails_version,
       source_iso:$source_iso, source_sha256:$source_sha256,
       source_verified_against_pin:$source_verified},
      source_date_epoch:$source_date_epoch,
      initramfs_overlay_appended:$initramfs_overlay_appended,
      apps_rootfs_embedded:$apps_embedded,
      secure_boot:"not claimed: remaster breaks upstream signatures; needs signed UKI + enrolled MOK",
      payload_files:$payload_files}' \
    >"${STAGING}/marock/manifest.json"

# Normalize staging metadata for determinism.
find "${STAGING}/marock" -type d -exec chmod 755 {} +
# Normalize to 644/755 while preserving executability (initramfs hooks may
# have no .sh suffix and must stay executable).
find "${STAGING}/marock" -type f -perm /111 -exec chmod 755 {} +
find "${STAGING}/marock" -type f ! -perm /111 -exec chmod 644 {} +
find "${STAGING}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

# --- Build ISO ---------------------------------------------------------------
date_fmt="$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y%m%d%H%M%S00)"
tmp_output="${OUTPUT}.tmp"
[ ! -L "${tmp_output}" ] || die "refusing symlinked output tmp: ${tmp_output}"
rm -f -- "${tmp_output}"
log "running xorriso (boot image replay, SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})"
# -uid/-gid 0: Rock Ridge ownership must not depend on the builder.
# alter_date covers /marock AND every patched file mapped over upstream
# (grub.cfg copies, isolinux menu, initrd); staging mtimes alone were
# not guaranteed to survive -map on every xorriso version.
[ ! -L "${MAROCK_OUT_DIR}/xorriso.log" ] \
    || die "refusing symlinked xorriso log: ${MAROCK_OUT_DIR}/xorriso.log"
alter_args=()
for iso_path in "${patched_iso_paths[@]}"; do
    # xorriso -alter_date takes a variable-length path list; the trailing
    # "--" is REQUIRED or the next -alter_date/-find tokens are swallowed
    # as ISO paths (CI run 19: Cannot find path '/-alter_date').
    alter_args+=(-alter_date b "${date_fmt}" "${iso_path}" --)
done
xorriso -indev "${INPUT}" -outdev "${tmp_output}" \
    -boot_image any replay \
    -uid 0 -gid 0 \
    -map "${STAGING}/marock" /marock \
    "${map_args[@]}" \
    "${alter_args[@]}" \
    -find /marock -exec alter_date b "${date_fmt}" -- \
    -volume_date c "${date_fmt}" \
    -volume_date m "${date_fmt}" \
    2>"${MAROCK_OUT_DIR}/xorriso.log" \
    || { tail -30 "${MAROCK_OUT_DIR}/xorriso.log" >&2; die "xorriso failed"; }
mv -- "${tmp_output}" "${OUTPUT}"

output_sha256="$(sha256_of "${OUTPUT}")"
printf '%s  %s\n' "${output_sha256}" "$(basename -- "${OUTPUT}")" >"${OUTPUT}.sha256"
jq -n -S \
    --arg output "$(basename -- "${OUTPUT}")" \
    --arg output_sha256 "${output_sha256}" \
    --argjson output_size "$(stat -c %s -- "${OUTPUT}")" \
    --arg source_sha256 "${input_sha256}" \
    --argjson source_date_epoch "${SOURCE_DATE_EPOCH}" \
    '{output:$output, output_sha256:$output_sha256, output_size:$output_size,
      source_sha256:$source_sha256, source_date_epoch:$source_date_epoch}' \
    >"${OUTPUT}.build.json"
log "built ${OUTPUT}"
log "sha256=${output_sha256} size=$(stat -c %s -- "${OUTPUT}")"
