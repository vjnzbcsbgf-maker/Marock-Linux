#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Build the flashable Marock installer USB image (version: MAROCK_VERSION).
#
# GPT disk image, write with Rufus (DD mode) or balenaEtcher:
#   p1 MAROCK-ESP   FAT32 256 MiB  upstream signed shim+GRUB (EFI tree from
#                                  the verified Tails ISO), grub.cfg with
#                                  default = Marock Normal, timeout 10 s
#   p2 MAROCKLIVE   FAT32 ~2.4 GiB live/{vmlinuz,initrd.img,squashfs} +
#                                  marock/ payload. initrd has the Marock
#                                  overlay appended (TTY wizard + Secure
#                                  unlock + cryptsetup/veritysetup/openssl).
#   free space      first-boot wizard provisions encrypted BOOT+SYSTEM
#                   LUKS2 there on the same stick (16+ GiB recommended).
#
# Deterministic: fixed GUIDs, SOURCE_DATE_EPOCH timestamps, sorted cpio.
# Honesty: EXPERIMENTAL, not audited (Agent 30 NO-GO stands). Secure Boot
# is NOT claimed: shim/GRUB are upstream-signed but grub.cfg is ours and
# the Marock MOK is not enrolled; see boot/uefi/README.md.
set -euo pipefail
trap 'echo "[marock-build] ERROR at line $LINENO (exit $?)" >&2' ERR

usage() {
    cat <<'EOF'
Usage: make-installer-image.sh [--dry-run] [--force] [--input ISO]
                               [--output IMG] [--version VER]

  --input ISO    verified Tails ISO (default: .cache/<pinned Tails ISO>)
  --output IMG   default: build/out/marock-linux-<ver>-installer-amd64.img
  --version VER  default: MAROCK_VERSION from build/config.env
EOF
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

INPUT="${MAROCK_CACHE_DIR}/${TAILS_ISO_FILENAME}"
OUTPUT=""
VERSION="${MAROCK_VERSION}"
FORCE=0
parse_common_flags "$@"
args=("${REMAINING_ARGS[@]}")
i=0
while [ "${i}" -lt "${#args[@]}" ]; do
    case "${args[${i}]}" in
        --force) FORCE=1 ;;
        --input) i=$((i + 1)); INPUT="${args[${i}]:?--input needs a path}" ;;
        --output) i=$((i + 1)); OUTPUT="${args[${i}]:?--output needs a path}" ;;
        --version) i=$((i + 1)); VERSION="${args[${i}]:?--version needs a value}" ;;
        *) die "unknown argument: ${args[${i}]} (see --help)" ;;
    esac
    i=$((i + 1))
done
[ -n "${OUTPUT}" ] || OUTPUT="${MAROCK_OUT_DIR}/marock-linux-${VERSION}-installer-amd64.img"
# VERSION lands in the output filename, the payload README/manifest
# and a grub.cfg comment (heredoc): a slash traverses paths and a
# newline would inject arbitrary grub.cfg lines. Accept only a plain
# version token (0.3.0-experimental shape).
case "${VERSION}" in
    *[!0-9A-Za-z._+-]*|[-._+]*|*..*|"")
        die "invalid --version '${VERSION}': expected [0-9A-Za-z][0-9A-Za-z._+-]*" ;;
esac

ESP_MIB=256
LIVE_MIB=2560
TOTAL_MIB=$((ESP_MIB + LIVE_MIB + 8))

if [ "${DRY_RUN}" = "1" ]; then
    log "would verify input SHA-256 == ${TAILS_ISO_SHA256}: ${INPUT}"
    log "would build initramfs overlay (wizard + secure-unlock + cryptsetup/veritysetup/openssl + dm-verity modules + apps rootfs overlay) and append to initrd"
    log "would embed apps/rootfs as /marock-rootfs in initrd (GNOME apps + ML wallpaper; init-bottom copies it into the live session in Normal and Secure modes, never touching LUKS)"
    log "would create GPT image ${OUTPUT} (${TOTAL_MIB} MiB: ESP ${ESP_MIB} + MAROCKLIVE ${LIVE_MIB})"
    log "grub.cfg default=marock-normal timeout=10 (Mario requirement)"
    exit 0
fi

[ -f "${INPUT}" ] || die "input ISO not found: ${INPUT} (run fetch-verify.sh first)"
# Same destructive-output guards as remaster.sh, before any tool runs.
[ ! -d "${OUTPUT}" ] || die "output is a directory: ${OUTPUT}"
if [ -e "${OUTPUT}" ] && [ "${OUTPUT}" -ef "${INPUT}" ]; then
    die "output is the input ISO itself: ${OUTPUT}; refusing to destroy the verified input"
fi
for sidecar in "${OUTPUT}.sha256" "${OUTPUT}.build.json"; do
    [ ! -L "${sidecar}" ] || die "refusing symlinked sidecar: ${sidecar}"
done
if [ -e "${OUTPUT}" ] && [ "${FORCE}" = "0" ]; then
    die "output exists: ${OUTPUT} (use --force)"
fi
require_cmd xorriso mformat mcopy mmd jq sha256sum python3 truncate dd find sort
input_sha256="$(sha256_of "${INPUT}")"
[ "${input_sha256}" = "${TAILS_ISO_SHA256}" ] \
    || die "input SHA-256 ${input_sha256} != pinned ${TAILS_ISO_SHA256}; refusing unverified input"
log "input verified: ${INPUT} sha256=${input_sha256}"

mkdir -p "${MAROCK_OUT_DIR}" "$(dirname -- "${OUTPUT}")"
STAGING="${MAROCK_OUT_DIR}/.installer-staging"
case "${STAGING}" in
    "${MAROCK_OUT_DIR}"/.installer-staging) rm -rf -- "${STAGING}" ;;
    *) die "refusing to clean unexpected staging path: ${STAGING}" ;;
esac
mkdir -p "${STAGING}"/{esp,live,overlay}
trap 'rm -rf -- "${STAGING}"' EXIT

# --- extract upstream EFI tree + live files ----------------------------------
log "extracting EFI tree and live files from verified ISO"
xorriso -osirrox on -indev "${INPUT}" \
    -extract /EFI "${STAGING}/esp/EFI" \
    -extract /live/vmlinuz "${STAGING}/live/vmlinuz" \
    -extract /live/initrd.img "${STAGING}/live/initrd.img" \
    -extract /live/filesystem.squashfs "${STAGING}/live/filesystem.squashfs" \
    >/dev/null 2>&1 || die "xorriso extraction failed"
chmod -R u+w "${STAGING}"

# --- initramfs overlay: wizard + secure-unlock + cryptsetup -------------------
log "building initramfs overlay"
cp -R "${MAROCK_BUILD_DIR}/installer/initramfs-overlay/." "${STAGING}/overlay/"
mkdir -p "${STAGING}/overlay/usr/sbin" "${STAGING}/overlay/usr/lib/x86_64-linux-gnu"
# Embed the Marock apps tree (apps/rootfs mirrors the target fs: GNOME
# menu apps, ML wallpaper + dconf defaults, privacy/encryption tools,
# systemd units) at /marock-rootfs in the initrd. The init-bottom hook
# 0060-marock-apps copies it into the live rootfs at boot in BOTH Normal
# and Secure modes; it never mounts/unlocks LUKS, so Normal Mode stays
# usable with the encrypted partitions sealed. Missing/empty tree is
# not fatal: the hook logs and the session boots stock.
APPS_ROOTFS="${MAROCK_REPO_ROOT}/apps/rootfs"
APPS_EMBEDDED=false
if [ -d "${APPS_ROOTFS}" ] \
    && [ -n "$(find "${APPS_ROOTFS}" -type f -print -quit)" ]; then
    mkdir -p "${STAGING}/overlay/marock-rootfs"
    cp -Rd --preserve=mode,timestamps "${APPS_ROOTFS}/." "${STAGING}/overlay/marock-rootfs/"
    # Normalize to the usrmerge layout (lib/ -> usr/lib/, bin/ -> usr/bin/,
    # sbin/ -> usr/sbin/) so the init-bottom hook installs the tree with
    # one recursive cp -a per top-level entry instead of a per-file shell
    # recursion at every boot (boot-speed; hook still merges through a
    # destination symlink if an unnormalized tree ever slips through).
    for merged in lib bin sbin; do
        if [ -d "${STAGING}/overlay/marock-rootfs/${merged}" ] \
            && [ ! -L "${STAGING}/overlay/marock-rootfs/${merged}" ]; then
            mkdir -p "${STAGING}/overlay/marock-rootfs/usr/${merged}"
            cp -a "${STAGING}/overlay/marock-rootfs/${merged}/." \
                "${STAGING}/overlay/marock-rootfs/usr/${merged}/"
            rm -rf "${STAGING}/overlay/marock-rootfs/${merged}"
        fi
    done
    # Wallpaper PNG is binary (snapshot pushes are text-only):
    # generate it deterministically at build time.
    mkdir -p "${STAGING}/overlay/marock-rootfs/usr/share/backgrounds"
    python3 "${MAROCK_REPO_ROOT}/apps/tools/make-wallpaper.py" \
        "${STAGING}/overlay/marock-rootfs/usr/share/backgrounds/marock-ml.png" >/dev/null
    # Never ship bytecode caches: nondeterministic and stale-prone.
    find "${STAGING}/overlay/marock-rootfs" -type d -name __pycache__ \
        -exec rm -rf {} + 2>/dev/null || true
    find "${STAGING}/overlay/marock-rootfs" -type f -name '*.pyc' -delete
    # Snapshot pushes lose exec bits (files land 100644); restore them
    # for the apps' executables so CI-built images actually run them.
    for bindir in usr/local/bin usr/local/sbin usr/bin usr/sbin; do
        if [ -d "${STAGING}/overlay/marock-rootfs/${bindir}" ]; then
            find "${STAGING}/overlay/marock-rootfs/${bindir}" -type f \
                -exec chmod 755 {} +
        fi
    done
    APPS_EMBEDDED=true
    log "embedded apps/rootfs overlay: $(find "${STAGING}/overlay/marock-rootfs" -type f | wc -l) file(s) at /marock-rootfs"
else
    die "apps/rootfs missing or empty; refusing to build installer without Marock apps overlay (agentd/firewall/apps would silently fail)"
fi
CRYPTSETUP_BIN="$(command -v cryptsetup || true)"
[ -n "${CRYPTSETUP_BIN}" ] || die "cryptsetup not found on build host (apt install cryptsetup-bin)"
VERITYSETUP_BIN="$(command -v veritysetup || true)"
[ -n "${VERITYSETUP_BIN}" ] || die "veritysetup not found on build host (apt install cryptsetup-bin)"
OPENSSL_BIN="$(command -v openssl || true)"
[ -n "${OPENSSL_BIN}" ] || die "openssl not found on build host (apt install openssl)"
# The wizard refuses to provision without Ed25519 support and the
# Secure gate refuses to boot without it; fail the build here rather
# than shipping an installer whose Setup can never succeed.
"${OPENSSL_BIN}" list -public-key-algorithms 2>/dev/null \
    | grep -qi 'ED25519' \
    || die "build-host openssl lacks Ed25519 support"
mkdir -p "${STAGING}/overlay/usr/bin"
cp "${CRYPTSETUP_BIN}" "${STAGING}/overlay/usr/sbin/cryptsetup"
cp "${VERITYSETUP_BIN}" "${STAGING}/overlay/usr/sbin/veritysetup"
cp "${OPENSSL_BIN}" "${STAGING}/overlay/usr/bin/openssl"
# Bundle ONLY libs missing from the Tails initrd (libcryptsetup,
# libargon2, libjson-c, libssl). The pinned Tails 7.19.1 initrd already
# carries libcrypto.so.3 and libdevmapper.so.1.02.1; full ldd closure
# overwrites initrd Debian libc with build-host libc and panics init
# (GLIBC_PRIVATE, QEMU-verified). CI/build host is Debian trixie, the
# same release as the initrd, so these sonames match its libc/OpenSSL.
for libname in libcryptsetup.so.12 libargon2.so.1 libjson-c.so.5 \
    libssl.so.3; do
    libpath=""
    for tool_bin in "${CRYPTSETUP_BIN}" "${VERITYSETUP_BIN}" \
        "${OPENSSL_BIN}"; do
        libpath="$(ldd "${tool_bin}" \
            | awk -v n="${libname}" '$1 == n {print $3}')"
        [ -n "${libpath}" ] && break
    done
    if [ -z "${libpath}" ] || [ ! -f "${libpath}" ]; then
        # Debian trixie libcryptsetup has no libargon2 dependency
        # (internal Argon2); only bundle what the host actually links.
        [ "${libname}" = "libargon2.so.1" ] \
            && { log "libargon2 not linked on this host (internal Argon2); skipping"; continue; }
        die "required library ${libname} not found on build host"
    fi
    cp -L "${libpath}" "${STAGING}/overlay/usr/lib/x86_64-linux-gnu/${libname}"
done
# Tails initrd ships dm-mod but NOT dm-crypt/dm-verity/aes/xts (no
# cryptsetup upstream; QEMU-verified "unknown target type"). Extract
# the signed Debian modules from the verified squashfs into the
# overlay; wizard and secure-unlock insmod them in dependency order.
command -v unsquashfs >/dev/null || die "unsquashfs not found (apt install squashfs-tools)"
KVER="$(unsquashfs -ll "${STAGING}/live/filesystem.squashfs" 2>/dev/null \
    | sed -n 's|.*usr/lib/modules/\([^/]*\)/kernel/drivers/md/dm-crypt\.ko\.xz.*|\1|p' | head -1)"
[ -n "${KVER}" ] || die "dm-crypt module not found in squashfs"
mkdir -p "${STAGING}/modroot"
for mod in \
    "kernel/lib/crypto/gf128mul.ko.xz" \
    "kernel/crypto/crypto_simd.ko.xz" \
    "kernel/crypto/cryptd.ko.xz" \
    "kernel/arch/x86/crypto/aesni-intel.ko.xz" \
    "kernel/crypto/xts.ko.xz" \
    "kernel/drivers/md/dm-bufio.ko.xz" \
    "kernel/drivers/md/dm-crypt.ko.xz" \
    "kernel/lib/reed_solomon/reed_solomon.ko.xz" \
    "kernel/drivers/md/dm-verity.ko.xz"; do
    unsquashfs -d "${STAGING}/modroot" -f "${STAGING}/live/filesystem.squashfs" \
        "usr/lib/modules/${KVER}/${mod}" >/dev/null 2>&1 \
        || die "failed to extract module ${mod}"
    [ -f "${STAGING}/modroot/usr/lib/modules/${KVER}/${mod}" ] \
        || die "module ${mod} missing after extraction"
done
mkdir -p "${STAGING}/overlay/usr/lib/modules/${KVER}"
cp -R "${STAGING}/modroot/usr/lib/modules/${KVER}/kernel" \
    "${STAGING}/overlay/usr/lib/modules/${KVER}/"
# BusyBox insmod cannot decompress .ko.xz (QEMU: Invalid ELF header).
# Decompress to .ko; the Debian module signature survives inside.
command -v xz >/dev/null || die "xz not found (apt install xz-utils)"
find "${STAGING}/overlay/usr/lib/modules" -name '*.ko.xz' -exec xz -d {} +
log "dm-crypt + dm-verity modules bundled for kernel ${KVER}"
# Fail the build if any tool/module the wizard or Secure gate needs
# is absent from the overlay: a missing veritysetup/openssl/module
# would otherwise surface only as a fail-closed Setup/Secure boot on
# the user's USB.
for overlay_tool in usr/sbin/cryptsetup usr/sbin/veritysetup \
    usr/bin/openssl usr/bin/marock-wizard usr/bin/marock-secure-unlock; do
    [ -f "${STAGING}/overlay/${overlay_tool}" ] \
        || die "initramfs overlay missing ${overlay_tool}"
done
for overlay_mod in \
    "kernel/lib/crypto/gf128mul.ko" \
    "kernel/crypto/crypto_simd.ko" \
    "kernel/crypto/cryptd.ko" \
    "kernel/arch/x86/crypto/aesni-intel.ko" \
    "kernel/crypto/xts.ko" \
    "kernel/drivers/md/dm-bufio.ko" \
    "kernel/drivers/md/dm-crypt.ko" \
    "kernel/lib/reed_solomon/reed_solomon.ko" \
    "kernel/drivers/md/dm-verity.ko"; do
    [ -f "${STAGING}/overlay/usr/lib/modules/${KVER}/${overlay_mod}" ] \
        || die "initramfs overlay missing module ${overlay_mod}"
done
chmod 755 "${STAGING}/overlay/usr/bin/marock-wizard" \
          "${STAGING}/overlay/usr/bin/marock-secure-unlock" \
          "${STAGING}/overlay/scripts/init-top/0050-marock-guard" \
          "${STAGING}/overlay/scripts/init-premount/0050-marock" \
          "${STAGING}/overlay/scripts/init-bottom/0060-marock-apps" \
          "${STAGING}/overlay/usr/sbin/cryptsetup" \
          "${STAGING}/overlay/usr/sbin/veritysetup" \
          "${STAGING}/overlay/usr/bin/openssl"
# Bundled shared libs must stay executable in the canonical-mode cpio
# (host cp may land them 0644 under some umasks).
find "${STAGING}/overlay/usr/lib/x86_64-linux-gnu" -maxdepth 1 -type f \
    -exec chmod 755 {} +
# -h: stamp symlinks themselves, not their targets (systemd .wants).
find "${STAGING}/overlay" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
# Same deterministic builder as remaster.sh. GNU cpio --reproducible
# still preserved staging modes and symlink mtimes, so the overlay hash
# depended on checkout umask and build time; make-overlay-cpio.py
# canonicalizes modes/mtimes/uid/gid/order (see its docstring).
python3 "${SCRIPT_DIR}/make-overlay-cpio.py" \
    "${STAGING}/overlay" "${STAGING}/overlay.cpio.gz" \
    --prefix "" --epoch "${SOURCE_DATE_EPOCH}"
cat "${STAGING}/live/initrd.img" "${STAGING}/overlay.cpio.gz" \
    > "${STAGING}/live/initrd-marock.img"
mv "${STAGING}/live/initrd-marock.img" "${STAGING}/live/initrd.img"
log "overlay appended to initrd ($(stat -c %s "${STAGING}/overlay.cpio.gz") bytes)"

# --- grub.cfg: default Marock Normal, timeout 10 ------------------------------
# Clone upstream kernel parameters from the ISO's own grub.cfg so Normal
# Mode preserves upstream behavior exactly.
xorriso -osirrox on -indev "${INPUT}" \
    -extract /EFI/debian/grub/grub.cfg "${STAGING}/upstream-grub.cfg" \
    >/dev/null 2>&1
chmod u+w "${STAGING}/upstream-grub.cfg"
KERNEL_PARAMS="$(awk '/^[[:space:]]*linux[[:space:]]/ {sub(/^[[:space:]]*linux[[:space:]]+\/live\/vmlinuz[[:space:]]*/,""); print; exit}' \
    "${STAGING}/upstream-grub.cfg")"
[ -n "${KERNEL_PARAMS}" ] || die "could not clone kernel params from upstream grub.cfg"
# Drop upstream FSUUID: it arms Tails' init-premount partitioning
# check, which assumes partition 1 is the >=2.5 GiB Tails system
# partition. Our p1 is a 256 MiB ESP and MAROCKLIVE is p2, so the
# check flags "system-partition-not-resized" and Normal Mode stops
# at the partitioning-error screen (Lenovo, CI25). Without FSUUID
# that script skips (ISO-style boot) and live-boot finds MAROCKLIVE
# via live-media=removable. Secure already boots without FSUUID.
KERNEL_PARAMS="$(printf '%s' "${KERNEL_PARAMS}" | sed 's/ FSUUID=[^ ]*//g')"
# Extra kernel hardening for Secure + Setup entries ONLY. Marock Normal
# keeps the upstream parameter line byte-identical (plus marock.mode
# marker) so Normal Mode behavior/fingerprint stays upstream Tails.
# Secure Mode's real kernel line lives in the wizard-generated menu
# inside encrypted BOOT (already carries lockdown=integrity slab_nomerge
# vsyscall=none init_on_free=1); the ESP Secure entry below exports this
# set as a GRUB variable for that menu and documents the full set.
# panic=0: a kernel panic never auto-reboots (fail-closed; no reboot
# loop back into a menu/session). Appended after the cloned upstream
# params, so it wins over any upstream panic= value.
HARDENING_PARAMS="lockdown=integrity iommu=force init_on_free=1 slab_nomerge pti=on vsyscall=none debugfs=off panic=0"

write_grub_cfg() {
    cat <<EOF
# Marock Linux ${VERSION} installer — ESP grub.cfg.
# Default entry is Marock Normal (Mario requirement); timeout 10 s leaves
# time to choose Secure Mode or First-Boot Setup. Secure entry works only
# after the wizard has provisioned encrypted BOOT (UUID placeholder is
# replaced by the wizard). Secure Boot NOT claimed (MOK not enrolled).
# Normal entry = upstream params + marock.mode marker only; Secure/Setup
# add kernel hardening. Marock apps (GNOME menu + ML wallpaper) install
# into the live session in both modes from the initrd; Normal Mode never
# unlocks the encrypted partitions.
insmod part_gpt
insmod fat
insmod ext2
insmod cryptodisk
insmod luks2
insmod gcry_rijndael
insmod gcry_sha512
insmod gcry_sha256
loadfont unicode
set timeout=10
set timeout_style=menu
set default="marock-normal"

menuentry "Marock Linux (Normal Mode)" --id marock-normal --class marock {
    echo "Marock Normal Mode: upstream Tails behavior preserved."
    search --no-floppy --label MAROCKLIVE --set=root
    probe --set rootuuid --fs-uuid (\$root)
    linux /live/vmlinuz ${KERNEL_PARAMS} marock.mode=normal
    initrd /live/initrd.img
}
menuentry "Marock Linux (Secure Mode)" --id marock-secure --class marock {
    echo "Marock Secure Mode: TTY password prompt unlocks encrypted BOOT."
    echo "If setup has not run yet, choose First-Boot Setup instead."
    # Kernel hardening set for the BOOT menu's Secure entry (the kernel
    # line itself is generated by the wizard inside encrypted BOOT).
    set marock_hardening="${HARDENING_PARAMS}"
    export marock_hardening
    if cryptomount -u MAROCK_BOOT_UUID; then
        set root=(crypto0)
        configfile /grub/grub.cfg
    fi
    echo "Encrypted BOOT unlock failed or not provisioned yet."
    echo "Returning to menu in 5 seconds..."
    sleep 5
}
menuentry "Marock First-Boot Setup (TTY wizard - creates boot password)" --id marock-setup --class marock {
    echo "First-boot setup: TTY wizard before the OS provisions"
    echo "encrypted BOOT + SYSTEM in the free space of this USB."
    search --no-floppy --label MAROCKLIVE --set=root
    probe --set rootuuid --fs-uuid (\$root)
    linux /live/vmlinuz ${KERNEL_PARAMS} ${HARDENING_PARAMS} marock.mode=setup
    initrd /live/initrd.img
}
menuentry "Power off" --id marock-off {
    halt
}
EOF
}
mkdir -p "${STAGING}/esp/EFI/debian/grub"
write_grub_cfg > "${STAGING}/esp/EFI/debian/grub/grub.cfg"
cp "${STAGING}/esp/EFI/debian/grub/grub.cfg" "${STAGING}/esp/EFI/debian/grub.cfg"
grep -q 'set default="marock-normal"' "${STAGING}/esp/EFI/debian/grub/grub.cfg" \
    || die "grub.cfg default is not marock-normal"
log "grub.cfg written: default=marock-normal timeout=10"

# --- marock payload on live partition -----------------------------------------
mkdir -p "${STAGING}/payload/marock"
cp "${MAROCK_BUILD_DIR}/installer/security-policy.json" \
   "${STAGING}/payload/marock/security-policy.json"
cat > "${STAGING}/payload/marock/README.marock" <<EOF
MAROCK LINUX ${VERSION} installer USB (EXPERIMENTAL, not audited)
==================================================================
Flash with Rufus (DD mode) or balenaEtcher to a 16+ GiB USB stick.
Boot UEFI, choose "Marock First-Boot Setup" once: the TTY wizard runs
before the OS, creates your single boot password, and provisions
encrypted BOOT + SYSTEM LUKS2 partitions in the free space of the stick.
After that, "Marock Linux (Secure Mode)" asks the password in a TTY
prompt (GRUB cryptodisk) before the menu. Default entry is Normal Mode
(upstream Tails behavior). Secure Boot is NOT claimed until the Marock
MOK key is enrolled. Base: Tails ${TAILS_VERSION} sha256=${TAILS_ISO_SHA256}
EOF
python3 "${SCRIPT_DIR}/make-sbom.py" --strict --root "${MAROCK_REPO_ROOT}" \
    --out "${STAGING}/payload/marock/sbom.json"
log "SBOM written to payload marock/sbom.json"
jq -n -S --arg version "${VERSION}" --arg tails "${TAILS_VERSION}" \
    --arg source_sha256 "${input_sha256}" \
    --argjson epoch "${SOURCE_DATE_EPOCH}" \
    --argjson apps_embedded "${APPS_EMBEDDED}" \
    '{marock_version:$version, channel:"experimental", base:{product:"Tails",
      version:$tails, source_sha256:$source_sha256}, source_date_epoch:$epoch,
      apps_rootfs_embedded:$apps_embedded,
      grub_default:"marock-normal", grub_timeout_seconds:10,
      secure_boot:"not claimed: MOK not enrolled; see boot/uefi/README.md",
      layout:"p1 ESP FAT32, p2 MAROCKLIVE FAT32, free space for wizard-provisioned LUKS2 BOOT+SYSTEM"}' \
    > "${STAGING}/payload/marock/manifest.json"
find "${STAGING}/esp" "${STAGING}/live" "${STAGING}/payload" \
    -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

# --- FAT partition images via mtools -------------------------------------------
# mtools honors SOURCE_DATE_EPOCH for created directory/file timestamps
# (exported by config.env). Directory-entry ORDER is the remaining FAT
# variable: mcopy -s walks readdir order, which differs per host, so
# copy trees entry-by-entry in LC_ALL=C sorted order instead.
copy_tree_sorted() {  # IMG SRC_DIR DEST_DIR(::/ or ::)
    local img="$1" src="$2" dest="$3" entry rel list
    # Temp list file, not process substitution: /dev/fd is absent in
    # some build chroots and the build must not depend on it.
    list="$(mktemp)"
    find "${src}" -mindepth 1 -print0 | LC_ALL=C sort -z > "${list}"
    while IFS= read -r -d '' entry; do
        rel="${entry#"${src}"/}"
        if [ -d "${entry}" ]; then
            mmd -i "${img}" "${dest}${rel}" 2>/dev/null || true
        elif [ "${rel}" = "${rel%/*}" ]; then
            mcopy -i "${img}" "${entry}" "${dest}"
        else
            mcopy -i "${img}" "${entry}" "${dest}${rel%/*}/"
        fi
    done < "${list}"
    rm -f "${list}"
}
log "disk: $(df -h . | tail -1)"
log "building ESP FAT32 image (${ESP_MIB} MiB)"
truncate -s "${ESP_MIB}M" "${STAGING}/esp.img"
mformat -i "${STAGING}/esp.img" -F -v MAROCKESP -N 4d41524f ::
mmd -i "${STAGING}/esp.img" ::EFI
copy_tree_sorted "${STAGING}/esp.img" "${STAGING}/esp/EFI" "::EFI/"
log "building MAROCKLIVE FAT32 image (${LIVE_MIB} MiB)"
truncate -s "${LIVE_MIB}M" "${STAGING}/live.img"
# Serial 4d41524c => blkid UUID is the SHORT FAT form "4D41-524C"
# (XXXX-XXXX), never a long 8-4-4-4-12 UUID. Consumers that record it
# (marock-secure-unlock devices-already-tried-to-mount) must accept
# the short form; demanding is_uuid there killed Secure on the real
# provisioned layout (audit 300 / grietas G-31).
mformat -i "${STAGING}/live.img" -F -v MAROCKLIVE -N 4d41524c ::
mmd -i "${STAGING}/live.img" ::live
mcopy -i "${STAGING}/live.img" "${STAGING}/live/vmlinuz" ::live/
mcopy -i "${STAGING}/live.img" "${STAGING}/live/initrd.img" ::live/
mcopy -i "${STAGING}/live.img" "${STAGING}/live/filesystem.squashfs" ::live/
mmd -i "${STAGING}/live.img" ::marock
copy_tree_sorted "${STAGING}/live.img" "${STAGING}/payload/marock" "::marock/"
# Free staging copies before final assembly (CI disk budget).
rm -rf "${STAGING}/live" "${STAGING}/esp" "${STAGING}/payload" "${STAGING}/modroot" "${STAGING}/overlay"

# --- GPT assembly (fixed GUIDs for determinism) --------------------------------
ESP_GUID="C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
LINUX_FS_GUID="0FC63DAF-8483-4772-8E79-3D69D8477DE4"
spec_json="$(jq -n \
    --arg esp_guid "${ESP_GUID}" --arg fs_guid "${LINUX_FS_GUID}" \
    --argjson esp "${ESP_MIB}" --argjson live "${LIVE_MIB}" \
    '{disk_guid:"4d61726f-636b-4000-8000-000000000200",
      partitions:[
        {name:"MAROCK-ESP", type_guid:$esp_guid, size_mib:$esp,
         unique_guid:"4d61726f-636b-4000-8000-000000000201"},
        {name:"MAROCK-LIVE", type_guid:$fs_guid, size_mib:$live,
         unique_guid:"4d61726f-636b-4000-8000-000000000202"}]}')"
# Never truncate through a planted symlink and never reuse a stale
# .tmp: truncate to the same size would keep old bytes in the gaps
# (nondeterministic image, possible previous-build data leak).
[ ! -L "${OUTPUT}.tmp" ] || die "refusing symlinked output tmp: ${OUTPUT}.tmp"
rm -f -- "${OUTPUT}.tmp"
truncate -s "${TOTAL_MIB}M" "${OUTPUT}.tmp"
layout_json="$(printf '%s' "${spec_json}" \
    | python3 "${MAROCK_BUILD_DIR}/installer/make-gpt.py" "${OUTPUT}.tmp")"
for idx in 0 1; do
    offset_mib="$(printf '%s' "${layout_json}" \
        | jq -r ".partitions[${idx}].offset_bytes / 1048576")"
    # dd seek= is in MiB here: a non-integral offset would silently
    # misplace a partition (or fail obscurely). Fail closed instead.
    case "${offset_mib}" in
        ''|*[!0-9]*) die "partition ${idx} offset is not a whole MiB: '${offset_mib}'" ;;
    esac
    part_img="${STAGING}/esp.img"; [ "${idx}" = "1" ] && part_img="${STAGING}/live.img"
    dd if="${part_img}" of="${OUTPUT}.tmp" bs=1M seek="${offset_mib}" \
        conv=notrunc,sparse status=none
done
mv -- "${OUTPUT}.tmp" "${OUTPUT}"

output_sha256="$(sha256_of "${OUTPUT}")"
printf '%s  %s\n' "${output_sha256}" "$(basename -- "${OUTPUT}")" > "${OUTPUT}.sha256"
jq -n -S --arg output "$(basename -- "${OUTPUT}")" \
    --arg output_sha256 "${output_sha256}" \
    --argjson output_size "$(stat -c %s -- "${OUTPUT}")" \
    --arg source_sha256 "${input_sha256}" \
    --arg version "${VERSION}" \
    --argjson epoch "${SOURCE_DATE_EPOCH}" \
    '{output:$output, output_sha256:$output_sha256, output_size:$output_size,
      marock_version:$version, source_sha256:$source_sha256,
      source_date_epoch:$epoch, grub_default:"marock-normal"}' \
    > "${OUTPUT}.build.json"
log "built ${OUTPUT}"
log "sha256=${output_sha256} size=$(stat -c %s -- "${OUTPUT}")"
