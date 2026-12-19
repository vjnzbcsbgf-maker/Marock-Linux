#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Provision the installed Marock USB layout (BASELINE amendments v2-v5):
#
#   p1 ESP        FAT32, clear, minimal signed stage-0 stub only
#                 (shim + MOK-signed GRUB, embedded config, cryptodisk)
#   p2 BOOT       LUKS2 encrypted: kernel, initramfs, signed manifest,
#                 GRUB menu (locked), security policy, and the random
#                 SYSTEM keyfile. Slot 0: PBKDF2 calibrated ~2 s on the
#                 machine running this script (the target, via the wizard)
#                 because GRUB cryptodisk cannot do Argon2id. Slot 1:
#                 Argon2id, same single boot passphrase, for
#                 initramfs/recovery unlock paths.
#   p3 SYSTEM     LUKS2 Argon2id, unlocked by the random keyfile from
#                 inside BOOT (single-key design; passphrase never on the
#                 kernel cmdline). Optional offline recovery slot.
#   p4 PERSIST    optional LUKS2, own separate passphrase, off by default.
#
# Passphrases arrive on stdin, one per line, in this order:
#   boot, [recovery if --with-recovery], [persistence if size > 0]
# They never appear in argv/env. Temporary key files live in /dev/shm
# (0600) and are shredded on exit.
#
# Default is --dry-run. Real work needs --execute plus, for a block
# device, --confirm-destroy=<exact device>. Populating the BOOT
# filesystem needs root + device-mapper (true on the target at first
# boot; NOT true in this workspace VM, where --allow-test-params +
# --skip-boot-population produce a clearly-labeled test image instead).
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: provision-installed-usb.sh (--image FILE | --device /dev/sdX) [options]

  --dry-run                  default: print plan, write nothing
  --execute                  actually provision
  --force                    overwrite existing --image file
  --confirm-destroy=PATH     required for --device; must equal the device
  --esp-mib N                default 256
  --boot-mib N               default 512
  --system-mib N             default 4096
  --persistence-mib N        default 0 (off; own passphrase if > 0)
  --with-recovery            add offline recovery slot to SYSTEM
                             (mandatory before TPM2 sealing)
  --stage0-dir DIR           signed stage-0 stub tree to copy onto ESP
                             (shim/GRUB from Agents 05/06); without it the
                             ESP gets a warning README and is NOT bootable
  --payload-from-iso ISO     extract /live/vmlinuz + /live/initrd.img into BOOT
  --boot-payload-dir DIR     extra files copied into BOOT root (manifest etc.)
  --allow-test-params        weak KDF + small sizes; --image only, test only
  --skip-boot-population     do not open/populate BOOT fs; only with
                             --allow-test-params (no device-mapper in VM)
EOF
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../scripts/common.sh
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/../scripts/common.sh"

TARGET_IMAGE="" TARGET_DEVICE="" EXECUTE=0 FORCE=0 CONFIRM_DESTROY=""
ESP_MIB=256 BOOT_MIB=512 SYSTEM_MIB=4096 PERSIST_MIB=0
WITH_RECOVERY=0 STAGE0_DIR="" PAYLOAD_ISO="" BOOT_PAYLOAD_DIR=""
ALLOW_TEST=0 SKIP_BOOT_POP=0
parse_common_flags "$@"
args=("${REMAINING_ARGS[@]}")
i=0
while [ "${i}" -lt "${#args[@]}" ]; do
    case "${args[${i}]}" in
        --execute) EXECUTE=1 ;;
        --force) FORCE=1 ;;
        --with-recovery) WITH_RECOVERY=1 ;;
        --allow-test-params) ALLOW_TEST=1 ;;
        --skip-boot-population) SKIP_BOOT_POP=1 ;;
        --image) i=$((i + 1)); TARGET_IMAGE="${args[${i}]:?--image needs a path}" ;;
        --device) i=$((i + 1)); TARGET_DEVICE="${args[${i}]:?--device needs a path}" ;;
        --confirm-destroy=*) CONFIRM_DESTROY="${args[${i}]#--confirm-destroy=}" ;;
        --esp-mib) i=$((i + 1)); ESP_MIB="${args[${i}]:?}" ;;
        --boot-mib) i=$((i + 1)); BOOT_MIB="${args[${i}]:?}" ;;
        --system-mib) i=$((i + 1)); SYSTEM_MIB="${args[${i}]:?}" ;;
        --persistence-mib) i=$((i + 1)); PERSIST_MIB="${args[${i}]:?}" ;;
        --stage0-dir) i=$((i + 1)); STAGE0_DIR="${args[${i}]:?}" ;;
        --payload-from-iso) i=$((i + 1)); PAYLOAD_ISO="${args[${i}]:?}" ;;
        --boot-payload-dir) i=$((i + 1)); BOOT_PAYLOAD_DIR="${args[${i}]:?}" ;;
        *) die "unknown argument: ${args[${i}]} (see --help)" ;;
    esac
    i=$((i + 1))
done

if [ -z "${TARGET_IMAGE}" ] && [ -z "${TARGET_DEVICE}" ]; then
    if [ "${EXECUTE}" = "0" ] || [ "${DRY_RUN}" = "1" ]; then
        # Bare --dry-run (CI harness): plan with default target, touch nothing.
        TARGET_IMAGE="build/out/marock-installed-usb.img"
    else
        die "one of --image or --device is required"
    fi
fi
[ -z "${TARGET_IMAGE}" ] || [ -z "${TARGET_DEVICE}" ] \
    || die "--image and --device are mutually exclusive"
if [ "${ALLOW_TEST}" = "1" ] && [ -n "${TARGET_DEVICE}" ]; then
    die "--allow-test-params is forbidden on a real device"
fi
if [ "${SKIP_BOOT_POP}" = "1" ] && [ "${ALLOW_TEST}" = "0" ]; then
    die "--skip-boot-population only with --allow-test-params (test images)"
fi

TOTAL_MIB=$((ESP_MIB + BOOT_MIB + SYSTEM_MIB + PERSIST_MIB + 8))
target_desc="${TARGET_IMAGE:-${TARGET_DEVICE}}"

if [ "${EXECUTE}" = "0" ] || [ "${DRY_RUN}" = "1" ]; then
    log "PLAN (dry-run): provision ${target_desc} (~${TOTAL_MIB} MiB)"
    log "  p1 ESP ${ESP_MIB}MiB FAT32 stage-0 stub ${STAGE0_DIR:-(none: NOT bootable)}"
    log "  p2 BOOT ${BOOT_MIB}MiB LUKS2 PBKDF2 2M-iter + Argon2id slot, menu lock, system keyfile inside"
    log "  p3 SYSTEM ${SYSTEM_MIB}MiB LUKS2 Argon2id keyfile slot$([ "${WITH_RECOVERY}" = "1" ] && echo ' + recovery slot')"
    if [ "${PERSIST_MIB}" -gt 0 ]; then
        log "  p4 PERSIST ${PERSIST_MIB}MiB LUKS2 own passphrase"
    else
        log "  persistence: off (default)"
    fi
    log "  passphrases via stdin lines: boot$([ "${WITH_RECOVERY}" = "1" ] && echo ', recovery')$([ "${PERSIST_MIB}" -gt 0 ] && echo ', persistence')"
    exit 0
fi

require_cmd cryptsetup python3 jq mformat mcopy mmd dd truncate sha256sum
[ -n "${TARGET_DEVICE}" ] && require_cmd blockdev

if [ -n "${TARGET_DEVICE}" ]; then
    [ "$(id -u)" = "0" ] || die "--device provisioning needs root"
    [ -b "${TARGET_DEVICE}" ] || die "not a block device: ${TARGET_DEVICE}"
    [ "${CONFIRM_DESTROY}" = "${TARGET_DEVICE}" ] \
        || die "--confirm-destroy must exactly equal ${TARGET_DEVICE}"
    if grep -q "^${TARGET_DEVICE}" /proc/mounts; then
        die "${TARGET_DEVICE} (or a partition) is mounted; refusing"
    fi
    dev_bytes="$(blockdev --getsize64 "${TARGET_DEVICE}")"
    [ "${dev_bytes}" -ge $((TOTAL_MIB * 1024 * 1024)) ] \
        || die "device too small: ${dev_bytes} bytes < ${TOTAL_MIB} MiB layout"
fi
if [ -n "${TARGET_IMAGE}" ] && [ -e "${TARGET_IMAGE}" ] && [ "${FORCE}" = "0" ]; then
    die "image exists: ${TARGET_IMAGE} (use --force)"
fi

# --- read passphrases from stdin (never argv/env) ---------------------------
IFS= read -r boot_pass || die "missing boot passphrase on stdin line 1"
recovery_pass="" persist_pass=""
if [ "${WITH_RECOVERY}" = "1" ]; then
    IFS= read -r recovery_pass || die "missing recovery passphrase on stdin"
fi
if [ "${PERSIST_MIB}" -gt 0 ]; then
    IFS= read -r persist_pass || die "missing persistence passphrase on stdin"
    [ "${persist_pass}" != "${boot_pass}" ] \
        || die "persistence passphrase must differ from the boot key (v4)"
fi
[ "${#boot_pass}" -ge 14 ] || die "boot passphrase too short (<14); wizard enforces strength"

WORK="$(mktemp -d /dev/shm/marock-provision.XXXXXX)"
chmod 700 "${WORK}"
cleanup() {
    # Shred secret-bearing temp files; keep nothing in plaintext.
    find "${WORK}" -type f -exec shred -u {} + 2>/dev/null || true
    rm -rf -- "${WORK}"
    unset boot_pass recovery_pass persist_pass
}
trap cleanup EXIT

# KDF parameters: production vs clearly-fenced test values.
if [ "${ALLOW_TEST}" = "1" ]; then
    warn "TEST PARAMS: weak KDF, image is NOT for real use"
    BOOT_PBKDF2_ARGS=(--pbkdf pbkdf2 --hash sha512 --pbkdf-force-iterations 1000)
    ARGON_ARGS=(--pbkdf argon2id --pbkdf-memory 32768 --pbkdf-parallel 1 --iter-time 100)
    MENU_PBKDF2_ITER=100000
else
    # Deterministic floors, not --iter-time calibration: provisioning
    # on a slow CPU must never mint a weak slot (docs/product/luks.md).
    BOOT_PBKDF2_ARGS=(--pbkdf pbkdf2 --hash sha512 --pbkdf-force-iterations 2000000)
    ARGON_ARGS=(--pbkdf argon2id --pbkdf-memory 524288 --pbkdf-parallel 4 --pbkdf-force-iterations 4)
    MENU_PBKDF2_ITER=600000
fi
LUKS_COMMON=(--type luks2 --cipher aes-xts-plain64 --key-size 512 --hash sha512 --batch-mode)

printf '%s' "${boot_pass}" >"${WORK}/boot.key"
chmod 600 "${WORK}/boot.key"
head -c 1 /dev/random >/dev/null 2>&1 \
    || die "kernel entropy unavailable (/dev/random); refusing to mint keyfile"
head -c 64 /dev/urandom >"${WORK}/system.keyfile"
chmod 600 "${WORK}/system.keyfile"
[ "$(wc -c <"${WORK}/system.keyfile")" -eq 64 ] || die "keyfile generation failed"

# --- partition images ---------------------------------------------------------
log "creating partition images in tmpfs workdir"
truncate -s "${ESP_MIB}M" "${WORK}/esp.img"
truncate -s "${BOOT_MIB}M" "${WORK}/boot.img"
truncate -s "${SYSTEM_MIB}M" "${WORK}/system.img"
[ "${PERSIST_MIB}" -gt 0 ] && truncate -s "${PERSIST_MIB}M" "${WORK}/persist.img"

log "formatting BOOT LUKS2 (PBKDF2 slot for GRUB cryptodisk)"
cryptsetup luksFormat "${LUKS_COMMON[@]}" "${BOOT_PBKDF2_ARGS[@]}" \
    --sector-size 512 \
    --label marock-boot --subsystem marock-secure-v1 \
    --key-file "${WORK}/boot.key" "${WORK}/boot.img"
log "adding Argon2id slot to BOOT (same single passphrase)"
cryptsetup luksAddKey "${ARGON_ARGS[@]}" --key-file "${WORK}/boot.key" \
    "${WORK}/boot.img" "${WORK}/boot.key"
boot_uuid="$(cryptsetup luksUUID "${WORK}/boot.img")"

log "formatting SYSTEM LUKS2 (Argon2id, random keyfile slot)"
cryptsetup luksFormat "${LUKS_COMMON[@]}" "${ARGON_ARGS[@]}" \
    --sector-size 4096 \
    --label marock-system --subsystem marock-secure-v1 \
    --key-file "${WORK}/system.keyfile" --keyfile-size 64 "${WORK}/system.img"
system_uuid="$(cryptsetup luksUUID "${WORK}/system.img")"
if [ "${WITH_RECOVERY}" = "1" ]; then
    printf '%s' "${recovery_pass}" >"${WORK}/recovery.key"
    chmod 600 "${WORK}/recovery.key"
    log "adding offline recovery slots to BOOT (PBKDF2, GRUB-usable) and SYSTEM"
    cryptsetup luksAddKey "${BOOT_PBKDF2_ARGS[@]}" --key-file "${WORK}/boot.key" \
        "${WORK}/boot.img" "${WORK}/recovery.key"
    cryptsetup luksAddKey "${ARGON_ARGS[@]}" --key-file "${WORK}/system.keyfile" --keyfile-size 64 \
        "${WORK}/system.img" "${WORK}/recovery.key"
fi

persist_uuid=""
if [ "${PERSIST_MIB}" -gt 0 ]; then
    printf '%s' "${persist_pass}" >"${WORK}/persist.key"
    chmod 600 "${WORK}/persist.key"
    log "formatting PERSISTENCE LUKS2 (own passphrase)"
    cryptsetup luksFormat "${LUKS_COMMON[@]}" "${ARGON_ARGS[@]}" \
        --sector-size 4096 \
        --label marock-persistence --subsystem marock-secure-v1 \
        --key-file "${WORK}/persist.key" "${WORK}/persist.img"
    persist_uuid="$(cryptsetup luksUUID "${WORK}/persist.img")"
fi

# --- BOOT payload staging -----------------------------------------------------
STAGE="${WORK}/boot-staging"
mkdir -p "${STAGE}/grub"
menu_hash="$(printf '%s\n' "${boot_pass}" \
    | python3 "${SCRIPT_DIR}/grub-pbkdf2-hash.py" --iterations "${MENU_PBKDF2_ITER}")"
cat >"${STAGE}/grub/grub.cfg" <<EOF
# Marock GRUB menu — lives INSIDE the encrypted BOOT partition (v3/v4).
# Menu lock: editing entries (e) or opening a shell requires the superuser
# password (same single boot key, PBKDF2 hash below). Entries are
# --unrestricted so booting does not prompt twice after cryptodisk unlock.
set superusers="marock"
password_pbkdf2 marock ${menu_hash}
set timeout=5
set default=0

menuentry "Marock Linux — Secure Mode" --unrestricted --class marock {
    echo "Marock Secure Mode: initramfs will verify signed manifest + dm-verity,"
    echo "then unlock SYSTEM with the keyfile from this encrypted BOOT partition."
    linux /vmlinuz boot=live config nopersistence noprompt timezone=Etc/UTC splash noautologin module=Tails slab_nomerge slub_debug=FZ mce=0 vsyscall=none init_on_free=1 mds=full,nosmt page_alloc.shuffle=1 randomize_kstack_offset=on efi_pstore.pstore_disable=1 erst_disable spec_store_bypass_disable=on systemd.condition_needs_update=no proc_mem.force_override=ptrace lockdown=integrity iommu=force pti=on debugfs=off panic=0 marock.mode=secure marock.system_uuid=${system_uuid} marock.require_verity=1 marock.require_manifest=1 quiet
    initrd /initrd.img
}
menuentry "Marock Linux — Normal Mode (upstream Tails behavior)" --unrestricted --class marock {
    linux /vmlinuz boot=live config live-media=removable nopersistence noprompt timezone=Etc/UTC splash noautologin module=Tails slab_nomerge slub_debug=FZ mce=0 vsyscall=none init_on_free=1 mds=full,nosmt page_alloc.shuffle=1 randomize_kstack_offset=on efi_pstore.pstore_disable=1 erst_disable spec_store_bypass_disable=on systemd.condition_needs_update=no proc_mem.force_override=ptrace marock.mode=normal quiet
    initrd /initrd.img
}
# No rescue shell entry, by design. Power off is the only other action.
menuentry "Power off" --unrestricted {
    halt
}
EOF
cp -- "${SCRIPT_DIR}/security-policy.json" "${STAGE}/security-policy.json"
cp -- "${WORK}/system.keyfile" "${STAGE}/system.keyfile"
chmod 600 "${STAGE}/system.keyfile"
if [ -n "${PAYLOAD_ISO}" ]; then
    require_cmd xorriso
    log "extracting kernel/initramfs from ${PAYLOAD_ISO} into BOOT staging"
    xorriso -osirrox on -indev "${PAYLOAD_ISO}" \
        -extract /live/vmlinuz "${STAGE}/vmlinuz" \
        -extract /live/initrd.img "${STAGE}/initrd.img" >/dev/null 2>&1
    chmod 644 "${STAGE}/vmlinuz" "${STAGE}/initrd.img"
fi
if [ -n "${BOOT_PAYLOAD_DIR}" ]; then
    cp -R --preserve=mode "${BOOT_PAYLOAD_DIR}/." "${STAGE}/"
fi

if [ "${SKIP_BOOT_POP}" = "1" ]; then
    warn "skipping BOOT population (test image; BOOT fs intentionally empty)"
    # Preserve staging (minus keyfile) next to the image for inspection.
    if [ -n "${TARGET_IMAGE}" ]; then
        rm -rf -- "${TARGET_IMAGE}.boot-staging"
        mkdir -p "${TARGET_IMAGE}.boot-staging"
        cp -R "${STAGE}/." "${TARGET_IMAGE}.boot-staging/"
        shred -u "${TARGET_IMAGE}.boot-staging/system.keyfile"
        log "boot staging (keyfile shredded) at ${TARGET_IMAGE}.boot-staging"
    fi
else
    [ "$(id -u)" = "0" ] || die "BOOT population needs root (device-mapper + mount)"
    log "populating encrypted BOOT filesystem (ext4, GRUB-readable features)"
    cryptsetup luksOpen --key-file "${WORK}/boot.key" \
        "${WORK}/boot.img" marock-boot-provision \
        || die "luksOpen failed (device-mapper unavailable? run on target)"
    # shellcheck disable=SC2064
    trap "cryptsetup luksClose marock-boot-provision 2>/dev/null || true; cleanup" EXIT
    mkfs.ext4 -q -L MAROCK-BOOT -O '^64bit,^metadata_csum,^has_journal' \
        /dev/mapper/marock-boot-provision
    mkdir -p "${WORK}/mnt"
    mount /dev/mapper/marock-boot-provision "${WORK}/mnt"
    cp -R --preserve=mode "${STAGE}/." "${WORK}/mnt/"
    chmod 600 "${WORK}/mnt/system.keyfile"
    sync
    umount "${WORK}/mnt"
    cryptsetup luksClose marock-boot-provision
    trap cleanup EXIT
fi

# --- ESP ----------------------------------------------------------------------
log "building ESP FAT32 image"
mformat -i "${WORK}/esp.img" -F -v MAROCKESP ::
# Stage-0 embedded config (reference copy; the trusted copy is embedded in
# the signed GRUB binary by Agents 05/06 — an external cfg is never trusted).
cat >"${WORK}/stage0-embedded.cfg" <<EOF
# Marock stage-0 embedded config (template rendered at provision time).
# Embedded in MOK-signed GRUB; cryptodisk modules compiled in. Fail-closed:
# no rescue shell, no fallback. Wrong password: GRUB cryptomount retries,
# then this config powers off.
insmod part_gpt
insmod cryptodisk
insmod luks2
insmod gcry_rijndael
insmod gcry_sha512
insmod gcry_sha256
insmod ext2
set timeout=0
if cryptomount -u ${boot_uuid}; then
    set root=(crypto0)
    configfile /grub/grub.cfg
fi
echo "Marock: encrypted BOOT unlock failed. Powering off."
sleep 3
halt
EOF
if [ -n "${STAGE0_DIR}" ]; then
    [ -d "${STAGE0_DIR}" ] || die "stage0 dir not found: ${STAGE0_DIR}"
    (cd "${STAGE0_DIR}" && find . -type d | while IFS= read -r d; do
        [ "${d}" = "." ] || mmd -i "${WORK}/esp.img" "::${d#.}" 2>/dev/null || true
    done)
    (cd "${STAGE0_DIR}" && find . -type f | while IFS= read -r f; do
        mcopy -i "${WORK}/esp.img" "${f}" "::${f#.}"
    done)
    log "copied signed stage-0 stub from ${STAGE0_DIR}"
else
    warn "no --stage0-dir: ESP is NOT bootable until Agents 05/06 signed stub is installed"
    printf '%s\n' "MAROCK ESP: stage-0 signed stub not yet installed." \
        "See build/installer/README.md. This medium does not boot yet." \
        >"${WORK}/README.txt"
    mcopy -i "${WORK}/esp.img" "${WORK}/README.txt" ::README.txt
fi
mcopy -i "${WORK}/esp.img" "${WORK}/stage0-embedded.cfg" ::stage0-embedded.cfg

# --- GPT + assembly -------------------------------------------------------------
ESP_GUID="C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
LUKS_GUID="CA7D7CCB-63ED-4C53-861C-17425360584F"
uuid() { python3 -c 'import uuid; print(uuid.uuid4())'; }
parts_json="$(jq -n \
    --arg esp_guid "${ESP_GUID}" --arg luks_guid "${LUKS_GUID}" \
    --argjson esp "${ESP_MIB}" --argjson boot "${BOOT_MIB}" \
    --argjson system "${SYSTEM_MIB}" --argjson persist "${PERSIST_MIB}" \
    --arg u1 "$(uuid)" --arg u2 "$(uuid)" --arg u3 "$(uuid)" --arg u4 "$(uuid)" \
    '[{name:"MAROCK-ESP",type_guid:$esp_guid,size_mib:$esp,unique_guid:$u1},
      {name:"MAROCK-BOOT",type_guid:$luks_guid,size_mib:$boot,unique_guid:$u2},
      {name:"MAROCK-SYSTEM",type_guid:$luks_guid,size_mib:$system,unique_guid:$u3}]
     + (if $persist > 0 then [{name:"MAROCK-PERSIST",type_guid:$luks_guid,
          size_mib:$persist,unique_guid:$u4}] else [] end)')"
spec_json="$(jq -n --arg disk "$(uuid)" --argjson parts "${parts_json}" \
    '{disk_guid:$disk, partitions:$parts}')"

if [ -n "${TARGET_IMAGE}" ]; then
    truncate -s "${TOTAL_MIB}M" "${TARGET_IMAGE}"
    layout_json="$(printf '%s' "${spec_json}" \
        | python3 "${SCRIPT_DIR}/make-gpt.py" "${TARGET_IMAGE}")"
    dest="${TARGET_IMAGE}"
else
    layout_json="$(printf '%s' "${spec_json}" \
        | python3 "${SCRIPT_DIR}/make-gpt.py" "${TARGET_DEVICE}" \
            --size-bytes "${dev_bytes}")"
    dest="${TARGET_DEVICE}"
fi

write_part() { # img index
    local img="$1" idx="$2" offset_mib
    offset_mib="$(printf '%s' "${layout_json}" \
        | jq -r ".partitions[${idx}].offset_bytes / 1048576")"
    log "writing partition $((idx + 1)) at ${offset_mib} MiB"
    dd if="${img}" of="${dest}" bs=1M seek="${offset_mib}" conv=notrunc status=none
}
write_part "${WORK}/esp.img" 0
write_part "${WORK}/boot.img" 1
write_part "${WORK}/system.img" 2
[ "${PERSIST_MIB}" -gt 0 ] && write_part "${WORK}/persist.img" 3
sync

layout_out="${dest}.layout.json"
[ -n "${TARGET_DEVICE}" ] && layout_out="${WORK}/layout.json"
printf '%s\n' "${layout_json}" | jq \
    --arg boot_uuid "${boot_uuid}" --arg system_uuid "${system_uuid}" \
    --arg persist_uuid "${persist_uuid}" \
    --argjson test_params "$([ "${ALLOW_TEST}" = "1" ] && echo true || echo false)" \
    '. + {luks_uuids:{boot:$boot_uuid, system:$system_uuid, persistence:$persist_uuid},
          test_params:$test_params,
          tpm2_sealing:"optional-recommended; enroll on target with systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=0,2,4,7 after recovery slot exists (Agents 07/08 own exact PCR policy)"}' \
    >"${layout_out}"
log "provisioned ${dest}"
log "BOOT LUKS UUID ${boot_uuid}; SYSTEM LUKS UUID ${system_uuid}"
[ -n "${TARGET_IMAGE}" ] && log "layout: ${layout_out}"
warn "single-key design: whoever learns the boot password and has the USB can boot the system (v4). Persistence keeps its own passphrase."
