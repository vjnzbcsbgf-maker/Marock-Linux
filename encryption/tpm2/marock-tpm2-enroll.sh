#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — optional TPM2 PCR sealing enrollment (mejora 33/80).
#
# Enrolls an ADDITIONAL TPM2 keyslot (systemd-cryptenroll token) on the
# LUKS2 SYSTEM partition, sealed to a PCR policy (default 0,2,4,7:
# firmware code, option ROMs/drivers, boot manager, Secure Boot state).
# It never removes or replaces the keyfile slot inside encrypted BOOT,
# and it never touches the recovery slot.
#
# Hard rules (fail-closed):
#   * No TPM2 device            -> refuse, in dry-run and execute alike.
#   * No verified recovery slot -> refuse. The recovery passphrase must
#     be supplied as a 0600 key file and must actually unlock the target
#     (cryptsetup open --test-passphrase) before enrollment. There is no
#     flag to skip this: TPM binding without recovery = data loss on the
#     first firmware/GRUB/Secure-Boot change.
#   * Target must be LUKS2 with the expected label (marock-system).
#   * An existing TPM2 token is refused unless --replace is given, and
#     --replace wipes ONLY the tpm2 slot.
#   * Secure Boot explicitly disabled -> refuse unless
#     --allow-secureboot-off (PCR 7 would bind the disabled state).
#
# Default mode is --dry-run. Execution requires BOTH --execute and
# --confirm-enroll=<exact target path>.
#
# Honest limit: this enrolls the sealed slot. Boot-time unsealing needs
# systemd-cryptsetup with the TPM2 plugin in the initramfs, which the
# current Marock initramfs does not ship yet (see docs/product/tpm2.md).
# Until that lands, the keyfile-in-BOOT path remains the unlock path and
# the TPM2 slot is dormant — enrollment alone changes no boot behavior.
#
# Test hooks (mock tests only): MAROCK_TPM2_DEV, MAROCK_TPM2_CRYPTSETUP,
# MAROCK_TPM2_CRYPTENROLL, MAROCK_TPM2_EFIVARS_DIR.
set -euo pipefail

CRYPTSETUP="${MAROCK_TPM2_CRYPTSETUP:-cryptsetup}"
CRYPTENROLL="${MAROCK_TPM2_CRYPTENROLL:-systemd-cryptenroll}"
EFIVARS_DIR="${MAROCK_TPM2_EFIVARS_DIR:-/sys/firmware/efi/efivars}"

target=""
execute=0
confirm_enroll=""
recovery_key_file=""
pcrs="0,2,4,7"
expect_label="marock-system"
allow_file=0
replace=0
allow_secureboot_off=0

usage() {
    cat <<'EOF'
Usage: marock-tpm2-enroll.sh --target <device> --recovery-key-file <0600 file> [options]

  --target PATH               LUKS2 SYSTEM partition (label marock-system).
  --recovery-key-file PATH    0600 file with the offline recovery
                              passphrase. REQUIRED and verified against
                              the target before enrollment; no bypass.
  --pcrs LIST                 PCR policy, comma list 0-23 (default
                              0,2,4,7). Changing firmware, boot manager
                              or Secure Boot state changes these PCRs
                              and the sealed slot will not unseal;
                              recovery slot + re-enroll is the way back.
  --expect-label LABEL        Required LUKS label (default marock-system;
                              empty string disables the check).
  --dry-run                   Default. Validate everything, enroll nothing.
  --execute                   Actually enroll. Requires --confirm-enroll.
  --confirm-enroll=PATH       Must exactly equal --target.
  --replace                   If a TPM2 token already exists, wipe ONLY
                              the tpm2 slot and re-enroll (e.g. after a
                              firmware update changed PCR values).
  --allow-secureboot-off      Permit enrollment while Secure Boot is
                              disabled (PCR 7 binds that state; enabling
                              Secure Boot later breaks unsealing).
  --allow-file                Permit a regular file as target (tests).
EOF
}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)              target="${2:?--target needs a value}"; shift 2 ;;
        --recovery-key-file)   recovery_key_file="${2:?needs a value}"; shift 2 ;;
        --pcrs)                pcrs="${2:?--pcrs needs a value}"; shift 2 ;;
        --expect-label)        expect_label="${2-}"; shift 2 ;;
        --dry-run)             execute=0; shift ;;
        --execute)             execute=1; shift ;;
        --confirm-enroll=*)    confirm_enroll="${1#*=}"; shift ;;
        --replace)             replace=1; shift ;;
        --allow-secureboot-off) allow_secureboot_off=1; shift ;;
        --allow-file)          allow_file=1; shift ;;
        -h|--help)             usage; exit 0 ;;
        *)                     usage >&2; die "unknown argument: $1" ;;
    esac
done

[[ -n "$target" ]] || { usage >&2; die "--target is required"; }
command -v "$CRYPTSETUP" >/dev/null || die "cryptsetup not found: $CRYPTSETUP"
command -v "$CRYPTENROLL" >/dev/null || die "systemd-cryptenroll not found: $CRYPTENROLL"

# --- PCR policy validation --------------------------------------------------
# Canonical decimal only: "08" aborts bash arithmetic (bad octal) and
# "07,7" would evade the duplicate check while naming the same PCR.
[[ "$pcrs" =~ ^(0|[1-9][0-9]*)(,(0|[1-9][0-9]*))*$ ]] \
    || die "invalid --pcrs list: $pcrs"
declare -A seen_pcr=()
IFS=',' read -r -a pcr_list <<< "$pcrs"
for p in "${pcr_list[@]}"; do
    [[ "${#p}" -le 2 && "$p" -le 23 ]] || die "PCR out of range (0-23): $p"
    [[ -z "${seen_pcr[$p]:-}" ]] || die "duplicate PCR in policy: $p"
    seen_pcr[$p]=1
done

# --- Recovery slot: mandatory, verified, no bypass --------------------------
[[ -n "$recovery_key_file" ]] \
    || die "refusing: --recovery-key-file is required (TPM2 sealing without a verified offline recovery slot is data loss waiting for a firmware update)"
[[ -f "$recovery_key_file" && ! -L "$recovery_key_file" ]] \
    || die "recovery key file not found or is a symlink: $recovery_key_file"
perms=$(stat -c %a "$recovery_key_file")
[[ "$perms" == "600" ]] || die "recovery key file must be mode 600 (is $perms): $recovery_key_file"
[[ -s "$recovery_key_file" ]] || die "recovery key file is empty: $recovery_key_file"

# --- Target validation --------------------------------------------------------
[[ -e "$target" ]] || die "target does not exist: $target"
if [[ ! -b "$target" && ! ( -f "$target" && "$allow_file" -eq 1 ) ]]; then
    die "target is not a block device (use --allow-file for a regular file): $target"
fi
"$CRYPTSETUP" isLuks --type luks2 "$target" \
    || die "target is not a LUKS2 device: $target"
dump=$("$CRYPTSETUP" luksDump "$target")
if [[ -n "$expect_label" ]]; then
    label=$(printf '%s\n' "$dump" | awk -F':[[:space:]]*' '/^Label:/ {print $2; exit}')
    [[ "$label" == "$expect_label" ]] \
        || die "target LUKS label is '${label:-<none>}', expected '$expect_label' (wrong partition?)"
fi
# At least two non-TPM keyslots must exist (keyfile-in-BOOT + recovery).
# A single slot means the "recovery" passphrase is the only way in.
slot_count=$(printf '%s\n' "$dump" | grep -cE '^[[:space:]]+[0-9]+: luks2' || true)
[[ "$slot_count" -ge 2 ]] \
    || die "target has $slot_count keyslot(s); TPM2 enrollment requires keyfile slot + recovery slot (>= 2) first"

has_tpm2_token=0
if printf '%s\n' "$dump" | grep -qi 'systemd-tpm2'; then
    has_tpm2_token=1
fi
if [[ "$has_tpm2_token" -eq 1 && "$replace" -eq 0 ]]; then
    die "target already has a TPM2 token; use --replace to wipe only the tpm2 slot and re-enroll"
fi

# The recovery passphrase must really unlock this target.
"$CRYPTSETUP" open --test-passphrase --key-file "$recovery_key_file" "$target" \
    || die "recovery passphrase does NOT unlock $target; refusing to seal (create/test the recovery slot first)"

# --- TPM presence: fail-closed ------------------------------------------------
tpm_dev=""
if [[ -n "${MAROCK_TPM2_DEV:-}" ]]; then
    tpm_dev="$MAROCK_TPM2_DEV"
elif [[ -e /dev/tpmrm0 ]]; then
    tpm_dev="/dev/tpmrm0"
elif [[ -e /dev/tpm0 ]]; then
    tpm_dev="/dev/tpm0"
fi
if [[ -z "$tpm_dev" || ! -e "$tpm_dev" ]]; then
    die "no TPM2 device found (/dev/tpmrm0, /dev/tpm0); refusing — TPM2 sealing is unavailable on this machine, nothing was changed"
fi

# --- Secure Boot state (PCR 7 binds it) ---------------------------------------
sb_var=$(find "$EFIVARS_DIR" -maxdepth 1 -name 'SecureBoot-*' 2>/dev/null | head -n 1 || true)
if [[ -n "$sb_var" && -r "$sb_var" ]]; then
    # efivars payload: 4 attribute bytes + 1 value byte.
    sb_val=$(od -An -tu1 -j 4 -N 1 "$sb_var" 2>/dev/null | tr -d ' ' || true)
    if [[ "$sb_val" == "0" ]]; then
        if [[ "$allow_secureboot_off" -eq 0 ]]; then
            die "Secure Boot is DISABLED; PCR 7 would bind the disabled state and enabling Secure Boot later would break unsealing. Enable Secure Boot first, or pass --allow-secureboot-off knowingly"
        fi
        warn "enrolling with Secure Boot disabled (--allow-secureboot-off); enabling it later breaks unsealing until re-enroll"
    fi
else
    warn "Secure Boot state unknown (no efivars); PCR 7 will bind whatever state exists at enrollment"
fi

# --- Plan / execute -------------------------------------------------------------
printf 'Target:      %s (LUKS2, label %s, %s keyslots)\n' "$target" "${expect_label:-<unchecked>}" "$slot_count"
printf 'TPM device:  %s\n' "$tpm_dev"
printf 'PCR policy:  %s\n' "$pcrs"
printf 'Recovery:    verified against target (key file not printed)\n'
[[ "$has_tpm2_token" -eq 1 ]] && printf 'Existing TPM2 token: will wipe ONLY the tpm2 slot (--replace)\n'
printf 'Command:     %s --tpm2-device=auto --tpm2-pcrs=%s --unlock-key-file=<recovery> %s\n' \
    "$CRYPTENROLL" "$pcrs" "$target"
printf 'Portability: after enrollment + initramfs unseal support, a copied USB\n'
printf '             will NOT unseal on another machine or after firmware/\n'
printf '             boot-manager/Secure-Boot changes; recovery slot required.\n'

if [[ "$execute" -eq 0 ]]; then
    printf 'DRY-RUN: nothing enrolled. Re-run with --execute --confirm-enroll=%s to enroll.\n' "$target"
    exit 0
fi
[[ "$confirm_enroll" == "$target" ]] \
    || die "refusing: --execute requires --confirm-enroll=$target (exact target path)"

if [[ "$has_tpm2_token" -eq 1 ]]; then
    "$CRYPTENROLL" --wipe-slot=tpm2 "$target" \
        || die "wiping old tpm2 slot failed; nothing else was changed"
fi
"$CRYPTENROLL" --tpm2-device=auto --tpm2-pcrs="$pcrs" \
    --unlock-key-file="$recovery_key_file" "$target" \
    || die "systemd-cryptenroll failed; existing slots untouched, recovery still valid"

# Post-verify: the token must really be there.
dump_after=$("$CRYPTSETUP" luksDump "$target")
printf '%s\n' "$dump_after" | grep -qi 'systemd-tpm2' \
    || die "post-enroll check failed: no systemd-tpm2 token in LUKS header"
printf 'Done. TPM2 slot sealed to PCRs %s on %s.\n' "$pcrs" "$target"
printf 'Keep the recovery passphrase offline and separate from the USB.\n'
printf 'After any firmware/GRUB/Secure-Boot change: unlock with recovery, re-run with --replace.\n'
