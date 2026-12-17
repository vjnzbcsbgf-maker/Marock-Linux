#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock first-boot TTY setup wizard (BASELINE amendments v3-v5).
#
# Runs before any OS boot on the installer medium. Creates the single boot
# password (typed twice, echo off, strength-checked, never logged/stored in
# plaintext), then provisions the installed USB via
# provision-installed-usb.sh: encrypted BOOT (LUKS2 PBKDF2~2s + Argon2id
# slot, menu lock, random SYSTEM keyfile inside), SYSTEM LUKS2 Argon2id,
# optional recovery slot (mandatory if TPM2 sealing is chosen), optional
# persistence with its own separate passphrase (off by default).
#
# Every later boot: firmware -> signed stage-0 -> TTY password prompt
# (GRUB cryptodisk) -> locked menu -> kernel/initramfs from ciphertext ->
# manifest+verity verify -> SYSTEM unlock via keyfile -> squashfs ro.
# Wrong password: fail-closed, retries with delay, then poweroff.
#
# Test mode: MAROCK_WIZARD_INPUT=stdin reads answers from stdin instead of
# /dev/tty (for CI/tests only; passwords still never echoed by us).
set -euo pipefail
ulimit -c 0

usage() {
    cat <<'EOF'
Usage: marock-first-boot-wizard.sh [--dry-run] (--device /dev/sdX | --image FILE)
                                   [--stage0-dir DIR] [--payload-from-iso ISO]
                                   [--allow-test-params]

Interactive TTY wizard. --dry-run prints the provisioning plan only.
EOF
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../scripts/common.sh
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/../scripts/common.sh"

TARGET_ARGS=() EXTRA_ARGS=() ALLOW_TEST=0
parse_common_flags "$@"
args=("${REMAINING_ARGS[@]}")
i=0
while [ "${i}" -lt "${#args[@]}" ]; do
    case "${args[${i}]}" in
        --device|--image|--stage0-dir|--payload-from-iso|--esp-mib|--boot-mib|--system-mib)
            EXTRA_ARGS+=("${args[${i}]}" "${args[$((i + 1))]:?${args[${i}]} needs a value}")
            i=$((i + 1)) ;;
        --allow-test-params) ALLOW_TEST=1; EXTRA_ARGS+=(--allow-test-params) ;;
        *) die "unknown argument: ${args[${i}]} (see --help)" ;;
    esac
    i=$((i + 1))
done
if [ "${DRY_RUN}" = "1" ]; then
    # Bare --dry-run (CI harness): print plan with defaults, prompt nothing.
    say() { printf '%s\n' "$*"; }
    say "[dry-run] Marock first-boot wizard plan (defaults):"
    say "[dry-run]   target: ${EXTRA_ARGS[*]:-build/out/marock-installed-usb.img (default image)}"
    say "[dry-run]   would prompt TTY for single boot password (twice, echo off, strength-checked)"
    say "[dry-run]   would offer recovery slot (mandatory if TPM2 sealing), persistence off by default"
    say "[dry-run]   would provision ESP stub + encrypted BOOT + encrypted SYSTEM via provision-installed-usb.sh"
    exit 0
fi
[ "${#EXTRA_ARGS[@]}" -gt 0 ] || die "--device or --image is required (see --help)"
TARGET_ARGS=("${EXTRA_ARGS[@]}")

INPUT_SRC="${MAROCK_WIZARD_INPUT:-tty}"
ask() { # ask PROMPT VARNAME [secret]
    local prompt="$1" var="$2" secret="${3:-0}" value=""
    if [ "${INPUT_SRC}" = "stdin" ]; then
        IFS= read -r value || die "unexpected EOF in wizard input"
    else
        if [ "${secret}" = "1" ]; then
            IFS= read -r -s -p "${prompt}" value </dev/tty
            printf '\n' >/dev/tty
        else
            IFS= read -r -p "${prompt}" value </dev/tty
        fi
    fi
    printf -v "${var}" '%s' "${value}"
}
say() { printf '%s\n' "$*"; }

# Strength gate (v4: single key protects everything, so it must be strong).
# Accepts a long passphrase (>=20 chars, >=3 words) or >=14 chars with
# >=3 character classes. Rejects denylist/repetition. This is a floor,
# not a guarantee; the wizard says so.
check_strength() {
    local pw="$1" classes=0
    [ "${#pw}" -ge 14 ] || { say "Too short: minimum 14 characters (20+ recommended)."; return 1; }
    case "${pw}" in
        *password*|*Password*|*marock*|*Marock*|*tails*|*Tails*|*123456*|*qwerty*)
            say "Contains a predictable word/sequence. Choose something unrelated."; return 1 ;;
    esac
    [[ "${pw}" =~ [a-z] ]] && classes=$((classes + 1))
    [[ "${pw}" =~ [A-Z] ]] && classes=$((classes + 1))
    [[ "${pw}" =~ [0-9] ]] && classes=$((classes + 1))
    [[ "${pw}" =~ [^a-zA-Z0-9] ]] && classes=$((classes + 1))
    local words
    words="$(printf '%s' "${pw}" | tr -cs 'A-Za-z' '\n' | grep -c . || true)"
    if [ "${#pw}" -ge 20 ] && [ "${words}" -ge 3 ]; then return 0; fi
    [ "${classes}" -ge 3 ] || { say "Use 3+ character classes, or a 20+ character passphrase of 3+ words."; return 1; }
    return 0
}

say "================================================================"
say " MAROCK LINUX — first-boot setup (single key + extreme armor)"
say "================================================================"
say "One boot password protects everything: it unlocks the encrypted"
say "BOOT partition (kernel, initramfs, menu, system keyfile) and locks"
say "the boot menu. Whoever learns it and has this USB can boot the"
say "system — make it strong. Forgotten = unrecoverable by design,"
say "unless you create the offline recovery slot below."
say "Persistence (your stored data) keeps its OWN passphrase, off by"
say "default: booting must not expose stored data."
say ""

boot_pass="" boot_pass2="" want_recovery="" want_tpm="" recovery2=""
want_persist="" persist2="" confirm=""
while true; do
    ask "Create boot password: " boot_pass 1
    if ! check_strength "${boot_pass}"; then continue; fi
    ask "Repeat boot password: " boot_pass2 1
    [ "${boot_pass}" = "${boot_pass2}" ] && break
    say "Passwords do not match. Try again."
done
unset boot_pass2

ask "Create offline recovery slot? Required for TPM2 sealing. [y/N] " want_recovery
ask "Enable TPM2 sealing of system keyfile to this machine? [y/N] " want_tpm
if [ "${want_tpm}" = "y" ] || [ "${want_tpm}" = "Y" ]; then
    say "TPM2 sealing: a copied USB will NOT boot on another machine,"
    say "even with the boot password. Recovery slot is therefore mandatory."
    want_recovery="y"
fi
recovery_pass=""
provision_flags=()
if [ "${want_recovery}" = "y" ] || [ "${want_recovery}" = "Y" ]; then
    while true; do
        ask "Create recovery passphrase (store OFFLINE, not with the USB): " recovery_pass 1
        check_strength "${recovery_pass}" || continue
        [ "${recovery_pass}" != "${boot_pass}" ] || { say "Must differ from boot password."; continue; }
        ask "Repeat recovery passphrase: " recovery2 1
        [ "${recovery_pass}" = "${recovery2}" ] && break
        say "Passwords do not match. Try again."
    done
    unset recovery2
    provision_flags+=(--with-recovery)
fi

persist_mib=0 persist_pass=""
ask "Enable encrypted persistence (separate passphrase)? [y/N] " want_persist
if [ "${want_persist}" = "y" ] || [ "${want_persist}" = "Y" ]; then
    ask "Persistence size in MiB [2048]: " persist_mib
    persist_mib="${persist_mib:-2048}"
    while true; do
        ask "Create persistence passphrase (must differ from boot key): " persist_pass 1
        check_strength "${persist_pass}" || continue
        [ "${persist_pass}" != "${boot_pass}" ] || { say "Must differ from boot password."; continue; }
        ask "Repeat persistence passphrase: " persist2 1
        [ "${persist_pass}" = "${persist2}" ] && break
        say "Passwords do not match. Try again."
    done
    unset persist2
    provision_flags+=(--persistence-mib "${persist_mib}")
fi

say ""
say "Provisioning installed USB layout (ESP stub + encrypted BOOT +"
say "encrypted SYSTEM$([ "${persist_mib}" -gt 0 ] && echo ' + PERSISTENCE'))."
say "This DESTROYS all data on the target."
ask "Type DESTROY to continue: " confirm
[ "${confirm}" = "DESTROY" ] || die "aborted by user"

# Confirm-destroy value for device targets is derived from TARGET_ARGS.
confirm_args=()
for ((j = 0; j < ${#TARGET_ARGS[@]}; j++)); do
    if [ "${TARGET_ARGS[${j}]}" = "--device" ]; then
        confirm_args+=(--confirm-destroy="${TARGET_ARGS[$((j + 1))]}")
    fi
    if [ "${TARGET_ARGS[${j}]}" = "--image" ]; then
        confirm_args+=(--force)
    fi
done
[ "${ALLOW_TEST}" = "1" ] && provision_flags+=(--skip-boot-population)

dry_args=()
[ "${DRY_RUN}" = "1" ] && dry_args+=(--dry-run)
{
    printf '%s\n' "${boot_pass}"
    [ -n "${recovery_pass}" ] && printf '%s\n' "${recovery_pass}"
    [ "${persist_mib}" -gt 0 ] && printf '%s\n' "${persist_pass}"
} | "${SCRIPT_DIR}/provision-installed-usb.sh" \
    "${TARGET_ARGS[@]}" "${confirm_args[@]}" "${provision_flags[@]}" \
    "${dry_args[@]}" --execute
unset boot_pass recovery_pass persist_pass

say ""
say "Done. Next boot: TTY password prompt before menu and OS."
if [ "${want_tpm}" = "y" ] || [ "${want_tpm}" = "Y" ]; then
    say "TPM2 sealing enrollment runs on first Secure Mode boot on this"
    say "machine (systemd-cryptenroll, PCR policy Agents 07/08); until"
    say "then the keyfile is protected by the encrypted BOOT partition."
fi
say "Keep the recovery passphrase offline and separate from the USB."
