#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# marock-verity-gate.sh - dm-verity + signed-manifest gate for the
# installed-USB Secure Mode path (GRUB cryptodisk -> encrypted BOOT ->
# keyfile unlocks SYSTEM in initramfs -> live-boot).
#
# The existing secure-unlock step only decrypts SYSTEM; without this gate
# live-boot would mount live/filesystem.squashfs from the decrypted
# volume with no integrity check at all (encryption is not
# authentication). The integrator (build/installer owner) must run this
# gate AFTER SYSTEM is unlocked and mounted read-only, and BEFORE
# live-boot mounts the squashfs, and must then make live-boot use the
# verified lowerdir mounted here instead of the raw file. Exact wiring
# and the remaining gates are in docs/product/dm-verity.md.
#
# Contract (environment, set by the integrator, never from cmdline):
#   MAROCK_SYSTEM_MOUNT   decrypted SYSTEM mounted ro (contains manifest,
#                         manifest.sig, live/filesystem.squashfs,
#                         live/filesystem.verity)
#   MAROCK_PUBKEY_PATH    pinned release public key inside the initramfs
#   MAROCK_MIN_SECURITY_VERSION  anti-rollback floor (default 1)
#   MAROCK_LOWER_MOUNT    where the verified squashfs is mounted ro
# Optional: MAROCK_VERITY_FULL_VERIFY=1, MAROCK_PUBKEY_SHA256,
#           MAROCK_STATE_DIR, MAROCK_LIB (path to marock-common.sh).
# Manifest v2 is always required here: there is no environment switch
# to downgrade to a v1 manifest (unsigned verity parameters).
#
# Fail-closed: any failure powers off via marock_fail (production
# default). There is deliberately no flag to skip verification; a Secure
# Mode that cannot verify must not boot an unverified root filesystem.
set -u
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

# Unknown kernel-cmdline parameters become environment variables for
# init and are inherited by initramfs scripts. The contract above is
# environment set by the integrator script, never cmdline: refuse to
# run at all if any MAROCK_* token is on the cmdline, before trusting
# MAROCK_LIB / MAROCK_CMD_* / MAROCK_FAIL_ACTION / MAROCK_PUBKEY_PATH
# from the environment. (The shipped cmdline uses lowercase marock.*.)
# shellcheck disable=SC2013 # deliberate word splitting of cmdline tokens
for _tok in $(cat /proc/cmdline 2>/dev/null); do
    case $_tok in
        MAROCK_*=*)
            printf 'marock: MAROCK_* on kernel cmdline refused (environment injection)\n' >&2
            sleep 5 2>/dev/null || true
            poweroff -f 2>/dev/null || true
            exit 2
            ;;
    esac
done

MAROCK_LIB=${MAROCK_LIB:-/lib/marock/marock-common.sh}
if [ ! -f "$MAROCK_LIB" ] || [ -L "$MAROCK_LIB" ]; then
    printf 'marock: verity gate library missing: %s\n' "$MAROCK_LIB" >&2
    sleep 5 2>/dev/null || true
    poweroff -f 2>/dev/null || true
    exit 1
fi

# Production command pins. Test harnesses may pre-set MAROCK_CMD_* and
# MAROCK_FAIL_ACTION=return; the shipped integrator must not.
MAROCK_CMD_CRYPTSETUP=${MAROCK_CMD_CRYPTSETUP:-cryptsetup}
MAROCK_CMD_VERITYSETUP=${MAROCK_CMD_VERITYSETUP:-veritysetup}
MAROCK_CMD_OPENSSL=${MAROCK_CMD_OPENSSL:-openssl}
MAROCK_CMD_LOSETUP=${MAROCK_CMD_LOSETUP:-losetup}
MAROCK_CMD_MOUNT=${MAROCK_CMD_MOUNT:-mount}
MAROCK_CMD_UMOUNT=${MAROCK_CMD_UMOUNT:-umount}
MAROCK_CMD_SHA256SUM=${MAROCK_CMD_SHA256SUM:-sha256sum}
export MAROCK_CMD_CRYPTSETUP MAROCK_CMD_VERITYSETUP MAROCK_CMD_OPENSSL \
    MAROCK_CMD_LOSETUP MAROCK_CMD_MOUNT MAROCK_CMD_UMOUNT \
    MAROCK_CMD_SHA256SUM

# Capture gate environment before sourcing: the library assigns its own
# defaults to these names, which must not silently drop the integrator's
# anti-rollback floor or key pin. Their values are validated inside
# marock_verify_manifest (bounded canonical decimals / 0|1), so a
# malformed floor fails closed instead of being skipped.
_gate_min_security_version=${MAROCK_MIN_SECURITY_VERSION:-1}
_gate_full_verify=${MAROCK_VERITY_FULL_VERIFY:-0}
_gate_pubkey_sha256=${MAROCK_PUBKEY_SHA256:-}

# shellcheck source=/dev/null
. "$MAROCK_LIB"

MAROCK_MIN_SECURITY_VERSION=$_gate_min_security_version
MAROCK_VERITY_FULL_VERIFY=$_gate_full_verify
MAROCK_PUBKEY_SHA256=$_gate_pubkey_sha256
# Forced, not inherited: no downgrade to v1 manifests through the gate.
# shellcheck disable=SC2034 # consumed by marock_verify_manifest (sourced lib)
MAROCK_REQUIRE_MANIFEST_V2=1

marock_log "Marock Secure: verifying signed manifest + dm-verity root"
marock_verify_manifest || exit $?
marock_open_verity || exit $?
marock_mount_verified_lower || exit $?
marock_write_state
marock_log "Marock Secure: verified root filesystem mounted read-only"
exit 0
