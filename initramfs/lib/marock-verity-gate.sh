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
#
# Fail-closed: any failure powers off via marock_fail (production
# default). There is deliberately no flag to skip verification; a Secure
# Mode that cannot verify must not boot an unverified root filesystem.
set -u
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

MAROCK_LIB=${MAROCK_LIB:-/lib/marock/marock-common.sh}
if [ ! -f "$MAROCK_LIB" ]; then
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
MAROCK_REQUIRE_MANIFEST_V2=${MAROCK_REQUIRE_MANIFEST_V2:-1}
export MAROCK_CMD_CRYPTSETUP MAROCK_CMD_VERITYSETUP MAROCK_CMD_OPENSSL \
    MAROCK_CMD_LOSETUP MAROCK_CMD_MOUNT MAROCK_CMD_UMOUNT \
    MAROCK_CMD_SHA256SUM

# Capture gate environment before sourcing: the library assigns its own
# defaults to these names, which must not silently drop the integrator's
# anti-rollback floor or key pin.
_gate_min_security_version=${MAROCK_MIN_SECURITY_VERSION:-1}
_gate_full_verify=${MAROCK_VERITY_FULL_VERIFY:-0}
_gate_pubkey_sha256=${MAROCK_PUBKEY_SHA256:-}
_gate_require_v2=$MAROCK_REQUIRE_MANIFEST_V2

# shellcheck source=/dev/null
. "$MAROCK_LIB"

MAROCK_MIN_SECURITY_VERSION=$_gate_min_security_version
MAROCK_VERITY_FULL_VERIFY=$_gate_full_verify
MAROCK_PUBKEY_SHA256=$_gate_pubkey_sha256
MAROCK_REQUIRE_MANIFEST_V2=$_gate_require_v2

marock_log "Marock Secure: verifying signed manifest + dm-verity root"
marock_verify_manifest || exit $?
marock_open_verity || exit $?
marock_mount_verified_lower || exit $?
marock_write_state
marock_log "Marock Secure: verified root filesystem mounted read-only"
exit 0
