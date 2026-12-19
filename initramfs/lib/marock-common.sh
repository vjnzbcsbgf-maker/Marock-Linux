# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# shellcheck shell=sh
# marock-common.sh - Marock Linux Secure Mode early-boot core (Agent 07).
# POSIX sh (dash in the Debian/Tails initramfs). Sourced, never executed.
# Installed in the initramfs as /lib/marock/marock-common.sh.
#
# Security contract:
#  * The passphrase is read ONLY by cryptsetup from the tty. It never enters
#    a shell variable, the kernel cmdline, a file, or a log.
#  * Encryption (LUKS2) and authentication (signed manifest + dm-verity root
#    hash) are separate, both mandatory. Any failure is fail-closed:
#    cleanup, then power off. Secure Mode never drops to a rescue shell and
#    never falls back to Normal/live-boot behaviour.
#  * Config and manifest files are parsed with strict allowlists. They are
#    never sourced/eval'd.
#  * Test-only overrides (MAROCK_CMD_*, MAROCK_FAIL_ACTION=return,
#    MAROCK_ALLOW_NONBLOCK) exist so unit tests can source this file with
#    mocks. The production boot script (scripts/marock) forcibly resets all
#    of them, so kernel-cmdline environment injection cannot reach them.

# --- defaults (production values; boot script re-pins the test-only ones) ---
MAROCK_CMDLINE_FILE=${MAROCK_CMDLINE_FILE:-/proc/cmdline}
MAROCK_CONFIG_FILE=${MAROCK_CONFIG_FILE:-/etc/marock/initramfs.conf}
MAROCK_PUBKEY_PATH=${MAROCK_PUBKEY_PATH:-/etc/marock/marock-release.pubkey.pem}
MAROCK_DEV_BY_UUID_DIR=${MAROCK_DEV_BY_UUID_DIR:-/dev/disk/by-uuid}
MAROCK_DEV_BY_PARTLABEL_DIR=${MAROCK_DEV_BY_PARTLABEL_DIR:-/dev/disk/by-partlabel}
MAROCK_SYSTEM_MOUNT=${MAROCK_SYSTEM_MOUNT:-/lib/live/mount/medium}
MAROCK_LOWER_MOUNT=${MAROCK_LOWER_MOUNT:-/lib/live/mount/rootfs/filesystem.squashfs}
MAROCK_OVERLAY_MOUNT=${MAROCK_OVERLAY_MOUNT:-/run/marock/overlay}
MAROCK_STATE_DIR=${MAROCK_STATE_DIR:-/run/marock}
MAROCK_ROOTMNT=${MAROCK_ROOTMNT:-/root}
MAROCK_MAPPER_DIR=${MAROCK_MAPPER_DIR:-/dev/mapper}
MAROCK_FAIL_ACTION=${MAROCK_FAIL_ACTION:-poweroff}
MAROCK_ALLOW_NONBLOCK=${MAROCK_ALLOW_NONBLOCK:-0}

MAROCK_CMD_CRYPTSETUP=${MAROCK_CMD_CRYPTSETUP:-cryptsetup}
MAROCK_CMD_VERITYSETUP=${MAROCK_CMD_VERITYSETUP:-veritysetup}
MAROCK_CMD_OPENSSL=${MAROCK_CMD_OPENSSL:-openssl}
MAROCK_CMD_BLKID=${MAROCK_CMD_BLKID:-blkid}
MAROCK_CMD_LOSETUP=${MAROCK_CMD_LOSETUP:-losetup}
MAROCK_CMD_MOUNT=${MAROCK_CMD_MOUNT:-mount}
MAROCK_CMD_UMOUNT=${MAROCK_CMD_UMOUNT:-umount}
MAROCK_CMD_POWEROFF=${MAROCK_CMD_POWEROFF:-poweroff}
MAROCK_CMD_SLEEP=${MAROCK_CMD_SLEEP:-sleep}
MAROCK_CMD_SYNC=${MAROCK_CMD_SYNC:-sync}
MAROCK_CMD_SHA256SUM=${MAROCK_CMD_SHA256SUM:-sha256sum}

# config-file values (pinned at install/build time inside the initramfs/UKI)
MAROCK_PINNED_UUID=
MAROCK_PARTLABEL=MAROCK_SYSTEM
MAROCK_MANIFEST_NAME=manifest
MAROCK_SYSTEM_FSTYPE=ext4
MAROCK_VERITY_ON_CORRUPTION=panic
MAROCK_OVERLAY_TMPFS_SIZE=50%
MAROCK_UNLOCK_TRIES=3
MAROCK_UNLOCK_TIMEOUT=120
MAROCK_DISCOVERY_TIMEOUT=30
# Anti-rollback floor pinned in the authenticated initramfs/UKI config.
# A signed-but-old manifest below this security_version is refused.
MAROCK_MIN_SECURITY_VERSION=1
# Manifest v2 binds every dm-verity parameter (salt, block sizes, block
# count, superblock presence) into the signature. v1 manifests are only
# accepted if a build explicitly opts out for a throwaway prototype.
MAROCK_REQUIRE_MANIFEST_V2=1
# 1 = full `veritysetup verify` read of the whole squashfs before open
# (slow, catches corruption before any code runs from it). 0 = dm-verity
# verifies each block on first read and panics on corruption.
MAROCK_VERITY_FULL_VERIFY=0
# Optional SHA-256 pin of the pinned public key file itself.
MAROCK_PUBKEY_SHA256=

# runtime state
MAROCK_SECURE=0
MAROCK_CMDLINE_UUID=
MAROCK_DEVICE=
MAROCK_LOOP_DATA=
MAROCK_LOOP_HASH=
MAROCK_MANIFEST_VERSION=
MAROCK_RELEASE=
MAROCK_SQUASHFS_PATH=
MAROCK_VERITY_PATH=
MAROCK_VERITY_ROOT_HASH=
MAROCK_SQUASHFS_SIZE=
MAROCK_VERITY_SIZE=
MAROCK_SECURITY_VERSION=
MAROCK_VERITY_SALT_HEX=
MAROCK_VERITY_DATA_BLOCKS=
MAROCK_VERITY_DATA_BLOCK_SIZE=
MAROCK_VERITY_HASH_BLOCK_SIZE=
MAROCK_VERITY_SUPERBLOCK=
MAROCK_SQUASHFS_SHA256=
_m_mounted_system=0
_m_luks_open=0
_m_verity_open=0
_m_mounted_lower=0
_m_mounted_tmpfs=0
_m_mounted_overlay=0

marock_log() {
    printf 'marock: %s\n' "$*"
    if [ -d "$MAROCK_STATE_DIR" ]; then
        printf 'marock: %s\n' "$*" >>"$MAROCK_STATE_DIR/initramfs.log" 2>/dev/null || true
    fi
}

marock_is_uuid() {
    case $1 in
        [0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]) return 0 ;;
        *) return 1 ;;
    esac
}

marock_is_uint() {
    case $1 in '' | *[!0-9]*) return 1 ;; *) return 0 ;; esac
}

# Canonical decimal (no leading zeros) with a digit bound. This matters
# for fail-closed behaviour, not cosmetics: dash `[ 999...9 -lt 1 ]`
# errors with rc=2, which an `if` reads as false, silently bypassing
# anti-rollback / data-block / timeout checks, and `$((08))` is a fatal
# arithmetic error that would kill mountroot() and reach panic().
# Every numeric config/manifest/env value must pass this before any
# comparison or arithmetic touches it.
marock_is_bounded_uint() { # value max-digits
    case $1 in '' | *[!0-9]* | 0?*) return 1 ;; esac
    [ "${#1}" -le "$2" ]
}

# LUKS UUIDs are reported by blkid/udev in lowercase (/dev/disk/by-uuid),
# but a pinned or cmdline UUID may legitimately be written uppercase.
# Normalise instead of failing discovery (or a pinned/cmdline mismatch)
# on case alone. Pure shell: no tr(1) dependency in the initramfs.
marock_normalize_uuid() {
    _nu_out=
    _nu_rest=$1
    while [ -n "$_nu_rest" ]; do
        _nu_c=${_nu_rest%"${_nu_rest#?}"}
        _nu_rest=${_nu_rest#?}
        case $_nu_c in
            A) _nu_c=a ;; B) _nu_c=b ;; C) _nu_c=c ;;
            D) _nu_c=d ;; E) _nu_c=e ;; F) _nu_c=f ;;
        esac
        _nu_out=$_nu_out$_nu_c
    done
    printf '%s' "$_nu_out"
}

# Reverse-order teardown of everything opened so far. Best effort, never
# masks the original error, never prints secrets (there are none to print).
marock_cleanup() {
    if [ "$_m_mounted_overlay" = 1 ]; then
        "$MAROCK_CMD_UMOUNT" "$MAROCK_ROOTMNT" 2>/dev/null || true
        _m_mounted_overlay=0
    fi
    if [ "$_m_mounted_tmpfs" = 1 ]; then
        "$MAROCK_CMD_UMOUNT" "$MAROCK_OVERLAY_MOUNT" 2>/dev/null || true
        _m_mounted_tmpfs=0
    fi
    if [ "$_m_mounted_lower" = 1 ]; then
        "$MAROCK_CMD_UMOUNT" "$MAROCK_LOWER_MOUNT" 2>/dev/null || true
        _m_mounted_lower=0
    fi
    if [ "$_m_verity_open" = 1 ]; then
        "$MAROCK_CMD_VERITYSETUP" close marock-root 2>/dev/null || true
        _m_verity_open=0
    fi
    if [ -n "$MAROCK_LOOP_DATA" ]; then
        "$MAROCK_CMD_LOSETUP" -d "$MAROCK_LOOP_DATA" 2>/dev/null || true
        MAROCK_LOOP_DATA=
    fi
    if [ -n "$MAROCK_LOOP_HASH" ]; then
        "$MAROCK_CMD_LOSETUP" -d "$MAROCK_LOOP_HASH" 2>/dev/null || true
        MAROCK_LOOP_HASH=
    fi
    if [ "$_m_mounted_system" = 1 ]; then
        "$MAROCK_CMD_UMOUNT" "$MAROCK_SYSTEM_MOUNT" 2>/dev/null || true
        _m_mounted_system=0
    fi
    if [ "$_m_luks_open" = 1 ]; then
        "$MAROCK_CMD_CRYPTSETUP" close marock-system 2>/dev/null || true
        _m_luks_open=0
    fi
}

# Fail closed. In production this never returns: cleanup, sync, power off,
# then wait forever (no shell, no fallback boot). Tests set
# MAROCK_FAIL_ACTION=return to assert on the exit code instead.
marock_fail() {
    _msg=$1
    _code=${2:-1}
    marock_log "ERROR: $_msg"
    marock_log "Secure Mode aborted. The system will power off; no rescue shell is available in Secure Mode."
    marock_cleanup
    "$MAROCK_CMD_SYNC" 2>/dev/null || true
    if [ "$MAROCK_FAIL_ACTION" = return ]; then
        return "$_code"
    fi
    "$MAROCK_CMD_SLEEP" 5 2>/dev/null || true
    "$MAROCK_CMD_POWEROFF" -f 2>/dev/null || true
    # poweroff unavailable/failed: halt via sysrq if present, else spin.
    if [ -w /proc/sysrq-trigger ]; then
        printf 'o\n' >/proc/sysrq-trigger 2>/dev/null || true
    fi
    while :; do "$MAROCK_CMD_SLEEP" 3600 2>/dev/null || true; done
}

# Parse /proc/cmdline. Only non-secret identifiers are accepted. A secret on
# the cmdline, or a rescue-shell request (break=), aborts Secure Mode.
marock_parse_cmdline() {
    _cmdline=$(cat "$MAROCK_CMDLINE_FILE" 2>/dev/null) || _cmdline=
    _break_requested=0
    _seen_secure=0
    _seen_uuid=0
    # shellcheck disable=SC2086 # deliberate word splitting of cmdline
    for _tok in $_cmdline; do
        case $_tok in
            marock.secure=1 | marock.secure=0)
                # Exactly one, as the UKI builder already requires:
                # last-token-wins would let an appended token flip
                # the mode the signed entry intended.
                if [ "$_seen_secure" = 1 ]; then
                    marock_fail "duplicate marock.secure on kernel cmdline" 2
                    return 2
                fi
                _seen_secure=1
                MAROCK_SECURE=${_tok#marock.secure=}
                ;;
            marock.uuid=*)
                if [ "$_seen_uuid" = 1 ]; then
                    marock_fail "duplicate marock.uuid on kernel cmdline" 2
                    return 2
                fi
                _seen_uuid=1
                MAROCK_CMDLINE_UUID=${_tok#marock.uuid=}
                ;;
            *passphrase* | *password* | *passwd* | *keyfile* | \
            cryptkey* | rd.luks.key* | luks.key*)
                marock_fail "secret material on kernel cmdline is forbidden" 2
                return 2
                ;;
            MAROCK_*=*)
                # Unknown cmdline parameters become init environment
                # variables. Uppercase MAROCK_* is never part of the
                # boot contract (lowercase marock.* is); it is an
                # attempt to inject test-only overrides such as
                # MAROCK_FAIL_ACTION=return or MAROCK_CMD_* paths.
                marock_fail "MAROCK_* environment injection on kernel cmdline is forbidden" 2
                return 2
                ;;
            break=* | break | rd.break* | init=* | rdinit=* | single | \
            emergency | rescue | debug | systemd.unit=* | \
            systemd.mask=* | rd.systemd.unit=* | \
            marock.mode=normal | marock.mode=setup)
                _break_requested=1
                ;;
        esac
    done
    if [ "$_break_requested" = 1 ] && [ "$MAROCK_SECURE" = 1 ]; then
        marock_fail "rescue/debug override is forbidden in Secure Mode" 2
        return 2
    fi
    if [ -n "$MAROCK_CMDLINE_UUID" ]; then
        if ! marock_is_uuid "$MAROCK_CMDLINE_UUID"; then
            marock_fail "marock.uuid is not a valid UUID" 2
            return 2
        fi
        MAROCK_CMDLINE_UUID=$(marock_normalize_uuid "$MAROCK_CMDLINE_UUID")
    fi
    return 0
}

# Strict KEY=VALUE config parser (allowlist). Missing file = defaults, but a
# missing pinned pubkey later still fails closed.
marock_load_config() {
    [ -f "$MAROCK_CONFIG_FILE" ] || return 0
    _seen=' '
    while IFS='=' read -r _key _val || [ -n "$_key" ]; do
        case $_key in '' | '#'*) continue ;; esac
        case $_seen in *" $_key "*)
            marock_fail "duplicate config key: $_key" 2
            return 2
            ;;
        esac
        _seen="$_seen$_key "
        case $_val in *[!A-Za-z0-9._%/-]*)
            marock_fail "invalid characters in config value for $_key" 2
            return 2
            ;;
        esac
        case $_key in
            PINNED_UUID) MAROCK_PINNED_UUID=$_val ;;
            PARTLABEL) MAROCK_PARTLABEL=$_val ;;
            MANIFEST_NAME) MAROCK_MANIFEST_NAME=$_val ;;
            PUBKEY_PATH) MAROCK_PUBKEY_PATH=$_val ;;
            SYSTEM_FSTYPE) MAROCK_SYSTEM_FSTYPE=$_val ;;
            VERITY_ON_CORRUPTION) MAROCK_VERITY_ON_CORRUPTION=$_val ;;
            OVERLAY_TMPFS_SIZE) MAROCK_OVERLAY_TMPFS_SIZE=$_val ;;
            UNLOCK_TRIES) MAROCK_UNLOCK_TRIES=$_val ;;
            UNLOCK_TIMEOUT) MAROCK_UNLOCK_TIMEOUT=$_val ;;
            DISCOVERY_TIMEOUT) MAROCK_DISCOVERY_TIMEOUT=$_val ;;
            MIN_SECURITY_VERSION) MAROCK_MIN_SECURITY_VERSION=$_val ;;
            REQUIRE_MANIFEST_V2) MAROCK_REQUIRE_MANIFEST_V2=$_val ;;
            VERITY_FULL_VERIFY) MAROCK_VERITY_FULL_VERIFY=$_val ;;
            PUBKEY_SHA256) MAROCK_PUBKEY_SHA256=$_val ;;
            *)
                marock_fail "unknown config key: $_key" 2
                return 2
                ;;
        esac
    done <"$MAROCK_CONFIG_FILE"
    if [ -n "$MAROCK_PINNED_UUID" ]; then
        if ! marock_is_uuid "$MAROCK_PINNED_UUID"; then
            marock_fail "PINNED_UUID in config is not a valid UUID" 2
            return 2
        fi
        MAROCK_PINNED_UUID=$(marock_normalize_uuid "$MAROCK_PINNED_UUID")
    fi
    # PARTLABEL is joined onto /dev/disk/by-partlabel: a value with a
    # slash or dotdot would redirect discovery (and the passphrase
    # prompt) to an arbitrary device path. GPT labels are <=36 chars.
    case $MAROCK_PARTLABEL in '' | . | .. | *[!A-Za-z0-9._-]*)
        marock_fail "PARTLABEL must be a plain GPT partition label" 2
        return 2
        ;;
    esac
    if [ "${#MAROCK_PARTLABEL}" -gt 36 ]; then
        marock_fail "PARTLABEL must be a plain GPT partition label" 2
        return 2
    fi
    case $MAROCK_PUBKEY_PATH in /*) ;; *)
        marock_fail "PUBKEY_PATH must be an absolute path" 2
        return 2
        ;;
    esac
    case $MAROCK_PUBKEY_PATH in *//* | */../* | */..)
        marock_fail "PUBKEY_PATH must not contain .. or //" 2
        return 2
        ;;
    esac
    # Overlay size goes into a mount option: only NN% (1-100) or a
    # bounded byte count, nothing that could smuggle extra options.
    case $MAROCK_OVERLAY_TMPFS_SIZE in
        *%)
            _pct=${MAROCK_OVERLAY_TMPFS_SIZE%\%}
            if ! marock_is_bounded_uint "$_pct" 3 ||
                [ "$_pct" -lt 1 ] || [ "$_pct" -gt 100 ]; then
                marock_fail "OVERLAY_TMPFS_SIZE percent must be 1-100" 2
                return 2
            fi
            ;;
        *)
            if ! marock_is_bounded_uint "$MAROCK_OVERLAY_TMPFS_SIZE" 15 ||
                [ "$MAROCK_OVERLAY_TMPFS_SIZE" -lt 1 ]; then
                marock_fail "OVERLAY_TMPFS_SIZE must be NN% or bytes" 2
                return 2
            fi
            ;;
    esac
    case $MAROCK_SYSTEM_FSTYPE in ext4) ;; *)
        marock_fail "SYSTEM_FSTYPE must be ext4" 2
        return 2
        ;;
    esac
    case $MAROCK_VERITY_ON_CORRUPTION in panic | restart | ioerror) ;; *)
        marock_fail "VERITY_ON_CORRUPTION must be panic|restart|ioerror" 2
        return 2
        ;;
    esac
    # Bounded canonical decimals only (see marock_is_bounded_uint):
    # an unbounded DISCOVERY_TIMEOUT would make the wait comparison
    # error forever instead of timing out fail-closed.
    if ! marock_is_bounded_uint "$MAROCK_UNLOCK_TRIES" 2 ||
        [ "$MAROCK_UNLOCK_TRIES" -lt 1 ] ||
        ! marock_is_bounded_uint "$MAROCK_UNLOCK_TIMEOUT" 5 ||
        [ "$MAROCK_UNLOCK_TIMEOUT" -lt 1 ] ||
        ! marock_is_bounded_uint "$MAROCK_DISCOVERY_TIMEOUT" 5 ||
        ! marock_is_bounded_uint "$MAROCK_MIN_SECURITY_VERSION" 9 ||
        [ "$MAROCK_MIN_SECURITY_VERSION" -lt 1 ]; then
        marock_fail "numeric config value out of bounds" 2
        return 2
    fi
    case $MAROCK_MANIFEST_NAME in '' | */* | *..*)
        marock_fail "MANIFEST_NAME must be a plain file name" 2
        return 2
        ;;
    esac
    case $MAROCK_REQUIRE_MANIFEST_V2 in 0 | 1) ;; *)
        marock_fail "REQUIRE_MANIFEST_V2 must be 0 or 1" 2
        return 2
        ;;
    esac
    case $MAROCK_VERITY_FULL_VERIFY in 0 | 1) ;; *)
        marock_fail "VERITY_FULL_VERIFY must be 0 or 1" 2
        return 2
        ;;
    esac
    case $MAROCK_PUBKEY_SHA256 in '') ;;
        *[!0-9a-f]*)
            marock_fail "PUBKEY_SHA256 must be lowercase hex" 2
            return 2
            ;;
    esac
    if [ -n "$MAROCK_PUBKEY_SHA256" ] &&
        [ "${#MAROCK_PUBKEY_SHA256}" -ne 64 ]; then
        marock_fail "PUBKEY_SHA256 must be 64 hex chars" 2
        return 2
    fi
    return 0
}

marock_device_ok() {
    if [ "$MAROCK_ALLOW_NONBLOCK" = 1 ]; then
        [ -e "$1" ]
    else
        [ -b "$1" ]
    fi
}

# Discovery order: pinned UUID (authenticated via initramfs/UKI) >
# GPT PARTLABEL > cmdline UUID (must match pinned UUID when one is set, so a
# tampered cmdline cannot redirect the passphrase prompt to a foreign LUKS
# header) > exactly one crypto_LUKS device. Ambiguity fails closed.
marock_discover_device() {
    if ! marock_is_bounded_uint "$MAROCK_DISCOVERY_TIMEOUT" 5; then
        marock_fail "DISCOVERY_TIMEOUT out of bounds" 3
        return 3
    fi
    if [ -n "$MAROCK_PINNED_UUID" ] && [ -n "$MAROCK_CMDLINE_UUID" ] &&
        [ "$MAROCK_PINNED_UUID" != "$MAROCK_CMDLINE_UUID" ]; then
        marock_fail "marock.uuid does not match the pinned UUID" 3
        return 3
    fi
    _uuid=${MAROCK_PINNED_UUID:-$MAROCK_CMDLINE_UUID}
    _waited=0
    while :; do
        if [ -n "$_uuid" ] && marock_device_ok "$MAROCK_DEV_BY_UUID_DIR/$_uuid"; then
            MAROCK_DEVICE=$MAROCK_DEV_BY_UUID_DIR/$_uuid
            break
        fi
        if [ -z "$_uuid" ] && marock_device_ok "$MAROCK_DEV_BY_PARTLABEL_DIR/$MAROCK_PARTLABEL"; then
            MAROCK_DEVICE=$MAROCK_DEV_BY_PARTLABEL_DIR/$MAROCK_PARTLABEL
            break
        fi
        if [ -z "$_uuid" ]; then
            _candidates=$("$MAROCK_CMD_BLKID" -t TYPE=crypto_LUKS -o device 2>/dev/null) || _candidates=
            _count=0
            _only=
            # shellcheck disable=SC2086 # one device path per line/word
            for _dev in $_candidates; do
                _count=$((_count + 1))
                _only=$_dev
            done
            if [ "$_count" -gt 1 ]; then
                marock_fail "multiple LUKS devices found and none is pinned; refusing to guess" 3
                return 3
            fi
            if [ "$_count" -eq 1 ] && marock_device_ok "$_only"; then
                MAROCK_DEVICE=$_only
                break
            fi
        fi
        if [ "$_waited" -ge "$MAROCK_DISCOVERY_TIMEOUT" ]; then
            marock_fail "Marock LUKS2 system volume not found" 3
            return 3
        fi
        "$MAROCK_CMD_SLEEP" 1
        _waited=$((_waited + 1))
    done
    marock_log "found Marock system volume: $MAROCK_DEVICE"
    return 0
}

# Unlock. cryptsetup prompts on the tty itself (echo off); the passphrase is
# never visible to this script. No keyfile, no cmdline secret, LUKS2 only.
marock_unlock() {
    if ! marock_is_bounded_uint "$MAROCK_UNLOCK_TRIES" 2 ||
        [ "$MAROCK_UNLOCK_TRIES" -lt 1 ] ||
        ! marock_is_bounded_uint "$MAROCK_UNLOCK_TIMEOUT" 5 ||
        [ "$MAROCK_UNLOCK_TIMEOUT" -lt 1 ]; then
        marock_fail "unlock tries/timeout out of bounds" 4
        return 4
    fi
    if ! "$MAROCK_CMD_CRYPTSETUP" isLuks --type luks2 "$MAROCK_DEVICE" 2>/dev/null; then
        marock_fail "system volume is not a LUKS2 device" 4
        return 4
    fi
    marock_log "unlocking encrypted Marock system volume (passphrase required)"
    if ! "$MAROCK_CMD_CRYPTSETUP" open --type luks2 \
        --tries "$MAROCK_UNLOCK_TRIES" --timeout "$MAROCK_UNLOCK_TIMEOUT" \
        "$MAROCK_DEVICE" marock-system; then
        marock_fail "LUKS2 unlock failed (wrong passphrase or timeout)" 4
        return 4
    fi
    _m_luks_open=1
    if ! marock_device_ok "$MAROCK_MAPPER_DIR/marock-system"; then
        marock_fail "LUKS2 mapper device did not appear" 4
        return 4
    fi
    return 0
}

marock_mount_system() {
    mkdir -p "$MAROCK_SYSTEM_MOUNT" || {
        marock_fail "cannot create system mount point" 5
        return 5
    }
    if ! "$MAROCK_CMD_MOUNT" -t "$MAROCK_SYSTEM_FSTYPE" \
        -o ro,nosuid,nodev,noexec \
        "$MAROCK_MAPPER_DIR/marock-system" "$MAROCK_SYSTEM_MOUNT"; then
        marock_fail "cannot mount decrypted system volume read-only" 5
        return 5
    fi
    _m_mounted_system=1
    return 0
}

# Verify the detached Ed25519 signature over the manifest with the pinned
# public key BEFORE trusting any field, then parse with a strict allowlist.
# Manifest v2 binds the complete dm-verity parameter set into the
# signature (salt, block sizes, data-block count, superblock presence)
# plus a monotonic SECURITY_VERSION checked against the pinned
# MIN_SECURITY_VERSION anti-rollback floor. Nothing about how the root
# filesystem is verified may come from unsigned on-disk metadata.
marock_verify_manifest() {
    # Validate the policy globals here, not only in the config loader:
    # the installer-path gate sets them from its environment, and a
    # non-numeric MIN_SECURITY_VERSION would make the anti-rollback
    # comparison error out (rc=2 read as false) and be skipped.
    if ! marock_is_bounded_uint "$MAROCK_MIN_SECURITY_VERSION" 9 ||
        [ "$MAROCK_MIN_SECURITY_VERSION" -lt 1 ]; then
        marock_fail "MIN_SECURITY_VERSION out of bounds" 6
        return 6
    fi
    case $MAROCK_REQUIRE_MANIFEST_V2 in 0 | 1) ;; *)
        marock_fail "REQUIRE_MANIFEST_V2 must be 0 or 1" 6
        return 6
        ;;
    esac
    case $MAROCK_VERITY_FULL_VERIFY in 0 | 1) ;; *)
        marock_fail "VERITY_FULL_VERIFY must be 0 or 1" 6
        return 6
        ;;
    esac
    _manifest=$MAROCK_SYSTEM_MOUNT/$MAROCK_MANIFEST_NAME
    _sig=$_manifest.sig
    if [ ! -f "$MAROCK_PUBKEY_PATH" ] || [ -L "$MAROCK_PUBKEY_PATH" ]; then
        marock_fail "pinned Marock release public key missing from initramfs" 6
        return 6
    fi
    if [ -n "$MAROCK_PUBKEY_SHA256" ]; then
        _key_hash=$("$MAROCK_CMD_SHA256SUM" "$MAROCK_PUBKEY_PATH" 2>/dev/null) || _key_hash=
        _key_hash=${_key_hash%% *}
        if [ "$_key_hash" != "$MAROCK_PUBKEY_SHA256" ]; then
            marock_fail "pinned public key does not match PUBKEY_SHA256" 6
            return 6
        fi
    fi
    # Regular files only: a symlink could redirect verification or the
    # loop devices outside the decrypted SYSTEM volume.
    if [ ! -f "$_manifest" ] || [ -L "$_manifest" ] ||
        [ ! -f "$_sig" ] || [ -L "$_sig" ]; then
        marock_fail "signed manifest not found on system volume" 6
        return 6
    fi
    _manifest_size=$(stat -c %s "$_manifest" 2>/dev/null) || _manifest_size=
    _sig_size=$(stat -c %s "$_sig" 2>/dev/null) || _sig_size=
    if ! marock_is_uint "$_manifest_size" || [ "$_manifest_size" -gt 65536 ]; then
        marock_fail "manifest size is implausible" 6
        return 6
    fi
    # Raw Ed25519 detached signature (openssl -rawin): exactly 64 bytes.
    if [ "$_sig_size" != 64 ]; then
        marock_fail "manifest signature is not 64 bytes" 6
        return 6
    fi
    if ! "$MAROCK_CMD_OPENSSL" pkeyutl -verify -pubin \
        -inkey "$MAROCK_PUBKEY_PATH" -rawin \
        -in "$_manifest" -sigfile "$_sig" >/dev/null 2>&1; then
        marock_fail "manifest signature verification failed" 6
        return 6
    fi
    marock_log "manifest signature verified against pinned key"
    _seen=' '
    while IFS='=' read -r _key _val || [ -n "$_key" ]; do
        case $_key in '' | '#'*) continue ;; esac
        case $_seen in *" $_key "*)
            marock_fail "duplicate manifest key: $_key" 6
            return 6
            ;;
        esac
        _seen="$_seen$_key "
        case $_key in
            MAROCK_MANIFEST_VERSION) MAROCK_MANIFEST_VERSION=$_val ;;
            RELEASE) MAROCK_RELEASE=$_val ;;
            SECURITY_VERSION) MAROCK_SECURITY_VERSION=$_val ;;
            SQUASHFS_PATH) MAROCK_SQUASHFS_PATH=$_val ;;
            VERITY_PATH) MAROCK_VERITY_PATH=$_val ;;
            VERITY_ROOT_HASH) MAROCK_VERITY_ROOT_HASH=$_val ;;
            VERITY_SALT_HEX) MAROCK_VERITY_SALT_HEX=$_val ;;
            VERITY_DATA_BLOCKS) MAROCK_VERITY_DATA_BLOCKS=$_val ;;
            VERITY_DATA_BLOCK_SIZE) MAROCK_VERITY_DATA_BLOCK_SIZE=$_val ;;
            VERITY_HASH_BLOCK_SIZE) MAROCK_VERITY_HASH_BLOCK_SIZE=$_val ;;
            VERITY_SUPERBLOCK) MAROCK_VERITY_SUPERBLOCK=$_val ;;
            SQUASHFS_SIZE) MAROCK_SQUASHFS_SIZE=$_val ;;
            VERITY_SIZE) MAROCK_VERITY_SIZE=$_val ;;
            SQUASHFS_SHA256) MAROCK_SQUASHFS_SHA256=$_val ;;
            *)
                marock_fail "unknown manifest key: $_key" 6
                return 6
                ;;
        esac
    done <"$_manifest"
    case $MAROCK_MANIFEST_VERSION in
        2) ;;
        1)
            if [ "$MAROCK_REQUIRE_MANIFEST_V2" = 1 ]; then
                marock_fail "manifest v1 refused (REQUIRE_MANIFEST_V2=1)" 6
                return 6
            fi
            ;;
        *)
            marock_fail "unsupported manifest version" 6
            return 6
            ;;
    esac
    case $MAROCK_RELEASE in '' | *[!A-Za-z0-9._-]*)
        marock_fail "invalid RELEASE in manifest" 6
        return 6
        ;;
    esac
    if [ "$MAROCK_MANIFEST_VERSION" = 2 ]; then
        if ! marock_is_bounded_uint "$MAROCK_SECURITY_VERSION" 9 ||
            [ "$MAROCK_SECURITY_VERSION" -lt 1 ]; then
            marock_fail "invalid SECURITY_VERSION in manifest" 6
            return 6
        fi
        if [ "$MAROCK_SECURITY_VERSION" -lt "$MAROCK_MIN_SECURITY_VERSION" ]; then
            marock_fail "anti-rollback: SECURITY_VERSION $MAROCK_SECURITY_VERSION below pinned floor $MAROCK_MIN_SECURITY_VERSION" 6
            return 6
        fi
        case $MAROCK_VERITY_SALT_HEX in *[!0-9a-f]* | '')
            marock_fail "VERITY_SALT_HEX is not lowercase hex" 6
            return 6
            ;;
        esac
        if [ "${#MAROCK_VERITY_SALT_HEX}" -ne 64 ]; then
            marock_fail "VERITY_SALT_HEX must be 64 hex chars" 6
            return 6
        fi
        for _bs in "$MAROCK_VERITY_DATA_BLOCK_SIZE" \
            "$MAROCK_VERITY_HASH_BLOCK_SIZE"; do
            case $_bs in 1024 | 2048 | 4096) ;; *)
                marock_fail "verity block size must be 1024, 2048 or 4096" 6
                return 6
                ;;
            esac
        done
        if ! marock_is_bounded_uint "$MAROCK_VERITY_DATA_BLOCKS" 12 ||
            [ "$MAROCK_VERITY_DATA_BLOCKS" -lt 1 ]; then
            marock_fail "invalid VERITY_DATA_BLOCKS in manifest" 6
            return 6
        fi
        case $MAROCK_VERITY_SUPERBLOCK in 0 | 1) ;; *)
            marock_fail "VERITY_SUPERBLOCK must be 0 or 1" 6
            return 6
            ;;
        esac
        case $MAROCK_SQUASHFS_SHA256 in *[!0-9a-f]* | '')
            marock_fail "SQUASHFS_SHA256 is not lowercase hex" 6
            return 6
            ;;
        esac
        if [ "${#MAROCK_SQUASHFS_SHA256}" -ne 64 ]; then
            marock_fail "SQUASHFS_SHA256 must be 64 hex chars" 6
            return 6
        fi
    fi
    for _p in "$MAROCK_SQUASHFS_PATH" "$MAROCK_VERITY_PATH"; do
        case $_p in '' | /* | */ | *//* | *..* | *[!A-Za-z0-9._/-]*)
            marock_fail "unsafe path in manifest: $_p" 6
            return 6
            ;;
        esac
        case "/$_p/" in */./*)
            marock_fail "unsafe path in manifest: $_p" 6
            return 6
            ;;
        esac
    done
    case $MAROCK_VERITY_ROOT_HASH in *[!0-9a-f]* | '')
        marock_fail "VERITY_ROOT_HASH is not lowercase hex" 6
        return 6
        ;;
    esac
    if [ "${#MAROCK_VERITY_ROOT_HASH}" -ne 64 ]; then
        marock_fail "VERITY_ROOT_HASH must be 64 hex chars (SHA-256)" 6
        return 6
    fi
    for _pair in "SQUASHFS_SIZE:$MAROCK_SQUASHFS_SIZE:$MAROCK_SQUASHFS_PATH" \
        "VERITY_SIZE:$MAROCK_VERITY_SIZE:$MAROCK_VERITY_PATH"; do
        _name=${_pair%%:*}
        _rest=${_pair#*:}
        _size=${_rest%%:*}
        _path=${_rest#*:}
        if ! marock_is_bounded_uint "$_size" 15 || [ "$_size" -lt 1 ]; then
            marock_fail "$_name is not a positive number" 6
            return 6
        fi
        if [ ! -f "$MAROCK_SYSTEM_MOUNT/$_path" ] ||
            [ -L "$MAROCK_SYSTEM_MOUNT/$_path" ]; then
            marock_fail "manifest file missing on system volume: $_path" 6
            return 6
        fi
        _actual=$(stat -c %s "$MAROCK_SYSTEM_MOUNT/$_path" 2>/dev/null) || _actual=
        if [ "$_actual" != "$_size" ]; then
            marock_fail "size mismatch for $_path (manifest $_size, actual $_actual)" 6
            return 6
        fi
    done
    if [ "$MAROCK_MANIFEST_VERSION" = 2 ]; then
        # Signed block count must cover exactly the signed squashfs size:
        # fewer blocks would leave a tail outside dm-verity, more would
        # not open. (Sizes are < 2^63; dash arithmetic is 64-bit here.)
        _expected_blocks=$(( (MAROCK_SQUASHFS_SIZE +
            MAROCK_VERITY_DATA_BLOCK_SIZE - 1) /
            MAROCK_VERITY_DATA_BLOCK_SIZE ))
        if [ "$MAROCK_VERITY_DATA_BLOCKS" -ne "$_expected_blocks" ]; then
            marock_fail "VERITY_DATA_BLOCKS does not cover SQUASHFS_SIZE exactly" 6
            return 6
        fi
    fi
    return 0
}

# dm-verity over loop devices (read-only). Root hash and every parameter
# come only from the signature-verified manifest. Corruption policy
# defaults to kernel panic: a tampered root filesystem must not keep
# running. --ignore-corruption / --check-at-most-once are never used.
marock_open_verity() {
    # Never silently downgrade the corruption policy: an unrecognised
    # value used to fall through to dm-verity's ioerror default.
    case $MAROCK_VERITY_ON_CORRUPTION in panic | restart | ioerror) ;; *)
        marock_fail "VERITY_ON_CORRUPTION must be panic|restart|ioerror" 7
        return 7
        ;;
    esac
    case $MAROCK_VERITY_FULL_VERIFY in 0 | 1) ;; *)
        marock_fail "VERITY_FULL_VERIFY must be 0 or 1" 7
        return 7
        ;;
    esac
    MAROCK_LOOP_DATA=$("$MAROCK_CMD_LOSETUP" -r --find --show \
        "$MAROCK_SYSTEM_MOUNT/$MAROCK_SQUASHFS_PATH" 2>/dev/null) || MAROCK_LOOP_DATA=
    if [ -z "$MAROCK_LOOP_DATA" ]; then
        marock_fail "cannot set up read-only loop device for squashfs" 7
        return 7
    fi
    MAROCK_LOOP_HASH=$("$MAROCK_CMD_LOSETUP" -r --find --show \
        "$MAROCK_SYSTEM_MOUNT/$MAROCK_VERITY_PATH" 2>/dev/null) || MAROCK_LOOP_HASH=
    if [ -z "$MAROCK_LOOP_HASH" ]; then
        marock_fail "cannot set up read-only loop device for verity tree" 7
        return 7
    fi
    case $MAROCK_VERITY_ON_CORRUPTION in
        panic) _corr=--panic-on-corruption ;;
        restart) _corr=--restart-on-corruption ;;
        *) _corr= ;;
    esac
    _params=
    if [ "$MAROCK_MANIFEST_VERSION" = 2 ]; then
        _params="--data-block-size=$MAROCK_VERITY_DATA_BLOCK_SIZE"
        _params="$_params --hash-block-size=$MAROCK_VERITY_HASH_BLOCK_SIZE"
        _params="$_params --data-blocks=$MAROCK_VERITY_DATA_BLOCKS"
        _params="$_params --salt=$MAROCK_VERITY_SALT_HEX"
        if [ "$MAROCK_VERITY_SUPERBLOCK" = 0 ]; then
            _params="$_params --no-superblock"
        fi
    fi
    if [ "$MAROCK_VERITY_FULL_VERIFY" = 1 ]; then
        marock_log "full dm-verity verification of root filesystem (slow)"
        # shellcheck disable=SC2086 # $_params: fixed flags from signed manifest
        if ! "$MAROCK_CMD_VERITYSETUP" verify --hash=sha256 $_params \
            "$MAROCK_LOOP_DATA" "$MAROCK_LOOP_HASH" \
            "$MAROCK_VERITY_ROOT_HASH"; then
            marock_fail "dm-verity full verification failed" 7
            return 7
        fi
    fi
    # shellcheck disable=SC2086 # $_corr/$_params: empty or fixed flags
    if ! "$MAROCK_CMD_VERITYSETUP" open --hash=sha256 $_corr $_params \
        "$MAROCK_LOOP_DATA" marock-root "$MAROCK_LOOP_HASH" \
        "$MAROCK_VERITY_ROOT_HASH"; then
        marock_fail "dm-verity open failed (root hash mismatch or corrupt tree)" 7
        return 7
    fi
    _m_verity_open=1
    if ! marock_device_ok "$MAROCK_MAPPER_DIR/marock-root"; then
        marock_fail "dm-verity mapper device did not appear" 7
        return 7
    fi
    marock_log "dm-verity root verified (release $MAROCK_RELEASE)"
    return 0
}

# Mount the verified squashfs read-only at the live-boot lower path.
# Split out so the installer-path gate (marock-verity-gate.sh) can stop
# here and hand the verified lowerdir to live-boot instead of building
# its own overlay.
marock_mount_verified_lower() {
    mkdir -p "$MAROCK_LOWER_MOUNT" || {
        marock_fail "cannot create root mount points" 8
        return 8
    }
    if ! "$MAROCK_CMD_MOUNT" -t squashfs -o ro,nodev \
        "$MAROCK_MAPPER_DIR/marock-root" "$MAROCK_LOWER_MOUNT"; then
        marock_fail "cannot mount verified squashfs read-only" 8
        return 8
    fi
    _m_mounted_lower=1
    return 0
}

# Verified squashfs read-only as overlay lowerdir (at the same path live-boot
# uses, for live-config compatibility) + volatile tmpfs upper/work. Nothing
# writable ever touches the base system; the overlay dies with RAM.
marock_mount_root() {
    mkdir -p "$MAROCK_OVERLAY_MOUNT" "$MAROCK_ROOTMNT" || {
        marock_fail "cannot create root mount points" 8
        return 8
    }
    marock_mount_verified_lower || return $?
    if ! "$MAROCK_CMD_MOUNT" -t tmpfs \
        -o "size=$MAROCK_OVERLAY_TMPFS_SIZE,mode=755,nosuid,nodev" \
        tmpfs "$MAROCK_OVERLAY_MOUNT"; then
        marock_fail "cannot mount tmpfs overlay" 8
        return 8
    fi
    _m_mounted_tmpfs=1
    mkdir -p "$MAROCK_OVERLAY_MOUNT/upper" "$MAROCK_OVERLAY_MOUNT/work" || {
        marock_fail "cannot create overlay upper/work dirs" 8
        return 8
    }
    if ! "$MAROCK_CMD_MOUNT" -t overlay overlay \
        -o "lowerdir=$MAROCK_LOWER_MOUNT,upperdir=$MAROCK_OVERLAY_MOUNT/upper,workdir=$MAROCK_OVERLAY_MOUNT/work" \
        "$MAROCK_ROOTMNT"; then
        marock_fail "cannot mount overlay root filesystem" 8
        return 8
    fi
    _m_mounted_overlay=1
    return 0
}

marock_write_state() {
    mkdir -p "$MAROCK_STATE_DIR" 2>/dev/null || return 0
    {
        printf 'mode=secure\n'
        printf 'verity=dm-verity\n'
        printf 'manifest_version=%s\n' "$MAROCK_MANIFEST_VERSION"
        printf 'security_version=%s\n' "$MAROCK_SECURITY_VERSION"
        printf 'release=%s\n' "$MAROCK_RELEASE"
        printf 'verity_root_hash=%s\n' "$MAROCK_VERITY_ROOT_HASH"
        printf 'system_device=%s\n' "$MAROCK_DEVICE"
    } >"$MAROCK_STATE_DIR/state" 2>/dev/null || true
}

# Full Secure Mode sequence. Returns non-zero only in test mode; in
# production every failure powers off inside marock_fail.
marock_mountroot() {
    mkdir -p "$MAROCK_STATE_DIR" 2>/dev/null || true
    marock_parse_cmdline || return $?
    if [ "$MAROCK_SECURE" != 1 ]; then
        marock_fail "boot=marock without marock.secure=1 (misconfiguration; use Normal Mode entry for upstream live-boot)" 2
        return 2
    fi
    marock_load_config || return $?
    marock_log "Marock Secure Mode: encrypted + verified boot"
    marock_discover_device || return $?
    marock_unlock || return $?
    marock_mount_system || return $?
    marock_verify_manifest || return $?
    marock_open_verity || return $?
    marock_mount_root || return $?
    marock_write_state
    marock_log "verified root filesystem mounted; continuing boot"
    return 0
}
