#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# shellcheck disable=SC2034,SC2016,SC2030,SC2031 # subshell exports are intentional per-case isolation # MAROCK_* vars are consumed by the sourced lib; mock bodies expand at runtime
# Unit tests for marock-common.sh using mock privileged commands, plus one
# real Ed25519 sign/verify round-trip with openssl. No root, no devices.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
lib=$here/../lib/marock-common.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pass=0
fail=0

UUID=11111111-2222-3333-4444-555555555555
OTHER_UUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
HASH=$(printf 'a%.0s' {1..64})

make_mocks() {
    local d=$1
    mkdir -p "$d"
    cat >"$d/cryptsetup" <<'EOF'
#!/bin/sh
echo "cryptsetup $*" >>"$MOCK_LOG"
case $1 in
isLuks) exit 0 ;;
open)
    [ "${MOCK_CRYPT_FAIL:-0}" = 1 ] && exit 2
    # last arg is the mapper name
    for last; do :; done
    : >"$MAROCK_MAPPER_DIR/$last"
    exit 0 ;;
close) rm -f "$MAROCK_MAPPER_DIR/$2"; exit 0 ;;
esac
exit 0
EOF
    cat >"$d/veritysetup" <<'EOF'
#!/bin/sh
echo "veritysetup $*" >>"$MOCK_LOG"
case $1 in
open)
    [ "${MOCK_VERITY_FAIL:-0}" = 1 ] && exit 1
    : >"$MAROCK_MAPPER_DIR/marock-root"
    exit 0 ;;
verify)
    [ "${MOCK_VERITY_VERIFY_FAIL:-0}" = 1 ] && exit 1
    exit 0 ;;
close) rm -f "$MAROCK_MAPPER_DIR/marock-root"; exit 0 ;;
esac
exit 0
EOF
    cat >"$d/openssl" <<'EOF'
#!/bin/sh
echo "openssl $*" >>"$MOCK_LOG"
# mock verify: signature file must start with GOOD (padded to 64 bytes)
while [ $# -gt 0 ]; do
    if [ "$1" = -sigfile ]; then
        case $(cat "$2") in GOOD*) exit 0 ;; *) exit 1 ;; esac
    fi
    shift
done
exit 1
EOF
    cat >"$d/blkid" <<'EOF'
#!/bin/sh
echo "blkid $*" >>"$MOCK_LOG"
printf '%s' "${MOCK_BLKID_OUT:-}"
exit 0
EOF
    cat >"$d/losetup" <<'EOF'
#!/bin/sh
echo "losetup $*" >>"$MOCK_LOG"
case $1 in
-r)
    n=$(cat "$MOCK_LOOP_COUNTER" 2>/dev/null || echo 0)
    n=$((n + 1)); echo "$n" >"$MOCK_LOOP_COUNTER"
    echo "/dev/loop$n" ;;
esac
exit 0
EOF
    cat >"$d/mount" <<'EOF'
#!/bin/sh
echo "mount $*" >>"$MOCK_LOG"
for last; do :; done
mkdir -p "$last"
exit 0
EOF
    cat >"$d/umount" <<'EOF'
#!/bin/sh
echo "umount $*" >>"$MOCK_LOG"
exit 0
EOF
    printf '#!/bin/sh\necho "poweroff $*" >>"$MOCK_LOG"\nexit 0\n' >"$d/poweroff"
    printf '#!/bin/sh\nexit 0\n' >"$d/sleep"
    printf '#!/bin/sh\nexit 0\n' >"$d/sync"
    chmod +x "$d"/*
}

# Fresh fixture per case; echoes the case dir.
make_fixture() {
    local d=$work/$1
    mkdir -p "$d/system/live" "$d/by-uuid" "$d/by-partlabel" "$d/mapper" \
        "$d/state" "$d/rootmnt" "$d/lower" "$d/overlay" "$d/mocks"
    printf 'fake-squashfs-content' >"$d/system/live/filesystem.squashfs"
    printf 'fake-verity-tree' >"$d/system/live/filesystem.verity"
    local ss vs
    ss=$(stat -c %s "$d/system/live/filesystem.squashfs")
    vs=$(stat -c %s "$d/system/live/filesystem.verity")
    cat >"$d/system/manifest" <<EOF
MAROCK_MANIFEST_VERSION=2
RELEASE=0.3.0-test
SECURITY_VERSION=2
SQUASHFS_PATH=live/filesystem.squashfs
VERITY_PATH=live/filesystem.verity
VERITY_ROOT_HASH=$HASH
VERITY_SALT_HEX=$(printf '0%.0s' {1..64})
VERITY_DATA_BLOCKS=1
VERITY_DATA_BLOCK_SIZE=4096
VERITY_HASH_BLOCK_SIZE=4096
VERITY_SUPERBLOCK=0
SQUASHFS_SIZE=$ss
VERITY_SIZE=$vs
SQUASHFS_SHA256=$HASH
EOF
    # raw Ed25519 signatures are exactly 64 bytes; pad the mock marker
    printf 'GOOD%060d' 0 >"$d/system/manifest.sig"
    printf 'dummy-pubkey' >"$d/pubkey.pem"
    printf 'boot=marock marock.secure=1 quiet\n' >"$d/cmdline"
    printf 'PINNED_UUID=%s\nDISCOVERY_TIMEOUT=0\n' "$UUID" >"$d/initramfs.conf"
    : >"$d/by-uuid/$UUID"
    : >"$d/mock.log"
    make_mocks "$d/mocks"
    printf '%s' "$d"
}

# Run marock_mountroot in a subshell with mocks. Extra env via environment.
run_case() {
    local d=$1
    (
        export MOCK_LOG=$d/mock.log MOCK_LOOP_COUNTER=$d/loop-counter
        export MAROCK_MAPPER_DIR=$d/mapper
        MAROCK_CMDLINE_FILE=$d/cmdline
        MAROCK_CONFIG_FILE=$d/initramfs.conf
        MAROCK_PUBKEY_PATH=$d/pubkey.pem
        MAROCK_DEV_BY_UUID_DIR=$d/by-uuid
        MAROCK_DEV_BY_PARTLABEL_DIR=$d/by-partlabel
        MAROCK_SYSTEM_MOUNT=$d/system
        MAROCK_LOWER_MOUNT=$d/lower
        MAROCK_OVERLAY_MOUNT=$d/overlay
        MAROCK_STATE_DIR=$d/state
        MAROCK_ROOTMNT=$d/rootmnt
        MAROCK_FAIL_ACTION='return'
        MAROCK_ALLOW_NONBLOCK=1
        MAROCK_CMD_CRYPTSETUP=$d/mocks/cryptsetup
        MAROCK_CMD_VERITYSETUP=$d/mocks/veritysetup
        MAROCK_CMD_OPENSSL=${MAROCK_CMD_OPENSSL_OVERRIDE:-$d/mocks/openssl}
        MAROCK_CMD_BLKID=$d/mocks/blkid
        MAROCK_CMD_LOSETUP=$d/mocks/losetup
        MAROCK_CMD_MOUNT=$d/mocks/mount
        MAROCK_CMD_UMOUNT=$d/mocks/umount
        MAROCK_CMD_POWEROFF=$d/mocks/poweroff
        MAROCK_CMD_SLEEP=$d/mocks/sleep
        MAROCK_CMD_SYNC=$d/mocks/sync
        # Variables above are consumed by the sourced library.
        # shellcheck disable=SC2034
        # shellcheck source=/dev/null
        . "$lib"
        marock_mountroot
    ) >"$d/out.log" 2>&1
    echo $?
}

check() { # name condition-result(0/1)
    if [[ $2 -eq 0 ]]; then
        pass=$((pass + 1)); echo "PASS: $1"
    else
        fail=$((fail + 1)); echo "FAIL: $1"
    fi
}
contains() { grep -q -- "$2" "$1"; }
check_rc() { # name expected-rc actual-rc
    if [[ $3 -eq $2 ]]; then check "$1" 0; else check "$1" 1; fi
}
not_contains() { ! grep -q -- "$2" "$1"; }

# 1 happy path, pinned UUID, call order cryptsetup < openssl < verity < overlay
d=$(make_fixture happy); rc=$(run_case "$d")
check_rc "happy path exits 0" 0 "$rc"
order=$(grep -nE 'cryptsetup open|openssl|veritysetup open|mount -t overlay' "$d/mock.log" |
    cut -d: -f1 | tr '\n' ' ')
sorted=$(printf '%s' "$order" | tr ' ' '\n' | sort -n | tr '\n' ' ')
if [[ $order == "$sorted" && $(printf '%s' "$order" | wc -w) -eq 4 ]]; then
    check "happy path order unlock->verify->verity->overlay" 0
else
    check "happy path order unlock->verify->verity->overlay" 1
fi
contains "$d/state/state" 'mode=secure'; check "state file written" $?
contains "$d/mock.log" 'veritysetup open --hash=sha256 --panic-on-corruption'
check "verity panic-on-corruption default" $?
contains "$d/mock.log" '--no-superblock'
check "verity params from signed manifest (no superblock)" $?
contains "$d/mock.log" '--data-blocks=1'
check "verity data-blocks from signed manifest" $?
contains "$d/state/state" 'verity=dm-verity'
check "state records dm-verity enforcement" $?
not_contains "$d/mock.log" 'passphrase'; check "no passphrase in any command" $?

# 2 bad signature: fail 6, no verity, cleanup closes LUKS
d=$(make_fixture badsig); printf 'BAD%061d' 0 >"$d/system/manifest.sig"; rc=$(run_case "$d")
check_rc "bad signature exits 6" 6 "$rc"
not_contains "$d/mock.log" 'veritysetup open'; check "bad signature: verity never opened" $?
contains "$d/mock.log" 'cryptsetup close marock-system'; check "bad signature: LUKS closed in cleanup" $?

# 3 wrong passphrase (cryptsetup open fails): fail 4, nothing mounted
d=$(make_fixture badpass); rc=$(MOCK_CRYPT_FAIL=1 run_case "$d")
check_rc "unlock failure exits 4" 4 "$rc"
not_contains "$d/mock.log" '^mount'; check "unlock failure: nothing mounted" $?

# 4 ambiguous LUKS devices, nothing pinned: fail 3
d=$(make_fixture ambiguous)
printf 'DISCOVERY_TIMEOUT=0\n' >"$d/initramfs.conf"
printf '/dev/sda2\n/dev/sdb2\n' >"$d/blkid.out"
rc=$(MOCK_BLKID_OUT="$(cat "$d/blkid.out")" run_case "$d")
check_rc "ambiguous LUKS exits 3" 3 "$rc"
not_contains "$d/mock.log" 'cryptsetup open'; check "ambiguous: no unlock attempted" $?

# 5 secret on cmdline: fail 2 before any unlock
d=$(make_fixture secret)
printf 'boot=marock marock.secure=1 marock.passphrase=hunter2\n' >"$d/cmdline"
rc=$(run_case "$d")
check_rc "cmdline secret exits 2" 2 "$rc"
not_contains "$d/mock.log" 'cryptsetup'; check "cmdline secret: cryptsetup never run" $?
not_contains "$d/out.log" 'hunter2'; check "cmdline secret never logged" $?

# 6 break= before marock.secure=1 still rejected
d=$(make_fixture break)
printf 'break=premount boot=marock marock.secure=1\n' >"$d/cmdline"
rc=$(run_case "$d")
check_rc "break= rejected regardless of order" 2 "$rc"

# 7 manifest path traversal (validly signed in mock): fail 6
d=$(make_fixture traversal)
sed -i 's|SQUASHFS_PATH=.*|SQUASHFS_PATH=../evil|' "$d/system/manifest"
rc=$(run_case "$d")
check_rc "manifest path traversal exits 6" 6 "$rc"

# 8 cmdline UUID != pinned UUID: fail 3, no unlock of foreign header
d=$(make_fixture uuidmismatch)
printf 'boot=marock marock.secure=1 marock.uuid=%s\n' "$OTHER_UUID" >"$d/cmdline"
rc=$(run_case "$d")
check_rc "uuid mismatch exits 3" 3 "$rc"
not_contains "$d/mock.log" 'cryptsetup open'; check "uuid mismatch: no unlock" $?

# 9 verity open failure: fail 7, loops detached, LUKS closed
d=$(make_fixture verityfail); rc=$(MOCK_VERITY_FAIL=1 run_case "$d")
check_rc "verity failure exits 7" 7 "$rc"
contains "$d/mock.log" 'losetup -d /dev/loop1'; check "verity failure: loop detached" $?
contains "$d/mock.log" 'cryptsetup close marock-system'; check "verity failure: LUKS closed" $?
not_contains "$d/mock.log" 'mount -t overlay'; check "verity failure: overlay never mounted" $?

# 10 real Ed25519 sign/verify with openssl, then tampered manifest
if command -v openssl >/dev/null; then
    d=$(make_fixture realcrypto)
    openssl genpkey -algorithm ED25519 -out "$d/priv.pem" 2>/dev/null
    openssl pkey -in "$d/priv.pem" -pubout -out "$d/pubkey.pem" 2>/dev/null
    openssl pkeyutl -sign -inkey "$d/priv.pem" -rawin \
        -in "$d/system/manifest" -out "$d/system/manifest.sig"
    rc=$(MAROCK_CMD_OPENSSL_OVERRIDE=openssl run_case "$d")
    check_rc "real Ed25519 manifest verifies" 0 "$rc"
    sed -i 's/RELEASE=.*/RELEASE=9.9.9-evil/' "$d/system/manifest"
    : >"$d/mock.log"
    rc=$(MAROCK_CMD_OPENSSL_OVERRIDE=openssl run_case "$d")
    check_rc "tampered manifest rejected by real openssl" 6 "$rc"
else
    echo "SKIP: openssl not available"
fi

# 11 anti-rollback: signed manifest below pinned floor refused, no verity
d=$(make_fixture rollback)
printf 'PINNED_UUID=%s\nDISCOVERY_TIMEOUT=0\nMIN_SECURITY_VERSION=3\n' "$UUID" >"$d/initramfs.conf"
rc=$(run_case "$d")
check_rc "anti-rollback floor exits 6" 6 "$rc"
not_contains "$d/mock.log" 'veritysetup open'; check "anti-rollback: verity never opened" $?

# 12 duplicate manifest key refused
d=$(make_fixture dupkey)
printf 'RELEASE=9.9.9-evil\n' >>"$d/system/manifest"
rc=$(run_case "$d")
check_rc "duplicate manifest key exits 6" 6 "$rc"

# 13 data-blocks not covering squashfs size refused
d=$(make_fixture blocks)
sed -i 's/VERITY_DATA_BLOCKS=1/VERITY_DATA_BLOCKS=7/' "$d/system/manifest"
rc=$(run_case "$d")
check_rc "data-blocks mismatch exits 6" 6 "$rc"

# 14 symlinked squashfs refused (redirect outside SYSTEM)
d=$(make_fixture symlink)
mv "$d/system/live/filesystem.squashfs" "$d/system/live/real.squashfs"
ln -s real.squashfs "$d/system/live/filesystem.squashfs"
rc=$(run_case "$d")
check_rc "symlinked squashfs exits 6" 6 "$rc"
not_contains "$d/mock.log" 'losetup'; check "symlink: loop never set up" $?

# 15 manifest v1 refused by default
d=$(make_fixture v1)
printf 'MAROCK_MANIFEST_VERSION=1\nRELEASE=0.1.0-test\nSQUASHFS_PATH=live/filesystem.squashfs\nVERITY_PATH=live/filesystem.verity\nVERITY_ROOT_HASH=%s\nSQUASHFS_SIZE=21\nVERITY_SIZE=16\n' "$HASH" >"$d/system/manifest"
rc=$(run_case "$d")
check_rc "manifest v1 refused exits 6" 6 "$rc"

# 16 short signature refused before openssl
d=$(make_fixture shortsig); printf 'GOOD' >"$d/system/manifest.sig"; rc=$(run_case "$d")
check_rc "short signature exits 6" 6 "$rc"
not_contains "$d/mock.log" 'openssl'; check "short signature: openssl never run" $?

# 17 full-verify mode runs veritysetup verify before open; failure blocks
d=$(make_fixture fullverify)
printf 'PINNED_UUID=%s\nDISCOVERY_TIMEOUT=0\nVERITY_FULL_VERIFY=1\n' "$UUID" >"$d/initramfs.conf"
rc=$(run_case "$d")
check_rc "full verify happy path exits 0" 0 "$rc"
contains "$d/mock.log" 'veritysetup verify'; check "full verify invoked" $?
d=$(make_fixture fullverifyfail)
printf 'PINNED_UUID=%s\nDISCOVERY_TIMEOUT=0\nVERITY_FULL_VERIFY=1\n' "$UUID" >"$d/initramfs.conf"
rc=$(MOCK_VERITY_VERIFY_FAIL=1 run_case "$d")
check_rc "full verify failure exits 7" 7 "$rc"
not_contains "$d/mock.log" 'veritysetup open'; check "full verify failure: never opened" $?

# 18 installer-path gate: verify+open+mount lower, tamper refused
d=$(make_fixture gate)
(
    export MOCK_LOG=$d/mock.log MOCK_LOOP_COUNTER=$d/loop-counter
    MAROCK_LIB=$lib MAROCK_SYSTEM_MOUNT=$d/system \
    MAROCK_PUBKEY_PATH=$d/pubkey.pem MAROCK_LOWER_MOUNT=$d/lower \
    MAROCK_STATE_DIR=$d/state MAROCK_MAPPER_DIR=$d/mapper \
    MAROCK_FAIL_ACTION='return' MAROCK_ALLOW_NONBLOCK=1 \
    MAROCK_CMD_VERITYSETUP=$d/mocks/veritysetup \
    MAROCK_CMD_OPENSSL=$d/mocks/openssl \
    MAROCK_CMD_LOSETUP=$d/mocks/losetup \
    MAROCK_CMD_MOUNT=$d/mocks/mount MAROCK_CMD_UMOUNT=$d/mocks/umount \
    MAROCK_CMD_SLEEP=$d/mocks/sleep MAROCK_CMD_SYNC=$d/mocks/sync \
    MAROCK_CMD_POWEROFF=$d/mocks/poweroff \
    sh "$here/../lib/marock-verity-gate.sh"
) >"$d/gate.log" 2>&1; rc=$?
check_rc "verity gate happy path exits 0" 0 "$rc"
contains "$d/mock.log" 'mount -t squashfs -o ro,nodev'
check "gate mounts verified squashfs ro" $?
d=$(make_fixture gatebad)
printf 'BAD%061d' 0 >"$d/system/manifest.sig"
(
    export MOCK_LOG=$d/mock.log MOCK_LOOP_COUNTER=$d/loop-counter
    MAROCK_LIB=$lib MAROCK_SYSTEM_MOUNT=$d/system \
    MAROCK_PUBKEY_PATH=$d/pubkey.pem MAROCK_LOWER_MOUNT=$d/lower \
    MAROCK_STATE_DIR=$d/state MAROCK_MAPPER_DIR=$d/mapper \
    MAROCK_FAIL_ACTION='return' MAROCK_ALLOW_NONBLOCK=1 \
    MAROCK_CMD_VERITYSETUP=$d/mocks/veritysetup \
    MAROCK_CMD_OPENSSL=$d/mocks/openssl \
    MAROCK_CMD_LOSETUP=$d/mocks/losetup \
    MAROCK_CMD_MOUNT=$d/mocks/mount MAROCK_CMD_UMOUNT=$d/mocks/umount \
    MAROCK_CMD_SLEEP=$d/mocks/sleep MAROCK_CMD_SYNC=$d/mocks/sync \
    MAROCK_CMD_POWEROFF=$d/mocks/poweroff \
    sh "$here/../lib/marock-verity-gate.sh"
) >"$d/gate.log" 2>&1; rc=$?
check_rc "verity gate bad signature exits 6" 6 "$rc"
not_contains "$d/mock.log" 'mount -t squashfs'
check "gate bad signature: squashfs never mounted" $?

# 19 uppercase pinned/cmdline UUIDs match the lowercase by-uuid device
d=$(make_fixture upperuuid)
rm "$d/by-uuid/$UUID"; : >"$d/by-uuid/$OTHER_UUID"
printf 'PINNED_UUID=AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE\nDISCOVERY_TIMEOUT=0\n' \
    >"$d/initramfs.conf"
printf 'boot=marock marock.secure=1 marock.uuid=%s quiet\n' "$OTHER_UUID" \
    >"$d/cmdline"
rc=$(run_case "$d")
check_rc "uppercase UUIDs normalised, happy path exits 0" 0 "$rc"

# 20 duplicate/conflicting cmdline tokens refused (no last-token-wins)
d=$(make_fixture dupsecure)
printf 'boot=marock marock.secure=0 marock.secure=1 quiet\n' >"$d/cmdline"
rc=$(run_case "$d")
check_rc "duplicate marock.secure exits 2" 2 "$rc"
not_contains "$d/mock.log" 'cryptsetup'; check "duplicate secure: no unlock" $?
d=$(make_fixture initshell)
printf 'boot=marock marock.secure=1 init=/bin/sh quiet\n' >"$d/cmdline"
rc=$(run_case "$d")
check_rc "init=/bin/sh rescue override exits 2" 2 "$rc"
d=$(make_fixture envinject)
printf 'boot=marock marock.secure=1 MAROCK_FAIL_ACTION=return quiet\n' \
    >"$d/cmdline"
rc=$(run_case "$d")
check_rc "MAROCK_* cmdline env injection exits 2" 2 "$rc"
not_contains "$d/mock.log" 'cryptsetup'; check "env injection: no unlock" $?

# 21 unbounded/non-canonical numbers fail closed instead of being
# skipped by a dash comparison error (or looping forever)
d=$(make_fixture hugetimeout)
printf 'PINNED_UUID=%s\nDISCOVERY_TIMEOUT=99999999999999999999999\n' "$UUID" \
    >"$d/initramfs.conf"
rc=$(run_case "$d")
check_rc "huge DISCOVERY_TIMEOUT exits 2 (no hang)" 2 "$rc"
d=$(make_fixture partlabeltrav)
printf 'DISCOVERY_TIMEOUT=0\nPARTLABEL=../../dev/sda\n' >"$d/initramfs.conf"
rc=$(run_case "$d")
check_rc "PARTLABEL path traversal exits 2" 2 "$rc"
not_contains "$d/mock.log" 'cryptsetup open'
check "PARTLABEL traversal: no unlock" $?
d=$(make_fixture hugesecver)
sed -i 's/SECURITY_VERSION=.*/SECURITY_VERSION=99999999999999999999999/' \
    "$d/system/manifest"
rc=$(run_case "$d")
check_rc "huge SECURITY_VERSION exits 6" 6 "$rc"
d=$(make_fixture hugeblocks)
sed -i 's/VERITY_DATA_BLOCKS=.*/VERITY_DATA_BLOCKS=99999999999999999999999/' \
    "$d/system/manifest"
rc=$(run_case "$d")
check_rc "huge VERITY_DATA_BLOCKS exits 6" 6 "$rc"
not_contains "$d/mock.log" 'veritysetup open'
check "huge data-blocks: verity never opened" $?
d=$(make_fixture leadingzero)
sed -i 's/SECURITY_VERSION=.*/SECURITY_VERSION=02/' "$d/system/manifest"
rc=$(run_case "$d")
check_rc "leading-zero SECURITY_VERSION exits 6" 6 "$rc"

# 22 gate cannot be downgraded to manifest v1 via its environment
d=$(make_fixture gatev1)
printf 'MAROCK_MANIFEST_VERSION=1\nRELEASE=0.1.0-test\nSQUASHFS_PATH=live/filesystem.squashfs\nVERITY_PATH=live/filesystem.verity\nVERITY_ROOT_HASH=%s\nSQUASHFS_SIZE=21\nVERITY_SIZE=16\n' "$HASH" >"$d/system/manifest"
(
    export MOCK_LOG=$d/mock.log MOCK_LOOP_COUNTER=$d/loop-counter
    MAROCK_LIB=$lib MAROCK_SYSTEM_MOUNT=$d/system \
    MAROCK_PUBKEY_PATH=$d/pubkey.pem MAROCK_LOWER_MOUNT=$d/lower \
    MAROCK_STATE_DIR=$d/state MAROCK_MAPPER_DIR=$d/mapper \
    MAROCK_FAIL_ACTION='return' MAROCK_ALLOW_NONBLOCK=1 \
    MAROCK_REQUIRE_MANIFEST_V2=0 \
    MAROCK_CMD_VERITYSETUP=$d/mocks/veritysetup \
    MAROCK_CMD_OPENSSL=$d/mocks/openssl \
    MAROCK_CMD_LOSETUP=$d/mocks/losetup \
    MAROCK_CMD_MOUNT=$d/mocks/mount MAROCK_CMD_UMOUNT=$d/mocks/umount \
    MAROCK_CMD_SLEEP=$d/mocks/sleep MAROCK_CMD_SYNC=$d/mocks/sync \
    MAROCK_CMD_POWEROFF=$d/mocks/poweroff \
    sh "$here/../lib/marock-verity-gate.sh"
) >"$d/gate.log" 2>&1; rc=$?
check_rc "gate refuses v1 even with REQUIRE_MANIFEST_V2=0 env" 6 "$rc"
not_contains "$d/mock.log" 'mount -t squashfs'
check "gate v1 downgrade: squashfs never mounted" $?

# 23 gate refuses MAROCK_* tokens on the real kernel cmdline (env
# injection), tested in a mount namespace with poweroff/sleep mocked
# via bind mounts so the host is never powered off.
if unshare -rm true 2>/dev/null; then
    d=$(make_fixture gateinject)
    printf 'quiet MAROCK_FAIL_ACTION=return\n' >"$d/fake-cmdline"
    (
        export MOCK_LOG=$d/mock.log MOCK_LOOP_COUNTER=$d/loop-counter
        export GATE=$here/../lib/marock-verity-gate.sh
        export FAKE_CMDLINE=$d/fake-cmdline
        export MOCK_POWEROFF=$d/mocks/poweroff MOCK_SLEEP=$d/mocks/sleep
        MAROCK_LIB=$lib MAROCK_SYSTEM_MOUNT=$d/system \
        MAROCK_PUBKEY_PATH=$d/pubkey.pem MAROCK_LOWER_MOUNT=$d/lower \
        MAROCK_STATE_DIR=$d/state MAROCK_MAPPER_DIR=$d/mapper \
        MAROCK_FAIL_ACTION='return' MAROCK_ALLOW_NONBLOCK=1 \
        MAROCK_CMD_VERITYSETUP=$d/mocks/veritysetup \
        MAROCK_CMD_OPENSSL=$d/mocks/openssl \
        MAROCK_CMD_LOSETUP=$d/mocks/losetup \
        MAROCK_CMD_MOUNT=$d/mocks/mount MAROCK_CMD_UMOUNT=$d/mocks/umount \
        unshare -rm sh -c '
            set -e
            mount --bind "$FAKE_CMDLINE" /proc/cmdline
            mount --bind "$MOCK_POWEROFF" /usr/sbin/poweroff
            mount --bind "$MOCK_SLEEP" /usr/bin/sleep
            exec sh "$GATE"'
    ) >"$d/gate.log" 2>&1; rc=$?
    check_rc "gate cmdline env injection exits 2" 2 "$rc"
    contains "$d/mock.log" 'poweroff'
    check "gate env injection: poweroff attempted (mocked)" $?
    not_contains "$d/mock.log" 'mount -t squashfs'
    check "gate env injection: squashfs never mounted" $?
else
    echo "SKIP: unshare -rm unavailable for gate cmdline-injection test"
fi

# 24 install.sh dry-run + real install into staging dir
d=$work/install; mkdir -p "$d"
"$here/../install.sh" --dry-run --destdir "$d/stage" >"$d/dry.log" 2>&1
contains "$d/dry.log" 'etc/initramfs-tools/scripts/marock'
check "install --dry-run lists boot script" $?
"$here/../install.sh" --destdir "$d/stage" >"$d/real.log" 2>&1
if [[ -x $d/stage/etc/initramfs-tools/hooks/marock &&
   -x $d/stage/etc/initramfs-tools/scripts/marock &&
   -f $d/stage/lib/marock/marock-common.sh &&
   -x $d/stage/lib/marock/marock-verity-gate.sh ]]; then
  check "install produces executable hook/scripts + lib" 0
else
  check "install produces executable hook/scripts + lib" 1
fi

# 25 rescue/secret cmdline spellings beyond break=/init= are refused
d=$(make_fixture systemdunit)
printf 'boot=marock marock.secure=1 systemd.unit=rescue.target quiet\n' \
    >"$d/cmdline"
rc=$(run_case "$d")
check_rc "systemd.unit=rescue.target exits 2" 2 "$rc"
not_contains "$d/mock.log" 'cryptsetup'
check "systemd.unit: no unlock" $?
d=$(make_fixture lukkey)
printf 'boot=marock marock.secure=1 rd.luks.key=/dev/sda1 quiet\n' \
    >"$d/cmdline"
rc=$(run_case "$d")
check_rc "rd.luks.key= exits 2" 2 "$rc"
not_contains "$d/mock.log" 'cryptsetup'
check "rd.luks.key: no unlock" $?

# 26 init-top lockdown: marock.secure=1 without exactly one boot=marock
# must power off instead of falling through to live-boot; the shipped
# installer contract (boot=live marock.mode=secure) stays untouched.
run_lockdown() { # fixture-dir cmdline-content
    local d=$1
    printf '%s\n' "$2" >"$d/fake-cmdline"
    cat >"$d/mocks/sleep-kill" <<'EOF'
#!/bin/sh
echo "sleep $*" >>"$MOCK_LOG"
# terminate the spin loop after the (mocked) poweroff attempt
[ "$1" = 3600 ] && kill -TERM "$PPID"
exit 0
EOF
    chmod +x "$d/mocks/sleep-kill"
    (
        export MOCK_LOG=$d/mock.log
        export LOCKDOWN=$here/../scripts/init-top/marock-lockdown
        export FAKE_CMDLINE=$d/fake-cmdline
        export MOCK_POWEROFF=$d/mocks/poweroff
        export MOCK_SLEEP=$d/mocks/sleep-kill
        unshare -rm sh -c '
            mount --bind "$FAKE_CMDLINE" /proc/cmdline || exit 99
            mount --bind "$MOCK_POWEROFF" /usr/sbin/poweroff || exit 99
            mount --bind "$MOCK_SLEEP" /usr/bin/sleep || exit 99
            . "$LOCKDOWN"
            echo lockdown-ok'
    ) >"$d/lockdown.log" 2>&1
    echo $?
}
if unshare -rm true 2>/dev/null; then
    d=$(make_fixture lockdownlive)
    rc=$(run_lockdown "$d" 'boot=live marock.secure=1 quiet')
    if [[ $rc -eq 99 ]]; then
        echo "SKIP: cannot bind-mount for lockdown test"
    else
        contains "$d/mock.log" 'poweroff'
        check "secure=1 boot=live: poweroff attempted (mocked)" $?
        not_contains "$d/lockdown.log" 'lockdown-ok'
        check "secure=1 boot=live: never falls through to boot script" $?
        d=$(make_fixture lockdowndup)
        rc=$(run_lockdown "$d" 'boot=marock boot=live marock.secure=1')
        contains "$d/mock.log" 'poweroff'
        check "duplicate boot= with secure=1: poweroff attempted" $?
        d=$(make_fixture lockdownok)
        rc=$(run_lockdown "$d" 'boot=marock marock.secure=1 quiet')
        check_rc "secure=1 boot=marock: lockdown passes" 0 "$rc"
        contains "$d/lockdown.log" 'lockdown-ok'
        check "secure=1 boot=marock: boot continues" $?
        d=$(make_fixture lockdownshipped)
        rc=$(run_lockdown "$d" 'boot=live marock.mode=secure quiet')
        check_rc "shipped boot=live marock.mode=secure untouched" 0 "$rc"
        not_contains "$d/mock.log" 'poweroff'
        check "shipped contract: no poweroff from lockdown" $?
    fi
else
    echo "SKIP: unshare -rm unavailable for lockdown tests"
fi

# 27 build hook: presence of config/key files is not pinning. An
# .example-verbatim config (empty PINNED_UUID), REQUIRE_MANIFEST_V2=0,
# or a private key in the pubkey slot must fail the build; a real
# pinned config + Ed25519 public key passes; the unpinned prototype
# escape hatch stays explicit.
if command -v openssl >/dev/null && unshare -rm true 2>/dev/null; then
    hookwork=$work/hook; mkdir -p "$hookwork/stubbin"
    for b in cryptsetup veritysetup blkid losetup sha256sum; do
        printf '#!/bin/sh\nexit 0\n' >"$hookwork/stubbin/$b"
        chmod +x "$hookwork/stubbin/$b"
    done
    ln -s "$(command -v openssl)" "$hookwork/stubbin/openssl"
    cat >"$hookwork/hook-functions" <<'EOF'
copy_exec() { echo "copy_exec $1" >>"$HOOK_LOG"; }
manual_add_modules() { :; }
EOF
    openssl genpkey -algorithm ED25519 -out "$hookwork/priv.pem" 2>/dev/null
    openssl pkey -in "$hookwork/priv.pem" -pubout \
        -out "$hookwork/pub.pem" 2>/dev/null
    run_hook() { # case-dir allow-unpinned(0/1)
        local d=$1
        (
            export DESTDIR=$d/dest HOOK_LOG=$d/hook.log
            export MAROCK_HOST_ETC=$d/etc MAROCK_HOST_LIB=$d/lib
            export MAROCK_ALLOW_UNPINNED_BUILD=$2
            export HOOK=$here/../hooks/marock
            export HOOK_FUNCTIONS_STUB=$hookwork/hook-functions
            PATH=$hookwork/stubbin:$PATH unshare -rm sh -c '
                [ -d /usr/share/initramfs-tools ] || exit 99
                mount -t tmpfs tmpfs /usr/share/initramfs-tools || exit 99
                cp "$HOOK_FUNCTIONS_STUB" \
                    /usr/share/initramfs-tools/hook-functions
                exec sh "$HOOK"'
        ) >"$d/hook.out" 2>&1
        echo $?
    }
    make_hook_fixture() { # name config-content key-source
        local d=$work/$1
        mkdir -p "$d/etc" "$d/lib" "$d/dest"
        cp "$lib" "$d/lib/marock-common.sh"
        cp "$here/../lib/marock-verity-gate.sh" "$d/lib/"
        printf '%s\n' "$2" >"$d/etc/initramfs.conf"
        cp "$3" "$d/etc/marock-release.pubkey.pem"
        : >"$d/hook.log"
        printf '%s' "$d"
    }
    valid_conf="PINNED_UUID=$UUID
MIN_SECURITY_VERSION=2
REQUIRE_MANIFEST_V2=1
PUBKEY_PATH=/etc/marock/marock-release.pubkey.pem"
    d=$(make_hook_fixture hookvalid "$valid_conf" "$hookwork/pub.pem")
    rc=$(run_hook "$d" 0)
    if [[ $rc -eq 99 ]]; then
        echo "SKIP: cannot stage hook-functions for hook tests"
    else
        check_rc "hook accepts pinned config + Ed25519 pubkey" 0 "$rc"
        if [[ -f $d/dest/etc/marock/initramfs.conf &&
           -f $d/dest/etc/marock/marock-release.pubkey.pem ]]; then
            check "hook embeds config and key" 0
        else
            check "hook embeds config and key" 1
        fi
        d=$(make_hook_fixture hookempty \
            "PINNED_UUID=
MIN_SECURITY_VERSION=1" "$hookwork/pub.pem")
        rc=$(run_hook "$d" 0)
        if [[ $rc -ne 0 ]]; then
            check "hook rejects empty PINNED_UUID (.example verbatim)" 0
        else
            check "hook rejects empty PINNED_UUID (.example verbatim)" 1
        fi
        if [[ ! -f $d/dest/etc/marock/initramfs.conf ]]; then
            check "empty PINNED_UUID: config not embedded" 0
        else
            check "empty PINNED_UUID: config not embedded" 1
        fi
        rc=$(run_hook "$d" 1)
        check_rc "empty PINNED_UUID only with explicit unpinned flag" 0 "$rc"
        d=$(make_hook_fixture hookv1 \
            "PINNED_UUID=$UUID
MIN_SECURITY_VERSION=1
REQUIRE_MANIFEST_V2=0" "$hookwork/pub.pem")
        rc=$(run_hook "$d" 0)
        if [[ $rc -ne 0 ]]; then
            check "hook rejects REQUIRE_MANIFEST_V2=0" 0
        else
            check "hook rejects REQUIRE_MANIFEST_V2=0" 1
        fi
        d=$(make_hook_fixture hookpriv "$valid_conf" "$hookwork/priv.pem")
        rc=$(run_hook "$d" 0)
        if [[ $rc -ne 0 ]]; then
            check "hook rejects private key in pubkey slot" 0
        else
            check "hook rejects private key in pubkey slot" 1
        fi
        [[ ! -f $d/dest/etc/marock/marock-release.pubkey.pem ]]
        check "private key never embedded in initramfs" $?
    fi
else
    echo "SKIP: openssl/unshare unavailable for hook tests"
fi

echo "---"
echo "passed=$pass failed=$fail"
[[ $fail -eq 0 ]]
