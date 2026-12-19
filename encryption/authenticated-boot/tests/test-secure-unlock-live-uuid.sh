#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Regression: MAROCKLIVE is FAT32 (mformat -N 4d41524c), so blkid
# reports a short XXXX-XXXX volume serial (4D41-524C), not a long
# UUID. block_installer_fallback must accept it and write it verbatim
# to devices-already-tried-to-mount; rejecting it made every Secure
# boot on the real provisioned layout die fail-closed after full
# verification. Long UUIDs stay accepted for the installer medium,
# garbage stays fatal, and is_uuid (SYSTEM LUKS/ext guard) must NOT
# accept the short FAT form.
set -u

here="$(cd "$(dirname "$0")" && pwd)"
unlock="${here}/../../../build/installer/initramfs-overlay/usr/bin/marock-secure-unlock"
[ -f "${unlock}" ] || { echo "FAIL: unlock script not found: ${unlock}"; exit 1; }

tmp="$(mktemp -d /tmp/marock-live-uuid-test.XXXXXX)"
trap 'rm -rf "${tmp}"' EXIT INT TERM
mkdir -p "${tmp}/bin"

# blkid stub: device list and per-device UUID come from the env so
# each case below controls exactly what the initramfs would see.
cat > "${tmp}/bin/blkid" <<'STUB'
#!/bin/sh
case "$*" in
    *LABEL=MAROCKLIVE*) printf '%s\n' ${STUB_DEVICES:-} ;;
    *fake-live2*) printf '%s\n' "${STUB_UUID2:-}" ;;
    *fake-live*) printf '%s\n' "${STUB_UUID:-}" ;;
    *) exit 1 ;;
esac
STUB
chmod +x "${tmp}/bin/blkid"

export MAROCK_SECURE_UNLOCK_SOURCE_ONLY=1
export MAROCK_TEST_BIN="${tmp}/bin"
export MAROCK_TEST_TRIED_FILE="${tmp}/tried"
# shellcheck disable=SC1090 # path resolved relative to this test
. "${unlock}"

pass=0; fail=0
check() { # $1=description $2=expected-rc $3=actual-rc
    if [ "$2" = "$3" ]; then
        echo "PASS: $1"; pass=$((pass + 1))
    else
        echo "FAIL: $1 (want rc=$2 got rc=$3)"; fail=$((fail + 1))
    fi
}

# 1. Real FAT serial: accepted, written verbatim.
rm -f "${tmp}/tried"
STUB_DEVICES="/dev/fake-live" STUB_UUID="4D41-524C" block_installer_fallback
check "FAT UUID 4D41-524C accepted" 0 $?
check "FAT UUID written verbatim" "4D41-524C" "$(cat "${tmp}/tried")"

# 2. Lowercase FAT serial: accepted as-is (live-boot compares blkid
#    output verbatim; do not normalise case here).
rm -f "${tmp}/tried"
STUB_DEVICES="/dev/fake-live" STUB_UUID="4d41-524c" block_installer_fallback
check "lowercase FAT UUID accepted" 0 $?
check "lowercase FAT UUID verbatim" "4d41-524c" "$(cat "${tmp}/tried")"

# 3. Long UUID installer medium (defensive): still accepted.
rm -f "${tmp}/tried"
STUB_DEVICES="/dev/fake-live" \
    STUB_UUID="11111111-2222-3333-4444-555555555555" \
    block_installer_fallback
check "long UUID accepted" 0 $?

# 4. Two MAROCKLIVE media: both blocked, none left as fallback.
rm -f "${tmp}/tried"
STUB_DEVICES="/dev/fake-live /dev/fake-live2" STUB_UUID="4D41-524C" \
    STUB_UUID2="ABCD-1234" block_installer_fallback
check "two MAROCKLIVE media accepted" 0 $?
check "both UUIDs blocked" "4D41-524C
ABCD-1234" "$(cat "${tmp}/tried")"

# 5. Garbage / malformed UUIDs stay fatal (fail-closed).
for bad in "" "4D41-524" "4D41524C" "ZZZZ-ZZZZ" "4D41-524C-extra" \
    "--------" "11111111-2222-3333-4444-55555555555g" \
    "------------------------------------"; do
    rm -f "${tmp}/tried"
    STUB_DEVICES="/dev/fake-live" STUB_UUID="${bad}" \
        block_installer_fallback
    check "malformed UUID rejected: '${bad}'" 1 $?
done

# 6. No MAROCKLIVE medium: fine (different layout), nothing written.
rm -f "${tmp}/tried"
STUB_DEVICES="" STUB_UUID="" block_installer_fallback
check "absent MAROCKLIVE ok" 0 $?

# 7. is_uuid must not be widened: SYSTEM LUKS/ext guard rejects the
#    short FAT form and all-hyphen strings.
is_uuid "4D41-524C"; check "is_uuid rejects FAT serial" 1 $?
is_uuid "------------------------------------"
check "is_uuid rejects all-hyphens" 1 $?
is_uuid "123e4567-e89b-12d3-a456-426614174000"
check "is_uuid accepts real UUID" 0 $?
is_fat_uuid "4D41-524C"; check "is_fat_uuid accepts serial" 0 $?
is_fat_uuid "123e4567-e89b-12d3-a456-426614174000"
check "is_fat_uuid rejects long UUID" 1 $?

echo "----"
echo "passed=${pass} failed=${fail}"
[ "${fail}" -eq 0 ]
