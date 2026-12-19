#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Mock tests for marock-tpm2-enroll.sh / marock-tpm2-status.sh.
# No real TPM, LUKS device or enrollment is touched: cryptsetup and
# systemd-cryptenroll are replaced by stateful mocks via env hooks.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
enroll="$here/marock-tpm2-enroll.sh"
status="$here/marock-tpm2-status.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pass=0 fail=0

ok()   { pass=$((pass+1)); printf 'ok   %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf 'FAIL %s\n' "$1"; }
check() { # check <name> <expected_rc> <actual_rc>
    if [[ "$2" -eq "$3" ]]; then ok "$1"; else bad "$1 (want rc=$2 got rc=$3)"; fi
}
assert() { # assert <name> <command...>
    local name="$1"; shift
    if "$@"; then ok "$name"; else bad "$name"; fi
}
assert_not() {
    local name="$1"; shift
    if "$@"; then bad "$name"; else ok "$name"; fi
}

# --- mocks -------------------------------------------------------------------
mkdir -p "$work/bin" "$work/efivars"
cat > "$work/bin/cryptsetup" <<'MOCK'
#!/usr/bin/env bash
# State in $MOCK_STATE: slots, token(0/1), label, recovery_ok(0/1)
state="${MOCK_STATE:?}"
slots=$(cat "$state/slots"); token=$(cat "$state/token")
label=$(cat "$state/label"); recovery_ok=$(cat "$state/recovery_ok")
case "$1" in
  isLuks) [[ "$2" == "--type" && "$3" == "luks2" ]] && exit 0 || exit 1 ;;
  luksDump)
    printf 'Version:       \t2\nLabel:         \t%s\nKeyslots:\n' "$label"
    for ((i=0;i<slots;i++)); do printf '  %d: luks2\n' "$i"; done
    if [[ "$token" == "1" ]]; then
      printf 'Tokens:\n  0: systemd-tpm2\n\t tpm2-pcrs: 0,2,4,7\n'
    fi
    exit 0 ;;
  open)
    # open --test-passphrase --key-file F target
    [[ "$recovery_ok" == "1" ]] && exit 0 || exit 2 ;;
  *) exit 1 ;;
esac
MOCK
cat > "$work/bin/systemd-cryptenroll" <<'MOCK'
#!/usr/bin/env bash
state="${MOCK_STATE:?}"
printf '%s\n' "$*" >> "$state/cryptenroll.log"
for a in "$@"; do
  if [[ "$a" == "--wipe-slot=tpm2" ]]; then echo 0 > "$state/token"; exit 0; fi
done
if [[ "$(cat "$state/enroll_fails")" == "1" ]]; then exit 1; fi
if [[ "$(cat "$state/enroll_no_token")" != "1" ]]; then echo 1 > "$state/token"; fi
exit 0
MOCK
chmod +x "$work/bin/cryptsetup" "$work/bin/systemd-cryptenroll"

reset_state() { # slots token label recovery_ok
    mkdir -p "$work/state"
    echo "${1:-2}" > "$work/state/slots"
    echo "${2:-0}" > "$work/state/token"
    echo "${3:-marock-system}" > "$work/state/label"
    echo "${4:-1}" > "$work/state/recovery_ok"
    echo 0 > "$work/state/enroll_fails"
    echo 0 > "$work/state/enroll_no_token"
    : > "$work/state/cryptenroll.log"
}
target="$work/system.img"; : > "$target"
recovery="$work/recovery.key"; printf 'frase-de-recuperacion-de-prueba' > "$recovery"; chmod 600 "$recovery"
: > "$work/tpmrm0"
export MOCK_STATE="$work/state"
export MAROCK_TPM2_CRYPTSETUP="$work/bin/cryptsetup"
export MAROCK_TPM2_CRYPTENROLL="$work/bin/systemd-cryptenroll"
export MAROCK_TPM2_EFIVARS_DIR="$work/efivars"
run_enroll() { MAROCK_TPM2_DEV="$work/tpmrm0" "$enroll" --target "$target" --allow-file "$@"; }

# 1. No TPM: fail-closed in dry-run and execute, nothing enrolled.
reset_state
MAROCK_TPM2_DEV="$work/no-such-tpm" "$enroll" --target "$target" --allow-file \
    --recovery-key-file "$recovery" >/dev/null 2>&1; check "sin TPM dry-run rechaza" 1 $?
MAROCK_TPM2_DEV="$work/no-such-tpm" "$enroll" --target "$target" --allow-file \
    --recovery-key-file "$recovery" --execute --confirm-enroll="$target" >/dev/null 2>&1
check "sin TPM execute rechaza" 1 $?
assert "sin TPM no llama cryptenroll" test ! -s "$work/state/cryptenroll.log"

# 2. Recovery mandatory: missing, wrong perms, wrong passphrase, single slot.
reset_state
run_enroll >/dev/null 2>&1; check "sin recovery-key-file rechaza" 1 $?
chmod 644 "$recovery"
run_enroll --recovery-key-file "$recovery" >/dev/null 2>&1; check "recovery 0644 rechaza" 1 $?
chmod 600 "$recovery"
reset_state 2 0 marock-system 0
run_enroll --recovery-key-file "$recovery" >/dev/null 2>&1; check "recovery que no abre rechaza" 1 $?
reset_state 1 0 marock-system 1
run_enroll --recovery-key-file "$recovery" >/dev/null 2>&1; check "un solo slot rechaza" 1 $?

# 3. Wrong label / bad PCRs.
reset_state 2 0 otra-cosa 1
run_enroll --recovery-key-file "$recovery" >/dev/null 2>&1; check "label incorrecto rechaza" 1 $?
reset_state
run_enroll --recovery-key-file "$recovery" --pcrs 0,99 >/dev/null 2>&1; check "PCR fuera de rango rechaza" 1 $?
run_enroll --recovery-key-file "$recovery" --pcrs 0,0,7 >/dev/null 2>&1; check "PCR duplicado rechaza" 1 $?
run_enroll --recovery-key-file "$recovery" --pcrs "0;rm" >/dev/null 2>&1; check "PCR inyeccion rechaza" 1 $?
run_enroll --recovery-key-file "$recovery" --pcrs 0,08 >/dev/null 2>&1; check "PCR con cero inicial rechaza" 1 $?
run_enroll --recovery-key-file "$recovery" --pcrs 07,7 >/dev/null 2>&1; check "PCR duplicado tras canonizar rechaza" 1 $?
ln -s "$recovery" "$work/recovery-link"
run_enroll --recovery-key-file "$work/recovery-link" >/dev/null 2>&1; check "recovery symlink rechaza" 1 $?

# 4. Dry-run validates but enrolls nothing.
reset_state
out=$(run_enroll --recovery-key-file "$recovery" 2>&1); rc=$?
check "dry-run ok" 0 "$rc"
# shellcheck disable=SC2016 # $1 expands in the inner bash, by design
assert "dry-run muestra plan PCR" bash -c '[[ "$1" == *"DRY-RUN"* && "$1" == *"--tpm2-pcrs=0,2,4,7"* ]]' _ "$out"
assert "dry-run no enrolla" test ! -s "$work/state/cryptenroll.log"

# 5. Execute needs exact confirm; then enrolls with exact args, no secret argv.
reset_state
run_enroll --recovery-key-file "$recovery" --execute >/dev/null 2>&1; check "execute sin confirm rechaza" 1 $?
run_enroll --recovery-key-file "$recovery" --execute --confirm-enroll=/dev/otro >/dev/null 2>&1
check "execute confirm distinto rechaza" 1 $?
out=$(run_enroll --recovery-key-file "$recovery" --execute --confirm-enroll="$target" 2>&1); rc=$?
check "execute enrolla" 0 "$rc"
assert "args cryptenroll exactos" grep -q -- \
    "--tpm2-device=auto --tpm2-pcrs=0,2,4,7 --unlock-key-file=$recovery $target" \
    "$work/state/cryptenroll.log"
assert_not "sin secreto en argv" grep -q 'frase-de-recuperacion' "$work/state/cryptenroll.log"
assert "token presente tras enroll" grep -qx 1 "$work/state/token"

# 6. Existing token refused; --replace wipes only tpm2 then re-enrolls.
run_enroll --recovery-key-file "$recovery" --execute --confirm-enroll="$target" >/dev/null 2>&1
check "token existente sin --replace rechaza" 1 $?
run_enroll --recovery-key-file "$recovery" --replace --execute --confirm-enroll="$target" >/dev/null 2>&1
check "--replace re-enrolla" 0 $?
assert "wipe solo tpm2" grep -q -- "--wipe-slot=tpm2" "$work/state/cryptenroll.log"
assert_not "sin wipe de otros slots" grep -q -- "--wipe-slot=all\|--wipe-slot=password" "$work/state/cryptenroll.log"

# 7. cryptenroll failure and missing post-token both fail loudly.
reset_state; echo 1 > "$work/state/enroll_fails"
run_enroll --recovery-key-file "$recovery" --execute --confirm-enroll="$target" >/dev/null 2>&1
check "cryptenroll falla -> error" 1 $?
reset_state; echo 1 > "$work/state/enroll_no_token"
run_enroll --recovery-key-file "$recovery" --execute --confirm-enroll="$target" >/dev/null 2>&1
check "sin token post-enroll -> error" 1 $?

# 8. Secure Boot disabled: refuse unless explicit override.
printf '\x07\x00\x00\x00\x00' > "$work/efivars/SecureBoot-1234"
reset_state
run_enroll --recovery-key-file "$recovery" >/dev/null 2>&1; check "SB off rechaza" 1 $?
run_enroll --recovery-key-file "$recovery" --allow-secureboot-off >/dev/null 2>&1
check "SB off con override ok" 0 $?
printf '\x07\x00\x00\x00\x01' > "$work/efivars/SecureBoot-1234"
run_enroll --recovery-key-file "$recovery" >/dev/null 2>&1; check "SB on ok" 0 $?
rm -f "$work/efivars/SecureBoot-1234"

# 9. Status exit codes.
reset_state 2 0
MAROCK_TPM2_DEV="$work/tpmrm0" "$status" --target "$target" --allow-file >/dev/null 2>&1
check "status no-enrolled rc=2" 2 $?
reset_state 2 1
MAROCK_TPM2_DEV="$work/tpmrm0" "$status" --target "$target" --allow-file >/dev/null 2>&1
check "status enrolled rc=0" 0 $?
MAROCK_TPM2_DEV="$work/no-such-tpm" "$status" --target "$target" --allow-file >/dev/null 2>&1
check "status sin TPM rc=3" 3 $?

printf '\n%d ok, %d fail\n' "$pass" "$fail"
[[ "$fail" -eq 0 ]]
