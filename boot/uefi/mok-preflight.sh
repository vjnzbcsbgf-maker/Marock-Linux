#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# mok-preflight.sh — READ-ONLY preflight for Secure Boot / MOK / shim /
# GRUB before enrolling the Marock certificate or claiming a protected
# boot. Run it on the target machine (e.g. Mario's Lenovo) booted via
# UEFI, with the Marock ESP mounted read-only or read-write (this
# script never writes to it either way).
#
# READ-ONLY GUARANTEE: this script changes nothing. It writes no files
# (not even temp files), mounts nothing, queues no MOK enrollment or
# deletion, touches no EFI variables and no boot entries. The only
# external state it reads is:
#   * /sys/firmware/efi{,/efivars}        (SecureBoot, SetupMode, PK,
#                                          KEK, db, dbx presence)
#   * mokutil query flags only            (sb-state, list-enrolled,
#                                          list-new, list-delete,
#                                          test-key, db)
#   * efibootmgr -v                       (list only)
#   * files under --esp                   (hashes, PE magic, sbverify
#                                          signature listing/checks,
#                                          objdump section headers)
#   * the --cer / --cert files            (openssl x509 parsing)
# Queueing enrollment remains enroll-mok.sh's job, with its own
# fingerprint proof and confirmations; this script only tells you
# whether that step is worth attempting and what would block it.
#
# VERDICTS (exit 0 only for the first two):
#   READY-TO-ENROLL   Secure Boot on, not Setup Mode, MOK state
#                     readable, shim+MokManager signed, GRUB+UKI verify
#                     against the Marock cert, cert valid and matching
#                     the out-of-band fingerprint, not yet enrolled.
#   ALREADY-ENROLLED  Same, and the cert fingerprint is evidenced in
#                     the enrolled MOK list.
#   PENDING-REBOOT    A MOK request is already queued; reboot into
#                     MokManager instead of queueing anything else.
#   NOT-READY         At least one FAIL (Secure Boot off, Setup Mode,
#                     missing/unsigned chain binary, fingerprint
#                     mismatch, expired cert, private key on ESP, ...).
#   INCONCLUSIVE      No FAIL, but something required could not be
#                     evidenced here (no UEFI, mokutil/sbverify absent,
#                     no ESP, no out-of-band fingerprint, ...).
#                     INCONCLUSIVE is never a pass.
# --report-only prints the same report but exits 0 (for collecting
# diagnostics); the verdict line still says what was proven.
#
# HONEST LIMIT: even ALREADY-ENROLLED leaves protected=false. A
# preflight cannot prove the firmware actually boots this shim, that
# shim launches this GRUB, or that GRUB chainloads this UKI. Only a
# real boot on the target, Secure Boot still enabled, reaching the
# Marock passphrase prompt, proves the chain. Until then, do not
# describe the machine or the image as Secure-Boot protected.
#
# BITLOCKER / DUAL-BOOT WARNING: enrolling or deleting a MOK (the step
# after this preflight) changes measured boot policy (PCR 7) and can
# trigger BitLocker recovery on the next Windows boot. Have the
# 48-digit recovery key available, or suspend BitLocker first. This
# script cannot check that for you.
set -uo pipefail

ESP="" CER="" CERT="" EXPECTED_FP="" REPORT_ONLY=0
ESP_GIVEN=0 CER_GIVEN=0

usage() {
    cat <<'EOF'
Usage: mok-preflight.sh [--esp DIR] [--cer FILE] [--cert PEM]
                        [--expected-fingerprint HEX] [--report-only]

Read-only Secure Boot / MOK / shim / GRUB preflight. Changes nothing:
no files written, no MOK queued, no EFI variables or boot entries
touched. Exit 0 only on READY-TO-ENROLL or ALREADY-ENROLLED.

  --esp DIR                   mounted ESP / stage-0 tree containing
                              EFI/BOOT/BOOTX64.EFI and EFI/marock/
                              (default: probe /boot/efi, /efi, /boot
                              for EFI/marock; never mounts anything)
  --cer FILE                  Marock DER certificate to enroll
                              (default: EFI/marock/marock-mok.cer
                              under --esp, if present)
  --cert PEM                  Marock PEM certificate; GRUB and UKI
                              are verified against it with sbverify.
                              Without it their signatures can only be
                              listed, not verified (INCONCLUSIVE).
  --expected-fingerprint HEX  SHA-256 fingerprint from an OUT-OF-BAND
                              source (release notes on a second
                              device, printed card). Required for a
                              READY verdict; a fingerprint read from
                              the same USB proves nothing.
  --report-only               print the report, exit 0 regardless of
                              verdict (diagnostics collection only)

Run on the target booted via UEFI. Root is not required, but some
EFI variables / mokutil queries may be unreadable without it; those
checks then report UNKNOWN, never a silent pass.
EOF
}
die_usage() { echo "error: $*" >&2; usage >&2; exit 2; }
need_value() { [[ $# -ge 2 && -n $2 ]] || die_usage "$1 requires a value"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --esp)
            need_value "$@"; [[ -z $ESP ]] || die_usage "--esp given twice"
            ESP=$2; ESP_GIVEN=1; shift 2 ;;
        --cer)
            need_value "$@"; [[ -z $CER ]] || die_usage "--cer given twice"
            CER=$2; CER_GIVEN=1; shift 2 ;;
        --cert)
            need_value "$@"; [[ -z $CERT ]] || die_usage "--cert given twice"
            CERT=$2; shift 2 ;;
        --expected-fingerprint)
            need_value "$@"
            [[ -z $EXPECTED_FP ]] || die_usage "--expected-fingerprint given twice"
            EXPECTED_FP=$2; shift 2 ;;
        --report-only) REPORT_ONLY=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die_usage "unknown argument: $1" ;;
    esac
done

normalize_fp() { printf '%s' "$1" | tr -d ':[:space:]-' | tr 'a-f' 'A-F'; }
if [[ -n $EXPECTED_FP ]]; then
    EXPECTED_FP=$(normalize_fp "$EXPECTED_FP")
    [[ $EXPECTED_FP =~ ^[0-9A-F]{64}$ ]] \
        || die_usage "--expected-fingerprint is not a SHA-256 fingerprint (64 hex chars)"
fi
if [[ $ESP_GIVEN -eq 1 && ! -d $ESP ]]; then
    die_usage "--esp is not a directory: $ESP"
fi
if [[ -n $CER && ! -f $CER ]]; then die_usage "--cer not found: $CER"; fi
if [[ -n $CERT && ! -f $CERT ]]; then die_usage "--cert not found: $CERT"; fi
[[ -z $ESP || $ESP != "/" ]] || die_usage "--esp must not be the filesystem root"
ESP=${ESP%/}

# --- result bookkeeping -------------------------------------------------------
N_OK=0 N_WARN=0 N_UNKNOWN=0 N_FAIL=0
ok()      { N_OK=$((N_OK + 1));           printf '  ok      %s\n' "$*"; }
warn()    { N_WARN=$((N_WARN + 1));       printf '  WARN    %s\n' "$*"; }
unknown() { N_UNKNOWN=$((N_UNKNOWN + 1)); printf '  UNKNOWN %s\n' "$*"; }
fail()    { N_FAIL=$((N_FAIL + 1));       printf '  FAIL    %s\n' "$*"; }
note()    { printf '  note    %s\n' "$*"; }
section() { printf '\n== %s ==\n' "$*"; }

echo "Marock MOK preflight (read-only; changes nothing)"

# Test overrides exist so CI can exercise the parsers with fake tools /
# fake efivars. A verdict produced through them must never be mistaken
# for evidence about a real machine, so any override caps the verdict
# at INCONCLUSIVE.
EFI_SYSFS=${MAROCK_MOK_PREFLIGHT_EFI_SYSFS:-/sys/firmware/efi}
MOKUTIL_BIN=${MAROCK_MOK_PREFLIGHT_MOKUTIL:-mokutil}
SBVERIFY_BIN=${MAROCK_MOK_PREFLIGHT_SBVERIFY:-sbverify}
EFIBOOTMGR_BIN=${MAROCK_MOK_PREFLIGHT_EFIBOOTMGR:-efibootmgr}
OVERRIDES=0
[[ -n ${MAROCK_MOK_PREFLIGHT_EFI_SYSFS:-} ]] && OVERRIDES=1
[[ -n ${MAROCK_MOK_PREFLIGHT_MOKUTIL:-} ]] && OVERRIDES=1
[[ -n ${MAROCK_MOK_PREFLIGHT_SBVERIFY:-} ]] && OVERRIDES=1
[[ -n ${MAROCK_MOK_PREFLIGHT_EFIBOOTMGR:-} ]] && OVERRIDES=1
if [[ $OVERRIDES -eq 1 ]]; then
    unknown "test override(s) in use (MAROCK_MOK_PREFLIGHT_*); results describe the fixture, not this machine, and cannot yield READY"
fi

have() { command -v "$1" >/dev/null 2>&1; }

# --- resolve ESP (probe only; never mount) ------------------------------------
resolve_child() { # DIR NAME -> path (exact, else case-insensitive), rc 1 if absent
    local dir=$1 name=$2 found
    if [[ -e $dir/$name || -L $dir/$name ]]; then
        printf '%s\n' "$dir/$name"; return 0
    fi
    # -mindepth 1: without it find also matches $dir itself, so probing
    # /efi for a child named EFI would "find" /efi.
    found=$(find "$dir" -mindepth 1 -maxdepth 1 -iname "$name" -print -quit 2>/dev/null)
    if [[ -n $found ]]; then printf '%s\n' "$found"; return 0; fi
    return 1
}
esp_has_marock() { # DIR
    local efi marock
    efi=$(resolve_child "$1" EFI) || return 1
    [[ -d $efi ]] || return 1
    marock=$(resolve_child "$efi" marock) || return 1
    [[ -d $marock ]]
}
if [[ -z $ESP ]]; then
    for cand in /boot/efi /efi /boot; do
        if [[ -d $cand ]] && esp_has_marock "$cand"; then ESP=$cand; break; fi
    done
    if [[ -z $ESP ]]; then
        for cand in /boot/efi /efi /boot; do
            if [[ -d $cand ]] && resolve_child "$cand" EFI >/dev/null; then
                ESP=$cand; break
            fi
        done
    fi
fi
# Default certificate: the convenience copy on the ESP. Its fingerprint
# still has to match the out-of-band value before anything is trusted.
if [[ -z $CER && -n $ESP ]] && esp_has_marock "$ESP"; then
    _efi=$(resolve_child "$ESP" EFI)
    _marock=$(resolve_child "$_efi" marock)
    _cer=$(resolve_child "$_marock" marock-mok.cer || true)
    [[ -n ${_cer:-} && -f $_cer ]] && CER=$_cer
fi

# --- 1. machine / UEFI ---------------------------------------------------------
section "Machine / UEFI"
ARCH=$(uname -m 2>/dev/null || echo unknown)
if [[ $ARCH == "x86_64" ]]; then
    ok "architecture x86_64 (matches BOOTX64/shimx64 layout)"
else
    fail "architecture is $ARCH; the Marock ESP layout is x86_64-only (BOOTX64.EFI)"
fi

GLOBAL_GUID="8be4df61-93ca-11d2-aa0d-00e098032b8c"
SB_VAR="" SETUP_VAR="" # 0/1 when read, empty when not evidenced
read_efi_byte() { # VARNAME -> sets EFI_BYTE, rc: 0 read, 1 absent, 2 unreadable/short
    local f="$EFI_SYSFS/efivars/$1-$GLOBAL_GUID" size byte
    EFI_BYTE=""
    [[ -e $f ]] || return 1
    [[ -r $f ]] || return 2
    size=$(stat -c '%s' -- "$f" 2>/dev/null || echo 0)
    # efivars files are 4 attribute bytes + payload; SecureBoot and
    # SetupMode payloads are a single byte.
    [[ $size =~ ^[0-9]+$ ]] && (( size >= 5 )) || return 2
    byte=$(od -An -tu1 -j 4 -N 1 -- "$f" 2>/dev/null | tr -d '[:space:]')
    [[ $byte =~ ^[0-9]+$ ]] || return 2
    EFI_BYTE=$byte
    return 0
}
if [[ -d $EFI_SYSFS ]]; then
    ok "booted via UEFI ($EFI_SYSFS present)"
    if [[ -d $EFI_SYSFS/efivars ]]; then
        read_efi_byte SecureBoot; rc=$?
        case $rc in
            0) SB_VAR=$EFI_BYTE
               if [[ $SB_VAR == "1" ]]; then
                   ok "SecureBoot EFI variable = 1 (enabled)"
               elif [[ $SB_VAR == "0" ]]; then
                   fail "SecureBoot EFI variable = 0 (disabled): anything boots, nothing is verified; enable Secure Boot in firmware setup (BitLocker warning applies)"
               else
                   fail "SecureBoot EFI variable has unexpected value $SB_VAR"
               fi ;;
            1) unknown "SecureBoot EFI variable absent; firmware Secure Boot state not evidenced" ;;
            *) unknown "SecureBoot EFI variable unreadable (try sudo; still read-only)" ;;
        esac
        read_efi_byte SetupMode; rc=$?
        case $rc in
            0) SETUP_VAR=$EFI_BYTE
               if [[ $SETUP_VAR == "1" ]]; then
                   fail "SetupMode EFI variable = 1: firmware accepts unauthenticated key changes, so enrollment now would prove nothing; restore factory Secure Boot keys and leave Setup Mode first"
               elif [[ $SETUP_VAR == "0" ]]; then
                   ok "SetupMode EFI variable = 0 (not in Setup Mode)"
               else
                   fail "SetupMode EFI variable has unexpected value $SETUP_VAR"
               fi ;;
            1) unknown "SetupMode EFI variable absent; Setup Mode state not evidenced" ;;
            *) unknown "SetupMode EFI variable unreadable (try sudo; still read-only)" ;;
        esac
        for var in PK KEK db dbx; do
            if [[ -e $EFI_SYSFS/efivars/$var-$GLOBAL_GUID ]]; then
                ok "$var variable present"
            elif [[ $var == "dbx" ]]; then
                note "dbx variable absent (no revocation list evidenced)"
            elif [[ $SB_VAR == "1" ]]; then
                fail "$var variable absent while SecureBoot=1; key database state is inconsistent"
            else
                unknown "$var variable absent; key database state not evidenced"
            fi
        done
    else
        unknown "efivars not mounted ($EFI_SYSFS/efivars missing); Secure Boot state not evidenced from variables"
    fi
else
    fail "not booted via UEFI ($EFI_SYSFS missing): boot the target in UEFI mode; a legacy/BIOS boot cannot enroll a MOK or prove Secure Boot"
fi

if [[ -r /sys/kernel/security/lockdown ]]; then
    lockdown=$(cat /sys/kernel/security/lockdown 2>/dev/null || true)
    case $lockdown in
        *"[integrity]"*|*"[confidentiality]"*)
            ok "kernel lockdown active ($lockdown)" ;;
        *"[none]"*)
            warn "kernel lockdown is [none]; expected under Secure Boot on many distros, so treat the running kernel as less constrained" ;;
        *) note "kernel lockdown state: ${lockdown:-unreadable}" ;;
    esac
else
    note "kernel lockdown state not readable here (not a Secure Boot gate)"
fi

# --- 2. mokutil / MOK state -----------------------------------------------------
section "MOK state (mokutil, query flags only)"
ENROLLED_LIST="" NEW_LIST="" DELETE_LIST=""
ENROLLED_RC=1 NEW_RC=1 DELETE_RC=1
MOKUTIL_OK=0
if have "$MOKUTIL_BIN"; then
    MOKUTIL_OK=1
    if sb_state=$("$MOKUTIL_BIN" --sb-state 2>&1); then
        sb_lower=${sb_state,,}
        # Reject negatives first: "not enabled" contains "enabled".
        case $sb_lower in
            *"setup mode"*|*setupmode*)
                fail "mokutil reports Setup Mode: $sb_state" ;;
            *disabled*|*"not enabled"*)
                fail "mokutil reports Secure Boot disabled: $sb_state"
                if [[ $SB_VAR == "1" ]]; then
                    fail "mokutil and the SecureBoot EFI variable disagree; do not trust either until resolved"
                fi ;;
            *enabled*)
                ok "mokutil reports Secure Boot enabled"
                if [[ $SB_VAR == "0" ]]; then
                    fail "mokutil and the SecureBoot EFI variable disagree; do not trust either until resolved"
                fi ;;
            *)
                unknown "cannot confirm Secure Boot state from mokutil output: $sb_state" ;;
        esac
    else
        unknown "mokutil --sb-state failed ($sb_state); run on the target booted via UEFI (EFI variables unavailable here)"
    fi
    ENROLLED_LIST=$("$MOKUTIL_BIN" --list-enrolled 2>&1); ENROLLED_RC=$?
    NEW_LIST=$("$MOKUTIL_BIN" --list-new 2>&1); NEW_RC=$?
    DELETE_LIST=$("$MOKUTIL_BIN" --list-delete 2>&1); DELETE_RC=$?
    if [[ $ENROLLED_RC -eq 0 ]]; then
        n=$(printf '%s\n' "$ENROLLED_LIST" | grep -ci 'fingerprint' || true)
        ok "enrolled MOK list readable (${n//[[:space:]]/} fingerprint line(s))"
    else
        unknown "enrolled MOK list unreadable; enrollment cannot be evidenced"
    fi
    if [[ $NEW_RC -eq 0 ]]; then
        n=$(printf '%s\n' "$NEW_LIST" | grep -ci 'fingerprint' || true)
        if [[ ${n//[[:space:]]/} -gt 0 ]]; then
            warn "a MOK enrollment is already queued (--list-new non-empty); reboot into MokManager to complete or cancel it before queueing anything else"
        else
            ok "no MOK enrollment queued"
        fi
    else
        unknown "queued-enrollment list unreadable"
    fi
    if [[ $DELETE_RC -eq 0 ]]; then
        n=$(printf '%s\n' "$DELETE_LIST" | grep -ci 'fingerprint' || true)
        if [[ ${n//[[:space:]]/} -gt 0 ]]; then
            warn "a MOK deletion is already queued (--list-delete non-empty); it takes effect at next MokManager reboot"
        else
            ok "no MOK deletion queued"
        fi
    else
        unknown "queued-deletion list unreadable"
    fi
    # shim is Microsoft-signed; if db has no Microsoft entry the
    # firmware will reject shim before MOKs are even consulted. Output
    # format varies, so absence is a warning, not proof.
    if db_list=$("$MOKUTIL_BIN" --db 2>&1); then
        if printf '%s\n' "$db_list" | grep -qi 'microsoft'; then
            ok "db contains a Microsoft entry (shim signature has a trust anchor)"
        else
            warn "no Microsoft entry seen in db; a Microsoft-signed shim may be rejected by firmware (custom db?)"
        fi
    else
        note "db listing via mokutil unavailable here (not a gate by itself)"
    fi
else
    unknown "mokutil not installed (package: mokutil); MOK state cannot be evidenced"
fi

# --- 3. boot entries -------------------------------------------------------------
section "Boot entries (efibootmgr, list only)"
if have "$EFIBOOTMGR_BIN"; then
    if boot_list=$("$EFIBOOTMGR_BIN" -v 2>&1); then
        current=$(printf '%s\n' "$boot_list" | sed -n 's/^BootCurrent:[[:space:]]*//p' | head -n 1)
        [[ -n $current ]] && note "BootCurrent: $current"
        if printf '%s\n' "$boot_list" | grep -qiE 'marock\\shimx64\.efi|marock/shimx64\.efi'; then
            ok "a boot entry points at EFI/marock/shimx64.efi"
        elif printf '%s\n' "$boot_list" | grep -qiE 'BOOT\\BOOTX64\.EFI|BOOT/BOOTX64\.EFI'; then
            warn "boot entry uses the removable fallback EFI/BOOT/BOOTX64.EFI, not EFI/marock/shimx64.efi; fine for removable media, but confirm it is the Marock stick"
        else
            warn "no boot entry points at the Marock shim; booting will rely on the firmware boot menu / removable-media fallback"
        fi
        if printf '%s\n' "$boot_list" | grep -q '^BootNext:'; then
            warn "BootNext is set; the next boot may not follow BootOrder"
        fi
    else
        unknown "efibootmgr -v failed; boot entries not evidenced (try sudo; still read-only)"
    fi
else
    unknown "efibootmgr not installed; boot entries not evidenced"
fi

# --- 4. certificate + enrollment evidence ---------------------------------------
section "Marock certificate"
CER_FP="" CER_FP_SHA1="" CERT_FP="" ENROLLED=0 QUEUED_NEW=0 QUEUED_DELETE=0
list_contains_fp() { # TEXT: fingerprint lines carry CER_FP or CER_FP_SHA1
    local lines
    lines=$(printf '%s\n' "$1" | grep -i 'fingerprint' \
        | tr -d ':[:space:]-' | tr 'a-f' 'A-F' || true)
    [[ -n $CER_FP && $lines == *"$CER_FP"* ]] \
        || [[ -n $CER_FP_SHA1 && $lines == *"$CER_FP_SHA1"* ]]
}
check_cert_dates() { # LABEL OPENSSL_ARGS... (file last)
    local label=$1; shift
    if ! openssl x509 "$@" -noout -checkend 0 >/dev/null 2>&1; then
        fail "$label certificate is expired; do not enroll or trust signatures against it"
        return
    fi
    local start start_epoch
    start=$(openssl x509 "$@" -noout -startdate 2>/dev/null | cut -d= -f2-)
    start_epoch=$(date -d "$start" +%s 2>/dev/null || echo "")
    if [[ -z $start_epoch ]]; then
        unknown "$label certificate start date unparseable; validity not evidenced"
    elif (( start_epoch > $(date +%s) + 3600 )); then
        fail "$label certificate is not yet valid (starts $start)"
    else
        ok "$label certificate validity window includes now"
        if ! openssl x509 "$@" -noout -checkend 31536000 >/dev/null 2>&1; then
            warn "$label certificate expires within 12 months; plan re-enrollment before then"
        fi
    fi
}
if ! have openssl; then
    unknown "openssl not installed; certificate cannot be parsed or fingerprinted"
else
    if [[ -n $CER ]]; then
        if [[ $CER_GIVEN -eq 0 ]]; then
            note "using ESP convenience copy: $CER (fingerprint proof below is what matters)"
        fi
        if cer_info=$(openssl x509 -inform DER -in "$CER" -noout \
                -subject -issuer -dates -fingerprint -sha256 2>/dev/null); then
            CER_FP=$(printf '%s\n' "$cer_info" | sed -n 's/.*Fingerprint=//p' \
                | tr -d ':[:space:]' | tr 'a-f' 'A-F')
            CER_FP_SHA1=$(openssl x509 -inform DER -in "$CER" -noout \
                -fingerprint -sha1 2>/dev/null | sed -n 's/.*Fingerprint=//p' \
                | tr -d ':[:space:]' | tr 'a-f' 'A-F')
            if [[ $CER_FP =~ ^[0-9A-F]{64}$ ]]; then
                ok "DER certificate parses: $CER"
                printf '%s\n' "$cer_info" | sed 's/^/         /'
                note "SHA-256 fingerprint: $CER_FP"
                check_cert_dates "DER" -inform DER -in "$CER"
            else
                fail "could not extract a SHA-256 fingerprint from $CER"
                CER_FP=""
            fi
        else
            fail "$CER is not a readable DER X.509 certificate"
        fi
    fi
    if [[ -n $CERT ]]; then
        if cert_fp_line=$(openssl x509 -in "$CERT" -noout -fingerprint \
                -sha256 2>/dev/null); then
            CERT_FP=$(printf '%s' "${cert_fp_line##*=}" \
                | tr -d ':[:space:]' | tr 'a-f' 'A-F')
            if [[ $CERT_FP =~ ^[0-9A-F]{64}$ ]]; then
                ok "PEM certificate parses: $CERT"
                check_cert_dates "PEM" -in "$CERT"
                if [[ -n $CER_FP && $CERT_FP != "$CER_FP" ]]; then
                    fail "--cer and --cert fingerprints differ; enrolling one and verifying against the other would strand the boot"
                elif [[ -n $CER_FP ]]; then
                    ok "--cer and --cert are the same certificate"
                else
                    # No DER copy: enrollment evidence can still use
                    # the PEM fingerprint; queueing will need the .cer.
                    CER_FP=$CERT_FP
                    CER_FP_SHA1=$(openssl x509 -in "$CERT" -noout \
                        -fingerprint -sha1 2>/dev/null \
                        | sed -n 's/.*Fingerprint=//p' \
                        | tr -d ':[:space:]' | tr 'a-f' 'A-F')
                fi
            else
                fail "could not extract a SHA-256 fingerprint from $CERT"
                CERT_FP=""
            fi
        else
            fail "$CERT is not a readable PEM X.509 certificate"
        fi
    fi
    if [[ -z $CER && -z $CERT ]]; then
        unknown "no Marock certificate given or found on the ESP (--cer/--cert); nothing to enroll or verify against"
    elif [[ -n $CER_FP ]]; then
        if [[ -n $EXPECTED_FP ]]; then
            if [[ $EXPECTED_FP == "$CER_FP" ]]; then
                ok "certificate fingerprint matches the out-of-band value"
            else
                fail "FINGERPRINT MISMATCH vs out-of-band value; do not enroll this certificate"
                note "expected (out-of-band): $EXPECTED_FP"
                note "actual   (this file)  : $CER_FP"
            fi
        else
            unknown "no --expected-fingerprint given; certificate identity is not proven out-of-band, so no READY verdict (a fingerprint from the same USB proves nothing)"
        fi
        # Enrollment evidence: fingerprint in the enrolled list is the
        # evidence; a positive test-key alone is inconclusive (same
        # rule as enroll-mok.sh --status).
        if [[ $MOKUTIL_OK -eq 1 && $ENROLLED_RC -eq 0 ]]; then
            if list_contains_fp "$ENROLLED_LIST"; then
                ENROLLED=1
                ok "certificate fingerprint is present in the enrolled MOK list"
            else
                note "certificate fingerprint is not in the enrolled MOK list (not enrolled, or enrolled under db instead of MOK)"
            fi
        elif [[ $MOKUTIL_OK -eq 1 ]]; then
            unknown "enrollment evidence inconclusive (enrolled list unreadable)"
        fi
        if [[ $MOKUTIL_OK -eq 1 && $NEW_RC -eq 0 ]] \
                && list_contains_fp "$NEW_LIST"; then
            QUEUED_NEW=1
            unknown "this certificate is already queued for enrollment; reboot into MokManager to complete it instead of queueing again"
        fi
        if [[ $MOKUTIL_OK -eq 1 && $DELETE_RC -eq 0 ]] \
                && list_contains_fp "$DELETE_LIST"; then
            QUEUED_DELETE=1
            fail "this certificate is queued for DELETION; after the MokManager reboot Marock-signed binaries will be rejected"
        fi
        if [[ $MOKUTIL_OK -eq 1 && -n $CER && -f $CER ]]; then
            if "$MOKUTIL_BIN" --test-key "$CER" >/dev/null 2>&1; then
                note "mokutil test-key: positive (inconclusive alone; the enrolled-list fingerprint above is the evidence)"
            else
                note "mokutil test-key: negative (not enrolled, or state unreadable)"
            fi
        fi
        if [[ -z $CER && $ENROLLED -eq 0 ]]; then
            unknown "no DER .cer available; enroll-mok.sh needs one to queue enrollment"
        fi
    fi
fi

# --- 5. ESP chain: shim / MokManager / GRUB / UKI --------------------------------
section "ESP chain (shim / MokManager / GRUB / UKI)"
PE_HASH=""
check_pe() { # LABEL PATH
    local label=$1 path=$2 magic
    PE_HASH=""
    if [[ -L $path ]]; then
        fail "$label is a symlink ($path); refusing to vouch for a chain binary through a link"
        return 1
    fi
    if [[ ! -f $path ]]; then
        fail "$label missing: $path"
        return 1
    fi
    if [[ ! -s $path ]]; then
        fail "$label is empty: $path"
        return 1
    fi
    magic=$(od -An -tx1 -N 2 -- "$path" 2>/dev/null | tr -d '[:space:]')
    if [[ $magic != "4d5a" ]]; then
        fail "$label is not a PE/COFF image (no MZ header): $path"
        return 1
    fi
    if have sha256sum; then
        PE_HASH=$(sha256sum -- "$path" 2>/dev/null | cut -d' ' -f1)
    fi
    ok "$label present, PE image, sha256 ${PE_HASH:-unavailable}"
    return 0
}
SBVERIFY_OK=0
have "$SBVERIFY_BIN" && SBVERIFY_OK=1
check_signed_listed() { # LABEL PATH: carries a signature; signer reported
    local label=$1 path=$2 listing signer
    listing=$("$SBVERIFY_BIN" --list "$path" 2>/dev/null || true)
    if printf '%s\n' "$listing" | grep -q '^signature '; then
        signer=$(printf '%s\n' "$listing" | sed -n 's/.*subject: //p' | head -n 1)
        ok "$label carries a PE signature${signer:+ (signer: $signer)}"
        return 0
    fi
    fail "$label has no PE signature; Secure Boot will reject it"
    return 1
}
check_verified_against_cert() { # LABEL PATH
    local label=$1 path=$2
    if [[ -n $CERT && -n $CERT_FP ]]; then
        if "$SBVERIFY_BIN" --cert "$CERT" "$path" >/dev/null 2>&1; then
            ok "$label verifies against the Marock certificate"
        else
            fail "$label does NOT verify against the Marock certificate; shim will reject it even after enrollment"
        fi
    else
        check_signed_listed "$label" "$path" || true
        unknown "$label signature not verified against the Marock certificate (pass --cert PEM)"
    fi
}

if [[ -z $ESP ]]; then
    unknown "no ESP found under /boot/efi, /efi, /boot and none given via --esp; shim/GRUB/UKI chain not evidenced (mount the Marock ESP and pass --esp; this script never mounts)"
elif ! esp_has_marock "$ESP"; then
    fail "ESP at $ESP has no EFI/marock directory; this is not a Marock stage-0 ESP"
else
    note "ESP: $ESP"
    efi_dir=$(resolve_child "$ESP" EFI)
    marock_dir=$(resolve_child "$efi_dir" marock)
    boot_dir=$(resolve_child "$efi_dir" BOOT || true)

    bootx64="" shim="" mm="" grub="" uki=""
    [[ -n ${boot_dir:-} && -d $boot_dir ]] \
        && bootx64=$(resolve_child "$boot_dir" BOOTX64.EFI || true)
    shim=$(resolve_child "$marock_dir" shimx64.efi || true)
    mm=$(resolve_child "$marock_dir" mmx64.efi || true)
    grub=$(resolve_child "$marock_dir" grubx64.efi || true)
    uki=$(resolve_child "$marock_dir" marock-secure.efi || true)

    shim_hash="" bootx64_hash=""
    if [[ -n ${shim:-} ]] && check_pe "shim (EFI/marock/shimx64.efi)" "$shim"; then
        shim_hash=$PE_HASH
        if [[ $SBVERIFY_OK -eq 1 ]]; then
            check_signed_listed "shim" "$shim" || true
        fi
    elif [[ -z ${shim:-} ]]; then
        fail "shim missing: $marock_dir/shimx64.efi"
    fi
    if [[ -n ${bootx64:-} ]] && check_pe "fallback (EFI/BOOT/BOOTX64.EFI)" "$bootx64"; then
        bootx64_hash=$PE_HASH
        if [[ -n $shim_hash && -n $bootx64_hash ]]; then
            if [[ $bootx64_hash == "$shim_hash" ]]; then
                ok "BOOTX64.EFI is identical to shimx64.efi (layout contract)"
            else
                fail "BOOTX64.EFI differs from shimx64.efi; the removable fallback would boot a different binary than the one checked"
            fi
        fi
    elif [[ -z ${bootx64:-} ]]; then
        fail "removable fallback missing: $efi_dir/BOOT/BOOTX64.EFI"
    fi
    if [[ -n ${mm:-} ]] && check_pe "MokManager (EFI/marock/mmx64.efi)" "$mm"; then
        if [[ $SBVERIFY_OK -eq 1 ]]; then
            check_signed_listed "MokManager" "$mm" || true
        fi
        note "shim and MokManager must come from the same vendor package; signatures alone cannot prove that pairing"
    elif [[ -z ${mm:-} ]]; then
        fail "MokManager missing: $marock_dir/mmx64.efi (MOK enrollment screen would never appear)"
    fi
    if [[ -n ${grub:-} ]] && check_pe "GRUB (EFI/marock/grubx64.efi)" "$grub"; then
        if [[ $SBVERIFY_OK -eq 1 ]]; then
            check_verified_against_cert "GRUB" "$grub"
        fi
    elif [[ -z ${grub:-} ]]; then
        fail "GRUB missing: $marock_dir/grubx64.efi"
    fi
    if [[ -n ${uki:-} ]] && check_pe "UKI (EFI/marock/marock-secure.efi)" "$uki"; then
        if [[ $SBVERIFY_OK -eq 1 ]]; then
            check_verified_against_cert "UKI" "$uki"
        fi
        if have objdump; then
            sections=$(objdump -h "$uki" 2>/dev/null || true)
            uki_sections_ok=1
            for s in .osrel .cmdline .linux .initrd; do
                size_hex=$(printf '%s\n' "$sections" \
                    | awk -v s="$s" '$2 == s { print $3; exit }')
                if [[ -z $size_hex || $size_hex =~ ^0+$ ]]; then
                    fail "UKI section $s missing or empty"
                    uki_sections_ok=0
                fi
            done
            [[ $uki_sections_ok -eq 1 ]] \
                && ok "UKI sections present and non-empty (.osrel/.cmdline/.linux/.initrd)"
        else
            warn "objdump absent; UKI sections not checked here (verify-uki.sh is the full gate, including the Secure cmdline contract)"
        fi
        note "UKI .cmdline Secure contract is verify-uki.sh's gate; this preflight does not re-check it"
    elif [[ -z ${uki:-} ]]; then
        fail "UKI missing: $marock_dir/marock-secure.efi (Secure Mode has nothing to chainload)"
    fi
    if [[ $SBVERIFY_OK -eq 0 ]]; then
        unknown "sbverify not installed (package: sbsigntool); no chain signature could be checked"
    fi

    # A private key on the ESP is a hard failure: the ESP is plaintext
    # and readable by anyone holding the stick.
    key_hits=$(find "$marock_dir" -maxdepth 1 -type f \
        \( -iname '*.key' -o -iname '*private*' \) -print 2>/dev/null)
    if [[ -n $key_hits ]]; then
        fail "private-key-looking file(s) on the ESP; the signing key must never ship on plaintext media:"
        printf '%s\n' "$key_hits" | sed 's/^/         /'
    else
        ok "no private-key-looking files in EFI/marock"
    fi

    if [[ -e $ESP/UNSIGNED-WARNING.txt ]]; then
        fail "UNSIGNED-WARNING.txt present: this tree was assembled unsigned (test only) and has no Secure Boot protection"
    fi
    # Fingerprint card: same-medium claim, useful for support, never a
    # trust anchor. Only a mismatch is actionable.
    if [[ -f $ESP/marock-mok-fingerprint.txt && -n $CER_FP ]]; then
        card=$(tr -d ':[:space:]-' < "$ESP/marock-mok-fingerprint.txt" \
            | tr 'a-f' 'A-F')
        if [[ $card == *"$CER_FP"* ]]; then
            note "ESP fingerprint card agrees with the certificate (same-medium claim, not out-of-band proof)"
        else
            fail "ESP fingerprint card does not contain the certificate fingerprint; medium and certificate disagree"
        fi
    fi
    # Stage-0 hash manifest: detects a swapped binary only if the
    # manifest itself is trusted, which on the same ESP it is not.
    # Still worth checking: a mismatch is definite tampering/corruption.
    if [[ -f $ESP/stage0-sha256.txt ]]; then
        manifest_bad=0
        while IFS= read -r line || [[ -n $line ]]; do
            [[ -z $line ]] && continue
            if [[ ! $line =~ ^[0-9a-fA-F]{64}\ \ [A-Za-z0-9._/-]+$ ]] \
                    || [[ $line == *".."* ]]; then
                manifest_bad=1; break
            fi
        done < "$ESP/stage0-sha256.txt"
        if [[ $manifest_bad -eq 1 ]]; then
            fail "stage0-sha256.txt has malformed or path-escaping lines; refusing to trust it"
        elif (cd "$ESP" && sha256sum -c --quiet stage0-sha256.txt >/dev/null 2>&1); then
            ok "stage0-sha256.txt hashes match the ESP contents (manifest itself is unsigned; not a trust anchor)"
        else
            fail "stage0-sha256.txt hashes do NOT match the ESP contents; a chain file was swapped or corrupted"
        fi
    else
        note "no stage0-sha256.txt on this ESP (hash manifest check skipped)"
    fi
    # An external grub.cfg is not authenticated by shim/GRUB signatures.
    for cfg in "$marock_dir/grub.cfg" "$ESP/boot/grub/grub.cfg" \
               "$efi_dir/BOOT/grub.cfg"; do
        if [[ -f $cfg ]]; then
            warn "external grub.cfg present ($cfg); it is not signature-authenticated, so the signed chain does not vouch for what it boots"
        fi
    done
fi

# --- verdict ---------------------------------------------------------------------
section "Verdict"
printf '  checks: %d ok, %d warn, %d unknown, %d fail\n' \
    "$N_OK" "$N_WARN" "$N_UNKNOWN" "$N_FAIL"
VERDICT="" EXIT_CODE=1
if [[ $N_FAIL -gt 0 ]]; then
    VERDICT="NOT-READY"
elif [[ $QUEUED_NEW -eq 1 && $N_UNKNOWN -eq 1 ]]; then
    VERDICT="PENDING-REBOOT"
elif [[ $N_UNKNOWN -gt 0 ]]; then
    VERDICT="INCONCLUSIVE"
elif [[ $ENROLLED -eq 1 ]]; then
    VERDICT="ALREADY-ENROLLED"; EXIT_CODE=0
else
    VERDICT="READY-TO-ENROLL"; EXIT_CODE=0
fi
echo "  verdict: $VERDICT"
echo "  protected=false (preflight evidence only; protection is proven"
echo "  only by a real Secure-Boot boot on this machine reaching the"
echo "  Marock passphrase prompt)"
case $VERDICT in
    READY-TO-ENROLL)
        echo "  next: enroll with fingerprint proof, e.g."
        echo "        enroll-mok.sh --cer <marock-mok.cer> \\"
        echo "            --expected-fingerprint <out-of-band value>"
        echo "        (BitLocker: recovery key ready, or suspend first.)" ;;
    ALREADY-ENROLLED)
        echo "  next: boot Marock Secure Mode with Secure Boot still on;"
        echo "        reaching the passphrase prompt is the first real proof." ;;
    PENDING-REBOOT)
        echo "  next: reboot into MokManager and complete the queued"
        echo "        request; do not queue anything else meanwhile." ;;
    *)
        if [[ $QUEUED_DELETE -eq 1 ]]; then
            echo "  next: a deletion of this certificate is queued; reboot"
            echo "        into MokManager and CANCEL the deletion request,"
            echo "        then re-run this preflight."
        else
            echo "  next: resolve every FAIL/UNKNOWN above and re-run."
        fi
        echo "        Do not disable Secure Boot as a shortcut; that"
        echo "        removes the protection this preflight is checking." ;;
esac
if [[ $REPORT_ONLY -eq 1 ]]; then
    echo "  (--report-only: exiting 0 regardless of verdict)"
    exit 0
fi
exit "$EXIT_CODE"
