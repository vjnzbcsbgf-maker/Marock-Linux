#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# enroll-mok.sh — queue the Marock certificate for MOK enrollment (or
# removal/rollback) on THIS machine. Run on the target (e.g. Mario's
# Lenovo) from a trusted Linux booted via UEFI with Secure Boot on;
# never in a VM without EFI variables.
#
# This only queues a request in shim NVRAM variables (mokutil --import /
# --delete). The change itself happens at next reboot in MokManager
# (blue screen). Until enrollment completes AND `mokutil --list-enrolled`
# shows the certificate with Secure Boot enabled, Marock-signed GRUB/UKI
# will be rejected by shim/firmware — or boot only because Secure Boot
# is off, which is no protection at all.
#
# FINGERPRINT RULE (fail-closed): a .cer taken from the same USB being
# trusted proves nothing by itself. This script therefore requires the
# expected SHA-256 fingerprint from an OUT-OF-BAND source (release notes
# checked on a second device, printed card, ...), via
# --expected-fingerprint or by pasting it at the prompt, and refuses to
# queue anything on mismatch. --yes alone does NOT skip this; only the
# explicit --allow-unverified-fingerprint does (not recommended).
#
# BITLOCKER / DUAL-BOOT WARNING: enrolling or deleting a MOK, toggling
# Secure Boot, or updating firmware changes the measured boot policy
# (PCR 7). On a Windows dual-boot machine with BitLocker bound to the
# TPM this can trigger BitLocker recovery at next Windows boot. Before
# running this script, make sure the 48-digit BitLocker recovery key is
# available (Microsoft account / printed copy) or suspend BitLocker
# protection in Windows first. This script cannot check that for you.
set -euo pipefail

CER="" DRY_RUN=0 ASSUME_YES=0 ACTION="import"
EXPECTED_FP="" ALLOW_UNVERIFIED_FP=0

usage() {
    cat <<'EOF'
Usage: enroll-mok.sh --cer FILE [options]

Actions (default: --import):
  --import        queue certificate enrollment (mokutil --import)
  --delete        ROLLBACK: queue certificate removal (mokutil --delete).
                  After removal completes in MokManager, Marock-signed
                  binaries will no longer boot with Secure Boot on.
  --status        read-only: Secure Boot state, enrolled/queued MOKs,
                  and whether this cert is enrolled/queued. Queues nothing.

Options:
  --cer FILE                  DER certificate (marock-mok.cer)
  --expected-fingerprint HEX  SHA-256 fingerprint from an out-of-band
                              source; colons/spaces/case are ignored.
                              Mismatch = abort, nothing queued.
  --allow-unverified-fingerprint
                              DANGER: queue without fingerprint proof.
                              Only for a cert you generated yourself on
                              this machine. Never for a downloaded/USB cert.
  --dry-run                   verify fingerprint + print plan, queue nothing
  --yes                       skip the typed ENROLL/DELETE confirmation
                              (fingerprint proof is still required)

Requires root (mokutil writes EFI variables) and UEFI boot with shim.
mokutil prompts for a one-time password; do NOT reuse the LUKS/boot
passphrase. Dual-boot with Windows/BitLocker: have the BitLocker
recovery key at hand before enrolling or deleting (see README).
EOF
}
die() { echo "error: $*" >&2; exit 1; }
warn() { echo "WARNING: $*" >&2; }
need_value() { [[ $# -ge 2 && -n $2 ]] || die "$1 requires a value"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --cer)     need_value "$@"; CER=$2; shift 2 ;;
        --expected-fingerprint) need_value "$@"; EXPECTED_FP=$2; shift 2 ;;
        --allow-unverified-fingerprint) ALLOW_UNVERIFIED_FP=1; shift ;;
        --import)  ACTION="import"; shift ;;
        --delete)  ACTION="delete"; shift ;;
        --status)  ACTION="status"; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --yes)     ASSUME_YES=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument (see --help)" ;;
    esac
done

[[ -n $CER ]] || { usage >&2; die "--cer is required"; }
[[ -f $CER ]] || die "certificate not found: $CER"
command -v openssl >/dev/null 2>&1 || die "openssl not installed"
# mokutil is only needed to queue/status for real; --dry-run verifies the
# fingerprint and prints the plan without it (CI has no mokutil).
if [[ $DRY_RUN -eq 0 ]]; then
    command -v mokutil >/dev/null 2>&1 || die "mokutil not installed (package: mokutil)"
fi

# --- Certificate inspection -------------------------------------------------
cert_info=$(openssl x509 -inform DER -in "$CER" -noout \
    -subject -issuer -dates -fingerprint -sha256 2>/dev/null) \
    || die "$CER is not a readable DER X.509 certificate"
ACTUAL_FP=$(printf '%s\n' "$cert_info" \
    | sed -n 's/.*Fingerprint=//p' | tr -d ':[:space:]' | tr 'a-f' 'A-F')
[[ $ACTUAL_FP =~ ^[0-9A-F]{64}$ ]] \
    || die "could not extract a SHA-256 fingerprint from $CER"
# mokutil lists fingerprints as SHA1 (older) or SHA-256; capture both so
# queue/enrollment evidence can be checked against --list-* output.
ACTUAL_FP_SHA1=$(openssl x509 -inform DER -in "$CER" -noout -fingerprint -sha1 2>/dev/null \
    | sed -n 's/.*Fingerprint=//p' | tr -d ':[:space:]' | tr 'a-f' 'A-F')
[[ $ACTUAL_FP_SHA1 =~ ^[0-9A-F]{40}$ ]] \
    || die "could not extract a SHA-1 fingerprint from $CER"

# list_contains_cert TEXT: true iff a Fingerprint: line in mokutil
# --list-enrolled/--list-new/--list-delete output carries this cert's
# SHA-256 or SHA-1 fingerprint. Only fingerprint lines are examined, so
# hex elsewhere in the certificate dump cannot fake a match.
list_contains_cert() {
    local lines
    lines=$(printf '%s\n' "$1" | grep -i 'fingerprint' \
        | tr -d ':[:space:]-' | tr 'a-f' 'A-F' || true)
    [[ $lines == *"$ACTUAL_FP"* || $lines == *"$ACTUAL_FP_SHA1"* ]]
}

echo "Certificate: $CER"
printf '%s\n' "$cert_info"
echo "SHA-256 fingerprint (grouped for visual comparison):"
printf '%s' "$ACTUAL_FP" | sed 's/\(....\)/\1:/g; s/:$//'; echo

if ! openssl x509 -inform DER -in "$CER" -noout -checkend 0 >/dev/null 2>&1; then
    die "certificate is expired; do not enroll it"
fi
# -checkend does not catch a not-yet-valid cert; parse notBefore too
# (1 h skew tolerance for offline-machine clocks).
cert_start=$(openssl x509 -inform DER -in "$CER" -noout -startdate 2>/dev/null | cut -d= -f2-)
cert_start_epoch=$(date -d "$cert_start" +%s 2>/dev/null) \
    || die "cannot parse certificate start date; do not enroll it"
if (( cert_start_epoch > $(date +%s) + 3600 )); then
    die "certificate is not yet valid (starts $cert_start); do not enroll it"
fi
if ! openssl x509 -inform DER -in "$CER" -noout -checkend 31536000 >/dev/null 2>&1; then
    warn "certificate expires within 12 months; plan re-enrollment before then"
fi

# --- Fingerprint proof (fail-closed) ----------------------------------------
normalize_fp() { printf '%s' "$1" | tr -d ':[:space:]-' | tr 'a-f' 'A-F'; }

verify_fingerprint() {
    if [[ -n $EXPECTED_FP ]]; then
        local expected
        expected=$(normalize_fp "$EXPECTED_FP")
        [[ $expected =~ ^[0-9A-F]{64}$ ]] \
            || die "--expected-fingerprint is not a SHA-256 fingerprint (64 hex chars)"
        if [[ $expected != "$ACTUAL_FP" ]]; then
            echo "error: FINGERPRINT MISMATCH — nothing queued." >&2
            echo "  expected (out-of-band): $expected" >&2
            echo "  actual   (this file)  : $ACTUAL_FP" >&2
            echo "  HUELLA NO COINCIDE: no enrolar. El archivo no es el" >&2
            echo "  certificado publicado o fue alterado en el camino." >&2
            exit 1
        fi
        echo "Fingerprint verified against the out-of-band value. OK."
        return 0
    fi
    if [[ $ALLOW_UNVERIFIED_FP -eq 1 ]]; then
        warn "queueing WITHOUT fingerprint proof (--allow-unverified-fingerprint)."
        warn "Only acceptable for a certificate generated by you, on this machine."
        return 0
    fi
    if [[ $DRY_RUN -eq 1 || $ACTION == "status" ]]; then
        echo "NOTE: no --expected-fingerprint given; a real import/delete"
        echo "requires the out-of-band fingerprint and aborts on mismatch."
        return 0
    fi
    if [[ ! -t 0 ]]; then
        die "no --expected-fingerprint and stdin is not a terminal; refusing to queue an unverified certificate (see --allow-unverified-fingerprint if you really mean it)"
    fi
    echo "Paste the SHA-256 fingerprint from your OUT-OF-BAND source"
    echo "(release notes on a second device / printed card). Copying it"
    echo "from this same USB or screen proves nothing."
    printf 'Expected fingerprint: '
    local pasted
    read -r pasted
    EXPECTED_FP=$pasted
    verify_fingerprint
}

print_preflight_warnings() {
    cat <<'EOF'
Before queueing, confirm:
  * BitLocker/Windows dual-boot: enrolling or deleting a MOK (or
    toggling Secure Boot) can trigger BitLocker recovery on next
    Windows boot. Have the 48-digit recovery key ready, or suspend
    BitLocker in Windows first. / Si hay Windows con BitLocker, ten a
    la mano la clave de recuperacion de 48 digitos ANTES de seguir.
  * You know another way to boot this machine (firmware boot menu,
    Windows, a trusted live USB) if Marock stops booting afterwards.
  * The one-time MokManager password you are about to set is NOT the
    LUKS/boot passphrase and not any password you reuse elsewhere.
EOF
}

mokmanager_steps() {
    if [[ $1 == "import" ]]; then
        cat <<'EOF'
Queued. Next steps, exactly:
  1. Reboot. MokManager (blue screen) must appear before the OS.
     If it does not, shim/mmx64.efi is missing or firmware skipped it:
     stop and diagnose; do not disable Secure Boot as a shortcut.
     (A queued request stays queued; `mokutil --list-new` shows it,
     `mokutil --revoke-import` cancels it before rebooting.)
  2. Enroll MOK -> Continue -> Yes -> enter the one-time password -> Reboot.
  3. Verify: mokutil --list-enrolled   (Marock cert, fingerprint matches)
             mokutil --sb-state        (SecureBoot enabled)
  4. Only then boot Marock Secure Mode. Reaching the boot/LUKS password
     prompt with Secure Boot still enabled is the first real proof.
EOF
    else
        cat <<'EOF'
Queued for DELETION (rollback). Next steps, exactly:
  1. Reboot. MokManager (blue screen) must appear before the OS.
     (`mokutil --list-delete` shows the queue; `mokutil --revoke-delete`
     cancels it before rebooting.)
  2. Delete MOK -> Continue -> Yes -> enter the one-time password -> Reboot.
  3. Verify: mokutil --list-enrolled   (Marock cert no longer listed)
             mokutil --sb-state        (still SecureBoot enabled)
  4. Marock-signed GRUB/UKI will now be REJECTED with Secure Boot on.
     That is the intended rollback effect, not a fault. Re-enroll with
     --import (fingerprint proof again) to undo it.
EOF
    fi
}

if [[ $ACTION == "status" && $DRY_RUN -eq 1 ]]; then
    die "--dry-run does not apply to --status (status already queues nothing)"
fi
if [[ $ACTION == "status" ]]; then
    verify_fingerprint
    echo "Secure Boot state:"
    mokutil --sb-state || die "cannot read Secure Boot state; run on the target booted via UEFI (EFI variables unavailable here)"
    echo "Enrolled MOKs:"
    enrolled_rc=0
    enrolled_list=$(mokutil --list-enrolled 2>&1) || enrolled_rc=$?
    printf '%s\n' "$enrolled_list"
    if [[ $enrolled_rc -ne 0 ]]; then
        echo "Enrollment evidence: INCONCLUSIVE (--list-enrolled failed;"
        echo "nothing is proven enrolled or not enrolled)."
    elif list_contains_cert "$enrolled_list"; then
        echo "Enrollment evidence: this cert's fingerprint IS present in"
        echo "--list-enrolled (enrollment evidenced; the boot chain is"
        echo "still NOT protected until the signed GRUB/UKI path is the"
        echo "real boot path and proven on hardware)."
    else
        echo "Enrollment evidence: this cert's fingerprint is NOT present"
        echo "in --list-enrolled; enrollment is not evidenced (a positive"
        echo "--test-key alone does not prove it)."
    fi
    echo "Queued for enrollment (--list-new):"
    mokutil --list-new || true
    echo "Queued for deletion (--list-delete):"
    mokutil --list-delete || true
    # --test-key alone is inconclusive (see docs/product/mok-secure-boot.md):
    # enrollment is only proven by the fingerprint appearing in
    # --list-enrolled above. Never round this up to "enrolled/protected".
    if mokutil --test-key "$CER" >/dev/null 2>&1; then
        echo "mokutil --test-key: positive (inconclusive alone; confirm the"
        echo "fingerprint in the --list-enrolled output above, and note that"
        echo "enrollment alone does not make the boot chain protected)."
    else
        echo "mokutil --test-key: negative (not enrolled, or state unreadable)."
    fi
    exit 0
fi

verify_fingerprint

if [[ $DRY_RUN -eq 1 ]]; then
    echo "DRY-RUN: would check Secure Boot state, then run: mokutil --$ACTION $CER"
    print_preflight_warnings
    mokmanager_steps "$ACTION"
    exit 0
fi

[[ $(id -u) -eq 0 ]] || die "must run as root (mokutil writes EFI variables); use sudo"
[[ -d /sys/firmware/efi ]] \
    || die "not booted via UEFI (/sys/firmware/efi missing); boot the target in UEFI mode first"

if sb_state=$(mokutil --sb-state 2>&1); then
    echo "Secure Boot state: $sb_state"
    # Setup Mode means firmware accepts unauthenticated key changes:
    # queueing then proves nothing. "enabled" as a substring also
    # matches phrasings like "not enabled", so reject negatives first.
    sb_lower=${sb_state,,}
    case "$sb_lower" in
        *"setup mode"*|*setupmode*)
            die "firmware is in Setup Mode; restore factory Secure Boot keys and leave Setup Mode before queueing a MOK" ;;
        *disabled*|*"not enabled"*)
            die "Secure Boot is not enabled on this machine; enable it in firmware setup first (BitLocker warning applies), then re-run" ;;
        *enabled*) : ;;
        *) die "cannot confirm Secure Boot is enabled from mokutil output; refusing to queue" ;;
    esac
else
    die "cannot read Secure Boot state ($sb_state); run this on the target machine booted via UEFI, not in a VM without EFI variables"
fi

enrolled=0
mokutil --test-key "$CER" >/dev/null 2>&1 && enrolled=1
if [[ $ACTION == "import" && $enrolled -eq 1 ]]; then
    echo "This certificate is already enrolled (mokutil --test-key). Nothing to do."
    exit 0
fi
if [[ $ACTION == "delete" && $enrolled -eq 0 ]]; then
    die "this certificate is not enrolled (or enrollment state is unreadable); nothing to roll back (check --status; a queued-but-not-completed enrollment is cancelled with: mokutil --revoke-import)"
fi

print_preflight_warnings
if [[ $ASSUME_YES -eq 0 ]]; then
    if [[ $ACTION == "import" ]]; then
        printf 'Type ENROLL to queue this certificate for MOK enrollment: '
        read -r answer
        [[ $answer == "ENROLL" ]] || die "aborted (confirmation not given); nothing queued"
    else
        echo "ROLLBACK: after deletion completes, Marock-signed binaries"
        echo "will not boot on this machine with Secure Boot on."
        printf 'Type DELETE to queue this certificate for MOK deletion: '
        read -r answer
        [[ $answer == "DELETE" ]] || die "aborted (confirmation not given); nothing queued"
    fi
fi

echo "Queueing $ACTION; mokutil will ask for a one-time password"
echo "(used once in MokManager; do NOT reuse the LUKS/boot passphrase)."
mokutil "--$ACTION" "$CER"

# mokutil exiting 0 is not evidence the request was queued (same rule
# mok.py applies): re-read the queue and require this cert's fingerprint
# in it before printing MokManager steps as if all were well.
if [[ $ACTION == "import" ]]; then queue_flag="--list-new"; else queue_flag="--list-delete"; fi
queue_rc=0
queue_list=$(mokutil "$queue_flag" 2>&1) || queue_rc=$?
if [[ $queue_rc -ne 0 ]] || ! list_contains_cert "$queue_list"; then
    die "mokutil exited 0 but this cert's fingerprint is NOT evidenced in $queue_flag; do not assume the $ACTION is queued and do not reboot on that assumption -- check 'mokutil $queue_flag' manually (queueing may have failed silently)"
fi
echo "Queue evidence: fingerprint present in $queue_flag (queued, NOT yet enrolled/removed)."

mokmanager_steps "$ACTION"
