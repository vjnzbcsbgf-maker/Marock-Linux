#!/usr/bin/env bash
# enroll-mok.sh — queue the Marock certificate for MOK enrollment on THIS
# machine (run on the target, e.g. Mario's Lenovo, from a trusted Linux
# booted with Secure Boot on; never in a VM without EFI variables).
#
# This only runs `mokutil --import`: it queues the request in shim NVRAM
# variables. Enrollment itself happens at next reboot in MokManager
# (blue screen): Enroll MOK -> Continue -> Yes -> one-time password ->
# Reboot. Until that completes AND `mokutil --list-enrolled` shows the
# certificate with Secure Boot enabled, Marock-signed GRUB/UKI will be
# rejected by shim/firmware — or boot only because Secure Boot is off,
# which is no protection at all.
#
# Before running: compare the fingerprint printed here with the one
# published out-of-band (release notes / second device). A .cer taken
# from the same USB being trusted proves nothing by itself.
set -euo pipefail

CER="" DRY_RUN=0 ASSUME_YES=0

usage() {
    cat <<'EOF'
Usage: enroll-mok.sh --cer FILE [--dry-run] [--yes]

  --cer      DER certificate to enroll (marock-mok.cer)
  --dry-run  print fingerprint + plan, queue nothing
  --yes      skip the typed confirmation (fingerprint check is then
             entirely on you; intended for scripted first-boot flows)

Requires root (mokutil writes EFI variables) and a machine booted via
UEFI with shim present. mokutil prompts for a one-time enrollment
password; do NOT reuse the LUKS/boot passphrase.
EOF
}
die() { echo "error: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --cer)     CER=$2; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --yes)     ASSUME_YES=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
done

[[ -n $CER ]] || { usage >&2; die "--cer is required"; }
[[ -f $CER ]] || die "certificate not found: $CER"
command -v openssl >/dev/null 2>&1 || die "openssl not installed"
command -v mokutil >/dev/null 2>&1 || die "mokutil not installed (package: mokutil)"

echo "Certificate: $CER"
openssl x509 -inform DER -in "$CER" -noout -subject -issuer -dates
openssl x509 -inform DER -in "$CER" -noout -fingerprint -sha256
echo "Compare this SHA-256 fingerprint with the value published"
echo "out-of-band before continuing. Mismatch = stop, do not enroll."

if [[ $DRY_RUN -eq 1 ]]; then
    echo "DRY-RUN: would check Secure Boot state, then run: mokutil --import $CER"
    echo "Then: reboot -> MokManager (blue screen) -> Enroll MOK ->"
    echo "Continue -> Yes -> one-time password -> Reboot; afterwards verify"
    echo "with: mokutil --list-enrolled && mokutil --sb-state"
    exit 0
fi

# Secure Boot state is evidence, not decoration: report it, and refuse to
# queue enrollment where EFI variables are unavailable (VM/container) or
# Secure Boot is plainly disabled (enrollment would prove nothing).
if sb_state=$(mokutil --sb-state 2>&1); then
    echo "Secure Boot state: $sb_state"
    case "$sb_state" in
        *enabled*) : ;;
        *) die "Secure Boot is not enabled on this machine; enable it in firmware setup first, then re-run" ;;
    esac
else
    die "cannot read Secure Boot state ($sb_state); run this on the target machine booted via UEFI, not in a VM without EFI variables"
fi

if mokutil --test-key "$CER" >/dev/null 2>&1; then
    echo "This certificate is already enrolled (mokutil --test-key). Nothing to do."
    exit 0
fi

if [[ $ASSUME_YES -eq 0 ]]; then
    printf 'Type ENROLL to queue this certificate for MOK enrollment: '
    read -r answer
    [[ $answer == "ENROLL" ]] || die "aborted (confirmation not given)"
fi

echo "Queueing enrollment; mokutil will ask for a one-time password"
echo "(used once in MokManager; do NOT reuse the LUKS/boot passphrase)."
mokutil --import "$CER"

cat <<'EOF'
Queued. Next steps, exactly:
  1. Reboot. MokManager (blue screen) must appear before the OS.
     If it does not, shim/mmx64.efi is missing or firmware skipped it:
     stop and diagnose; do not disable Secure Boot as a shortcut.
  2. Enroll MOK -> Continue -> Yes -> enter the one-time password -> Reboot.
  3. Verify: mokutil --list-enrolled   (Marock cert, fingerprint matches)
             mokutil --sb-state        (SecureBoot enabled)
  4. Only then boot Marock Secure Mode. Reaching the boot/LUKS password
     prompt with Secure Boot still enabled is the first real proof.
EOF
