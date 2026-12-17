#!/usr/bin/env bash
# build-uki.sh — assemble (and optionally sign) the Marock Secure Mode UKI.
#
# A UKI is one PE binary: systemd-stub + .linux + .initrd + .cmdline + .osrel,
# signed as a unit so kernel, initramfs and command line cannot be swapped
# independently on the unencrypted ESP. See docs/boot-security.md.
#
# Signing produces a Secure Boot claim ONLY after the matching certificate is
# enrolled (MOK or firmware db) on the target machine. This script never
# enrolls anything and never touches firmware variables.
set -euo pipefail

KERNEL="" INITRD="" CMDLINE_FILE="" OSREL_FILE="" STUB=""
OUTPUT="" SIGN_KEY="" SIGN_CERT="" UNAME=""
DRY_RUN=0 CHECK_DEPS=0

usage() {
    cat <<'EOF'
Usage: build-uki.sh --kernel FILE --initrd FILE --cmdline-file FILE \
                    --osrel-file FILE --stub FILE --output FILE \
                    [--sign-key PEM --sign-cert PEM] [--uname VERSION] [--dry-run]
       build-uki.sh --check-deps

  --kernel        kernel image (vmlinuz) to embed as .linux
  --initrd        initramfs image to embed as .initrd
  --cmdline-file  file containing the kernel command line (.cmdline);
                  must NOT contain secrets (passphrases, keys, tokens)
  --osrel-file    os-release file to embed as .osrel
  --stub          systemd-stub PE binary (linuxx64.efi.stub)
  --output        output UKI path (e.g. marock-secure.efi)
  --sign-key      PEM private key for sbsign (offline release key; never in repo)
  --sign-cert     PEM certificate matching --sign-key
  --uname         kernel version string for ukify .uname section; without
                  it ukify autodetects by scraping the kernel image (which
                  fails on non-kernel inputs). Ignored by objcopy fallback.
  --dry-run       print commands, write nothing
  --check-deps    report tool availability and exit (0 = build+sign possible)
EOF
}

die() { echo "error: $*" >&2; exit 1; }

run() {
    if [[ $DRY_RUN -eq 1 ]]; then
        printf 'DRY-RUN:'; printf ' %q' "$@"; printf '\n'
    else
        "$@"
    fi
}

check_deps() {
    local missing=0
    echo "Dependency check for UKI build/sign:"
    if command -v ukify >/dev/null 2>&1; then
        echo "  ok      ukify ($(command -v ukify)) — preferred assembler"
    elif command -v systemd-ukify >/dev/null 2>&1; then
        echo "  ok      systemd-ukify ($(command -v systemd-ukify)) — preferred assembler"
    else
        echo "  absent  ukify/systemd-ukify — will fall back to objcopy assembly"
    fi
    for tool in objcopy objdump sha256sum; do
        if command -v "$tool" >/dev/null 2>&1; then
            echo "  ok      $tool ($(command -v "$tool"))"
        else
            echo "  MISSING $tool (required)"; missing=1
        fi
    done
    for tool in sbsign sbverify mokutil; do
        if command -v "$tool" >/dev/null 2>&1; then
            echo "  ok      $tool ($(command -v "$tool"))"
        else
            echo "  MISSING $tool (required to sign/verify/enroll; package: sbsigntool / mokutil)"
            missing=1
        fi
    done
    # Stage-0 files (informational: paths differ per distro; absence here
    # does not block UKI assembly if --stub is supplied from elsewhere).
    # Note: a distro shim/grub is signed by that distro's vendor cert, NOT
    # by Marock; Marock-signed GRUB/UKI still needs MOK/db enrollment.
    local f
    for f in /usr/lib/systemd/boot/efi/linuxx64.efi.stub \
             /usr/lib/shim/shimx64.efi.signed \
             /usr/lib/shim/mmx64.efi \
             /usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed; do
        if [[ -f $f ]]; then
            echo "  present $f"
        else
            echo "  absent  $f (stage-0 file; package: systemd-boot-efi / shim-signed / grub-efi-amd64-signed)"
        fi
    done
    if [[ $missing -eq 1 ]]; then
        echo "Result: INCOMPLETE — unsigned assembly may work, signing/verification will not."
        return 1
    fi
    echo "Result: all dependencies present."
    return 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --kernel)       KERNEL=$2; shift 2 ;;
        --initrd)       INITRD=$2; shift 2 ;;
        --cmdline-file) CMDLINE_FILE=$2; shift 2 ;;
        --osrel-file)   OSREL_FILE=$2; shift 2 ;;
        --stub)         STUB=$2; shift 2 ;;
        --output)       OUTPUT=$2; shift 2 ;;
        --sign-key)     SIGN_KEY=$2; shift 2 ;;
        --sign-cert)    SIGN_CERT=$2; shift 2 ;;
        --uname)        UNAME=$2; shift 2 ;;
        --dry-run)      DRY_RUN=1; shift ;;
        --check-deps)   CHECK_DEPS=1; shift ;;
        -h|--help)      usage; exit 0 ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
done

if [[ $CHECK_DEPS -eq 1 ]]; then
    check_deps
    exit $?
fi

[[ -n $KERNEL && -n $INITRD && -n $CMDLINE_FILE && -n $OSREL_FILE \
   && -n $STUB && -n $OUTPUT ]] || { usage >&2; die "missing required arguments"; }
if [[ -n $SIGN_KEY && -z $SIGN_CERT ]] || [[ -z $SIGN_KEY && -n $SIGN_CERT ]]; then
    die "--sign-key and --sign-cert must be given together"
fi

for f in "$KERNEL" "$INITRD" "$CMDLINE_FILE" "$OSREL_FILE" "$STUB"; do
    [[ -f $f ]] || die "input not found: $f"
done
if [[ -n $SIGN_KEY ]]; then
    [[ -f $SIGN_KEY ]] || die "signing key not found: $SIGN_KEY"
    [[ -f $SIGN_CERT ]] || die "signing cert not found: $SIGN_CERT"
    command -v sbsign >/dev/null 2>&1 || die "sbsign not installed; cannot sign (see --check-deps)"
fi

# The command line ends up inside a signed but world-readable PE on the ESP.
# Refuse anything that looks like a secret.
if grep -Eiq '(passphrase|password|passwd|secret|token|private[_-]?key|cryptkey|keyfile)=' "$CMDLINE_FILE"; then
    die "cmdline file appears to contain a secret; secrets must never be embedded in a UKI"
fi

UNSIGNED_OUTPUT=$OUTPUT
if [[ -n $SIGN_KEY ]]; then
    UNSIGNED_OUTPUT="${OUTPUT}.unsigned"
fi

UKIFY=""
if command -v ukify >/dev/null 2>&1; then UKIFY=ukify
elif command -v systemd-ukify >/dev/null 2>&1; then UKIFY=systemd-ukify; fi

if [[ -n $UKIFY ]]; then
    # ukify (tested 255.4, Ubuntu 24.04) takes --os-release, not --osrel;
    # --osrel is rejected with "unrecognized arguments" (verified 2026-12-17).
    UKIFY_EXTRA=()
    if [[ -n $UNAME ]]; then
        UKIFY_EXTRA+=(--uname="$UNAME")
    fi
    run "$UKIFY" build \
        --linux="$KERNEL" \
        --initrd="$INITRD" \
        --cmdline="@$CMDLINE_FILE" \
        --os-release="@$OSREL_FILE" \
        --stub="$STUB" \
        "${UKIFY_EXTRA[@]}" \
        --output="$UNSIGNED_OUTPUT"
else
    command -v objcopy >/dev/null 2>&1 || die "neither ukify nor objcopy available"
    echo "note: ukify not found; using objcopy section assembly (systemd UKI layout)" >&2
    # Section VMAs follow the systemd UKI specification examples.
    run objcopy \
        --add-section .osrel="$OSREL_FILE"     --change-section-vma .osrel=0x20000 \
        --add-section .cmdline="$CMDLINE_FILE" --change-section-vma .cmdline=0x30000 \
        --add-section .linux="$KERNEL"         --change-section-vma .linux=0x2000000 \
        --add-section .initrd="$INITRD"        --change-section-vma .initrd=0x3000000 \
        "$STUB" "$UNSIGNED_OUTPUT"
fi

if [[ -n $SIGN_KEY ]]; then
    run sbsign --key "$SIGN_KEY" --cert "$SIGN_CERT" \
        --output "$OUTPUT" "$UNSIGNED_OUTPUT"
    run rm -f "$UNSIGNED_OUTPUT"
    if [[ $DRY_RUN -eq 1 ]]; then
        echo "DRY-RUN: nothing written; would sign UKI: $OUTPUT"
    else
        echo "Signed UKI: $OUTPUT"
    fi
    echo "Reminder: this boots under Secure Boot only after the matching"
    echo "certificate is enrolled (MOK/db) on the target machine."
else
    if [[ $DRY_RUN -eq 1 ]]; then
        echo "DRY-RUN: nothing written; would build unsigned UKI: $OUTPUT"
    else
        echo "Unsigned UKI: $OUTPUT"
    fi
    echo "WARNING: unsigned — firmware/shim will reject it with Secure Boot on."
fi

if [[ $DRY_RUN -eq 0 ]]; then
    sha256sum "$OUTPUT"
fi
