#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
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
DRY_RUN=0 CHECK_DEPS=0 FORCE=0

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
  --force         overwrite --output if it already exists
  --check-deps    report tool availability and exit (0 = build+sign possible)
EOF
}

die() { echo "error: $*" >&2; exit 1; }
need_value() { [[ $# -ge 2 && -n $2 ]] || die "$1 requires a value"; }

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
    for tool in sbsign sbverify mokutil openssl; do
        if command -v "$tool" >/dev/null 2>&1; then
            echo "  ok      $tool ($(command -v "$tool"))"
        else
            echo "  MISSING $tool (required to sign/verify/enroll; package: sbsigntool / mokutil / openssl)"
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
        --kernel)       need_value "$@"; KERNEL=$2; shift 2 ;;
        --initrd)       need_value "$@"; INITRD=$2; shift 2 ;;
        --cmdline-file) need_value "$@"; CMDLINE_FILE=$2; shift 2 ;;
        --osrel-file)   need_value "$@"; OSREL_FILE=$2; shift 2 ;;
        --stub)         need_value "$@"; STUB=$2; shift 2 ;;
        --output)       need_value "$@"; OUTPUT=$2; shift 2 ;;
        --sign-key)     need_value "$@"; SIGN_KEY=$2; shift 2 ;;
        --sign-cert)    need_value "$@"; SIGN_CERT=$2; shift 2 ;;
        --uname)        need_value "$@"; UNAME=$2; shift 2 ;;
        --dry-run)      DRY_RUN=1; shift ;;
        --force)        FORCE=1; shift ;;
        --check-deps)   CHECK_DEPS=1; shift ;;
        -h|--help)      usage; exit 0 ;;
        *) die "unknown argument (see --help)" ;;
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
    [[ -s $f ]] || die "input is empty: $f (an empty section would still pass a presence check)"
done
if [[ -L $OUTPUT && $DRY_RUN -eq 0 ]]; then
    die "output is a symlink: $OUTPUT (refusing to write through it)"
fi
# Never silently clobber a previously signed UKI: it may be the only
# artifact matching an enrolled cert / published hash.
if [[ -e $OUTPUT && $FORCE -eq 0 && $DRY_RUN -eq 0 ]]; then
    die "output already exists: $OUTPUT (use --force to overwrite)"
fi
OUTPUT_DIR=$(dirname -- "$OUTPUT")
[[ -d $OUTPUT_DIR ]] || die "output directory does not exist: $OUTPUT_DIR"
if [[ -n $SIGN_KEY ]]; then
    [[ -f $SIGN_KEY ]] || die "signing key not found: $SIGN_KEY"
    [[ -f $SIGN_CERT ]] || die "signing cert not found: $SIGN_CERT"
    command -v sbsign >/dev/null 2>&1 || die "sbsign not installed; cannot sign (see --check-deps)"
    # A group/world-readable signing key is already compromised for
    # Secure Boot purposes; refuse rather than warn.
    key_perms=$(stat -c '%a' "$SIGN_KEY" 2>/dev/null) \
        || die "cannot stat signing key $SIGN_KEY; refusing to sign blind"
    if (( (8#$key_perms & 8#077) != 0 )); then
        die "signing key $SIGN_KEY has permissions $key_perms; chmod 600 it (and treat prior copies as exposed)"
    fi
    if command -v openssl >/dev/null 2>&1; then
        cert_fp=$(openssl x509 -in "$SIGN_CERT" -fingerprint -sha256 -noout 2>/dev/null) \
            || die "signing cert is not a readable PEM X.509 certificate: $SIGN_CERT"
        echo "Signing cert $cert_fp"
        openssl x509 -in "$SIGN_CERT" -noout -checkend 0 >/dev/null 2>&1 \
            || die "signing certificate is expired"

# -checkend only proves "not expired"; a not-yet-valid cert passes it.
# Parse notBefore too (1 h skew tolerance for offline-machine clocks).
cert_start=$(openssl x509 -in "$SIGN_CERT" -noout -startdate 2>/dev/null | cut -d= -f2-)
cert_start_epoch=$(date -d "$cert_start" +%s 2>/dev/null) \
    || die "cannot parse signing certificate start date"
if (( cert_start_epoch > $(date +%s) + 3600 )); then
    die "signing certificate is not yet valid (starts $cert_start)"
fi
        # Compare public keys (works for RSA and EC; an empty result on
        # either side must fail closed, not skip the match check).
        key_pub=$(openssl pkey -in "$SIGN_KEY" -pubout 2>/dev/null || true)
        cert_pub=$(openssl x509 -in "$SIGN_CERT" -pubkey -noout 2>/dev/null || true)
        [[ -n $key_pub && -n $cert_pub ]] \
            || die "cannot read public key from signing key/cert; refusing to sign"
        [[ $key_pub == "$cert_pub" ]] \
            || die "signing key does not match signing cert; signing would produce an unverifiable UKI"
    else
        # Without openssl the expiry/not-yet-valid/key-match checks above
        # silently vanished and sbsign alone would sign with an expired
        # or mismatched cert. Fail closed instead.
        die "openssl not installed; refusing to sign without cert expiry and key-match checks"
    fi
fi

# The command line ends up inside a signed but world-readable PE on the ESP.
# Refuse anything that looks like a secret.
if grep -Eiq '(passphrase|password|passwd|secret|token|private[_-]?key|cryptkey|keyfile|luks[^ ]*key|marock\.[^ ]*key)=' "$CMDLINE_FILE"; then
    die "cmdline file appears to contain a secret; secrets must never be embedded in a UKI"
fi

# Secure Mode initramfs contract (marock-secure-unlock dies without it,
# so a UKI built without it can never boot Secure): exactly one of each
# marock.* parameter, a real non-zero SYSTEM UUID, single line, and no
# debug/rescue overrides baked into a signed image.
cmdline_text=$(cat -- "$CMDLINE_FILE")
[[ $(grep -c . <<<"$cmdline_text") -eq 1 ]] \
    || die "cmdline file must contain exactly one non-empty line"
for param in marock.mode marock.system_uuid marock.require_verity marock.require_manifest; do
    n=$(grep -oE "(^|[[:space:]])${param//./\\.}=" <<<"$cmdline_text" | wc -l || true)
    [[ ${n//[[:space:]]/} -eq 1 ]] \
        || die "cmdline must contain exactly one $param= parameter (found ${n//[[:space:]]/}); see cmdline.example"
done
grep -qE '(^|[[:space:]])marock\.mode=secure([[:space:]]|$)' <<<"$cmdline_text" \
    || die "cmdline must contain marock.mode=secure"
grep -qE '(^|[[:space:]])marock\.require_verity=1([[:space:]]|$)' <<<"$cmdline_text" \
    || die "cmdline must contain marock.require_verity=1"
grep -qE '(^|[[:space:]])marock\.require_manifest=1([[:space:]]|$)' <<<"$cmdline_text" \
    || die "cmdline must contain marock.require_manifest=1"
system_uuid=$(sed -n 's/.*marock\.system_uuid=\([^[:space:]]*\).*/\1/p' <<<"$cmdline_text")
[[ $system_uuid =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] \
    || die "marock.system_uuid is not a UUID (replace the cmdline.example placeholder with the LUKS2 SYSTEM UUID)"
[[ $system_uuid != "00000000-0000-0000-0000-000000000000" ]] \
    || die "marock.system_uuid is the all-zero placeholder; Secure would fail closed on every boot"
if grep -qE '(^|[[:space:]])(break|rd\.break|rd\.shell|init|single|rescue|emergency)(=|[[:space:]]|$)|systemd\.(unit=(rescue|emergency)|debug_shell)' <<<"$cmdline_text"; then
    die "cmdline contains a debug/rescue override (break/init/single/rescue/emergency); refusing to bake it into a signed UKI"
fi

UNSIGNED_OUTPUT=$OUTPUT
if [[ -n $SIGN_KEY ]]; then
    UNSIGNED_OUTPUT="${OUTPUT}.unsigned"
    if [[ ( -e $UNSIGNED_OUTPUT || -L $UNSIGNED_OUTPUT ) && $DRY_RUN -eq 0 ]]; then
        die "unsigned intermediate already exists: $UNSIGNED_OUTPUT (refusing to overwrite or write through it)"
    fi
    # Rollback: never leave the unsigned intermediate (or a partial
    # signed output) behind on failure.
    trap 'rm -f "$UNSIGNED_OUTPUT"' EXIT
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
    if [[ $DRY_RUN -eq 0 ]]; then
        trap - EXIT
        # Prove our own output verifies before calling it signed.
        if command -v sbverify >/dev/null 2>&1; then
            sbverify --cert "$SIGN_CERT" "$OUTPUT" >/dev/null 2>&1 \
                || die "post-sign verification FAILED for $OUTPUT; do not ship it"
            echo "Post-sign sbverify against signing cert: OK"
        else
            echo "WARNING: sbverify absent; signed output NOT verified" >&2
        fi
    fi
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
