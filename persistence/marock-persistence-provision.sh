#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — provision the OPTIONAL, separate LUKS2 persistence partition.
# Dry-run by default. Destructive work requires --apply + typed confirmation.
# The passphrase is prompted (echo off, /dev/tty) BEFORE any write, checked
# against the same floor the wizard/backend enforce (>=14 chars, denylist,
# character classes), and fed to cryptsetup on stdin (--key-file -):
# never argv/env/file. Prompting first means aborting at the passphrase
# leaves the partition untouched; cryptsetup's own prompt came after the
# zero overwrite and enforced no strength floor at all, so this path could
# mint a persistence passphrase the wizard would have refused.
# This tool formats an existing dedicated partition; GPT layout of the whole
# USB belongs to the installer (Agents 03/10). See persistence/README.md.
set -euo pipefail
ulimit -c 0 2>/dev/null || true   # no core dump may carry the passphrase

DEVICE=""
APPLY=0
FORCE_WIPE=0
MAPPER="marock-persist-provision"
MIN_BYTES=$((512 * 1024 * 1024))   # refuse partitions smaller than 512 MiB
# Labels MUST match the wizard and apps/.../marock/persistence.py, or the
# provisioned volume is invisible to the persistence backend (the old
# "MarockData" label matched nothing that looks for this partition).
LUKS_LABEL="marock-persistence"
FS_LABEL="MAROCK-PERSIST"
# The backend's destructive operations require BOTH this GPT PARTLABEL
# and the LUKS label (either alone is spoofable on a foreign disk), so a
# volume formatted on a partition without it is only half-recognised:
# discoverable/unlockable, but erase/format/passphrase-change refuse it.
# Refuse up front, before the wipe, instead of minting that trap.
PARTLABEL="MAROCK-PERSIST"
MIN_PASSPHRASE=14   # same floor as wizard check_strength / backend
OPENED=0
FORMATTED=0
DONE=0
PERSIST_PASS=""

usage() {
    cat <<'EOF'
Usage: marock-persistence-provision.sh --device /dev/sdXN [--apply] [--force-wipe]

  --device PATH   Existing dedicated GPT partition for Marock
                  persistence. Its PARTLABEL must already be
                  MAROCK-PERSIST (the wizard layout's p5): the backend
                  requires PARTLABEL + LUKS label together, so other
                  partitions are refused before anything is written.
  --apply         Actually format (default: dry-run, print plan only).
  --force-wipe    Allow formatting a device that already has a filesystem
                  or LUKS header. Without it, such devices are refused.

--apply first overwrites the WHOLE partition with zeros (verified by
direct readback) before luksFormat: luksFormat does not encrypt
unwritten sectors, so without this, plaintext from a reused stick
would stay readable raw inside the new LUKS container. That takes
minutes on slow USB. It is a logical overwrite only: flash
wear-leveling may retain old cells no host write can reach, so it is
not a physical secure-erase guarantee for a used stick.

The persistence passphrase MUST differ from the boot and recovery
passphrases (this tool never sees those, so distinctness is your
responsibility). It is prompted echo-off on the terminal BEFORE the
overwrite, must be >=14 printable-ASCII characters (20+ recommended),
and is fed to cryptsetup on stdin; never pass it as an argument.
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# existing_type DEV: print blkid TYPE (empty = no signature found).
# Returns 1 on any other blkid failure so callers die instead of
# treating "could not probe" as "blank, safe to format" (the old
# `blkid ... || true` was fail-open). -c /dev/null bypasses the blkid
# cache: probe the disk, not a stale entry. Callers must use it in a
# condition (`existing="$(existing_type "$dev")" || die ...`) so the
# rc=2 (no signature) path is not killed by set -e.
existing_type() {
    local out rc
    out="$(blkid -c /dev/null -o value -s TYPE "$1" 2>/dev/null)"; rc=$?
    case "$rc" in
        0) printf '%s' "$out" ;;
        2) printf '' ;;   # no signature detected
        *) return 1 ;;
    esac
}

# passphrase_acceptable PW: the floor the wizard (check_strength) and
# the apps backend (_check_passphrase, MIN_PASSPHRASE=14) enforce, so
# the standalone path cannot mint a weaker persistence passphrase than
# either. Printable ASCII only, no leading/trailing space: the same
# passphrase may have to be typed on a US-layout TTY during recovery.
# Reason goes to stderr; the passphrase itself never does.
passphrase_acceptable() {
    local pw="$1" bad lower leet classes distinct
    if [[ "${#pw}" -lt "$MIN_PASSPHRASE" || "${#pw}" -gt 1024 ]]; then
        printf 'passphrase must be %d..1024 characters (20+ recommended)\n' \
            "$MIN_PASSPHRASE" >&2; return 1
    fi
    case "$pw" in
        ' '*|*' ')
            printf 'passphrase must not start or end with a space\n' >&2
            return 1 ;;
    esac
    bad="$(printf '%s' "$pw" | LC_ALL=C tr -d '\040-\176' | wc -c)"
    bad="${bad//[[:space:]]/}"
    if [[ "$bad" != "0" ]]; then
        printf 'passphrase must be printable ASCII (no accents/ene): a recovery TTY may have a US layout\n' >&2
        return 1
    fi
    lower="$(printf '%s' "$pw" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' \
        'abcdefghijklmnopqrstuvwxyz')"
    # Leet-normalized copy so p4ssw0rd / m4r0ck do not slip the denylist.
    leet="$(printf '%s' "$lower" | tr '013457@$' 'oieastas')"
    case "$leet" in
        *password*|*contrasena*|*marock*|*tails*|*letmein*|*welcome*|\
        *bienvenido*|*admin*|*secreto*|*secret*|*qwerty*|*asdfgh*|\
        *zxcvbn*|*123456*|*654321*|*abcdef*|*fedcba*|*clave123*|\
        *rio-taza-orbita*)
            printf 'passphrase contains a predictable word/sequence; choose something unrelated to you\n' >&2
            return 1 ;;
    esac
    distinct="$(printf '%s' "$pw" | fold -w1 | sort -u | wc -l)"
    distinct="${distinct//[[:space:]]/}"
    if [[ "$distinct" -le 2 ]]; then
        printf 'passphrase is too repetitive\n' >&2; return 1
    fi
    classes=0
    case "$pw" in *[a-z]*) classes=$((classes + 1)) ;; esac
    case "$pw" in *[A-Z]*) classes=$((classes + 1)) ;; esac
    case "$pw" in *[0-9]*) classes=$((classes + 1)) ;; esac
    case "$pw" in *[!A-Za-z0-9]*) classes=$((classes + 1)) ;; esac
    if [[ "$classes" -lt 3 && "${#pw}" -lt 20 ]]; then
        printf 'passphrase needs 3+ character classes, or 20+ characters\n' >&2
        return 1
    fi
    return 0
}

# prompt_new_passphrase: read twice, echo off, from /dev/tty (never
# stdin: a piped passphrase would sit in shell history / a script).
# Sets PERSIST_PASS. Runs BEFORE the overwrite, so Ctrl-C here leaves
# the partition untouched.
prompt_new_passphrase() {
    local p1 p2
    [[ -r /dev/tty && -w /dev/tty ]] \
        || die "passphrase entry needs an interactive terminal (/dev/tty); nothing written"
    while true; do
        IFS= read -r -s -p "New persistence passphrase (min $MIN_PASSPHRASE chars, distinct from boot/recovery): " p1 </dev/tty \
            || die "passphrase entry aborted; nothing written"
        printf '\n' >/dev/tty
        if ! passphrase_acceptable "$p1"; then p1=""; continue; fi
        IFS= read -r -s -p "Repeat persistence passphrase: " p2 </dev/tty \
            || die "passphrase entry aborted; nothing written"
        printf '\n' >/dev/tty
        if [[ "$p1" == "$p2" ]]; then break; fi
        printf 'passphrases do not match; try again\n' >/dev/tty
        p1=""; p2=""
    done
    PERSIST_PASS="$p1"
    p1=""; p2=""
}

# Refuse if the partition itself OR any descendant (e.g. an open LUKS
# mapper on top of it) is mounted or swap, or if anything holds it
# (dm holder = open mapper/LVM/...). Checking only the partition's own
# MOUNTPOINT misses the mounted-mapper case, which is exactly how an
# unlocked persistence volume presents.
assert_not_mounted_or_held() {
    local dev="$1" raw mounts holder
    # Fail closed: if lsblk cannot inspect the device, "no mountpoints
    # printed" must not read as "not mounted" (the old `|| true`
    # pipeline did exactly that on lsblk failure).
    raw="$(lsblk -rno MOUNTPOINT "$dev" 2>/dev/null)" \
        || die "cannot inspect mount state of $dev; refusing"
    mounts="$(printf '%s\n' "$raw" | grep -v '^$' || true)"
    [[ -z "$mounts" ]] || die "$dev (or a device on top of it) is mounted/swap at: $mounts; unmount and close it first"
    for holder in "/sys/class/block/${dev##*/}/holders/"*; do
        [[ -e "$holder" ]] || continue
        die "$dev is held by ${holder##*/} (open mapper/LVM?); close it first"
    done
}

# Identity tuple captured before confirmation and re-checked after it,
# so a device swapped/re-lettered while the user reads the plan is not
# silently formatted. PARTUUID is empty on MBR layouts; size+parent
# still bind the common swap cases.
device_identity() {
    local dev="$1" type size partuuid pkname partlabel
    # Every probe must succeed and the result must still be a
    # partition of the recorded size/partlabel; a failed probe used
    # to yield empty fields that compared equal to empty fields.
    type="$(lsblk -ndo TYPE "$dev" 2>/dev/null)" || return 1
    size="$(blockdev --getsize64 "$dev" 2>/dev/null)" || return 1
    partuuid="$(lsblk -ndo PARTUUID "$dev" 2>/dev/null)" || return 1
    pkname="$(lsblk -ndo PKNAME "$dev" 2>/dev/null)" || return 1
    partlabel="$(lsblk -ndo PARTLABEL "$dev" 2>/dev/null)" || return 1
    [[ "$type" == "part" && "$size" =~ ^[0-9]+$ \
        && "$partlabel" == "$PARTLABEL" ]] || return 1
    printf '%s|%s|%s|%s|%s' "$type" "$size" "$partuuid" "$pkname" "$partlabel"
}

# wipe_partition DEV SIZE_BYTES: overwrite every byte with zeros, flush,
# then prove first+middle+last MiB read back as zeros via direct I/O.
# The middle sample is what catches a truncated/interior wipe (the
# remanence bug: old plaintext surviving inside the LUKS container).
# Fail-closed: any write/flush/readback/signature surprise aborts
# before luksFormat. Mirrors wipe_partition_signatures in the wizard.
wipe_partition() {
    local dev="$1" size="$2"
    local mib=$((1024 * 1024)) full tail offset nonzero rc
    [[ "$size" =~ ^[0-9]+$ && "$size" -ge $((3 * mib)) ]] \
        || die "wipe: implausible size '$size' for $dev"
    if [[ -b "$dev" ]] && command -v wipefs >/dev/null 2>&1; then
        wipefs -a "$dev" >/dev/null 2>&1 || die "wipe: wipefs failed on $dev"
    fi
    full=$((size / mib)); tail=$((size % mib))
    dd if=/dev/zero of="$dev" bs="$mib" count="$full" \
        conv=fsync,notrunc status=none \
        || die "wipe: zero overwrite failed on $dev"
    if [[ "$tail" -ne 0 ]]; then
        dd if=/dev/zero of="$dev" bs=1 count="$tail" seek=$((full * mib)) \
            conv=fsync,notrunc status=none \
            || die "wipe: zero overwrite of tail failed on $dev"
    fi
    sync
    # A failed flush means zeros may exist only in page cache; do not
    # let a cached readback pass as a wiped stick.
    if [[ -b "$dev" ]]; then
        blockdev --flushbufs "$dev" 2>/dev/null \
            || die "wipe: flush failed on $dev"
    fi
    for offset in 0 $(((size - mib) / 2 / 4096 * 4096)) $((size - mib)); do
        nonzero="$(dd if="$dev" bs=4096 count=256 skip=$((offset / 4096)) \
            iflag=direct status=none | tr -d '\000' | wc -c)" \
            || die "wipe: readback failed on $dev at $offset"
        nonzero="${nonzero//[[:space:]]/}"
        [[ "$nonzero" == "0" ]] \
            || die "wipe: nonzero data survived at offset $offset on $dev; aborting before luksFormat"
    done
    # No filesystem/LUKS signature may remain detectable. (Tool
    # presence is enforced by main before this runs on a real device;
    # the command -v guards only let unit tests source this file.)
    if command -v blkid >/dev/null 2>&1; then
        local sig
        sig="$(existing_type "$dev")" \
            || die "wipe: cannot probe $dev for stale signatures; aborting"
        [[ -z "$sig" ]] || die "wipe: stale signature '$sig' survived on $dev"
    fi
    if command -v cryptsetup >/dev/null 2>&1; then
        rc=0; cryptsetup isLuks "$dev" 2>/dev/null || rc=$?
        # rc 1 = not LUKS (clean). 0 = stale header; else cannot tell.
        [[ "$rc" -eq 1 ]] || die "wipe: isLuks check rc=$rc on $dev; aborting"
    fi
}

# EXIT trap for --apply: drop the passphrase, never leave the plaintext
# mapper open silently, and if we die after luksFormat but before the
# ext4 exists, say how to finish instead of letting the user re-run
# with --force-wipe over a perfectly good new LUKS volume.
on_exit() {
    local rc=$?
    PERSIST_PASS=""
    if [[ "$OPENED" -eq 1 ]]; then
        cryptsetup close "$MAPPER" 2>/dev/null \
            || printf 'warning: could not close /dev/mapper/%s; the plaintext mapper may still be open, close it manually\n' "$MAPPER" >&2
    fi
    if [[ "$rc" -ne 0 && "$FORMATTED" -eq 1 && "$DONE" -ne 1 ]]; then
        printf 'note: %s was already LUKS-formatted (label %s) but provisioning did not finish. Do NOT re-run with --force-wipe. Finish by hand: cryptsetup open %s %s, then mkfs.ext4 -L %s /dev/mapper/%s, then cryptsetup close %s. (A first unlock in Marock also creates the ext4 on a blank volume.) See docs/recovery.md section 5.\n' \
            "$DEVICE" "$LUKS_LABEL" "$DEVICE" "$MAPPER" "$FS_LABEL" "$MAPPER" "$MAPPER" >&2
    fi
}

main() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --device)
                [[ $# -ge 2 ]] || die "--device needs a path"
                [[ -z "$DEVICE" ]] || die "--device given twice"
                DEVICE="$2"; shift 2 ;;
            --apply)      APPLY=1; shift ;;
            --force-wipe) FORCE_WIPE=1; shift ;;
            -h|--help)    usage; exit 0 ;;
            *)            die "unknown argument: $1 (see --help)" ;;
        esac
    done

    [[ -n "$DEVICE" ]] || { usage >&2; die "--device is required"; }
    [[ "$DEVICE" == /dev/* ]] || die "device must be a /dev/ path: $DEVICE"
    # A passphrase must never travel via argv; reject anything that looks like one.
    case "$DEVICE" in *pass*|*key*) die "refusing suspicious device path" ;; esac

    for tool in cryptsetup lsblk blkid blockdev mkfs.ext4 dd; do
        command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
    done

    # Canonicalize (e.g. /dev/disk/by-partuuid/... -> /dev/sdXN) so the
    # plan, the typed confirmation and the format all name the same
    # device, and a re-pointed symlink cannot redirect the write.
    DEVICE="$(readlink -f -- "$DEVICE")"
    [[ "$DEVICE" == /dev/* && -b "$DEVICE" ]] \
        || die "not a block device: $DEVICE"

    # --- Inspect (read-only) ---------------------------------------------
    local type size_bytes existing size_human identity partlabel
    type="$(lsblk -ndo TYPE "$DEVICE" 2>/dev/null)" \
        || die "cannot inspect $DEVICE; refusing"
    [[ "$type" == "part" ]] || die "expected a partition, got TYPE=$type ($DEVICE); refusing whole-disk format"

    partlabel="$(lsblk -ndo PARTLABEL "$DEVICE" 2>/dev/null)" \
        || die "cannot read PARTLABEL of $DEVICE; refusing"
    [[ "$partlabel" == "$PARTLABEL" ]] \
        || die "GPT PARTLABEL of $DEVICE is '${partlabel:-<none>}', must be '$PARTLABEL' (backend erase/format/passphrase-change require PARTLABEL + LUKS label together; formatting here would mint a half-recognised volume). Create/rename the partition first (wizard layout p5), then re-run; nothing written"

    size_bytes="$(blockdev --getsize64 "$DEVICE" 2>/dev/null)" \
        || die "cannot read size of $DEVICE"
    [[ "$size_bytes" =~ ^[0-9]+$ ]] || die "cannot read size of $DEVICE"
    [[ "$size_bytes" -ge "$MIN_BYTES" ]] || die "partition too small: $size_bytes bytes (< 512 MiB)"

    assert_not_mounted_or_held "$DEVICE"

    existing="$(existing_type "$DEVICE")" \
        || die "cannot probe existing signatures on $DEVICE; refusing"
    if [[ -n "$existing" && "$FORCE_WIPE" -ne 1 ]]; then
        die "device already contains '$existing'; refusing without --force-wipe"
    fi
    identity="$(device_identity "$DEVICE")" \
        || die "cannot establish identity of $DEVICE; refusing"
    size_human="$(lsblk -ndo SIZE "$DEVICE" 2>/dev/null)" \
        || die "cannot read size of $DEVICE"

    cat <<EOF
Marock persistence provisioning plan
  device        : $DEVICE ($size_human, partition, PARTLABEL $partlabel)
  existing data : ${existing:-none detected}
  action        : overwrite WHOLE partition with zeros (verified
                  readback; minutes on slow USB; logical overwrite
                  only, flash wear-leveling may retain old cells),
                  then LUKS2 format (Argon2id 512 MiB/t=4/p=4,
                  aes-xts-plain64, 512-bit key, SHA-512, sector
                  4096, LUKS label '$LUKS_LABEL'), then ext4
                  '$FS_LABEL'
  passphrase    : prompted echo-off BEFORE the overwrite, min $MIN_PASSPHRASE
                  chars; MUST differ from boot and recovery passphrases
  mode          : $([[ "$APPLY" -eq 1 ]] && echo APPLY || echo "DRY-RUN (nothing will be written)")
EOF

    if [[ "$APPLY" -ne 1 ]]; then
        echo "Dry-run only. Re-run with --apply (as root) to format $DEVICE."
        exit 0
    fi

    # --- Apply (destructive) ---------------------------------------------
    [[ "$(id -u)" -eq 0 ]] || die "--apply must run as root"
    # A leftover mapper with our name would make `cryptsetup open` fail
    # AFTER the destructive format; refuse before writing anything.
    [[ ! -e "/dev/mapper/$MAPPER" ]] \
        || die "/dev/mapper/$MAPPER already exists; close it first"

    trap on_exit EXIT

    local confirm
    printf 'Type the exact device path to confirm formatting %s: ' "$DEVICE"
    read -r confirm || die "confirmation aborted; nothing written"
    [[ "$confirm" == "$DEVICE" ]] || die "confirmation mismatch; aborted, nothing written"

    # Passphrase BEFORE any write: aborting here (or failing the
    # strength floor) leaves the partition untouched.
    prompt_new_passphrase

    # Re-check identity + mount/holder state immediately before writing
    # (TOCTOU guard): the device confirmed must be the device wiped.
    # The passphrase prompt takes time; check after it, not before.
    local identity_now
    identity_now="$(device_identity "$DEVICE")" \
        || die "cannot re-establish identity of $DEVICE; aborted, nothing written"
    [[ "$identity_now" == "$identity" ]] \
        || die "device identity changed since the plan; aborted, nothing written"
    assert_not_mounted_or_held "$DEVICE"
    existing="$(existing_type "$DEVICE")" \
        || die "cannot re-probe signatures on $DEVICE; aborted, nothing written"
    if [[ -n "$existing" && "$FORCE_WIPE" -ne 1 ]]; then
        die "device gained '$existing' since the plan; aborted, nothing written"
    fi

    echo "Overwriting $DEVICE with zeros (whole partition)..."
    wipe_partition "$DEVICE" "$size_bytes"

    # Explicit Argon2id params: cryptsetup defaults (1 GiB ceiling,
    # calibrated) vary by version/machine and can exceed initramfs RAM.
    # Never --iter-time: a slow CPU must not mint a weak slot.
    # Passphrase on stdin (--key-file -, no trailing newline: the exact
    # bytes the backend keyfile and the GUI prompt will present later).
    printf '%s' "$PERSIST_PASS" | cryptsetup luksFormat --batch-mode \
        --type luks2 --pbkdf argon2id \
        --pbkdf-memory 524288 --pbkdf-parallel 4 --pbkdf-force-iterations 4 \
        --key-size 512 --cipher aes-xts-plain64 --hash sha512 --sector-size 4096 \
        --label "$LUKS_LABEL" --key-file - "$DEVICE"
    FORMATTED=1

    printf '%s' "$PERSIST_PASS" | cryptsetup open --key-file - "$DEVICE" "$MAPPER"
    OPENED=1
    PERSIST_PASS=""
    mkfs.ext4 -L "$FS_LABEL" -m 0 "/dev/mapper/$MAPPER"
    cryptsetup close "$MAPPER"
    OPENED=0
    DONE=1

    cat <<EOF
Done. Persistence partition created on $DEVICE (LUKS2 '$LUKS_LABEL' + ext4 '$FS_LABEL').
Next: back up the LUKS header somewhere safe (it + passphrase = full access):
  cryptsetup luksHeaderBackup $DEVICE --header-backup-file <safe-place>
Marock keeps no recovery key. Forgotten passphrase = unrecoverable data.
EOF
}

# Sourcing (unit tests) defines the functions without running main.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
