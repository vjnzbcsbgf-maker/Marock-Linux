#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — QEMU/OVMF end-to-end smoke test (menu + first-boot wizard).
#
# Boots the installer .img as an emulated USB stick under OVMF (UEFI),
# headless, with NO network (-nic none), and drives it through the QEMU
# monitor (screendump + sendkey). The original image is never written:
#   menu            -> QEMU -snapshot on a read-only drive
#   wizard          -> sparse COPY resized to 16 GiB (the wizard
#                      refuses without free space), still -snapshot
#   wizard-full     -> sparse writable COPY resized to a 16 GiB stick;
#                      provisioning happens only inside that copy
# and the original's SHA-256 is verified before/after (unless
# --no-hash-original). A JSON report + PPM screenshots land in --out.
#
# Modes:
#   menu         Reach the GRUB menu, stop the 10 s countdown
#                (Down+Up, back to the Marock Normal default), screenshot.
#   wizard       Menu -> "Marock First-Boot Setup" -> wait for the TTY
#                wizard prompt screen. Types nothing.
#   wizard-full  Wizard with a TEST-ONLY passphrase, declines recovery
#                and persistence, types CREATE, waits for provisioning,
#                then verifies host-side on the copy: GPT partlabels
#                MAROCK-BOOT/MAROCK-SYSTEM, LUKS2 magic on both, ESP
#                marker marock-provisioned.txt and the ESP grub.cfg
#                Secure entry pointing at a real BOOT UUID (placeholder
#                gone). --then-secure reboots the copy into Secure Mode
#                and types the passphrase at the GRUB cryptodisk prompt.
#
# Evidence levels (stated in the report, never inflated):
#   serial     GRUB writes its menu to the serial console; exact menu
#              text matched in serial.log (fast enough to stop the
#              10 s countdown even under KVM).
#   ocr        tesseract found the expected text on screen.
#   heuristic  framebuffer shape/colour analysis only (grayscale text
#              screen, not the OVMF logo / not the "display not
#              initialized" placeholder). Screenshot is kept for a human.
#   marker     wizard-full host-side GPT/LUKS/ESP-marker verification.
# --ocr require turns a missing tesseract or missing text into FAIL;
# --ocr auto (default) uses OCR when present; --ocr off skips it.
#
# Discriminating rules (a PASS must be able to fail; each rule kills a
# concrete false PASS found in audit):
#   * A stable text screen alone never proves a transition: the frame
#     must DIFFER from the screen before the triggering keypress (a
#     dropped Enter leaves the GRUB menu stable and text-like).
#   * Menu PASS waits out the full 10 s countdown after Down+Up and
#     requires the frame to change on Down, change again on Up, then
#     stay identical: dropped sendkeys or a still-running countdown
#     cannot pass.
#   * Serial matches count OCCURRENCES, not lines (GRUB redraws its
#     menu on one serial line), the serial log is truncated per boot,
#     and Secure PASS additionally requires that no NEW "Normal Mode"
#     entry appears after the passphrase: a failed unlock returns to
#     the ESP menu, whose redraw also contains "Secure Mode".
#   * wizard-full re-runs the host-side checks AFTER the guest powers
#     off (the in-flight poll can see the ESP marker before the final
#     state is durable) and requires no MAROCK-PERSIST partition
#     (persistence was declined). check-provisioned cross-checks the
#     marker UUIDs and the ESP cryptomount UUID against the actual
#     LUKS2 header UUIDs/labels, GPT CRCs, partition bounds/overlap
#     and minimum sizes; a forged 6-byte LUKS magic, empty marker
#     UUIDs or a commented-out cryptomount line do not pass.
#   * sendkey/type failures are fatal, stale artifacts from a reused
#     --out dir are removed up front, and a PASS whose report cannot
#     be written or whose original-image hash cannot be taken is
#     downgraded to FAIL.
#
# Exit codes: 0 pass, 1 fail, 2 usage/environment error, 3 inconclusive.
#
# Host-side helpers (no QEMU): --analyse-ppm FILE, --check-provisioned IMG.
# --dry-run prints the plan and touches nothing (CI harness friendly:
# needs neither QEMU, OVMF nor an image).
set -u
umask 077

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="menu"
IMAGE=""
OUT_DIR=""
MEMORY_MB=2048
SMP=2
DISK_BUS="usb"
DISK_SIZE_GIB=16
MENU_TIMEOUT=""
WIZARD_TIMEOUT=""
PROVISION_TIMEOUT=""
SECURE_TIMEOUT=""
OCR_MODE="auto"
THEN_SECURE=0
THEN_SECURE_WRONG_PASSWORD=0
WRONG_PASSPHRASE="wrong-passphrase-must-be-rejected-0000"
HASH_ORIGINAL=1
DRY_RUN=0
ANALYSE_PPM=""
CHECK_PROVISIONED=""
# Test-only passphrase for wizard-full. It protects a throwaway copy and
# is printed in the docs; never use it on a real stick. Override with
# MAROCK_QEMU_TEST_PASSPHRASE (never logged, never in the report).
TEST_PASSPHRASE="${MAROCK_QEMU_TEST_PASSPHRASE:-zorro-niebla-cobre-7391-luna}"

usage() {
    cat <<'EOF'
Usage: tests/qemu-smoke.sh [options]

  --mode menu|wizard|wizard-full   default: menu
  --image PATH                      installer .img (default: newest
                                    build/out/*installer*.img)
  --out DIR                         artifacts dir (default:
                                    build/out/qemu-smoke/<timestamp>-<mode>)
  --memory MB                       guest RAM (default 2048)
  --smp N                           guest CPUs (default 2)
  --disk-bus usb|ide                emulated stick bus (default usb)
  --disk-size-gib N                 wizard-full copy size (default 16)
  --menu-timeout S                  wait for GRUB menu
                                    (default 120 KVM / 420 TCG)
  --wizard-timeout S                wait for wizard prompt
                                    (default 180 KVM / 600 TCG)
  --provision-timeout S             wait for provisioning to finish
                                    (default 900 KVM / 2400 TCG)
  --secure-timeout S                --then-secure waits
                                    (default 300 KVM / 900 TCG)
  --then-secure                     wizard-full only: reboot copy into
                                    Secure Mode, type test passphrase
  --then-secure-wrong-password      wizard-full only: wrong passphrase
                                    must be rejected (UUID evidence)
  --ocr auto|require|off            default auto
  --no-hash-original                skip before/after SHA-256 of image
  --analyse-ppm FILE                analyse one screendump, no QEMU
  --check-provisioned IMG           host-side GPT/LUKS/ESP-marker check
  --dry-run                         print plan, touch nothing
  -h, --help                        this help

Env: OVMF_CODE, OVMF_VARS override firmware paths;
     MAROCK_QEMU_TEST_PASSPHRASE overrides the test passphrase.
Exit: 0 pass, 1 fail, 2 usage/environment, 3 inconclusive.
EOF
}

log() { printf '[qemu-smoke] %s\n' "$*"; }
err() { printf '[qemu-smoke] ERROR: %s\n' "$*" >&2; }

while [ $# -gt 0 ]; do
    case "$1" in
        --mode|--image|--out|--memory|--smp|--disk-bus|--disk-size-gib|\
        --menu-timeout|--wizard-timeout|--provision-timeout|\
        --secure-timeout|--ocr|--analyse-ppm|--check-provisioned)
            [ $# -ge 2 ] || { err "option $1 needs a value"; exit 2; } ;;
    esac
    case "$1" in
        --mode) MODE="${2:-}"; shift 2 ;;
        --image) IMAGE="${2:-}"; shift 2 ;;
        --out) OUT_DIR="${2:-}"; shift 2 ;;
        --memory) MEMORY_MB="${2:-}"; shift 2 ;;
        --smp) SMP="${2:-}"; shift 2 ;;
        --disk-bus) DISK_BUS="${2:-}"; shift 2 ;;
        --disk-size-gib) DISK_SIZE_GIB="${2:-}"; shift 2 ;;
        --menu-timeout) MENU_TIMEOUT="${2:-}"; shift 2 ;;
        --wizard-timeout) WIZARD_TIMEOUT="${2:-}"; shift 2 ;;
        --provision-timeout) PROVISION_TIMEOUT="${2:-}"; shift 2 ;;
        --secure-timeout) SECURE_TIMEOUT="${2:-}"; shift 2 ;;
        --then-secure) THEN_SECURE=1; shift ;;
        --then-secure-wrong-password) THEN_SECURE_WRONG_PASSWORD=1; shift ;;
        --ocr) OCR_MODE="${2:-}"; shift 2 ;;
        --no-hash-original) HASH_ORIGINAL=0; shift ;;
        --analyse-ppm) ANALYSE_PPM="${2:-}"; shift 2 ;;
        --check-provisioned) CHECK_PROVISIONED="${2:-}"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) err "unknown option: $1"; usage >&2; exit 2 ;;
    esac
done

case "${MODE}" in menu|wizard|wizard-full) ;; *)
    err "--mode must be menu, wizard or wizard-full"; exit 2 ;; esac
case "${DISK_BUS}" in usb|ide) ;; *)
    err "--disk-bus must be usb or ide"; exit 2 ;; esac
case "${OCR_MODE}" in auto|require|off) ;; *)
    err "--ocr must be auto, require or off"; exit 2 ;; esac
if [ "${THEN_SECURE}" = "1" ] && [ "${MODE}" != "wizard-full" ]; then
    err "--then-secure needs --mode wizard-full"; exit 2
fi
if [ "${THEN_SECURE_WRONG_PASSWORD}" = "1" ] && [ "${MODE}" != "wizard-full" ]; then
    err "--then-secure-wrong-password needs --mode wizard-full"; exit 2
fi
for _n in "${MEMORY_MB}" "${SMP}" "${DISK_SIZE_GIB}" \
          "${MENU_TIMEOUT}" "${WIZARD_TIMEOUT}" "${PROVISION_TIMEOUT}" \
          "${SECURE_TIMEOUT}"; do
    case "${_n}" in '' ) continue ;; *[!0-9]*)
        err "numeric option expected, got: ${_n}"; exit 2 ;; esac
done
[ "${MEMORY_MB}" -ge 512 ] || { err "--memory must be >= 512"; exit 2; }
[ "${SMP}" -ge 1 ] || { err "--smp must be >= 1"; exit 2; }
if [ "${MODE}" != "menu" ] && [ "${DISK_SIZE_GIB}" -lt 16 ]; then
    err "--disk-size-gib must be >= 16 for wizard modes (documented stick size)"
    exit 2
fi
if [ -n "${ANALYSE_PPM}" ] && [ -n "${CHECK_PROVISIONED}" ]; then
    err "--analyse-ppm and --check-provisioned are mutually exclusive"; exit 2
fi
if [ "${DRY_RUN}" = "1" ] && { [ -n "${ANALYSE_PPM}" ] || [ -n "${CHECK_PROVISIONED}" ]; }; then
    err "--dry-run cannot be combined with host-side helpers"; exit 2
fi

# ------------------------------------------------------------ python helper
# Written into the artifacts dir at runtime: QEMU monitor client,
# framebuffer analysis, sendkey typing, GPT/LUKS/FAT32 host-side checks.
# Stdlib only. Subcommands print key=value lines for the shell to parse.
write_helper() {
    cat > "$1" <<'PYEOF'
#!/usr/bin/env python3
import hashlib
import re
import socket
import struct
import sys
import time
import uuid
import zlib


def monitor(sock_path, command, timeout=10.0):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(sock_path)
        buf = b""
        # Read banner/prompt, send, read until the next "(qemu)" prompt.
        for payload in (None, (command + "\n").encode()):
            if payload is not None:
                s.sendall(payload)
            buf = b""
            deadline = time.monotonic() + timeout
            while b"(qemu)" not in buf and time.monotonic() < deadline:
                try:
                    chunk = s.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
        text = buf.decode("utf-8", "replace")
        # A rejected sendkey/screendump must not look like success:
        # callers treat a silent monitor error as a dropped key.
        for marker in ("invalid parameter", "unknown command",
                       "could not open", "Error:"):
            if marker in text:
                raise RuntimeError(
                    "QEMU monitor rejected %r: %s" % (command, text.strip()))
        return text


def analyse_ppm(path):
    data = open(path, "rb").read()
    tokens, idx = [], 0
    while len(tokens) < 4:
        while idx < len(data) and chr(data[idx]) in " \t\r\n":
            idx += 1
        if idx < len(data) and data[idx:idx + 1] == b"#":
            while idx < len(data) and data[idx:idx + 1] != b"\n":
                idx += 1
            continue
        start = idx
        while idx < len(data) and chr(data[idx]) not in " \t\r\n":
            idx += 1
        tokens.append(data[start:idx].decode())
    idx += 1
    if tokens[0] != "P6":
        raise ValueError("not a P6 PPM: %r" % tokens[0])
    width, height, maxval = int(tokens[1]), int(tokens[2]), int(tokens[3])
    if maxval != 255:
        raise ValueError("unsupported PPM maxval %d (want 255)" % maxval)
    if not (1 <= width <= 8192 and 1 <= height <= 8192):
        raise ValueError("implausible PPM geometry %dx%d" % (width, height))
    # Exact raster: a truncated screendump must not classify as a
    # menu/text screen from its surviving prefix.
    if len(data) - idx != width * height * 3:
        raise ValueError("PPM raster is %d bytes, want exactly %d"
                         % (len(data) - idx, width * height * 3))
    pixels = data[idx:idx + width * height * 3]
    counts, nonblack, sampled = {}, 0, 0
    for i in range(0, len(pixels) - 2, 9):  # every 3rd pixel
        rgb = (pixels[i], pixels[i + 1], pixels[i + 2])
        counts[rgb] = counts.get(rgb, 0) + 1
        sampled += 1
        if rgb != (0, 0, 0):
            nonblack += 1
    colours = set(counts)
    nb_frac = nonblack / sampled if sampled else 0.0
    # Background = dominant colour. GRUB gfxterm may render white-on-
    # black or black-on-white depending on resolution/theme, so text
    # density is measured against the background, not against black.
    background = max(counts, key=counts.get) if counts else (0, 0, 0)
    nonbg = sampled - counts.get(background, 0)
    nonbg_frac = nonbg / sampled if sampled else 0.0
    coloured = sum(n for (r, g, b), n in counts.items()
                   if (r, g, b) != background
                   and max(r, g, b) - min(r, g, b) > 24)
    col_frac = coloured / nonbg if nonbg else 0.0
    # QEMU placeholder before the guest initialises the display:
    # 640x480, two colours, one line of text.
    placeholder = (width <= 640 and len(colours) <= 2 and nb_frac < 0.01)
    # GRUB menu: large grayscale text screen with a highlighted bar.
    # The OVMF/TianoCore logo and Plymouth splash are coloured, the
    # BdsDxe text screen is near-empty (<1% non-background). Colour
    # count is not a criterion: at 1280x800 GRUB text mode samples as
    # exactly 2 colours (verified), at 1024x640 gfxterm antialiases.
    menu_like = (width >= 800 and height >= 400
                 and 0.008 <= nonbg_frac <= 0.09
                 and col_frac < 0.05 and len(colours) >= 2)
    # Dense grayscale text (wizard TTY, BOOT menu). Bounded above:
    # a checkerboard / inverted-noise frame is ~50% non-background
    # and is not a text screen (verified wizard frame: ~0.016,
    # provisioning log: ~0.048).
    text_like = (width >= 800 and height >= 400
                 and 0.008 <= nonbg_frac <= 0.12
                 and col_frac < 0.05 and len(colours) >= 2)
    # Sparse prompt screen (GRUB cryptodisk: 3 lines, nonbg ~0.0056
    # verified). BdsDxe text sits at ~0.0026, below this band.
    prompt_like = (width >= 800 and height >= 400
                   and 0.004 <= nonbg_frac <= 0.02
                   and col_frac < 0.05 and len(colours) >= 2)
    return {
        "width": width, "height": height,
        "colours_sampled": len(colours),
        "nonblack_frac": "%.4f" % nb_frac,
        "nonbg_frac": "%.4f" % nonbg_frac,
        "coloured_frac": "%.4f" % col_frac,
        "placeholder": int(placeholder),
        "menu_like": int(menu_like),
        "text_like": int(text_like),
        "prompt_like": int(prompt_like),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


KEYMAP = {c: c for c in "abcdefghijklmnopqrstuvwxyz0123456789"}
KEYMAP.update({"-": "minus", ".": "dot", "_": "shift-minus",
               " ": "spc", "/": "slash", ":": "shift-semicolon",
               ";": "semicolon", "=": "equal", "+": "shift-equal",
               "!": "shift-1", "@": "shift-2", "#": "shift-3",
               "$": "shift-4", "%": "shift-5", "^": "shift-6",
               "&": "shift-7", "*": "shift-8", "(": "shift-9",
               ")": "shift-0"})


def type_text(sock_path, text, delay=0.12):
    for ch in text:
        if ch.isupper():
            key = "shift-" + ch.lower()
        elif ch in KEYMAP:
            key = KEYMAP[ch]
        else:
            raise ValueError("no sendkey mapping for %r" % ch)
        monitor(sock_path, "sendkey " + key)
        time.sleep(delay)


# ------------------------------------------------- host-side image checks
def read_gpt(f, file_size):
    f.seek(512)
    header = f.read(512)
    if header[:8] != b"EFI PART":
        raise ValueError("no GPT header")
    header_size = struct.unpack_from("<I", header, 12)[0]
    if not (92 <= header_size <= 512):
        raise ValueError("implausible GPT header size %d" % header_size)
    stored_crc = struct.unpack_from("<I", header, 16)[0]
    zeroed = header[:16] + b"\x00\x00\x00\x00" + header[20:header_size]
    if zlib.crc32(zeroed) & 0xFFFFFFFF != stored_crc:
        raise ValueError("GPT header CRC mismatch")
    entries_lba = struct.unpack_from("<Q", header, 72)[0]
    count = struct.unpack_from("<I", header, 80)[0]
    entry_size = struct.unpack_from("<I", header, 84)[0]
    entries_crc = struct.unpack_from("<I", header, 88)[0]
    if not (1 <= count <= 1024) or entry_size < 128 or entry_size % 8:
        raise ValueError("implausible GPT entry table geometry")
    f.seek(entries_lba * 512)
    table = f.read(count * entry_size)
    if len(table) != count * entry_size:
        raise ValueError("truncated GPT entry table")
    if zlib.crc32(table) & 0xFFFFFFFF != entries_crc:
        raise ValueError("GPT entry table CRC mismatch")
    parts, spans = {}, []
    for i in range(count):
        entry = table[i * entry_size:(i + 1) * entry_size]
        if entry[:16] == b"\x00" * 16:
            continue
        first, last = struct.unpack_from("<QQ", entry, 32)
        if first > last or (last + 1) * 512 > file_size:
            raise ValueError("GPT partition %d outside the image" % i)
        name = entry[56:56 + 72].decode("utf-16-le", "replace")
        name = name.split("\x00")[0]
        if name in parts:
            raise ValueError("duplicate GPT partlabel %r" % name)
        for other_first, other_last in spans:
            if first <= other_last and other_first <= last:
                raise ValueError("overlapping GPT partitions")
        spans.append((first, last))
        parts[name] = (first * 512, (last - first + 1) * 512)
    return parts


class Fat32:
    """Minimal read-only FAT32 walker (LFN aware) for the ESP."""

    def __init__(self, f, offset, size):
        self.f, self.offset, self.size = f, offset, size
        f.seek(offset)
        boot = f.read(512)
        if len(boot) != 512 or boot[510:512] != b"\x55\xaa":
            raise ValueError("ESP has no valid boot sector signature")
        self.bytes_per_sector = struct.unpack_from("<H", boot, 11)[0]
        self.sectors_per_cluster = boot[13]
        reserved = struct.unpack_from("<H", boot, 14)[0]
        fats = boot[16]
        fat_size = struct.unpack_from("<I", boot, 36)[0]
        self.root_cluster = struct.unpack_from("<I", boot, 44)[0]
        if self.bytes_per_sector not in (512, 1024, 2048, 4096):
            raise ValueError("implausible FAT bytes/sector")
        if (self.sectors_per_cluster == 0
                or self.sectors_per_cluster
                & (self.sectors_per_cluster - 1)):
            raise ValueError("implausible FAT sectors/cluster")
        if reserved == 0 or fats == 0 or fat_size == 0 \
                or self.root_cluster < 2:
            raise ValueError("implausible FAT32 BPB")
        self.fat_offset = offset + reserved * self.bytes_per_sector
        self.data_offset = self.fat_offset + fats * fat_size \
            * self.bytes_per_sector
        self.cluster_size = self.sectors_per_cluster \
            * self.bytes_per_sector
        if self.data_offset + self.cluster_size > offset + size:
            raise ValueError("FAT32 data region outside the ESP partition")

    def cluster_chain(self, cluster):
        chain, seen = [], set()
        while 2 <= cluster < 0x0FFFFFF8 and cluster not in seen:
            seen.add(cluster)
            chain.append(cluster)
            self.f.seek(self.fat_offset + cluster * 4)
            cluster = struct.unpack("<I", self.f.read(4))[0] & 0x0FFFFFFF
        return chain

    def read_cluster(self, cluster):
        start = self.data_offset + (cluster - 2) * self.cluster_size
        if start < self.offset or start + self.cluster_size \
                > self.offset + self.size:
            raise ValueError("FAT cluster %d outside the ESP" % cluster)
        self.f.seek(start)
        data = self.f.read(self.cluster_size)
        if len(data) != self.cluster_size:
            raise ValueError("truncated FAT cluster %d" % cluster)
        return data

    def list_dir(self, cluster):
        entries, lfn_parts = {}, []
        for cl in self.cluster_chain(cluster):
            data = self.read_cluster(cl)
            for off in range(0, len(data), 32):
                entry = data[off:off + 32]
                if entry[0] == 0x00:
                    return entries
                if entry[0] == 0xE5:
                    lfn_parts = []
                    continue
                attr = entry[11]
                if attr == 0x0F:  # LFN entry, stored last-first
                    chars = entry[1:11] + entry[14:26] + entry[28:32]
                    lfn_parts.append(
                        chars.decode("utf-16-le", "replace"))
                    continue
                if lfn_parts:
                    name = "".join(reversed(lfn_parts))
                    name = name.split("\x00")[0].rstrip("\uffff")
                    lfn_parts = []
                else:
                    raw = entry[0:8].decode("ascii", "replace").strip()
                    ext = entry[8:11].decode("ascii", "replace").strip()
                    name = raw + ("." + ext if ext else "")
                first = (struct.unpack_from("<H", entry, 20)[0] << 16
                         | struct.unpack_from("<H", entry, 26)[0])
                size = struct.unpack_from("<I", entry, 28)[0]
                entries[name.lower()] = (first, size, bool(attr & 0x10))
        return entries

    def read_file(self, path):
        cluster, size = self.root_cluster, None
        for depth, component in enumerate(path.strip("/").split("/")):
            entries = self.list_dir(cluster)
            hit = entries.get(component.lower())
            if hit is None:
                return None
            cluster, size, is_dir = hit
            if depth < len(path.strip("/").split("/")) - 1 and not is_dir:
                return None
        out = b""
        for cl in self.cluster_chain(cluster):
            out += self.read_cluster(cl)
            if size is not None and len(out) >= size:
                break
        return out[:size] if size is not None else out


LUKS2_LABELS = {"MAROCK-BOOT": "marock-boot",
                "MAROCK-SYSTEM": "marock-system"}
# Wizard constants are BOOT 512 MiB / SYSTEM 4096 MiB; the floors
# below only reject aliased/tiny stand-ins, not layout tweaks.
LUKS2_MIN_BYTES = {"MAROCK-BOOT": 256 * 1024 * 1024,
                   "MAROCK-SYSTEM": 1024 * 1024 * 1024}


def luks2_header(f, offset):
    """(version, label, uuid) from a LUKS header, or (0, "", "")."""
    f.seek(offset)
    head = f.read(208)
    if len(head) != 208 or head[:6] != b"LUKS\xba\xbe":
        return 0, "", ""
    version = struct.unpack_from(">H", head, 6)[0]
    label = head[24:72].split(b"\x00")[0].decode("ascii", "replace")
    raw_uuid = head[168:208].split(b"\x00")[0].decode("ascii", "replace")
    try:
        parsed = str(uuid.UUID(raw_uuid))
    except (ValueError, AttributeError):
        parsed = ""
    return version, label, parsed


def check_provisioned(path):
    import os
    checks = {}
    file_size = os.path.getsize(path)
    with open(path, "rb") as f:
        try:
            parts = read_gpt(f, file_size)
            checks["gpt_valid"] = 1
        except (ValueError, struct.error, IndexError):
            parts = {}
            checks["gpt_valid"] = 0
        checks["partitions"] = ",".join(sorted(parts))
        checks["marock_persist_present"] = int("MAROCK-PERSIST" in parts)
        header_uuids = {}
        for label in ("MAROCK-BOOT", "MAROCK-SYSTEM"):
            key = label.lower().replace("-", "_")
            checks[key + "_present"] = int(label in parts)
            magic_ok = version_ok = label_ok = size_ok = 0
            if label in parts:
                offset, size = parts[label]
                version, luks_label, luks_uuid = luks2_header(f, offset)
                magic_ok = int(version != 0)
                version_ok = int(version == 2)
                label_ok = int(luks_label == LUKS2_LABELS[label])
                size_ok = int(size >= LUKS2_MIN_BYTES[label])
                header_uuids[label] = luks_uuid
            checks[key + "_luks_magic"] = magic_ok
            checks[key + "_luks2"] = version_ok
            checks[key + "_luks_label"] = label_ok
            checks[key + "_size_ok"] = size_ok
            checks[key + "_uuid"] = header_uuids.get(label, "")
        boot_uuid = header_uuids.get("MAROCK-BOOT", "")
        system_uuid = header_uuids.get("MAROCK-SYSTEM", "")
        checks["luks_uuids_distinct"] = int(
            bool(boot_uuid) and bool(system_uuid)
            and boot_uuid != system_uuid)
        marker = None
        grub_cfgs = []
        # Exact partlabel: a partition merely CONTAINING "ESP" in its
        # name is not the ESP the wizard verified.
        esp = parts.get("MAROCK-ESP")
        checks["esp_found"] = int(esp is not None)
        if esp is not None:
            try:
                fat = Fat32(f, esp[0], esp[1])
                marker = fat.read_file("marock-provisioned.txt")
                for cfg_path in ("EFI/debian/grub/grub.cfg",
                                 "EFI/debian/grub.cfg"):
                    cfg = fat.read_file(cfg_path)
                    if cfg is not None:
                        grub_cfgs.append(cfg)
            except (ValueError, struct.error, IndexError):
                marker, grub_cfgs = None, []
        checks["esp_marker"] = int(marker is not None)
        # Anchored, exact: empty "boot_uuid=" lines, extra prose or
        # UUIDs that do not match the LUKS headers do not pass. The
        # wizard writes exactly these two lines.
        marker_ok = 0
        if marker is not None and boot_uuid and system_uuid:
            want = ("boot_uuid=%s\nsystem_uuid=%s\n"
                    % (boot_uuid, system_uuid)).encode()
            marker_ok = int(marker == want)
        checks["esp_marker_has_uuids"] = marker_ok
        checks["esp_marker_matches_luks"] = marker_ok
        # Every grub.cfg present must carry a live (non-comment)
        # cryptomount of THIS BOOT UUID plus the Secure entry, and
        # none may keep the placeholder: the wizard updates both
        # copies, so a stale one is a real defect, not a spare.
        grub_ok = int(bool(grub_cfgs) and bool(boot_uuid))
        for grub_cfg in grub_cfgs:
            text = grub_cfg.decode("utf-8", "replace")
            live = [ln.strip() for ln in text.splitlines()
                    if ln.strip() and not ln.strip().startswith("#")]
            if b"MAROCK_BOOT_UUID" not in grub_cfg:
                pass
            else:
                grub_ok = 0
            if not any(re.match(
                    r"(if\s+)?cryptomount\s+-u\s+%s(\s|;|$)"
                    % re.escape(boot_uuid), ln) for ln in live):
                grub_ok = 0
            if not any('menuentry "Marock Linux (Secure Mode)"' in ln
                       for ln in live):
                grub_ok = 0
        checks["grub_secure_uuid_set"] = grub_ok
        checks["boot_uuid"] = boot_uuid
        checks["cryptomount_uuid"] = boot_uuid if grub_ok else ""
        checks["prompt_uuid"] = ""
        checks["grub_cfg_count"] = len(grub_cfgs)
    required = ("gpt_valid",
                "marock_boot_present", "marock_boot_luks_magic",
                "marock_boot_luks2", "marock_boot_luks_label",
                "marock_boot_size_ok",
                "marock_system_present", "marock_system_luks_magic",
                "marock_system_luks2", "marock_system_luks_label",
                "marock_system_size_ok",
                "luks_uuids_distinct",
                "esp_found", "esp_marker", "esp_marker_matches_luks",
                "grub_secure_uuid_set")
    checks["provisioned"] = int(all(checks.get(k) for k in required))
    return checks


def emit(mapping):
    for key in sorted(mapping):
        print("%s=%s" % (key, mapping[key]))


def main(argv):
    cmd = argv[1]
    if cmd == "monitor":
        print(monitor(argv[2], argv[3]))
    elif cmd == "shot":
        monitor(argv[2], "screendump " + argv[3])
        time.sleep(0.3)
        emit(analyse_ppm(argv[3]))
    elif cmd == "analyse":
        emit(analyse_ppm(argv[2]))
    elif cmd == "type":
        type_text(argv[2], argv[3])
    elif cmd == "key":
        for key in argv[3:]:
            monitor(argv[2], "sendkey " + key)
            time.sleep(0.35)
    elif cmd == "check-provisioned":
        checks = check_provisioned(argv[2])
        emit(checks)
        return 0 if checks["provisioned"] else 1
    else:
        print("unknown helper command: %s" % cmd, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
PYEOF
    chmod +x "$1"
}

# ------------------------------------------------------- host-side helpers
if [ -n "${ANALYSE_PPM}" ] || [ -n "${CHECK_PROVISIONED}" ]; then
    command -v python3 >/dev/null 2>&1 || { err "python3 not found"; exit 2; }
    _tmp_helper="$(mktemp)"
    trap 'rm -f "${_tmp_helper}"' EXIT
    write_helper "${_tmp_helper}"
    if [ -n "${ANALYSE_PPM}" ]; then
        [ -f "${ANALYSE_PPM}" ] || { err "no such file: ${ANALYSE_PPM}"; exit 2; }
        python3 "${_tmp_helper}" analyse "${ANALYSE_PPM}"
        exit $?
    fi
    [ -f "${CHECK_PROVISIONED}" ] || { err "no such file: ${CHECK_PROVISIONED}"; exit 2; }
    python3 "${_tmp_helper}" check-provisioned "${CHECK_PROVISIONED}"
    exit $?
fi

if [ -z "${IMAGE}" ]; then
    # Newest installer image in build/out (name-sorted is fine: versioned).
    IMAGE="$(ls -t "${REPO_ROOT}"/build/out/*installer*.img 2>/dev/null | head -n 1)"
fi

if [ "${DRY_RUN}" = "1" ]; then
    log "dry-run plan (nothing executed, nothing written):"
    log "  mode=${MODE} then_secure=${THEN_SECURE} ocr=${OCR_MODE}"
    log "  image=${IMAGE:-<none found in build/out>}"
    log "  memory=${MEMORY_MB}MiB smp=${SMP} disk_bus=${DISK_BUS} nic=none"
    if [ "${MODE}" = "wizard-full" ]; then
        log "  disk: sparse COPY resized to ${DISK_SIZE_GIB} GiB (original untouched, hash-verified)"
        log "  flow: menu -> First-Boot Setup -> test passphrase x2 -> n -> n -> CREATE"
        log "        -> wait ESP marker -> Enter -> host-side GPT/LUKS/ESP checks"
        [ "${THEN_SECURE_WRONG_PASSWORD}" = "1" ] && log "        -> reboot copy -> Secure Mode -> wrong passphrase -> rejection text + prompt/boot/cryptomount uuid evidence"
        [ "${THEN_SECURE}" = "1" ] && log "        -> reboot copy -> Secure Mode -> passphrase -> BOOT menu"
    else
        [ "${MODE}" = "menu" ] && log "  disk: original read-only + QEMU -snapshot (original untouched, hash-verified)"
        [ "${MODE}" = "menu" ] && log "  flow: wait GRUB menu -> Down stops countdown -> Up -> screenshot"
        [ "${MODE}" = "wizard" ] && log "  disk: sparse COPY resized to ${DISK_SIZE_GIB} GiB + -snapshot (original untouched, hash-verified)"
        [ "${MODE}" = "wizard" ] && log "  flow: menu -> Down Down Enter (First-Boot Setup) -> wait wizard TTY prompt"
    fi
    log "  artifacts: ${OUT_DIR:-build/out/qemu-smoke/<timestamp>-${MODE}} (report.json + PPM screenshots)"
    exit 0
fi

# ------------------------------------------------------------ environment
command -v qemu-system-x86_64 >/dev/null 2>&1 \
    || { err "qemu-system-x86_64 not in PATH"; exit 2; }
command -v python3 >/dev/null 2>&1 || { err "python3 not in PATH"; exit 2; }
[ -n "${IMAGE}" ] && [ -f "${IMAGE}" ] \
    || { err "installer image not found: ${IMAGE:-<none>} (build it or pass --image)"; exit 2; }
IMAGE="$(cd "$(dirname "${IMAGE}")" && pwd)/$(basename "${IMAGE}")"

OVMF_CODE="${OVMF_CODE:-}"
if [ -z "${OVMF_CODE}" ]; then
    for _c in /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE.fd \
              /usr/share/ovmf/OVMF.fd /usr/share/qemu/OVMF.fd; do
        [ -f "${_c}" ] && { OVMF_CODE="${_c}"; break; }
    done
fi
[ -n "${OVMF_CODE}" ] && [ -f "${OVMF_CODE}" ] \
    || { err "no OVMF firmware found (set OVMF_CODE)"; exit 2; }
OVMF_VARS="${OVMF_VARS:-}"
if [ -n "${OVMF_VARS}" ] && [ ! -f "${OVMF_VARS}" ]; then
    err "OVMF_VARS set but not a file: ${OVMF_VARS}"; exit 2
fi
if [ -z "${OVMF_VARS}" ]; then
    for _c in /usr/share/OVMF/OVMF_VARS_4M.fd /usr/share/OVMF/OVMF_VARS.fd; do
        [ -f "${_c}" ] && { OVMF_VARS="${_c}"; break; }
    done
fi

ACCEL="tcg"
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL="kvm"; fi
if [ "${ACCEL}" = "kvm" ]; then
    MENU_TIMEOUT="${MENU_TIMEOUT:-120}"; WIZARD_TIMEOUT="${WIZARD_TIMEOUT:-180}"
    PROVISION_TIMEOUT="${PROVISION_TIMEOUT:-900}"; SECURE_TIMEOUT="${SECURE_TIMEOUT:-300}"
else
    MENU_TIMEOUT="${MENU_TIMEOUT:-420}"; WIZARD_TIMEOUT="${WIZARD_TIMEOUT:-600}"
    PROVISION_TIMEOUT="${PROVISION_TIMEOUT:-2400}"; SECURE_TIMEOUT="${SECURE_TIMEOUT:-900}"
fi

HAVE_OCR=0
command -v tesseract >/dev/null 2>&1 && HAVE_OCR=1
if [ "${OCR_MODE}" = "require" ] && [ "${HAVE_OCR}" = "0" ]; then
    err "--ocr require but tesseract not in PATH"; exit 2
fi

if [ -z "${OUT_DIR}" ]; then
    OUT_DIR="${REPO_ROOT}/build/out/qemu-smoke/$(date +%Y%m%d-%H%M%S)-${MODE}"
fi
mkdir -p "${OUT_DIR}" || { err "cannot create ${OUT_DIR}"; exit 2; }
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
case "${OUT_DIR}" in *[[:space:],]*)
    err "--out path must not contain whitespace or commas (QEMU monitor/drive syntax): ${OUT_DIR}"
    exit 2 ;;
esac
# A reused --out dir must not lend this run a previous PASS: remove
# the known artifacts (only these names) before anything can read
# them as evidence.
rm -f "${OUT_DIR}/report.json" "${OUT_DIR}/serial.log" \
      "${OUT_DIR}/qemu.log" "${OUT_DIR}/provisioned-check.txt" \
      "${OUT_DIR}/monitor.sock" "${OUT_DIR}/work.img" \
      "${OUT_DIR}/menu.ppm" "${OUT_DIR}/menu-down.ppm" \
      "${OUT_DIR}/menu-final.ppm" "${OUT_DIR}/menu-final2.ppm" \
      "${OUT_DIR}/poll.ppm" "${OUT_DIR}/timeout-menu.ppm" \
      "${OUT_DIR}/setup-selected.ppm" "${OUT_DIR}/wizard.ppm" \
      "${OUT_DIR}/wizard-before-type.ppm" \
      "${OUT_DIR}/wizard-after-type.ppm" \
      "${OUT_DIR}/wizard-summary.ppm" "${OUT_DIR}/provisioning.ppm" \
      "${OUT_DIR}/setup-complete.ppm" "${OUT_DIR}/secure-prompt.ppm" \
      "${OUT_DIR}/secure-selected.ppm" "${OUT_DIR}/secure-menu.ppm" \
      "${OUT_DIR}"/timeout-*.ppm "${OUT_DIR}"/negative-*.ppm \
      "${OUT_DIR}"/ocr-*.txt
HELPER="${OUT_DIR}/qemu-smoke-helper.py"
write_helper "${HELPER}"
MONITOR_SOCK="${OUT_DIR}/monitor.sock"
SERIAL_LOG="${OUT_DIR}/serial.log"
QEMU_LOG="${OUT_DIR}/qemu.log"

STARTED_AT="$(date +%s)"
VERDICT="fail"
EVIDENCE="none"
DETAIL=""
OCR_TEXT_FOUND=""
CHECKS_JSON="{}"
SCREENSHOTS=""
QPID=""
IMAGE_SHA_BEFORE=""
IMAGE_SHA_AFTER=""

add_screenshot() {
    case " ${SCREENSHOTS} " in
        *" $1 "*) ;;
        *) SCREENSHOTS="${SCREENSHOTS} $1" ;;
    esac
}

write_report() {
    local ended duration
    ended="$(date +%s)"; duration=$((ended - STARTED_AT))
    MAROCK_REPORT_OUT="${OUT_DIR}/report.json" \
    MAROCK_REPORT_MODE="${MODE}" MAROCK_REPORT_VERDICT="${VERDICT}" \
    MAROCK_REPORT_EVIDENCE="${EVIDENCE}" MAROCK_REPORT_DETAIL="${DETAIL}" \
    MAROCK_REPORT_IMAGE="${IMAGE}" MAROCK_REPORT_ACCEL="${ACCEL}" \
    MAROCK_REPORT_OVMF="${OVMF_CODE}" MAROCK_REPORT_DURATION="${duration}" \
    MAROCK_REPORT_SHA_BEFORE="${IMAGE_SHA_BEFORE}" \
    MAROCK_REPORT_SHA_AFTER="${IMAGE_SHA_AFTER}" \
    MAROCK_REPORT_OCR_FOUND="${OCR_TEXT_FOUND}" \
    MAROCK_REPORT_CHECKS="${CHECKS_JSON}" \
    MAROCK_REPORT_SHOTS="${SCREENSHOTS}" \
    python3 - <<'PYEOF'
import json, os
env = os.environ
report = {
    "test": "qemu-smoke",
    "mode": env["MAROCK_REPORT_MODE"],
    "verdict": env["MAROCK_REPORT_VERDICT"],
    "evidence_level": env["MAROCK_REPORT_EVIDENCE"],
    "detail": env["MAROCK_REPORT_DETAIL"],
    "image": env["MAROCK_REPORT_IMAGE"],
    "image_sha256_before": env["MAROCK_REPORT_SHA_BEFORE"] or None,
    "image_sha256_after": env["MAROCK_REPORT_SHA_AFTER"] or None,
    "accel": env["MAROCK_REPORT_ACCEL"],
    "ovmf_code": env["MAROCK_REPORT_OVMF"],
    "duration_seconds": int(env["MAROCK_REPORT_DURATION"]),
    "ocr_text_found": env["MAROCK_REPORT_OCR_FOUND"] or None,
    "checks": json.loads(env["MAROCK_REPORT_CHECKS"]),
    "screenshots": env["MAROCK_REPORT_SHOTS"].split(),
    "network": "none (-nic none)",
}
with open(env["MAROCK_REPORT_OUT"], "w") as fh:
    json.dump(report, fh, indent=2)
    fh.write("\n")
PYEOF
    local rc=$?
    [ "${rc}" = "0" ] && log "report: ${OUT_DIR}/report.json"
    return "${rc}"
}

finish() { # finish EXIT_CODE VERDICT EVIDENCE DETAIL
    local code="$1"
    VERDICT="$2"; EVIDENCE="$3"; DETAIL="$4"
    stop_qemu
    if [ "${HASH_ORIGINAL}" = "1" ]; then
        IMAGE_SHA_AFTER="$(sha256sum "${IMAGE}" 2>/dev/null | awk '{print $1}')"
        if [ -z "${IMAGE_SHA_BEFORE}" ] || [ -z "${IMAGE_SHA_AFTER}" ]; then
            VERDICT="fail"; code=1
            DETAIL="${DETAIL} | original-image hash unavailable; PASS not claimable"
            log "FAIL: could not hash original image"
        elif [ "${IMAGE_SHA_BEFORE}" != "${IMAGE_SHA_AFTER}" ]; then
            VERDICT="fail"; code=1
            DETAIL="${DETAIL} | ORIGINAL IMAGE CHANGED (hash mismatch)"
            log "FAIL: original image hash changed!"
        fi
    fi
    if ! write_report; then
        err "could not write ${OUT_DIR}/report.json"
        [ "${code}" = "0" ] && code=1
    fi
    log "${VERDICT} (${EVIDENCE}): ${DETAIL}"
    exit "${code}"
}

# ------------------------------------------------------------------- QEMU
qemu_alive() { [ -n "${QPID}" ] && kill -0 "${QPID}" 2>/dev/null; }

start_qemu() { # start_qemu DISK_IMAGE SNAPSHOT(0|1)
    local disk="$1" snapshot="$2"
    rm -f "${MONITOR_SOCK}" "${SERIAL_LOG}"
    if [ -n "${OVMF_VARS}" ]; then
        cp "${OVMF_VARS}" "${OUT_DIR}/OVMF_VARS.fd" \
            || { err "could not copy OVMF_VARS template"; return 1; }
    fi
    local -a cmd=(qemu-system-x86_64
        -machine "q35,accel=${ACCEL}"
        -cpu "$([ "${ACCEL}" = "kvm" ] && echo host || echo qemu64)"
        -m "${MEMORY_MB}" -smp "${SMP}"
        -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}")
    if [ -f "${OUT_DIR}/OVMF_VARS.fd" ]; then
        cmd+=(-drive "if=pflash,format=raw,file=${OUT_DIR}/OVMF_VARS.fd")
    fi
    if [ "${snapshot}" = "1" ]; then
        cmd+=(-snapshot)
        cmd+=(-drive "file=${disk},format=raw,if=none,id=stick,readonly=on")
    else
        cmd+=(-drive "file=${disk},format=raw,if=none,id=stick")
    fi
    if [ "${DISK_BUS}" = "usb" ]; then
        cmd+=(-device "qemu-xhci,id=xhci"
              -device "usb-storage,drive=stick,bootindex=1")
    else
        cmd+=(-device "ide-hd,drive=stick,bootindex=1")
    fi
    cmd+=(-display none -vga std
          -serial "file:${SERIAL_LOG}"
          -monitor "unix:${MONITOR_SOCK},server,nowait"
          -nic none -no-reboot)
    log "starting QEMU (${ACCEL}, ${MEMORY_MB} MiB, bus=${DISK_BUS}, snapshot=${snapshot})"
    "${cmd[@]}" >"${QEMU_LOG}" 2>&1 &
    QPID=$!
    local i=0
    while [ ! -S "${MONITOR_SOCK}" ] && [ "${i}" -lt 300 ]; do
        qemu_alive || break
        sleep 0.2; i=$((i + 1))
    done
    qemu_alive || { err "QEMU exited at startup; see ${QEMU_LOG}"; return 1; }
    [ -S "${MONITOR_SOCK}" ] || { err "monitor socket never appeared"; return 1; }
}

stop_qemu() {
    qemu_alive || { QPID=""; return 0; }
    python3 "${HELPER}" monitor "${MONITOR_SOCK}" "quit" >/dev/null 2>&1 || true
    local i=0
    while qemu_alive && [ "${i}" -lt 50 ]; do sleep 0.2; i=$((i + 1)); done
    if qemu_alive; then kill "${QPID}" 2>/dev/null || true; fi
    wait "${QPID}" 2>/dev/null || true
    QPID=""
}
trap 'stop_qemu' EXIT
trap 'stop_qemu; exit 130' INT
trap 'stop_qemu; exit 143' TERM

# probe NAME -> sets P_MENU_LIKE P_TEXT_LIKE P_PLACEHOLDER P_SHA P_NONBG
probe() {
    local name="$1" out
    out="$(python3 "${HELPER}" shot "${MONITOR_SOCK}" "${OUT_DIR}/${name}.ppm" 2>/dev/null)" || return 1
    P_MENU_LIKE="$(printf '%s\n' "${out}" | sed -n 's/^menu_like=//p')"
    P_TEXT_LIKE="$(printf '%s\n' "${out}" | sed -n 's/^text_like=//p')"
    P_PROMPT_LIKE="$(printf '%s\n' "${out}" | sed -n 's/^prompt_like=//p')"
    P_PLACEHOLDER="$(printf '%s\n' "${out}" | sed -n 's/^placeholder=//p')"
    P_SHA="$(printf '%s\n' "${out}" | sed -n 's/^sha256=//p')"
    P_NONBG="$(printf '%s\n' "${out}" | sed -n 's/^nonbg_frac=//p')"
    [ -n "${P_SHA}" ]
}

send_keys() {
    python3 "${HELPER}" key "${MONITOR_SOCK}" "$@" >/dev/null 2>&1 \
        || finish 1 fail "${EVIDENCE}" "sendkey failed ($*); keypress not delivered"
}
type_text() {
    python3 "${HELPER}" type "${MONITOR_SOCK}" "$1" >/dev/null 2>&1 \
        || finish 1 fail "${EVIDENCE}" "typing failed (text not logged); keypresses not delivered"
}

# ocr_check PPM REGEX LABEL -> 0 found, 1 not found / unavailable
ocr_check() {
    [ "${OCR_MODE}" = "off" ] && return 1
    [ "${HAVE_OCR}" = "1" ] || return 1
    local text
    text="$(tesseract "$1" stdout --psm 6 2>/dev/null)" || return 1
    printf '%s\n' "${text}" > "${OUT_DIR}/ocr-$(basename "$1" .ppm).txt"
    if printf '%s' "${text}" | grep -Eiq "$2"; then
        OCR_TEXT_FOUND="${OCR_TEXT_FOUND} $3"
        return 0
    fi
    return 1
}

# serial_has REGEX -> GRUB writes its menu to the serial console too
# (verified 2026-12-17: full menu + countdown in serial.log), which is
# exact-text evidence and faster to poll than screendumps. The 10 s
# countdown makes speed matter: check serial first, every loop.
serial_has() {
    [ -f "${SERIAL_LOG}" ] && grep -Eq "$1" "${SERIAL_LOG}" 2>/dev/null
}

# wait_menu TIMEOUT -> 0 menu seen (saved as menu.ppm); sets
# MENU_SERIAL=1 when detection was via serial text.
wait_menu() {
    local deadline=$(( $(date +%s) + $1 )) last_log=0
    MENU_SERIAL=0
    while [ "$(date +%s)" -lt "${deadline}" ]; do
        qemu_alive || { err "QEMU exited while waiting for menu"; return 1; }
        if serial_has 'Marock Linux \(Normal Mode\)'; then
            MENU_SERIAL=1
            # No screendump here: the caller must stop the 10 s
            # countdown before any screenshot/OCR work.
            log "GRUB menu detected via serial text"
            return 0
        fi
        if probe poll && [ "${P_MENU_LIKE}" = "1" ]; then
            cp "${OUT_DIR}/poll.ppm" "${OUT_DIR}/menu.ppm"
            add_screenshot "menu.ppm"
            log "GRUB-menu-like screen detected (nonbg=${P_NONBG})"
            return 0
        fi
        if [ $(( $(date +%s) - last_log )) -ge 30 ]; then
            last_log="$(date +%s)"
            log "waiting for GRUB menu... (placeholder=${P_PLACEHOLDER:-?} nonbg=${P_NONBG:-?})"
        fi
        sleep 1
    done
    probe timeout-menu && add_screenshot "timeout-menu.ppm"
    return 1
}

serial_count() { # serial_count REGEX -> OCCURRENCE count (0 if none)
    # Occurrences, not lines: GRUB redraws its whole menu on a
    # single serial line, so a line count can stay flat across a
    # redraw and both miss a real menu and fake a baseline.
    local n=0
    if [ -f "${SERIAL_LOG}" ]; then
        n="$(grep -Eo "$1" "${SERIAL_LOG}" 2>/dev/null | wc -l)"
        n="$(printf '%s' "${n}" | tr -d ' ')"
    fi
    printf '%s' "${n:-0}"
}

# wait_text_stable TIMEOUT LABEL [SERIAL_REGEX] [BASELINE] [KIND]
#                  [EXCLUDE_SHA] [NEG_REGEX] [NEG_BASELINE]
# EXCLUDE_SHA is the frame hash BEFORE the triggering keypress: a
# stable frame identical to it means the key was dropped and the
# previous screen is still up, so it never counts as arrival.
# NEG_REGEX appearing past NEG_BASELINE returns 2 (a known wrong
# screen, e.g. ESP menu redraw after a failed Secure unlock).
# KIND=text|prompt|menu selects the framebuffer shape accepted:
# prompt screens must not satisfy a menu wait (verified false
# positive: the cryptodisk prompt is stable while PBKDF2 runs, so a
# generic text wait "reached" the BOOT menu before unlock finished).
# Grayscale text screen, same frame hash for 3 consecutive polls (a prompt
# waiting for input, not scroll), or a NEW serial line matching
# SERIAL_REGEX. BASELINE is the serial match count captured BEFORE
# the triggering keypress: capturing it here races with fast prompts
# (verified: cryptodisk prompt text was already in serial.log when
# the wait started, so the count never increased). Sets WAIT_SERIAL=1
# on serial detection.
wait_text_stable() {
    local deadline=$(( $(date +%s) + $1 )) label="$2" regex="${3:-}" kind="${5:-text}"
    local prev_sha="" stable=0 last_log=0 serial_before="${4:-}"
    local exclude_sha="${6:-}" neg_regex="${7:-}" neg_before="${8:-0}"
    WAIT_SERIAL=0
    if [ -n "${regex}" ] && [ -z "${serial_before}" ]; then
        serial_before="$(serial_count "${regex}")"
    fi
    serial_before="${serial_before:-0}"
    while [ "$(date +%s)" -lt "${deadline}" ]; do
        qemu_alive || { err "QEMU exited while waiting for ${label}"; return 1; }
        if [ -n "${neg_regex}" ] \
                && [ "$(serial_count "${neg_regex}")" -gt "${neg_before}" ]; then
            err "${label}: negative serial evidence appeared (${neg_regex})"
            probe "negative-${label}" && add_screenshot "negative-${label}.ppm"
            return 2
        fi
        if [ -n "${regex}" ] \
                && [ "$(serial_count "${regex}")" -gt "${serial_before}" ]; then
            WAIT_SERIAL=1
            probe "${label}" && add_screenshot "${label}.ppm"
            log "${label}: detected via serial text"
            return 0
        fi
        local frame_ok=0
        if probe poll; then
            case "${kind}" in
                prompt) [ "${P_PROMPT_LIKE}" = "1" ] || [ "${P_TEXT_LIKE}" = "1" ] && frame_ok=1 ;;
                menu) [ "${P_MENU_LIKE}" = "1" ] && frame_ok=1 ;;
                *) [ "${P_TEXT_LIKE}" = "1" ] && frame_ok=1 ;;
            esac
        fi
        if [ "${frame_ok}" = "1" ] && [ -n "${exclude_sha}" ] \
                && [ "${P_SHA}" = "${exclude_sha}" ]; then
            frame_ok=0
        fi
        if [ "${frame_ok}" = "1" ]; then
            if [ "${P_SHA}" = "${prev_sha}" ]; then
                stable=$((stable + 1))
            else
                stable=1; prev_sha="${P_SHA}"
            fi
            if [ "${stable}" -ge 3 ]; then
                cp "${OUT_DIR}/poll.ppm" "${OUT_DIR}/${label}.ppm"
                add_screenshot "${label}.ppm"
                log "${label}: stable text screen (nonbg=${P_NONBG})"
                return 0
            fi
        else
            stable=0; prev_sha=""
        fi
        if [ $(( $(date +%s) - last_log )) -ge 30 ]; then
            last_log="$(date +%s)"
            log "waiting for ${label}... (nonbg=${P_NONBG:-?})"
        fi
        sleep 2
    done
    probe "timeout-${label}" && add_screenshot "timeout-${label}.ppm"
    return 1
}

# -------------------------------------------------------------------- run
log "mode=${MODE} image=${IMAGE}"
log "artifacts: ${OUT_DIR}"
[ "${ACCEL}" = "tcg" ] && log "no /dev/kvm: TCG emulation, expect minutes"
ORIGINAL_NOTE="original untouched (snapshot/copy, hash-verified)"
if [ "${HASH_ORIGINAL}" = "1" ]; then
    IMAGE_SHA_BEFORE="$(sha256sum "${IMAGE}" 2>/dev/null | awk '{print $1}')"
    [ -n "${IMAGE_SHA_BEFORE}" ] \
        || { err "could not hash original image: ${IMAGE}"; exit 2; }
    log "original sha256: ${IMAGE_SHA_BEFORE}"
else
    ORIGINAL_NOTE="original on snapshot/copy (hash check disabled by --no-hash-original)"
fi

WORK_IMG="${IMAGE}"
SNAPSHOT=1
if [ "${MODE}" != "menu" ]; then
    # The wizard refuses to run without free space for BOOT+SYSTEM
    # (verified: on the raw 2.96 GiB image it dies with "not enough
    # free space"), so wizard modes boot a sparse copy resized to a
    # real stick size. wizard keeps -snapshot/read-only on the copy;
    # wizard-full writes only inside the copy.
    WORK_IMG="${OUT_DIR}/work.img"
    log "copying image to ${WORK_IMG} (sparse) and resizing to ${DISK_SIZE_GIB} GiB"
    cp --sparse=always "${IMAGE}" "${WORK_IMG}" \
        || finish 2 fail none "could not copy image to work copy"
    truncate -s "${DISK_SIZE_GIB}G" "${WORK_IMG}" \
        || finish 2 fail none "could not resize work copy"
    [ "${MODE}" = "wizard-full" ] && SNAPSHOT=0
fi

start_qemu "${WORK_IMG}" "${SNAPSHOT}" \
    || finish 2 fail none "QEMU failed to start (see qemu.log)"

if ! wait_menu "${MENU_TIMEOUT}"; then
    finish 1 fail heuristic "GRUB menu not detected within ${MENU_TIMEOUT}s; see timeout-menu.ppm + serial.log"
fi
# Stop the 10 s countdown FIRST (Down selects Secure Mode), before any
# OCR or screenshot work that could let Normal Mode auto-boot.
MENU_SHA_BEFORE=""
[ -f "${OUT_DIR}/menu.ppm" ] && MENU_SHA_BEFORE="$(sha256sum "${OUT_DIR}/menu.ppm" | awk '{print $1}')"
send_keys down
sleep 1
MENU_DOWN_SHA=""
if probe menu-down && [ "${P_MENU_LIKE}" = "1" ]; then
    add_screenshot "menu-down.ppm"
    MENU_DOWN_SHA="${P_SHA}"
    [ -f "${OUT_DIR}/menu.ppm" ] || cp "${OUT_DIR}/menu-down.ppm" "${OUT_DIR}/menu.ppm"
    add_screenshot "menu.ppm"
fi
if [ -z "${MENU_DOWN_SHA}" ]; then
    finish 1 fail heuristic "no menu-like frame 1s after Down (countdown may have auto-booted Normal, or screen lost)"
fi
MENU_EVIDENCE="heuristic"
[ "${MENU_SERIAL}" = "1" ] && MENU_EVIDENCE="serial"
if ocr_check "${OUT_DIR}/menu.ppm" 'Marock Linux|First-Boot Setup' "menu"; then
    MENU_EVIDENCE="ocr"
elif [ "${OCR_MODE}" = "require" ]; then
    finish 1 fail ocr "menu-like screen but OCR found no Marock menu text"
fi

if [ "${MODE}" = "menu" ]; then
    # Discriminating navigation proof: Down must have changed the
    # frame (highlight moved / countdown text gone), Up must change
    # it again, and the result must survive past the 10 s countdown
    # unchanged. A static text screen, dropped sendkeys or a live
    # countdown (Normal auto-boot) cannot satisfy all three.
    if [ -z "${MENU_DOWN_SHA}" ]; then
        finish 1 fail "${MENU_EVIDENCE}" "no menu-like frame after Down; navigation unproven"
    fi
    if [ -n "${MENU_SHA_BEFORE}" ] && [ "${MENU_DOWN_SHA}" = "${MENU_SHA_BEFORE}" ]; then
        finish 1 fail "${MENU_EVIDENCE}" "frame identical after Down; keypress had no effect"
    fi
    send_keys up; sleep 1
    if ! probe menu-final || [ "${P_MENU_LIKE}" != "1" ] || ! qemu_alive; then
        finish 1 fail "${MENU_EVIDENCE}" "menu screen lost after Down+Up navigation"
    fi
    add_screenshot "menu-final.ppm"
    MENU_FINAL_SHA="${P_SHA}"
    if [ "${MENU_FINAL_SHA}" = "${MENU_DOWN_SHA}" ]; then
        finish 1 fail "${MENU_EVIDENCE}" "frame identical after Up; highlight did not move back"
    fi
    log "waiting out the 10 s countdown to prove it stopped..."
    sleep 11
    if probe menu-final2 && [ "${P_MENU_LIKE}" = "1" ] && qemu_alive \
            && [ "${P_SHA}" = "${MENU_FINAL_SHA}" ]; then
        add_screenshot "menu-final2.ppm"
        finish 0 pass "${MENU_EVIDENCE}" \
            "GRUB menu reached, Down/Up moved the highlight, frame stable past the 10 s countdown (stopped, back on default); ${ORIGINAL_NOTE}"
    fi
    finish 1 fail "${MENU_EVIDENCE}" "menu did not stay stable past the countdown window (auto-boot or lost screen)"
fi

# wizard / wizard-full: already on Secure (countdown stop), one more
# Down reaches First-Boot Setup.
send_keys down
sleep 1
SETUP_SELECTED_SHA=""
if probe setup-selected && [ "${P_MENU_LIKE}" = "1" ]; then
    add_screenshot "setup-selected.ppm"
    SETUP_SELECTED_SHA="${P_SHA}"
else
    finish 1 fail "${MENU_EVIDENCE}" "no menu-like frame after second Down; setup selection unproven"
fi
if [ -n "${MENU_DOWN_SHA}" ] && [ "${SETUP_SELECTED_SHA}" = "${MENU_DOWN_SHA}" ]; then
    finish 1 fail "${MENU_EVIDENCE}" "frame identical after second Down; First-Boot Setup not selected"
fi
WIZARD_SERIAL_BASELINE="$(serial_count 'Contrasena de arranque|MAROCK LINUX')"
send_keys ret
log "First-Boot Setup selected; waiting for wizard TTY (up to ${WIZARD_TIMEOUT}s)"

if ! wait_text_stable "${WIZARD_TIMEOUT}" "wizard" 'Contrasena de arranque|MAROCK LINUX' "${WIZARD_SERIAL_BASELINE}" text "${SETUP_SELECTED_SHA}"; then
    finish 1 fail heuristic "wizard TTY screen not detected within ${WIZARD_TIMEOUT}s"
fi
WIZARD_EVIDENCE="heuristic"
[ "${WAIT_SERIAL}" = "1" ] && WIZARD_EVIDENCE="serial"
if ocr_check "${OUT_DIR}/wizard.ppm" 'MAROCK LINUX|Contrasena de arranque|Instalacion inicial' "wizard"; then
    WIZARD_EVIDENCE="ocr"
elif [ "${OCR_MODE}" = "require" ]; then
    finish 1 fail ocr "text screen reached but OCR found no wizard text"
fi

if [ "${MODE}" = "wizard" ]; then
    finish 0 pass "${WIZARD_EVIDENCE}" \
        "menu -> First-Boot Setup -> wizard TTY prompt screen reached (frame changed from menu); nothing typed, ${ORIGINAL_NOTE}"
fi

# ------------------------------------------------------------ wizard-full
log "typing test passphrase and answers (recovery=n, persistence=n, CREATE)"
# Verify the first passphrase actually landed (screen must change):
# under TCG load sendkey bursts can be dropped, and typing the rest
# into the first prompt would hang provisioning forever.
probe wizard-before-type >/dev/null 2>&1 || true
WIZARD_SHA_BEFORE="${P_SHA:-}"
type_text "${TEST_PASSPHRASE}"; send_keys ret
landed=0
for _try in 1 2 3 4 5 6; do
    sleep 5
    if probe wizard-after-type >/dev/null 2>&1 \
            && [ -n "${P_SHA:-}" ] \
            && [ "${P_SHA}" != "${WIZARD_SHA_BEFORE}" ]; then
        landed=1; break
    fi
done
if [ "${landed}" != "1" ]; then
    log "first passphrase did not land; retyping once"
    type_text "${TEST_PASSPHRASE}"; send_keys ret; sleep 5
fi
type_text "${TEST_PASSPHRASE}"; send_keys ret; sleep 5
type_text "n"; send_keys ret; sleep 5
type_text "n"; send_keys ret; sleep 5
probe wizard-summary && add_screenshot "wizard-summary.ppm"
type_text "CREATE"; send_keys ret
log "provisioning started; waiting for ESP marker (up to ${PROVISION_TIMEOUT}s)"

deadline=$(( $(date +%s) + PROVISION_TIMEOUT ))
provisioned=0
last_log=0
while [ "$(date +%s)" -lt "${deadline}" ]; do
    if ! qemu_alive; then
        # The wizard may power off right after writing the marker
        # (buffered Enter at SETUP COMPLETE) before our next poll:
        # check the marker before declaring failure.
        if python3 "${HELPER}" check-provisioned "${WORK_IMG}" \
                > "${OUT_DIR}/provisioned-check.txt" 2>/dev/null; then
            provisioned=1
            break
        fi
        probe after-exit >/dev/null 2>&1 || true
        finish 1 fail marker "guest powered off before ESP marker appeared (wizard failure path); see screenshots"
    fi
    if python3 "${HELPER}" check-provisioned "${WORK_IMG}" \
            > "${OUT_DIR}/provisioned-check.txt" 2>/dev/null; then
        provisioned=1
        break
    fi
    if [ $(( $(date +%s) - last_log )) -ge 60 ]; then
        last_log="$(date +%s)"
        probe provisioning && add_screenshot "provisioning.ppm"
        log "provisioning in progress... (nonbg=${P_NONBG:-?})"
    fi
    sleep 15
done
[ "${provisioned}" = "1" ] \
    || finish 3 inconclusive marker "ESP marker not seen within ${PROVISION_TIMEOUT}s; guest left running state in provisioning.ppm"

COMPLETE_SHOT=0
if qemu_alive && probe setup-complete; then
    add_screenshot "setup-complete.ppm"
    COMPLETE_SHOT=1
fi
COMPLETE_EVIDENCE="marker"
if [ "${COMPLETE_SHOT}" = "1" ] \
        && ocr_check "${OUT_DIR}/setup-complete.ppm" 'SETUP COMPLETE' "setup-complete"; then
    COMPLETE_EVIDENCE="marker+ocr"
elif [ "${OCR_MODE}" = "require" ] && [ "${COMPLETE_SHOT}" = "1" ]; then
    finish 1 fail ocr "provisioned marker present but OCR found no SETUP COMPLETE"
fi
if qemu_alive; then
    log "provisioning verified host-side; pressing Enter to power off"
    send_keys ret
else
    log "provisioning verified host-side; guest already powered off"
fi
i=0
while qemu_alive && [ "${i}" -lt 60 ]; do sleep 2; i=$((i + 1)); done
if qemu_alive; then
    finish 3 inconclusive "${COMPLETE_EVIDENCE}" "provisioned, but guest did not power off after Enter"
fi
QPID=""
# The in-flight poll can observe the ESP marker before the final
# on-disk state is durable; only the post-poweroff state counts.
if ! python3 "${HELPER}" check-provisioned "${WORK_IMG}" \
        > "${OUT_DIR}/provisioned-check.txt" 2>/dev/null; then
    finish 1 fail marker "post-poweroff host-side checks FAILED (in-flight marker was not durable); see provisioned-check.txt"
fi
if grep -q '^marock_persist_present=1$' "${OUT_DIR}/provisioned-check.txt"; then
    finish 1 fail marker "MAROCK-PERSIST exists although persistence was declined (answers landed on wrong prompts)"
fi
CHECKS_JSON="$(python3 - "${OUT_DIR}/provisioned-check.txt" <<'PYEOF'
import json, sys
checks = {}
for line in open(sys.argv[1]):
    if "=" in line:
        key, value = line.strip().split("=", 1)
        checks[key] = int(value) if value.isdigit() else value
print(json.dumps(checks))
PYEOF
)"

if [ "${THEN_SECURE}" = "0" ] && [ "${THEN_SECURE_WRONG_PASSWORD}" = "0" ]; then
    finish 0 pass "${COMPLETE_EVIDENCE}" \
        "wizard-full provisioning complete on copy; GPT/LUKS/ESP-marker checks pass; guest powered off cleanly"
fi

if [ "${THEN_SECURE_WRONG_PASSWORD}" = "1" ]; then
    log "rebooting provisioned copy into Secure Mode with wrong passphrase (must reject)"
    start_qemu "${WORK_IMG}" 1 || finish 2 fail "${COMPLETE_EVIDENCE}" "QEMU failed to restart for wrong-password test"
    wait_menu "${MENU_TIMEOUT}" || finish 1 fail heuristic "menu not detected on wrong-password reboot"
    PROMPT_SERIAL_BASELINE="$(serial_count 'Enter passphrase|passphrase for')"
    send_keys down; sleep 1; send_keys ret
    wait_text_stable "${SECURE_TIMEOUT}" "secure-wrong-prompt" 'Enter passphrase|passphrase for' "${PROMPT_SERIAL_BASELINE}" prompt "" || finish 1 fail heuristic "cryptodisk prompt not detected for wrong-password test"
    PROMPT_UUID="$(grep -Eo 'Enter passphrase for [^ ]+ \([0-9a-fA-F-]{36}\)' "${SERIAL_LOG}" 2>/dev/null | tail -1 | sed -E 's/.*\(([0-9a-fA-F-]{36})\).*/\1/')"
    BOOT_UUID="$(printf '%s' "${CHECKS_JSON}" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("boot_uuid",""))')"
    CRYPTOMOUNT_UUID="$(printf '%s' "${CHECKS_JSON}" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("cryptomount_uuid",""))')"
    CHECKS_JSON="$(printf '%s' "${CHECKS_JSON}" | PROMPT_UUID="${PROMPT_UUID}" python3 -c 'import json,os,sys; d=json.load(sys.stdin); d["prompt_uuid"]=os.environ.get("PROMPT_UUID",""); print(json.dumps(d))')"
    if [ -z "${PROMPT_UUID}" ] || [ "${PROMPT_UUID}" != "${BOOT_UUID}" ] || [ "${PROMPT_UUID}" != "${CRYPTOMOUNT_UUID}" ]; then
        finish 1 fail serial "wrong-password UUID mismatch: prompt/boot/cryptomount do not match"
    fi
    FAILURE_BASELINE="$(serial_count 'Encrypted BOOT unlock failed or not provisioned yet.')"
    BOOT_MENU_BASELINE="$(serial_count 'Marock Linux \(Secure Mode\)')"
    type_text "${WRONG_PASSPHRASE}"; send_keys ret
    wait_text_stable "${SECURE_TIMEOUT}" "secure-wrong-rejected" 'Encrypted BOOT unlock failed or not provisioned yet.' "${FAILURE_BASELINE}" text "" 'Marock Linux \(Secure Mode\)' "${BOOT_MENU_BASELINE}"
    WRONG_RC=$?
    if [ "${WRONG_RC}" = "2" ]; then
        finish 1 fail serial "wrong passphrase accepted: BOOT menu reached"
    fi
    [ "${WRONG_RC}" = "0" ] || finish 1 fail heuristic "wrong passphrase rejection text not detected (timeout is not pass)"
    WRONG_EVIDENCE="wrong-password-ocr"
    [ "${WAIT_SERIAL}" = "1" ] && WRONG_EVIDENCE="wrong-password-serial"
    if [ "${THEN_SECURE}" = "0" ]; then
        finish 0 pass "${COMPLETE_EVIDENCE}+${WRONG_EVIDENCE}" "wrong passphrase rejected; prompt/boot/cryptomount UUIDs match"
    fi
    stop_qemu
    COMPLETE_EVIDENCE="${COMPLETE_EVIDENCE}+${WRONG_EVIDENCE}"
fi

# ------------------------------------------------------------- then-secure
log "rebooting provisioned copy into Secure Mode (snapshot, read-only)"
start_qemu "${WORK_IMG}" 1 \
    || finish 2 fail "${COMPLETE_EVIDENCE}" "QEMU failed to restart for Secure Mode"
wait_menu "${MENU_TIMEOUT}" \
    || finish 1 fail heuristic "menu not detected on Secure reboot"
PROMPT_SERIAL_BASELINE="$(serial_count 'Enter passphrase|passphrase for')"
send_keys down; sleep 1
SECURE_SELECTED_SHA=""
if probe secure-selected && [ "${P_MENU_LIKE}" = "1" ]; then
    add_screenshot "secure-selected.ppm"
    SECURE_SELECTED_SHA="${P_SHA}"
else
    finish 1 fail heuristic "no menu-like frame after Down on Secure reboot"
fi
send_keys ret
log "Secure Mode selected; waiting for GRUB cryptodisk prompt"
wait_text_stable "${SECURE_TIMEOUT}" "secure-prompt" 'Enter passphrase|passphrase for' "${PROMPT_SERIAL_BASELINE}" prompt "${SECURE_SELECTED_SHA}" \
    || finish 1 fail heuristic "cryptodisk prompt screen not detected"
PROMPT_SHA=""
[ -f "${OUT_DIR}/secure-prompt.ppm" ] \
    && PROMPT_SHA="$(sha256sum "${OUT_DIR}/secure-prompt.ppm" | awk '{print $1}')"
MENU_SERIAL_BASELINE="$(serial_count 'Marock Linux \(Secure Mode\)')"
# A failed unlock returns to the ESP menu, whose serial redraw also
# contains "Secure Mode" -- but only the ESP menu contains a NEW
# "Normal Mode" entry. That negative is what discriminates unlock
# success from unlock failure.
NORMAL_SERIAL_BASELINE="$(serial_count 'Marock Linux \(Normal Mode\)')"
type_text "${TEST_PASSPHRASE}"; send_keys ret
log "passphrase typed; waiting for encrypted-BOOT menu (PBKDF2 under ${ACCEL} can take minutes)"
wait_text_stable "${SECURE_TIMEOUT}" "secure-menu" 'Marock Linux \(Secure Mode\)' "${MENU_SERIAL_BASELINE}" menu "${PROMPT_SHA}" 'Marock Linux \(Normal Mode\)' "${NORMAL_SERIAL_BASELINE}"
SECURE_WAIT_RC=$?
if [ "${SECURE_WAIT_RC}" = "2" ]; then
    finish 1 fail serial "ESP menu redrawn after passphrase: Secure unlock FAILED (returned to Normal/Secure/Setup menu)"
fi
[ "${SECURE_WAIT_RC}" = "0" ] \
    || finish 1 fail heuristic "BOOT menu screen not detected after passphrase"
if [ "${WAIT_SERIAL}" != "1" ] && serial_has 'Marock Linux \(Normal Mode\)'; then
    # GRUB serial is demonstrably working, yet the BOOT menu never
    # appeared on it: a menu-shaped frame alone (e.g. ESP menu after
    # a failed unlock) must not pass as Secure.
    finish 1 fail heuristic "menu-like frame after passphrase but no BOOT-menu serial evidence while GRUB serial is working"
fi
SECURE_EVIDENCE="heuristic"
[ "${WAIT_SERIAL}" = "1" ] && SECURE_EVIDENCE="serial"
if ocr_check "${OUT_DIR}/secure-menu.ppm" 'Secure Mode|Marock' "secure-menu"; then
    SECURE_EVIDENCE="ocr"
elif [ "${OCR_MODE}" = "require" ]; then
    finish 1 fail ocr "text screen after passphrase but OCR found no Marock BOOT menu text"
fi
finish 0 pass "${COMPLETE_EVIDENCE}+secure-${SECURE_EVIDENCE}" \
    "wizard-full + Secure Mode reboot: cryptodisk passphrase accepted, BOOT menu screen reached"
