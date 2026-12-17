#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Write a GPT (protective MBR + primary/backup headers) into a disk image.

Used by provision-installed-usb.sh because sfdisk/sgdisk/parted are not
available in every build/first-boot environment. Pure stdlib, no root
needed for image files. Partition layout is passed as JSON on stdin:

  {"disk_guid": "<uuid>", "partitions": [
     {"name": "MAROCK-ESP", "type_guid": "<uuid>", "size_mib": 256,
      "unique_guid": "<uuid>"}, ...]}

Partitions are 1 MiB-aligned, in order, starting at LBA 2048. Prints the
resulting layout as JSON (start_lba, size_lba, byte offset/size per
partition) so the caller can dd partition images into place.
"""

import argparse
import binascii
import json
import struct
import sys
import uuid
from pathlib import Path

SECTOR = 512
ALIGN_LBA = 2048  # 1 MiB
GPT_ENTRIES = 128
ENTRY_SIZE = 128


def guid_bytes(text: str) -> bytes:
    return uuid.UUID(text).bytes_le


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path, help="disk image file (must exist, sized)")
    ap.add_argument("--verify", action="store_true",
                    help="only parse and verify an existing GPT, print layout")
    ap.add_argument("--size-bytes", type=int, default=0,
                    help="device size override (block devices stat as 0)")
    args = ap.parse_args()

    size = args.size_bytes or args.image.stat().st_size
    total_lba = size // SECTOR
    if total_lba < ALIGN_LBA * 2:
        sys.exit("error: image too small for GPT layout")

    if args.verify:
        with args.image.open("rb") as fh:
            fh.seek(SECTOR)
            header = fh.read(92)
        if header[:8] != b"EFI PART":
            sys.exit("error: no GPT header found")
        stored_crc = struct.unpack_from("<I", header, 16)[0]
        zeroed = header[:16] + b"\0\0\0\0" + header[20:]
        if binascii.crc32(zeroed) & 0xFFFFFFFF != stored_crc:
            sys.exit("error: GPT header CRC mismatch")
        print(json.dumps({"gpt_header_crc": "ok", "total_lba": total_lba}))
        return 0

    spec = json.load(sys.stdin)
    partitions = spec["partitions"]
    if not 1 <= len(partitions) <= GPT_ENTRIES:
        sys.exit("error: partition count out of range")

    # Layout
    layout = []
    next_lba = ALIGN_LBA
    for part in partitions:
        size_lba = int(part["size_mib"]) * 1024 * 1024 // SECTOR
        if size_lba <= 0:
            sys.exit(f"error: partition {part['name']} has non-positive size")
        layout.append({**part, "start_lba": next_lba, "size_lba": size_lba,
                       "offset_bytes": next_lba * SECTOR,
                       "size_bytes": size_lba * SECTOR})
        next_lba += size_lba
        # align next partition start to 1 MiB
        next_lba = (next_lba + ALIGN_LBA - 1) // ALIGN_LBA * ALIGN_LBA
    last_usable = total_lba - 34  # backup entries (32) + header (1) + slack
    if layout[-1]["start_lba"] + layout[-1]["size_lba"] - 1 > last_usable:
        sys.exit("error: partitions exceed image size; enlarge the image")

    # Partition entries
    entries = b""
    for part in layout:
        name_utf16 = part["name"].encode("utf-16-le")[:72]
        entry = struct.pack(
            "<16s16sQQQ72s",
            guid_bytes(part["type_guid"]),
            guid_bytes(part["unique_guid"]),
            part["start_lba"],
            part["start_lba"] + part["size_lba"] - 1,
            0,  # attributes
            name_utf16.ljust(72, b"\0"),
        )
        entries += entry
    entries = entries.ljust(GPT_ENTRIES * ENTRY_SIZE, b"\0")
    entries_crc = binascii.crc32(entries) & 0xFFFFFFFF

    def header(current_lba: int, backup_lba: int, entries_lba: int) -> bytes:
        hdr = struct.pack(
            "<8sIIIIQQQQ16sQIII",
            b"EFI PART", 0x00010000, 92, 0, 0,
            current_lba, backup_lba, ALIGN_LBA, last_usable,
            guid_bytes(spec["disk_guid"]),
            entries_lba, GPT_ENTRIES, ENTRY_SIZE, entries_crc,
        )
        crc = binascii.crc32(hdr) & 0xFFFFFFFF
        return struct.pack("<8sIIII", b"EFI PART", 0x00010000, 92, crc, 0) + hdr[24:]

    # Protective MBR
    mbr = bytearray(SECTOR)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\x00\x02\x00", 0xEE,
                               b"\xff\xff\xff", 1, min(total_lba - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xaa"

    with args.image.open("r+b") as fh:
        fh.seek(0)
        fh.write(mbr)
        fh.seek(SECTOR)
        fh.write(header(1, total_lba - 1, 2).ljust(SECTOR, b"\0"))
        fh.seek(2 * SECTOR)
        fh.write(entries)
        # Backup entries + header at end of disk
        fh.seek((total_lba - 33) * SECTOR)
        fh.write(entries)
        fh.seek((total_lba - 1) * SECTOR)
        fh.write(header(total_lba - 1, 1, total_lba - 33).ljust(SECTOR, b"\0"))

    print(json.dumps({"disk_guid": spec["disk_guid"], "total_lba": total_lba,
                      "partitions": layout}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
