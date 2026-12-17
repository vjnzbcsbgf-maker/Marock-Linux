#!/usr/bin/env python3
"""Build a deterministic gzip'd newc cpio archive from a directory tree.

Used only by remaster.sh --append-initramfs-overlay: the Linux kernel
accepts concatenated initramfs archives, so appending this archive to the
upstream initrd places the Marock hook payload at /marock/... in the early
boot environment without unpacking/repacking the upstream initrd.

Determinism: entries sorted by path, uid/gid 0, mtime = SOURCE_DATE_EPOCH,
gzip header mtime fixed, no filename in gzip header.

Honesty note: presence in the initramfs is not execution. Wiring a hook into
live-boot's script sequence is Agent 07 / source-path work; this payload is
inert until then and is labeled experimental wherever it is offered.
"""

import argparse
import gzip
import os
import sys
from pathlib import Path


def newc_entry(name: str, mode: int, data: bytes, mtime: int, ino: int) -> bytes:
    name_b = name.encode() + b"\0"
    fields = [ino, mode, 0, 0, 1, mtime, len(data), 0, 0, 0, 0,
              len(name_b), 0]
    header = b"070701" + b"".join(f"{f:08x}".encode() for f in fields)
    out = header + name_b
    out += b"\0" * (-len(out) % 4)
    out += data
    out += b"\0" * (-len(out) % 4)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("src_dir", type=Path, help="tree to archive (paths kept relative)")
    ap.add_argument("output", type=Path, help="output .cpio.gz")
    ap.add_argument("--prefix", default="marock",
                    help="path prefix inside the archive (default: marock)")
    ap.add_argument("--epoch", type=int,
                    default=int(os.environ.get("SOURCE_DATE_EPOCH", "0")))
    args = ap.parse_args()

    if not args.src_dir.is_dir():
        sys.exit(f"error: {args.src_dir} is not a directory")

    paths = sorted(p for p in args.src_dir.rglob("*"))
    archive = b""
    ino = 1
    # Prefix directory entries first so extraction order is well-defined.
    dirs = [args.prefix] + [
        f"{args.prefix}/{p.relative_to(args.src_dir).as_posix()}"
        for p in paths if p.is_dir()
    ]
    for d in sorted(set(dirs)):
        archive += newc_entry(d, 0o040755, b"", args.epoch, ino)
        ino += 1
    for p in paths:
        if p.is_dir():
            continue
        if p.is_symlink() or not p.is_file():
            sys.exit(f"error: refusing non-regular file in overlay: {p}")
        mode = 0o100755 if os.access(p, os.X_OK) else 0o100644
        name = f"{args.prefix}/{p.relative_to(args.src_dir).as_posix()}"
        archive += newc_entry(name, mode, p.read_bytes(), args.epoch, ino)
        ino += 1
    archive += newc_entry("TRAILER!!!", 0, b"", args.epoch, ino)
    archive += b"\0" * (-len(archive) % 512)

    with args.output.open("wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh,
                           mtime=args.epoch, compresslevel=9) as gz:
            gz.write(archive)
    print(f"wrote {args.output} ({args.output.stat().st_size} bytes, "
          f"{ino - 1} entries, epoch {args.epoch})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
