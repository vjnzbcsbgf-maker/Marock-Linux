#!/usr/bin/env python3
"""Build a deterministic gzip'd newc cpio archive from a directory tree.

Used by remaster.sh: the Linux kernel accepts concatenated initramfs
archives, so appending this archive to the upstream initrd places the
Marock overlay (scripts/init-bottom/0060-marock-apps + /marock-rootfs
apps tree + /marock payload) in the early boot environment without
unpacking/repacking the upstream initrd. The init-bottom hook copies
/marock-rootfs into the live rootfs at boot (Normal and Secure modes).

Determinism: entries sorted by path, uid/gid 0, mtime = SOURCE_DATE_EPOCH,
gzip header mtime fixed, no filename in gzip header. File/dir modes are
preserved from the staging tree; symlinks (e.g. systemd *.wants
enablement links) are stored as symlinks, never followed.
"""

import argparse
import gzip
import os
import stat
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
                    help="path prefix inside the archive (default: marock; "
                         "empty string archives at the initrd root)")
    ap.add_argument("--epoch", type=int,
                    default=int(os.environ.get("SOURCE_DATE_EPOCH", "0")))
    args = ap.parse_args()

    if not args.src_dir.is_dir():
        sys.exit(f"error: {args.src_dir} is not a directory")

    prefix = args.prefix.strip("/")

    def arcname(p: Path) -> str:
        rel = p.relative_to(args.src_dir).as_posix()
        return f"{prefix}/{rel}" if prefix else rel

    paths = sorted(args.src_dir.rglob("*"),
                   key=lambda p: p.relative_to(args.src_dir).as_posix())
    archive = b""
    ino = 1
    # Prefix directory entries first so extraction order is well-defined.
    if prefix:
        parts = prefix.split("/")
        for i in range(1, len(parts) + 1):
            archive += newc_entry("/".join(parts[:i]), 0o040755, b"",
                                  args.epoch, ino)
            ino += 1
    for p in paths:
        st = p.lstat()
        mode = stat.S_IMODE(st.st_mode)
        if p.is_symlink():
            archive += newc_entry(arcname(p), 0o120000 | mode,
                                  os.readlink(p).encode(), args.epoch, ino)
        elif p.is_dir():
            archive += newc_entry(arcname(p), 0o040000 | mode, b"",
                                  args.epoch, ino)
        elif p.is_file():
            archive += newc_entry(arcname(p), 0o100000 | mode,
                                  p.read_bytes(), args.epoch, ino)
        else:
            sys.exit(f"error: refusing special file in overlay: {p}")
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
