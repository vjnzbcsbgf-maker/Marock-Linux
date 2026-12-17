#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Build a deterministic gzip'd newc cpio archive from a directory tree.

Used by remaster.sh and make-installer-image.sh: the Linux kernel
accepts concatenated initramfs archives, so appending this archive to
the upstream initrd places the Marock overlay (wizard / secure-unlock /
scripts/init-bottom/0060-marock-apps + /marock-rootfs apps tree +
/marock payload) in the early boot environment without
unpacking/repacking the upstream initrd.

Determinism contract (same tree content => byte-identical archive,
regardless of checkout umask, staging timestamps, filesystem order or
builder uid/gid):
  * entries sorted bytewise by archive path;
  * uid/gid 0, devmajor/devminor 0, nlink 1, sequential inode numbers;
  * mtime = SOURCE_DATE_EPOCH for every entry, symlinks included;
  * canonical modes, git-style: directories 0755, symlinks 0777, files
    0755 if any execute bit is set in the staging tree else 0644.
    Staging modes are NOT preserved verbatim: a checkout under umask
    007 yields 0660/2770 files and under umask 022 yields 0644/0755,
    which previously made the overlay hash builder-dependent
    (verified 2026-12-17: same apps/rootfs content, two hashes).
    Shipped overlay content is public code/config (no secrets), so
    canonical world-readable modes lose nothing; runtime files that
    need restrictive modes are created at runtime, not shipped.
    Setuid/setgid/sticky bits are dropped, never shipped silently.
  * gzip header: no filename, mtime = epoch, OS byte 255 (unknown).
    The deflate stream still depends on the zlib version; that is the
    one remaining cross-toolchain variable (same-host and same-CI-image
    builds are bit-identical).
Symlinks (e.g. systemd *.wants enablement links) are stored as
symlinks, never followed. Special files are refused.
"""

import argparse
import gzip
import os
import stat
import sys
from pathlib import Path


def newc_entry(name: str, mode: int, data: bytes, mtime: int, ino: int) -> bytes:
    name_b = name.encode("utf-8") + b"\0"
    fields = [ino, mode, 0, 0, 1, mtime, len(data), 0, 0, 0, 0,
              len(name_b), 0]
    header = b"070701" + b"".join(f"{f:08x}".encode() for f in fields)
    out = header + name_b
    out += b"\0" * (-len(out) % 4)
    out += data
    out += b"\0" * (-len(out) % 4)
    return out


def canonical_mode(st_mode: int) -> int:
    """Map a staging mode to the canonical shipped mode (see docstring)."""
    if stat.S_ISLNK(st_mode):
        return 0o120777
    if stat.S_ISDIR(st_mode):
        return 0o040755
    if stat.S_ISREG(st_mode):
        return 0o100755 if st_mode & 0o111 else 0o100644
    raise ValueError(f"special file mode {oct(st_mode)}")


def build_archive(src_dir: Path, prefix: str, epoch: int) -> bytes:
    if not 0 <= epoch <= 0xFFFFFFFF:
        sys.exit(f"error: epoch out of newc range: {epoch}")
    prefix = prefix.strip("/")
    if prefix and (".." in prefix.split("/") or "\\" in prefix):
        sys.exit(f"error: unsafe prefix: {prefix!r}")

    def arcname(p: Path) -> str:
        rel = p.relative_to(src_dir).as_posix()
        return f"{prefix}/{rel}" if prefix else rel

    # Bytewise sort: str sort is codepoint order, which for UTF-8 names
    # can differ from the byte order other tools (LC_ALL=C sort) use.
    paths = sorted(src_dir.rglob("*"),
                   key=lambda p: p.relative_to(src_dir).as_posix()
                   .encode("utf-8", "surrogateescape"))
    archive = b""
    ino = 1
    seen = set()
    # Prefix directory entries first so extraction order is well-defined.
    if prefix:
        parts = prefix.split("/")
        for i in range(1, len(parts) + 1):
            name = "/".join(parts[:i])
            archive += newc_entry(name, 0o040755, b"", epoch, ino)
            seen.add(name)
            ino += 1
    for p in paths:
        name = arcname(p)
        if name in seen:
            sys.exit(f"error: duplicate archive path: {name}")
        seen.add(name)
        st = p.lstat()
        try:
            mode = canonical_mode(st.st_mode)
        except ValueError:
            sys.exit(f"error: refusing special file in overlay: {p}")
        if stat.S_ISLNK(st.st_mode):
            data = os.readlink(p).encode("utf-8", "surrogateescape")
        elif stat.S_ISREG(st.st_mode):
            data = p.read_bytes()
        else:
            data = b""
        archive += newc_entry(name, mode, data, epoch, ino)
        ino += 1
    archive += newc_entry("TRAILER!!!", 0, b"", epoch, ino)
    archive += b"\0" * (-len(archive) % 512)
    return archive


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

    archive = build_archive(args.src_dir, args.prefix, args.epoch)
    with args.output.open("wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh,
                           mtime=args.epoch, compresslevel=9) as gz:
            gz.write(archive)
    print(f"wrote {args.output} ({args.output.stat().st_size} bytes, "
          f"epoch {args.epoch})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
