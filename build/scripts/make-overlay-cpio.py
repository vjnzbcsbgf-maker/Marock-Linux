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
    # newc fields are 8 hex digits: a >4 GiB file (or huge ino) would
    # silently widen a field and corrupt every following entry.
    if len(data) > 0xFFFFFFFF or ino > 0xFFFFFFFF:
        sys.exit(f"error: entry too large for newc format: {name}")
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
    # Strict, no strip("/") masking: "/etc", "etc/" and "/" must not
    # silently become "etc"/"etc"/"" (archive at the initrd root).
    # Callers pass "" or a plain relative path like "marock".
    if prefix and (prefix.startswith("/") or prefix.endswith("/")
                   or "\\" in prefix
                   or any(part in ("", ".", "..")
                          for part in prefix.split("/"))):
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


# Entries that must ship executable or boot silently loses Marock.
EXEC_REQUIRED = {
    "scripts/init-top/0050-marock-guard",
    "scripts/init-bottom/0060-marock-apps",
    "scripts/init-premount/0050-marock",
    "usr/bin/marock-wizard",
    "usr/bin/marock-secure-unlock",
    "usr/sbin/cryptsetup",
    "usr/sbin/veritysetup",
    "usr/bin/openssl",
}


def verify_archive(archive: bytes) -> None:
    """Parse the newc stream back and assert boot-critical entries.

    Catches a lost exec bit (snapshot uploads drop modes) before the
    image ships: a 0644 init-bottom hook would fail with permission
    denied at boot and the session would start without Marock apps.
    """
    entries = {}
    off = 0
    while off + 110 <= len(archive):
        header = archive[off:off + 110]
        if header[:6] != b"070701":
            sys.exit(f"error: bad newc magic at offset {off}")
        fields = [int(header[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        mode, filesize, namesize = fields[1], fields[6], fields[11]
        if namesize < 1 or off + 110 + namesize > len(archive):
            sys.exit(f"error: bad newc namesize at offset {off}")
        name_start = off + 110
        name = archive[name_start:name_start + namesize - 1].decode(
            "utf-8", "surrogateescape")
        data_start = name_start + namesize
        data_start += -data_start % 4
        if name == "TRAILER!!!":
            break
        if name in entries:
            sys.exit(f"error: duplicate newc entry: {name}")
        entries[name] = mode
        off = data_start + filesize
        off += -off % 4
    else:
        sys.exit("error: newc archive has no TRAILER!!! entry")
    for required in sorted(EXEC_REQUIRED):
        if required in entries and entries[required] != 0o100755:
            sys.exit(f"error: {required} ships mode "
                     f"{oct(entries[required])}, expected 0o100755")
    # If apps overlay ships at all, it must ship complete: a partial
    # overlay boots a session where every Marock tool fails (CI26/27).
    if any(name.startswith("marock-rootfs/") for name in entries):
        sentinels = {
            "marock-rootfs/etc/marock/.keep": 0o100644,
            "marock-rootfs/etc/apparmor.d/usr.local.sbin.marock-agentd": 0o100644,
            "marock-rootfs/etc/dconf/db/local.d/00-marock": 0o100644,
            "marock-rootfs/usr/lib/systemd/system/marock-agentd.service": 0o100644,
            "marock-rootfs/usr/lib/systemd/system/marock-firewall.service": 0o100644,
            "marock-rootfs/usr/lib/systemd/system/marock-antichupon.service": 0o100644,
            "marock-rootfs/usr/local/sbin/marock-agentd": 0o100755,
            "marock-rootfs/usr/local/lib/marock/identities.py": 0o100644,
            "marock-rootfs/usr/local/bin/marock-identities": 0o100755,
            "marock-rootfs/usr/share/applications/marock-identities.desktop": 0o100644,
            "scripts/init-bottom/0060-marock-apps": 0o100755,
            "scripts/init-bottom/ORDER": None,
        }
        for name, mode in sorted(sentinels.items()):
            if name not in entries:
                sys.exit(f"error: apps overlay missing sentinel {name}")
            if mode is not None and entries[name] != mode:
                sys.exit(f"error: {name} ships mode {oct(entries[name])}, "
                         f"expected {oct(mode)}")
        for name, mode in entries.items():
            if (name.startswith("marock-rootfs/usr/local/bin/marock-")
                    or name.startswith("marock-rootfs/usr/local/sbin/marock-")) \
                    and mode != 0o100755:
                sys.exit(f"error: {name} ships mode {oct(mode)}, expected 0o100755")
    for hook, order in (
            ("scripts/init-top/0050-marock-guard",
             "scripts/init-top/ORDER"),
            ("scripts/init-premount/0050-marock",
             "scripts/init-premount/ORDER"),
            ("scripts/init-bottom/0060-marock-apps",
             "scripts/init-bottom/ORDER")):
        if hook in entries and order not in entries:
            sys.exit(f"error: {hook} without ORDER entry")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("src_dir", type=Path, help="tree to archive (paths kept relative)")
    ap.add_argument("output", type=Path, help="output .cpio.gz")
    ap.add_argument("--prefix", default="",
                    help="path prefix inside the archive (default: empty, "
                         "archives at the initrd root; a forgotten prefix "
                         "must never bury hooks under /marock/)")
    try:
        env_epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    except ValueError:
        sys.exit("error: SOURCE_DATE_EPOCH is not an integer: "
                 f"{os.environ.get('SOURCE_DATE_EPOCH')!r}")
    ap.add_argument("--epoch", type=int, default=env_epoch)
    args = ap.parse_args()

    if not args.src_dir.is_dir():
        sys.exit(f"error: {args.src_dir} is not a directory")
    # Output inside the source tree would archive (and then truncate)
    # a source file: nondeterministic and destructive. Refuse.
    src_resolved = args.src_dir.resolve()
    out_resolved = args.output.resolve()
    if out_resolved == src_resolved or src_resolved in out_resolved.parents:
        sys.exit(f"error: output {args.output} is inside source tree "
                 f"{args.src_dir}; refusing")

    archive = build_archive(args.src_dir, args.prefix, args.epoch)
    verify_archive(archive)
    with args.output.open("wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh,
                           mtime=args.epoch, compresslevel=9) as gz:
            gz.write(archive)
    print(f"wrote {args.output} ({args.output.stat().st_size} bytes, "
          f"epoch {args.epoch})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
