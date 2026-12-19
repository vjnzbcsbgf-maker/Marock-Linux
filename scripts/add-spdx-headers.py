#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Add SPDX license headers to Marock-authored source files.

Idempotent: files that already carry an SPDX-License-Identifier in their
first lines are left untouched (a different license is reported, never
overwritten). Headers go after any shebang line so scripts stay directly
executable, and after an XML declaration for SVG.

Scope is deliberately conservative. Included: Python/shell sources,
extensionless shebang scripts, nftables rules, systemd units, desktop
entries, and configuration formats where ``#`` is a comment (modprobe,
sysctl, torrc, AppArmor, dconf keyfiles, kernel config fragments, YAML,
Makefile, build pins). Excluded: Markdown/docs, JSON (no comments),
test fixtures/samples, generated images, the dconf profile and initramfs
ORDER files (no comment syntax), cmdline/os-release examples, vendored
or upstream material, caches and build output. Those files are covered
by LICENSE / NOTICE / LICENSES/ at the repository level instead.

Usage:
    add-spdx-headers.py [--root DIR] [--check] [--dry-run]

--check exits 1 and lists files missing a header (CI gate).
--dry-run lists what would change without writing.
"""
import argparse
import os
import sys

SPDX_ID = "GPL-3.0-or-later"
COPYRIGHT = "Copyright (C) 2026 the Marock Linux contributors"

EXCLUDE_DIRS = {
    ".git", ".cache", ".github", "__pycache__", ".scratch", ".tmp",
    "samples", "fixtures",
}
EXCLUDE_REL_PREFIXES = (
    os.path.join("build", "out") + os.sep,
    "docs" + os.sep,
)
# No comment syntax, or a format where a leading comment could break a
# strict parser; covered by the repo-level LICENSE/NOTICE instead.
EXCLUDE_NAMES = {"LICENSE", "NOTICE", "ORDER", ".gitignore"}
EXCLUDE_REL = {
    os.path.join("apps", "rootfs", "etc", "dconf", "profile", "user"),
    os.path.join("boot", "uefi", "cmdline.example"),
    os.path.join("boot", "uefi", "osrel.example"),
    os.path.join("boot", "uefi", "esp-layout.txt"),
}
HASH_SUFFIXES = {
    ".py", ".sh", ".nft", ".desktop", ".service", ".timer", ".mount",
    ".conf", ".cfg", ".env", ".yaml", ".yml", ".config", ".example",
}
HASH_NAMES = {"Makefile", "00-marock"}


def comment_style(rel_path, head):
    """Return 'hash', 'xml', or None (not an in-scope source file)."""
    name = os.path.basename(rel_path)
    parts = rel_path.split(os.sep)
    if name in EXCLUDE_NAMES or rel_path in EXCLUDE_REL:
        return None
    if any(part in EXCLUDE_DIRS for part in parts[:-1]):
        return None
    if rel_path.startswith(EXCLUDE_REL_PREFIXES):
        return None
    if name.endswith(".svg"):
        return "xml"
    if name in HASH_NAMES or name.endswith(".cfg.in"):
        return "hash"
    if name.endswith(".marock-example") or "apparmor.d" in parts:
        return "hash"
    _, suffix = os.path.splitext(name)
    if suffix in HASH_SUFFIXES:
        return "hash"
    if head.startswith(b"#!"):
        return "hash"
    return None


def header_lines(style, newline):
    if style == "xml":
        lines = [
            "<!-- SPDX-License-Identifier: %s -->" % SPDX_ID,
            "<!-- %s -->" % COPYRIGHT,
        ]
    else:
        lines = [
            "# SPDX-License-Identifier: %s" % SPDX_ID,
            "# %s" % COPYRIGHT,
        ]
    return "".join(line + newline for line in lines)


def insert_header(text, style):
    newline = "\r\n" if "\r\n" in text[:200] else "\n"
    header = header_lines(style, newline)
    lines = text.splitlines(keepends=True)
    index = 0
    if lines and lines[0].startswith("#!"):
        index = 1
    elif style == "xml" and lines and \
            lines[0].lstrip("\ufeff").startswith("<?xml"):
        # Header before the XML declaration (or its BOM) would make
        # the SVG not well-formed.
        index = 1
    # Keep a Python encoding cookie within the first two lines: it may
    # be line 1 (no shebang) or line 2 (after shebang). Inserting the
    # two header lines before a line-1 cookie would push it to line 3,
    # where CPython no longer honours it.
    if index < len(lines) and "coding" in lines[index][:40] \
            and lines[index].lstrip().startswith("#"):
        index += 1
    lines.insert(index, header)
    return "".join(lines)


def iter_candidates(root, errors=None):
    def onerror(exc):
        # An unreadable directory must not make --check pass by
        # silently skipping every file under it.
        if errors is not None:
            errors.append(str(exc))
    for dirpath, dirnames, filenames in os.walk(root, onerror=onerror):
        dirnames[:] = sorted(
            d for d in dirnames if d not in EXCLUDE_DIRS)
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            rel = os.path.relpath(path, root)
            with open(path, "rb") as fh:
                head = fh.read(4096)
            style = comment_style(rel, head)
            if style is not None:
                yield rel, path, style, head


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--root",
        default=os.path.abspath(os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "..")),
        help="repository root (default: parent of scripts/)")
    parser.add_argument("--check", action="store_true",
                        help="list files missing a header; exit 1 if any")
    parser.add_argument("--dry-run", action="store_true",
                        help="list files that would change; write nothing")
    args = parser.parse_args(argv)
    root = os.path.abspath(args.root)

    if not os.path.isdir(root):
        print("error: --root is not a directory: %s" % root,
              file=sys.stderr)
        return 2
    changed, present, missing, conflicts, skipped = [], 0, [], [], []
    walk_errors = []
    for rel, path, style, head in iter_candidates(root, walk_errors):
        # A header lives in the first lines; an SPDX mention deep in a
        # docstring/string is not a header and must not pass --check.
        first = "\n".join(
            head.decode("utf-8", errors="replace").splitlines()[:10])
        if "SPDX-License-Identifier:" in first:
            if "SPDX-License-Identifier: %s" % SPDX_ID in first:
                present += 1
            else:
                conflicts.append(rel)
            continue
        if args.check:
            missing.append(rel)
            continue
        if args.dry_run:
            # Validate decodability so "would add" matches what a
            # real run would do (non-UTF-8 files are skipped there).
            try:
                with open(path, "r", encoding="utf-8", newline="") as fh:
                    fh.read()
            except (OSError, UnicodeDecodeError) as exc:
                skipped.append("%s (%s)" % (rel, exc))
                continue
            changed.append(rel)
            continue
        try:
            with open(path, "r", encoding="utf-8", newline="") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError) as exc:
            skipped.append("%s (%s)" % (rel, exc))
            continue
        # Re-check the head: another agent may have edited the file
        # between the walk and now.
        if "SPDX-License-Identifier:" in "\n".join(
                text.splitlines()[:10]):
            present += 1
            continue
        # O_NOFOLLOW: never write through a symlink swapped in after
        # the walk. Same inode, so mode/ownership are preserved.
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
        except OSError as exc:
            skipped.append("%s (%s)" % (rel, exc))
            continue
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.seek(0)
            fh.truncate()
            fh.write(insert_header(text, style))
        changed.append(rel)

    for err in walk_errors:
        print("unreadable (not checked): %s" % err)
    for rel in conflicts:
        print("conflict (different SPDX id, untouched): %s" % rel)
    for rel in skipped:
        print("skipped: %s" % rel)
    if args.check:
        for rel in missing:
            print("missing SPDX header: %s" % rel)
        print("spdx check: %d present, %d missing, %d conflicts"
              % (present, len(missing), len(conflicts)))
        return 1 if (missing or conflicts or walk_errors) else 0
    verb = "would add" if args.dry_run else "added"
    for rel in changed:
        print("%s: %s" % (verb, rel))
    print("spdx: %s header to %d files, %d already present, "
          "%d conflicts, %d skipped"
          % (verb, len(changed), present, len(conflicts), len(skipped)))
    return 1 if (conflicts or walk_errors) else 0


if __name__ == "__main__":
    sys.exit(main())
