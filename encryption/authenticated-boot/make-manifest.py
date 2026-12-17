#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Generate a canonical Marock Linux authenticated-boot manifest.

The manifest is the single signed statement that binds a release to its
dm-verity root hash and component hashes. It provides INTEGRITY and
AUTHENTICITY only; it encrypts nothing. Confidentiality at rest is LUKS2's
job (see docs/encryption.md, Agent 10).

Output is canonical JSON (sorted keys, compact separators, trailing LF) so
that the exact bytes signed are reproducible from the same inputs.
"""
import argparse
import hashlib
import os
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--marock-version", required=True, help="e.g. 0.1.0")
    p.add_argument("--security-version", required=True, type=int,
                   help="monotonic anti-rollback counter, only ever increases")
    p.add_argument("--tails-base", default="7.19.1")
    p.add_argument("--kernel-version", required=True)
    p.add_argument("--verity-root-hash", required=True,
                   help="dm-verity root hash, 64 lowercase hex chars (SHA-256)")
    p.add_argument("--verity-data-blocks", required=True, type=int)
    p.add_argument("--squashfs", required=True, type=Path,
                   help="squashfs image; its SHA-256 is recorded")
    p.add_argument("--kernel", type=Path, help="optional kernel image to hash")
    p.add_argument("--initramfs", type=Path, help="optional initramfs to hash")
    p.add_argument("--key-id", required=True,
                   help="identifier of the signing key, e.g. marock-release-2026")
    p.add_argument("--data-block-size", type=int, default=4096)
    p.add_argument("--hash-block-size", type=int, default=4096)
    p.add_argument("--verity-salt", default="",
                   help="64 lowercase hex chars; recorded when the tree "
                        "has no superblock (make-verity.py default)")
    p.add_argument("--verity-tree", type=Path,
                   help="hash tree file; its SHA-256 and size are recorded")
    p.add_argument("--created-utc", default="",
                   help="ISO-8601 UTC timestamp; defaults to "
                        "SOURCE_DATE_EPOCH, else current time")
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()

    if a.security_version < 1:
        p.error("--security-version must be >= 1")
    if not HEX64.match(a.verity_root_hash):
        p.error("--verity-root-hash must be 64 lowercase hex chars")
    if a.verity_salt and not HEX64.match(a.verity_salt):
        p.error("--verity-salt must be 64 lowercase hex chars")
    for name, size in (("data", a.data_block_size),
                       ("hash", a.hash_block_size)):
        if size not in (1024, 2048, 4096):
            p.error(f"--{name}-block-size must be 1024, 2048 or 4096")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", a.marock_version):
        p.error("--marock-version has invalid characters")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", a.key_id):
        p.error("--key-id has invalid characters")
    for f in (a.squashfs, a.kernel, a.initramfs, a.verity_tree):
        if f is not None and not f.is_file():
            p.error(f"not a file: {f}")

    # data_blocks must cover exactly the (padded) squashfs that ships;
    # a mismatch would make dm-verity open fail or leave tail blocks
    # unverified, so refuse to sign an inconsistent manifest.
    squashfs_size = a.squashfs.stat().st_size
    expected_blocks = -(-squashfs_size // a.data_block_size)
    if a.verity_data_blocks != expected_blocks:
        p.error(f"--verity-data-blocks {a.verity_data_blocks} != "
                f"ceil(squashfs_size/{a.data_block_size}) = {expected_blocks}; "
                "pass the padded squashfs from make-verity.py")
    if a.created_utc:
        created = a.created_utc
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", created):
            p.error("--created-utc must look like 2026-12-17T00:00:00Z")
    elif os.environ.get("SOURCE_DATE_EPOCH", "").isdigit():
        created = datetime.fromtimestamp(
            int(os.environ["SOURCE_DATE_EPOCH"]), timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    manifest = {
        "schema_version": 1,
        "product": "marock-linux",
        "marock_version": a.marock_version,
        "security_version": a.security_version,
        "tails_base": a.tails_base,
        "kernel_version": a.kernel_version,
        "created_utc": created,
        "key_id": a.key_id,
        "verity": {
            "hash_algorithm": "sha256",
            "root_hash": a.verity_root_hash,
            "data_block_size": a.data_block_size,
            "hash_block_size": a.hash_block_size,
            "data_blocks": a.verity_data_blocks,
        },
        "components": {
            "squashfs_sha256": sha256_file(a.squashfs),
            "squashfs_size": a.squashfs.stat().st_size,
        },
    }
    if a.verity_salt:
        manifest["verity"]["salt_hex"] = a.verity_salt
        manifest["verity"]["superblock"] = False
    if a.verity_tree is not None:
        manifest["components"]["verity_tree_sha256"] = sha256_file(a.verity_tree)
        manifest["components"]["verity_tree_size"] = a.verity_tree.stat().st_size
    if a.kernel is not None:
        manifest["components"]["kernel_sha256"] = sha256_file(a.kernel)
    if a.initramfs is not None:
        manifest["components"]["initramfs_sha256"] = sha256_file(a.initramfs)

    data = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    a.out.write_bytes(data)
    print(f"wrote {a.out} sha256={hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
