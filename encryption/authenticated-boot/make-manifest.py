#!/usr/bin/env python3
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
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()

    if a.security_version < 1:
        p.error("--security-version must be >= 1")
    if not HEX64.match(a.verity_root_hash):
        p.error("--verity-root-hash must be 64 lowercase hex chars")
    for f in (a.squashfs, a.kernel, a.initramfs):
        if f is not None and not f.is_file():
            p.error(f"not a file: {f}")

    manifest = {
        "schema_version": 1,
        "product": "marock-linux",
        "marock_version": a.marock_version,
        "security_version": a.security_version,
        "tails_base": a.tails_base,
        "kernel_version": a.kernel_version,
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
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
