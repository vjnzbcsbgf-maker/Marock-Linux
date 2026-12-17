#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Build a deterministic dm-verity hash tree for a Marock squashfs.

What this does (build host only; never runs on the target at boot):
  1. Copies the squashfs to --data-out, zero-padded to a whole number of
     data blocks (dm-verity addresses whole blocks; squashfs ignores
     trailing padding). The padded file is what must ship in SYSTEM.
  2. Runs `veritysetup format` with pinned parameters: SHA-256, format 1,
     4096/4096 block sizes, NO superblock, and an explicit salt
     (default: 32 zero bytes). No superblock means the initramfs takes
     every parameter from the signed manifest, so there is no unsigned
     on-disk metadata to tamper with. A fixed public salt makes the tree
     and root hash reproducible from the same squashfs; the salt is not
     secret (it would sit in the superblock otherwise) and integrity
     rests on the signed root hash, not on salt secrecy.
  3. Self-verifies with `veritysetup verify` (full read) before reporting
     success, then emits machine-readable parameters (--params-out JSON)
     and the initramfs KEY=VALUE manifest fragment (--manifest-env-out)
     that the release process signs.

This provides INTEGRITY data only. It encrypts nothing and signs
nothing: LUKS2 gives confidentiality, the Ed25519 manifest signature
(sign-manifest.sh) gives authenticity of the root hash.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HEX64 = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_SALT = "00" * 32


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fail(msg: str) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return 1


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--squashfs", required=True, type=Path,
                   help="input squashfs image (unmodified)")
    p.add_argument("--data-out", required=True, type=Path,
                   help="padded squashfs copy to ship in SYSTEM")
    p.add_argument("--verity-out", required=True, type=Path,
                   help="dm-verity hash tree file to ship in SYSTEM")
    p.add_argument("--params-out", type=Path,
                   help="write JSON parameters (root hash, blocks, sizes)")
    p.add_argument("--manifest-env-out", type=Path,
                   help="write initramfs KEY=VALUE manifest fragment")
    p.add_argument("--release", default="",
                   help="release string for the env fragment, e.g. 0.3.0-experimental")
    p.add_argument("--security-version", type=int, default=0,
                   help="monotonic anti-rollback counter for the env fragment")
    p.add_argument("--squashfs-path", default="live/filesystem.squashfs",
                   help="path of the data file inside SYSTEM (env fragment)")
    p.add_argument("--verity-path", default="live/filesystem.verity",
                   help="path of the hash tree inside SYSTEM (env fragment)")
    p.add_argument("--salt", default=DEFAULT_SALT,
                   help="64 lowercase hex chars (default: 32 zero bytes, "
                        "for reproducible trees)")
    p.add_argument("--data-block-size", type=int, default=4096)
    p.add_argument("--hash-block-size", type=int, default=4096)
    p.add_argument("--veritysetup", default=os.environ.get("VERITYSETUP", "veritysetup"),
                   help="veritysetup binary (mockable for tests)")
    p.add_argument("--force", action="store_true",
                   help="overwrite existing outputs")
    a = p.parse_args()

    if not a.squashfs.is_file() or a.squashfs.is_symlink():
        return fail(f"not a regular file: {a.squashfs}")
    if not HEX64.match(a.salt):
        return fail("--salt must be 64 lowercase hex chars (32 bytes)")
    for name, size in (("data", a.data_block_size), ("hash", a.hash_block_size)):
        if size not in (1024, 2048, 4096):
            return fail(f"--{name}-block-size must be 1024, 2048 or 4096")
    if a.manifest_env_out is not None:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", a.release or ""):
            return fail("--release is required (and must be [A-Za-z0-9._-]+) "
                        "with --manifest-env-out")
        if a.security_version < 1:
            return fail("--security-version >= 1 is required with "
                        "--manifest-env-out")
        for rel in (a.squashfs_path, a.verity_path):
            if (not re.fullmatch(r"[A-Za-z0-9._/-]+", rel)
                    or rel.startswith("/") or ".." in rel.split("/")):
                return fail(f"unsafe SYSTEM-relative path: {rel}")
    outputs = [a.data_out, a.verity_out]
    if a.params_out is not None:
        outputs.append(a.params_out)
    if a.manifest_env_out is not None:
        outputs.append(a.manifest_env_out)
    resolved_in = a.squashfs.resolve()
    for out in outputs:
        if out.resolve() == resolved_in:
            return fail(f"output must differ from input squashfs: {out}")
        if out.exists() and not a.force:
            return fail(f"output exists (use --force): {out}")
    if shutil.which(a.veritysetup) is None and not Path(a.veritysetup).is_file():
        return fail(f"veritysetup not found: {a.veritysetup}")

    # 1. Padded data copy (deterministic: zero padding only).
    raw_size = a.squashfs.stat().st_size
    if raw_size == 0:
        return fail("squashfs is empty")
    data_blocks = -(-raw_size // a.data_block_size)
    padded_size = data_blocks * a.data_block_size
    a.data_out.parent.mkdir(parents=True, exist_ok=True)
    with a.squashfs.open("rb") as src, a.data_out.open("wb") as dst:
        shutil.copyfileobj(src, dst, 1 << 20)
        if padded_size > raw_size:
            dst.write(b"\x00" * (padded_size - raw_size))
        dst.flush()
        os.fsync(dst.fileno())

    # 2. Format the hash tree with pinned parameters, no superblock.
    a.verity_out.parent.mkdir(parents=True, exist_ok=True)
    if a.verity_out.exists():
        a.verity_out.unlink()
    common = [
        "--hash=sha256",
        f"--data-block-size={a.data_block_size}",
        f"--hash-block-size={a.hash_block_size}",
        f"--data-blocks={data_blocks}",
        f"--salt={a.salt}",
        "--no-superblock",
    ]
    fmt = subprocess.run(
        [a.veritysetup, "format", "--format=1", *common,
         str(a.data_out), str(a.verity_out)],
        capture_output=True, text=True)
    if fmt.returncode != 0:
        return fail(f"veritysetup format failed: {fmt.stderr.strip()}")
    m = re.search(r"^Root hash:\s*([0-9a-f]{64})\s*$", fmt.stdout, re.M)
    if not m:
        return fail("could not parse Root hash from veritysetup output")
    root_hash = m.group(1)

    # 3. Full self-verification before anything is trusted downstream.
    ver = subprocess.run(
        [a.veritysetup, "verify", *common,
         str(a.data_out), str(a.verity_out), root_hash],
        capture_output=True, text=True)
    if ver.returncode != 0:
        return fail(f"veritysetup verify failed: {ver.stderr.strip()}")
    with a.verity_out.open("rb") as fh:
        os.fsync(fh.fileno())

    params = {
        "hash_algorithm": "sha256",
        "format": 1,
        "superblock": False,
        "salt_hex": a.salt,
        "root_hash": root_hash,
        "data_block_size": a.data_block_size,
        "hash_block_size": a.hash_block_size,
        "data_blocks": data_blocks,
        "squashfs_size": padded_size,
        "squashfs_sha256": sha256_file(a.data_out),
        "verity_size": a.verity_out.stat().st_size,
        "verity_sha256": sha256_file(a.verity_out),
    }
    if a.params_out is not None:
        a.params_out.parent.mkdir(parents=True, exist_ok=True)
        a.params_out.write_text(
            json.dumps(params, sort_keys=True, indent=2) + "\n")
    if a.manifest_env_out is not None:
        lines = [
            "MAROCK_MANIFEST_VERSION=2",
            f"RELEASE={a.release}",
            f"SECURITY_VERSION={a.security_version}",
            f"SQUASHFS_PATH={a.squashfs_path}",
            f"VERITY_PATH={a.verity_path}",
            f"VERITY_ROOT_HASH={root_hash}",
            f"VERITY_SALT_HEX={a.salt}",
            f"VERITY_DATA_BLOCKS={data_blocks}",
            f"VERITY_DATA_BLOCK_SIZE={a.data_block_size}",
            f"VERITY_HASH_BLOCK_SIZE={a.hash_block_size}",
            "VERITY_SUPERBLOCK=0",
            f"SQUASHFS_SIZE={padded_size}",
            f"VERITY_SIZE={params['verity_size']}",
            f"SQUASHFS_SHA256={params['squashfs_sha256']}",
        ]
        a.manifest_env_out.parent.mkdir(parents=True, exist_ok=True)
        a.manifest_env_out.write_text("\n".join(lines) + "\n")
    print(f"root_hash={root_hash} data_blocks={data_blocks} "
          f"squashfs_size={padded_size} verity_size={params['verity_size']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
