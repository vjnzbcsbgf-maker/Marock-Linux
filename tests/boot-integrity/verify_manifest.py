#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Reference boot-integrity verifier (Agent 09, independent audit tool).

Verifies a Marock Secure Mode signed manifest against on-disk artifacts.
This is the auditor's executable specification of the checks the initramfs
(Agent 07) and authenticated-boot design (Agent 08) must perform; it is not
itself boot code.

Manifest format (canonical JSON, UTF-8, sorted keys, no trailing spaces):
{
  "format": 1,
  "version": "0.1.0",
  "counter": 1,                      // monotonic anti-rollback counter
  "verity_root_hash": "<hex>",       // dm-verity root hash of squashfs
  "files": {                         // path -> sha256 hex, ESP + system files
    "EFI/BOOT/BOOTX64.EFI": "...",
    "boot/grub/grub.cfg": "...",
    "boot/vmlinuz": "...",
    "boot/initrd.img": "...",
    "system/filesystem.squashfs": "..."
  }
}
Signature: detached Ed25519 over the exact manifest bytes
(openssl pkeyutl -sign -rawin). Public key is pinned in the initramfs;
here it is passed explicitly.

Exit codes: 0 = all checks pass; 1 = integrity failure (fail closed);
2 = usage / malformed input.
"""
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REQUIRED_FILES = {
    "EFI/BOOT/BOOTX64.EFI",
    "boot/grub/grub.cfg",
    "boot/vmlinuz",
    "boot/initrd.img",
    "system/filesystem.squashfs",
}


def fail(msg: str) -> int:
    print(f"FAIL: {msg}", file=sys.stderr)
    return 1


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_signature(manifest: bytes, sig_path: Path, pubkey: Path) -> bool:
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(manifest)
        tmp_path = tmp.name
    try:
        r = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pubkey),
             "-rawin", "-in", tmp_path, "-sigfile", str(sig_path)],
            capture_output=True, text=True, timeout=30,
        )
        return r.returncode == 0
    finally:
        Path(tmp_path).unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", required=True, help="dir holding the artifacts")
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--signature", required=True)
    ap.add_argument("--pubkey", required=True, help="pinned Ed25519 public key (PEM)")
    ap.add_argument("--min-counter", type=int, default=0,
                    help="lowest acceptable manifest counter (anti-rollback)")
    ap.add_argument("--expected-verity-root", default=None,
                    help="verity root hash measured/expected out of band")
    args = ap.parse_args()

    root = Path(args.root)
    manifest_bytes = Path(args.manifest).read_bytes()

    # 1. Signature first: never parse/trust an unauthenticated manifest.
    if not verify_signature(manifest_bytes, Path(args.signature), Path(args.pubkey)):
        return fail("manifest signature invalid (tampered manifest or wrong key)")
    print("OK: manifest signature valid")

    try:
        m = json.loads(manifest_bytes)
    except json.JSONDecodeError as e:
        print(f"FAIL: manifest is not valid JSON: {e}", file=sys.stderr)
        return 2
    if m.get("format") != 1:
        return fail(f"unsupported manifest format: {m.get('format')!r}")

    # 2. Anti-rollback: counter must not go below the stored minimum.
    counter = m.get("counter")
    if not isinstance(counter, int) or counter < args.min_counter:
        return fail(f"rollback: counter {counter!r} < minimum {args.min_counter}")
    print(f"OK: counter {counter} >= minimum {args.min_counter}")

    # 3. dm-verity root hash binding.
    vrh = m.get("verity_root_hash", "")
    if not (isinstance(vrh, str) and len(vrh) == 64
            and all(c in "0123456789abcdef" for c in vrh)):
        return fail("verity_root_hash missing or not a SHA-256 hex digest")
    if args.expected_verity_root and vrh != args.expected_verity_root:
        return fail("verity root hash does not match expected value")
    print("OK: verity root hash well-formed and bound by signature")

    # 4. Every required artifact listed, present, and hash-identical.
    files = m.get("files")
    if not isinstance(files, dict):
        return fail("manifest has no files map")
    missing = REQUIRED_FILES - files.keys()
    if missing:
        return fail(f"manifest omits required files: {sorted(missing)}")
    for rel, expected in sorted(files.items()):
        p = root / rel
        if not p.is_file():
            return fail(f"listed file missing on disk: {rel}")
        actual = sha256_of(p)
        if actual != expected:
            return fail(f"hash mismatch for {rel}: {actual} != {expected}")
        print(f"OK: {rel} sha256 matches")

    # 5. No unlisted files under the ESP tree (extra boot binaries are a
    #    classic evil-maid plant). Scoped to EFI/ to avoid false positives
    #    on the LUKS system partition, which verity already covers.
    esp = root / "EFI"
    if esp.is_dir():
        for p in sorted(esp.rglob("*")):
            if p.is_file():
                rel = p.relative_to(root).as_posix()
                if rel not in files:
                    return fail(f"unlisted file on ESP: {rel}")
        print("OK: no unlisted files under EFI/")

    print("PASS: all boot-integrity checks succeeded")
    return 0


if __name__ == "__main__":
    sys.exit(main())
