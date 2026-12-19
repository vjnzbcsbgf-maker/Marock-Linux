#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Reference boot-integrity verifier (Agent 09, independent audit tool).

Verifies a Marock Secure Mode signed manifest against on-disk artifacts.
This is the auditor's executable specification of the checks the initramfs
(Agent 07) and authenticated-boot design (Agent 08) must perform; it is not
itself boot code. (Production Secure Mode uses the manifest-v2 key=value
contract verified in the initramfs; this format-1 JSON verifier remains the
reference spec for the tamper/red-team fixtures.)

Manifest format (canonical JSON, UTF-8, sorted keys, separators (",", ":"),
no trailing newline/space):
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

Strictness (fail closed on anything ambiguous, because a second parser --
GRUB, the initramfs shell, a future tool -- must never be able to read a
different manifest than the one verified here):
  * exact top-level key set, no unknown fields, no duplicate JSON keys;
  * bytes must be the canonical re-serialisation of the parsed object
    (rejects pretty-printing, unicode escapes, 1.0-style numbers, trailing
    data);
  * format/counter are real ints (JSON true is not counter 1), counter >= 0;
  * file paths are canonical relative POSIX paths (no absolute paths, no
    ".."/"."/empty components, no backslashes), hashes are lowercase hex64;
  * listed artifacts and every path component under --root must be regular
    files/directories, never symlinks (a symlink with identical content
    today can be repointed tomorrow; on the ESP it is an evil-maid plant);
  * the ESP tree must contain no unlisted entry of any type -- regular
    file, broken symlink, symlink-to-directory, FIFO/device -- not just
    unlisted regular files.

Exit codes: 0 = all checks pass; 1 = integrity failure (fail closed);
2 = usage / malformed input.
"""
import argparse
import hashlib
import json
import os
import stat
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
TOP_LEVEL_KEYS = {"format", "version", "counter", "verity_root_hash", "files"}
MAX_MANIFEST_BYTES = 1 << 20  # a 5-file manifest is ~600 B; cap parser DoS
HEX64 = set("0123456789abcdef")


def fail(msg: str) -> int:
    print(f"FAIL: {msg}", file=sys.stderr)
    return 1


def is_hex64(value) -> bool:
    return (isinstance(value, str) and len(value) == 64
            and all(c in HEX64 for c in value))


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    # O_NOFOLLOW: refuse to hash through a symlink swapped in after the
    # lstat checks (TOCTOU); a race must fail closed, not hash other bytes.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise OSError(f"not a regular file: {path}")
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
    except (OSError, subprocess.TimeoutExpired):
        return False  # no openssl / hung openssl: fail closed, no traceback
    finally:
        Path(tmp_path).unlink(missing_ok=True)


def no_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def canonical_rel_path(rel) -> bool:
    if not isinstance(rel, str) or not rel or "\\" in rel or "\x00" in rel:
        return False
    parts = rel.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def check_listed_file(root: Path, rel: str):
    """Return an error string, or None if root/rel is a plain regular file
    reached without traversing any symlink below root."""
    current = root
    parts = rel.split("/")
    for i, part in enumerate(parts):
        current = current / part
        try:
            mode = os.lstat(current).st_mode
        except OSError:
            return f"listed file missing on disk: {rel}"
        if stat.S_ISLNK(mode):
            return f"listed path traverses a symlink: {rel}"
        if i < len(parts) - 1 and not stat.S_ISDIR(mode):
            return f"listed path component is not a directory: {rel}"
        if i == len(parts) - 1 and not stat.S_ISREG(mode):
            return f"listed file is not a regular file: {rel}"
    return None


def check_esp_tree(root: Path, files: dict):
    """Reject any unlisted ESP entry of any type. Returns error or None."""
    esp = root / "EFI"
    try:
        mode = os.lstat(esp).st_mode
    except OSError:
        return "ESP tree EFI/ missing"
    if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
        return "ESP tree EFI/ is not a plain directory"
    # Directories allowed on the ESP are exactly the ancestors of listed
    # files; an unlisted (even empty) directory is an unlisted entry --
    # on the real FAT ESP it is also where a planted binary would live.
    allowed_dirs = set()
    for rel in files:
        parts = rel.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            allowed_dirs.add("/".join(parts[:i]))
    listed_lower = {rel.lower(): rel for rel in files}
    for dirpath, dirnames, filenames in os.walk(esp, followlinks=False):
        # os.walk lists symlink-to-dir in dirnames and (with
        # followlinks=False) does not descend; it must still be rejected.
        for name in list(dirnames):
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if stat.S_ISLNK(os.lstat(p).st_mode):
                return f"symlink on ESP: {rel}"
            if rel not in allowed_dirs:
                return f"unlisted directory on ESP: {rel}"
        for name in filenames:
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            mode = os.lstat(p).st_mode
            if stat.S_ISLNK(mode):
                return f"symlink on ESP: {rel}"
            if not stat.S_ISREG(mode):
                return f"non-regular entry on ESP: {rel}"
            if rel not in files:
                # FAT is case-insensitive: BOOTX64.efi vs BOOTX64.EFI is
                # the same name to the firmware, a different one here.
                if rel.lower() in listed_lower:
                    return f"case-variant of listed file on ESP: {rel}"
                return f"unlisted file on ESP: {rel}"
    return None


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
    if args.min_counter < 0:
        print("FAIL: --min-counter must be >= 0", file=sys.stderr)
        return 2
    if args.expected_verity_root is not None \
            and not is_hex64(args.expected_verity_root):
        return fail("--expected-verity-root is not a SHA-256 hex digest")

    root = Path(args.root)
    # Manifest/signature/pubkey must be regular files: a FIFO/device here
    # would hang the verifier (read_bytes/openssl block forever) instead
    # of failing closed.
    for label, path in (("manifest", args.manifest),
                        ("signature", args.signature),
                        ("pubkey", args.pubkey)):
        try:
            if not stat.S_ISREG(os.stat(path).st_mode):
                print(f"FAIL: {label} is not a regular file: {path}",
                      file=sys.stderr)
                return 2
        except OSError as e:
            print(f"FAIL: cannot stat {label}: {e}", file=sys.stderr)
            return 2
    try:
        if os.path.getsize(args.manifest) > MAX_MANIFEST_BYTES:
            return fail("manifest exceeds size cap")
        manifest_bytes = Path(args.manifest).read_bytes()
    except OSError as e:
        print(f"FAIL: cannot read manifest: {e}", file=sys.stderr)
        return 2

    # 1. Signature first: never parse/trust an unauthenticated manifest.
    if not verify_signature(manifest_bytes, Path(args.signature), Path(args.pubkey)):
        return fail("manifest signature invalid (tampered manifest or wrong key)")
    print("OK: manifest signature valid")

    try:
        m = json.loads(manifest_bytes, object_pairs_hook=no_duplicate_keys)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as e:
        print(f"FAIL: manifest is not valid strict JSON: {e}", file=sys.stderr)
        return 2
    if not isinstance(m, dict) or set(m) != TOP_LEVEL_KEYS:
        return fail(f"manifest keys must be exactly {sorted(TOP_LEVEL_KEYS)}")
    # Canonical form: the signed bytes must be the one true serialisation,
    # so no other parser can disagree about what was signed.
    canonical = json.dumps(m, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True).encode("utf-8")
    if canonical != manifest_bytes:
        return fail("manifest is not in canonical JSON form")
    if type(m["format"]) is not int or m["format"] != 1:
        return fail(f"unsupported manifest format: {m['format']!r}")
    if not isinstance(m["version"], str) or not m["version"]:
        return fail("manifest version missing or not a string")

    # 2. Anti-rollback: counter must not go below the stored minimum.
    #    type() is int, not isinstance: JSON true must not pass as counter 1.
    counter = m["counter"]
    if type(counter) is not int or counter < 0 or counter < args.min_counter:
        return fail(f"rollback: counter {counter!r} < minimum {args.min_counter}")
    print(f"OK: counter {counter} >= minimum {args.min_counter}")

    # 3. dm-verity root hash binding.
    vrh = m["verity_root_hash"]
    if not is_hex64(vrh):
        return fail("verity_root_hash missing or not a SHA-256 hex digest")
    if args.expected_verity_root and vrh != args.expected_verity_root:
        return fail("verity root hash does not match expected value")
    print("OK: verity root hash well-formed and bound by signature")

    # 4. Every required artifact listed, present, and hash-identical.
    files = m["files"]
    if not isinstance(files, dict):
        return fail("manifest has no files map")
    missing = REQUIRED_FILES - files.keys()
    if missing:
        return fail(f"manifest omits required files: {sorted(missing)}")
    # Two listed paths differing only in case are one file on the FAT ESP
    # and two here: another parser could hash the other one.
    lowered = [rel.lower() for rel in files if isinstance(rel, str)]
    if len(lowered) != len(set(lowered)):
        return fail("manifest lists paths differing only in case")
    for rel, expected in sorted(files.items()):
        if not canonical_rel_path(rel):
            return fail(f"manifest lists a non-canonical path: {rel!r}")
        if not is_hex64(expected):
            return fail(f"manifest hash for {rel} is not a SHA-256 hex digest")
        err = check_listed_file(root, rel)
        if err:
            return fail(err)
        try:
            actual = sha256_of(root / rel)
        except OSError as e:
            return fail(f"cannot hash {rel}: {e}")
        if actual != expected:
            return fail(f"hash mismatch for {rel}: {actual} != {expected}")
        print(f"OK: {rel} sha256 matches")

    # 5. No unlisted entries under the ESP tree (extra boot binaries are a
    #    classic evil-maid plant). Scoped to EFI/ to avoid false positives
    #    on the LUKS system partition, which verity already covers.
    err = check_esp_tree(root, files)
    if err:
        return fail(err)
    print("OK: no unlisted entries under EFI/")

    print("PASS: all boot-integrity checks succeeded")
    return 0


if __name__ == "__main__":
    sys.exit(main())
