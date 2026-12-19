#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Verify a Marock authenticated-boot manifest before trusting its contents.
#
# Checks, in order (fail closed on any error):
#   1. Ed25519 signature over the exact manifest bytes (minisign or OpenSSL,
#      auto-detected from the signature file header).
#   2. Manifest schema: required fields, types, hash formats.
#   3. Anti-rollback: security_version >= floor (pinned minimum and/or the
#      highest version previously accepted, stored in --floor-file).
#   4. Optional: squashfs SHA-256 and expected dm-verity root hash match.
#
# This verifies INTEGRITY/AUTHENTICITY only. It decrypts nothing; LUKS2
# unlocking (confidentiality) is a separate step owned by Agent 07/10.
set -euo pipefail

usage() {
  echo "usage: $0 [--min-security-version N] [--floor-file FILE] [--update-floor]" >&2
  echo "          [--squashfs FILE] [--verity-tree FILE] [--expect-root-hash HEX]" >&2
  echo "          MANIFEST SIG PUBLIC_KEY" >&2
  exit 2
}

min_sv=1; floor_file=""; update_floor=0; squashfs=""; verity_tree=""; expect_root=""
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --min-security-version) min_sv="${2:-}"; shift 2 ;;
    --floor-file)           floor_file="${2:-}"; shift 2 ;;
    --update-floor)         update_floor=1; shift ;;
    --squashfs)             squashfs="${2:-}"; shift 2 ;;
    --verity-tree)          verity_tree="${2:-}"; shift 2 ;;
    --expect-root-hash)     expect_root="${2:-}"; shift 2 ;;
    *) usage ;;
  esac
done
[[ $# -eq 3 ]] || usage
manifest="$1"; sig="$2"; pubkey="$3"
for f in "$manifest" "$sig" "$pubkey" ${squashfs:+"$squashfs"} ${verity_tree:+"$verity_tree"}; do
  [[ -f "$f" && ! -L "$f" ]] || { echo "error: not a regular file: $f" >&2; exit 1; }
done
# Cap at 18 digits: bash arithmetic is signed 64-bit, so a longer
# pinned minimum would wrap negative in the floor comparison below
# and a small stored floor could then replace (weaken) it.
[[ "$min_sv" =~ ^(0|[1-9][0-9]{0,17})$ ]] \
  || { echo "error: --min-security-version must be a number (max 18 digits)" >&2; exit 2; }
# A manifest is a small signed statement; refuse absurd sizes before parsing.
(( $(stat -c %s "$manifest") <= 1048576 )) || { echo "FAIL: manifest too large" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "error: python3 required" >&2; exit 1; }

# 1. Signature. minisign signatures start with an "untrusted comment:" line;
#    OpenSSL raw Ed25519 signatures are exactly 64 binary bytes.
if head -n1 "$sig" | grep -q '^untrusted comment:'; then
  command -v minisign >/dev/null 2>&1 || { echo "error: minisign required for this signature" >&2; exit 1; }
  minisign -V -p "$pubkey" -m "$manifest" -x "$sig" >/dev/null \
    || { echo "FAIL: minisign signature invalid" >&2; exit 1; }
else
  command -v openssl >/dev/null 2>&1 || { echo "error: openssl required" >&2; exit 1; }
  # Raw Ed25519 detached signatures are exactly 64 bytes; anything else is
  # not the format this verifier accepts.
  [[ "$(stat -c %s "$sig")" == 64 ]] || { echo "FAIL: signature is not 64 bytes" >&2; exit 1; }
  openssl pkeyutl -verify -pubin -inkey "$pubkey" -rawin \
    -in "$manifest" -sigfile "$sig" >/dev/null 2>&1 \
    || { echo "FAIL: Ed25519 signature invalid" >&2; exit 1; }
fi

# Anti-rollback floor from previously accepted state, if present.
floor="$min_sv"
if [[ -n "$floor_file" && -f "$floor_file" ]]; then
  stored="$(cat "$floor_file")"
  [[ "$stored" =~ ^(0|[1-9][0-9]{0,17})$ ]] \
    || { echo "FAIL: corrupt floor file" >&2; exit 1; }
  (( stored > floor )) && floor="$stored"
fi

# 2+3+4. Schema, anti-rollback and component checks (stdlib only).
FLOOR="$floor" SQUASHFS="$squashfs" VERITY_TREE="$verity_tree" EXPECT_ROOT="$expect_root" \
python3 - "$manifest" <<'PYEOF'
import hashlib, json, os, re, sys
from pathlib import Path

m = json.loads(Path(sys.argv[1]).read_bytes())
def fail(msg): print(f"FAIL: {msg}", file=sys.stderr); sys.exit(1)
def is_int(x): return isinstance(x, int) and not isinstance(x, bool)

if not isinstance(m, dict): fail("manifest is not a JSON object")
allowed_top = {"schema_version","product","marock_version","security_version",
               "tails_base","kernel_version","created_utc","key_id",
               "verity","components"}
if set(m) - allowed_top: fail(f"unknown manifest keys: {sorted(set(m)-allowed_top)}")
if m.get("schema_version") != 1: fail("unsupported schema_version")
if m.get("product") != "marock-linux": fail("wrong product")
for k in ("marock_version", "tails_base", "kernel_version", "created_utc", "key_id"):
    if not isinstance(m.get(k), str) or not m[k]: fail(f"missing {k}")
if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", m["created_utc"]):
    fail("bad created_utc")
sv = m.get("security_version")
if not is_int(sv) or sv < 1: fail("bad security_version")
if sv < int(os.environ["FLOOR"]):
    fail(f"anti-rollback: security_version {sv} < floor {os.environ['FLOOR']}")
v = m.get("verity")
if not isinstance(v, dict): fail("missing verity object")
if set(v) - {"hash_algorithm","root_hash","data_block_size",
             "hash_block_size","data_blocks","salt_hex","superblock"}:
    fail("unknown verity keys")
if v.get("hash_algorithm") != "sha256": fail("verity hash_algorithm must be sha256")
if not re.fullmatch(r"[0-9a-f]{64}", v.get("root_hash", "")): fail("bad verity root_hash")
for k in ("data_block_size", "hash_block_size"):
    if v.get(k) not in (1024, 2048, 4096): fail(f"bad verity.{k}")
if not is_int(v.get("data_blocks")) or v["data_blocks"] <= 0:
    fail("bad verity.data_blocks")
if "salt_hex" in v and not re.fullmatch(r"[0-9a-f]{64}", v["salt_hex"] or ""):
    fail("bad verity.salt_hex")
if "superblock" in v and not isinstance(v["superblock"], bool):
    fail("bad verity.superblock")
if v.get("superblock") is False and "salt_hex" not in v:
    fail("no-superblock tree requires salt_hex in manifest")
c = m.get("components")
if not isinstance(c, dict): fail("missing components object")
if set(c) - {"squashfs_sha256","squashfs_size","verity_tree_sha256",
             "verity_tree_size","kernel_sha256","initramfs_sha256"}:
    fail("unknown components keys")
if not re.fullmatch(r"[0-9a-f]{64}", c.get("squashfs_sha256", "")):
    fail("bad components.squashfs_sha256")
if not is_int(c.get("squashfs_size")) or c["squashfs_size"] <= 0:
    fail("bad components.squashfs_size")
# The signed block count must cover exactly the signed (padded) squashfs:
# fewer blocks would leave a tail unverified, more would fail to open.
expected_blocks = -(-c["squashfs_size"] // v["data_block_size"])
if v["data_blocks"] != expected_blocks:
    fail(f"verity.data_blocks {v['data_blocks']} != ceil(squashfs_size/"
         f"data_block_size) = {expected_blocks}")
for k in ("verity_tree_sha256", "kernel_sha256", "initramfs_sha256"):
    if k in c and not re.fullmatch(r"[0-9a-f]{64}", c[k] or ""):
        fail(f"bad components.{k}")
if "verity_tree_size" in c and (not is_int(c["verity_tree_size"])
                                or c["verity_tree_size"] <= 0):
    fail("bad components.verity_tree_size")
if os.environ.get("EXPECT_ROOT") and os.environ["EXPECT_ROOT"] != v["root_hash"]:
    fail("verity root hash does not match expected value")
def check_file(env_key, hash_key, size_key):
    path = os.environ.get(env_key)
    if not path: return
    if hash_key not in c: fail(f"manifest lacks components.{hash_key}")
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""): h.update(chunk)
    if h.hexdigest() != c[hash_key]:
        fail(f"{env_key.lower()} SHA-256 does not match manifest")
    if size_key in c and Path(path).stat().st_size != c[size_key]:
        fail(f"{env_key.lower()} size does not match manifest")
check_file("SQUASHFS", "squashfs_sha256", "squashfs_size")
check_file("VERITY_TREE", "verity_tree_sha256", "verity_tree_size")
print(f"OK marock={m['marock_version']} security_version={sv} "
      f"tails_base={m['tails_base']} root_hash={v['root_hash']}")
PYEOF

# Persist the new floor only after every check passed (atomic replace).
# NOTE: this file is only as trustworthy as its storage. On the ESP it is
# attacker-writable; real anti-rollback needs a TPM NV counter or UEFI
# authenticated variable (see docs/authenticated-boot.md).
if [[ -n "$floor_file" && "$update_floor" -eq 1 ]]; then
  sv="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["security_version"])' "$manifest")"
  tmp="$(mktemp "$(dirname "$floor_file")/.floor.XXXXXX")"
  printf '%s\n' "$sv" > "$tmp" && mv "$tmp" "$floor_file"
fi
