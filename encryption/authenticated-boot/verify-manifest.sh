#!/usr/bin/env bash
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
  echo "          [--squashfs FILE] [--expect-root-hash HEX] MANIFEST SIG PUBLIC_KEY" >&2
  exit 2
}

min_sv=1; floor_file=""; update_floor=0; squashfs=""; expect_root=""
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --min-security-version) min_sv="${2:-}"; shift 2 ;;
    --floor-file)           floor_file="${2:-}"; shift 2 ;;
    --update-floor)         update_floor=1; shift ;;
    --squashfs)             squashfs="${2:-}"; shift 2 ;;
    --expect-root-hash)     expect_root="${2:-}"; shift 2 ;;
    *) usage ;;
  esac
done
[[ $# -eq 3 ]] || usage
manifest="$1"; sig="$2"; pubkey="$3"
for f in "$manifest" "$sig" "$pubkey"; do
  [[ -f "$f" ]] || { echo "error: not a file: $f" >&2; exit 1; }
done
command -v python3 >/dev/null 2>&1 || { echo "error: python3 required" >&2; exit 1; }

# 1. Signature. minisign signatures start with an "untrusted comment:" line;
#    OpenSSL raw Ed25519 signatures are exactly 64 binary bytes.
if head -n1 "$sig" | grep -q '^untrusted comment:'; then
  command -v minisign >/dev/null 2>&1 || { echo "error: minisign required for this signature" >&2; exit 1; }
  minisign -V -p "$pubkey" -m "$manifest" -x "$sig" >/dev/null \
    || { echo "FAIL: minisign signature invalid" >&2; exit 1; }
else
  command -v openssl >/dev/null 2>&1 || { echo "error: openssl required" >&2; exit 1; }
  openssl pkeyutl -verify -pubin -inkey "$pubkey" -rawin \
    -in "$manifest" -sigfile "$sig" >/dev/null 2>&1 \
    || { echo "FAIL: Ed25519 signature invalid" >&2; exit 1; }
fi

# Anti-rollback floor from previously accepted state, if present.
floor="$min_sv"
if [[ -n "$floor_file" && -f "$floor_file" ]]; then
  stored="$(cat "$floor_file")"
  [[ "$stored" =~ ^[0-9]+$ ]] || { echo "FAIL: corrupt floor file" >&2; exit 1; }
  (( stored > floor )) && floor="$stored"
fi

# 2+3+4. Schema, anti-rollback and component checks (stdlib only).
FLOOR="$floor" SQUASHFS="$squashfs" EXPECT_ROOT="$expect_root" \
python3 - "$manifest" <<'PYEOF'
import hashlib, json, os, re, sys
from pathlib import Path

m = json.loads(Path(sys.argv[1]).read_bytes())
def fail(msg): print(f"FAIL: {msg}", file=sys.stderr); sys.exit(1)

if m.get("schema_version") != 1: fail("unsupported schema_version")
if m.get("product") != "marock-linux": fail("wrong product")
for k in ("marock_version", "tails_base", "kernel_version", "created_utc", "key_id"):
    if not isinstance(m.get(k), str) or not m[k]: fail(f"missing {k}")
sv = m.get("security_version")
if not isinstance(sv, int) or sv < 1: fail("bad security_version")
if sv < int(os.environ["FLOOR"]):
    fail(f"anti-rollback: security_version {sv} < floor {os.environ['FLOOR']}")
v = m.get("verity") or {}
if v.get("hash_algorithm") != "sha256": fail("verity hash_algorithm must be sha256")
if not re.fullmatch(r"[0-9a-f]{64}", v.get("root_hash", "")): fail("bad verity root_hash")
for k in ("data_block_size", "hash_block_size", "data_blocks"):
    if not isinstance(v.get(k), int) or v[k] <= 0: fail(f"bad verity.{k}")
c = m.get("components") or {}
if not re.fullmatch(r"[0-9a-f]{64}", c.get("squashfs_sha256", "")):
    fail("bad components.squashfs_sha256")
if os.environ.get("EXPECT_ROOT") and os.environ["EXPECT_ROOT"] != v["root_hash"]:
    fail("verity root hash does not match expected value")
sq = os.environ.get("SQUASHFS")
if sq:
    h = hashlib.sha256()
    with open(sq, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""): h.update(chunk)
    if h.hexdigest() != c["squashfs_sha256"]:
        fail("squashfs SHA-256 does not match manifest")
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
