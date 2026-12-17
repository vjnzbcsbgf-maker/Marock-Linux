#!/usr/bin/env bash
# Round-trip + tamper-detection tests for the authenticated-boot manifest.
# Uses a DISPOSABLE Ed25519 key generated in a temp dir and deleted on exit.
# No real key material ever touches the repository.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d /tmp/marock-authboot-test.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
pass=0; fail=0
expect_ok()   { if "$@" >/dev/null 2>&1; then echo "PASS: $1"; pass=$((pass+1)); else echo "FAIL(expected ok): $*"; fail=$((fail+1)); fi; }
expect_fail() { if "$@" >/dev/null 2>&1; then echo "FAIL(expected reject): $*"; fail=$((fail+1)); else echo "PASS(rejected): $1"; pass=$((pass+1)); fi; }

command -v openssl >/dev/null || { echo "openssl required"; exit 1; }

# Disposable keypair + dummy system image (stands in for the squashfs).
openssl genpkey -algorithm ED25519 -out "$tmp/key.pem" 2>/dev/null
chmod 600 "$tmp/key.pem"
openssl pkey -in "$tmp/key.pem" -pubout -out "$tmp/key.pub" 2>/dev/null
openssl genpkey -algorithm ED25519 -out "$tmp/wrong.pem" 2>/dev/null
chmod 600 "$tmp/wrong.pem"
openssl pkey -in "$tmp/wrong.pem" -pubout -out "$tmp/wrong.pub" 2>/dev/null
head -c 1048576 /dev/urandom > "$tmp/system.squashfs"
root_hash="$(sha256sum "$tmp/system.squashfs" | cut -d' ' -f1)"  # dummy stand-in

make_manifest() {  # $1=security_version $2=out
  python3 "$here/make-manifest.py" --marock-version 0.1.0 \
    --security-version "$1" --kernel-version 6.12.121 \
    --verity-root-hash "$root_hash" --verity-data-blocks 256 \
    --squashfs "$tmp/system.squashfs" --key-id test-disposable \
    --out "$2" >/dev/null
}
make_manifest 2 "$tmp/manifest.json"
"$here/sign-manifest.sh" "$tmp/manifest.json" "$tmp/key.pem" "$tmp/manifest.sig" >/dev/null

# 1. Valid round-trip, incl. component + root-hash cross-checks.
expect_ok "$here/verify-manifest.sh" --squashfs "$tmp/system.squashfs" \
  --expect-root-hash "$root_hash" \
  "$tmp/manifest.json" "$tmp/manifest.sig" "$tmp/key.pub"
# 2. Tampered manifest (version bumped after signing) must be rejected.
sed 's/"security_version":2/"security_version":3/' "$tmp/manifest.json" > "$tmp/tampered.json"
expect_fail "$here/verify-manifest.sh" "$tmp/tampered.json" "$tmp/manifest.sig" "$tmp/key.pub"
# 3. Tampered system image must be rejected via squashfs hash.
printf 'X' >> "$tmp/system.squashfs"
expect_fail "$here/verify-manifest.sh" --squashfs "$tmp/system.squashfs" \
  "$tmp/manifest.json" "$tmp/manifest.sig" "$tmp/key.pub"
truncate -s -1 "$tmp/system.squashfs"
# 4. Wrong public key must be rejected.
expect_fail "$here/verify-manifest.sh" "$tmp/manifest.json" "$tmp/manifest.sig" "$tmp/wrong.pub"
# 5. Anti-rollback: accept v2, record floor, then a validly-signed v1 is refused.
expect_ok "$here/verify-manifest.sh" --floor-file "$tmp/floor" --update-floor \
  "$tmp/manifest.json" "$tmp/manifest.sig" "$tmp/key.pub"
make_manifest 1 "$tmp/old.json"
"$here/sign-manifest.sh" "$tmp/old.json" "$tmp/key.pem" "$tmp/old.sig" >/dev/null
expect_fail "$here/verify-manifest.sh" --floor-file "$tmp/floor" \
  "$tmp/old.json" "$tmp/old.sig" "$tmp/key.pub"
# 6. Pinned minimum above the manifest version is refused.
expect_fail "$here/verify-manifest.sh" --min-security-version 3 \
  "$tmp/manifest.json" "$tmp/manifest.sig" "$tmp/key.pub"
# 7. Signing refuses a world-readable key.
chmod 644 "$tmp/key.pem"
expect_fail "$here/sign-manifest.sh" "$tmp/manifest.json" "$tmp/key.pem" "$tmp/x.sig"
chmod 600 "$tmp/key.pem"

echo "----"
echo "passed=$pass failed=$fail"
[[ "$fail" -eq 0 ]]
