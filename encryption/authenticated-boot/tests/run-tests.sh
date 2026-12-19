#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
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

# 8. Real dm-verity tree via make-verity.py (if veritysetup present):
#    deterministic root hash, env fragment, tamper breaks verify.
if command -v veritysetup >/dev/null; then
  head -c 100000 /dev/urandom > "$tmp/raw.squashfs"
  expect_ok python3 "$here/make-verity.py" --squashfs "$tmp/raw.squashfs" \
    --data-out "$tmp/padded.squashfs" --verity-out "$tmp/fs.verity" \
    --params-out "$tmp/params.json" --manifest-env-out "$tmp/manifest" \
    --release 0.3.0-test --security-version 2
  expect_ok python3 "$here/make-verity.py" --squashfs "$tmp/raw.squashfs" \
    --data-out "$tmp/padded2.squashfs" --verity-out "$tmp/fs2.verity" \
    --params-out "$tmp/params2.json"
  if cmp -s "$tmp/fs.verity" "$tmp/fs2.verity" && \
     cmp -s "$tmp/params.json" "$tmp/params2.json"; then
    echo "PASS: verity tree deterministic"; pass=$((pass+1))
  else echo "FAIL: verity tree not deterministic"; fail=$((fail+1)); fi
  # padded to whole 4096 blocks: ceil(100000/4096)=25 blocks
  if [[ "$(stat -c %s "$tmp/padded.squashfs")" == 102400 ]]; then
    echo "PASS: squashfs padded to block multiple"; pass=$((pass+1))
  else echo "FAIL: padding"; fail=$((fail+1)); fi
  if grep -q '^MAROCK_MANIFEST_VERSION=2$' "$tmp/manifest" \
    && grep -q '^VERITY_SUPERBLOCK=0$' "$tmp/manifest" \
    && grep -q '^VERITY_DATA_BLOCKS=25$' "$tmp/manifest"; then
    echo "PASS: env manifest v2 fragment"; pass=$((pass+1))
  else echo "FAIL: env manifest fragment"; fail=$((fail+1)); fi
  root2="$(python3 -c 'import json;print(json.load(open("'"$tmp"'/params.json"))["root_hash"])')"
  printf 'X' | dd of="$tmp/padded.squashfs" bs=1 seek=5000 conv=notrunc 2>/dev/null
  expect_fail veritysetup verify --hash=sha256 --data-block-size=4096 \
    --hash-block-size=4096 --data-blocks=25 \
    --salt="$(printf '0%.0s' {1..64})" --no-superblock \
    "$tmp/padded.squashfs" "$tmp/fs.verity" "$root2"
  # 9. JSON manifest binding salt + tree; strict verifier rejects
  #    signed-but-unknown keys and inconsistent block counts.
  python3 "$here/make-manifest.py" --marock-version 0.3.0-test \
    --security-version 2 --kernel-version 6.12.122 \
    --verity-root-hash "$root2" --verity-data-blocks 25 \
    --verity-salt "$(printf '0%.0s' {1..64})" \
    --squashfs "$tmp/padded2.squashfs" --verity-tree "$tmp/fs.verity" \
    --key-id test-disposable --created-utc 2026-12-17T00:00:00Z \
    --out "$tmp/manifest2.json" >/dev/null
  "$here/sign-manifest.sh" "$tmp/manifest2.json" "$tmp/key.pem" \
    "$tmp/manifest2.sig" >/dev/null
  expect_ok "$here/verify-manifest.sh" --squashfs "$tmp/padded2.squashfs" \
    --verity-tree "$tmp/fs.verity" --expect-root-hash "$root2" \
    "$tmp/manifest2.json" "$tmp/manifest2.sig" "$tmp/key.pub"
  python3 - "$tmp/manifest2.json" "$tmp/evil.json" <<'PYEOF'
import json,sys
m=json.load(open(sys.argv[1])); m["backdoor"]=True
open(sys.argv[2],"w").write(json.dumps(m,sort_keys=True,separators=(",",":"))+"\n")
PYEOF
  "$here/sign-manifest.sh" "$tmp/evil.json" "$tmp/key.pem" "$tmp/evil.sig" >/dev/null
  expect_fail "$here/verify-manifest.sh" \
    "$tmp/evil.json" "$tmp/evil.sig" "$tmp/key.pub"
  expect_fail python3 "$here/make-manifest.py" --marock-version 0.3.0 \
    --security-version 2 --kernel-version 6.12.122 \
    --verity-root-hash "$root2" --verity-data-blocks 24 \
    --squashfs "$tmp/padded2.squashfs" --key-id test \
    --out "$tmp/badblocks.json"
else
  echo "SKIP: veritysetup not available"
fi

# 10. G-31 regression: MAROCKLIVE is FAT32, its blkid UUID is the short
# XXXX-XXXX serial; secure-unlock must accept/write it verbatim. This
# suite is the wired-in coverage (the installer test stub still returns
# a long UUID a FAT volume never produces).
expect_ok sh "$here/tests/test-secure-unlock-live-uuid.sh"

# 11. Signing refuses symlinked key/manifest/output (a key symlink
# outside the repo pointing inside it must not defeat the repo check).
ln -s "$tmp/key.pem" "$tmp/key-link.pem"
expect_fail "$here/sign-manifest.sh" "$tmp/manifest.json" \
  "$tmp/key-link.pem" "$tmp/link.sig"
ln -s "$tmp/manifest.json" "$tmp/manifest-link.json"
expect_fail "$here/sign-manifest.sh" "$tmp/manifest-link.json" \
  "$tmp/key.pem" "$tmp/link.sig"
ln -s "$tmp/victim" "$tmp/out-link.sig"
expect_fail "$here/sign-manifest.sh" "$tmp/manifest.json" \
  "$tmp/key.pem" "$tmp/out-link.sig"

# 12. Anti-rollback floor arithmetic must not wrap: an over-long pinned
# minimum or stored floor is refused, never silently weakened.
expect_fail "$here/verify-manifest.sh" \
  --min-security-version 99999999999999999999 \
  "$tmp/manifest.json" "$tmp/manifest.sig" "$tmp/key.pub"
printf '99999999999999999999\n' > "$tmp/floor-huge"
expect_fail "$here/verify-manifest.sh" --floor-file "$tmp/floor-huge" \
  "$tmp/manifest.json" "$tmp/manifest.sig" "$tmp/key.pub"

echo "----"
echo "passed=$pass failed=$fail"
[[ "$fail" -eq 0 ]]
