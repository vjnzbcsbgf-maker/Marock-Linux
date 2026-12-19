#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Self-test: build a tiny squashfs in a temp dir, build its verity tree,
# verify it, then prove tampering and a wrong root hash are rejected.
# Needs mksquashfs + veritysetup; needs NO root, loop device or /dev/mapper
# (userspace verify only — kernel dm-verity open is tested at boot, see
# docs/root-filesystem.md). Everything happens under ${TMPDIR:-/tmp}.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)

# Symlink-planted outputs must not overwrite their targets (stub
# veritysetup: this part needs neither mksquashfs nor cryptsetup).
echo "--- symlinked output paths do not overwrite link targets"
STUB=$(mktemp -d "${TMPDIR:-/tmp}/marock-verity-stub.XXXXXX")
mkdir -p "$STUB/bin" "$STUB/out"
printf 'victim\n' > "$STUB/victim"
printf 'dummy-image-bytes' > "$STUB/input.squashfs"
for out in filesystem.squashfs.padded root-hash.txt manifest-fragment.json; do
    ln -s "$STUB/victim" "$STUB/out/$out"
done
cat > "$STUB/bin/veritysetup" <<'STUBEOF'
#!/bin/sh
for last; do :; done
printf 'hash-tree' > "$last"
echo "Root hash: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
STUBEOF
chmod +x "$STUB/bin/veritysetup"
PATH="$STUB/bin:$PATH" "$HERE/build-verity.sh" \
    "$STUB/input.squashfs" "$STUB/out" >/dev/null
[ "$(cat "$STUB/victim")" = victim ] || {
    echo "FAIL: symlinked output overwrote its target" >&2; exit 1; }
[ ! -L "$STUB/out/filesystem.squashfs.padded" ] || {
    echo "FAIL: padded output is still a symlink" >&2; exit 1; }
echo "OK: symlink targets untouched"
rm -rf "$STUB"

for tool in mksquashfs veritysetup; do
    command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 1; }
done

WORK=$(mktemp -d "${TMPDIR:-/tmp}/marock-verity-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/rootfs/etc" "$WORK/rootfs/usr/bin"
printf 'marock-test\n' > "$WORK/rootfs/etc/marock-release"
# Deterministic incompressible blob (same bytes every run -> same root hash).
python3 -c "
import hashlib,sys
out=b''; i=0
while len(out)<200000:
    out+=hashlib.sha256(b'marock-test-%d'%i).digest(); i+=1
sys.stdout.buffer.write(out[:200000])" > "$WORK/rootfs/usr/bin/blob"
printf '#!/bin/sh\necho hello\n' > "$WORK/rootfs/usr/bin/hello"
chmod +x "$WORK/rootfs/usr/bin/hello"

# Deterministic squashfs: fixed timestamps/ownership, no append.
mksquashfs "$WORK/rootfs" "$WORK/filesystem.squashfs" \
    -noappend -comp zstd -mkfs-time 0 -all-time 0 -all-root -quiet
echo "squashfs size: $(stat -c %s "$WORK/filesystem.squashfs") bytes"

"$HERE/build-verity.sh" "$WORK/filesystem.squashfs" "$WORK/out"
ROOT_HASH=$(cat "$WORK/out/root-hash.txt")
cat "$WORK/out/manifest-fragment.json"

echo "--- verify pristine image (expect OK)"
"$HERE/verify-verity.sh" "$WORK/out/filesystem.squashfs.padded" \
    "$WORK/out/filesystem.verity" "$ROOT_HASH"

echo "--- reproducibility: rebuild tree, root hash must be identical"
"$HERE/build-verity.sh" "$WORK/filesystem.squashfs" "$WORK/out2" >/dev/null
if [ "$(cat "$WORK/out2/root-hash.txt")" = "$ROOT_HASH" ]; then
    echo "OK: identical root hash on rebuild"
else
    echo "FAIL: root hash changed on rebuild" >&2; exit 1
fi
cmp "$WORK/out/filesystem.verity" "$WORK/out2/filesystem.verity"
echo "OK: identical hash tree on rebuild"

echo "--- tamper one data byte (expect FAIL)"
cp "$WORK/out/filesystem.squashfs.padded" "$WORK/tampered.squashfs"
printf '\xff' | dd of="$WORK/tampered.squashfs" bs=1 seek=100000 conv=notrunc status=none
if "$HERE/verify-verity.sh" "$WORK/tampered.squashfs" \
        "$WORK/out/filesystem.verity" "$ROOT_HASH" 2>"$WORK/tamper.log"; then
    echo "FAIL: tampered image verified!" >&2; exit 1
else
    echo "OK: tampered image rejected ($(head -c 200 "$WORK/tamper.log" | tr '\n' ' '))"
fi

echo "--- wrong root hash (expect FAIL)"
WRONG=$(printf '00%.0s' $(seq 32))
if "$HERE/verify-verity.sh" "$WORK/out/filesystem.squashfs.padded" \
        "$WORK/out/filesystem.verity" "$WRONG" 2>/dev/null; then
    echo "FAIL: wrong root hash accepted!" >&2; exit 1
else
    echo "OK: wrong root hash rejected"
fi

echo "--- truncated image (expect FAIL)"
head -c 40960 "$WORK/out/filesystem.squashfs.padded" > "$WORK/truncated.squashfs"
if "$HERE/verify-verity.sh" "$WORK/truncated.squashfs" \
        "$WORK/out/filesystem.verity" "$ROOT_HASH" 2>/dev/null; then
    echo "FAIL: truncated image verified!" >&2; exit 1
else
    echo "OK: truncated image rejected"
fi

echo "--- empty image / empty tree (expect FAIL, no vacuous verify)"
: > "$WORK/empty.squashfs"
if "$HERE/build-verity.sh" "$WORK/empty.squashfs" "$WORK/out-empty" 2>/dev/null; then
    echo "FAIL: empty input built a verity tree!" >&2; exit 1
else
    echo "OK: empty input rejected"
fi
if "$HERE/verify-verity.sh" "$WORK/empty.squashfs" \
        "$WORK/out/filesystem.verity" "$ROOT_HASH" 2>/dev/null; then
    echo "FAIL: empty data image verified!" >&2; exit 1
else
    echo "OK: empty data image rejected"
fi

echo "--- input colliding with an output path (expect FAIL, input intact)"
mkdir -p "$WORK/collide"
cp "$WORK/filesystem.squashfs" "$WORK/collide/filesystem.verity"
BEFORE=$(sha256sum "$WORK/collide/filesystem.verity" | awk '{print $1}')
if "$HERE/build-verity.sh" "$WORK/collide/filesystem.verity" \
        "$WORK/collide" 2>/dev/null; then
    echo "FAIL: input-as-output accepted!" >&2; exit 1
fi
AFTER=$(sha256sum "$WORK/collide/filesystem.verity" | awk '{print $1}')
[ "$BEFORE" = "$AFTER" ] || { echo "FAIL: input was modified!" >&2; exit 1; }
echo "OK: input-as-output rejected and input untouched"

echo "ALL VERITY TESTS PASSED"
