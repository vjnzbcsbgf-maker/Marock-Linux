#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Tamper tests for the Marock boot-integrity manifest verifier (Agent 09).
# Builds a synthetic installed-USB layout in a temp dir with an ephemeral
# Ed25519 key, then proves each tampering class is rejected (fail closed)
# and the untouched layout passes. No root, no destructive operations.
set -euo pipefail

cd "$(dirname "$0")"
VERIFY=(python3 ./verify_manifest.py)
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ROOT="$WORK/usb"
mkdir -p "$ROOT/EFI/BOOT" "$ROOT/boot/grub" "$ROOT/system"

# --- synthetic artifacts -----------------------------------------------------
printf 'shim+grub-fixture'   > "$ROOT/EFI/BOOT/BOOTX64.EFI"
printf 'set timeout=5\n'     > "$ROOT/boot/grub/grub.cfg"
printf 'kernel-fixture'      > "$ROOT/boot/vmlinuz"
printf 'initramfs-fixture'   > "$ROOT/boot/initrd.img"
printf 'squashfs-fixture'    > "$ROOT/system/filesystem.squashfs"

# --- ephemeral signing key (test only; real key is pinned in initramfs) -----
openssl genpkey -algorithm ed25519 -out "$WORK/sign.key" 2>/dev/null
openssl pkey -in "$WORK/sign.key" -pubout -out "$WORK/sign.pub" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$WORK/attacker.key" 2>/dev/null
openssl pkey -in "$WORK/attacker.key" -pubout -out "$WORK/attacker.pub" 2>/dev/null

make_manifest() { # $1=counter $2=verity_root_hash $3=out
    python3 - "$ROOT" "$1" "$2" "$3" <<'PYEOF'
import hashlib, json, sys
from pathlib import Path
root, counter, vrh, out = Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
files = {}
for rel in ["EFI/BOOT/BOOTX64.EFI", "boot/grub/grub.cfg", "boot/vmlinuz",
            "boot/initrd.img", "system/filesystem.squashfs"]:
    files[rel] = hashlib.sha256((root / rel).read_bytes()).hexdigest()
m = {"format": 1, "version": "0.1.0-test", "counter": counter,
     "verity_root_hash": vrh, "files": files}
Path(out).write_text(json.dumps(m, sort_keys=True, separators=(",", ":")))
PYEOF
}
sign() { # $1=manifest $2=key $3=sig-out
    openssl pkeyutl -sign -inkey "$2" -rawin -in "$1" -out "$3"
}

VRH="$(printf 'verity-tree-fixture' | sha256sum | cut -d' ' -f1)"
make_manifest 2 "$VRH" "$WORK/manifest.json"
sign "$WORK/manifest.json" "$WORK/sign.key" "$WORK/manifest.sig"

PASS=0; FAIL=0
expect() { # $1=label $2=expected-exit(0|nonzero) $3..=command
    local label="$1" want="$2"; shift 2
    set +e; "$@" >"$WORK/out.log" 2>&1; local rc=$?; set -e
    if { [ "$want" = 0 ] && [ "$rc" = 0 ]; } || { [ "$want" != 0 ] && [ "$rc" != 0 ]; }; then
        echo "PASS: $label (exit $rc)"; PASS=$((PASS+1))
    else
        echo "FAIL: $label (exit $rc, wanted $want)"; cat "$WORK/out.log"; FAIL=$((FAIL+1))
    fi
}
run_verify() { # extra args appended
    "${VERIFY[@]}" --root "$ROOT" --manifest "$WORK/manifest.json" \
        --signature "$WORK/manifest.sig" --pubkey "$WORK/sign.pub" "$@"
}

# 1. Untouched layout passes.
expect "valid layout accepted" 0 run_verify --min-counter 2 --expected-verity-root "$VRH"

# 2. Manifest altered after signing (verity hash flipped) -> signature fails.
cp "$WORK/manifest.json" "$WORK/manifest.good"
python3 - "$WORK/manifest.json" <<'PYEOF'
import sys
p = sys.argv[1]; data = open(p).read()
i = data.index('"verity_root_hash":"') + len('"verity_root_hash":"')
data = data[:i] + ("0" if data[i] != "0" else "1") + data[i+1:]
open(p, "w").write(data)
PYEOF
expect "altered manifest rejected" 1 run_verify
cp "$WORK/manifest.good" "$WORK/manifest.json"

# 3-6. Each artifact class tampered on disk -> hash mismatch.
for f in "system/filesystem.squashfs" "boot/vmlinuz" "boot/initrd.img" "boot/grub/grub.cfg"; do
    cp "$ROOT/$f" "$WORK/backup"
    printf 'evil-maid' >> "$ROOT/$f"
    expect "tampered $f rejected" 1 run_verify
    cp "$WORK/backup" "$ROOT/$f"
done

# 7. Rollback: validly signed old manifest (counter 1) vs stored minimum 2.
make_manifest 1 "$VRH" "$WORK/old.json"
sign "$WORK/old.json" "$WORK/sign.key" "$WORK/old.sig"
expect "rollback to counter 1 rejected" 1 \
    "${VERIFY[@]}" --root "$ROOT" --manifest "$WORK/old.json" --signature "$WORK/old.sig" \
        --pubkey "$WORK/sign.pub" --min-counter 2

# 8. Attacker re-signs a manifest with their own key -> pinned key rejects it.
sign "$WORK/manifest.json" "$WORK/attacker.key" "$WORK/attacker.sig"
expect "attacker-signed manifest rejected" 1 \
    "${VERIFY[@]}" --root "$ROOT" --manifest "$WORK/manifest.json" \
        --signature "$WORK/attacker.sig" --pubkey "$WORK/sign.pub"

# 9. Extra unlisted binary planted on the ESP -> rejected.
printf 'planted' > "$ROOT/EFI/BOOT/evil.efi"
expect "unlisted ESP file rejected" 1 run_verify
rm "$ROOT/EFI/BOOT/evil.efi"

# 10. Listed file deleted -> rejected.
mv "$ROOT/boot/vmlinuz" "$WORK/vmlinuz.bak"
expect "missing kernel rejected" 1 run_verify
mv "$WORK/vmlinuz.bak" "$ROOT/boot/vmlinuz"

# 11. Wrong expected verity root (squashfs/verity tree swapped) -> rejected.
expect "verity root mismatch rejected" 1 \
    run_verify --expected-verity-root "$(printf 'other' | sha256sum | cut -d' ' -f1)"

# 12. Broken symlink planted on the ESP -> rejected. (Regression: the old
#     rglob+is_file() scan skipped broken symlinks, symlink-to-dirs and
#     FIFOs, so an evil-maid plant of those types passed verification.)
ln -s /nonexistent/evil.efi "$ROOT/EFI/BOOT/broken.efi"
expect "broken symlink on ESP rejected" 1 run_verify
rm "$ROOT/EFI/BOOT/broken.efi"
ln -s "$WORK" "$ROOT/EFI/BOOT/linkdir"
expect "symlink-to-directory on ESP rejected" 1 run_verify
rm "$ROOT/EFI/BOOT/linkdir"
mkfifo "$ROOT/EFI/BOOT/pipe"
expect "FIFO on ESP rejected" 1 run_verify
rm "$ROOT/EFI/BOOT/pipe"

# 13. Listed artifact replaced by a symlink to byte-identical content ->
#     rejected (content matches today; the link can be repointed tomorrow).
cp "$ROOT/boot/vmlinuz" "$WORK/vmlinuz.copy"
rm "$ROOT/boot/vmlinuz"
ln -s "$WORK/vmlinuz.copy" "$ROOT/boot/vmlinuz"
expect "listed kernel as symlink rejected" 1 run_verify
rm "$ROOT/boot/vmlinuz"
cp "$WORK/vmlinuz.copy" "$ROOT/boot/vmlinuz"

# 14-17. Correctly signed but ambiguous/hostile manifests -> rejected.
#     Signature validity must not rescue a manifest another parser could
#     read differently, or one that points outside the verified root.
signed_variant() { # $1=label $2=python-mutation-of-manifest-dict
    python3 - "$WORK/manifest.json" "$WORK/variant.json" "$2" <<'PYEOF'
import json, sys
m = json.load(open(sys.argv[1]))
exec(sys.argv[3])
open(sys.argv[2], "w").write(
    json.dumps(m, sort_keys=True, separators=(",", ":")))
PYEOF
    sign "$WORK/variant.json" "$WORK/sign.key" "$WORK/variant.sig"
    expect "$1" 1 "${VERIFY[@]}" --root "$ROOT" \
        --manifest "$WORK/variant.json" --signature "$WORK/variant.sig" \
        --pubkey "$WORK/sign.pub"
}
signed_variant "signed manifest with unknown field rejected" \
    'm["skip_checks"] = True'
signed_variant "signed manifest with boolean counter rejected" \
    'm["counter"] = True'
signed_variant "signed manifest with traversal path rejected" \
    'm["files"]["../outside"] = "0" * 64'
signed_variant "signed manifest with absolute path rejected" \
    'm["files"]["/etc/passwd"] = "0" * 64'

# 18. Duplicate JSON keys, validly signed -> rejected (parser differential:
#     first-wins and last-wins parsers would disagree on the counter).
python3 - "$WORK/manifest.json" "$WORK/dup.json" <<'PYEOF'
import sys
data = open(sys.argv[1]).read()
open(sys.argv[2], "w").write(
    data.replace('"counter":2', '"counter":999,"counter":2', 1))
PYEOF
sign "$WORK/dup.json" "$WORK/sign.key" "$WORK/dup.sig"
expect "signed manifest with duplicate keys rejected" 1 \
    "${VERIFY[@]}" --root "$ROOT" --manifest "$WORK/dup.json" \
        --signature "$WORK/dup.sig" --pubkey "$WORK/sign.pub" --min-counter 2

# 19. Non-canonical (pretty-printed) manifest, validly signed -> rejected.
python3 - "$WORK/manifest.json" "$WORK/pretty.json" <<'PYEOF'
import json, sys
m = json.load(open(sys.argv[1]))
open(sys.argv[2], "w").write(json.dumps(m, sort_keys=True, indent=2))
PYEOF
sign "$WORK/pretty.json" "$WORK/sign.key" "$WORK/pretty.sig"
expect "signed non-canonical manifest rejected" 1 \
    "${VERIFY[@]}" --root "$ROOT" --manifest "$WORK/pretty.json" \
        --signature "$WORK/pretty.sig" --pubkey "$WORK/sign.pub"

# 19b. Unlisted empty directory on the ESP -> rejected (spec: no unlisted
#      entry of any type; an empty dir passed the old walk).
mkdir -p "$ROOT/EFI/BOOT/planted"
expect "unlisted empty ESP directory rejected" 1 run_verify
rmdir "$ROOT/EFI/BOOT/planted"
# Case-variant of a listed file: same name on the FAT ESP, different here.
printf 'planted' > "$ROOT/EFI/BOOT/bootx64.efi"
expect "case-variant ESP file rejected" 1 run_verify
rm "$ROOT/EFI/BOOT/bootx64.efi"
# FIFO as manifest -> refused promptly, never blocks the verifier.
mkfifo "$WORK/manifest.fifo"
expect "FIFO manifest refused without hanging" 1 \
    timeout 10 "${VERIFY[@]}" --root "$ROOT" --manifest "$WORK/manifest.fifo" \
        --signature "$WORK/manifest.sig" --pubkey "$WORK/sign.pub"
rm "$WORK/manifest.fifo"

# 20. Restored layout passes again (tests are not order-dependent).
expect "restored layout accepted" 0 run_verify --min-counter 2

echo "----"
echo "tamper tests: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
