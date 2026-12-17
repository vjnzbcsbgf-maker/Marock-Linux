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

# 12. Restored layout passes again (tests are not order-dependent).
expect "restored layout accepted" 0 run_verify --min-counter 2

echo "----"
echo "tamper tests: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
