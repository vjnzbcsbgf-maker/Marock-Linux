# rootfs/verity — dm-verity tooling (Agent 11)

Design: `docs/root-filesystem.md`. Scripts (all `set -euo pipefail`,
shellcheck-clean):

- `build-verity.sh [--salt HEX64] [--dry-run] INPUT.squashfs OUTDIR`
  Pads a copy of the squashfs to 4096-byte blocks, builds the SHA-256
  dm-verity hash tree (format 1, deterministic salt/UUID), writes
  `filesystem.squashfs.padded`, `filesystem.verity`, `root-hash.txt`,
  `manifest-fragment.json`. The root hash is only trustworthy once the
  manifest fragment is signed into the release manifest.
- `verify-verity.sh PADDED_SQUASHFS HASH_TREE EXPECTED_ROOT_HASH_HEX`
  Full userspace verification; exit 0 only if every block verifies.
  Expected root hash must come from the signed manifest.
- `test-verity.sh` — builds a tiny deterministic squashfs under
  `${TMPDIR:-/tmp}`, proves verify/reproducibility and that tampering,
  a wrong root hash, and truncation are rejected. Needs `mksquashfs`
  and `veritysetup`; no root, loop device, or device-mapper.
