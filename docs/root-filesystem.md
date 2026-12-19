# Root filesystem protection (Agent 11)

Status: design + userspace-verified prototype tooling, plus the shipped
installer Secure path now enforces dm-verity + signed manifest v2
fail-closed in `marock-secure-unlock` (wizard-generated tree, random
salt, no superblock, per-installation Ed25519 key inside the encrypted
BOOT; QEMU evidence, physical Lenovo Secure boot still unproven — see
`docs/product/grietas.md` G-02/G-31). That per-installation key is not
an offline release key: it does not prove official origin, and no such
release key exists yet (G-03). The pinned-release-key/UKI design below
remains the target architecture, not a shipped claim; nothing here is
"stable" or externally audited. Applies to **Marock Secure Mode**
(installed USB) only. Normal Mode keeps upstream Tails behaviour and makes
no verity claim. Baseline: `docs/BASELINE.md`.

## Decision

Read-only **squashfs** (the format Tails/live-boot already use) on top of
**dm-verity** (SHA-256 Merkle tree, format 1, 4096/4096-byte blocks), the
whole thing stored as files inside the LUKS2 system partition, with the
verity **root hash carried in the signed release manifest** whose public key
is pinned in the initramfs/UKI (Agents 07/08 own that verification).

```
ESP (FAT32)          shim/GRUB/UKI  ── Secure Boot only with enrolled MOK
LUKS2 system part.   ext4 (ro) ─┬─ filesystem.squashfs.padded  (data)
  (user passphrase)             ├─ filesystem.verity           (hash tree)
                                └─ manifest.json + signature   (root hash)
boot: passphrase → unlock LUKS2 → verify manifest signature (pinned key)
      → losetup -r both files → veritysetup open --panic-on-corruption
      → mount /dev/mapper/marock-root ro,nodev → tmpfs overlay (Agent 12)
      → optional separate LUKS2 persistence, whitelist binds (Agent 14)
```

Why each layer, and why encryption alone is not enough: LUKS2 in its default
mode (AES-XTS) gives confidentiality but **no integrity** — ciphertext is
malleable, so a modified disk decrypts to modified plaintext. Squashfs gives
a filesystem that has no read-write driver at all, but anyone can rebuild a
squashfs. dm-verity gives per-block authentication on **every read**, so
tampering is caught at boot *and* if the medium is altered mid-session.
The signed manifest is what makes the root hash trustworthy; a root hash
read from the same untrusted medium proves nothing.

## Alternatives evaluated

| Option | Verdict |
|---|---|
| Whole-image SHA-256 checked in initramfs | Rejected as sole mechanism: verifies once at boot (slow full read of ~1.5 GB), then TOCTOU — blocks read later from a swapped/modified USB are unchecked. Kept as manifest field for release verification. |
| **squashfs + dm-verity** | **Chosen.** Upstream-compatible format, kernel verifies each block on read, ~0.8 % size overhead, mature tooling (`veritysetup`). |
| EROFS + dm-verity | Credible future migration (better random access/dedup, same verity layer). Deferred: diverges from Tails/live-boot assumptions for no integrity gain. |
| fs-verity per file (+composefs) | Rejected for phase 1–3: protects file contents, not directory metadata or the file set as a whole; needs ext4/f2fs/btrfs + keyring signing plumbing. Revisit if composefs is adopted. |
| IMA appraisal | Rejected as primary: per-file signatures/xattrs across the whole tree, policy complexity, does not authenticate the image as one object. May complement later (Agent 21). |
| dm-integrity under LUKS2 | Complementary, not a substitute: detects corruption of the container, but the trust anchor would still be a key on the same disk; verity+manifest anchors trust in the pinned release key. Agent 10 owns this choice. |

## Parameters (fixed; changing any = new signed manifest)

- `veritysetup format --format=1 --hash=sha256 --data-block-size=4096
  --hash-block-size=4096 --data-blocks=<padded_size/4096>`
- Data image zero-padded to a 4096 multiple (squashfs ignores the tail;
  `--data-blocks` pins the covered length so truncation is detected).
- Salt: 32 zero bytes by default in the prototype `build-verity.sh`
  tooling (reproducible tree); the shipped wizard instead generates a
  random salt per installation, with no verity superblock, and binds
  the salt and every other verity parameter inside the signed manifest
  v2. Either way the salt is **public**, not a secret, and must be in
  the signed manifest.
- Hash-tree overhead: 128 SHA-256 hashes per 4096 block ⇒ ≈0.8 % of data
  size (≈13 MB per 1.6 GB image) plus superblock. Optional FEC parity
  (`--fec-device`) is **off** by default: it can repair USB bit-rot but adds
  size/complexity; enable only with a documented recovery story.
- Kernel open flags: `--panic-on-corruption`. Explicitly **never**
  `--ignore-corruption`, `--ignore-zero-blocks`, or `--check-at-most-once`
  (each silently weakens verification). Panic-on-corruption trades
  availability for never executing a tampered block; a corrupted USB then
  needs the recovery procedure (Agent 28), which is the correct failure
  mode for Secure Mode. Fail closed: no silent fallback to unverified
  Normal Mode from a Secure Mode entry.

## Preventing unauthorized persistent modification

1. **Base is immutable by construction:** dm-verity device is read-only and
   squashfs has no rw mode; there is no `remount,rw` path for the base.
2. **Writes go to RAM only:** overlay upperdir is tmpfs (Agent 12), wiped
   at shutdown. System directories are never backed by persistence.
3. **Persistence is separate and whitelisted:** its own LUKS2 partition and
   passphrase, bind-mounted only at approved paths (Agent 14); it cannot
   shadow `/usr`, `/etc` wholesale, or the verity files.
4. **Container exposure minimized:** after opening verity, initramfs mounts
   the LUKS2 container filesystem read-only (or unmounts it once loop
   devices hold the files) and loop devices are opened `-r`/`BLKROSET`.
   No passphrase or LUKS key is left in files, cmdline, or logs.
5. **Updates replace the whole image:** new squashfs + new tree + new
   signed manifest, ideally A/B slots so a failed update cannot brick the
   stick. There is no in-place package mutation of the base system.
6. **Honest boundary:** root *inside a running session* (or anyone with the
   passphrase and raw device access) can overwrite the USB. Verity does not
   prevent that write; it guarantees the modification is **detected** on
   next read/boot and the tampered system does not run. Protection against
   compromised firmware/hardware is out of scope (see THREAT_MODEL.md).
7. **Rollback is an open issue:** an old, validly signed manifest+image
   could be replayed to reintroduce fixed vulnerabilities. Mitigation
   (monotonic version in manifest checked against TPM NV or user-confirmed
   version) is for Agents 08/24 to settle; until then Secure Mode must at
   least display the manifest version at boot.
8. **Build-time pinning is enforced, not assumed:** the initramfs build
   hook (`initramfs/hooks/marock`) refuses a config that does not
   actually pin a LUKS UUID and a `MIN_SECURITY_VERSION` floor, that
   re-enables manifest v1, or whose `PUBKEY_PATH` does not match where
   the hook embeds the key; the key file must parse as an Ed25519
   public key, and private-key material in that slot is never embedded
   (that would publish the signing key in every initramfs). The
   init-top lockdown likewise powers off if `marock.secure=1` appears
   without exactly one `boot=marock`, so a Secure cmdline cannot fall
   through to an unverified live-boot. These are code+unit-test
   evidence only (`initramfs/tests/run-tests.sh`); they do not close
   G-01/G-03 and prove nothing on physical hardware.

## Reproducibility

- Squashfs: build with `-noappend -mkfs-time <SOURCE_DATE_EPOCH>
  -all-time <SOURCE_DATE_EPOCH> -all-root` and a deterministic input tree;
  compression choice (upstream xz vs zstd) is Agent 03/04's, recorded in
  the manifest. Note: `-all-root` is for the prototype test image; the real
  rootfs must preserve upstream uid/gid and xattrs/capabilities, which then
  must themselves be deterministic inputs.
- Verity: fixed salt + derived UUID (above) ⇒ identical tree and root hash
  from identical squashfs. Verified in the test below, including across
  separate runs.

## Tooling (`rootfs/verity/`)

- `build-verity.sh [--salt HEX64] [--dry-run] INPUT.squashfs OUTDIR` —
  pads a copy (input untouched), builds the tree, writes `root-hash.txt`
  and `manifest-fragment.json` for the signed manifest.
- `verify-verity.sh PADDED HASH_TREE EXPECTED_ROOT_HASH` — full userspace
  verification against a root hash from the signed manifest; fail-closed.
- `test-verity.sh` — self-contained proof in a temp dir (below).

## Test evidence and the missing test

Executed here (mksquashfs 4.6.1, veritysetup 2.7.0, no root/loop/dm needed
for userspace verify): tiny deterministic squashfs (200 704 bytes, 49 data
blocks, root hash `3cc19ece…f7249`, identical across two runs) verifies OK;
rebuild gives identical root hash **and** identical hash-tree bytes; one
flipped data byte ⇒ `Verification failed at position 98304`; wrong root
hash ⇒ rejected; truncated image ⇒ rejected. `shellcheck` clean.

**Not tested here:** kernel `veritysetup open` + squashfs mount + overlay.
This VM has no device-mapper (`Cannot initialize device-mapper. Is dm_mod
kernel module loaded?`) and no `/dev/loop-control`. Exact test that proves
it, on QEMU with OVMF or the target Lenovo: build the three files with
`build-verity.sh`, place them in the LUKS2 container, boot Secure Mode,
confirm `veritysetup status marock-root` shows verified state and the
system reaches the desktop; then flip one byte in the squashfs on the USB
and confirm boot panics/fails closed instead of running; repeat with a
replaced manifest (bad signature) and confirm initramfs refuses before
unlocking anything else. Until that passes, Secure Mode rootfs integrity
is **designed and userspace-verified, not boot-verified**.
