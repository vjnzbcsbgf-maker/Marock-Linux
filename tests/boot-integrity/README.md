# Boot-integrity tamper tests (Agent 09)

Executable proof that the Marock Secure Mode integrity design fails closed
under tampering. No root, no network, no destructive operations; all
fixtures are synthetic and created in a temp dir.

| File | What it proves |
|---|---|
| `verify_manifest.py` | Reference verifier / executable spec: Ed25519 manifest signature (pinned key) → strict canonical-JSON schema (exact keys, no duplicates, real-int counter, canonical relative paths) → anti-rollback counter → dm-verity root-hash binding → per-file SHA-256 (ESP binary, GRUB cfg, kernel, initramfs, squashfs; symlinks rejected) → no unlisted ESP entry of any type (file, broken/dir symlink, FIFO). Exit 1 on any failure. Production Secure Mode uses the manifest-v2 contract in the initramfs; this is the format-1 reference spec. |
| `test_tamper.sh` | 25 cases: valid layout passes; altered manifest, tampered squashfs/kernel/initramfs/grub.cfg, rollback, attacker re-signing, planted ESP binary, broken/dir symlink, FIFO, unlisted empty directory and case-variant file on the ESP, FIFO manifest, listed kernel swapped for a symlink, deleted kernel, wrong verity root, and correctly-signed-but-ambiguous manifests (unknown field, boolean counter, traversal/absolute path, duplicate keys, non-canonical JSON) are all rejected; restored layout passes again. |
| `test_verity.sh` | Real `veritysetup` on files with production parameters (format 1, SHA-256, 4096/4096, explicit data-blocks + salt, `--no-superblock`): untouched image verifies; flipped byte in data (incl. last byte), hash tree, wrong root hash/salt/data-blocks, and truncated tree/data are rejected. |

Run:

```sh
./test_tamper.sh && ./test_verity.sh
```

Not covered here (needs root/hardware, see `audits/boot-integrity.md`):
kernel dm-verity device open, Secure Boot/UKI signature enforcement,
TPM measurement, real ESP/USB evil-maid test.
