# Boot-integrity tamper tests (Agent 09)

Executable proof that the Marock Secure Mode integrity design fails closed
under tampering. No root, no network, no destructive operations; all
fixtures are synthetic and created in a temp dir.

| File | What it proves |
|---|---|
| `verify_manifest.py` | Reference verifier / executable spec: Ed25519 manifest signature (pinned key) → anti-rollback counter → dm-verity root-hash binding → per-file SHA-256 (ESP binary, GRUB cfg, kernel, initramfs, squashfs) → no unlisted ESP files. Exit 1 on any failure. |
| `test_tamper.sh` | 12 cases: valid layout passes; altered manifest, tampered squashfs/kernel/initramfs/grub.cfg, rollback to an older signed manifest, attacker re-signing, planted ESP binary, deleted kernel, and wrong verity root are all rejected; restored layout passes again. |
| `test_verity.sh` | Real `veritysetup` on files: untouched image verifies; one flipped byte in data or in the hash tree, or a wrong root hash, is rejected. |

Run:

```sh
./test_tamper.sh && ./test_verity.sh
```

Not covered here (needs root/hardware, see `audits/boot-integrity.md`):
kernel dm-verity device open, Secure Boot/UKI signature enforcement,
TPM measurement, real ESP/USB evil-maid test.
