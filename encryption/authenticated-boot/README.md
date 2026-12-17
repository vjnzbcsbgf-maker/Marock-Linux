# Authenticated boot — manifest tooling (Agent 08)

Design: [`docs/authenticated-boot.md`](../../docs/authenticated-boot.md).

| File | Purpose |
|---|---|
| `make-manifest.py` | Generate the canonical JSON manifest binding a release to its dm-verity root hash + component SHA-256s (stdlib only). |
| `sign-manifest.sh` | Ed25519-sign the manifest. Prefers **minisign**; falls back to OpenSSL raw Ed25519. Refuses keys inside the repo or with open permissions. |
| `verify-manifest.sh` | Fail-closed verification: signature → schema → anti-rollback floor → optional squashfs/root-hash cross-checks. |
| `tests/run-tests.sh` | Round-trip + tamper/rollback/wrong-key tests with a disposable key in `/tmp` (deleted on exit). |

```sh
# Release host (offline key, never in this repo):
./make-manifest.py --marock-version 0.1.0 --security-version 1 \
  --kernel-version 6.12.121 --verity-root-hash <hex64> \
  --verity-data-blocks <n> --squashfs system.squashfs \
  --key-id marock-release-2026 --out manifest.json
./sign-manifest.sh manifest.json /offline/marock-release.key manifest.sig

# Initramfs / installer (pinned public key):
./verify-manifest.sh --min-security-version <pinned> \
  --squashfs system.squashfs manifest.json manifest.sig marock-release.pub
```

**Encryption ≠ integrity.** These tools authenticate; they encrypt nothing.
Confidentiality at rest is LUKS2 (Agent 10). A signed manifest on a plaintext
ESP is fine — its job is to be unforgeable, not unreadable.
