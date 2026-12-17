# LUKS2 system partition (Agent 10)

Design and rationale: [`docs/encryption.md`](../../docs/encryption.md).

- `provision-system-partition.sh` — formats the installed-USB system
  partition as LUKS2 (aes-xts-plain64, 512-bit key, 4096-byte sectors,
  Argon2id 512 MiB ceiling / 4 threads / 3000 ms). **Dry-run by default**;
  execution requires `--execute --confirm-destroy=<exact target>`.
  Passphrase via interactive prompt or a `0600` `--key-file`, never argv.
  Optional `--header-backup` (created `0600`, never overwritten).
- `test-provision.sh` — disposable `/tmp` image test with a random,
  never-printed passphrase: dry-run immutability, confirmation refusal,
  format, `luksDump` parameter checks, correct/wrong passphrase via
  `--test-passphrase`, and header backup/restore on a corrupted copy.
  Reduced Argon2id params by default (VM RAM); set
  `MAROCK_TEST_PROD_PARAMS=1` for production parameters.

```sh
./test-provision.sh
MAROCK_TEST_PROD_PARAMS=1 ./test-provision.sh
./provision-system-partition.sh --target /dev/sdX2            # dry-run
./provision-system-partition.sh --target /dev/sdX2 \
    --header-backup /path/to/offline/marock-header.img \
    --execute --confirm-destroy=/dev/sdX2                     # destructive
```
