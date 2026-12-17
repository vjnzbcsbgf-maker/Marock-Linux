# Agent 10 — LUKS2 Engineer — Report

## Files changed (only owned paths)
- `docs/encryption.md` — LUKS2 design for the installed-USB system partition.
- `encryption/luks2/provision-system-partition.sh` — provisioning script.
- `encryption/luks2/test-provision.sh` — disposable-image test.
- `encryption/luks2/README.md` — usage.
- `audits/reports/agent-10.md` — this report.

No git commit/push, no apt, no real secrets (test passphrases random,
`0600`, never printed, scratch dir removed by trap).

## Implementation details
- Parameters (justified in `docs/encryption.md`): LUKS2,
  `aes-xts-plain64`, 512-bit key (2× AES-256), `sha512`, 4096-byte sectors,
  Argon2id with 512 MiB memory ceiling / 4 threads / 3000 ms iter-time,
  label `marock-system`, subsystem `marock-secure-v1`, discards off.
- Slots by policy: 0 = user passphrase (chosen at install, never embedded),
  1 = optional offline recovery passphrase; no TPM slot in phase 1–3
  (portability), documented. Header backup/restore and recovery procedures
  documented, including "all passphrases lost = re-provision, no backdoor"
  and "fresh header backup after any slot change".
- Encryption ≠ authentication stated throughout; integrity is dm-verity +
  signed manifest (Agents 08/11). Unlock contract for initramfs (Agent 07)
  specified: find by label/UUID, limited retries, fail closed, passphrase
  never in argv/logs.
- Script safety: `--dry-run` default (validates + prints exact command,
  writes nothing); execution requires `--execute` **and**
  `--confirm-destroy=<exact target path>`; refuses mounted targets, the
  root device, targets < 64 MiB, non-block devices without `--allow-file`,
  key files not mode `0600`, and overwriting an existing header backup.
  Sub-production Argon2id params refused unless `--allow-weak-test-params`
  **and** `--allow-file`. Passphrase never accepted via argv. Post-format
  `isLuks` + `luksDump` verification; warns if actual Argon2id memory
  calibrated below 256 MiB. `set -euo pipefail`, shellcheck-clean.

## Tests executed (real, cryptsetup 2.7.0, disposable 128 MiB file in /tmp)
`./encryption/luks2/test-provision.sh` and
`MAROCK_TEST_PROD_PARAMS=1 ./encryption/luks2/test-provision.sh`, plus
`shellcheck encryption/luks2/*.sh` → `SHELLCHECK_OK`.

Each run: 19 checks — dry-run leaves image byte-identical (sha256),
execute without/with wrong confirmation refuses, format succeeds, header
backup mode 600, `luksDump` shows LUKS2 / `cipher: aes-xts-plain64` /
`sector: 4096` / 512-bit key / label / subsystem / argon2id / sha512,
correct passphrase accepted and wrong rejected via
`cryptsetup open --test-passphrase`, corrupted-header copy rejected,
header-restored copy accepted.

## Test results
- Reduced test params (64 MiB / 500 ms, VM RAM was ~178 MiB free at start):
  **19 passed, 0 failed.** Dump: `Time cost: 4, Memory: 65536, Threads: 4`.
- Production params (512 MiB ceiling / 4 threads / 3000 ms), run when
  ~1.6 GiB RAM was available: **19 passed, 0 failed** in 30.8 s wall.
  Real calibration finding: cryptsetup set actual Argon2id memory to
  **381160 KiB** (not the 524288 KiB ceiling) to hit the time target on
  this CPU-limited VM; documented in `docs/encryption.md`, and the script
  now warns below a 256 MiB actual-memory floor.
- One initial run failed 2/19 on wrong `luksDump` field names
  (`Cipher name:`/`Sector size:` are LUKS1 spellings); test needles fixed
  to the real LUKS2 output (`cipher:`, `sector:`) and re-run green.

## Known limitations
- No `/dev/mapper` or loop devices in this VM: the volume was **not**
  actually opened/mounted; passphrase validation used `--test-passphrase`,
  which exercises the full KDF + keyslot unwrap but not dm-crypt I/O.
  Real open/mount/boot test must happen in QEMU or on the Lenovo (Agents
  07/26/27).
- Production Argon2id memory is a ceiling; actual value depends on the
  provisioning CPU (see above). Provision on target-class hardware.
- 4096-byte sectors need a modern kernel/dm-crypt; old rescue systems may
  not open the volume.
- AES-XTS is malleable: confidentiality only. A tampered volume must be
  caught by dm-verity/manifest verification, not by LUKS.
- No plausible deniability: LUKS2 header + label are visible.

## Remaining risks
- Header backup + any passphrase = full access; user handling of the
  backup and recovery passphrase is the weakest link (mitigated only by
  documentation; installer UX is Agents 03/28).
- Forgotten passphrase with no recovery slot = data loss by design;
  acceptable for the reproducible system partition, must be messaged
  clearly at install.
- Unlock-time RAM (up to 512 MiB) in initramfs on low-RAM machines;
  Agent 07 should confirm the initramfs memory budget.
- Repurposed USB sticks retain old plaintext outside the header area until
  overwritten; full wipe/discard at install is documented but not automated.
