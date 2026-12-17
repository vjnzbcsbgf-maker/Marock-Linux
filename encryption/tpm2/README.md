# TPM2 PCR sealing (optional, recovery mandatory)

Design, wizard integration spec and honest limits:
[`docs/product/tpm2.md`](../../docs/product/tpm2.md).

- `marock-tpm2-enroll.sh` — enrolls an **additional** TPM2 keyslot on the
  LUKS2 SYSTEM partition (`systemd-cryptenroll`, PCR policy default
  `0,2,4,7`). Dry-run by default; execution requires `--execute` +
  `--confirm-enroll=<exact target>`. Fail-closed: no TPM device, no
  verified recovery slot (0600 key file that really unlocks the target),
  fewer than 2 existing keyslots, wrong LUKS label, or Secure Boot
  explicitly disabled all refuse enrollment. `--replace` wipes **only**
  the tpm2 slot (re-enroll after firmware/GRUB/Secure-Boot changes).
  Never removes the keyfile-in-BOOT or recovery slots; secrets never in
  argv.
- `marock-tpm2-status.sh` — read-only status. Exit codes: `0` enrolled,
  `2` TPM present but not enrolled, `3` no TPM, `1` error.
- `test-tpm2.sh` — 32 mock tests (mock `cryptsetup`/`systemd-cryptenroll`
  via `MAROCK_TPM2_*` env hooks; no real TPM/LUKS touched). Also verified
  manually against a real 2-slot LUKS2 file: no-TPM refusal, bad-recovery
  refusal, status `rc=3`.

```sh
./test-tpm2.sh
./marock-tpm2-status.sh --target /dev/sdX4
./marock-tpm2-enroll.sh --target /dev/sdX4 --recovery-key-file /root/recovery.key
./marock-tpm2-enroll.sh --target /dev/sdX4 --recovery-key-file /root/recovery.key \
    --execute --confirm-enroll=/dev/sdX4
```

**Honest limit:** enrollment creates the sealed slot; boot-time unsealing
still needs `systemd-cryptsetup` + TPM2 plugin in the initramfs, which
Marock does not ship yet. Until then the slot is dormant and the
keyfile-in-BOOT path remains the unlock path. Do not claim TPM2 boot
protection until unseal is wired and proven on the Lenovo.
