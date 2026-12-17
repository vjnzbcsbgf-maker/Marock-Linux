# Marock installer — first-boot wizard + encrypted-boot provisioning

Implements BASELINE amendments v2–v5 at the build layer: **encrypted BOOT,
single key, maximum armor defaults**. Shipped inside the ISO at
`/marock/installer/` and selectable via the *Marock First-Boot Setup* boot
entry (`marock.mode=setup`).

## Layout provisioned

| Partition | Contents | Protection |
|---|---|---|
| p1 ESP (FAT32, clear) | signed stage-0 stub only: shim + MOK-signed GRUB, embedded config, cryptodisk | Secure Boot + enrolled MOK; nothing else in clear |
| p2 BOOT (LUKS2) | kernel, initramfs, signed manifest, locked GRUB menu, `security-policy.json`, random SYSTEM keyfile | single boot passphrase: PBKDF2-HMAC-SHA512 slot, fixed 2,000,000 iterations (GRUB cannot Argon2id) + Argon2id slot |
| p3 SYSTEM (LUKS2) | squashfs + dm-verity + signed manifest (Agents 08/11) | Argon2id header, random keyfile slot (keyfile inside BOOT, never on cmdline); optional offline recovery slot |
| p4 PERSISTENCE (LUKS2, optional) | user data | own separate passphrase, off by default |

## Flow

1. First boot from installer medium → TTY wizard **before any OS boot**:
   create boot password (twice, echo off, strength-checked), optional
   recovery slot (mandatory if TPM2 sealing chosen), optional persistence.
2. Wizard pipes passphrases on stdin to `provision-installed-usb.sh`
   (never argv/env/files; temp keys in `/dev/shm` 0600, shredded).
3. Every later boot: firmware → signed stage-0 → TTY password prompt
   (GRUB cryptodisk) → locked menu → kernel/initramfs from ciphertext →
   manifest + dm-verity verify → SYSTEM unlock via keyfile → squashfs ro
   + tmpfs overlay. Wrong password: retries with delay, then poweroff.
   No rescue shell, no Normal fallback from failed Secure unlock.

## Files

- `marock-first-boot-wizard.sh` — TTY wizard (strength gate, TPM2/recovery/
  persistence choices, DESTROY confirmation).
- `provision-installed-usb.sh` — GPT + ESP/BOOT/SYSTEM/PERSIST provisioning
  to `--image FILE` or `--device /dev/sdX` (dry-run default; device needs
  `--execute --confirm-destroy=<device>` + root).
- `make-gpt.py` — stdlib GPT writer (no sfdisk/parted dependency).
- `grub-pbkdf2-hash.py` — GRUB `password_pbkdf2` hash without
  grub-mkpasswd-pbkdf2 (600k iterations default).
- `security-policy.json` — v5 armor defaults shipped into encrypted BOOT:
  immutable verified root, no runtime package installs, signed
  anti-rollback updates, AppArmor/seccomp, no admin by default, USBGuard,
  IOMMU strict, egress-deny + Anti-Chupón, amnesia/no-swap, lockdown,
  signed modules, IMA measurement, sysctls. Enforcement is in the
  initramfs/kernel/firewall/LSM layers; this file is the shared contract.
  No signature-antivirus theater.

## Honest limits

- Without `--stage0-dir` (signed stub from Agents 05/06) the ESP is
  **not bootable**; provisioning says so and writes a warning README.
  The embedded-config reference copy on the ESP is never trusted — the
  trusted copy is embedded in the signed GRUB binary.
- Populating the BOOT filesystem needs root + device-mapper (true on the
  target at first boot). This workspace VM has no dm_mod, so here only
  `--allow-test-params --skip-boot-population` test images can be built:
  GPT/LUKS headers/menu-lock/policy are real and verified, BOOT fs is
  intentionally empty, KDF is weak, artifact is labeled `test_params`.
- TPM2 sealing enrollment itself runs on the target
  (`systemd-cryptenroll`, PCR policy Agents 07/08); the wizard enforces
  the mandatory recovery slot and records the exact follow-up.
- Single key consequence: boot password + USB = full boot. Persistence
  is the deliberate exception (own passphrase).
- Firmware/hardware compromise (AMD PSP, Wi-Fi firmware) and coercion
  are outside software armor (THREAT_MODEL.md).
