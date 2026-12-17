# Encryption — LUKS2 system partition (Agent 10)

> **Design document.** The shipped 0.3.0-experimental wizard provisions
> LUKS2 BOOT (PBKDF2 GRUB slot + Argon2id slot) and LUKS2 SYSTEM
> (Argon2id, keyfile inside BOOT). dm-verity + signed-manifest
> enforcement and signed release metadata below are **not yet wired**;
> current checksums are unsigned. See `README.md` honest limits.

Scope: the **installed Marock USB** system partition only, per
`docs/BASELINE.md`. The ISO itself is not (and cannot be) LUKS-encrypted and
still boot; it is protected by SHA-256 checksums (target design: signed release metadata; no Marock release key exists yet, current sums are unsigned). The optional
persistence partition is a separate LUKS2 volume with its own passphrase
(Agent 14). Encryption is **not** authentication: content integrity comes from
dm-verity + the signed manifest (Agents 08/11), never from LUKS alone.

## Layout

```
USB stick
├── p1  ESP (FAT32, plaintext): shim/GRUB/UKI — integrity via Secure Boot/MOK
├── p2  LUKS2 "marock-system": verified squashfs + dm-verity tree + signed manifest
└── p3  LUKS2 persistence (optional, separate passphrase, Agent 14)
```

Only the ESP is plaintext, because UEFI firmware must read it. Everything the
initramfs trusts after unlock must still pass dm-verity/manifest verification:
AES-XTS is malleable, so a tampered ciphertext decrypts to garbage that
verity must reject (fail closed, never fall back to Normal Mode silently).

## LUKS2 parameters (fixed by `encryption/luks2/provision-system-partition.sh`)

| Parameter | Value | Justification |
|---|---|---|
| Type | LUKS2 | Authenticated header metadata (checksums), Argon2id, online re-encryption, tokens; LUKS1 has none of these. |
| Cipher | `aes-xts-plain64` | Standard for disk encryption; XTS is designed for sector-addressable storage. No integrity — see above. |
| Key size | 512 bits | XTS uses two independent keys: 2× AES-256. |
| Hash | `sha512` | Keyslot digest/AFsplit hash; cost is negligible next to Argon2id. |
| Sector size | 4096 bytes | Matches modern USB flash erase/page geometry and dm-crypt's efficient path; requires kernel ≥ 4.12-era dm-crypt (Tails 7.19 ships 6.12). Fewer, larger crypto units than 512 B. |
| KDF | Argon2id | Memory-hard, side-channel-resistant variant; LUKS2 default and the current best practice for offline-attack resistance. |
| Argon2id memory | 512 MiB (`--pbkdf-memory 524288` KiB) | Far above the OWASP floor for Argon2id (19 MiB) while still unlockable in initramfs on a 4 GiB machine alongside the kernel/initramfs. cryptsetup's own default ceiling is 1 GiB; 512 MiB leaves headroom for low-RAM hardware. |
| Argon2id parallelism | 4 threads | Target hardware (Ryzen 7 3700U: 4 cores) and most x86_64 laptops; more threads than cores only adds contention during early boot. |
| Argon2id time target | 3000 ms (`--iter-time 3000`) | cryptsetup benchmarks the machine at format time and picks iterations to hit ≈3 s unlock. Acceptable once per boot; expensive at scale for offline guessing. Note: iterations are calibrated on the *provisioning* machine — a much slower machine will take proportionally longer to unlock. `--pbkdf-memory` is a **ceiling**: on a slow CPU cryptsetup calibrates actual memory *down* to hit the time target (measured in this workspace VM: 381160 KiB actual vs 524288 KiB ceiling, time cost 4). The provisioning script warns if actual memory falls below a 256 MiB floor; provision on target-class hardware where possible, and always read the real values back with `luksDump`. |
| Label / subsystem | `marock-system` / `marock-secure-v1` | Lets the initramfs (Agent 07) identify the right volume by label/UUID instead of guessing device names. |
| Discards (TRIM) | **off** (no `--allow-discards`) | Discards leak which blocks are in use and can weaken forensic resistance on flash; the system partition is near-static, so the wear benefit is small. |

The passphrase is **user-chosen at install/first boot**, never embedded,
shared, or passed on a kernel command line. The provisioning script takes it
via cryptsetup's interactive prompt or a `0600` key file (`--key-file`, for
automation/tests) — never as a command-line argument, where it would be
visible in `/proc/*/cmdline`.

## Key slots

LUKS2 provides 32 slots; Marock uses at most two by policy:

- **Slot 0 — user passphrase** (created at provisioning).
- **Slot 1 — recovery passphrase** (optional but strongly recommended):
  generated at install time (e.g. 8+ diceware words), shown **once**, stored
  by the user offline (paper/password manager). Added with
  `cryptsetup luksAddKey <device>` after provisioning. Never generated or
  stored by Marock itself.

No TPM-sealed slot in phase 1–3: the USB is meant to boot on more than one
machine, and TPM binding would tie it to one Lenovo and complicate recovery.
Revisit only as an *additional* slot, never the only one (Agent 08 owns
authenticated-boot design). Unused slots stay empty; `luksKillSlot` removes a
compromised passphrase, and `luksChangeKey` rotates one without re-encrypting
the payload (the volume key is unchanged — if the volume key itself may be
exposed, only full re-provisioning or `cryptsetup-reencrypt` helps).

## Header backup

The LUKS2 header (16 MiB by default, two header areas) holds the wrapped
volume key. **Header backup + any valid passphrase = full access**, so treat
the backup file as a secret:

```sh
# at provisioning: --header-backup /path/on/encrypted/offline/media.img
cryptsetup luksHeaderBackup <device> --header-backup-file marock-header.img
chmod 600 marock-header.img   # store offline, encrypted, separate from the USB
cryptsetup luksDump <device>  # record UUID + slot map with the backup
```

Take a **fresh** backup after any slot change (add/remove/change passphrase):
an old backup resurrects old passphrases. Verify a backup by restoring it
onto a *copy* of the volume and running
`cryptsetup open --test-passphrase` — never test-restore onto the only copy.

## Recovery

1. **Forgotten user passphrase, recovery slot exists:** unlock with the
   recovery passphrase, then `luksChangeKey`/`luksAddKey` to set a new one.
2. **All passphrases lost:** unrecoverable by design. No backdoor, no escrow.
   Re-provision the system partition and reinstall the verified image — the
   system partition holds no unique user data (that is what persistence is
   for), so this loses nothing but time.
3. **Corrupted header, backup exists:**
   `cryptsetup luksHeaderRestore <device> --header-backup-file marock-header.img`
   (destructive to the current header; confirm device identity by UUID first),
   then unlock and re-verify dm-verity before trusting the content.
4. **Corrupted header, no backup:** same as (2) — re-provision.
5. **Suspected tampering:** do not "repair" in place. Boot Normal Mode/another
   trusted system, check the signed manifest and verity root hash; if they do
   not verify, re-provision from a signature-verified image.

Repurposed USB sticks: `luksFormat` only overwrites the header area; old
plaintext can remain in the payload until overwritten by the system image.
For a stick that previously held sensitive data, fully overwrite or
`blkdiscard` the partition before provisioning (slow, wears flash — installer's
choice, documented, not done silently by the provisioning script).

## Unlock contract with the initramfs (Agent 07)

- Find the volume by label `marock-system`/recorded UUID, not by `/dev/sdX`.
- Prompt on the console, unlock with Argon2id (≈3 s, 512 MiB), **limited
  retries with backoff**, then fail closed to a recovery shell that exposes
  no plaintext — never auto-fall-back to an unverified image.
- Passphrase never in boot arguments, logs, or temp files; wipe it from
  memory after `cryptsetup open` returns.
- After unlock: verify signed manifest → dm-verity root hash → mount squashfs
  read-only → tmpfs overlay (Agents 11/12). Any failure aborts Secure Mode.

## Known limitations

- AES-XTS provides confidentiality only; integrity is entirely verity's job.
- Argon2id parameters are calibrated at provisioning time; unlocking on much
  weaker hardware is slower, and 512 MiB must be free in early boot.
- 4096-byte sectors assume a modern kernel/dm-crypt; very old rescue systems
  may not open the volume.
- LUKS2 does not hide that an encrypted Marock volume exists (label, header
  magic) — no plausible-deniability claim is made.
- Physical attacks (cold boot, evil-maid with firmware compromise, keylogging
  passphrase entry) are out of scope beyond Secure Boot/MOK + verity; see
  `THREAT_MODEL.md` (Agent 24).
