# Encryption — LUKS2 BOOT / SYSTEM / persistence

> **Status: 0.3.0-experimental, not stable, not externally audited.**
> The shipped wizard provisions LUKS2 BOOT (PBKDF2 GRUB slot +
> Argon2id slot, same single boot passphrase) and LUKS2 SYSTEM
> (Argon2id, random 64-byte keyfile stored only inside BOOT).
> dm-verity + signed-manifest verification **is** enforced
> fail-closed in the Secure path in code, but the signing key is
> **per-install** (inside encrypted BOOT), so it does not prove
> official Marock origin; no offline release key exists yet and
> release checksums are unsigned. Physical Lenovo Secure-boot
> evidence is still pending. See `docs/product/grietas.md`
> (G-01/G-02/G-03/G-32) and `README.md` honest limits. The
> parameter contract enforced by code and tests
> (`tests/apps/test_luks_params.py`) is `docs/product/luks.md`;
> this document is the design overview and must not contradict it.

Scope: the **installed Marock USB** only, per `docs/BASELINE.md`.
The installer image itself is not (and cannot be) LUKS-encrypted
and still boot; it is protected by SHA-256 checksums (unsigned
today). Encryption is **not** authentication: content integrity
comes from dm-verity + the signed manifest, never from LUKS alone
(AES-XTS is malleable).

## Layout (provisioned stick, same USB as the installer)

```
USB stick
├── p1  ESP (FAT32, plaintext): shim/GRUB — firmware must read it
├── p2  MAROCKLIVE (FAT32, plaintext): installer / Normal Mode live
├── p3  MAROCK-BOOT    LUKS2: vmlinuz, initrd, SYSTEM keyfile cpio,
│                      locked GRUB menu, per-install verity signing key
├── p4  MAROCK-SYSTEM  LUKS2 (label marock-system): squashfs +
│                      dm-verity tree + signed manifest v2
└── p5  MAROCK-PERSIST optional LUKS2, own passphrase, off by default
```

Only ESP + MAROCKLIVE are plaintext. ESP `grub.cfg`/kernel/initrd
are editable without an enrolled MOK chain (G-01, evil-maid), so
Secure Boot today authenticates only the Tails shim/GRUB/kernel —
not Marock's boot files. Everything the initramfs trusts after
unlock must still pass verity/manifest verification, fail-closed
(poweroff, no silent fallback to Normal Mode or MAROCKLIVE).

## LUKS2 parameters (summary; contract in `docs/product/luks.md`)

All volumes: LUKS2, `aes-xts-plain64`, 512-bit key (2× AES-256),
`--hash sha512`, explicit sector size. No Marock open path passes
`--allow-discards` and no persistent discard flag is set (discards
leak which blocks are in use); that is a property of Marock's own
`cryptsetup open` calls, not a guarantee about external tools
(e.g. udisks/GNOME) a user might unlock persistence with. KDFs use **deterministic floors**,
never `--iter-time` calibration in production paths — calibration
benchmarks the provisioning CPU, so a slow/throttled machine would
mint a permanently weaker slot:

| Volume / slot | KDF | Parameters | Sector |
|---|---|---|---|
| BOOT slot 0 (boot passphrase, GRUB cryptodisk) | PBKDF2-HMAC-SHA512 | 2,000,000 iterations fixed | 512 |
| BOOT slot 1 (same passphrase, initramfs) | Argon2id | 512 MiB, t=4, p=4 | 512 |
| SYSTEM slot 0 (random 64-byte keyfile in BOOT) | Argon2id | 512 MiB, t=4, p=4 | 4096 |
| Recovery slots (optional, BOOT/SYSTEM) | as in `luks.md` | same floors | as volume |
| Persistence (own passphrase) | Argon2id | 512 MiB, t=4, p=4 | 4096 |

Honest consequence: BOOT's effective offline-attack KDF is
PBKDF2 (GRUB cannot do Argon2id; an attacker attacks the weakest
slot accepting the passphrase). Do not market this as
"Argon2id-encrypted boot". Passphrase entropy still dominates:
the wizard enforces ≥14 chars with denylist/class-or-phrase gate.
The one legacy exception, `encryption/luks2/provision-system-partition.sh`
(not the installer path), still calibrates with `--iter-time` and
warns below a 256 MiB actual-memory floor; aligning it is a
documented follow-up in `luks.md`.

Secrets are never passed on a kernel command line or argv (visible
in `/proc/*/cmdline`): passphrases via console prompt / `0600`
tmpfs key files, the SYSTEM keyfile via an extra initrd cpio from
inside BOOT, shredded after unlock. The wizard gates on CRNG
readiness (`/dev/random` read) before generating key material.

## Key slots

- **BOOT:** slot 0 PBKDF2 + slot 1 Argon2id, both the single boot
  passphrase typed once (GRUB prompt; initramfs reuses it).
  Optional recovery slot at the same PBKDF2 floor.
- **SYSTEM:** slot 0 is the random 512-bit keyfile — whoever opens
  BOOT reads it, so SYSTEM adds no protection beyond BOOT against
  a passphrase holder; it protects the payload if SYSTEM alone is
  copied. Optional offline recovery slot (Argon2id floor).
- **Persistence:** own passphrase, separate from the boot
  passphrase, off by default.

No TPM-sealed slot: the USB is meant to boot on more than one
machine. `luksKillSlot`/`luksChangeKey` rotate passphrases without
re-encrypting the payload — the volume key is unchanged, so if the
volume key itself may be exposed, only full re-provisioning or
`cryptsetup-reencrypt` helps. Existing sticks keep their old
calibrated parameters until re-provisioned or re-keyed.

## Remanence: reused sticks (G-32)

`luksFormat` only writes the header; unwritten sectors keep prior
plaintext readable raw, outside the encryption. The wizard
therefore overwrites each whole BOOT/SYSTEM/PERSIST partition with
zeros before formatting (identity-checked, fsync + cache flush,
direct readback start/middle/end, signature post-check; interior
pattern regression test passes locally). Limits, stated in the
wizard summary before `CREATE`:

- Logical overwrite only: flash wear-leveling may retain old
  cells unreachable from the host. Not a physical secure-erase
  guarantee; for a stick that held sensitive data, use a new
  stick or vendor secure-erase.
- Unassigned space outside those partitions is **not** touched
  and may retain recoverable old data.
- Full overwrite adds minutes on slow USB. QEMU pattern test and
  Kingston/Lenovo wipe timing are still pending evidence.
- **Exception — persistence created later from the GUI does not
  wipe.** `persistence.py:create()` appends a new partition in free
  space and runs `luksFormat` + `mkfs.ext4` only, with no whole-
  partition overwrite, so prior plaintext in that extent's
  unwritten sectors can survive readable raw, exactly the G-32
  failure mode. The wizard path and the standalone
  `persistence/marock-persistence-provision.sh` (which overwrites
  the whole partition with verified readback) do not have this
  gap. Until the GUI path wipes too, on a reused stick that held
  sensitive data create persistence in the wizard or with the
  standalone provisioner, or use a new stick; do not claim the
  GUI-created volume was sanitized.
- **GUI persistence erase is header crypto-erase only.**
  `persistence.py:erase()` runs `cryptsetup erase`: the payload
  ciphertext stays on the stick, and a header backup taken before
  the erase plus its passphrase resurrects it. It is not an
  overwrite and not forensic erasure (same wear-leveling caveat).

## Header backup

The LUKS2 header holds the wrapped volume key. **Header backup +
any passphrase valid when it was taken = full access**, so treat
the backup as a live credential:

```sh
cryptsetup luksHeaderBackup <device> --header-backup-file marock-header.img
chmod 600 marock-header.img   # store offline, encrypted, separate from the USB
cryptsetup luksDump <device>  # record UUID + slot map with the backup
```

Take a **fresh** backup after any slot change: an old backup
resurrects old passphrases. Verify by restoring onto a *copy* and
running `cryptsetup open --test-passphrase` — never test-restore
onto the only copy.

## Recovery

1. **Forgotten boot passphrase, recovery slot exists:** unlock
   with the recovery passphrase, then rotate with
   `luksChangeKey`/`luksAddKey` at the floors in `luks.md`.
2. **All passphrases lost:** unrecoverable by design. No backdoor,
   no escrow. Re-provision; SYSTEM holds no unique user data
   (that is what persistence is for).
3. **Corrupted header, backup exists:**
   `cryptsetup luksHeaderRestore <device> --header-backup-file marock-header.img`
   (destructive to the current header; confirm device identity by
   UUID first), then unlock and re-verify dm-verity before
   trusting the content.
4. **Corrupted header, no backup:** same as (2) — re-provision.
5. **Suspected tampering:** do not "repair" in place. Boot another
   trusted system, check manifest signature + verity root hash;
   if they do not verify, re-provision from a verified image.
   Note the per-install signing key proves consistency with BOOT,
   not official origin (G-02/G-03).

## Unlock contract with the initramfs

- Find volumes by partlabel/LUKS label/recorded UUID, not `/dev/sdX`.
  MAROCKLIVE is FAT32: its blkid serial is short (`XXXX-XXXX`),
  not a long UUID — validation must accept the real FAT format
  without widening LUKS/ext UUID checks (G-31).
- Single boot passphrase at the GRUB cryptodisk prompt; initramfs
  unlocks SYSTEM with the keyfile from BOOT. Failures loop to
  poweroff — never fall back to an unverified/Normal image.
- Passphrase/keyfile never in boot arguments, logs, or persistent
  temp files; keyfile shredded after unlock (RAM wipe is not
  guaranteed — cold-boot/DMA with power on is out of scope).
- After unlock: verify manifest signature → dm-verity tree →
  mount squashfs read-only. Any failure aborts Secure Mode.

## Known limitations

- AES-XTS: confidentiality only; integrity is verity's job, and
  verity's per-install key does not authenticate official origin.
- BOOT effective KDF is PBKDF2 2M (GRUB limit); weak passphrases
  fall regardless of KDF floors.
- 512 MiB Argon2id must be free in early boot; unlocking on much
  weaker hardware is slower (floors never weaken to compensate).
- LUKS2 does not hide that an encrypted Marock volume exists
  (labels/header magic) — no plausible-deniability claim.
- ESP/MAROCKLIVE plaintext + no MOK chain: evil-maid can tamper
  boot files and capture the passphrase (G-01).
- Physical attacks (cold boot, firmware compromise, keylogging
  passphrase entry) out of scope beyond Secure Boot/MOK + verity;
  see `THREAT_MODEL.md`.
