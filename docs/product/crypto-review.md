# Marock Linux — Crypto Review (productization 08/30)

Scope: LUKS2 parameters, keyfile handling, Duress PIN PBKDF2,
killswitch encrypted log (ChaCha20+HMAC), passphrase policies,
recovery flows. Code: `apps/rootfs/usr/local/lib/marock/{encryption,
persistence,duress,killswitch}.py`, first-boot wizard
(`build/installer/initramfs-overlay/usr/bin/marock-wizard`),
`build/installer/provision-installed-usb.sh`, `marock-secure-unlock`.

Method: code read + **experimental verification with real
cryptsetup 2.7.0** on throwaway LUKS2 images (not just unit mocks).

## Critical bugs found and FIXED

### 1. Changing the boot password left the old one valid AND broke GRUB
BOOT has two slots with the same passphrase: slot 0 PBKDF2 (GRUB
cryptodisk cannot do Argon2id) and slot 1 Argon2id. The old code ran
one plain `luksChangeKey`. Experimentally verified consequences:
- only ONE slot changed; **the old passphrase still opened the
  volume** via the other slot;
- the changed slot was silently converted to Argon2id, so **GRUB
  could no longer unlock BOOT** — next Secure boot would fail.

Fix (`encryption.change_boot_password`, same pattern in
`persistence.change_passphrase`): enumerate keyslots from
`luksDump --dump-json-metadata`, test each slot with the old
passphrase (`open --test-passphrase --key-slot N`), change every
matching slot with `--key-slot` while **preserving its exact KDF**
(type, hash, iterations / Argon2id memory+parallelism+time), then
verify old is rejected everywhere and new opens. Recovery slots
(different passphrase) are untouched. Verified end-to-end against a
real LUKS2 image: slots `['0','1']` changed, KDFs preserved
(`0: pbkdf2, 1: argon2id`), old rejected, new opens.

### 2. Recovery slot could not recover a forgotten boot password
The wizard/provisioner added the recovery passphrase only to SYSTEM,
but the SYSTEM keyfile lives inside encrypted BOOT — without the
boot password you never reach it. The GUI `add_recovery` also used
the default Argon2id, which GRUB cannot use at the first prompt.
Fix: recovery passphrase now gets a **PBKDF2 slot on BOOT**
(GRUB-usable, sha512, iter-time 2000) in wizard, provisioner and
GUI backend, plus the existing Argon2id slot on SYSTEM.

### 3. Wizard GRUB menu had no lock
`write_boot_grub_cfg` claimed a locked menu but emitted no
`superusers`/`password_pbkdf2` (the provisioner path had it).
Fix: wizard generates the hash (PBKDF2-HMAC-SHA512, 64-byte salt,
600k iterations — same as provisioner; python3 via stdin if present,
else openssl kdf) and emits `--unrestricted` entries + superuser
lock. If neither tool exists in the initrd it warns loudly; the menu
still sits inside encrypted BOOT, so this is defense-in-depth, not
the primary barrier. **Needs a Lenovo/QEMU boot to confirm which
path the real initrd takes.**

### 4. Persistence unlock could mkfs over data
`unlock()` ran `mkfs.ext4` whenever blkid reported no TYPE — also
true for a corrupted/foreign filesystem. Fix: `wipefs -n` signature
check; any signature at all → refuse. First-use init (wizard formats
LUKS but not the inner fs) still works on a truly blank mapper.

### 5. Duress PIN could be silently replaced
`setup()` overwrote an existing PIN with no authentication — anyone
with a live session could disable duress/erase before seizure.
Fix: replacing requires the current PIN. Trivial PINs refused
(`123456`, sequences, repeats). KDF iterations floor enforced on
verify so a tampered config cannot downgrade the work factor.

### 6. Killswitch log MAC did not cover the header
Tampering `v`/`kdf`/`iters`/`cipher` was not authenticated, envelope
fields were not strictly validated, and enc/mac keys were raw halves
of the PBKDF2 output. Fix: MAC over canonical header + salt + nonce
+ ciphertext (encrypt-then-MAC), strict validation (version, KDF,
cipher, iters 600k–5M, salt 16 B, nonce 12 B, MAC 32 B, base64
`validate=True`), labelled HMAC domain separation for enc/mac keys.
Note: key derivation changed, so logs written by the previous build
are unreadable — acceptable pre-release, must not happen after 1.0
without a migration path. ChaCha20 implementation verified against
the RFC 8439 §2.3.2 block-function vector; counter starts at 1,
96-bit random nonce per write, 16-byte salt, PBKDF2-HMAC-SHA256
600k (OWASP). Key/log temp files are now created 0600 atomically
(no chmod-after-write window).

## Reviewed and found sound

- **LUKS2 params**: `aes-xts-plain64`, key-size 512 (AES-256-XTS),
  Argon2id 512 MiB / parallel 4 / iter-time 3000 for SYSTEM,
  PERSIST and BOOT slot 1; PBKDF2-HMAC-SHA512 iter-time 2000 for the
  GRUB slot. Persistence `luksFormat` now also pins cipher/key-size/
  hash explicitly instead of trusting cryptsetup defaults.
- **SYSTEM keyfile**: 64 bytes from `/dev/urandom`, travels as extra
  initrd cpio inside encrypted BOOT, never on cmdline, shredded
  after unlock. Experimentally verified cryptsetup LUKS keyfiles are
  binary-safe (no newline truncation — that concern applies to
  passphrase prompts, not `--key-file`).
- **Passphrase transport**: 0600 temp keyfiles everywhere, never
  argv, zeroed+unlinked; full-write loops added. Wizard reads with
  echo off, umask 077, tmpfs workdir, shreds key files.
- **Passphrase policy** (now uniform: wizard, encryption,
  persistence): ≥14 chars, 3+ classes or 20+ chars, case-insensitive
  denylist, anti-repetition. Provisioner floor raised 12 → 14.
- **Duress storage**: salted PBKDF2-HMAC-SHA256 600k, 16-byte salt,
  constant-time compare, 5-fail/15-min lockout persisted. PIN
  minimum stays 6 by product decision; 8+ recommended in UI copy —
  a 6-digit PIN's offline resistance rests entirely on the 600k
  iterations if the config file leaks.
- **Erase paths**: label re-verified immediately before
  `cryptsetup erase`, unique-device requirement, typed `BORRAR`
  confirmation for persistence erase.

## Remaining risks / honest limits (not fixed here)

1. **No header backup / anti-rollback**: LUKS header destruction =
   data loss (by design for erase; accidental corruption has no
   recovery). Consider offering encrypted header backup export.
2. **Single-key design**: boot password opens BOOT, whose keyfile
   opens SYSTEM. Compromise of the one password = everything.
   Mario's explicit choice; documented, not a bug.
3. **GRUB PBKDF2 slot is the weakest KDF** (iter-time 2000, no
   memory hardness) — inherent to GRUB cryptodisk. Offline attack
   cost is bounded by passphrase entropy; the 14-char/3-class floor
   matters. Argon2id slot does not help against an attacker who
   targets the PBKDF2 slot.
4. **Duress is app-level**, config in amnesic /etc unless persistence
   unlocked; lockout can be reset by reboot without persistence.
5. **Killswitch log key** lives in daemon memory + tmpfs key file
   for the shutdown unit; root compromise in-session exposes it.
6. **Entropy at first boot**: keyfile from `/dev/urandom` in
   initramfs; modern kernels seed from UEFI/bootloader, but this
   has not been measured on the Lenovo.
7. **No TPM2 sealing yet, no Secure Boot/MOK claim, dm-verity +
   signed manifest not enforced** — unchanged from the final
   auditor's NO-GO for "stable" claims. Crypto here is sound
   plumbing, not a certified product.
8. GUI passphrase fields, daemon socket auth and AppArmor are
   covered by the parallel security-audit agent, not this review.

## Tests

New `tests/apps/test_crypto_review.py` (12 tests): both-slot change
with KDF preservation, recovery slot is PBKDF2, policy denylist,
persistence policy parity + explicit cipher + mkfs refusal, duress
trivial-PIN + replace-requires-current, killswitch roundtrip /
header tamper / strict envelope / wrong passphrase / RFC 8439
vector. Existing `test_modules.py` updated for the new behavior
(trivial PIN fixture, per-slot change). Real-cryptsetup integration
verified manually as described above; not in CI (needs loop/file
LUKS, no root in container for device-mapper — file-backed
`--test-passphrase`/`luksChangeKey` do work unprivileged and could
be added to CI later).
