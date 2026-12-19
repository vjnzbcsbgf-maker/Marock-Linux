# Marock Linux — Crypto Review (productization 08/30)

Status refreshed 2026-12-18 (95-agent pass + audit-300). This is an
internal code review, **not** an external audit; 0.3.0-experimental
is not "stable" and no claim below should be quoted as certification.

Scope: LUKS2 parameters, keyfile handling, Duress PIN PBKDF2,
killswitch encrypted log (ChaCha20+HMAC), passphrase policies,
recovery flows. Code: `apps/rootfs/usr/local/lib/marock/{encryption,
persistence,duress,killswitch}.py`, first-boot wizard
(`build/installer/initramfs-overlay/usr/bin/marock-wizard`),
`build/installer/provision-installed-usb.sh`, `marock-secure-unlock`.

Method: code read + **experimental verification with real
cryptsetup 2.7.0** on throwaway LUKS2 images (not just unit mocks).

## Threat → mechanism → honest limit

| Threat | Mechanism | Limit (do not oversell) |
|---|---|---|
| Stolen/lost powered-off stick, offline brute force | LUKS2 AES-256-XTS; BOOT PBKDF2-HMAC-SHA512 (GRUB slot) + Argon2id slot; SYSTEM/PERSIST Argon2id 512 MiB | Attacker targets the **weakest** slot: GRUB's PBKDF2 has no memory hardness, and a recovery passphrase adds a second, possibly weaker, way in. Passphrase entropy is the real bound; ≥14 chars/3 classes is a floor, not a guarantee |
| Tampered SYSTEM partition (written without boot password) | dm-verity tree + Ed25519-signed manifest v2, verified fail-closed in Secure unlock | Signing key is per-install inside encrypted BOOT: proves "unchanged since provisioning", **not** official origin; password holder can re-sign; no anti-rollback floor yet |
| Evil maid: ESP/grub.cfg/initrd swapped to capture the password | Guided MOK flow exists; Secure Boot authenticates Tails shim/GRUB/kernel | **Open (G-01):** `protected=false`; grub.cfg/cmdline/initrd/squashfs are not authenticated until a MOK-signed chain is enrolled and proven on the Lenovo |
| Malicious process as uid 1000 disarming protections | One-time presence code (90 s, bound to action+params+uid+pid), GUI→tty delivery | **Reopened (G-04):** code previously travelled the session bus (BecomeMonitor-capturable); not closed until real-bus test + GNOME/Lenovo evidence |
| Old data on a reused USB readable inside encrypted partitions | Whole-partition zero overwrite before `luksFormat`, readback + signature post-check (G-32) | Logical overwrite only: flash wear-leveling may retain unreachable cells; unassigned space (~50 GiB) not wiped by default. Not a physical secure-erase guarantee |
| Coercion at unlock | Duress PIN (≥6, PBKDF2 600k, escalating lockout, fsync'd counter) | App-level only: not a LUKS slot, no decoy volume, config presence reveals Marock use; without unlocked persistence the config/lockout live in amnesic /etc and reset on reboot |
| Plausible deniability | — | **Not offered.** Partition labels/LUKS headers visibly reveal Marock (G-22); never claim otherwise |
| Cold boot / DMA / root compromise in session | Keyfile shredded after unlock, secrets never on cmdline/argv, 0600 temp files | Shred on tmpfs does not guarantee RAM pages are wiped (G-14); a live, unlocked session is out of scope — code running as `amnesia` can read unlocked persistence |
| Malicious/compromised download or update | Tails ISO pinned by SHA-256 + OpenPGP; update tooling fail-closed | **Open (G-03):** no Marock release key exists; Marock downloads/updates are not authenticated by Marock yet |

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
   unlocked; the lockout counter is fsync'd so a power cut cannot
   reset it mid-session, but without persistence a reboot starts
   from the amnesic config again. It is not a LUKS slot and there
   is no decoy volume.
9. **Recovery passphrase = second weakest link.** Every extra slot
   is another offline target: BOOT security is min(boot password,
   recovery passphrase) against the PBKDF2 slot. The recovery
   passphrase must meet the same ≥14-char policy and be stored
   offline; a weak recovery passphrase silently downgrades the
   whole single-key design.
5. **Killswitch log key** lives in daemon memory + tmpfs key file
   for the shutdown unit; root compromise in-session exposes it.
6. **Entropy at first boot**: keyfile from `/dev/urandom` in
   initramfs; modern kernels seed from UEFI/bootloader, but this
   has not been measured on the Lenovo.
7. **dm-verity is now enforced in Secure Mode in code** (wizard
   builds the hash tree + Ed25519-signed manifest v2;
   `marock-secure-unlock` verifies signature and full tree
   fail-closed before exposing the squashfs). Honest limits: the
   signing key is **per-install** and lives inside encrypted BOOT,
   so it authenticates SYSTEM against writes made without the boot
   password, but the password holder can extract it and re-sign,
   and it proves nothing about official origin. There is no
   authenticated anti-rollback floor yet, no TPM2 sealing, and the
   guided MOK flow reports `protected=false` until a MOK-signed
   chain exists — enrolling a MOK today authenticates only
   shim/GRUB/kernel from Tails, not `grub.cfg`/cmdline/initrd/
   squashfs. Release signing tooling is fail-closed but **no real
   offline release key exists yet** (G-03 open), so downloads remain
   unauthenticated by Marock. No physical Lenovo Secure-boot
   evidence exists for this chain. NO-GO for "stable" stands.
8. GUI passphrase fields, daemon socket auth and AppArmor are
   covered by the parallel security-audit agent, not this review.

## Audit-300 corrections touching crypto/secret transport (2026-12-18)

- **G-04 REOPENED — presence code must never travel the session
  bus.** The one-time code (90 s, bound to action+params+uid+pid)
  was delivered in the body of `org.freedesktop.Notifications.Notify`
  on `/run/user/{uid}/bus`, with a comment claiming other session
  clients could not eavesdrop. False: default `session.conf` allows
  eavesdrop and `BecomeMonitor` is available to the session uid
  (`dbus-monitor --session` needs no privilege); verifying bus peer
  and notification owner does not detect monitors. A compromised
  uid-1000 process could monitor, request e.g. `camera_set` or
  `firewall_set normal`, capture the code and return it from its
  own pid — the uid+pid binding favours the attacker. Code in tree
  now tries the verified Marock GUI first, then tty, and sends the
  notification only as a code-less alert. **Not closed** until: a
  real session-bus test attempts `BecomeMonitor` as uid 1000 and
  proves the code uncapturable, stale tests expecting the old
  channel are updated, and GNOME-on-Lenovo evidence shows a usable
  channel (or fail-closed when none delivers). Rule going forward:
  no secret of any kind (codes, passphrases, key material) on the
  session bus, ever.
- **G-32 — plaintext remanence inside the encrypted partitions.**
  `wipe_partition_signatures` used to zero only the first/last
  16 MiB; `luksFormat` does not encrypt unwritten sectors, so old
  plaintext on a reused stick stayed raw-readable inside
  BOOT/SYSTEM/PERSIST (PERSIST worst: never opened after format),
  contradicting the wizard summary. Code in tree now overwrites
  the whole partition with zeros before `luksFormat`, with direct
  readback (start/middle/end) and signature post-checks; a seeded-
  interior regression test passes locally. Honest limits: logical
  overwrite only — flash wear-leveling may retain unreachable old
  cells, so this is not a physical secure-erase guarantee for a
  used stick; unassigned space outside the partitions (~50 GiB on
  the reference Kingston) is **not** wiped by default and may hold
  recoverable data — that must be an explicit option or a warning
  before CREATE, never a silent promise. QEMU seeded-pattern and
  real-Kingston timing evidence still pending.
- **G-31 — Secure died on the real layout (FAT UUID).** The
  installer-fallback block demanded a long UUID for MAROCKLIVE,
  but MAROCKLIVE is FAT32 (`mformat -N 4d41524c`), so blkid reports
  `4D41-524C` and Secure always failed closed after full
  verification. Code in tree accepts the FAT `XXXX-XXXX` form
  (without widening the LUKS/ext UUID check) and blocks every
  MAROCKLIVE present; the test stub now returns `4D41-524C` and
  requires success (installer suite 38 OK / 1 skipped, 2026-12-18).
  Still pending: QEMU re-run and physical Lenovo Secure boot on the
  real provisioned layout — code+unit fixed, not hardware-proven.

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
