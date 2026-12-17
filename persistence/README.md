# Marock Linux — Encrypted Persistence (Agent 14)

Status: phase 1–3 design + provisioning tool. **Not yet integrated** into the
initramfs/Welcome Screen; nothing here claims a booted, tested persistence
session. See `audits/reports/agent-14.md` for limits.

## 1. Layout: persistence is separate from the system

Installed Marock USB (per `docs/BASELINE.md`):

```
ESP (FAT32)            shim/GRUB/UKI, signed manifest      [plaintext, integrity only]
LUKS2 system partition verified squashfs + dm-verity tree [passphrase A]
LUKS2 persistence part. user data only                     [passphrase B ≠ A]
```

- Persistence is its **own LUKS2 partition** (suggested GPT name
  `MAROCK_PERSIST`, filesystem label `MarockData`), never a directory or
  overlay inside the system partition, and never part of the squashfs/verity
  tree. Reinstalling/upgrading the system must not touch it; wiping it must
  not affect boot.
- **Distinct passphrase.** The persistence passphrase must differ from the
  system passphrase. Rationale: (a) unlocking the OS to boot must not by
  itself unlock user data — a coerced/observed boot passphrase, or a session
  where persistence stays locked, remains possible; (b) the two can be rotated
  and backed up independently; (c) compromise of one header/keyslot does not
  imply the other. The provisioner cannot compare passphrases (it never sees
  the system one, by design) — this is enforced by UX copy + user
  responsibility, stated honestly, not by a fake check.
- LUKS2 parameters (provisioner defaults, aligned with Agent 10's domain;
  if Agent 10's `docs/encryption.md` differs, that document wins and this
  script's constants must be updated): `--type luks2 --pbkdf argon2id
  --iter-time 5000 --key-size 512 --cipher aes-xts-plain64 --hash sha512`,
  no keyfile, no embedded/shared secret, passphrase read only by
  `cryptsetup`'s own prompt (never argv, env, log, or file).
- Inner filesystem: ext4 (same family as Tails Persistent Storage, journal
  helps after abrupt USB removal; noatime at mount). Minimum recommended
  partition size 2 GiB; provisioner refuses < 512 MiB.

## 2. Compatibility decision: Tails Persistent Storage

**Decision: do not reuse Tails Persistent Storage in Marock Secure Mode.
Preserve it untouched in Normal Mode.**

| | Normal Mode | Marock Secure Mode |
|---|---|---|
| Persistence | Upstream Tails Persistent Storage, unmodified | Marock persistence partition only |
| Tails volume present on same USB | Used as upstream intends | **Ignored, never auto-unlocked** |
| Migration | — | Explicit, manual, user-initiated copy (future tool), never silent |

Why not reuse: (1) Tails persistence is bound to the Tails USB layout and
Welcome Screen / `tails-persistence` machinery; grafting it into the Secure
Mode boot path couples our trust boundary to upstream internals we do not
control and have not audited; (2) its feature set persists system-level state
(e.g. NetworkManager connections, additional software, dotfiles) that
contradicts Secure Mode's minimal-writable-surface goal; (3) sharing one
volume between two boot modes means a compromise or misconfiguration in one
mode silently exposes data in the other. Honest cost: users must maintain two
volumes if they use both modes, and there is no automatic migration yet.
That cost is preferable to a false compatibility claim.

## 3. What may persist (allowlist, opt-in per feature)

Default: **nothing persists.** Each feature is enabled explicitly in
`persistence.conf` on the encrypted volume (see `persistence.conf.example`),
mirroring Tails' granular model but with a shorter list:

- `Documents`, `Downloads` (user files)
- `GnuPG`, `SSH` (keys; mounted only on request)
- `TorBrowserBookmarks` (bookmarks only — not profile, history, or cookies)
- `Electrum`/`Bitcoin`-style app data: **not in v1** (needs per-app audit)

Explicitly **never** persisted in Secure Mode: NetworkManager/Wi-Fi secrets
and MAC-randomization state, browser profile/history/cookies, shell history,
system configuration (`/etc`), installed packages, kernel/boot config,
swap/hibernation images, logs. If a future feature needs one of these, it
requires a written exception reviewed by Agents 14 + 24.

## 4. Isolation and accidental-leak prevention

1. **Locked by default.** Boot never requires persistence; the session runs
   fully amnesic (tmpfs home) if the user skips unlocking. Unlock is a
   separate, explicit post-boot action, so "booted" ≠ "data exposed".
2. **Allowlist bind mounts only.** Only directories named in
   `persistence.conf` are bind-mounted into the session; the volume root is
   never exposed wholesale, and unknown entries in the config are ignored
   and logged (fail-closed), not honored.
3. **Mount hardening.** Volume mounted `nosuid,nodev,noexec,noatime`;
   per-feature binds inherit restrictions where the app allows (exceptions,
   e.g. GnuPG agent sockets, documented per feature). No setuid binaries can
   persist and run.
4. **No write path to the system.** Persistence mounts never overlap the
   read-only squashfs or the tmpfs overlay's system paths; nothing on the
   volume is executed, sourced, or parsed as config by root at boot. The
   single parsed file (`persistence.conf`) is data-only, strict-format,
   size-capped, parsed unprivileged.
5. **Leak channels closed by omission:** no swap on the volume, no
   hibernation, no thumbnail/cache directories persisted, no core dumps to
   persistent paths. Session caches live in tmpfs and die at shutdown
   (Agent 12/13 domains; this design depends on them).
6. **Clear state indication.** UI must show a persistent, unambiguous
   "Persistence: LOCKED / UNLOCKED (features: …)" indicator; saving a file
   outside an enabled feature must warn that it will be lost, rather than
   silently writing to tmpfs (the classic accidental-loss *and* false-
   confidence failure).
7. **Clean lock on shutdown.** Unmount + `cryptsetup close` before poweroff;
   abrupt removal is treated as a crash (ext4 journal replay on next unlock,
   LUKS header unaffected). No plaintext key material is written anywhere;
   the volume key lives only in kernel memory while unlocked.
8. **Backups are the user's.** Header backup (`cryptsetup luksHeaderBackup`)
   is offered at provisioning time with a warning that the backup + passphrase
   = full access; Marock stores no recovery key and no escrow. Forgotten
   passphrase = unrecoverable data, stated in the installer copy.

## 5. Provisioning

`marock-persistence-provision.sh` — **dry-run by default**; destructive work
requires `--apply` plus typing the exact device path as confirmation.
It refuses: non-block devices, mounted devices, devices < 512 MiB, and
devices already containing a filesystem/LUKS header (unless `--force-wipe`
is also given). It never accepts a passphrase as an argument.

```sh
./marock-persistence-provision.sh --device /dev/sdX3            # plan only
sudo ./marock-persistence-provision.sh --device /dev/sdX3 --apply
```

Partition creation itself (GPT layout of the whole USB) belongs to the
installer (Agents 03/10); this tool formats an existing, dedicated partition.

## 6. Open integration points (not done here)

- Welcome Screen / unlock UX and the locked/unlocked indicator (Agents 03/07).
- Bind-mount implementation + `persistence.conf` parser with tests.
- Migration tool from Tails Persistent Storage (manual, audited copy).
- Header-backup flow in the installer; passphrase-strength guidance.
- Hardware test on the Lenovo IdeaPad L340-15API with a real USB stick.
