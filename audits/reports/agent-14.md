# Agent 14 — Persistence Security Engineer — Report

## Files changed (only owned paths)
- `persistence/README.md` — design (new)
- `persistence/marock-persistence-provision.sh` — provisioning script, executable (new)
- `persistence/persistence.conf.example` — opt-in feature template (new)
- `audits/reports/agent-14.md` — this report

No git commit/push, no apt, no secrets.

## Implementation details
- **Separate partition:** optional LUKS2 persistence partition (`MarockData`
  ext4 inside), independent of ESP + LUKS2 system partition + verity tree;
  system reinstall/wipe and persistence wipe do not affect each other.
- **Distinct passphrase** from the system passphrase, with rationale
  (boot ≠ data exposure, independent rotation/backup). Honest limit: the
  provisioner cannot verify distinctness (it never sees the system
  passphrase) — enforced by UX copy/user responsibility, not a fake check.
- **Tails compatibility decision:** Normal Mode preserves upstream Tails
  Persistent Storage untouched; Secure Mode does **not** reuse it and never
  auto-unlocks it (coupling to unaudited upstream machinery, system-level
  persisted state, cross-mode exposure). Migration = future explicit manual
  tool. Cost (two volumes) documented.
- **Allowlist features, default off:** Documents, Downloads, GnuPG, SSH,
  TorBrowserBookmarks (bookmarks only). Never persisted: Wi-Fi/MAC state,
  browser profile/history/cookies, shell history, `/etc`, packages, boot
  config, swap/hibernation, logs.
- **Isolation/leak prevention:** locked by default, amnesic session without
  unlock; allowlist bind mounts only, unknown config keys ignored+logged;
  `nosuid,nodev,noexec,noatime`; nothing on volume executed/sourced by root;
  no swap/hibernation/caches on volume; mandatory LOCKED/UNLOCKED indicator
  + warn-on-save-outside-feature; clean `cryptsetup close` at shutdown; no
  recovery key/escrow, header-backup guidance.
- **Provisioner:** `--dry-run` is the default (plan only). `--apply` requires
  root + typing the exact device path; refuses non-block devices, whole
  disks (TYPE≠part), mounted devices (checked again before writing),
  <512 MiB, and pre-existing filesystem/LUKS without `--force-wipe`.
  Passphrase only via cryptsetup's own prompt — never argv/env/file.
  Params: LUKS2, Argon2id, iter-time 5000, aes-xts-plain64, 512-bit key,
  SHA-512 (Agent 10's `docs/encryption.md` wins if it differs).

## Tests executed / results (real output)
- `shellcheck marock-persistence-provision.sh` → clean (`SHELLCHECK_OK`).
- No `--device` → usage + `error: --device is required`, exit 1.
- `--device /dev/null` → `error: not a block device: /dev/null`, exit 1.
- LUKS2 parameter validation on a throwaway 64 MiB file image in /tmp
  (random keyfile, shredded after): `LUKS_FORMAT_OK`, `luksDump` shows
  Version 2, Label `MarockData`, Cipher `aes-xts-plain64`, 512 bits,
  PBKDF `argon2id`, Hash `sha512`; `isLuks` OK. Note: Argon2id benchmarking
  at iter-time 5000 took ~28 s wall on this VM — unlock latency on the
  target Lenovo must be measured; consider lower iter-time if UX suffers.
- Positive dry-run/apply on a real partition **not tested**: this VM exposes
  no `/dev` nodes for partitions (`/dev/vd*`, `/dev/loop*` absent) and
  `mknod` is not permitted. Exact proving test: on a Debian host / the
  Lenovo, run dry-run then `--apply` on a spare USB partition, unlock,
  mount, write/read a file, close, verify wrong passphrase fails and the
  system partition still boots with persistence locked/absent.

## Known limitations
- Design + provisioner only: no Welcome Screen/unlock UX, no bind-mount
  implementation, no `persistence.conf` parser, no migration tool yet.
- Distinct-passphrase rule not machine-enforceable as designed.
- GPT partitioning of the whole USB is the installer's job (Agents 03/10).
- ext4 metadata/journal inside LUKS is encrypted at rest but visible while
  unlocked; no deniability claims.

## Remaining risks
- User reuses system passphrase for persistence → boot coercion/observation
  exposes data (mitigation: installer copy + strength guidance).
- Malicious `persistence.conf` if parser is ever privileged/buggy → parser
  must be unprivileged, strict, size-capped, fail-closed (specified).
- Feature creep (persisting `/etc`, Wi-Fi, browser profile) eroding Secure
  Mode guarantees → exception process with Agents 14+24 specified.
- Argon2id latency/memory on low-end hardware; header backup mishandling.
- Cross-mode confusion: users expecting Tails volume in Secure Mode.
