# Agent 04 — Build Infrastructure Engineer — report

Date: 2026-12-16. Scope: `build/` + this report only. No git commit/push,
no apt. Downloads in `.cache/` (gitignored), outputs in `build/out/`
(gitignored).

## Files changed (all new)

- `build/config.env` — pins: Marock 0.1.0-prototype, Tails 7.19 amd64,
  ISO SHA-256/size, IDF + signing-key URLs, key fingerprint,
  `SOURCE_DATE_EPOCH=1796688000` (2026-12-08, env-overridable).
- `build/Makefile`, `build/README.md`
- CI contract wrappers: `build/fetch-tails.sh`, `build/verify-tails.sh`,
  `build/remaster.sh`
- `build/scripts/`: `common.sh`, `fetch-verify.sh`, `remaster.sh`,
  `verify-reproducible.sh`, `inspect-iso.sh`, `make-grub-entries.py`,
  `make-isolinux-entries.py`, `make-overlay-cpio.py`
- `build/installer/`: `marock-first-boot-wizard.sh`,
  `provision-installed-usb.sh`, `make-gpt.py`, `grub-pbkdf2-hash.py`,
  `security-policy.json`, `README.md`

## Implementation

### 1. Fetch + verify official Tails 7.19 (executed for real)

- IDF `https://tails.net/install/v2/Tails/amd64/stable/latest.json`
  fetched; version/SHA-256/size must match `config.env` pins or the build
  refuses (silent upstream re-release cannot slip in).
- ISO downloaded resumably (`.part`, atomic promotion only after size +
  SHA-256 pass), then OpenPGP `.iso.sig` verified in an isolated
  `GNUPGHOME` against `tails-signing.key` with pinned primary fingerprint
  `A490D0F4D311A4153E2BB7CADBB802B258ACD84F` (`VALIDSIG` required).
- Real result: `.cache/tails-amd64-7.19.iso`, 1,897,570,304 bytes,
  SHA-256 `6c5dc826088a08f08bfa8515a6abda64be46e8b0ad6ffb7231eb0f016c5098d5`,
  OpenPGP VALID. Manifest `.cache/tails-7.19-verification.json`.
  Idempotent re-run skips download; `verify-tails.sh` re-verifies offline.

### 2. Deterministic remaster (executed for real)

- Refuses input whose SHA-256 != pin. Injects `/marock/` payload
  (manifest with per-file SHA-256, README, hook stub, verbatim
  `initramfs/` copy, verbatim `build/installer/` copy).
- Appends Marock Normal / Secure (experimental) / First-Boot Setup
  entries to both `grub.cfg` copies (UEFI) and `/isolinux/live64.cfg`
  (BIOS — upstream ISO boots BIOS via isolinux, a fact found by
  inspecting the real ISO). Entries clone the first upstream
  kernel/initrd/append lines exactly (incl. `proc_mem.force_override=ptrace`,
  absent from Agent 06's mirrored config) and add only `marock.mode=*`.
  Upstream entries untouched. Agent 06's full `boot/grub/grub.cfg` is
  neither appended (complete config, own defaults, placeholder system
  UUID) nor substituted — Chief integration decision, flagged below.
- xorriso boot-image replay; staging modes/timestamps normalized;
  injected-file + volume dates pinned to `SOURCE_DATE_EPOCH`.
- Upstream ISO is **not isohybrid** (verified: no MBR/GPT system area,
  El Torito BIOS isolinux + EFI tree in ISO9660). Replay preserves that
  structure exactly; isohybrid+GPT-ESP conversion is not silently bundled
  (boot-regression risk, needs its own boot-tested change).
- `--append-initramfs-overlay` (experimental, off by default): appends a
  deterministic cpio.gz with the `/marock` payload to the upstream initrd
  (kernel concatenates initramfs archives). Payload present early, not
  yet executed — live-boot wiring is Agent 07.
- Real result via CI contract wrapper:
  `build/out/marock-linux-0.1.0-prototype-experimental-amd64.iso`,
  1,897,725,952 bytes,
  SHA-256 `5daa9c10a6d205893716fec464890e9a0a361d115c4160ce16a212958a919d37`,
  plus `.sha256` + `.build.json` (workflow artifact patterns satisfied).

### 3. Reproducibility (executed for real)

- Pre-installer code: three builds bit-identical
  (`778705e5…`, `make repro` REPRODUCIBLE).
- Final code (installer + setup entry): `make repro` A = B =
  `5daa9c10a6d205893716fec464890e9a0a361d115c4160ce16a212958a919d37`,
  identical to the contract-wrapper build — three bit-identical ISOs.
- Scope: same-host/same-toolchain. Cross-host (other xorriso versions)
  unproven; CI run will be the second data point. Note the workflow
  `SOURCE_DATE_EPOCH` was corrected by the Chief to match 2026-12-08;
  env override is honored and recorded in the manifest either way.

### 4. Encrypted boot + first-boot wizard + provisioning (v2–v5)

- `marock-first-boot-wizard.sh`: TTY wizard before OS boot; single boot
  password twice, echo off, strength gate (≥14 chars + 3 classes, or
  ≥20-char 3+-word passphrase; denylist), recovery slot offer (mandatory
  if TPM2 sealing chosen), persistence opt-in with own passphrase,
  DESTROY confirmation. Passphrases piped on stdin only.
- `provision-installed-usb.sh`: GPT (stdlib `make-gpt.py`, no
  sfdisk/parted needed) with ESP FAT32 stage-0 stub slot, BOOT LUKS2
  (PBKDF2 slot `--iter-time 2000` calibrated on the machine running it —
  the target Lenovo via wizard — plus Argon2id slot, same passphrase),
  SYSTEM LUKS2 Argon2id with random 64-byte keyfile slot (keyfile staged
  only inside encrypted BOOT, 0600, shredded from tmpfs), optional
  recovery slot, optional PERSISTENCE own passphrase. BOOT staging:
  kernel/initramfs (from `--payload-from-iso`), locked GRUB menu
  (`superusers` + `password_pbkdf2` 600k iterations via
  `grub-pbkdf2-hash.py`, entries `--unrestricted`, no rescue shell),
  `security-policy.json` (v5 armor defaults), stage-0 embedded-config
  reference rendered with the real BOOT LUKS UUID.
- Device mode guarded: root + `--execute --confirm-destroy=<device>` +
  not-mounted + size checks. Dry-run default everywhere.

### 5. CI contract (v6)

Wrappers match the workflow exactly (`--version/--out`, `--version/--dir`,
`--tails-iso/--channel/--out`); version must equal pin. Bare `--dry-run`
on all five harness-flagged scripts prints plan with defaults, exits 0,
touches nothing. SC2154s fixed by initializing wizard variables.

## Tests executed / real results

- `shellcheck build/*.sh build/scripts/*.sh build/installer/*.sh` — clean.
- Harness: `marock_test.py shellcheck` → `[PASS] 46 script(s), 0 findings`;
  `marock_test.py dry-run` → `[PASS] 15 dry-run(s), 0 failed, 31 skipped`.
- Bare `--dry-run` on fetch/verify/remaster/wizard/provision — all exit 0.
- Real download + IDF + SHA-256 + OpenPGP — VALID (above).
- Offline `verify-tails.sh --version 7.19 --dir .cache/` — SHA + PGP VALID.
- Real remaster via contract wrapper — ISO + `.sha256` + `.build.json` (above);
  `inspect-iso.sh` shows El Torito BIOS image, `/marock/installer/*`,
  both grub.cfg files; Marock entries present in GRUB + isolinux menus.
- Wizard end-to-end (stdin test mode, `--allow-test-params`, small sizes,
  recovery slot on, persistence off): provisioned test image; GPT header
  CRC ok; BOOT LUKS2 header shows pbkdf2 + argon2id slots, label
  `marock-boot`; correct passphrase accepted, wrong rejected
  (`--test-passphrase`); ESP FAT32 lists README + `stage0-embedded.cfg`;
  menu-lock hash verifies against boot password; keyfile shredded from
  staging. Test image deleted after verification.
- Python helpers unit-checked: grub/isolinux entry cloning on real
  upstream configs; overlay cpio deterministic (identical SHA-256 twice);
  grub PBKDF2 hash generate+verify.
- Reproducibility final code: REPRODUCIBLE, A=B=`5daa9c10…` (above).

## Known limitations

- Remaster breaks upstream Secure Boot signatures; Secure Boot claim
  needs signed UKI + enrolled MOK (Agents 05/08). ISO is not and cannot
  be LUKS-encrypted; Secure Mode entry on ISO is a labeled prototype
  marker — real Secure Mode is the installed layout.
- No signed stage-0 stub yet (`--stage0-dir` from Agents 05/06): ESP
  provisioned without it is explicitly NOT bootable.
- This VM has no device-mapper (`luksOpen` fails: dm_mod unavailable), so
  BOOT filesystem population is untested here; only test-params images
  with empty BOOT fs. Population code path runs on target at first boot.
- TPM2 sealing enrollment not executed here (target-only
  `systemd-cryptenroll`); wizard enforces mandatory recovery slot and
  records the follow-up. PCR policy is Agents 07/08.
- Boot testing (QEMU/OVMF, USB, Lenovo) is Agents 09/26/27; this layer
  guarantees structural validity + reproducibility, not a booted desktop.
- Signing key first fetched from tails.net over HTTPS (TOFU); fingerprint
  pinned thereafter — cross-check independently before release.
- Payload copies `initramfs/` as-is at build time; concurrent edits by
  other agents change the ISO hash (manifest records per-file hashes).

## Remaining risks / for the Chief

1. Agent 06 full `grub.cfg` vs appended-entries integration decision
   (placeholder UUID + missing `proc_mem.force_override=ptrace` in mirror).
2. Isohybrid/GPT-ESP conversion if USB-from-ISO boot is required —
   separate boot-tested change; Tails' own answer is the `.img`.
3. First GitHub Actions run is the cross-host reproducibility test;
   compare its ISO SHA-256 with `5daa9c10…` (same epoch + payload).
4. Wizard execution context on the installer medium (initramfs pre-OS vs
   live-session TTY) needs Agent 07 wiring; payload + boot entry exist.
