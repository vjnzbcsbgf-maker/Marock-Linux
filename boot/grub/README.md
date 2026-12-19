# Marock Linux — GRUB bootloader configuration

Owner: Agent 06 (Bootloader Engineer). Binding context: `docs/BASELINE.md`.

## Files

| File | Purpose |
|---|---|
| `grub.cfg.in` | Reviewed template; the only hand-edited config source |
| `generate-grub-cfg.sh` | Renders `grub.cfg` for the `iso` or `installed` profile |
| `grub.cfg` | Rendered ISO-profile config (Normal Mode default) |
| `check-grub-cfg.sh` | Structural validation; full parse if `grub-script-check` exists |
| `esp-manifest.sh` | Offline ESP integrity manifest (generate/verify, fail-closed on modified/missing/extra files) |
| `test-esp-manifest.sh` | Tamper-detection tests for `esp-manifest.sh` |
| `test-grub-cfg.sh` | Generator/checker regression tests (decimal timeout, zero-UUID refusal, commented entries, ranges/duplicates) |

```sh
./generate-grub-cfg.sh --dry-run                                   # ISO profile, preview
./generate-grub-cfg.sh --profile installed \
    --system-uuid <LUKS2-system-partition-UUID> \
    --output /path/to/ESP/boot/grub/grub.cfg                      # installed USB
./check-grub-cfg.sh grub.cfg
```

## Menu and trust boundaries

1. **Marock Secure Mode** (installed USB only) — chainloads the signed UKI
   `/EFI/marock/marock-secure.efi` (the name `make-stage0.sh` installs; a mismatch here made Secure fail closed on every boot). Kernel, initramfs and embedded command line are
   one signed PE binary, so under Secure Boot (shim → GRUB → UKI, Marock MOK
   enrolled) all three are authenticated. The initramfs then prompts for the
   passphrase, unlocks the LUKS2 system partition (Argon2id), verifies the
   dm-verity root hash against the signed manifest, and fails closed on any
   mismatch. On the transport ISO the UKI is absent, chainloading fails, and
   GRUB returns to the menu — Secure Mode never silently downgrades.
2. **Marock Normal Mode** — upstream-compatible Tails live boot: same
   `/live/vmlinuz`, `/live/initrd.img`, live-boot parameters, hardening flags
   and runtime-probed `FSUUID=${rootuuid}` as upstream Tails 7.x. Integrity
   is the published ISO SHA-256 + signed release metadata and, where keys are
   enrolled, Secure Boot verification of GRUB and kernel. Honest limit: in
   this classic layout the separate initrd is **not** signature-verified by
   shim/GRUB (true upstream too). Remastering breaks upstream Secure Boot
   signatures unless a Marock MOK is enrolled.
3. **Advanced / troubleshooting** — Secure kernel+initrd fallback (same
   `marock.*` initramfs contract, but initrd unauthenticated: explicitly
   labeled in the menu), Normal troubleshooting entry (upstream
   `noapic … nomodeset nosmp` set), UEFI setup, reboot, power off.

Default entry: Normal on the ISO profile, Secure on the installed profile.

## Why GRUB never unlocks LUKS2 here (hard limits)

- **GRUB cannot do Argon2id.** GRUB's cryptodisk supports LUKS1 and, since
  2.06, LUKS2 containers — but only with **PBKDF2** key derivation. The
  memory-hard Argon2i/Argon2id KDF that Marock mandates for the system
  partition (baseline) is not implemented in GRUB. Unlocking in GRUB would
  force adding a weaker PBKDF2 key slot, downgrading offline-attack
  resistance for everyone. Rejected by design.
- **GRUB has no dm-verity and no manifest verification.** It can check PGP
  signatures on files (`check_signatures`) only with keys embedded in the
  GRUB image, which is not the Secure Boot chain and does not authenticate a
  root filesystem. Integrity of the system image belongs to the initramfs
  (verity + signed manifest), not the bootloader menu.
- **The ESP is plaintext and the command line is public.** Anything in
  `grub.cfg` or on the kernel command line is readable by anyone holding the
  USB and later via `/proc/cmdline`. Therefore: no passphrase, keyfile,
  key material or password hash ever appears here. The generator refuses
  secret-like arguments; the checker fails on secret-like parameters. The
  only per-install value is the LUKS2 partition UUID — an identifier, not a
  secret (it is visible in the LUKS header anyway), though it does make a
  given USB recognizable; that is accepted and documented.
- **GRUB menu editing (`e`) is not a security boundary.** An unauthenticated
  local user can edit entries unless a GRUB superuser password is set, and
  that password hash would sit on the plaintext ESP where anyone can delete
  it from `grub.cfg`. Real protection is Secure Boot + signed UKI with an
  embedded command line (Secure Mode), which makes edited parameters
  irrelevant because the UKI ignores GRUB-supplied ones. We deliberately do
  not set a GRUB password: it adds recovery pain, protects nothing against
  ESP tampering, and could lock the owner out.

## Contract with the initramfs (Agent 07)

Secure fallback/UKI command line carries exactly:
`marock.mode=secure marock.system_uuid=<UUID> marock.require_verity=1
marock.require_manifest=1` plus the upstream hardening set. The initramfs
must prompt for the passphrase, unlock with Argon2id, verify verity +
manifest, and fail closed. If `marock.system_uuid` is the all-zero UUID
(ISO profile), it must refuse to boot Secure Mode.

## Evil-maid / ESP integrity

The ESP is plaintext and `grub.cfg` is unsigned today, so an attacker with
temporary physical access can edit it and fake the passphrase prompt
(R-01/FA-01). A hash check inside `grub.cfg` itself would prove nothing
(self-referential, and GRUB script cannot capture `hashsum` output). The
real defenses, in order: Secure Boot + enrolled MOK + signed GRUB with
embedded config; GRUB `check_signatures` with an embedded key; TPM2/PCR as
an added layer; and — available today — offline verification of the whole
ESP against a trusted manifest with `esp-manifest.sh` before typing the
boot passphrase on a USB that was left unattended. Full analysis and user
procedure: `docs/product/evil-maid.md`.

## Known limitations

- `esp-manifest.sh` fails closed on an empty ESP, an empty/truncated
  manifest, and non-regular entries (fifo/socket/device): a wiped ESP
  must never verify as "ok (0 files)".
- No `grub-script-check` in this workspace VM: syntax was validated
  structurally (see `check-grub-cfg.sh`), not with a full GRUB parse. Run
  `grub-script-check grub.cfg` on a Debian host and boot-test in QEMU/OVMF
  and on the Lenovo IdeaPad L340-15API before release.
- Upstream hardening flags are copied from the Tails 7.x-era `grub.cfg`;
  Agent 02 must diff them against the verified 7.19 source and this template
  must be updated if upstream changed them.
- Secure Boot claims hold only with a signed UKI and enrolled Marock/MOK
  key; without enrollment this menu provides no boot authentication.
