# Agent 06 — Bootloader Engineer — Report (2026-12-16)

## Files changed (only owned paths)
- `boot/grub/grub.cfg.in` — reviewed template, single hand-edited source.
- `boot/grub/grub.cfg` — rendered ISO profile (default=Normal, timeout=10).
- `boot/grub/generate-grub-cfg.sh` — generator (`set -euo pipefail`, shellcheck-clean).
- `boot/grub/check-grub-cfg.sh` — structural validator; full parse if `grub-script-check` exists.
- `boot/grub/README.md` — menu, trust boundaries, GRUB/LUKS2 limits, initramfs contract.
- `audits/reports/agent-06.md` — this report. No git commit/push, no apt.

## Implementation details
- **Secure Mode** (installed USB only): chainloads signed UKI
  `/EFI/marock/marock.efi` (kernel+initramfs+embedded cmdline authenticated
  under Secure Boot with enrolled MOK). Absent UKI (ISO) → chainload fails →
  back to menu; never silently downgrades to Normal.
- **Normal Mode**: upstream-compatible Tails 7.x entry — `/live/vmlinuz`,
  `/live/initrd.img`, `boot=live config live-media=removable nopersistence
  noprompt timezone=Etc/UTC splash noautologin module=Tails`, upstream
  hardening set (`slab_nomerge … spec_store_bypass_disable=on
  systemd.condition_needs_update=no`), runtime-probed `FSUUID=${rootuuid}`
  via `probe --fs-uuid`. Upstream integrity mechanisms preserved untouched.
- **Advanced submenu**: Secure kernel+initrd fallback (menu title warns the
  initrd is NOT signature-verified), Normal troubleshooting (upstream
  `noapic noapm nodma nomce nolapic nomodeset nosmp vga=normal`), UEFI setup,
  reboot, power off. 7 `menuentry` lines total.
- **No secrets**: generator refuses secret-like arguments, validates the
  LUKS2 system-partition UUID (identifier, not a secret), refuses overwrite
  without `--force`, supports `--dry-run`; checker fails on
  `passphrase=|password=|keyfile=|cryptkey=|marock.pass`, unresolved
  placeholders, and any GRUB LUKS unlocking (`cryptomount`/`insmod luks`).
- **Initramfs contract (Agent 07)**: `marock.mode=secure
  marock.system_uuid=<UUID> marock.require_verity=1
  marock.require_manifest=1`; all-zero UUID (ISO profile) must fail closed.
- **GRUB/LUKS2 limits documented** in README: GRUB cryptodisk does LUKS2
  only with PBKDF2 — **no Argon2id** — so GRUB unlocking would force a
  weaker key slot (rejected); GRUB has no dm-verity/manifest verification;
  ESP + cmdline are public; GRUB password/`e`-editing is not a security
  boundary vs ESP tampering (signed UKI is), so no GRUB password is set.

## Tests executed / results (real output)
- `shellcheck generate-grub-cfg.sh check-grub-cfg.sh` → clean; `bash -n` → OK.
- `./generate-grub-cfg.sh --output grub.cfg` → `wrote grub.cfg (profile=iso default=1 timeout=10)`.
- `./check-grub-cfg.sh grub.cfg` → 11/11 structural checks `ok` (Secure UKI,
  Normal, upstream params, module=Tails, FSUUID probe, Secure contract,
  timeout, default, no secrets, no placeholders, GRUB never unlocks LUKS,
  balanced braces 11 pairs); `SKIP grub-script-check not installed here`.
- Installed profile dry-run → `set default=0`, Secure line carries the given
  `marock.system_uuid=123e4567-…` + verity/manifest requirements.
- Negative tests, all correctly exit 1: installed without UUID; invalid
  UUID; `--passphrase=…` refused as secret-like; overwrite without `--force`;
  `--timeout 999` out of range.
- Checker on a copy with injected `passphrase=` → `FAIL no secret
  parameters`, exit 1 (detection works).

## Known limitations
- **No full GRUB parse**: `grub-script-check`/`grub2-script-check` absent in
  this VM and apt is forbidden; validation is structural only. Required
  before release: `grub-script-check` on a Debian host + QEMU/OVMF boot test
  + Lenovo IdeaPad L340-15API hardware test (Agents 09/26/27).
- Upstream hardening flags copied from Tails 7.x-era `grub.cfg` (public
  forum/source excerpts), not yet diffed against verified 7.19 source —
  Agent 02 to confirm; template must be updated if upstream changed them.
- Normal Mode initrd is not Secure-Boot-verified (upstream property too);
  remastered ISO breaks upstream SB signatures without enrolled Marock MOK.
- UKI itself is not built here (Agents 05/08); Secure entry is inert until
  a signed UKI exists at `/EFI/marock/marock.efi`.

## Remaining risks
- Menu-editing attack on Normal/fallback entries if Secure Boot is off or
  MOK not enrolled — mitigated only by the signed-UKI Secure path; must be
  stated in user docs (Agent 28), not hidden.
- Partition UUID in cmdline makes a USB recognizable (fingerprinting);
  accepted, documented in README.
- If Agent 07's initramfs does not enforce fail-closed on verity/manifest/
  zero-UUID, Secure Mode claims collapse — cross-agent test required.
