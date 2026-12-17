# Agent 05 — UEFI Security Engineer — report

## Files changed (only owned paths)
- `docs/boot-security.md` — UEFI architecture shim→GRUB→UKI, Normal vs Secure
  Mode trust stories, ESP layout, Secure Boot compatibility, MOK enrollment
  step by step, firmware trust boundaries, non-protections, claim rules.
- `boot/uefi/build-uki.sh` — UKI assembly (ukify preferred, objcopy fallback
  with systemd UKI section VMAs) + optional `sbsign`; `--check-deps`,
  `--dry-run`; refuses secret-looking kernel cmdlines.
- `boot/uefi/verify-uki.sh` — section + SHA-256 check; signature via
  `sbverify` when available, else explicit UNVERIFIED + exit 1.
- `boot/uefi/generate-mok-key.sh` — offline RSA-3072 key/cert (.key 0600,
  .pem, .cer), refuses overwrite, `--dry-run`.
- `boot/uefi/README.md`, `cmdline.example`, `osrel.example`, `esp-layout.txt`.

## Implementation details
- Chain: firmware db → Microsoft-signed shim → Marock-signed GRUB (embedded
  config required, no trusted external grub.cfg) → chainloaded signed UKI
  (stub+.linux+.initrd+.cmdline+.osrel as one PE) → initramfs LUKS2 unlock +
  dm-verity manifest check (key pinned inside signed initramfs).
- No Marock Microsoft-signed shim exists in phase 1–3; practical route is a
  distro shim + Marock cert enrolled as MOK per machine (db enrollment
  documented as stronger alternative). Without enrollment there is **no**
  Secure Boot claim, stated in doc §4.1/§7 and script output.
- Remastering Tails breaks upstream signatures for modified files; doc says
  so explicitly. ESP is unencrypted by necessity; integrity from signatures,
  system confidentiality/authenticity from LUKS2 + dm-verity (separate props).

## Tests executed (real output, this VM)
- `shellcheck build-uki.sh verify-uki.sh generate-mok-key.sh` → clean
  (`SHELLCHECK_OK`).
- `./build-uki.sh --check-deps` → exit 1, correctly reports: ukify absent
  (objcopy fallback), objcopy/objdump/sha256sum present, **sbsign, sbverify,
  mokutil MISSING**. No shim/stub `.efi` found on this VM either.
- `--dry-run` build → prints exact objcopy command, writes nothing.
- Real objcopy assembly with dummy stub (`/bin/true` copy) + dummy
  kernel/initrd → produced file, SHA-256
  `e6b9de6056447f12763c07160d0ff30513c9656094fdab3c88fd339c868e9aee`;
  `verify-uki.sh` confirms `.osrel/.cmdline/.linux/.initrd` present.
  This validates section assembly only — the dummy is ELF, **not bootable**.
- `verify-uki.sh --cert dummy.pem` → "Signature: UNVERIFIED (sbverify not
  installed)", exit 1 (no false pass).
- Secret cmdline (`passphrase=…`) → refused, exit 1.
- `generate-mok-key.sh --dry-run` → prints openssl commands, creates nothing.
  No real key was generated.

## Known limitations
- No signed UKI, no shim/GRUB binaries, no MOK enrollment, and no Secure Boot
  boot have been produced/tested here: required tools are absent and apt is
  out of scope. Exact finishing test: on a host with ukify/sbsigntool/
  mokutil/shim, build+sign UKI, `sbverify` OK, enroll MOK per doc §4.2 on the
  Lenovo L340-15API (Agent 26) or OVMF secboot vars in QEMU, boot to the
  LUKS2 prompt with Secure Boot enabled, and confirm unsigned/tampered UKI
  is rejected.
- GRUB standalone/embedded-config build is Agent 06's deliverable; §2 states
  the security contract it must meet.
- No TPM measured boot / PCR policy, no anti-rollback counter in phase 1–3.

## Remaining risks
- Evil-maid MOK enrollment, compromised firmware, DMA, shim/GRUB CVEs and
  stale dbx, rollback to old signed UKIs, Microsoft CA as standing trust —
  all documented in `docs/boot-security.md` §5–§6 with procedural mitigations.
- Key custody: whoever holds the Marock signing key can sign boot code for
  every machine that enrolled the cert. Offline generation/storage and a
  revocation/re-enrollment plan are mandatory before any release claim.
