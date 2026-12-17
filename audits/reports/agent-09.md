# Agent 09 — Boot Integrity Auditor: report

## Files changed (only owned paths)
- `audits/boot-integrity.md` — independent audit: trust-root analysis,
  attack-surface table (ESP, GRUB cfg, kernel, initramfs, manifest,
  dm-verity, LUKS2, rollback, evil-maid, Normal Mode, boot secrets) with
  attack / required mitigation / residual risk per surface, findings F-1..F-6.
- `tests/boot-integrity/verify_manifest.py` — reference verifier (executable
  spec for Agents 07/08): Ed25519 signature over exact manifest bytes checked
  before parsing → anti-rollback counter → verity root-hash binding →
  per-file SHA-256 (ESP binary, grub.cfg, kernel, initramfs, squashfs) →
  unlisted-ESP-file rejection. Fail-closed, exit 1 on any failure.
- `tests/boot-integrity/test_tamper.sh` — 12 tamper cases, synthetic layout,
  ephemeral key, temp dir only.
- `tests/boot-integrity/test_verity.sh` — real `veritysetup format/verify`
  on files, byte-flip tampering.
- `tests/boot-integrity/README.md` — what each test proves / does not prove.
- `audits/reports/agent-09.md` — this report.

## Implementation details
- Manifest format specified: canonical JSON (sorted keys), fields `format`,
  `version`, monotonic `counter`, `verity_root_hash`, `files` map
  (path → SHA-256) covering ESP + boot + system artifacts; detached Ed25519
  signature (`openssl pkeyutl -rawin`), public key pinned in initramfs.
- Key audit conclusions: (F-1 ⛔) hash-checking `grub.cfg` in initramfs is
  detection after execution — Secure Mode needs signed UKI/embedded config;
  (F-2 ⛔) a loose unsigned initramfs voids all downstream guarantees since
  it holds the pinned key and passphrase prompt; (F-3) anti-rollback is only
  as strong as where the minimum counter is stored (TPM NV needed);
  encryption ≠ authentication stated throughout; without MOK enrollment the
  trust root is the user's pre-boot ISO verification, nothing more.

## Tests executed (real output, this VM)
`shellcheck test_tamper.sh test_verity.sh` → clean.
`./test_tamper.sh` → `tamper tests: 12 passed, 0 failed` (valid accepted;
altered manifest, tampered squashfs/kernel/initramfs/grub.cfg, rollback,
attacker re-signing, planted ESP binary, missing kernel, wrong verity root
all rejected exit 1; restored layout accepted).
`./test_verity.sh` → `verity tests: 4 passed, 0 failed` (untouched verifies;
1 flipped byte in data → exit 2; in hash tree → exit 2; wrong root → exit 1).

## Known limitations
- Synthetic fixtures + ephemeral keys; no real UKI/Secure Boot/TPM/Lenovo
  hardware in this VM, so firmware enforcement (F-1/F-2/F-3 fixes) is
  specified and logic-tested, not demonstrated. Hardware test list is in
  `audits/boot-integrity.md`.
- Kernel dm-verity device-open needs root — only file-level
  `veritysetup format/verify` exercised.
- Agents 05–08 artifacts did not exist yet; audit is the requirement spec
  and must be re-run against their real outputs before release.

## Remaining risks
- Signing-key compromise = total break (custody/rotation: Agents 08/29, F-4).
- Evil-maid firmware/hardware implants and passphrase capture at the
  keyboard are unsolvable in software; documented, not mitigated.
- Weak user LUKS passphrase remains offline-brute-forceable at Argon2id cost.
- Normal Mode has no runtime integrity; relies on user verifying ISO
  SHA-256/signature pre-boot.
