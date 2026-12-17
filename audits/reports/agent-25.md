# Agent 25 — Red-Team Validation Engineer: report

## Files changed (only owned paths)
- `audits/red-team.md` — validation plan, threat cases, test matrix RT-01..RT-18, rules of engagement, findings, limitations.
- `tests/red-team/redteam.py` — executable fixture harness (RT-01..RT-13).
- `tests/red-team/net_bypass_guest.sh` — guest-only network-bypass probes (RT-14), dry-run by default.
- `tests/red-team/qemu_boot_recovery.sh` — OVMF/QEMU boot + recovery-boot checks (RT-15/16), `--dry-run`.
- `tests/red-team/README.md` — how to run, requirements, honesty notes.
- `audits/reports/agent-25.md` — this report.

## Implementation details
- Defensive tests against our own fixtures only; temp-dir artifacts,
  per-run throwaway passphrases (deleted with fixtures), no host changes,
  no external traffic (network case inside an empty netns).
- Manifest cases build a real fixture tree (ESP files + real squashfs via
  mksquashfs), sign a canonical manifest with a throwaway Ed25519 key
  (openssl), and attack it via Agent 09's reference verifier
  `tests/boot-integrity/verify_manifest.py`: tampered hash, corrupted and
  truncated squashfs, rollback counter, unlisted ESP plant, wrong key,
  corrupt-then-restore recovery.
- LUKS2 fixture (32 MiB file, aes-xts-plain64, Argon2id with test-only
  reduced iter-time): wrong/correct passphrase, payload-tamper
  non-detection (RT-09, by design), header backup/restore (RT-12).
- dm-verity fixture via veritysetup format/verify with corrupted copy.
- Guest/QEMU scripts: `set -euo pipefail`, shellcheck-clean, dry-run
  defaults, read-only toward the image under test.

## Tests executed and real results
`python3 tests/red-team/redteam.py` → **13/13 passed, rc=0** (~17 s):
RT-01 valid manifest PASS; RT-02 tampered manifest rejected (bad
signature); RT-03/RT-04 corrupted/truncated squashfs rejected (hash
mismatch); RT-05 rollback rejected; RT-06 unlisted ESP file rejected;
RT-07 wrong-key signature rejected; RT-11 corrupt manifest rc=1 →
restored backup rc=0; RT-08 wrong passphrase rejected, correct accepted;
RT-09 payload tamper undetected by LUKS alone (expected, documented);
RT-12 both headers destroyed → unlock fails → header restore rc=0 →
unlock OK; RT-10 verity valid verifies, corrupted fails; RT-13 netns has
no route/DNS (nft syntax check blocked by container netlink seccomp,
reported in output, not faked).
Also: `shellcheck tests/red-team/*.sh` clean; `net_bypass_guest.sh`
dry-run rc=2 (no traffic); `qemu_boot_recovery.sh --dry-run
--secure-boot` rc=0; missing ISO correctly rc=2.

## Findings
1. LUKS2 secondary header auto-recovers single-header corruption
   (verified); RT-12 destroys both headers to exercise backup restore.
2. LUKS2 gives confidentiality, not integrity (RT-09): release depends on
   initramfs enforcing signed manifest + dm-verity before mount.
3. `nft --check` cannot run in this container (netlink blocked).

## Known limitations
- No ISO/installed-layout image exists yet: RT-14..RT-18 (guest bypass,
  QEMU boot, Secure Boot/MOK, Lenovo hardware, persistence isolation) are
  scripted/documented but not executed. No `/dev/kvm` here (TCG only).
- Fixture manifest uses a placeholder verity root hash; end-to-end
  verity→manifest→initramfs binding must be re-tested on the first image.
- Passing RT-01..RT-13 proves the verifier specification, not yet the
  boot path (Agent 07 initramfs must enforce identical checks).

## Remaining risks
- Initramfs not yet proven to fail closed on every RT-02..RT-07 condition.
- Guest network bypass (RT-14) unproven until first bootable image.
- Secure Boot claim unproven without signed UKI + enrolled MOK (RT-16).
- Recovery UX (header/manifest backups) depends on Agents 10/28 docs and
  installer actually creating those backups.
