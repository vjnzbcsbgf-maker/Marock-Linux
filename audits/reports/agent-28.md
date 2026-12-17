# Agent 28 — Documentation Engineer — Report

## Files changed
- `docs/installation.md` (new, 263 lines): download, ISO verification
  (GPG signature + SHA-256 + out-of-band fingerprint), live USB creation
  (Linux `dd`, Windows/macOS raw-image note), Secure Mode provisioning onto a
  separate target USB (ESP + LUKS2 system + optional separate LUKS2
  persistence), MOK enrollment/verification/removal, first-boot checklist,
  update procedure.
- `docs/recovery.md` (new, 257 lines): golden rules (stop writing, image
  first), forgotten passphrase, LUKS header backup/restore, boot failures
  (USB not listed, Secure Boot rejection, MokManager, passphrase loop,
  dm-verity/manifest failure, Normal vs Secure divergence, hang after
  unlock), persistence problems, Anti-Chupón alarms, re-provision criteria,
  bug-report contents.
- `audits/reports/agent-28.md` (this report).
- No other paths touched. No git commit/push. No apt installs.

## Implementation details
- Docs written in English per `docs/BASELINE.md` rule ("Docs in English;
  README will be bilingual EN/ES").
- Bound to baseline artifact model: ISO = transport/live, integrity by
  SHA-256 + signed metadata, **not encrypted**; Secure Mode only from the
  installed layout (ESP FAT32 + LUKS2 system with squashfs/dm-verity/signed
  manifest + optional separate persistence); user-chosen passphrase, Argon2id;
  encryption ≠ authentication stated in both docs.
- Honest warnings included: prototype remaster breaks upstream Secure Boot
  signatures, no Secure Boot claim without enrolled MOK; forgotten passphrase
  = data lost, no backdoor/escrow/reset; header backup + old passphrase
  unlocks even after passphrase change/removal; ESP unencrypted; no
  protection vs compromised firmware/malicious hardware/observed typing;
  Anti-Chupón never bypasses Tor or carrier billing.
- Exact release filenames, provisioning-tool name, and key fingerprints are
  **not invented**: docs use `<version>` placeholders and point to
  `releases/` release notes as the source of truth, with a stop-if-missing
  rule.
- Lenovo IdeaPad keys stated as "typically F12 boot menu / F2 setup,
  confirm in manual" (hotkey mode varies), not as a guarantee.

## Tests executed
- Read `docs/BASELINE.md` and `AGENT_OWNERSHIP.md`; confirmed owned paths and
  that target files did not pre-exist.
- Web-checked (search): Lenovo IdeaPad BIOS/boot keys (F2/F12), Tails ISO
  verification practice (`sha256sum -c`, `gpg --verify`), cryptsetup header
  backup/restore semantics and warnings.
- `wc -l -c`: installation.md 263 lines / 12907 bytes; recovery.md 257 lines
  / 13075 bytes.
- `grep -nE 'TODO|FIXME|password123|BEGIN .*PRIVATE|ghp_|sk-'` on both docs:
  no matches ("no placeholders/secrets found").
- Code-fence balance: installation.md 6 fences (3 blocks), recovery.md 4
  fences (2 blocks) — even, no unclosed blocks.
- Referenced paths `docs/BASELINE.md` and `releases/` exist in the tree.
- `git status` not applicable: working tree is not yet a git repository
  (expected; integration is the Chief's).

## Test results
All checks above passed with the real output quoted. No boot, provisioning,
MOK enrollment, or header-restore was executed on hardware — these are
documentation procedures, not tested runs, and the docs say so where it
matters (experimental status, fail-closed expectations).

## Known limitations
- Provisioning-tool name, exact release filenames, MOK certificate filename,
  and key fingerprints are placeholders pending Agents 04/06/10/29 outputs;
  Chief must reconcile names before release or the docs will misdirect users.
- MOK enrollment flow assumes shim+MokManager; if the final boot chain
  differs (Agent 05/06), section 5 of installation.md needs revision.
- No screenshots; MokManager/firmware screens vary by vendor/firmware.
- English only (per baseline); Spanish user docs depend on the bilingual
  README decision, not yet extended to `docs/`.

## Remaining risks
- Users skipping out-of-band fingerprint verification — mitigated by making
  it the load-bearing step in both docs, but not eliminable by documentation.
- Users disabling Secure Boot instead of enrolling MOK and still believing
  they have Secure Boot protection — explicitly warned against; residual
  risk remains.
- Header backups stored with the stick or unencrypted — warned; a backup +
  old passphrase is equivalent to the data.
- Placeholder drift: if release artifact names differ from the patterns used
  here and nobody updates the docs, verification steps fail closed (safe but
  confusing) rather than open.
