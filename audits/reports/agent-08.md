# Agent 08 — Cryptographic Boot Engineer: report

## Files changed (only owned paths)
- `docs/authenticated-boot.md` — design: signed manifest, verification flow,
  anti-rollback, key management, failure/recovery, explicit non-claims.
- `encryption/authenticated-boot/make-manifest.py` — canonical-JSON manifest
  generator (stdlib only): schema/marock/security versions, tails_base,
  kernel version, key_id, dm-verity root hash + geometry, squashfs/kernel/
  initramfs SHA-256.
- `encryption/authenticated-boot/sign-manifest.sh` — Ed25519 signing,
  minisign preferred / OpenSSL raw-Ed25519 fallback, dependency checks,
  refuses keys inside the repo or with group/world-readable permissions.
- `encryption/authenticated-boot/verify-manifest.sh` — fail-closed:
  signature → schema → anti-rollback (pinned minimum + floor file) →
  optional squashfs-hash and expected-root-hash cross-checks.
- `encryption/authenticated-boot/README.md`, `tests/run-tests.sh`.

## Implementation details
- Encryption ≠ integrity throughout: LUKS2 = confidentiality (malleable,
  detects nothing); signed manifest + dm-verity = authenticity/integrity
  (encrypts nothing, manifest is public); Secure Boot/MOK = boot-chain
  authenticity. None substitutes for another.
- Manifest verified from the ESP *before* the passphrase prompt; a second
  copy inside LUKS2 must byte-match; verity opened with the manifest's root
  hash; any failure stops boot with no "boot anyway" path.
- Anti-rollback via monotonic `security_version`: pinned minimum in the
  signed UKI (real enforcement) + optional floor file (only as trustworthy
  as its storage — TPM NV counter / UEFI authenticated variable required
  for strong enforcement; documented, not simulated).

## Tests executed (real output)
Disposable Ed25519 key + dummy image in `/tmp`, deleted by trap on exit;
no key material in the repo (grep for `PRIVATE KEY`: no matches).
`shellcheck` clean on all three scripts. `tests/run-tests.sh`:

```
PASS: verify-manifest.sh                       (valid round-trip + hash checks)
PASS(rejected): verify-manifest.sh             (tampered manifest)
PASS(rejected): verify-manifest.sh             (tampered system image)
PASS(rejected): verify-manifest.sh             (wrong public key)
PASS: verify-manifest.sh                       (accept v2, record floor)
PASS(rejected): verify-manifest.sh             (validly-signed v1 rollback)
PASS(rejected): verify-manifest.sh             (pinned minimum above version)
PASS(rejected): sign-manifest.sh               (world-readable private key)
passed=8 failed=0
```

Also verified `veritysetup format` works on a file image here (SHA-256,
root hash produced), grounding the manifest's root-hash field.

## Known limitations
- No `minisign` binary in this workspace: the minisign sign/verify path is
  implemented but **untested**; the tested path is OpenSSL Ed25519 (same
  primitive). Test minisign on the release host before relying on it.
- Not yet wired into initramfs (Agent 07) or verity mount (Agent 11);
  dummy root hash in tests stands in for a real squashfs verity tree.
- No real release key exists; creating/holding it offline is a decision
  for Mario/Agent 29.
- Floor-file anti-rollback is weak on attacker-writable ESP (see design §3).

## Remaining risks
- Release-key compromise ⇒ forgeable manifests with high security_version;
  mitigated only procedurally (offline key, rotation via dual-pinned UKI).
- Without enrolled MOK, the pinned public key is only as trustworthy as the
  unsigned initramfs (remastered prototype); stated in the design doc.
- Evil-maid passphrase capture is reduced (verify-before-prompt) but not
  eliminated without measured boot/TPM sealing — out of scope here.
