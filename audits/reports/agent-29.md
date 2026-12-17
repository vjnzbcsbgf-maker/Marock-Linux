# Agent 29 — Release Engineer — Report

## Files changed (only owned paths)
- `releases/README.md` — versioning scheme, where the ISO is published,
  release procedure, user verification steps.
- `releases/RELEASE_NOTES_TEMPLATE.md` — per-release notes template with
  mandatory honesty fields (status, Secure Boot/MOK, not-tested list).
- `releases/keys/README.md` — states plainly no real release key exists yet;
  offline key-generation/publication procedure; empty key record.
- `scripts/release/make-release.sh` — SHA-256 + `release-metadata.json`.
- `scripts/release/sign-release.sh` — detached armored GPG signatures.
- `scripts/release/verify-release.sh` — user-side verification.
- `audits/reports/agent-29.md` — this report.
No git commit/push, no apt, no real keys. The ISO never enters git
(`.gitignore` already covers `*.iso`, `*.img`, `releases/artifacts/`).

## Implementation details
- **Versioning:** Marock SemVer + pinned upstream + channel, e.g. version
  `0.1.0`, tag `v0.1.0-experimental`, ISO
  `marock-linux-0.1.0-tails7.19-x86_64.iso`, text artifacts in
  `releases/v0.1.0/`. `0.x` is never `stable` (enforced in script);
  remastered prototype builds are always `experimental`; `stable` requires
  all acceptance criteria + Agent 30 approval. Versions never reused.
- **Publication:** ISO + sums + metadata + signatures as **GitHub Release
  assets** of the `Marock-Linux` repo; only small text artifacts
  (notes/`SHA256SUMS`/`release-metadata.json`/`.asc`) are committed under
  `releases/v<X.Y.Z>/` for cross-checking. Documented the GitHub 2 GiB
  per-asset limit: if exceeded, split parts + whole-file SHA-256 or a
  dedicated host — never commit the ISO to work around it.
- **make-release.sh:** validates SemVer/upstream/channel, warns on
  non-canonical ISO filename, computes SHA-256 + size, writes deterministic
  JSON metadata (sorted keys; `SOURCE_DATE_EPOCH` honored) recording version,
  channel, upstream Tails, arch/UEFI, artifact name/size/hash, source commit,
  `signed:false`, and the BASELINE honesty note (ISO integrity-protected, not
  encrypted; Secure Boot only with enrolled MOK). `--dry-run` writes nothing.
  Never copies/modifies the ISO.
- **sign-release.sh:** requires `MAROCK_GPG_KEY_ID` and an existing secret
  key; refuses otherwise (exit 1) with instructions to label the release
  unsigned. Never generates keys. Sets `signed:true` in metadata *before*
  signing so signed content is truthful. `--dry-run` supported.
- **verify-release.sh:** recomputes SHA-256, cross-checks `SHA256SUMS` and
  metadata (filename/size/hash), verifies `.asc` signatures when present;
  missing signatures warn loudly ("hash check only, NOT authenticated") and
  fail under `--require-signatures`. Any failure → exit 1, "do not boot".
- All scripts: `set -euo pipefail`, shellcheck-clean.

## Tests executed (real, dummy artifact in /tmp, deleted after)
Dummy: 98,304-byte deterministic file named
`marock-linux-0.1.0-tails7.19-x86_64.iso` (not a real ISO),
SHA-256 `1f6ad099…82d2`.
1. `shellcheck scripts/release/*.sh` → clean (`SHELLCHECK_OK`).
2. `make-release.sh --dry-run` → printed sums+metadata, wrote 0 files, exit 0.
3. `make-release.sh` (with `SOURCE_DATE_EPOCH`, `--source-commit`) → wrote
   `SHA256SUMS` + valid JSON metadata (`jq -e` OK), exit 0.
4. `verify-release.sh` unsigned → hash+metadata OK, loud no-signature
   warnings, exit 0. With `--require-signatures` → FAIL, exit 1.
5. `sign-release.sh` without `MAROCK_GPG_KEY_ID` → refused, exit 1.
6. Invalid version `0.1` → exit 2; `0.1.0` + `stable` → exit 2.
7. Tamper test (1 byte flipped) → SHA256SUMS + metadata mismatch, exit 1.
8. Signing flow with an **ephemeral throwaway test key** in a `/tmp`
   `GNUPGHOME` (Ed25519, "TEST ONLY", deleted after; not a release key):
   `--dry-run` signed nothing; real run produced both `.asc` files and
   flipped metadata to `signed:true`; `verify --require-signatures` → all
   checks OK, exit 0. Metadata modified after signing (trailing newline) →
   signature FAIL, exit 1.
9. Cleanup verified: both `/tmp` test trees removed (`exists=no`).

## Known limitations
- No real ISO exists yet; tested only on a dummy file. The 2 GiB GitHub
  asset question must be rechecked against the real ISO size.
- No real release signing key exists; until the offline procedure in
  `releases/keys/README.md` is done, every release is unsigned and must be
  labeled so. The ephemeral test key proved the mechanics only.
- Metadata has no build-environment/provenance fields beyond source commit
  and date; reproducible-build attestation belongs with Agent 04's output
  and should be added when it exists.
- `verify-release.sh` checks signature validity against the local keyring,
  not key trust/fingerprint pinning; users must compare the fingerprint
  against `releases/keys/README.md` (documented in template/README).

## Remaining risks
- Publishing an unsigned `experimental` ISO that users mistake for signed —
  mitigated by loud warnings, template status block, and `--require-signatures`,
  but the real fix is generating the offline release key before first release.
- Hash/signature published only on the same host as the ISO would defeat
  cross-checking — mitigated by committing text artifacts in git under
  `releases/v<X.Y.Z>/`, provided the Chief follows the procedure.
- Channel inflation (`stable` before criteria + Agent 30 approval) —
  script blocks `0.x`+`stable`, but process discipline is still required.
