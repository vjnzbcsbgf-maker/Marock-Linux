# Marock Linux — Release Engineering Audit & Proposals

Agent 06/30 (productization). Scope: versioning, changelog, release notes,
artifact naming, checksums/signing, workflow proposals.
**Workflow file was read only — nothing here edits it.** Mario pastes
workflow changes himself (Muse GitHub App gets 403 on workflow files).

## 1. Current state (audited 2026-12-17)

### Versioning — unified 2026-12-17 (workflow paste still pending)
- `build/config.env`: `MAROCK_VERSION="0.3.0-experimental"` — the single
  source of truth. The installer script defaults to it (no hardcoded
  version), the ISO/SBOM already read it, and the daemon/update defaults
  agree with it; `tests/installer/test_version_unification.py` enforces
  the agreement.
- Remaining gap: the live workflow prerelease step still hardcodes tag
  `v0.2.0-experimental` and stale notes until Mario pastes the updated
  workflow (the GitHub App cannot edit workflow files).

**Rule:** single source of truth. `MAROCK_VERSION` in
`build/config.env`, read by remaster,
installer script (drop its hardcoded default or make it fall back to
config), workflow (export like `TAILS_VERSION` already is), manifest,
README payload and release tag `v${MAROCK_VERSION}`. Bump procedure
documented next to the Tails pin procedure. SemVer pre-1.0: minor =
feature milestone, patch = fix-only rebuild on same base.

### Changelog
- Was absent. Created `CHANGELOG.md` (Keep a Changelog) with
  0.1.0-prototype, 0.2.0-experimental and 0.3.0-experimental (apps) from
  docs/memory. Rule going forward: every user-visible change lands in
  `[Unreleased]` in the same commit; release step renames it to the
  version + date. No changelog entry = not releasable.

### Artifact naming
Current: `marock-linux-<version>-<channel>-amd64.iso`,
`marock-linux-<version>-installer-amd64.img`, artifact bundle
`marock-linux-<ref>-experimental`, `SHA256SUMS`, `*.build.json`.
Gaps: channel only on ISO; installer name lacks channel/arch consistency;
bundle name uses branch, not version, so artifacts from different versions
collide in name.
**Proposal:** uniform
`marock-linux-<version>-<channel>-amd64.iso` /
`marock-linux-<version>-<channel>-installer-amd64.img`, bundle
`marock-linux-<version>-<channel>`, plus `SHA256SUMS`,
`SHA256SUMS.sig` (once signing exists), `sbom.spdx.json`,
`provenance.json`, `RELEASE_NOTES.md` in every bundle/release.

### Checksums & signing — the biggest product gap
- Today: `SHA256SUMS` generated in CI, unsigned. Anyone who can replace
  the download can replace the sums. Upstream Tails ISO is verified
  (SHA-256 + OpenPGP vs pinned fingerprint) — good — but Marock's own
  outputs have **no signature and no Marock signing key exists**.
- Manifests (`*.build.json`, payload `manifest.json`) are unsigned JSON.
**Proposal (in order):**
1. Mario generates a Marock release signing key **offline** (OpenPGP or
   minisign; minisign is simpler for customers to verify), publishes the
   public key + fingerprint in repo, site and release notes. Private key
   never enters CI or this workspace.
2. CI emits `SHA256SUMS`; release is signed offline by Mario
   (`SHA256SUMS.minisig`) before publishing. Until then every release
   must say "unsigned experimental" in the notes (current notes do).
3. Add GitHub artifact attestations (`actions/attest-build-provenance`)
   for build provenance — free, no key management, verifiable with `gh`.
4. Sign the in-image manifest with the same key so Secure Mode can verify
   it later (ties into dm-verity/signed-manifest gate).

### SBOM
- None today. Proposal: CI step generating SPDX JSON from the pinned
  Tails base + Marock overlay file inventory (path + sha256), uploaded
  as artifact and release asset. Honest scope note: full package SBOM of
  the Tails squashfs needs `dpkg` status extraction from the image —
  doable in CI (unsquashfs `var/lib/dpkg/status`), list as phase 2.

## 2. Workflow audit (`.github/workflows/build-marock.yml`, read-only)

Good: Debian Trixie container, pins loaded from config.env, shellcheck
0.10 + dry-run + unit tests gate the build, fetch-verify refuses stale
pins, manual-only prerelease, concurrency guard, 30-day artifacts.

Proposed improvements (Mario pastes; prepared copy should be attached):
1. **`apps/**` trigger — already present** in the current file (verified
   2026-12-17). Keep it; also add `CHANGELOG.md` and `docs/product/**`
   so release-note-only changes still build.
2. Export `MAROCK_VERSION` from config.env (like `TAILS_VERSION`) and use
   it for artifact bundle name, release tag and notes — kill hardcoded
   `v0.2.0-experimental`.
3. Release notes generation: extract the matching `CHANGELOG.md` section
   into `RELEASE_NOTES.md`, append base Tails version + hashes + honest
   limits block (template below); use as `--notes-file`.
4. SBOM + provenance steps (above); upload with artifacts.
5. `actions/checkout` / `upload-artifact` pin to full commit SHAs
   (supply-chain hygiene for a security product); add
   `permissions: contents: read` at job level and grant `contents: write`
   only to the release step/job.
6. Cache the verified Tails ISO keyed by its SHA-256 pin (faster,
   still verified on use) — optional, only if download time hurts.
7. Fail the build if `CHANGELOG.md` `[Unreleased]` is empty on
   workflow_dispatch release runs (forces notes discipline).
8. Add `nft -c` validation of firewall/killswitch rules in container
   (netlink available in CI, blocked in dev VM) as a unit-step addition.

## 3. Release notes template

```markdown
# Marock Linux <version> (<channel>)
Base: Tails <tails_version> (SHA-256 + OpenPGP verified, pin in build/config.env)
Artifacts: ISO + installer .img + SHA256SUMS (+ .minisig when signed)

## What's new
<CHANGELOG section verbatim>

## Verify before flashing
sha256sum -c SHA256SUMS   # and signature check when available

## Honest limits
- Experimental / prerelease: NOT stable, NOT independently audited.
- Secure Boot not claimed until MOK enrollment is evidenced.
- Physical-hardware evidence: <list what was actually tested>
- Known issues: <list>
```

## 4. Prerelease vs stable gates

- **Experimental prerelease** (current): manual workflow_dispatch only,
  `--prerelease`, unsigned labeled as such, notes carry honest limits.
  Allowed now.
- **Beta**: physical Lenovo provisioning + Secure boot evidenced,
  negative/tamper tests pass, signed SHA256SUMS, SBOM published,
  cross-host reproducibility hash match.
- **Stable / sellable**: Agent 30 final-audit gates pass with evidence
  (`audits/final-audit.md`): MOK/Secure Boot proof, dm-verity + signed
  manifest enforced, TPM2, recovery drill, Tor egress capture, soak
  test, second-pass audit, support/update policy, license review.
  Until then the word "stable" must not appear in any release, store
  page or pitch — current NO-GO stands.

## 5. Immediate checklist
- [x] Unify `MAROCK_VERSION` (0.3.0-experimental) across config/installer/docs (workflow paste pending)
- [ ] Mario: generate offline release signing key, publish fingerprint
- [ ] Workflow paste: version export, notes from CHANGELOG, SBOM, attestations, SHA-pinned actions, least-privilege permissions
- [ ] Keep CHANGELOG discipline per commit
