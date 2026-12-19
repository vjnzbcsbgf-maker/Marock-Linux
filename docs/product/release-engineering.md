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
Current (corrected 2026-12-18): build outputs are
`marock-linux-<MAROCK_VERSION>-amd64.iso` and
`marock-linux-<MAROCK_VERSION>-installer-amd64.img`, where
`MAROCK_VERSION` already carries the channel
(`0.3.0-experimental`) — so both names do carry it, once. Artifact
bundle `marock-linux-<ref>-experimental`, `SHA256SUMS`, `*.build.json`.
The canonical *published* ISO name is different again
(`marock-linux-<X.Y.Z>-tails<upstream>-x86_64.iso`, see
`releases/README.md`): the rename before `make-release.sh` is a
required release step. Corrected 2026-12-18: skipping it only warns
in `make-release.sh` and an unsigned verify still passes, but
`sign-release.sh` refuses a non-canonical artifact filename
outright (verified with a throwaway key), so no signed release can
be cut from the build name. Also corrected: the CI sums step writes
`sha256sum ./*.iso ./*.img`, whose `./`-prefixed names are rejected
as malformed by sign/verify (basename-only) — CI `SHA256SUMS` is a
build artifact, never the release sums; regenerate it. And the
GitHub 2 GiB per-asset limit applies to the installer `.img` first,
not only the ISO: split artifacts (`.part-NN`, numeric suffixes)
need a signed sums line per part plus the reassembled whole, with
two-phase user verification (`releases/README.md`); a plain
`sha256sum -c` before reassembly fails by construction.
Gaps: bundle name uses branch/ref, not version, so artifacts from
different versions collide in name; the workflow step named
"Checksums and release metadata" generates no
`release-metadata.json` at all (only `sha256sum ./*.iso ./*.img`),
and `make-release.sh`/`verify-release.sh` cover the ISO only — the
installer `.img`, the primary flashed artifact, is authenticated
only via its line in a signed `SHA256SUMS` (procedure now documented
in `releases/README.md`; tooling support for the `.img` in
metadata/verify is still pending and outside the docs slice).
**Proposal:** uniform
`marock-linux-<version>-<channel>-amd64.iso` /
`marock-linux-<version>-<channel>-installer-amd64.img`, bundle
`marock-linux-<version>-<channel>`, plus `SHA256SUMS`,
`SHA256SUMS.sig` + `release-metadata.json.sig` (once the key ceremony
exists), `update-manifest.json`, `sbom.spdx.json`,
`provenance.json`, `RELEASE_NOTES.md` in every bundle/release.

### Checksums & signing — tooling done, key pending (2026-12-18)
- Today: `SHA256SUMS` generated in CI, **unsigned; no Marock signing
  key exists and no release is signed**. Anyone who can replace the
  download can replace the sums. Upstream Tails ISO is verified
  (SHA-256 + OpenPGP vs pinned fingerprint) — good — but Marock's own
  outputs are not authenticated yet. Every release must say
  "unsigned experimental" until the ceremony is done.
- **Decision (supersedes the OpenPGP/minisign proposals and the old
  GPG `.asc` scripts): one offline Ed25519 key, raw OpenSSL
  signatures** — the scheme `updates.py` already verifies in-image.
  It signs `SHA256SUMS`, `release-metadata.json`, and the update
  manifest envelope. One key = one ceremony/backup/rotation for a
  solo maintainer.
- Tooling implemented + tested (`tests/test_release_signing.py`, 20
  tests with a throwaway key): `scripts/release/sign-release.sh`
  (refuses in-repo/open-permission/non-Ed25519 keys, pubkey mismatch,
  re-signing; staged atomic publish, self-verifies, publishes nothing
  on failure) and `scripts/release/verify-release.sh` (fail closed:
  signatures required by default, pubkey pinned by out-of-band
  fingerprint, strict sums/metadata consistency, signed-claim without
  valid sigs fails even under the explicit `--allow-unsigned`, whose
  result is labeled UNSIGNED). `updates.py` additionally pins
  `key_id` (`/etc/marock/release-key.id`) and fails before any network
  fetch when the pin is absent.
- Remaining, in order:
  1. Mario runs the offline ceremony
     (`docs/product/release-signing-ceremony.md`: air-gapped
     generation, LUKS backups + restore test, rotation, revocation),
     publishes public key + fingerprint in `releases/keys/` and a
     second independent channel. Private key never enters CI/workspace.
  2. Build pins `/etc/marock/release-key.pub` + `.id` in the image
     (not wired yet; until then update checks fail closed — correct).
  3. Each release signed offline before publishing; CI never signs.
  4. GitHub artifact attestations
     (`actions/attest-build-provenance`) for build provenance — free,
     no key management, verifiable with `gh`. Complements, never
     replaces, the offline signature.
  5. Sign the in-image boot manifest with its own key (separate from
     the release key) so Secure Mode can verify it (dm-verity gate).

### SBOM
- Corrected 2026-12-18: an SBOM **is** generated today —
  `build/scripts/make-sbom.py --strict` runs in both the remaster and
  the installer-image scripts and embeds SPDX-JSON in-image at
  `/marock/sbom.json`. What does not exist yet is a *published* SBOM:
  it is not uploaded as a release asset and not covered by
  `SHA256SUMS`/signatures, so no release may claim a published SBOM.
  Proposal: also emit it next to the artifacts in CI and add its line
  to `SHA256SUMS` before signing. Honest scope note: full package SBOM
  of the Tails squashfs needs `dpkg` status extraction from the image
  — doable in CI (unsquashfs `var/lib/dpkg/status`), list as phase 2.

## 2. Workflow audit (`.github/workflows/build-marock.yml`, read-only)

Good: Debian Trixie container, pins loaded from config.env, shellcheck
(apt-installed, unpinned version) + dry-run + unit tests gate the build, fetch-verify refuses stale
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
Artifacts: ISO + installer .img + SHA256SUMS (+ .sig when signed)

## What's new
<CHANGELOG section verbatim>

## Verify before flashing
# Signed: fingerprint from releases/keys/README.md confirmed out-of-band, then
scripts/release/verify-release.sh --iso <iso> --dir . \
    --pubkey marock-release-<year>.pub --fingerprint <hex> \
    --key-id marock-release-<year>
# Unsigned experimental: say so plainly; sha256sum -c SHA256SUMS only.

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
  negative/tamper tests pass, signed SHA256SUMS covering **both** the
  ISO and the installer `.img`, SBOM published as a signed asset,
  presence-confirmation channel proven against a real session-bus
  monitor test + real GNOME session (G-04, reopened by audit 300 —
  release paperwork does not close it), Secure boot on the physical
  Lenovo with the provisioned layout after the FAT-UUID fix (G-31,
  code+unit only today), QEMU seeded-pattern wipe test +
  unassigned-space decision (G-32), interrupted-provisioning BORRAR
  QEMU run (G-33), cross-host reproducibility hash match.
- **Stable / sellable**: Agent 30 final-audit gates pass with evidence
  (`audits/final-audit.md`): MOK/Secure Boot proof, dm-verity + signed
  manifest enforced, TPM2, recovery drill, Tor egress capture, soak
  test, second-pass audit, support/update policy, license review.
  Until then the word "stable" must not appear in any release, store
  page or pitch — current NO-GO stands.

## 5. Immediate checklist
- [x] Unify `MAROCK_VERSION` (0.3.0-experimental) across config/installer/docs (workflow paste pending)
- [x] Signing/verification tooling fail-closed + ceremony documented
      (2026-12-18; Ed25519/OpenSSL, GPG/minisign proposals superseded)
- [ ] Mario: run the offline key ceremony, publish fingerprint (2 channels)
- [ ] Build: pin `/etc/marock/release-key.pub` + `.id` in the image
- [ ] Workflow paste: version export, notes from CHANGELOG, SBOM, attestations, SHA-pinned actions, least-privilege permissions
- [ ] Keep CHANGELOG discipline per commit
- [ ] Tooling (outside docs slice): `make-release.sh`/`verify-release.sh`
      first-class installer `.img` coverage instead of the manual
      `SHA256SUMS` append documented in `releases/README.md`
- [ ] Workflow paste also: drop `--clobber` binary replacement under an
      existing tag (withdraw via new PATCH + notice instead)
- [x] Split-artifact (>2 GiB) procedure documented + exercised locally
      with a dummy image and throwaway key (2026-12-18): per-part +
      whole lines signed, two-phase verify, naive `sha256sum -c`
      failure before reassembly reproduced; CI `./`-prefixed sums
      rejection and non-canonical-name sign refusal reproduced
