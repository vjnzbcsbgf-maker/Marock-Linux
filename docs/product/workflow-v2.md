# Marock Linux — Workflow v2 (product-grade design)

Proposed file: `docs/product/build-marock-v2.yml.proposed`.
**Mario pastes it** as `.github/workflows/build-marock.yml` — the Muse
GitHub App cannot create/edit workflow files (403, proven repeatedly).
Nothing here changes the live workflow until he does.

## Why v2

v1 proved the build (run #12 green, ISO + installer artifact) but was a
single job with `contents: write` everywhere, checksums only over
iso/img, no SBOM in CI, hardcoded `v0.2.0-experimental` release tag,
and no stable gate. Selling Marock as a real product needs: least
privilege, provenance (SBOM + checksums over everything), generated
release notes that never overclaim, and a hard manual gate before the
word "stable" can ship.

## What changed

| Area | v1 | v2 |
|---|---|---|
| Triggers | build/tests/encryption/firewall/initramfs/boot (+apps locally) | + `apps/**`, `docs/product/**` |
| Exec bits | `*.sh` + wizard hooks | + `init-bottom/*`, `apps/rootfs/usr/local/{bin,sbin}/*` (GUI apps, daemon, guards have no `.sh`) |
| Tests | authboot, anti-chupón, red-team, grub-default, installer (apps via wrapper) | + `test-apps-integration.py`, `test-sbom.py` explicitly |
| SBOM | script existed, not in CI | SPDX-2.3 via `build/scripts/make-sbom.py`, jq-validated, shipped |
| Checksums | iso+img | iso+img+SBOM+build JSON, deduped |
| Release notes | hardcoded string in workflow | generated `RELEASE_NOTES.md` from pins/channel/commit; non-stable builds carry the NOT-stable warning automatically |
| Release | same job, manual runs, hardcoded tag | separate `release` job, `publish_release` boolean input, tag from `MAROCK_VERSION`+channel, notes file attached |
| Stable | channel option absent (experimental/testing) | `stable` channel behind **two** locks: `confirm_stable=STABLE` input **and** GitHub Environment `stable-release` approval |
| Permissions | `contents: write` global | `contents: read` global + build job; `write` only in release job |
| Retention | one artifact, 30 d | binaries 30 d (compression-level 0, already compressed), metadata/SBOM/notes 90 d |

## Stable gate — operating procedure

1. Mario creates Environment `stable-release` in repo Settings →
   Environments, adds himself as required reviewer.
2. Auditor gates pass **with evidence**: physical Lenovo Secure Mode
   boot, MOK enrollment + Secure Boot proof, dm-verity + signed
   manifest enforced in Secure path, TPM2 sealing, negative/tamper
   tests, cross-host hash match, second-pass audit vs Agent 30
   criteria (`audits/final-audit.md` NO-GO lifted in writing).
3. Run workflow manually: channel `stable`, `confirm_stable=STABLE`,
   `publish_release=true`; approve the environment deployment.
4. Any missing lock fails the run before build starts. Push/tag runs
   can never produce a stable release.

## Honest limits / follow-ups

- Action versions are `@v4` tags, not commit-SHA pinned. Pin
  `actions/checkout`, `upload-artifact`, `download-artifact` to SHAs
  before selling (supply-chain hygiene); Dependabot can maintain them.
- Container image `debian:trixie` is a moving tag; pin by digest for
  reproducible product builds, update deliberately.
- No code signing of artifacts yet: SHA256SUMS is unsigned. Product
  step: offline release key (Mario-generated) signing SHA256SUMS +
  SBOM, verification instructions in release notes. Do not claim
  signed releases until then.
- SBOM covers Marock components + pinned Tails base
  (`make-sbom.py`); it is not a full dpkg inventory of the Tails
  squashfs. Label it as such in sales material.
- `MAROCK_VERSION` in `build/config.env` (0.1.0-prototype) vs
  installer `VERSION` (0.2.0-experimental) vs apps (0.3.0 test sheet)
  must be unified before v2 release tags mean anything — parent
  agent decision.
- Artifact size ~3.8 GB compressed; retention split keeps metadata
  auditable after binaries expire.

## Validation

YAML parsed with Python `yaml.safe_load` (see report). Workflow logic
mirrors v1 steps that already ran green; new steps (SBOM, notes,
chmod apps) use tools already installed in the job (python3, jq).
First v2 run should be `experimental`, `publish_release=false`.
