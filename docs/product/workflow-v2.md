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
- Version strings must be unified before v2 release tags mean
  anything. `build/config.env` now reads `0.3.0-experimental`
  (checked 2026-12-18); installer/apps strings still need a grep-level
  audit in the same run, and CI should fail on divergence instead of
  tagging whatever it finds. No channel other than experimental is
  justified today.
- Artifact size ~3.8 GB compressed; retention split keeps metadata
  auditable after binaries expire.

## Validation

YAML parsed with Python `yaml.safe_load` (see report). Workflow logic
mirrors v1 steps that already ran green; new steps (SBOM, notes,
chmod apps) use tools already installed in the job (python3, jq).
First v2 run should be `experimental`, `publish_release=false`.

## Audit-300 regression gates (required in CI, not only local)

Source: `audits/audit-300-addendum.md` (G-04/G-31/G-32/G-33,
`docs/product/grietas.md`). These three defects share a failure mode:
local/QEMU green masked a real-layout or real-session break. The
workflow Mario pastes must therefore run, and fail the build on:

1. **FAT UUID (G-31, P0).** Installer tests with the blkid stub
   returning the short FAT serial `4D41-524C` for MAROCKLIVE, a
   success case through `block_installer_fallback`, and a negative
   case with a malformed UUID. CI must also grep-fail if the stub
   regresses to a long 8-4-4-4-12 UUID for the FAT volume — that stub
   is what hid «Secure never boots on the real layout».
2. **Presence code off the session bus (G-04, P0).** Agentd
   confirmation tests updated to the GUI-verified → tty order, an
   assertion that no `org.freedesktop.Notifications.Notify` payload
   contains the code, and a real-session-bus test where a
   `BecomeMonitor` client as uid 1000 tries to capture it. A test
   suite that still expects `notification` delivery of the code is a
   failing gate, not a flaky test to skip (on 2026-12-18
   `test_channel_order_and_gui_gate` fails exactly this way:
   22 tests, 1 failure).
3. **Whole-partition wipe (G-32, P1).** The seeded-pattern interior
   test (`test_wipe_overwrites_whole_partition_interior`) plus, when
   QEMU runs in CI, pattern checks inside BOOT/SYSTEM/PERSIST after
   provisioning. Release notes must keep the honest limit: logical
   overwrite, flash wear-leveling may retain unreachable cells,
   unassigned space is not wiped by default.
4. **Interrupted-install recovery (G-33, P1).** The stub-PATH
   BORRAR/validation tests (happy-path order, marker/identity/
   duplicate-label rejections never calling `parted rm`) run in CI;
   a QEMU `wizard-interrupted` mode (half-provision, reboot into
   Setup, type BORRAR, complete) and real recovery/persistence
   answers are required before any beta claim — today `wizard-full`
   only types `n`/`n`. Stub-green does not prove kernel/udev timing
   on the Lenovo.

None of these gates, passing, makes a build «stable», «10/10» or
externally audited, and none substitutes for the physical Lenovo
evidence in the stable-gate procedure above (Secure boot on the real
provisioned layout, GNOME presence flow, measured wipe time on the
Kingston). They only stop CI from going green over a known P0/P1
regression. Action-SHA and container-digest pinning (above) remain
required before any sale; the GPL allows selling without closing the
code, but unsigned, unpinned CI is not a product supply chain.
