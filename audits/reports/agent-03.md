# Agent 03 — Linux Distribution Engineer — report

## Files changed (only owned paths)
- `rootfs/README.md` — distro structure, package delta, filesystem, reproducibility, licensing summary.
- `rootfs/config/packages.delta.yaml` — machine-readable delta over Tails 7.19.
- `rootfs/config/filesystem.yaml` — layers/identity/mount/apt/secrets contract.
- `rootfs/config/reproducibility.md` — package-level reproducibility spec.
- `rootfs/config/check_delta.py` — stdlib validator for delta policy.
- `LICENSES/README.md`, `LICENSES/MAROCK-LICENSE.md`, `LICENSES/ATTRIBUTION.md`,
  `LICENSES/THIRD-PARTY.md`, `LICENSES/SOURCE-OFFER.md`.

No git commit/push, no apt, no edits outside owned paths
(`rootfs/overlay/`, `rootfs/verity/` belong to Agents 12/11).

## Implementation details
- **Delta: near-empty by design.** Additions are conditional only-if-absent:
  `cryptsetup-bin` (veritysetup/cryptsetup for Agents 08/10/11; expected
  already present via Tails LUKS persistence) and `nftables` (Anti-Chupón,
  Agents 16/18), sourced from the same Debian snapshot as Tails 7.19 with
  `.deb` SHA-256 recorded. **Removals: none** (fingerprint, dependency and
  Normal-Mode upstream-parity rationale). **Version changes: none** (kernel
  6.12.121, Tor 0.4.9.18, Tor Browser 16.0.4 stay upstream). Explicitly
  not added: VPNs, alternative browsers, telemetry, remote-access servers,
  extra apps, third-party apt repos.
- **Filesystem**: three layers (read-only verified squashfs base / tmpfs
  session overlay / separate LUKS2 persistence); honest `os-release`
  identity with no per-device data, generic hostname, transient
  machine-id; tmpfs `nosuid,nodev,noexec` with documented-exception rule,
  `hidepid` evaluate-don't-force; apt snapshot-pinned, no auto-upgrade,
  no runtime apt in Secure Mode; no secrets in image/boot args/logs.
- **Licenses** (verified against tails.net license page, 2026-12-16):
  Tails source GPL-3.0-or-later © Tails developers; most included software
  unmodified Debian packages under own licenses; non-free firmware blobs
  included; "Tails" is a Tor Project trademark. Marock own code:
  GPL-3.0-or-later. Release must publish: repo at exact commit + build
  scripts, pinned Tails tag/commit + Debian snapshot, full license texts
  and in-image copyright notices preserved, §5a modification notices,
  3-year written source offer, no additional restrictions / no
  tivoization (user MOK enrollment stays a choice), attribution without
  endorsement or upstream logos.
- **Reproducibility**: honest claim = deterministic transformation of the
  pinned, signature-verified upstream ISO (no `/dev/kvm` here), not
  from-source; pins (ISO SHA-256 + gpg result, Tails commit, snapshot,
  `packages.manifest.tsv`, resolved delta, tool versions, repo commit),
  deterministic squashfs/ISO rules (`SOURCE_DATE_EPOCH`, `LC_ALL=C`,
  sorted, `-all-root`), third-party verification procedure incl.
  diffoscope on mismatch.

## Tests executed / results (real output)
- `python3 rootfs/config/check_delta.py` →
  `OK: 2 conditional additions ['cryptsetup-bin', 'nftables'], 0 removals, 0 version changes, base Tails 7.19`, exit 0.
- Negative test (copy in /tmp with `remove: ["firefox"]`) →
  `FAIL: remove: must stay empty in phase 1-3 (see policy)`, exit 1. ✔
- Python syntax check of validator: `py-syntax OK`.
- Upstream license facts checked via web search of tails.net license page
  (GPL v3-or-above, Debian packages, non-free firmware, trademark).

## Known limitations
- Upstream ISO not yet downloaded/extracted in my scope: whether
  `cryptsetup-bin`/`nftables` are already present, the exact package
  manifest, firmware inventory (`LICENSES/THIRD-PARTY.md` skeleton) and
  ISO SHA-256 pin are still to be filled from the verified 7.19 image
  (Agents 02/04/29) — placeholders are explicit and must block release.
- Mount-hardening options (`noexec` tmpfs, `hidepid`) are specified as
  evaluate-with-evidence, not yet boot-tested; exceptions must be recorded
  in `filesystem.yaml` when found.
- `os-release` identity change needs Agent 19 confirmation that it does
  not leak into network/web fingerprint.
- Not legal advice; GPL checklist needs review before first public binary.

## Remaining risks
- Remaster breaks upstream Secure Boot signatures (baseline): MOK
  enrollment or unsigned boot must be stated in release notes.
- Tool-version drift (squashfs/xorriso) is the likeliest reproducibility
  breaker; pin versions in release manifest.
- If a conditional addition proves necessary, its dependency closure could
  grow the delta; re-audit before accepting.
- Trademark/endorsement confusion if branding drifts toward Tails/Tor.
