# Package-level reproducibility — Marock Linux

Owner: Agent 03. Build automation itself is Agent 04 (`build/`); this is the
package/provenance contract the build must satisfy.

## Honest claim

This workspace has no `/dev/kvm`, so the prototype remasters the official,
signature-verified Tails 7.19 ISO (baseline). That makes Marock reproducible
**as a deterministic transformation of a pinned upstream ISO** — anyone with
the same ISO, this repository at the same commit and the same tools can
rebuild and compare hashes. It is **not** a from-source reproducible build,
and upstream Secure Boot signatures do not survive remastering (MOK
enrollment required; see baseline). The from-source claim may only be made
after the documented Debian+KVM source-overlay path is actually executed and
two independent builds match.

## Pins (recorded in every release manifest)

1. Upstream ISO: file name, SHA-256, and the signature verification result
   (signing key fingerprint + `gpg --status-fd` output) for Tails 7.19.
2. Upstream source: Tails git tag/commit for 7.19
   (https://gitlab.tails.net/tails/tails.git), verified by Agent 02.
3. Debian snapshot timestamp used for any conditional package addition.
4. Full package manifest extracted from the verified image:
   `dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\n'` sorted with
   `LC_ALL=C sort`, published as `packages.manifest.tsv` with its SHA-256.
5. The delta actually applied (`packages.delta.yaml` + resolved `.deb`
   SHA-256s, or an explicit "delta empty: both conditional packages already
   present upstream" record with the `dpkg-query` evidence).
6. Tool versions used for remastering (xorriso, squashfs-tools, cryptsetup)
   and this repo's commit hash.

## Deterministic transformation rules

- Fixed `SOURCE_DATE_EPOCH` (release date, recorded in the manifest);
  `TZ=UTC`, `LC_ALL=C`, `umask 022` for all build steps.
- Squashfs rebuild with deterministic options: sorted file order,
  `-all-root`, fixed mkfs time from `SOURCE_DATE_EPOCH`, same compression
  algorithm/level as upstream, no embedded build-host paths or timestamps.
- No file in the image may contain build time, host name, user name or
  random identifiers; `/etc/machine-id` stays transient (see
  `filesystem.yaml`).
- ISO creation with fixed volume label and timestamps (Agent 04 owns the
  exact xorriso invocation; it must be recorded verbatim in the release
  manifest).
- Signing keys/passphrases never enter the build tree; the signed manifest
  and release metadata are produced after the image hash is final
  (Agents 08/29).

## Verification procedure (third party)

1. Download Tails 7.19 ISO; verify signature and SHA-256 against the pins.
2. Extract its squashfs; regenerate `packages.manifest.tsv`; diff against
   the published manifest — must be identical before Marock changes.
3. Apply this repo at the pinned commit following `build/` instructions.
4. Compare resulting ISO/squashfs SHA-256 with the published Marock hashes;
   on mismatch, use `diffoscope` (or `unsquashfs -ll` listings + per-file
   hashes) to localize the difference and file it as a reproducibility bug.
5. Confirm the applied package delta matches `packages.delta.yaml` exactly:
   no undeclared additions, removals or version changes.

## Known limits

- Bit-for-bit equality depends on identical tool versions; squashfs/xorriso
  version drift is the most likely source of mismatch and must be pinned.
- Conditional additions (`cryptsetup-bin`, `nftables`) make the delta
  data-dependent on upstream contents; the resolved outcome is therefore
  recorded per release, not assumed.
- Firmware blobs and other non-free components inherited from Tails/Debian
  are redistributed as-is; their provenance is upstream's, documented in
  `LICENSES/THIRD-PARTY.md`, and they are not rebuilt.
