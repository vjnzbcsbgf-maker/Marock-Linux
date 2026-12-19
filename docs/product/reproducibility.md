# Reproducibility — Marock Linux

Owner: productization audit 28/30 (2026-12-17); status refreshed
2026-12-18 after the 95-agent pass and audit-300 corrections
(see `docs/product/grietas.md`). Version remains
0.3.0-experimental: nothing here authorizes a "stable" claim. Companion docs:
`build/README.md` (build mechanics), `rootfs/config/reproducibility.md`
(package-level contract), `docs/product/release-engineering.md`
(release gates — cross-host hash match is a **Beta** gate).

## The honest claim (use exactly this wording)

> Marock Linux is a **deterministic transformation of a pinned,
> signature-verified upstream Tails ISO**: given the same upstream
> ISO, the same repository commit and the pinned build container,
> two builds produce bit-identical ISO and installer images.
> Same-host determinism is proven; cross-host bit-identity is
> **not yet proven** and must not be claimed until the procedure
> below passes on two independent hosts.

It is **not** a from-source reproducible build (no Debian/KVM source
build has run), and "reproducible" must never appear unqualified in
store/release copy until the cross-host gate passes. This matches
the Agent 30 auditor's prohibited-claims list.

**Build artifacts vs. provisioned sticks.** Reproducibility applies
to the downloadable ISO/`.img` only. A provisioned USB is
*intentionally* non-reproducible: LUKS2 salts/master keys, the
64-byte SYSTEM keyfile, the per-install Ed25519 dm-verity signing
key and the verity salt are generated on-device at first boot
(`marock-wizard`). Two provisioned sticks from the same image must
differ; if they ever matched, that would be a critical entropy bug,
not a reproducibility win. Never publish a provisioned-stick hash
as a release hash.

## What a matching hash does — and does not — prove

- **Does prove** (once the cross-host gate passes): the artifact you
  downloaded is bit-identical to what the pinned inputs + pinned
  toolchain produce, so a mirror/CDN cannot silently swap bytes
  *relative to an independently obtained expected hash*.
- **Does not prove official origin today.** There is no Marock
  release signing key yet (grietas G-03): `SHA256SUMS` is unsigned,
  so whoever replaces the download can replace the hashes beside it.
  Comparing a download against a hash served from the same page is
  circular. Until the offline-key ceremony exists, an expected hash
  only counts if it arrived by an independent channel (e.g. the
  GitHub repo commit/tag page vs. the download host), and even then
  it proves consistency, not that Mario authorized that build.
- **Does not prove the source is safe.** Reproducibility binds
  binary ↔ source; it says nothing about whether the source, the
  pinned Tails ISO, or the toolchain is free of vulnerabilities or
  backdoors. That is what code review, the (not yet done) external
  audit, and upstream Tails' own OpenPGP verification are for.
- **Does not cover a provisioned stick** (see above) or anything
  generated at first boot: LUKS headers, keyfile, verity key/salt.
- **User verification today, honestly:** download, compute
  `sha256sum`, compare against the hash in the repo/release notes
  fetched separately; verify the embedded Tails pin in
  `build/config.env` matches the artifact's manifest. If they
  differ, do not boot it and report it — a mismatch is a stop
  condition, not a warning to click through.

Release-input hygiene that reproducibility depends on: the
`--skip-pgp` fetch escape hatch now requires a dual gate
(`--skip-pgp` **and** `MAROCK_ALLOW_SKIP_PGP=1`, grietas G-19) and
records the skip in the verification manifest — a release build
whose manifest says `pgp_status: skipped` must never ship. CI
actions are still pinned by tag, not SHA, and the container by
moving tag (G-20), and the SBOM still lacks a complete dpkg
inventory of the squashfs with some `NOASSERTION` licences (G-28):
both weaken "same inputs" and are Beta gates, not footnotes.

## What is pinned today

| Input | Pin | Where |
|---|---|---|
| Upstream ISO | Tails 7.19.1, SHA-256 `26722e1b…f2b29c0e`, size 1897889792, OpenPGP fingerprint `A490…D84F`; fetch refuses on IDF drift | `build/config.env` |
| Build timestamp | `SOURCE_DATE_EPOCH=1797465600` (2026-12-17T00:00:00Z), recorded in both manifests | `build/config.env` |
| GPT layout | Fixed disk/partition GUIDs, fixed sizes | `make-installer-image.sh`, `build/installer/make-gpt.py` |
| FAT volumes | Fixed labels + volume serials (`-N 4d41524f/4d41524c`) | `make-installer-image.sh` |
| Overlay cpio (ISO) | Sorted paths, uid/gid 0, mtime = epoch, gzip mtime = epoch, no gzip filename | `build/scripts/make-overlay-cpio.py` |
| Overlay cpio (installer) | Same `make-overlay-cpio.py` builder as the ISO (canonical modes, sorted paths, epoch mtimes); GNU cpio `--reproducible` was dropped because it depended on checkout umask/build time | `make-installer-image.sh` |
| ISO metadata | Volume create/modify dates + `/marock` file dates = epoch; manifest/SBOM JSON sorted keys, epoch-derived times | `build/scripts/remaster.sh`, `make-sbom.py` |
| Wallpaper | Host-independent pure-stdlib renderer (see below) | `apps/tools/make-wallpaper.py` |

Evidence so far (same host): ISO remaster bit-identical ×3
(0.1.0 prototype), installer `.img` deterministic ×2 (0.2.0 and
7.19.1 rebuild), overlay cpio identical under differing source
mtimes (verified 2026-12-17). `build/scripts/verify-reproducible.sh`
(`make -C build repro`) remasters twice and requires bit-identity —
it proves same-host/same-toolchain determinism only, as its header
states.

## Fixed 2026-12-17: wallpaper was host-dependent

`apps/tools/make-wallpaper.py` used to prefer PIL + the first host
TrueType font found (DejaVu → Liberation → Noto) and fall back to
block letters when PIL/fonts were absent. The CI container
(`debian:trixie`, apt list in the workflow) has neither PIL nor
fonts, so CI produced the fallback while a developer machine
produced the PIL render:

```
local (PIL 10.2 + DejaVu): 47545f11607b…  (58,380 B)
fallback (CI container):   c6acf3fd99aa…  (41,665 B)
```

Different wallpaper bytes ⇒ different overlay cpio ⇒ different
initrd ⇒ different ISO **and** `.img` hashes cross-host, silently.
The generator is now a single pure-stdlib stroke renderer (no
font/library/environment input, hardcoded trig literals, IEEE-754
arithmetic only, hand-written PNG with no metadata chunks, mtime
pinned to `SOURCE_DATE_EPOCH` when set). Verified 2026-12-17:
three runs — normal, repeat, and simulated CI (PIL import blocked,
different cwd/umask/TZ/locale) — all produce

```
9c98b6f09856f8d14e40fdd3503796ee2066a29d3491e1be4293476b1c369673
(54,135 B, 3840×2160)
```

Note: a stale PIL-rendered `marock-ml.png` still sits in the local
working tree (`apps/rootfs/usr/share/backgrounds/`, not in git —
snapshot pushes are text-only). Builds regenerate it into staging,
so it does not affect artifacts; delete or regenerate it locally
to avoid confusion. The SBOM does not scan that directory, so its
presence/absence does not change `sbom.json`.

## Cross-host variables: fixed and remaining (2026-12-18)

Fixed in code since the 2026-12-17 audit (verified by reading the
tree; cross-host bit-identity itself is still **unproven**):

- **Modes normalized.** `make-overlay-cpio.py` now maps staging
  modes to canonical git-style modes (dirs 0755, symlinks 0777,
  files 0644, or 0755 if any exec bit is set) instead of preserving
  them verbatim, so umask 022 vs. 2770/664 checkouts archive
  identically. The installer overlay uses the same builder.
- **Locale-pinned sort.** The `remaster.sh` payload manifest uses
  `find … -print0 | LC_ALL=C sort -z`.
- **FAT entry order.** `make-installer-image.sh` copies trees with
  `copy_tree_sorted` (`LC_ALL=C sort` order) instead of `mcopy -s`
  readdir order. Fixed serials: MAROCKLIVE is FAT32, so its blkid
  UUID is the short form `4D41-524C` — the value Secure unlock must
  accept and write verbatim when blocking the installer fallback
  (audit-300 G-31; a long 8-4-4-4-12 UUID there was the bug).

Remaining, ranked. Until 1–2 are fixed, cross-host hashes should
be *expected* to differ over time:

1. **Build-host binaries are bundled into the initrd.**
   The installer embeds the host's `cryptsetup` + `libcryptsetup`/
   `libjson-c` (and `libargon2` where linked). Different Debian
   releases ⇒ different bytes. The CI container is the reference
   toolchain; a local build on another release will not match CI.
   Fix: document CI container as canonical; for release builds,
   pin it by digest (next item).
2. **Toolchain is floating.** Workflow uses `debian:trixie`
   (moving tag, no digest) + `apt-get update` with unpinned
   packages: xorriso, mtools, gzip, squashfs-tools,
   cryptsetup-bin, python3/zlib versions drift over time, so the
   *same commit* built months apart may differ. Fix for releases:
   pin container by digest and/or use a Debian snapshot
   (`snapshot.debian.org`) apt source; record `xorriso --version`,
   `mformat --version`, `python3 --version`, zlib version in the
   build manifest. (Workflow edits are Mario's to paste; this doc
   cannot pin it.)
3. **`SOURCE_DATE_EPOCH` is overridable.** `config.env` uses
   `${SOURCE_DATE_EPOCH:-1797465600}`; the workflow unsets it
   before loading pins (correct), but a local shell export silently
   changes every timestamp (mtools honors it too — verified:
   `mformat` output is identical across time with the epoch set,
   different without). Release procedure must `unset
   SOURCE_DATE_EPOCH` and check the manifest epoch equals the pin.
4. **zlib DEFLATE** (wallpaper IDAT, gzip'd cpios): output is
   stable in practice across zlib 1.2/1.3, but it is a toolchain
   input — covered by pinning the container (item 2).

Already-safe details worth keeping: no build time/hostname/username
or random IDs are embedded by the build scripts (audited: no
`date +%s`, `uuidgen`, `$RANDOM`, hostname in `build/scripts/`);
SBOM/manifests derive times from the epoch and sort keys; staging
trees are touched to the epoch before archiving/ISO mapping.

## Cross-host hash comparison procedure (Beta gate)

Run on two independent hosts (e.g. GitHub Actions + a local Debian
Trixie container on different hardware). Both builders:

1. Check out the **same commit**; record `git rev-parse HEAD`
   (or the snapshot commit SHA from the repo).
2. `unset SOURCE_DATE_EPOCH`; confirm `build/config.env` epoch is
   the release pin. Set `TZ=UTC LC_ALL=C umask 022`.
3. Use the pinned container: `docker run --rm -v "$PWD:/src" -w /src
   debian:trixie@sha256:<digest>` (digest recorded in the release
   notes once remaining item 2 above is done; until then record the image
   ID and tool versions from step 6).
4. Install the workflow's apt list verbatim; fetch + verify the
   pinned Tails ISO (`build/fetch-tails.sh`, `build/verify-tails.sh`)
   — never reuse a cached ISO from another release.
5. Build both artifacts exactly as CI does:
   `build/remaster.sh --tails-iso .cache/tails-amd64-<ver>.iso
   --channel experimental --out build/out/` and
   `build/scripts/make-installer-image.sh --input
   .cache/tails-amd64-<ver>.iso --force`.
6. Record toolchain: container digest/ID, `xorriso --version`,
   `mformat --version`, `cpio --version`, `gzip --version`,
   `python3 --version`, `dpkg-query -W cryptsetup-bin libcryptsetup12`.
7. Compare: `cd build/out && sha256sum *.iso *.img` on both hosts,
   plus the `source_date_epoch` inside each `*.build.json` and
   `/marock/manifest.json`. **Pass = both hashes identical.**
8. On mismatch, localize before filing: extract both initrds and
   diff the appended overlay cpio (`cpio -itv` listings + per-file
   hashes), diff `/marock/manifest.json` payload hashes, then
   `diffoscope` the ISOs/images. File as a reproducibility bug
   with both tool-version records attached; do not ship claiming
   reproducibility.

Repeat the comparison for every release candidate; a single pass
does not carry over toolchain or upstream-ISO bumps.

## Claim checklist before selling

- [x] Mode normalization merged (canonical modes, both cpios)
- [x] Locale-pinned manifest sort + sorted FAT copy merged
- [ ] Container digest pinned for release builds (remaining item 2)
- [ ] Cross-host procedure passed for the exact release commit,
      hashes published in release notes + `SHA256SUMS`
- [ ] Store/release copy uses the honest-claim wording above,
      no unqualified "reproducible"
- [ ] Release manifest shows OpenPGP verified (never
      `pgp_status: skipped`); CI actions pinned by SHA (G-20)
- [ ] SBOM carries the full dpkg inventory, no `NOASSERTION`
      licences left unexplained (G-28)
- [ ] Expected hashes published via a channel independent of the
      download host, and signed once the offline key exists (G-03)
