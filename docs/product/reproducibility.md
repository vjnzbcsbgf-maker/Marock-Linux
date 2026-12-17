# Reproducibility — Marock Linux

Owner: productization audit 28/30 (2026-12-17). Companion docs:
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

## What is pinned today

| Input | Pin | Where |
|---|---|---|
| Upstream ISO | Tails 7.19.1, SHA-256 `26722e1b…f2b29c0e`, size 1897889792, OpenPGP fingerprint `A490…D84F`; fetch refuses on IDF drift | `build/config.env` |
| Build timestamp | `SOURCE_DATE_EPOCH=1797465600` (2026-12-17T00:00:00Z), recorded in both manifests | `build/config.env` |
| GPT layout | Fixed disk/partition GUIDs, fixed sizes | `make-installer-image.sh`, `build/installer/make-gpt.py` |
| FAT volumes | Fixed labels + volume serials (`-N 4d41524f/4d41524c`) | `make-installer-image.sh` |
| Overlay cpio (ISO) | Sorted paths, uid/gid 0, mtime = epoch, gzip mtime = epoch, no gzip filename | `build/scripts/make-overlay-cpio.py` |
| Overlay cpio (installer) | `find \| LC_ALL=C sort`, `--owner 0:0 --reproducible`, `gzip -9 -n`, staging touched to epoch | `make-installer-image.sh` |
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

## Remaining cross-host variables (ranked)

These are audit findings; fixes belong to the build owner (this
audit only changed `make-wallpaper.py`). Until 1–3 are fixed,
cross-host hashes should be *expected* to differ.

1. **Overlay file/dir modes are preserved, not normalized.**
   `make-overlay-cpio.py` stores staging modes verbatim (verified:
   chmod 664 on one file changes the cpio hash); the installer
   cpio does the same. Builds only normalize bin-dir files to 755
   (and, in `remaster.sh`, overlay dirs to 755). A checkout under
   umask 022 vs. this workspace (dirs 2770, files 664) therefore
   yields different archives. Fix: normalize every staging entry
   (dirs 755, files 644, known executables 755) in both scripts
   before archiving, or force modes inside `make-overlay-cpio.py`.
2. **Build-host binaries are bundled into the initrd.**
   The installer embeds the host's `cryptsetup` + `libcryptsetup`/
   `libjson-c` (and `libargon2` where linked). Different Debian
   releases ⇒ different bytes. The CI container is the reference
   toolchain; a local build on another release will not match CI.
   Fix: document CI container as canonical; for release builds,
   pin it by digest (next item).
3. **Toolchain is floating.** Workflow uses `debian:trixie`
   (moving tag) + `apt-get update` with unpinned packages:
   xorriso, mtools, cpio, gzip, squashfs-tools, cryptsetup-bin,
   python3/zlib versions drift over time, so the *same commit*
   built months apart may differ. Fix for releases: pin container
   by digest and/or use a Debian snapshot (`snapshot.debian.org`)
   apt source; record `xorriso --version`, `mformat --version`,
   `cpio --version`, `python3 --version`, zlib version in the
   build manifest.
4. **`SOURCE_DATE_EPOCH` is overridable.** `config.env` uses
   `${SOURCE_DATE_EPOCH:-1797465600}`; the workflow unsets it
   before loading pins (correct), but a local shell export silently
   changes every timestamp (mtools honors it too — verified:
   `mformat` output is identical across time with the epoch set,
   different without). Release procedure must `unset
   SOURCE_DATE_EPOCH` and check the manifest epoch equals the pin.
5. **Locale-dependent sort** in `remaster.sh` payload manifest
   (`find marock -type f | sort` without `LC_ALL=C`; the installer
   cpio already forces `LC_ALL=C`). Same file set, potentially
   different manifest order under other locales. One-line fix.
6. **FAT directory-entry order** from `mcopy -s` recursion follows
   host readdir order; not observed to differ, not guaranteed.
   Mitigation if it ever bites: copy files in `LC_ALL=C sort`
   order explicitly.
7. **zlib DEFLATE** (wallpaper IDAT, gzip'd cpios): output is
   stable in practice across zlib 1.2/1.3, but it is a toolchain
   input — covered by pinning the container (item 3).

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
   notes once item 3 above is done; until then record the image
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

- [ ] Mode normalization (finding 1) merged
- [ ] Container digest pinned for release builds (finding 3)
- [ ] Cross-host procedure passed for the exact release commit,
      hashes published in release notes + `SHA256SUMS`
- [ ] Store/release copy uses the honest-claim wording above,
      no unqualified "reproducible"
