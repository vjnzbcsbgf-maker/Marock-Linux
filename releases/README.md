# Marock Linux — Releases

Release engineering for Marock Linux (Agent 29). Binding context:
`docs/BASELINE.md`. In short: the ISO is a transport/live medium protected by
published SHA-256 + signed release metadata, **not** by encryption (an
ISO9660 image cannot be LUKS-encrypted and still boot). Encryption lives in
the installed-USB layout (LUKS2 system + optional LUKS2 persistence).

## Versioning scheme

Marock uses its own Semantic Versioning, with the pinned upstream Tails
version always stated alongside it — a Marock version alone never implies
which Tails it is based on.

| Element | Format | Example |
|---|---|---|
| Marock version | `MAJOR.MINOR.PATCH` (SemVer) | `0.3.0` |
| Upstream base | `tails<version>` | `tails7.19.1` |
| Channel | `experimental` \| `alpha` \| `beta` \| `stable` | `experimental` |
| Git tag | `v<version>` (+ `-<channel>` if not stable) | `v0.3.0-experimental` |
| Canonical ISO filename (published) | `marock-linux-<version>-tails<upstream>-x86_64.iso` | `marock-linux-0.3.0-tails7.19.1-x86_64.iso` |
| Build ISO filename (CI/local output) | `marock-linux-<MAROCK_VERSION>-amd64.iso` | `marock-linux-0.3.0-experimental-amd64.iso` |
| Installer image (primary flashed artifact) | `marock-linux-<MAROCK_VERSION>-installer-amd64.img` | `marock-linux-0.3.0-experimental-installer-amd64.img` |
| Release directory (in git) | `releases/v<version>/` | `releases/v0.3.0/` |

The build name and the canonical published name differ on purpose, but
that makes the rename a release step, not a detail: rename the ISO to
the canonical name **before** `make-release.sh`. If you skip it,
`make-release.sh` only warns and records the build name, and an
unsigned `--allow-unsigned` verify still passes — but
`sign-release.sh` **refuses** a non-canonical artifact filename
(verified 2026-12-18 with a throwaway key), so a signed release
cannot be produced from the build name at all. Rename first; do not
hand-edit the metadata filename afterwards, or the sums/metadata/
image triangle no longer describes the same bytes. `MAROCK_VERSION` in
`build/config.env` already carries the channel (`0.3.0-experimental`);
never append the channel a second time.

Rules:

- `0.x.y` = pre-1.0: anything may change; every `0.x` release is at most
  `beta`, and remastered-prototype builds (see BASELINE) are always
  `experimental` regardless of number.
- `MAJOR` bumps for incompatible changes to the installed-USB layout,
  passphrase/manifest format, or boot profiles. `MINOR` for new features or a
  new upstream Tails base. `PATCH` for fixes on the same upstream base.
- A new upstream Tails base always gets at least a `MINOR` bump and its own
  release notes; never silently re-spin the same Marock version on a new base.
- `stable` is forbidden until every release-acceptance criterion in the
  project brief is met **and** Agent 30 (Independent Final Auditor) approves.
  Until then the channel field must say so plainly — no marketing upgrades.
- Versions are never reused or moved. A bad release is superseded by a new
  PATCH version and marked withdrawn in its notes, never deleted quietly.

## Where the ISO is published (never in git)

The ISO **does not go into the git repository** (`.gitignore` already covers
`*.iso`, `*.img`, `releases/artifacts/`). Git holds only small text artifacts:
release notes, `SHA256SUMS`, `release-metadata.json`, and their signatures.

- **Primary:** GitHub Releases of the `Marock-Linux` repository — one release
  per git tag, with the ISO, the installer `.img` (the artifact users
  actually flash to a 16+ GiB stick), `SHA256SUMS`, `SHA256SUMS.sig`,
  `release-metadata.json`, and `release-metadata.json.sig` as release assets
  (`.sig` = raw 64-byte Ed25519, see `keys/README.md`).
  Note GitHub's per-asset size limit (2 GiB): check **both** the ISO and
  the installer `.img` sizes before promising this route — the `.img`
  is the artifact most likely to exceed it, not only the ISO. If
  either exceeds it, split **that** artifact
  (`split -b 1900M -d -a 2 <file> <file>.part-`, giving
  `.part-00`, `.part-01`, …; numeric suffixes sort in reassembly
  order, unlike a bare glob over letter suffixes past `z`) and put a
  `SHA256SUMS` line for **every part and for the reassembled whole**
  in the file before signing (`sign-release.sh` accepts extra
  basename entries; verified 2026-12-18). Per-part lines localize a
  corrupt download; the whole-file line is what authenticates the
  reassembled artifact. Or move the binary to a dedicated host and
  link it from the GitHub release. Do not commit the ISO/`.img` (or
  parts) to git to work around the limit. User-side verification of
  a split artifact is two-phase (see "User verification"): a plain
  `sha256sum -c SHA256SUMS` fails before reassembly because the
  whole file does not exist yet — that failure is expected, not a
  sign of tampering, and the notes must say so or users will either
  panic or learn to ignore checksum failures.
- **In git, per release:** `releases/v<version>/` containing `RELEASE_NOTES.md`
  (from `RELEASE_NOTES_TEMPLATE.md`), `SHA256SUMS`, `release-metadata.json`,
  and the detached signatures when they exist. This gives users a second,
  independent place to compare hashes against the download host.
- **Signing key:** one offline Ed25519 key (Mario's ceremony,
  `docs/product/release-signing-ceremony.md`); public key + fingerprint in
  `releases/keys/`. **No real key exists yet and no release is signed**; an
  unsigned release must be labeled unsigned everywhere, never implied signed.

## Release procedure

1. Build the ISO and the installer `.img` (Agent 04 / Chief; prototype =
   remaster of the verified official Tails ISO, source path =
   Debian+KVM host). Keep both outside git, e.g. `releases/artifacts/`
   (ignored) or `/tmp`. Rename the ISO to the canonical published name
   (table above) before step 2.
2. Generate checksums + metadata, always with the source commit (a
   release whose provenance is `source_commit: null` is not
   publishable):
   `scripts/release/make-release.sh --iso <path> --version X.Y.Z --upstream 7.19.1 --channel experimental --out releases/vX.Y.Z --source-commit <git SHA>`
   **Coverage gap, do not paper over it:** `make-release.sh` and
   `release-metadata.json` describe the ISO only, and
   `verify-release.sh` checks the ISO only. The installer `.img` —
   the primary artifact — is authenticated **only if** its line is in
   the signed `SHA256SUMS`. So before signing, append it:
   `(cd <artifact dir> && sha256sum marock-linux-<MAROCK_VERSION>-installer-amd64.img) >> releases/vX.Y.Z/SHA256SUMS`
   (`sign-release.sh` accepts and signs extra basename entries,
   including `.part-NN` lines for a split artifact; verified with a
   throwaway key 2026-12-18.) Never reuse the CI-generated
   `SHA256SUMS` as the release sums: the workflow writes
   `sha256sum ./*.iso ./*.img`, whose `./`-prefixed names the
   sign/verify tools reject as malformed (basename-only format) —
   regenerate via `make-release.sh` + the append above. If that line is absent,
   the notes must say the `.img` is unauthenticated even when the ISO
   is signed — a signed ISO never implies a signed installer.
3. Write `releases/vX.Y.Z/RELEASE_NOTES.md` from the template, honestly
   (known limitations, Secure Boot/MOK status, what was not tested).
4. Sign (Mario, offline, air-gapped):
   `scripts/release/sign-release.sh --dir releases/vX.Y.Z --key <offline .pem> --key-id marock-release-<year> --pubkey releases/keys/marock-release-<year>.pub [--update-manifest manifest.json]`.
   It refuses a key inside the repo, open permissions, a non-Ed25519 key, a
   public-key mismatch, or an already-signed directory, and publishes
   nothing on failure. Until the ceremony exists there is nothing
   legitimate to sign with: label the release unsigned.
5. Verify exactly as a user would (signatures required, fingerprint pinned).
   `verify-release.sh` covers the ISO only — it ignores extra sums
   entries, so it never checks the `.img` or any `.part-NN` line.
   Additionally run `sha256sum -c SHA256SUMS` in a directory holding
   **both** published artifacts (for a split artifact: the parts
   *and* the reassembled whole, or use the two-phase commands in
   "User verification") so every line is checked:
   `scripts/release/verify-release.sh --iso <path> --dir releases/vX.Y.Z --pubkey releases/keys/marock-release-<year>.pub --fingerprint <hex from keys/README.md, confirmed out-of-band> --key-id marock-release-<year>`
   For a pre-ceremony unsigned build only: `--allow-unsigned` (result is
   labeled UNSIGNED, never authenticated).
6. Chief tags `vX.Y.Z-<channel>`, commits the text artifacts, creates the
   GitHub Release, and uploads the ISO + sums + metadata + signatures.
   (Agents 29 does not commit/push; integration is the Chief's.)

## User verification (to be copied into every release note)

```sh
# 1) Fingerprint of the downloaded public key must match releases/keys/
#    AND an independent channel, character for character. STOP if not.
openssl pkey -pubin -in marock-release-<year>.pub -outform DER | sha256sum
# 2) Signatures (raw Ed25519) over the sums and the metadata:
openssl pkeyutl -verify -pubin -inkey marock-release-<year>.pub -rawin \
    -sigfile SHA256SUMS.sig -in SHA256SUMS
openssl pkeyutl -verify -pubin -inkey marock-release-<year>.pub -rawin \
    -sigfile release-metadata.json.sig -in release-metadata.json
#    Each must say: Signature Verified Successfully
# 3) The images themselves (whole files present):
sha256sum -c SHA256SUMS
# Or the ISO part at once: scripts/release/verify-release.sh (see
# above) — it does not check the installer .img; step 3 does.
```

Split artifact (published as `<file>.part-00`, `.part-01`, … because
it exceeds the host's per-asset limit) — verify in two phases, in
this order, and do not flash anything until both pass:

```sh
# Phase 1: every downloaded part, before reassembly.
grep '\.part-' SHA256SUMS | sha256sum -c -
# Phase 2: reassemble in numeric order, then check the whole file.
cat <file>.part-* > <file>
grep -v '\.part-' SHA256SUMS | sha256sum -c -
# (Phase 2 checks every whole-file line, so download the ISO too, or
#  narrow the grep to the one artifact you reassembled.)
```

A hash that matches only proves the file matches the published hash; the
signature over the hash is what ties it to the project. Both steps matter.

## Publication gate (every release, no exceptions)

- [ ] Channel is honest: `0.x` is never `stable`; no "audited",
      "10/10" or price/value claim without external evidence.
- [ ] Unsigned releases say UNSIGNED in the notes, the metadata and
      the GitHub release title/body — never implied signed.
- [ ] `SHA256SUMS` contains a line for **every** published binary
      (ISO and installer `.img`, plus every `.part-NN` of a split
      artifact and its reassembled whole); basename-only names (no
      `./` prefix from the CI sums); signed only after that check.
- [ ] Notes list known issues from `docs/product/grietas.md` that are
      still open for this build (not only new ones), and separate
      QEMU/local evidence from physical Lenovo evidence.
- [ ] `CHANGELOG.md` section for this version exists and matches the
      notes; source commit recorded in the metadata.
- [ ] SBOM: currently embedded in-image at `/marock/sbom.json`
      (generated `--strict` by the remaster/installer scripts), not
      yet published as a separate signed release asset — do not claim
      a published SBOM until it is one.
- [ ] Audit-300 evidence gates are stated, not smoothed over
      (`docs/product/grietas.md`): G-04 presence channel (real
      session-bus monitor test + real GNOME evidence), G-31 Secure
      boot on the physical Lenovo with the provisioned layout
      (FAT-UUID fix is code+unit only until then), G-32 wipe
      (QEMU seeded-pattern test, unassigned-space decision) and
      G-33 BORRAR/interrupted QEMU run. An experimental prerelease
      may ship with these open **if the notes list them**; no
      beta/stable/price claim may ship while they are open.
- [ ] Withdrawal path ready: a bad release gets a new PATCH version
      and a withdrawn notice; assets are never silently replaced
      under the same tag (the workflow's `--clobber` upload must not
      be used to swap binaries after users may have downloaded them).
