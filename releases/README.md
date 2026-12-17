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
| Marock version | `MAJOR.MINOR.PATCH` (SemVer) | `0.1.0` |
| Upstream base | `tails<version>` | `tails7.19` |
| Channel | `experimental` \| `alpha` \| `beta` \| `stable` | `experimental` |
| Git tag | `v<version>` (+ `-<channel>` if not stable) | `v0.1.0-experimental` |
| ISO filename | `marock-linux-<version>-tails<upstream>-x86_64.iso` | `marock-linux-0.1.0-tails7.19-x86_64.iso` |
| Release directory (in git) | `releases/v<version>/` | `releases/v0.1.0/` |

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
  per git tag, with the ISO, `SHA256SUMS`, `SHA256SUMS.asc`,
  `release-metadata.json`, and `release-metadata.json.asc` as release assets.
  Note GitHub's per-asset size limit (2 GiB): check the ISO size before
  promising this route. If the ISO exceeds it, publish split parts
  (`<iso>.part-aa`, …) **plus** the SHA-256 of the reassembled whole in
  `SHA256SUMS`, and document reassembly in the release notes — or move the
  binary to a dedicated host and link it from the GitHub release. Do not
  commit the ISO (or parts) to git to work around the limit.
- **In git, per release:** `releases/v<version>/` containing `RELEASE_NOTES.md`
  (from `RELEASE_NOTES_TEMPLATE.md`), `SHA256SUMS`, `release-metadata.json`,
  and the detached signatures when they exist. This gives users a second,
  independent place to compare hashes against the download host.
- **Signing key:** the release public key and its fingerprint will live in
  `releases/keys/` (see that README). No real key exists yet; an unsigned
  release must be labeled unsigned everywhere, never implied signed.

## Release procedure

1. Build the ISO (Agent 04 / Chief; prototype = remaster of the verified
   official Tails ISO, source path = Debian+KVM host). Keep it outside git,
   e.g. `releases/artifacts/` (ignored) or `/tmp`.
2. Generate checksums + metadata:
   `scripts/release/make-release.sh --iso <path> --version X.Y.Z --upstream 7.19 --channel experimental --out releases/vX.Y.Z`
3. Write `releases/vX.Y.Z/RELEASE_NOTES.md` from the template, honestly
   (known limitations, Secure Boot/MOK status, what was not tested).
4. Sign (release manager, offline key): `scripts/release/sign-release.sh --dir releases/vX.Y.Z`
   with `MAROCK_GPG_KEY_ID` set. Without a key this refuses — by design.
5. Verify exactly as a user would:
   `scripts/release/verify-release.sh --iso <path> --dir releases/vX.Y.Z`
6. Chief tags `vX.Y.Z-<channel>`, commits the text artifacts, creates the
   GitHub Release, and uploads the ISO + sums + metadata + signatures.
   (Agents 29 does not commit/push; integration is the Chief's.)

## User verification (to be copied into every release note)

```sh
sha256sum -c SHA256SUMS
gpg --import marock-release-key.asc   # fingerprint must match releases/keys/
gpg --verify SHA256SUMS.asc SHA256SUMS
gpg --verify release-metadata.json.asc release-metadata.json
```

A hash that matches only proves the file matches the published hash; the
signature over the hash is what ties it to the project. Both steps matter.
