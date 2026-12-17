# Marock Linux <X.Y.Z> (<channel>) — Release Notes

<!--
Template (Agent 29). Copy to releases/v<X.Y.Z>/RELEASE_NOTES.md and fill in
every field. Delete nothing silently: if something was not tested, write
"not tested". Never claim a security property that was not verified.
-->

- **Version:** <X.Y.Z> · **Channel:** <experimental|alpha|beta|stable>
- **Upstream base:** Tails <7.19> (verify: <how the upstream ISO/source was
  signature-checked, and against which key/fingerprint>)
- **Build path:** <prototype remaster of official ISO | source build on
  Debian+KVM host> · **Source commit:** <git SHA>
- **Architecture:** x86_64 / UEFI · **Target hardware:** Lenovo IdeaPad
  L340-15API and compatible x86_64 computers
- **Release date:** <YYYY-MM-DD>

## ⚠️ Status and honest limits

- This is an **<experimental>** build. It is **not** production-ready and
  does not inherit Tails' security guarantees automatically.
- The ISO itself is **not encrypted** (an ISO9660 image cannot be
  LUKS-encrypted and still boot). It is integrity-protected by the SHA-256
  below and signed release metadata. Encryption applies to the installed-USB
  layout (LUKS2 system partition + optional separate LUKS2 persistence).
- **Secure Boot:** <works only with an enrolled Marock/MOK key — remastering
  breaks upstream signatures | signed UKI, enrollment steps in docs/…>.
  Without enrollment, do not claim Secure Boot protection.
- Not tested in this release: <list, e.g. physical Lenovo hardware, Secure
  Boot enrollment, recovery from corrupted image>.

## Downloads

| File | Size | SHA-256 |
|---|---|---|
| `marock-linux-<X.Y.Z>-tails<upstream>-x86_64.iso` | <bytes> | `<hex>` |
| `SHA256SUMS` (+ `.asc`) | | |
| `release-metadata.json` (+ `.asc`) | | |

Published as GitHub Release assets of the `Marock-Linux` repository (the ISO
is never committed to git). Checksums/metadata/signatures are also in git
under `releases/v<X.Y.Z>/` for cross-checking.

## Verify before use

```sh
sha256sum -c SHA256SUMS
gpg --import marock-release-key.asc
# fingerprint must match releases/keys/README.md exactly:
gpg --fingerprint <KEYID>
gpg --verify SHA256SUMS.asc SHA256SUMS
gpg --verify release-metadata.json.asc release-metadata.json
```

If any check fails, do not boot the image; re-download and report it.

## What's in this release

- Normal Mode: <upstream-compatible Tails behavior, what was preserved>
- Marock Secure Mode: <installed-USB layout, LUKS2 + dm-verity + signed
  manifest status>
- Anti-Chupón: <default-deny/accounting status; transparent traffic
  accounting only — no carrier-billing circumvention, ever>
- Changes since <previous version>: <list, or "first release">

## Known issues / unresolved findings

- <issue, severity, workaround or "none known" — cross-ref audits/>

## Test evidence

- <QEMU/UEFI boot, encrypted-volume unlock, network-policy, recovery tests:
  what ran, result, link to tests/ or audits/ reports>

## Upgrade / recovery

- <from previous version; persistence compatibility; recovery procedure link
  docs/recovery.md>
