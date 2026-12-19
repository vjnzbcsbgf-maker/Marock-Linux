# Marock Linux <X.Y.Z> (<channel>) — Release Notes

<!--
Template (Agent 29). Copy to releases/v<X.Y.Z>/RELEASE_NOTES.md and fill in
every field. Delete nothing silently: if something was not tested, write
"not tested". Never claim a security property that was not verified.
-->

- **Version:** <X.Y.Z> · **Channel:** <experimental|alpha|beta|stable>
- **Upstream base:** Tails <7.19.1> (verify: <how the upstream ISO/source was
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
  below <and signed release metadata | — this release is UNSIGNED, so the
  hash only proves the file matches this page, not who published it>.
  Encryption applies to the installed-USB layout (LUKS2 BOOT + SYSTEM,
  optional separate LUKS2 persistence).
- The installer `.img` is the artifact you flash (16+ GiB stick;
  **flashing erases the whole stick**). It is authenticated only if its
  line is present in `SHA256SUMS` <and that file is signed>; a signed
  ISO alone does not authenticate the installer. State here which of
  the two applies to this release: <both covered | ISO only — .img
  unauthenticated>.
- Provisioning overwrites the BOOT/SYSTEM/PERSIST space and can take
  minutes on a slow stick; that is a logical overwrite — flash
  wear-leveling may retain unreachable old cells, and space outside
  the Marock partitions is not wiped by default. Do not promise
  physical erasure of a reused stick.
- **Secure Boot:** <state exactly what is authenticated. Today:
  Secure Boot, if enabled, authenticates only the upstream
  shim/GRUB/kernel; enrolling a MOK key does **not** yet authenticate
  `grub.cfg`, the kernel command line, the initrd or the squashfs
  (`protected=false` in the MOK flow), so do not claim Secure Boot
  protection for the Marock boot chain. Replace this only with a
  signed-UKI chain evidenced on physical hardware.>
- Not tested in this release: <list, e.g. physical Lenovo hardware, Secure
  Boot enrollment, recovery from corrupted image>.

## Downloads

| File | Size | SHA-256 |
|---|---|---|
| `marock-linux-<X.Y.Z>-tails<upstream>-x86_64.iso` | <bytes> | `<hex>` |
| `marock-linux-<X.Y.Z>-<channel>-installer-amd64.img` | <bytes> | `<hex — must match its SHA256SUMS line>` |
| `SHA256SUMS` (+ `.sig` if signed) | | |
| `release-metadata.json` (+ `.sig` if signed) | | |
| `update-manifest.json` (signed envelope, if published) | | |
| `<file>.part-00`, `.part-01`, … (only if an artifact exceeds the
  host per-asset limit; one row per part, hash = its SHA256SUMS line) | <bytes> | `<hex>` |

Published as GitHub Release assets of the `Marock-Linux` repository (the ISO
is never committed to git). Checksums/metadata/signatures are also in git
under `releases/v<X.Y.Z>/` for cross-checking.

## Verify before use

<!-- Signed releases only. If this release is unsigned, replace this
     block with an explicit UNSIGNED warning and the hash check only;
     never leave signature commands that cannot succeed. -->
Signing key: `marock-release-<year>`, fingerprint (SHA-256 of DER
public key) `<64 hex>` — confirm it in `releases/keys/README.md` and
through an independent channel before trusting any of this.

```sh
openssl pkey -pubin -in marock-release-<year>.pub -outform DER | sha256sum
openssl pkeyutl -verify -pubin -inkey marock-release-<year>.pub -rawin \
    -sigfile SHA256SUMS.sig -in SHA256SUMS
openssl pkeyutl -verify -pubin -inkey marock-release-<year>.pub -rawin \
    -sigfile release-metadata.json.sig -in release-metadata.json
sha256sum -c SHA256SUMS
```

If any check fails, do not boot the image; re-download and report it.
<If an artifact is split into `.part-NN` files, replace the plain
`sha256sum -c SHA256SUMS` above with the two-phase commands in
`releases/README.md` (parts first, reassemble, then whole files) and
say plainly that a plain `-c` before reassembly is expected to fail
on the not-yet-reassembled whole file.>

## What's in this release

- Normal Mode: <Tails-derived behavior; note honestly that the Marock
  apps/armor overlay also applies in Normal Mode, so it is not claimed
  identical to stock Tails>
- Marock Secure Mode: <installed-USB layout, LUKS2 BOOT/SYSTEM +
  dm-verity + signed manifest status; the verity manifest key is
  per-install inside encrypted BOOT — it detects a SYSTEM-only writer,
  it does not prove official origin, and anti-rollback status is
  stated here>
- Anti-Chupón: <default-deny/accounting status; transparent traffic
  accounting only — no carrier-billing circumvention, ever>
- Changes since <previous version>: <list, or "first release">

## Known issues / unresolved findings

- <issue, severity, workaround or "none known" — copy every still-open
  item from docs/product/grietas.md that affects this build; do not
  list only newly found issues. As of 2026-12-18 that includes at
  least: G-01 ESP/MOK not authenticating the Marock boot chain,
  G-03 no release signing key (downloads unsigned), G-04 presence
  channel lacking real-bus-monitor + real-GNOME evidence, G-31
  Secure on physical Lenovo unproven after the FAT-UUID fix, G-32
  wipe QEMU seeded-pattern test + unassigned-space decision, G-33
  BORRAR interrupted-provisioning QEMU run. Delete a line only with
  the evidence that closes it, linked here.>

## Test evidence

- Local/QEMU: <what ran, result, link to tests/ or audits/ reports>
- Physical Lenovo IdeaPad L340-15API: <wizard SETUP COMPLETE, Secure
  and Normal boot, negative/tamper cases — or "not tested on physical
  hardware for this build", stated plainly>

## Upgrade / recovery

- <from previous version; persistence compatibility; recovery procedure link
  docs/recovery.md>
