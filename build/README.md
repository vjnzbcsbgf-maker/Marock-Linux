# Marock Linux — build infrastructure

Prototype build path (see `docs/BASELINE.md`): remaster the official,
signature-verified Tails ISO. The full from-source path needs a Debian +
KVM/Vagrant host, which this workspace VM is not (no `/dev/kvm`); it is
documented for such a host and is not simulated here.

## Quick start

```sh
make -C build fetch      # download + verify Tails 7.19.1 ISO -> .cache/
make -C build remaster   # build Marock prototype ISO -> build/out/
make -C build repro      # build twice, require bit-identical output
make -C build inspect    # boot info + injected /marock tree
make -C build shellcheck # lint
```

Add `DRY_RUN=1` to preview `fetch`/`remaster`/`repro`/`inspect`.
Downloads go to `.cache/` and outputs to `build/out/`; both are gitignored.
No step needs root, apt, or network access beyond `fetch`.

## What each script does

| Script | Purpose |
|---|---|
| `scripts/fetch-verify.sh` | Fetch official IDF from tails.net; assert it matches the pins in `config.env`; download ISO (resumable, atomic `.part` promotion); verify SHA-256 + size; verify OpenPGP `.iso.sig` against the Tails signing key with pinned fingerprint, in an isolated `GNUPGHOME` under `.cache/`; write verification manifest. Idempotent. |
| `scripts/remaster.sh` | Refuse unverified input; stage `/marock/` payload (manifest, README, hook stub, verbatim `initramfs/` copy when present); append Marock Normal/Secure entries to every `grub.cfg` (upstream entries untouched) plus `boot/grub/*.fragment.cfg` fragments; rebuild ISO preserving upstream boot structure (El Torito BIOS isolinux + EFI tree; upstream ISO is not isohybrid) with xorriso boot-image replay; pin timestamps to `SOURCE_DATE_EPOCH`. Agent 06's full `boot/grub/grub.cfg` is neither appended (complete config, own defaults, placeholder system UUID) nor substituted for upstream pending Chief Architect integration. |
| `scripts/verify-reproducible.sh` | Remaster twice, require bit-identical ISOs. |
| `scripts/inspect-iso.sh` | Volume/El Torito info, `/marock` listing, SHA-256. |
| `scripts/make-grub-entries.py` + `make-isolinux-entries.py` | Clone first upstream kernel/initrd lines into Marock GRUB (UEFI) and isolinux (BIOS) entries. |
| `scripts/make-overlay-cpio.py` | Deterministic cpio.gz for `--append-initramfs-overlay`. |
| `config.env` | All pins: Tails version, ISO SHA-256/size, IDF + key URLs, key fingerprint, `SOURCE_DATE_EPOCH`. |

## Verification model

Two independent checks on the upstream ISO, both enforced:

1. **SHA-256 vs IDF + pins.** The IDF (`latest.json`) is fetched over HTTPS
   from tails.net; its version/SHA-256/size must equal `config.env` pins, so
   a silent upstream re-release fails the build instead of slipping in.
2. **OpenPGP.** `tails-amd64-<ver>.iso.sig` verified against
   `https://tails.net/tails-signing.key`, whose primary fingerprint must
   equal the pin `A490 D0F4 D311 A415 3E2B B7CA DBB8 02B2 58AC D84F`.

Limitation: the key is first fetched from the same origin over HTTPS
(trust-on-first-use). Before a release build, cross-check the fingerprint
through an independent channel. `--skip-pgp` exists for offline iteration;
the skip is recorded in `.cache/tails-<ver>-verification.json` and must not
be used for release artifacts.

## Reproducibility

- `SOURCE_DATE_EPOCH` pinned in `config.env` (Tails 7.19.1 release date,
  overridable; value used is recorded in `/marock/manifest.json`).
- Staging file modes/timestamps normalized; injected-file timestamps and
  volume modification date set from the epoch; manifest JSON sorted keys;
  overlay cpio sorted, uid/gid 0, fixed gzip mtime.
- `make repro` proves same-host/same-toolchain bit-identical rebuilds.
  Cross-host reproducibility (other xorriso versions) is **not** yet proven
  and needs a second build host.

## Honest limitations

- Remastering **breaks upstream Secure Boot signatures**. Secure Boot needs
  a signed UKI + enrolled Marock MOK key (Agents 05/08); not claimed here.
- The ISO is **not LUKS-encrypted** — an ISO9660 image cannot be and still
  boot. Encryption lives on the installed USB layout (ESP + LUKS2 system
  partition + dm-verity), per `docs/BASELINE.md`. The Secure Mode menuentry
  on the ISO is a labeled prototype marker (`marock.mode=secure`), not the
  real Secure Mode.
- `--append-initramfs-overlay` places the `/marock` payload in the early
  boot environment (kernel concatenates initramfs archives) but nothing
  executes it yet; live-boot hook wiring is Agent 07 / source-path work.
- Volume ID left as upstream (live-boot may find the medium by label).
- Boot testing (QEMU/OVMF, physical USB, Lenovo target) is Agents 09/26/27;
  this layer only guarantees a structurally valid, reproducible image.

## CI contract (GitHub Actions, Amendment v6)

`.github/workflows/build-marock.yml` (debian:trixie, `contents:read`, no
secrets) calls exactly:

```sh
build/fetch-tails.sh  --version 7.19.1 --out .cache/
build/remaster.sh --tails-iso .cache/tails-amd64-7.19.1.iso \
                  --channel experimental --out build/out/
```

These top-level wrappers delegate to `build/scripts/`; `--version` must
match the `config.env` pin. `fetch-tails.sh` verifies IDF + SHA-256 +
OpenPGP once, completely (cache hit or not); `verify-tails.sh` remains
the offline verify-only path and is not re-run right after fetch in CI.
Remaster leaves `build/out/marock-linux-<version>-amd64.iso` (channel
suffix already in the version is not duplicated) plus `.sha256` and
`.build.json`. Bare `--dry-run` on every build/installer script
prints the plan with defaults and exits 0 (harness contract). The full
from-source KVM/Vagrant build is a separate experimental job; no claim
until a green run exists.

## Encrypted boot + installer (Amendments v2–v5)

Not an encrypted ISO — **encrypted boot, single key, maximum armor**.
`build/installer/` (shipped in the ISO at `/marock/installer/`, boot entry
*Marock First-Boot Setup*) contains the TTY first-boot wizard and the
installed-USB provisioner: minimal signed stage-0 ESP stub → LUKS2 BOOT
(kernel/initramfs/manifest/locked menu/system keyfile; PBKDF2 ~2 s
calibrated on target + Argon2id slot) → LUKS2 SYSTEM Argon2id unlocked by
keyfile from BOOT → optional PERSISTENCE with own passphrase. Armor
defaults (immutable verified root, no runtime installs, signed
anti-rollback updates, AppArmor/seccomp, USBGuard, IOMMU strict,
egress-deny + Anti-Chupón, amnesia/no-swap, lockdown, signed modules,
IMA) are in `installer/security-policy.json`. See `installer/README.md`
for flow and honest limits (no signed stub yet = ESP not bootable; no
device-mapper in this VM = BOOT population untested here, test images
only; TPM2 sealing enrolls on target).
