# Marock Linux root filesystem — distribution structure

Owner: Agent 03 (Linux Distribution Engineer). Binding baseline:
`docs/BASELINE.md` (Tails 7.19, 2026-12-08; prototype = remaster of the
signature-verified official ISO, source path = overlay on the Tails tree).
Verity mechanics belong to Agent 11 (`rootfs/verity/`), overlay mechanics to
Agent 12 (`rootfs/overlay/`); this document defines *what* the distro is, not
how those mechanisms work internally.

## Principle: minimal, auditable delta

Marock is Tails plus a boot/encryption/network-accounting layer — not a new
desktop. Every package added is attack surface, fingerprinting surface and a
reproducibility liability; every package removed risks breaking upstream
assumptions (dependencies, AppArmor profiles, support scripts, uniform
fingerprint). Therefore the default answer for any package is **keep upstream
as-is**, and the delta below is deliberately near-empty.

## Package delta over Tails 7.19

Machine-readable form: `config/packages.delta.yaml` (validated by
`config/check_delta.py`). Summary:

### Added (conditional — only if absent from the verified upstream image)

| Package | Why | Condition |
|---|---|---|
| `cryptsetup-bin` | Provides `veritysetup` for dm-verity tree creation/verification in Secure Mode (Agents 08/11) and `cryptsetup` for LUKS2 (Agent 10). Tails ships LUKS tooling for Persistent Storage, so this is expected to already be present. | Add only if `dpkg-query` on the extracted upstream squashfs shows it missing; take it from the *same Debian snapshot* Tails 7.19 was built from, never from a floating mirror. |
| `nftables` | Anti-Chupón accounting/default-deny additions (Agents 16/18) are expressed as nftables rules layered over Tails' Tor enforcement. | Same condition as above. If upstream enforces via iptables-nft compatibility, prefer that and add nothing. |

Nothing else is added. In particular, **no** VPN client (would weaken/confuse
Tor anonymity), **no** alternative browser (fingerprinting), **no** extra
desktop apps, **no** telemetry/analytics agents, **no** remote-access servers
(sshd etc.), **no** package-manager GUI. Marock's own code (boot entries,
initramfs hooks, Anti-Chupón accounting, installer) ships as plain files in
this repository, not as new Debian packages, so it is reviewable as a diff.

### Removed

**None.** Rationale: (1) removing user-facing apps changes the fingerprint
relative to the Tails user set without a demonstrated security gain;
(2) removals cascade through dependencies and can silently break AppArmor
profiles, Greeter/persistence features or upgrade paths; (3) Normal Mode must
preserve upstream behavior per baseline. If a future audit (Agent 24/25)
proves a package is a concrete liability, removal goes through the delta file
with evidence, a dependency-impact note and a fingerprinting note (Agent 19).

### Changed (configuration only, no version changes)

- No package is upgraded, downgraded or recompiled relative to upstream.
  Kernel, Tor client and Tor Browser stay exactly at the Tails 7.19 versions
  (kernel 6.12.121, Tor 0.4.9.18, Tor Browser 16.0.4 per baseline).
- Configuration changes are limited to the files listed in
  `config/filesystem.yaml` (identity, mount policy, apt pinning) plus the
  boot/initramfs/firewall files owned by Agents 06/07/16/18.

## Filesystem configuration

Full spec: `config/filesystem.yaml`. Essentials:

- **Base system**: upstream squashfs, mounted read-only; in Secure Mode
  verified by dm-verity against the signed manifest before mount (Agent 11).
  No writes to the base layer ever; session writes go to a tmpfs overlay
  (Agent 12) and die at shutdown.
- **Identity**: `/etc/os-release` identifies Marock (derived from Tails
  7.19) so support/bug reports are honest about not being stock Tails;
  hostname stays a generic constant, `/etc/machine-id` is transient/empty so
  no stable identifier is minted. Identity strings must never include
  per-device or per-user data.
- **Mount hardening** (where compatible with upstream live-boot behavior):
  `nosuid,nodev,noexec` on tmpfs mounts that do not need execution
  (`/tmp` exceptions documented if an upstream app requires it — test, don't
  assume), `hidepid` evaluated but not forced if it breaks the Greeter.
- **apt**: sources pinned to the Debian snapshot used for Tails 7.19;
  no automatic upgrades, no third-party repositories, no `apt` use at
  runtime in Secure Mode (the verified rootfs is immutable; updates mean a
  new signed image). Additional-software persistence, if kept from upstream,
  stays inside the separate LUKS2 persistence partition (Agent 14).
- **Separation**: system (verified squashfs) / session (tmpfs overlay) /
  user data (optional separate LUKS2 persistence) are three distinct layers;
  nothing user-specific is baked into the image.

## Reproducibility at package level

Spec: `config/reproducibility.md`. In short: pin the upstream ISO by
SHA-256, extract and record the full package manifest (`dpkg-query` name,
version, architecture) from the verified image, source any conditional
addition from the same Debian snapshot with its `.deb` SHA-256 recorded,
rebuild the squashfs with deterministic options and a fixed
`SOURCE_DATE_EPOCH`, and publish manifest + delta + hashes with each release
so a third party can diff Marock against stock Tails 7.19 package by package.
Remastering cannot reproduce upstream's signatures (baseline): the Marock
image is reproducible *as a transformation of the pinned upstream ISO*, and
must be described exactly that way — never as a from-source reproducible
build until the Debian+KVM source path is actually used.

## Licensing

See `LICENSES/`: Tails source is GPL-3.0-or-later, most included software is
unmodified Debian packages under their own licenses, and non-free firmware
blobs are included upstream. Marock's own code is GPL-3.0-or-later; a release
must publish corresponding source (this repo + pinned upstream references +
snapshot pointers), preserve copyright/license notices, and must not use the
Tails trademark to imply endorsement.
