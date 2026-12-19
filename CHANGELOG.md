# Changelog — Marock Linux

All notable changes to Marock Linux are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning is pre-1.0 and experimental until the release gates in
`audits/final-audit.md` pass (see `docs/product/release-engineering.md`).
**No release so far is stable, audited, or Secure-Boot-claimed.**

## [Unreleased]

### Added
- dm-verity enforced in Secure Mode: wizard builds the hash tree and
  a signed manifest v2 (per-install Ed25519 key inside encrypted
  BOOT — integrity against a SYSTEM-only writer, not release
  authenticity; Mario's offline key remains the gate), and
  secure-unlock verifies signature + full tree fail-closed before
  exposing the verified squashfs. Authenticated anti-rollback and
  physical Lenovo evidence remain pending; this is Unreleased-tree
  behavior, not present in the shipped 0.3.0-experimental image.
  ISO Setup/Secure marker entries and `break=` now fail closed via an
  init-top guard.
- Daemon presence confirmation: destructive/deprotecting actions
  require a single-use code (90 s, bound to action+params+uid+pid)
  shown only in a verified Marock GUI or on the console tty; uid 1000
  alone no longer suffices. All GUIs share the `marock.confirm` client.
  Correction (audit 300, G-04 reopened — not closed): an earlier version
  delivered the code in a session-bus notification body and claimed other
  session clients could not eavesdrop. That was false — any same-uid
  process can `BecomeMonitor`/eavesdrop on the session bus and capture
  the code, then answer from its own bound pid. The code now never
  travels over the session bus; notifications are code-less alerts only.
  Still pending: real session-bus monitor test, updating the one test
  that still expects the old channel (`test_channel_order_and_gui_gate`
  currently fails, suite 21/22 — it encodes the insecure behavior), and
  real-GNOME/Lenovo evidence. G-04 stays reopened until all three land.
- init-bottom fail-closed in Secure Mode (poweroff loop if the
  armor layer is incomplete); Normal Mode boots with an
  unmistakable ARMOR-DEGRADED marker.
- Backup daemon+GUI wiring (6 actions, typed RESTAURAR/PODAR plus
  presence code), symlink-chain closure, ephemeral GNUPGHOME.
- MOK guided enrollment/verification with evidence (`mok.py`);
  `protected` stays false until a MOK-signed boot chain exists.
- Duress PIN minimum unified to 6; BOOT key-slot inventory in GUI.
- Release signing tooling, fail-closed (no key exists yet, nothing is
  signed): one offline Ed25519/OpenSSL scheme for `SHA256SUMS`,
  `release-metadata.json` and the update manifest, superseding the
  GPG/minisign proposals. `sign-release.sh` refuses in-repo or
  open-permission keys and publishes nothing on failure;
  `verify-release.sh` requires signatures pinned by out-of-band
  fingerprint (`--allow-unsigned` is explicit and labeled UNSIGNED);
  `updates.py` pins `key_id` and fails before any network fetch
  without the ceremony pin. Mario's air-gapped key ceremony
  (generation, backups, rotation, revocation) documented in
  `docs/product/release-signing-ceremony.md`.

### Fixed
- G-31 (P0, fix in tree, proof pending): `block_installer_fallback` in
  `marock-secure-unlock` demanded a long 8-4-4-4-12 UUID for MAROCKLIVE,
  but MAROCKLIVE is FAT32 and blkid reports the short volume serial
  (`XXXX-XXXX`, e.g. `4D41-524C`), so the guard always failed and Secure
  Mode died after verification in the real provisioned layout
  (ESP+MAROCKLIVE+BOOT+SYSTEM on one stick). The tree now accepts the FAT
  serial format (without widening the LUKS/ext `is_uuid` check), writes it
  verbatim to `devices-already-tried-to-mount`, and blocks every
  MAROCKLIVE present. The test stub now returns the realistic short
  serial `4D41-524C` and requires success (installer suite: 38 tests OK,
  1 skipped, 2026-12-18). Still pending: QEMU and physical Lenovo Secure
  re-runs in the real provisioned layout — unit-green is not hardware
  proof, so G-31 is not yet closed.
- G-32 (P1, fix in tree, proof pending): the wizard summary claimed the
  BOOT/SYSTEM/PERSIST space was overwritten, but only the first/last
  16 MiB were zeroed, so old plaintext from a reused stick could remain
  readable in raw form inside the encrypted partitions (worst in PERSIST,
  never opened after `luksFormat`). The wizard now overwrites each whole
  partition with zeros before `luksFormat`, with readback checks, and the
  summary states the honest limits: logical overwrite only (flash
  wear-leveling may retain unreachable cells), unassigned space untouched.
  A seeded-pattern unit test over a partition interior passes
  (`test_wipe_overwrites_whole_partition_interior`). Still pending: QEMU
  seeded-pattern provisioning test, real wipe timing on the
  Kingston/Lenovo, and an explicit decision on unassigned-space erasure
  (offer it explicitly or document it before CREATE; never promise it
  by default).
- G-33 (P1, coverage added, proof pending): `offer_interrupted_cleanup`
  (`BORRAR`), `find_installer`, `validate_installer`,
  `revalidate_installer`, `provision_partitions` and `free_mib` had only
  text asserts; the recovery path from the real Lenovo failure of
  2026-12-17 never ran automated. They now have behavioral tests with
  PATH stubs (blkid/parted/mount/…): `BORRAR` happy path deletes in
  order, and marker present, unreadable ESP, foreign partlabel, changed
  identity, or a non-`BORRAR` answer never call `parted rm`; duplicate
  MAROCKLIVE/MAROCKESP labels are rejected. Still pending: QEMU
  `wizard-interrupted` mode, wizard recovery/persistence branches with
  real answers (QEMU happy path answers `n`/`n`), and the physical
  Lenovo run — stub-green does not prove kernel/udev timing.

### Known limits (Unreleased)
- Internal final audit remains **NO-GO** for stable/release/sale claims:
  no stable label, no external audit, no release signing key (G-03), ESP
  unauthenticated until a MOK-signed chain is proven (G-01, `protected`
  stays false), G-04 reopened above, G-31/G-32/G-33 fixed-or-covered in
  tree but awaiting QEMU/physical proof, and full physical Lenovo
  evidence (wizard, Secure, Normal, BORRAR, negatives) still missing.
  No paid/premium offer exists while this verdict stands, and no
  valuation is claimed; the GPL permits charging for hardware, support
  or verification, never for closing the source. Open gaps:
  `docs/product/grietas.md`.

## [0.3.0-experimental] — Apps & armor (2026-12-17)

### Added
- GNOME app suite installed into the live session at boot (init-bottom hook,
  both Normal and Secure modes; Normal Mode never unlocks LUKS):
  Marock Control Center, Firewall & Anti-Chupón, App Network (Tor/Sin red),
  Camera & Mic, Encryption, Duress PIN.
- Default wallpaper: black background, large white "ML" (generated
  deterministically at build time; binary not committed).
- Stock Tails "Persistent Storage" app replaced by "Espacio Persistente
  (Marock)": LUKS2 Argon2id persistence with its own passphrase, create /
  unlock / lock / change passphrase / crypto-erase from GUI. Normal Mode
  never auto-unlocks it. Stock Tails bind-mount presets are not replicated.
- Marock Tor app: 3D relay globe (real consensus data, never fabricated),
  relay/country pinning, random relay, live exit-location banner, circuit
  rotation timer, bridges/ISP-protection panel, torrc hardening snippet.
- Marock Perfiles: multi-profile GUI (Normal / Blindado / Lockdown /
  Anti-ISP / Ubicación cambiante + custom profiles).
- Marock Anti-Stingray: WWAN/cellular kill, Wi-Fi evil-twin detection,
  BSSID pinning, rogue DHCP/DNS and ARP-spoof checks, guard daemon with
  auto-disconnect.
- Marock Killswitch (optional, off by default): Tor-down/panic network cut
  (nftables + rfkill), encrypted cross-shutdown log with clean/unclean
  shutdown decision and auto-reactivation.
- Anti-tracking: camera/mic/GPS/Bluetooth system-level kills; Bluetooth
  disabled automatically at boot; one-button Wi-Fi+Ethernet kill.
- Root daemon `marock-agentd` (62 allowlisted actions, uid gate, AppArmor
  profile) behind all GUIs; nftables firewall modes normal/secure/lockdown
  with Anti-Chupón accounting counters (never ACCEPT/REDIRECT).
- Kernel cmdline hardening on Secure/Setup entries
  (`lockdown=integrity iommu=force init_on_free=1 slab_nomerge pti=on
  vsyscall=none debugfs=off`); Marock Normal stays upstream-identical.
- 156 app tests wired into CI via `tests/installer/test_apps_suite.py`.

### Changed
- Version unified as **0.3.0-experimental**: `MAROCK_VERSION` in
  `build/config.env` is the single source of truth (installer, ISO,
  SBOM, daemon and update defaults read/agree with it).
- ISO remaster now embeds the apps overlay by default (was opt-in).
- Tails base bumped 7.19 → **7.19.1** (unscheduled security release,
  kernel 6.12.122); pins in `build/config.env`, workflow reads them.

### Fixed
- CI: Debian Trixie `libcryptsetup` has internal Argon2 (no
  `libargon2.so.1` to bundle); installer build no longer requires it.
- CI: tests no longer depend on committed wallpaper PNG or exec bits
  (snapshot uploads are text-only / 100644; both restored at build time).

## [0.2.0-experimental] — Installer USB image (2026-12-17)

### Added
- Flashable UEFI installer `.img` (Rufus DD / balenaEtcher, 16+ GiB stick)
  that self-provisions on the same stick: first-boot TTY wizard (strong
  passphrase, `CREATE` confirmation) creates LUKS2 BOOT 512 MiB
  (GRUB PBKDF2 + Argon2id slots) and LUKS2 SYSTEM 4096 MiB (Argon2id,
  random keyfile inside encrypted BOOT, never on kernel cmdline).
- Secure Mode: GRUB cryptodisk TTY prompt → encrypted BOOT menu →
  initramfs unlocks SYSTEM. Single key typed once; persistence keeps its
  own passphrase, off by default.
- GRUB default entry **Marock Normal**, timeout 10 s.
- UKI/MOK signing pipeline proven on dummy keys only (Secure Boot NOT
  claimed; enrollment steps in `boot/uefi/README.md`).
- QEMU/OVMF end-to-end provisioning evidence; deterministic image builds.
- CI (GitHub Actions, Debian Trixie): harness, unit tests, fetch+verify
  pinned Tails, remaster ISO, build installer image, checksums, artifacts;
  manual-run-only experimental prerelease step.

### Known limits
- Physical Lenovo provisioning + Secure boot not yet evidenced.
- dm-verity / signed manifest not yet enforced in the Secure path.
- Releases unsigned (no Marock release signing key exists yet).

## [0.1.0-prototype] — First remaster (2026-12-16/17)

### Added
- Experimental remastered ISO from signature-verified Tails 7.19
  (SHA-256 + OpenPGP against pinned fingerprint
  `A490 D0F4 D311 A415 3E2B B7CA DBB8 02B2 58AC D84F`), deterministic
  across repeated host builds.
- Design baseline (`docs/BASELINE.md`, amendments v2–v6): encrypted BOOT
  (not encrypted ISO), first-boot TTY password setup, single key +
  extreme security, maximum armor, GitHub Actions/Debian build env.
- 30-agent build: threat model, authenticated boot, initramfs fail-closed
  unlock, LUKS2 provisioning, dm-verity + Ed25519 manifest prototypes,
  firewall/Anti-Chupón, red-team fixtures, final audit (**NO-GO** for
  stable/release claims until gates pass).
- First physical Lenovo boot PASS (2026-12-17): Kingston USB, UEFI,
  desktop reached, Wi-Fi and audio working. Secure Mode on the ISO was an
  experimental marker only.
