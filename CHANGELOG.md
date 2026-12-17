# Changelog — Marock Linux

All notable changes to Marock Linux are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning is pre-1.0 and experimental until the release gates in
`audits/final-audit.md` pass (see `docs/product/release-engineering.md`).
**No release so far is stable, audited, or Secure-Boot-claimed.**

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
