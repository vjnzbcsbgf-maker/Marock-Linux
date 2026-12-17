# Marock Linux

**Privacy is architecture. Security is verification.**

Marock Linux is an independent, extreme-privacy live operating system derived
from **Tails 7.19.1** (stable, 2026-12-17), for x86_64/UEFI — target hardware:
Lenovo IdeaPad L340-15API (Ryzen 7 3700U, Radeon Vega 10) and compatible PCs.

> **Status: 0.2.0 experimental installer image** (0.1.0 ISO also built).
> Flash `marock-linux-0.2.0-experimental-installer-amd64.img` with Rufus
> (DD mode) or balenaEtcher to a 16+ GiB USB, boot UEFI, run
> **Marock First-Boot Setup** once: the TTY wizard (before the OS) creates
> your single boot password and provisions encrypted BOOT + SYSTEM LUKS2
> partitions in the stick's free space. GRUB default entry is
> **Marock Linux (Normal Mode)**, timeout 10 s. Not production-ready. The
> independent final auditor's verdict for any release claim is **NO-GO** until
> the gates in `audits/final-audit.md` pass with evidence. Read the honest
> limits below before trusting this system with anything.

## What it is

- **Normal Mode** — upstream Tails behavior, untouched Tor enforcement.
- **Marock Secure Mode** — encrypted boot, maximum armor:
  - First boot runs a **TTY setup wizard** that creates your single boot
    password and provisions the installed USB.
  - Every boot asks that password in a **TTY prompt before the boot menu and
    before the OS**. It unlocks the **LUKS2-encrypted BOOT partition**
    (kernel, initramfs, signed manifest and menu live inside ciphertext;
    only a minimal signed stage-0 stub is in clear, because stock UEFI
    firmware cannot read LUKS).
  - A random keyfile inside the encrypted boot unlocks the **LUKS2 system**
    (Argon2id); **dm-verity + signed manifest + anti-rollback** verify the
    read-only root before anything mounts. Fail-closed, no rescue shell.
  - Optional TPM2 sealing to your machine, optional separate encrypted
    persistence (own passphrase, off by default).
  - **TOP firewall**: nftables default-deny before NetworkManager, only Tor
    egresses, IPv6/DNS/LAN denied, **Anti-Chupón** traffic accounting and
    unexpected-traffic alerts (transparent anti-data-drain; never carrier
    billing circumvention).
  - Anti-malware/spyware/rootkit armor: immutable verified root, no runtime
    package installs, signed anti-rollback updates, AppArmor + seccomp +
    Landlock confinement, kernel lockdown, signed modules, USBGuard,
    AMD IOMMU strict, no swap/hibernation, RAM clearing, amnesia by default.

## Honest limits

- An ISO cannot itself be LUKS-encrypted and still boot; the ISO is transport
  + live medium (integrity via SHA-256 + signed metadata). Encryption lives
  in the installed USB layout.
- Remastering Tails breaks upstream Secure Boot signatures: Secure Boot is
  only claimed with a signed UKI + your enrolled MOK key.
- GRUB unlocks LUKS2 with PBKDF2 only (no Argon2id): mitigated with maximum
  tolerable iterations + enforced strong passphrase + Argon2id slot.
- One single key opens boot + system by design (founder's choice); whoever
  learns it and has the USB can boot. Persistence keeps its own passphrase.
- Compromised firmware/hardware and coercion are out of scope for any
  software; see `THREAT_MODEL.md`. No signature-antivirus theater.
- Physical Lenovo L340-15API: 0.1.0 ISO booted UEFI via Rufus ISO mode,
  Marock entry reached Greeter, Wi-Fi + audio OK (2026-12-17). The 0.2.0
  installer image + wizard provisioning are QEMU/OVMF-tested end to end
  (2026-12-17: GRUB default Normal 10 s, TTY wizard provisioned LUKS2
  BOOT+SYSTEM on a 16 GiB test disk, Secure Mode TTY password unlocked
  BOOT, keyfile unlocked SYSTEM, live system reached systemd + Tor);
  physical provisioning on the Lenovo is the next evidence gate. Matrix in
  `docs/compatibility-lenovo.md`.
- 0.2.0 Secure Mode: GRUB cryptodisk unlocks BOOT (PBKDF2), keyfile cpio
  from inside BOOT unlocks SYSTEM in initramfs. dm-verity + signed
  manifest enforcement in the Secure boot path is not yet wired into the
  installer image; do not treat 0.2.0 as the full armor design yet.

## Build

GitHub Actions (`.github/workflows/build-marock.yml`) builds in a Debian
Trixie container: test harness, fetch + verify official Tails 7.19.1 ISO
(SHA-256 + OpenPGP), deterministic remaster, checksums/metadata artifacts.
Locally: `make -C build` — see `build/README.md`. The ISO is a release asset,
never committed to git.

## Docs

`ARCHITECTURE.md` · `THREAT_MODEL.md` · `SECURITY.md` · `ROADMAP.md` ·
`docs/` (boot, encryption, network, Anti-Chupón, privacy, recovery) ·
`audits/` (30 agent reports, boot-integrity, red-team, final audit)

## Licenses

Marock Linux code: GPL-3.0-or-later. Based on Tails (GPL-3.0-or-later,
© Tails developers) and Debian packages under their own licenses; see
`LICENSES/`. Marock Linux is not affiliated with or endorsed by Tails or the
Tor Project. "Tails" is a trademark of The Tor Project, Inc.

---

## En español

Marock Linux es un sistema operativo live de privacidad extrema derivado de
**Tails 7.19.1**, para x86_64/UEFI, pensado para la Lenovo IdeaPad L340-15API.

**Estado: prototipo experimental 0.1.0, no listo para producción.**

- **Normal Mode:** comportamiento Tails upstream, Tor intacto.
- **Marock Secure Mode:** arranque cifrado y blindaje máximo. El primer
  arranque corre un wizard en TTY que crea tu única contraseña de boot; cada
  arranque la pide en TTY antes del menú y del sistema operativo, desbloquea
  la partición BOOT cifrada con LUKS2 (kernel, initramfs, manifiesto y menú
  en texto cifrado), verifica manifiesto firmado + dm-verity y monta la raíz
  inmutable. Firewall TOP con Anti-Chupón anti-drenaje, USBGuard, AppArmor,
  lockdown del kernel, sin swap, amnesia por defecto.
- Límites honestos: la ISO no va cifrada (es transporte; el cifrado vive en
  el USB instalado), Secure Boot solo con clave MOK enrolada, una sola clave
  abre boot + sistema por decisión del fundador, y el firmware comprometido
  queda fuera del alcance de cualquier software.

**Privacy is architecture. Security is verification.**
