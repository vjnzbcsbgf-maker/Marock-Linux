# Marock Linux

**Privacy is architecture. Security is verification.**

Marock Linux is an independent, privacy-focused live operating system derived
from **Tails 7.19.1** (upstream stable release, 2026-12-17), for x86_64/UEFI —
target hardware: Lenovo IdeaPad L340-15API (Ryzen 7 3700U, Radeon Vega 10).
Other PCs are untested; no general compatibility is claimed.

> **Status: 0.3.0-experimental** (installer image + GNOME app suite; ISO also built).
> Flash `marock-linux-0.3.0-experimental-installer-amd64.img` with Rufus
> (DD mode) or balenaEtcher to a 16+ GiB USB, boot UEFI, run
> **Marock First-Boot Setup** once: the TTY wizard (before the OS) creates
> your single boot password and provisions encrypted BOOT + SYSTEM LUKS2
> partitions in the stick's free space. GRUB default entry is
> **Marock Linux (Normal Mode)**, timeout 10 s. Not production-ready. The
> independent final auditor's verdict for any release claim is **NO-GO** until
> the gates in `audits/final-audit.md` pass with evidence. Read the honest
> limits below before trusting this system with anything.

## What it is

- **Normal Mode** — close to upstream Tails behavior (plus the Marock app
  overlay); Tor enforcement is inherited from Tails, not re-proven here.
- **Marock Secure Mode** — encrypted boot (experimental; see limits):
  - First boot runs a **TTY setup wizard** that creates your single boot
    password and provisions the installed USB.
  - Every boot asks that password in a **TTY prompt before the boot menu and
    before the OS**. It unlocks the **LUKS2-encrypted BOOT partition**
    (kernel, initramfs, keyfile and menu live inside ciphertext; the ESP
    with upstream shim/GRUB and Marock's `grub.cfg` stays in clear, because
    stock UEFI firmware cannot read LUKS. That ESP is **not** authenticated
    until a Marock MOK is enrolled — evil-maid risk R-01.)
  - A random keyfile inside the encrypted boot unlocks the **LUKS2 system**
    (Argon2id). Fail-closed, no rescue shell. (dm-verity + signed
    manifest + anti-rollback are designed and unit-tested but **not yet
    enforced** in the Secure boot path — see Honest limits.)
  - Optional separate encrypted persistence (own passphrase, off by
    default). TPM2 sealing is designed but **not yet implemented** in the
    installer wizard.
  - **Firewall (experimental)**: nftables rules designed for default-deny
    in Secure/Lockdown modes (only the `debian-tor` user egresses;
    IPv6/DNS/LAN denied), loaded by a unit ordered before NetworkManager.
    Not yet leak-tested on physical hardware. **Anti-Chupón** accounting and
    unexpected-traffic alerts (transparent anti-data-drain; never carrier
    billing circumvention).
  - Hardening measures: read-only squashfs root, an AppArmor profile for
    the Marock daemon (shipped, parser verification pending), kernel
    lockdown + IOMMU cmdline in Secure/Setup, USBGuard example rules (not
    overriding Tails policy), no swap/hibernation, amnesia by default.
    No anti-malware/rootkit guarantee is claimed.
  - **GNOME app suite** (folder "Marock", ML wallpaper by default):
    Control Center, firewall/Anti-Chupón, per-app network (Tor/no-net),
    camera/mic/GPS/Bluetooth system controls (mic capture muted, not
    module-unloaded; Bluetooth off at boot),
    encrypted persistence app replacing the stock Tails one, Duress PIN,
    Tor 3D relay map with manual/random relay + rotation + anti-ISP
    bridges panel, multi-profile GUI, anti-Stingray rogue-network guard,
    and an optional killswitch with encrypted cross-shutdown log.
    Normal Mode runs the apps **without unlocking encrypted partitions**.
    Details: `docs/apps-y-blindaje.md`, test sheet
    `docs/prueba-apps-0.3.0.md`.

## Honest limits

- An ISO cannot itself be LUKS-encrypted and still boot; the ISO is transport
  + live medium (integrity via SHA-256 checksums, currently **unsigned** —
  no Marock release signing key exists yet). Encryption lives
  in the installed USB layout.
- Remastering Tails breaks upstream Secure Boot signatures: Secure Boot is
  only claimed after a signed boot chain + your enrolled MOK key are
  proven on the machine (not yet done).
- GRUB unlocks LUKS2 with PBKDF2 only (no Argon2id): mitigated with maximum
  tolerable iterations + enforced strong passphrase + Argon2id slot.
- One single key opens boot + system by design (founder's choice); whoever
  learns it and has the USB can boot. Persistence keeps its own passphrase.
- Compromised firmware/hardware and coercion are out of scope for any
  software; see `THREAT_MODEL.md`. No signature-antivirus theater.
- Physical Lenovo L340-15API: 0.1.0 ISO booted UEFI via Rufus ISO mode,
  Marock entry reached Greeter, Wi-Fi + audio OK (2026-12-17). The 0.2.0/0.3.0
  installer image + wizard provisioning are QEMU/OVMF-tested end to end
  (2026-12-17: GRUB default Normal 10 s, TTY wizard provisioned LUKS2
  BOOT+SYSTEM on a 16 GiB test disk, Secure Mode TTY password unlocked
  BOOT, keyfile unlocked SYSTEM, live system reached systemd + Tor);
  physical provisioning on the Lenovo is the next evidence gate. Matrix in
  `docs/compatibility-lenovo.md`.
- Secure Mode (0.2.0+, current 0.3.0-experimental): GRUB cryptodisk unlocks BOOT (PBKDF2), keyfile cpio
  from inside BOOT unlocks SYSTEM in initramfs. dm-verity + signed
  manifest enforcement in the Secure boot path is not yet wired into the
  installer image; do not treat 0.3.0-experimental as the full armor design yet.

## Build

GitHub Actions (`.github/workflows/build-marock.yml`) builds in a Debian
Trixie container: test harness, fetch + verify official Tails 7.19.1 ISO
(SHA-256 + OpenPGP), remaster (deterministic in local repeat builds;
 cross-host hash equality not yet proven), checksums/metadata artifacts.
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

**La privacidad es arquitectura. La seguridad es verificación.**

Marock Linux es un sistema operativo live enfocado en privacidad, derivado de
**Tails 7.19.1**, para x86_64/UEFI, pensado para la Lenovo IdeaPad L340-15API
(otros PCs sin probar; no se afirma compatibilidad general).

**Estado: 0.3.0-experimental (imagen instaladora + suite de apps GNOME),
no listo para producción.**

- **Normal Mode:** comportamiento cercano a Tails upstream (más el overlay
  de apps Marock); el enforcement de Tor se hereda de Tails.
- **Marock Secure Mode:** arranque cifrado (experimental). El primer
  arranque corre un wizard en TTY que crea tu única contraseña de boot; cada
  arranque la pide en TTY antes del menú y del sistema operativo, desbloquea
  la partición BOOT cifrada con LUKS2 (kernel, initramfs, manifiesto y menú
  en texto cifrado; la ESP con shim/GRUB upstream y el `grub.cfg` de Marock
  queda en claro y sin autenticar hasta enrolar una MOK) y desbloquea el
  sistema LUKS2 con keyfile interno (dm-verity + manifiesto firmado
  diseñados, aún no impuestos en la ruta Secure; TPM2 diseñado, no
  implementado). Firewall nftables experimental con Anti-Chupón
  anti-drenaje (sin prueba de fugas en hardware físico aún), reglas
  USBGuard de ejemplo, perfil AppArmor del daemon, lockdown del kernel,
  sin swap, amnesia por defecto. Suite de apps en el
  menú GNOME (carpeta Marock, wallpaper ML): control center, red por app,
  controles de cámara/mic/GPS/Bluetooth (mic silenciado en captura,
  no módulo descargado; Bluetooth apagado al arrancar),
  persistencia cifrada que sustituye la app stock de Tails, Duress PIN,
  mapa 3D de relays Tor con rotación y anti-ISP, multiperfil,
  anti-Stingray y killswitch opcional con log cifrado. Normal Mode usa
  las apps sin desbloquear las particiones cifradas.
- Límites honestos: la ISO no va cifrada (es transporte; el cifrado vive en
  el USB instalado), Secure Boot solo con clave MOK enrolada, una sola clave
  abre boot + sistema por decisión del fundador, y el firmware comprometido
  queda fuera del alcance de cualquier software.

**Privacy is architecture. Security is verification.**
