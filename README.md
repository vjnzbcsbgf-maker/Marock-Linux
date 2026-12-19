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
> **Marock Linux (Normal Mode)**, timeout 10 s. Not production-ready, not
> stable, and not externally audited. The internal final audit's verdict for
> any release claim is **NO-GO** until the gates in `audits/final-audit.md`
> pass with evidence; open gaps are tracked in `docs/product/grietas.md`.
> Fixes described as "in tree / Unreleased" below are **not** in the
> 0.3.0-experimental image until a new image is built and tested. Read the
> honest limits below before trusting this system with anything.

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
    stock UEFI firmware cannot read LUKS. That ESP is **not** authenticated:
    enrolling a Marock MOK alone does not authenticate `grub.cfg`, cmdline,
    initrd or squashfs (`protected` stays false until a MOK-signed boot
    chain exists and is proven) — evil-maid risk R-01 / G-01.)
  - A random keyfile inside the encrypted boot unlocks the **LUKS2 system**
    (Argon2id). Fail-closed, no rescue shell. In the Unreleased tree,
    dm-verity + a signed manifest v2 are enforced fail-closed in the Secure
    path, but the signing key is **per-install** and lives inside encrypted
    BOOT: it detects a SYSTEM-only writer, it does not prove official
    origin, and whoever knows the boot password can extract it and re-sign.
    Authenticated anti-rollback, an offline release key, and physical
    Lenovo evidence are still pending — see Honest limits. The shipped
    0.3.0-experimental image does not yet enforce dm-verity.)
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
  - **Presence confirmation (Unreleased, G-04 reopened — not closed):**
    destructive/deprotecting daemon actions require a single-use code
    (90 s, bound to action+params+uid+pid). The code is shown only in a
    verified Marock GUI or on the console tty — **never** in a desktop
    notification, because any same-uid process can monitor the session bus
    (`BecomeMonitor`/eavesdrop) and capture it; notifications are code-less
    alerts only. Still pending: a real session-bus monitor test, updating
    the one test that still expects the old notification channel (the
    confirmation suite is currently red on exactly that test, 21/22 —
    it encodes the insecure behavior, so green-by-reverting is not an
    option), and evidence in a real GNOME session on the Lenovo. If no safe channel delivers, the
    action must fail closed, never fall back to a notification with code.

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
- Secure Mode (0.2.0+, current 0.3.0-experimental): GRUB cryptodisk
  unlocks BOOT (PBKDF2), keyfile cpio from inside BOOT unlocks SYSTEM
  in initramfs. dm-verity + signed-manifest
  enforcement exists in the Unreleased tree, not in the shipped
  0.3.0-experimental installer image; do not treat either as the full armor
  design yet.
- Known Secure-boot bug found by audit (G-31, fix in tree, proof pending):
  the installer-fallback guard rejected MAROCKLIVE's short FAT volume serial
  (`XXXX-XXXX`, e.g. `4D41-524C`) because it demanded a long UUID, so Secure
  Mode could die after verification in the real provisioned layout
  (ESP+MAROCKLIVE+BOOT+SYSTEM on one stick). The tree now accepts and
  records the FAT serial verbatim (and blocks every MAROCKLIVE present);
  the test stub now returns the realistic short serial `4D41-524C` and
  requires success (installer suite: 38 tests OK, 1 skipped, 2026-12-18).
  QEMU + physical Lenovo Secure re-runs are still required before
  calling this closed — unit-green is not hardware proof.
- Reused-USB remanence (G-32): earlier wizard builds zeroed only the first
  and last 16 MiB of BOOT/SYSTEM/PERSIST, so old plaintext could survive
  readable in raw form inside those partitions (worst in PERSIST, which the
  wizard never opens after `luksFormat`) despite text claiming the space
  was overwritten. The tree now overwrites each whole partition with zeros
  before `luksFormat` (minutes on slow USB), but that is a **logical**
  overwrite: flash wear-leveling may retain unreachable old cells, and
  unassigned space outside the partitions is not touched and may hold
  recoverable old data. A seeded-pattern unit test over a partition
  interior passes; the QEMU seeded-pattern provisioning test and real
  wipe timing on the Kingston/Lenovo are still pending. Do not reuse a
  stick with a sensitive history expecting physical erasure.
- Recovery coverage (G-33): the interrupted-install `BORRAR` cleanup and
  disk validation now have behavioral tests with PATH stubs (happy path
  deletes in order; marker present, unreadable ESP, foreign partlabel,
  changed identity, or a non-`BORRAR` answer never call `parted rm`;
  duplicate labels rejected). Still missing: a QEMU `wizard-interrupted`
  run (provision halfway, reboot into Setup, type `BORRAR`, complete),
  wizard recovery/persistence branches with real answers (the QEMU happy
  path answers `n`/`n`), and the physical Lenovo run. Stub-green does
  not prove kernel/udev timing on hardware.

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
`docs/product/grietas.md` (open-gap registry; read it before trusting any
"closed" claim) · `audits/` (internal agent reports, boot-integrity,
red-team, final audit — internal review, not an external audit)

## Licenses

Marock Linux code: GPL-3.0-or-later. Based on Tails (GPL-3.0-or-later,
© Tails developers) and Debian packages under their own licenses; see
`LICENSES/`. The GPL permits charging for copies, hardware, support or
auditing services, but it does not permit closing the code: recipients keep
their source and redistribution rights, so any future paid offer must be
justified by hardware, support or verification work — not by withholding
source. There is currently **no paid or premium offer**: while the
internal audit verdict is NO-GO, Marock is not sold as a finished
product at any price, and no valuation figure is claimed. Any future
tier would have to be justified by hardware, support, or independent
verification work actually delivered — never by withholding source,
and never before the gates in `docs/product/grietas.md` close with
evidence. Marock Linux is not affiliated with or endorsed by Tails or the
Tor Project. "Tails" is a trademark of The Tor Project, Inc.

---

## En español

**La privacidad es arquitectura. La seguridad es verificación.**

Marock Linux es un sistema operativo live enfocado en privacidad, derivado de
**Tails 7.19.1**, para x86_64/UEFI, pensado para la Lenovo IdeaPad L340-15API
(otros PCs sin probar; no se afirma compatibilidad general).

**Estado: 0.3.0-experimental (imagen instaladora + suite de apps GNOME),
no listo para producción, no stable y sin auditoría externa.** La auditoría
interna final mantiene **NO-GO** para cualquier claim de release; las
grietas abiertas viven en `docs/product/grietas.md`. Lo marcado «en árbol /
Unreleased» aún no está en la imagen 0.3.0-experimental hasta construir y
probar una imagen nueva.

- **Normal Mode:** comportamiento cercano a Tails upstream (más el overlay
  de apps Marock); el enforcement de Tor se hereda de Tails.
- **Marock Secure Mode:** arranque cifrado (experimental). El primer
  arranque corre un wizard en TTY que crea tu única contraseña de boot; cada
  arranque la pide en TTY antes del menú y del sistema operativo, desbloquea
  la partición BOOT cifrada con LUKS2 (kernel, initramfs, manifiesto y menú
  en texto cifrado; la ESP con shim/GRUB upstream y el `grub.cfg` de Marock
  queda en claro y sin autenticar: enrolar una MOK por sí solo no autentica
  `grub.cfg`/cmdline/initrd/squashfs) y desbloquea el sistema LUKS2 con
  keyfile interno. En el árbol Unreleased, dm-verity + manifiesto firmado
  v2 se imponen fail-closed, pero la clave es por instalación y vive dentro
  del BOOT cifrado (detecta quien escribe solo SYSTEM; no prueba origen
  oficial); anti-rollback autenticado, clave offline de release y evidencia
  física en la Lenovo siguen pendientes, y la imagen 0.3.0 publicada aún no
  impone dm-verity. TPM2: diseñado, no implementado. Confirmación de
  presencia (Unreleased, G-04 reabierta, no cerrada): las acciones
  destructivas del daemon exigen código de un solo uso mostrado solo en GUI
  Marock verificada o tty, nunca por notificación, porque cualquier proceso
  del mismo uid puede monitorizar el bus de sesión
  (`BecomeMonitor`/eavesdrop); faltan test con bus real, actualizar el
  único test que aún espera el canal viejo (suite en rojo 21/22 en ese
  test, que codifica el comportamiento inseguro) y evidencia en
  GNOME real. Firewall nftables experimental con Anti-Chupón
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
  el USB instalado), Secure Boot solo con cadena firmada por MOK probada
  (enrolar no basta), una sola clave abre boot + sistema por decisión del
  fundador, y el firmware comprometido queda fuera del alcance de cualquier
  software. G-31 (arreglo en árbol, prueba pendiente): el guard anti-fallback
  rechazaba el serial FAT corto de MAROCKLIVE (`4D41-524C`) y Secure podía
  morir en el layout real provisionado; el stub ya devuelve el serial
  corto realista y exige éxito (suite instalador 38 OK, 1 skipped), pero
  faltan re-ejecución QEMU + física: verde unitario no es prueba en
  hardware. G-32: builds anteriores solo ponían a cero los
  extremos de BOOT/SYSTEM/PERSIST y podía sobrevivir plaintext viejo legible
  en crudo; el árbol sobrescribe cada partición entera antes de cifrar
  (test unitario con patrón sembrado en el interior en verde; QEMU con
  patrón sembrado pendiente),
  pero es sobrescritura lógica (el wear-leveling puede retener celdas) y el
  espacio sin asignar no se toca. G-33: la recuperación `BORRAR` y la
  validación de disco ya tienen tests conductuales con stubs, pero falta
  el modo QEMU `wizard-interrupted`, las ramas recovery/persistence con
  respuestas reales y la prueba física en la Lenovo. La GPL permite cobrar por copias,
  hardware, soporte o auditoría, pero no cerrar el código: quien reciba el
  sistema conserva sus derechos de fuente y redistribución. Hoy no hay
  oferta de pago ni premium: con el NO-GO vigente no se vende como
  producto terminado a ningún precio ni se afirma ninguna valoración;
  cualquier tier futuro se justificaría solo por hardware, soporte o
  verificación independiente realmente entregados.

**Privacy is architecture. Security is verification.**
