# Marock Linux — Auditoría SBOM y plan de SBOM de artefacto completo

Frente 7.1/60. Auditoría del SBOM actual y plan para que cada artefacto
publicado (ISO e instalador `.img`) lleve un SBOM completo, verificable y
ligado a ese artefacto concreto. Alcance de esta pasada: solo este archivo;
sin cambios de código, workflow ni push.

## 0. Veredicto

**Hoy hay un SBOM parcial de fuentes, no un SBOM del artefacto.** Es
determinista, honesto en lo que declara (`NOASSERTION` en vez de inventar
versiones) y está embebido en la imagen, pero no inventaría lo que realmente
viaja dentro de la ISO/`.img`: de los 1.868 paquetes dpkg de la base Tails
7.19.1 solo aparecen 8 paquetes upstream de ejemplo, 6 de ellos sin versión.
No puede usarse para cruzar CVEs, ni para una revisión de licencias, ni
sostiene la frase «SBOM completo» en ninguna release (grieta G-28 sigue
abierta). Hasta completar la fase 2 de este plan, la única afirmación
válida es: «SBOM SPDX parcial embebido: componentes Marock + base Tails
pineada; inventario dpkg completo pendiente».

## 1. Estado auditado (2026-12-19)

Generador: `build/scripts/make-sbom.py` (stdlib, SPDX-2.3 JSON).
Invocado con `--strict` desde `build/scripts/remaster.sh` (→
`/marock/sbom.json` en la ISO) y `build/scripts/make-installer-image.sh`
(→ `payload/marock/sbom.json` en el `.img`). Tests: `tests/test-sbom.py`
(9 tests, en verde en esta auditoría) y contrato en
`tests/test-ci-contracts.py`.

Salida actual sobre el árbol de trabajo:

| Métrica | Valor |
|---|---|
| Paquetes | 16 (8 Marock, 8 upstream stub) |
| Archivos listados con SHA-256 | 143 |
| Relaciones | 159 (`DESCRIBES` + `CONTAINS`) |
| Tamaño | ~105 KiB |
| Versiones upstream `NOASSERTION` | 6 de 8 (tor, tor-browser, gnome-shell, debian-userland, cryptsetup, grub) |
| Licencias `NOASSERTION` | todos los paquetes Marock + debian-userland + todos los archivos |

Lo que está bien y hay que conservar:

- **Determinismo**: paquetes/archivos/relaciones ordenados, fecha derivada
  de `SOURCE_DATE_EPOCH`, namespace derivado de contenido (incluye nombre
  de archivo: renombrar cambia el namespace, con test).
- **Fail-closed en los pines**: falta o malforma un pin de
  `build/config.env` (versión, SHA-256/tamaño de la ISO Tails, fingerprint
  OpenPGP) y la generación aborta en vez de emitir un SBOM sin base.
- **Catch-all de `apps/rootfs`**: todo archivo del overlay de apps aparece
  exactamente una vez (incluidos symlinks de directorio y enlaces
  `.wants`), con checksum del target sin seguir el enlace.
- **Honestidad**: lo no pineado se declara `NOASSERTION`, no se inventa.
- La base Tails lleva versión, SHA-256 de la ISO pineada y fingerprint de
  la clave de firma en el comentario.

## 2. Hallazgos

### P0 — El SBOM no describe el artefacto

1. **Se genera desde el árbol de fuentes, antes de cerrar el artefacto, y
   es idéntico para ISO e instalador**, aunque su contenido difiere
   (payload, overlay, ESP, grub.cfg generado). Nada en el documento ata el
   SBOM a un artefacto: sin nombre/hash del ISO/`.img`, sin commit, sin
   marca de árbol sucio, sin entorno de build. Un SBOM generado de un
   checkout distinto al que construyó la imagen es indistinguible.
2. **No está publicado ni firmado.** El workflow vivo
   (`.github/workflows/build-marock.yml`) no genera ni sube el SBOM como
   asset; `SHA256SUMS` solo cubre `*.iso`/`*.img` y va sin firmar. La
   copia embebida es auto-declarada: quien sustituya la imagen sustituye
   también su SBOM. (La propuesta `build-marock-v3.yml.proposed` sí lo
   sube, pero genera desde el repo, no desde el artefacto, y no es el
   workflow vivo.) Coincide con `release-engineering.md` y
   `releases/README.md`: no se puede afirmar «SBOM publicado».
3. **Orden de generación en la ISO**: el overlay cpio del initrd se cierra
   antes de generar `sbom.json`/`manifest.json`, así que la copia de
   `/marock` dentro del initrd no contiene el SBOM que sí lleva el
   `/marock` de la ISO. Dos copias del payload con contenido distinto.

### P1 — Cobertura: falta casi todo lo que viaja

4. **Sin inventario dpkg.** `LICENSES/THIRD-PARTY.md` ya demostró, desde la
   ISO verificada, que los datos existen: `/live/filesystem.packages`
   (1.868 paquetes con versión, SHA-256 conocido), `var/lib/dpkg/status`
   (1.868 stanzas, concuerda), 1.842 copyrights en `usr/share/doc/*/`,
   `etc/os-release` con commit de Tails. El SBOM no usa nada de eso: un
   stub `debian-userland` con versión y licencia `NOASSERTION` sustituye a
   1.868 paquetes. Sin versiones no hay cruce con CVE/USN/DSA posible.
5. **Componentes no-dpkg ausentes**: Tor Browser
   (`/usr/local/lib/tor-browser`, fuera de dpkg), los scripts/config de
   Tails en el squashfs, shim firmado y binarios EFI de la ESP,
   `vmlinuz`/`initrd.img`/`filesystem.squashfs` como componentes con hash.
   El stub `grub` no distingue grub firmado, grub unsigned ni shim.
6. **Archivos Marock embarcados que no se listan** (se copia al artefacto
   pero el SBOM no escanea esas rutas):
   - ISO: todo `build/installer/.` (wizard, `provision-installed-usb.sh`,
     `make-gpt.py`, `grub-pbkdf2-hash.py`, `security-policy.json`), todo
     `initramfs/.`, y los generados en staging (README, early-hook,
     `manifest.json`, grub/isolinux parcheados).
   - Instalador: `security-policy.json`, README/manifiesto generados y el
     `grub.cfg` generado (dos copias en la ESP).
   - El wallpaper se **regenera** en staging: el hash listado (si el PNG
     local existe) puede no ser el del PNG que viaja.
7. **Binarios copiados del host de build sin procedencia** (el hallazgo de
   cadena de suministro más serio): el instalador copia `cryptsetup`,
   `veritysetup`, `openssl` y sus librerías `ldd` **del host/CI**, sin
   versión ni hash en el SBOM, y extrae módulos del kernel del squashfs
   descomprimiéndolos (`.ko.xz` → `.ko`: el hash cambia). Es decir, código
   crítico de arranque entra al artefacto desde un origen no pineado y el
   SBOM ni lo menciona. Esos binarios ya existen dentro del squashfs
   verificado (p. ej. `cryptsetup-bin 2:2.7.5-2`): deben extraerse de ahí.
8. **Sobre-inclusión engañosa**: `build/scripts` (10 archivos) se lista
   como paquete `DESCRIBES` del producto, pero esos scripts no viajan como
   tales en el instalador. Mezcla SBOM de producto con procedencia de
   build; son dos documentos distintos (ver §3.1).

### P1 — Metadatos insuficientes o incorrectos

9. **Licencias**: todo Marock es `NOASSERTION` pese a que el código lleva
   cabeceras `GPL-3.0-or-later` gateadas por test. Upstream simplifica a
   una licencia por stub y en varios casos es incompleta: kernel
   `GPL-2.0-only` sin la syscall exception ni las partes BSD/LGPL;
   cryptsetup, GNOME Shell y Tor Browser son familias de licencias, no una
   sola (detalle en `LICENSES/THIRD-PARTY.md` §2). No hay
   `licenseDeclared` vs `licenseConcluded`, ni `LicenseRef` para el
   firmware no-libre (25 paquetes, grieta G-29).
10. **Identidad de paquete inutilizable para herramientas**: sin
    `externalRefs` (purl `pkg:deb/debian/…`, CPE), sin arquitectura, sin
    paquete fuente, sin `supplier` real (todo upstream dice «Tails project
    / Debian», también Tor), y `downloadLocation` apunta para todos al
    `latest.json` mutable de Tails, que no es la descarga de ninguno.
11. **Relaciones pobres**: solo `DESCRIBES`/`CONTAINS`. Faltan
    `DEPENDS_ON` (grafo dpkg), `GENERATED_FROM` (overlay/initrd/ESP desde
    sus fuentes), `PATCHES`/modificación Marock sobre upstream, y el
    paquete raíz que represente el artefacto. `filesAnalyzed: true` sin
    `packageVerificationCode` ni `hasFiles` debe confirmarse contra el
    validador SPDX oficial: hoy ningún test valida contra el esquema, solo
    la «forma» a ojo.
12. **Namespace y creador**: `https://marock-linux.example/spdx/…` es un
    dominio de ejemplo no controlado; `Tool: marock-make-sbom-1.0` está
    hardcodeado. La semilla del namespace ignora versiones/licencias
    upstream, tipo de artefacto y archivos generados/del host: dos
    artefactos distintos pueden compartir namespace.
13. **Determinismo parcial**: si el build sobrescribe `SOURCE_DATE_EPOCH`
    por entorno, el manifiesto lo registra pero el SBOM sigue usando el
    default del pin — fechas distintas dentro del mismo artefacto. No se
    capturan modos (un bit setuid en el overlay sería invisible), uid/gid
    ni directorios vacíos; el checksum de symlink (hash del string del
    target) es una convención propia no documentada para consumidores.

### P2 — Tests que dan falsa confianza

14. `test_sbom_lists_every_shipped_file_once` define «shipped» como los
    mismos tres árboles que escanea el generador: es circular y no puede
    detectar los huecos del hallazgo 6. Tampoco cubre: validación de
    esquema SPDX, `--strict` fallando, pines malformados, diferencia
    ISO vs `.img`, inventario dpkg (fixture), ni que ningún ELF del
    overlay quede sin paquete dueño.

## 3. Plan: SBOM de artefacto completo

### 3.1 Dos documentos, no uno

- **SBOM de producto** (este plan): qué contiene el artefacto entregado.
  Uno por artefacto: `marock-linux-<versión>-iso.spdx.json` y
  `marock-linux-<versión>-installer.spdx.json`, SPDX-2.3 JSON (continuidad
  con `marock-verify`); CycloneDX solo como exportación derivada del mismo
  modelo si un consumidor lo exige, nunca como segunda fuente de verdad.
- **Procedencia de build** (separada): commit, workflow, digest del
  contenedor, acciones pineadas por SHA, toolchain apt con versiones,
  `SOURCE_DATE_EPOCH` efectivo. Formato tipo SLSA/attestation; el SBOM la
  referencia, no la sustituye. `build/scripts` sale del SBOM de producto y
  vive aquí.

### 3.2 Fuentes de verdad (extraer del artefacto final, no del repo)

Generación **después** de construir ISO/`.img`, extrayendo de ellos:

1. **dpkg completo**: `filesystem.packages` + `var/lib/dpkg/status` del
   squashfs → un paquete SPDX por paquete dpkg con nombre, versión exacta,
   arquitectura, paquete fuente, maintainer como supplier,
   `DEPENDS_ON` desde `Depends`/`Pre-Depends`, purl
   `pkg:deb/debian/<nombre>@<versión>?arch=<arch>` (con el origen real
   cuando sea build parcheado por Tails: apparmor, flatpak, gnome-software).
2. **Licencias desde la imagen**: parseo DEP-5 de
   `usr/share/doc/*/copyright`; los 166 copyrights sin campo `License:` y
   los 26 paquetes sin copyright propio van a una tabla de excepciones
   revisada a mano en el repo (con hash del copyright que la justifica).
   Firmware/microcode con `LicenseRef` propios y flag de redistribución.
   Marock: `GPL-3.0-or-later` declarado y concluido.
3. **No-dpkg**: Tor Browser (versión desde `application.ini`, sin
   confundir la versión Gecko con la de Tor Browser), scripts Tails
   (commit de `os-release`), shim/grub EFI y resto de la ESP con hash y
   mapeo a su paquete dpkg cuando exista.
4. **Componentes del artefacto con hash**: `filesystem.squashfs`,
   `vmlinuz`, `initrd.img` final, overlay cpio, ESP; el paquete raíz
   `marock-linux` los `CONTAINS` y el documento lo `DESCRIBES`. El hash del
   artefacto completo no puede ir dentro de sí mismo: va en
   `SHA256SUMS`/`release-metadata.json` firmados, que a su vez incluyen la
   línea del SBOM. La copia embebida en `/marock/sbom.json` es byte a byte
   la publicada (generar una vez, embeber y publicar el mismo archivo;
   resolver el orden del hallazgo 3 generando el SBOM antes de cerrar el
   overlay o excluyendo la copia del initrd de forma explícita).
5. **Marock desde staging real**: inventario del árbol ya staged (no del
   repo), incluidos generados (grub.cfg, manifiesto, README, wallpaper
   final) con su hash final y modo; todo archivo staged queda asignado a
   un paquete o la generación falla.
6. **Cero binarios del host**: cryptsetup/veritysetup/openssl y librerías
   se extraen del squashfs verificado; los módulos del kernel se listan
   con hash de origen y de destino si se descomprimen. Gate: ningún ELF
   del overlay sin paquete dueño en el SBOM.

### 3.3 Publicación y autenticidad

- El SBOM se sube como asset de la release junto a ISO/`.img`, entra en
  `SHA256SUMS` **antes** de firmar (firma offline Ed25519 existente; CI
  nunca firma) y se referencia en `release-metadata.json` y en las notas.
- Namespace bajo un dominio/URN controlado por el proyecto, derivado de:
  tipo de artefacto + versión Marock + SHA-256 de la base Tails + hash del
  inventario completo. Creador con versión real del generador.
- `marock-verify` pasa a comprobar también: SBOM publicado == embebido,
  conteo dpkg == `filesystem.packages`, y ausencia de `NOASSERTION` fuera
  de la tabla de excepciones.
- Retención: el SBOM de cada release se conserva con la release (no solo
  30/90 días de artefacto CI); es el registro para responder a un CVE
  meses después. VEX queda como documento aparte cuando exista proceso de
  divulgación (G-30), no dentro del SBOM.

### 3.4 Gates de aceptación (fail-closed en CI)

- [ ] Validación contra el esquema oficial SPDX-2.3 JSON en CI.
- [ ] Conteo de paquetes dpkg del SBOM == `filesystem.packages` de la base
      pineada (1.868 en Tails 7.19.1) y versiones idénticas una a una.
- [ ] Cero versiones `NOASSERTION`; licencias `NOASSERTION` solo vía tabla
      de excepciones con justificación y hash del copyright.
- [ ] Todo archivo staged/embarcado listado exactamente una vez, probado
      contra el artefacto extraído (no contra los árboles del repo).
- [ ] Ningún ELF del overlay sin paquete dueño; ningún binario del host.
- [ ] ISO e instalador producen SBOM distintos y cada uno nombra su
      artefacto; regenerar del mismo artefacto da bytes idénticos.
- [ ] Diff de SBOM contra la release anterior adjunto a las notas
      (altas/bajas/cambios de versión) en cada bump de base Tails.
- [ ] SBOM en `SHA256SUMS` firmado y como asset; hasta entonces, prohibido
      afirmar «SBOM publicado/completo» (solo «parcial embebido»).

### 3.5 Fases

1. **Honestidad inmediata** (sin código nuevo): etiquetar el SBOM actual
   como parcial en notas/README y corregir la frase obsoleta de
   `reproducibility.md` sobre el directorio de backgrounds (el catch-all
   ya lo escanea; lo que puede diferir es el hash del wallpaper
   regenerado, hallazgo 6).
2. **Inventario dpkg + licencias** desde la ISO verificada (hallazgos
   4, 5, 9, 10): cierra el grueso de G-28 y habilita cruce de CVEs.
3. **Extracción desde el artefacto** + staging real + cero binarios del
   host (hallazgos 1, 3, 6, 7, 8): el SBOM pasa a describir lo entregado.
4. **Publicación firmada + gates** (§3.3–3.4): requisito de beta junto al
   resto de gates de `release-engineering.md`; sin esto no hay claim de
   producto vendible que invoque el SBOM.

## 4. Relación con documentos existentes

- `docs/product/grietas.md` G-28/G-29: este plan es su ruta de cierre.
- `LICENSES/THIRD-PARTY.md`: ya contiene la extracción y los conteos que
  la fase 2 debe automatizar; no duplicar su inventario a mano.
- `docs/product/release-engineering.md` §SBOM y `releases/README.md`:
  su «no publicado, no afirmarlo» sigue vigente hasta la fase 4.
- `docs/product/reproducibility.md`: su gate «SBOM con inventario dpkg
  completo, sin `NOASSERTION` sin explicar» es el gate de §3.4.
