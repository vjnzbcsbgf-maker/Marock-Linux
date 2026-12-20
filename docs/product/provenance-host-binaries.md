# Procedencia de binarios del host — estado y gates

Frente 7.5/60, 2026-12-19. Marock Linux 0.3.0-experimental, derivado de
Tails 7.19.1. Compañeros: `docs/product/reproducibility.md` (reproducibilidad
cross-host, gate de Beta), `docs/product/release-engineering.md` (SBOM,
atestaciones, gates de Beta/estable), `docs/product/grietas.md` (G-03 sin
clave de firma, G-20 CI sin pin por SHA/digest, G-28 SBOM incompleto).
Este documento es solo registro y gates: no cambia código ni workflow
(el workflow lo pega Mario; la GitHub App de Muse recibe 403 ahí).

## Veredicto honesto

**La imagen instaladora `.img` incrusta binarios ELF copiados del host de
build, sin pin, sin hash esperado y sin registro de qué versión entró.**
Son, además, los binarios más sensibles del sistema: corren en el initrd,
antes del OS, con la contraseña de arranque en la mano — `cryptsetup`
crea y abre los LUKS2 de BOOT/SYSTEM, `veritysetup` formatea y verifica
el árbol dm-verity, y `openssl` genera la clave Ed25519 por instalación
y firma/verifica el manifiesto (`marock-wizard`, `marock-secure-unlock`).
Un binario troyanizado o simplemente distinto en el host entra en la
imagen sin que ningún gate lo note.

Esto **no** invalida lo experimental de hoy — CI construye en un
contenedor Debian trixie y la base Tails sí está pineada y verificada
por SHA-256 + OpenPGP (`build/config.env`) — pero bloquea cualquier
claim de procedencia completa, de reproducibilidad cross-host y de
Beta hasta cerrar los gates HB de abajo. La ISO de remaster no incrusta
binarios del host (overlay de scripts/apps + wallpaper generado); el
problema es del `.img` instalador, que es justo el artefacto que se
flashea.

## Inventario exacto (verificado leyendo el árbol)

Origen único: `build/scripts/make-installer-image.sh:170-208`. Los
binarios se localizan con `command -v` (lo primero en el `PATH` del
host) y las librerías se resuelven parseando la salida de `ldd` sobre
esos binarios; todo se copia tal cual al overlay del initrd.

| Destino en initrd | Origen hoy | Paquete esperado en CI | Función crítica |
|---|---|---|---|
| `usr/sbin/cryptsetup` | `command -v cryptsetup` | `cryptsetup-bin` | `luksFormat`/`luksAddKey`/`open` de BOOT y SYSTEM |
| `usr/sbin/veritysetup` | `command -v veritysetup` | `cryptsetup-bin` | `format`/`verify` del árbol dm-verity |
| `usr/bin/openssl` | `command -v openssl` | `openssl` | Clave Ed25519 por instalación, firma y verificación del manifiesto |
| `usr/lib/x86_64-linux-gnu/libcryptsetup.so.12` | `ldd` + `cp -L` | `libcryptsetup12` | Núcleo LUKS de los dos anteriores |
| `usr/lib/x86_64-linux-gnu/libjson-c.so.5` | `ldd` + `cp -L` | `libjson-c5` | Metadatos LUKS2 |
| `usr/lib/x86_64-linux-gnu/libssl.so.3` | `ldd` + `cp -L` | `libssl3t64` (trixie) | TLS/cripto de `openssl` |
| `usr/lib/x86_64-linux-gnu/libargon2.so.1` | `ldd` + `cp -L`, **solo si el host lo enlaza** | `libargon2-1` | Argon2id; en trixie libcryptsetup trae Argon2 interno y se omite |

Notas del inventario:

- **El conjunto varía con el host.** `libargon2.so.1` entra o no según
  el enlace del host, y cada archivo cambia byte a byte con la versión
  que apt haya instalado ese día. Dos builds del mismo commit en hosts
  distintos (o el mismo host meses después) producen `.img` distintos:
  es la causa n.º 1 ya registrada en `reproducibility.md`.
- **Dependencias no copiadas, a propósito:** `libcrypto.so.3`,
  `libdevmapper.so.1.02.1`, libc y el resto ya vienen en el initrd de
  Tails; copiar el cierre completo de `ldd` sobrescribía la libc del
  initrd con la del host y paniqueaba init (`GLIBC_PRIVATE`,
  verificado en QEMU). Consecuencia: los binarios del host quedan
  acoplados por ABI a librerías de la ISO pineada — un host de otra
  release puede producir un initrd que ni arranca, y nada lo detecta
  en build salvo el arranque real.
- **Contraste correcto dentro del mismo script:** los módulos
  `dm-crypt`/`dm-verity`/`aesni-intel`/`xts` etc. se extraen del
  squashfs de la ISO verificada (`unsquashfs`, líneas 214-245), así
  que su procedencia es la de la ISO pineada. Ese es el patrón a
  seguir (ver «Opción preferida»).
- **Herramientas que no se incrustan pero moldean bytes** (procedencia
  de toolchain, gate HB-04): `xorriso`, `mtools`, `python3`/zlib
  (cpio gzip, wallpaper), `unsquashfs`, `xz` (descomprime los `.ko.xz`
  upstream), `jq`, `gzip`. En CI vienen de `apt-get update` +
  `apt-get install` sin versiones pineadas sobre `debian:trixie`
  (tag móvil, sin digest) en `.github/workflows/build-marock.yml:50-60`,
  y las actions van por tag (`actions/checkout@v4`), no por SHA (G-20).

## Qué NO se verifica hoy

1. **Identidad:** nadie comprueba que `command -v cryptsetup` apunte a
   un binario de Debian, ni su dueño dpkg, ni arquitectura/ELF, ni
   versión, ni hash. Un `PATH` manipulado o un binario local en
   `/usr/local/bin` entra igual. Lo mismo para las librerías de `ldd`
   (que además *ejecuta* el cargador sobre el binario encontrado).
2. **Versión:** no hay pin de `cryptsetup-bin`/`openssl`/librerías en
   `build/config.env` ni en el workflow. La única comprobación de
   capacidad es que el `openssl` del host liste ED25519 (líneas
   176-181) y que los archivos existan en el overlay (líneas 250-262):
   presencia, no procedencia.
3. **Registro:** ni `marock/manifest.json` del payload, ni el
   `*.build.json` lateral, ni el SBOM dicen qué binarios del host
   entraron. El SBOM (`build/scripts/make-sbom.py:37-49`) lista
   `cryptsetup` como paquete upstream con `versionInfo: NOASSERTION`
   y no lista `openssl`/`libssl`/`libjson-c` como componentes del
   initrd; sus archivos con checksum son solo los de Marock
   (`apps/rootfs`, overlay de scripts). Un auditor no puede
   reconstruir qué se flasheó a partir de los metadatos publicados.
4. **Licencias/fuente:** `LICENSES/THIRD-PARTY.md:54-57` dice que se
   copian «binarios upstream sin modificar» al initrd y da las
   versiones del squashfs de Tails 7.19.1 (`cryptsetup-bin 2:2.7.5-2`,
   `openssl 3.5.10-1~deb13u1`). Hoy eso es una intención, no un hecho:
   los bytes vienen del host y pueden ser otra versión, con lo que la
   oferta de fuente correspondiente y la fila de licencias pueden no
   corresponder a lo redistribuido. Corregir la redacción o el origen;
   no dejar la afirmación tal cual.
5. **Firma:** no hay clave de firma Marock (G-03) ni atestación de
   build (`actions/attest-build-provenance` sigue siendo propuesta en
   `release-engineering.md`), así que ni siquiera el `.img` resultante
   tiene autenticidad comprobable; `SHA256SUMS` sin firmar del mismo
   sitio no prueba origen.

## Riesgos concretos

- **Cadena de suministro:** compromiso del host/CI, del mirror apt o
  del contenedor `debian:trixie` ⇒ `cryptsetup`/`openssl` troyanizados
  en la posición perfecta para robar la contraseña de arranque o
  debilitar LUKS/Ed25519, indetectable por los gates actuales.
- **Deriva silenciosa de seguridad:** una versión vieja con CVE
  conocido puede seguir entrando meses si el host no actualiza; una
  nueva puede cambiar defaults de LUKS/Argon2 sin revisión. El initrd
  no se actualiza en sitio: cada arreglo exige imagen nueva y
  reprovisionar (el BOOT cifrado conserva el initrd de la
  provisionación), así que la versión incrustada vive mucho.
- **Reproducibilidad:** sin pin no hay hash cross-host que valga; el
  claim honesto de `reproducibility.md` sigue limitado a
  mismo-host/mismo-toolchain.
- **Compatibilidad:** ABI contra la libc/OpenSSL del initrd de Tails
  (ver arriba); el fallo aparece en hardware, no en build.

## Lo que sí mitiga hoy (no exagerar ni borrar)

- Base Tails pineada por versión + SHA-256 + tamaño + huella OpenPGP,
  con rechazo si el IDF deriva (`build/config.env`, fetch-verify).
- Build fail-closed si faltan `cryptsetup`/`veritysetup`/`openssl`,
  si `openssl` no soporta Ed25519 o si el overlay queda incompleto.
- Allowlist de librerías (no cierre `ldd` completo) que evita romper
  el initrd; modos/mtimes del overlay canonicalizados
  (`make-overlay-cpio.py`), así que al menos el *empaquetado* es
  determinista dado el mismo contenido.
- CI en contenedor Debian trixie, la misma release que el initrd de
  Tails 7.19.1: en la práctica las versiones coinciden con upstream,
  pero «en la práctica» no es un pin ni evidencia.

## Opción preferida y alternativas

**A (preferida): extraer del squashfs verificado, como los módulos.**
`cryptsetup-bin` y `openssl` ya están en el squashfs de Tails 7.19.1
(`LICENSES/THIRD-PARTY.md:50-51,68,77`), así que los binarios y
librerías del initrd pueden salir de la misma ISO pineada y verificada
que el kernel y los módulos: una sola raíz de confianza, versiones
exactas conocidas, SBOM y licencias coherentes, y reproducibilidad
cross-host desbloqueada en este frente. Antes de darlo por hecho hay
que verificar en el squashfs real: rutas y sonames exactos de cada
librería (incluida si existe `libargon2.so.1` o el Argon2 es interno),
symlinks a resolver dentro del squashfs (nunca seguir a rutas del
host), y que el cierre de dependencias contra el initrd sigue siendo
el allowlist actual. Si alguna pieza no está en el squashfs, esa pieza
pasa a la opción B; **nunca** a un fallback silencioso al `PATH`.

**B: `.deb` pineados por hash desde snapshot.debian.org.** Descargar
los paquetes exactos, verificar SHA-256 contra pin en
`build/config.env` (y firma del archivo Debian cuando aplique),
extraer sin instalar. Procedencia sólida, pero añade una segunda raíz
de confianza y trabajo de bump coordinado con Tails.

**C (mínimo aceptable transitorio): host, pero pineado y registrado.**
Contenedor por digest, apt contra snapshot de Debian, versiones
exactas en el workflow y registro completo (abajo). Sigue dependiendo
del host/CI como raíz de confianza; sirve para experimental honesto,
no cierra Beta por sí solo si A es viable.

En los tres casos el build debe **fallar cerrado** si el origen no
coincide con el pin (hash/versión/arquitectura), igual que ya hace con
la ISO de Tails. Nada de «avisar y seguir» en binarios que tocan la
contraseña de arranque.

## Registro mínimo de procedencia (a implementar)

Cada build del `.img` debe emitir, junto al artefacto y dentro del
payload `marock/`, un bloque `host_binaries` (en `manifest.json` o
`provenance.json` propio) y reflejarlo en el SBOM como paquetes con
versión y checksum reales. Sin hostname, usuario ni rutas del host
(privacidad y reproducibilidad):

```json
"host_binaries": [
  {"dest": "usr/sbin/cryptsetup", "package": "cryptsetup-bin",
   "version": "2:2.7.5-2", "arch": "amd64",
   "sha256": "<hex>", "origin": "tails-squashfs|deb-snapshot|host-pinned"}
]
```

Campos obligatorios por archivo: destino en initrd, paquete, versión
exacta, arquitectura, SHA-256 del archivo incrustado y origen. A nivel
build: digest del contenedor (o `null` declarado si build local),
versiones de toolchain que moldea bytes (`xorriso`, `mformat`,
`python3`, zlib) y el pin de Tails ya existente. El SBOM publicado y
firmado es gate de Beta en `release-engineering.md`; este registro es
su insumo, no un sustituto.

## Gates

Niveles: **Exp** = exigible ya para seguir publicando experimental con
honestidad; **Beta** = bloquea Beta; **Estable** = bloquea
stable/vendible (auditor NO-GO vigente). Cerrar un gate exige la
evidencia indicada, no solo el cambio de código.

| Gate | Exigencia | Nivel | Evidencia de cierre |
|---|---|---|---|
| HB-01 | Inventario real en SBOM + manifiesto: cada binario/librería incrustado con paquete, versión, SHA-256 y origen; fin del `NOASSERTION` para estas piezas (parte de G-28) | Beta | SBOM/manifiesto de una build real inspeccionados; test que falla si falta una pieza del allowlist |
| HB-02 | Origen pineado: extracción del squashfs verificado (A) o `.deb` por hash (B); prohibido `command -v`/`ldd` sobre el host como origen de lo incrustado | Beta | Build con `PATH` envenenado (binario falso primero) produce el mismo `.img` o falla cerrado |
| HB-03 | Verificación fail-closed en build: hash/versión/arquitectura contra pin, ELF amd64, dueño dpkg o ruta dentro del squashfs; mismatch = no hay imagen | Beta | Test negativo con binario alterado/versión distinta rechazado |
| HB-04 | Toolchain pineada: contenedor por digest, actions por SHA, apt por snapshot o versiones exactas (G-20); versiones registradas en el manifiesto | Beta | Workflow pegado por Mario + manifiesto de CI con digest y versiones |
| HB-05 | Reproducibilidad cross-host: mismo commit, dos hosts independientes, ISO y `.img` bit-idénticos (procedimiento de `reproducibility.md`) | Beta | Hashes publicados de ambas builds coincidiendo, repetido en cada candidata |
| HB-06 | Atestación + firma: `actions/attest-build-provenance` en CI y `SHA256SUMS` firmado con la clave offline (G-03) cubriendo `.img`, SBOM y procedencia | Beta | Verificación con `gh attestation verify` y firma comprobada fuera de banda |
| HB-07 | Licencias y fuente correspondiente de la versión exacta redistribuida; corregir `LICENSES/THIRD-PARTY.md` para que describa el origen real | Estable | Revisión legal/licencias (con G-29) sobre el inventario HB-01 |
| HB-08 | Política de CVE para lo incrustado: vigilancia de avisos Debian de `cryptsetup`/`openssl`, rebuild + aviso cuando aplique, y nota de que el initrd provisionado no se autoactualiza | Beta | Procedimiento escrito + un simulacro o bump real registrado |
| HB-09 | Tests negativos de procedencia en CI: binario falso en `PATH`, librería ausente, soname cambiado, squashfs sin la pieza ⇒ build rechazado, nunca fallback silencioso | Beta | Suite en verde en CI con esos casos |
| HB-10 | Hardware: Setup + Secure en la Lenovo física con los binarios finales de HB-02 (provisionar de cero, BORRAR + CREATE) | Beta | Evidencia física registrada, como el resto de gates de hardware |

Mientras HB-02/HB-03 no cierren, todo experimental publicado debe
declarar en sus notas: «binarios del initrd (cryptsetup/veritysetup/
openssl + librerías) tomados del host de build CI Debian trixie, sin
pin de versión; imagen sin firmar». Esa frase es el gate **Exp** y no
es opcional.

## Claims permitidos y prohibidos

- Permitido hoy: «base Tails 7.19.1 pineada y verificada por SHA-256
  y OpenPGP; módulos dm-* extraídos de esa ISO; empaquetado
  determinista en el mismo host/toolchain».
- Prohibido hasta HB-02+HB-05: «procedencia completa», «reproducible»
  sin cualificar, «binarios upstream sin modificar» para lo incrustado
  en el initrd, y cualquier «stable»/vendible (NO-GO vigente).
- Prohibido siempre: publicar el hash de una USB provisionada como
  hash de release, y presentar `SHA256SUMS` sin firmar como prueba de
  autenticidad.

## Orden de trabajo sugerido

1. Verificar en el squashfs de Tails 7.19.1 rutas/sonames/symlinks de
   las siete piezas (decide A vs B por pieza).
2. Implementar extracción pineada + verificación fail-closed
   (HB-02/HB-03) con tests negativos (HB-09) en el mismo cambio.
3. Emitir registro `host_binaries` + SBOM completo (HB-01) y corregir
   `LICENSES/THIRD-PARTY.md`.
4. Preparar workflow con digest/SHA/snapshot y atestación para que
   Mario lo pegue (HB-04/HB-06); la firma espera a la ceremonia de
   clave offline (G-03).
5. Cross-host (HB-05), política CVE (HB-08) y hardware (HB-10) antes
   de hablar de Beta.

## Referencias en el repo

- `build/scripts/make-installer-image.sh:170-262` — origen actual.
- `.github/workflows/build-marock.yml:50-60` — contenedor y apt sin pin.
- `build/config.env` — pins de Tails (el modelo a imitar).
- `build/scripts/make-sbom.py:35-49` — SBOM sin estas piezas.
- `LICENSES/THIRD-PARTY.md:46-80` — versiones upstream y afirmación a corregir.
- `docs/product/reproducibility.md`, `release-engineering.md`,
  `grietas.md` (G-03, G-20, G-28) — gates con los que HB se articula.
