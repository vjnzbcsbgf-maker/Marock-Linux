# dm-verity + manifiesto firmado en la ruta Secure — estado y gates

Agente 32/80 (mejora). Alcance editado: `initramfs/`,
`encryption/authenticated-boot/` y este documento. Sin push.

## Veredicto honesto

**Todavía NO se puede afirmar que Marock impone dm-verity.** La pieza de
verificación está implementada y probada con mocks + `veritysetup` real,
pero la ruta Secure que hoy se flashea (wizard → GRUB cryptodisk →
`marock-secure-unlock` → live-boot) **aún no la llama**: tras descifrar
SYSTEM, live-boot monta `live/filesystem.squashfs` sin comprobar
integridad. Cifrado ≠ autenticación: quien pueda escribir en la
partición SYSTEM desbloqueada (o sustituir el USB por uno con la misma
contraseña capturada) puede alterar el sistema sin que nada lo detecte.
Cerrar eso exige los gates de abajo, que viven fuera de mi alcance
(`build/installer/`, ceremonia de claves de Mario, prueba física).

## Lo implementado en esta pasada

### Generación determinista del árbol (`make-verity.py`, nuevo)
- Rellena el squashfs con ceros hasta bloques completos de 4096 (el
  archivo rellenado es el que debe viajar en SYSTEM).
- `veritysetup format` con parámetros fijados: SHA-256, formato 1,
  4096/4096, **sin superblock** y sal explícita (por defecto 32 bytes a
  cero). Sin superblock no hay metadatos sin firmar que manipular: el
  initramfs toma *todos* los parámetros del manifiesto firmado. La sal
  fija y pública hace el árbol y el root hash reproducibles (la sal no
  es secreta; la integridad descansa en el root hash firmado).
- Autoverificación completa (`veritysetup verify`) antes de reportar
  éxito; emite `verity-params.json` y el fragmento de manifiesto v2
  para initramfs. Se niega a sobrescribir sin `--force` y a que la
  salida sea la entrada.

### Manifiesto v2 (initramfs) + JSON estricto (release)
- v2 liga en la firma: root hash, sal, tamaños de bloque, número de
  bloques de datos, presencia de superblock, tamaños, SHA-256 del
  squashfs y `SECURITY_VERSION` monotónica. El initramfs exige v2 por
  defecto (`REQUIRE_MANIFEST_V2=1`), rechaza claves duplicadas,
  symlinks en manifiesto/firma/squashfs/árbol, firma ≠ 64 bytes,
  manifiesto > 64 KiB, rutas con `//`, `./`, `..` o absolutas, y exige
  que `VERITY_DATA_BLOCKS` cubra exactamente `SQUASHFS_SIZE` (ni cola
  sin verificar ni bloques de más).
- Anti-rollback: `SECURITY_VERSION` debe ser ≥ `MIN_SECURITY_VERSION`
  fijado en la config autenticada del initramfs/UKI. (Un suelo guardado
  en la ESP sería escribible por el atacante; el suelo real es el de la
  config firmada y, a futuro, un contador TPM NV — gate abierto.)
- `make-manifest.py`: valida consistencia bloques/tamaño, sal, árbol
  (SHA-256+tamaño), `SOURCE_DATE_EPOCH`/`--created-utc` reproducible.
- `verify-manifest.sh`: rechaza claves desconocidas en los tres
  niveles, booleanos disfrazados de enteros, bloques inconsistentes,
  árbol sin sal cuando no hay superblock; verifica SHA-256+tamaño del
  squashfs y del árbol; firma OpenSSL exactamente 64 bytes; manifiesto
  ≤ 1 MiB; sin symlinks.

### Apertura verity en initramfs (`marock-common.sh`)
- `veritysetup open --hash=sha256 --panic-on-corruption` con todos los
  parámetros desde el manifiesto firmado; nunca
  `--ignore-corruption` ni `--check-at-most-once`. Loop devices en
  solo lectura; squashfs montado `ro,nodev` desde el mapper verity.
- `VERITY_FULL_VERIFY=1` opcional: lectura y verificación completa
  antes de abrir (lento; máxima garantía). Por defecto 0: dm-verity
  verifica al leer y entra en pánico ante corrupción.
- Pin opcional `PUBKEY_SHA256` de la clave pública fijada.
- El script de arranque fija *todos* los overrides de entorno (rutas,
  mapper, comandos): un parámetro desconocido en la cmdline se convierte
  en variable de entorno de init y ya no puede redirigir la
  verificación a archivos del atacante.
- El hook de build ahora exige también la config fijada (no solo la
  clave) salvo prototipo desechable explícito, copia `sha256sum` y el
  módulo `dm-bufio` (dependencia de dm-verity).

### Puerta para la ruta del instalador (`marock-verity-gate.sh`, nuevo)
Script listo para que el dueño de `build/installer/` lo invoque tras
desbloquear SYSTEM y antes de que live-boot monte el squashfs: verifica
manifiesto v2 → abre dm-verity → monta el squashfs verificado en solo
lectura → escribe estado (`verity=dm-verity`, versiones). Fail-closed
(apagado), sin flag para saltarse la verificación.

## Tests (evidencia de esta pasada)

- `initramfs/tests/run-tests.sh`: **47/47** (mocks + Ed25519 real con
  OpenSSL): orden unlock→verify→verity→overlay, parámetros firmados en
  la llamada, anti-rollback, duplicados, bloques inconsistentes,
  symlink, v1 rechazado, firma corta, full-verify ok/fallo, gate
  ok/firma mala sin montar nada.
- `encryption/authenticated-boot/tests/run-tests.sh`: **17/17**,
  incluyendo `veritysetup` **real**: árbol determinista (dos corridas
  idénticas), padding exacto, fragmento v2, un byte alterado rompe
  `veritysetup verify`, manifiesto JSON con sal+árbol verifica, clave
  desconocida firmada rechazada, bloques inconsistentes rechazados al
  generar.
- ShellCheck 0.10 limpio en todo el shell tocado.

Lo que los tests **no** prueban: apertura dm-verity real en kernel
(sin device-mapper en el VM), arranque QEMU/Lenovo con la gate, ni
comportamiento de pánico ante corrupción en hardware.

## Gates restantes (en orden, con dueño)

1. **Clave de release (Mario):** no existe clave de firma Marock.
   Ceremonia offline Ed25519 (ver `docs/product/updates.md`), clave
   privada fuera de repo/CI, pública fijada en el initramfs/UKI y su
   huella publicada. Sin esto, cualquier manifiesto es forjable por
   quien construya la imagen y la gate debe seguir apagada en
   producción (falla cerrada sin clave: correcto, pero no bootea).
2. **Wizard/instalador (`build/installer/`, fuera de alcance):**
   generar árbol+manifiesto con `make-verity.py` en tiempo de build,
   firmar el manifiesto, copiar a SYSTEM `manifest`, `manifest.sig`,
   `live/filesystem.verity` y el squashfs *rellenado*; incrustar clave
   pública + config (`MIN_SECURITY_VERSION`, `PINNED_UUID`) en el
   overlay del initramfs; empaquetar módulos `dm-verity`/`dm-bufio`
   firmados desde el squashfs verificado (hoy el overlay solo trae
   dm-crypt y dependencias) y binarios `veritysetup`/`openssl`/
   `losetup`/`sha256sum` con sus librerías.
3. **Wiring Secure (`build/installer/`, fuera de alcance):**
   `marock-secure-unlock` (o el hook init-premount) debe montar SYSTEM
   en solo lectura, ejecutar `marock-verity-gate.sh` y hacer que
   live-boot use el lowerdir verificado en vez del archivo crudo
   (p. ej. montar el squashfs verificado en la ruta que live-boot
   espera y ajustar `live-media=`/orden de hooks para que no
   remonte el archivo sin verificar). Añadir
   `marock.require_verity=1 marock.require_manifest=1` también al menú
   BOOT que escribe el wizard (hoy solo están en
   `provision-installed-usb.sh`). Normal Mode no se toca: sigue sin
   desbloquear ni verificar particiones cifradas.
4. **Evidencia QEMU/OVMF:** boot Secure completo con gate, foto/log de
   `verity=dm-verity` en el estado, y prueba negativa: un byte
   alterado en squashfs o árbol → apagado/pánico, nunca escritorio;
   manifiesto viejo firmado (rollback) → rechazo; firma de otra clave
   → rechazo.
5. **Evidencia Lenovo físico:** mismo set en el L340-15API, incluyendo
   contraseña incorrecta y tiempo de arranque con/sin
   `VERITY_FULL_VERIFY`.
6. **Anti-rollback fuerte:** suelo en config firmada es el mínimo;
   contador TPM2 NV o variable UEFI autenticada para que ni siquiera
   una imagen firmada antigua con config antigua pueda bajar el suelo.
7. **Actualizaciones:** cada release sube `SECURITY_VERSION` cuando
   invalida imágenes anteriores y regenera árbol+manifiesto; el canal
   de updates firmado (`updates.py`) debe entregar el conjunto
   completo (squashfs rellenado + árbol + manifiesto + firma) de forma
   atómica.

## Claims permitidos / prohibidos

- Permitido hoy: «diseño e implementación de dm-verity + manifiesto
  firmado con tests unitarios y `veritysetup` real en el host de
  build; integración en la ruta Secure pendiente de los gates».
- Prohibido hasta cerrar 1–5: «root filesystem verificado»,
  «dm-verity impuesto», «arranque autenticado», «a prueba de
  manipulación», y cualquier claim de venta apoyado en ellos.
