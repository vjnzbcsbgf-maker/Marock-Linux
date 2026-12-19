# dm-verity + manifiesto firmado en la ruta Secure — estado y gates

Actualizado 2026-12-18 (auditoría 300). Marock Linux
0.3.0-experimental, derivado de Tails 7.19.1. Registro de grietas:
`docs/product/grietas.md` (G-01, G-02, G-03, G-31).

## Veredicto honesto

**dm-verity ya se impone en código en la ruta Secure** (pasada de 95,
2026-12-18): `marock-secure-unlock` verifica firma + árbol completo
fail-closed antes de entregar el medio a live-boot. Eso cierra G-02
*en código*. **No** convierte Marock en «stable», «auditado» ni
«arranque autenticado», porque:

1. La clave de firma es **por instalación**, no la clave offline de
   release de Mario (que sigue sin existir, G-03): autentica SYSTEM
   contra quien lo escribe sin desbloquear BOOT, pero no prueba
   origen oficial, y quien tenga la contraseña de arranque puede
   extraer la privada de BOOT y re-firmar un SYSTEM manipulado.
2. La ESP sigue sin autenticar (G-01): GRUB/kernel/initrd en claro
   son sustituibles por un evil-maid antes de teclear la contraseña;
   dm-verity protege el squashfs, no la cadena que lo verifica.
   MOK: flujo guiado, `protected=false` siempre hasta que exista
   cadena firmada por la MOK; Secure Boot hoy autentica solo
   shim/GRUB/kernel de Tails.
3. **Anti-rollback real no está impuesto**: el gate exige
   `SECURITY_VERSION ≥ 1` y nada más; no hay suelo autenticado
   (config firmada, TPM NV o variable UEFI). Reproducir una copia
   antigua completa de SYSTEM firmada con la misma clave por
   instalación pasaría la verificación.
4. Sin evidencia física en la Lenovo del arranque Secure completo
   con verity (ni negativos de tamper en hardware). Evidencia hoy:
   tests unitarios/mocks + OpenSSL real (ver §Tests).

## Qué hace el código hoy (verificado leyendo el árbol)

### Wizard (`marock-wizard`, `verity_provision`)

- Rellena `live/filesystem.squashfs` con ceros a bloques de 4096,
  `veritysetup format --format=1 --hash=sha256 --no-superblock` con
  sal aleatoria por instalación (pública, va en el manifiesto) →
  `live/filesystem.verity`; verificación completa
  (`veritysetup verify`) antes de firmar.
- Manifiesto v2 (14 claves exactas, allowlist en el gate) en la raíz
  de SYSTEM (`manifest` + `manifest.sig`); `RELEASE=per-install-1`,
  `SECURITY_VERSION=1`.
- Llave Ed25519 generada directamente sobre el filesystem de BOOT:
  privada solo ahí (`marock-verity-signing.key`, 0600, nunca en el
  key-cpio ni en SYSTEM ni en tmpfs); pública en BOOT y en
  `marock-key.cpio.gz` (`marock/verity.pubkey.pem`). Firma
  re-verificada y de 64 bytes exactos antes de seguir.
- Menú BOOT con `marock.require_verity=1 marock.require_manifest=1`.
- Fail-closed: `verity_preflight` antes de preguntar/particionar;
  cualquier fallo aborta antes del marcador ESP y de SETUP
  COMPLETE; salidas preexistentes o symlinks plantados se rechazan.
- El build empaqueta `veritysetup` + `openssl` (+ librerías) y
  módulos dm-verity/dm-bufio en el overlay del initrd
  (`build/scripts/make-installer-image.sh`,
  `make-overlay-cpio.py`); si faltan, el build y el preflight se
  niegan. (Gate de empaquetado de pasadas anteriores: cerrado.)

### Gate Secure (`marock-secure-unlock`, init-premount)

Orden real, todo fail-closed (poweroff en bucle, sin fallback a
Normal ni a MAROCKLIVE, sin flag de salto):

1. Exige `marock.mode=secure`, `marock.system_uuid` y
   `require_verity=1` + `require_manifest=1` (duplicados = muerte);
   herramientas presentes o muerte.
2. Desbloquea SYSTEM con el keyfile aleatorio de BOOT (nunca en
   cmdline; se borra tras usarlo), monta en solo lectura.
3. Verifica la firma Ed25519 del manifiesto **antes** de confiar en
   cualquier campo; parseo estricto: 14 claves exactas sin
   duplicados, rutas fijas, 4096/4096, sin superblock,
   `SQUASHFS_SIZE = DATA_BLOCKS × 4096`, tamaños de squashfs y
   árbol exactos en disco, sin symlinks. Matiz honesto:
   `SQUASHFS_SHA256` se valida en formato pero el gate no lo
   recalcula; la integridad de los bytes la da el root hash
   firmado + verificación completa (paso 4), no ese campo.
4. `veritysetup verify` **completo** (cada bloque) contra el root
   hash firmado, y `veritysetup open --panic-on-corruption`
   (nunca `--ignore-corruption` ni `--check-at-most-once`).
   Precio: leer todo el squashfs en cada arranque Secure; en USB
   lenta es tiempo de boot, no opcional hoy.
5. Remapea el medio con dm-linear: los bloques del archivo
   squashfs (mapa ext2/ext4 parseado estrictamente; huecos y
   extents sin asignar rechazados) se sirven desde dm-verity y el
   resto desde el SYSTEM crudo, para que live-boot monte la misma
   ruta leyendo solo bloques autenticados.
6. Bloquea el fallback al instalador: marca **todas** las
   MAROCKLIVE presentes en `devices-already-tried-to-mount`,
   aceptando el UUID FAT corto real (`XXXX-XXXX`, p. ej.
   `4D41-524C`, `is_fat_uuid`) además del largo, sin ensanchar
   `is_uuid` que guarda los UUID LUKS/ext, y escribiéndolo tal cual
   (es el valor que live-boot compara vía blkid). Matiz de
   evidencia G-31, verificado 2026-12-18 leyendo el árbol: el stub
   del wizard ya devuelve `4D41-524C`, pero el stub blkid del test
   mockeado de `marock-secure-unlock`
   (`test_main_mocked_success_and_verify_failure_poweroff`) **sigue**
   devolviendo el UUID largo `11111111-2222-…` para `fake-live`, un
   formato que una FAT nunca produce. Es decir: el arreglo está en
   código, pero el camino real FAT-corto de Secure sigue sin
   cobertura de suite; no dar G-31 por cerrada hasta corregir ese
   stub y exigir éxito con `4D41-524C` en el archivo de intentados.
7. Self-test del medio verificado (montaje, magic `hsqs`, tamaño,
   lectura del último bloque) antes de devolver el control a init;
   estado en `/run/marock-secure` (`verity=dm-verity`, root hash,
   `security_version`).

Normal Mode no se toca: no desbloquea ni verifica las particiones
cifradas.

## Qué NO cubre dm-verity aquí

- Kernel, initrd, `grub.cfg` y cmdline (ESP en claro, G-01) ni el
  contenido de BOOT más allá de la pública: LUKS2 sin integridad
  (dm-crypt es maleable) no autentica lo que GRUB carga.
- La capa de apps Marock que viaja en el overlay del initrd: su
  integridad depende de la cadena de arranque, no del manifiesto
  (que solo liga el squashfs).
- Persistencia y datos de usuario.
- Rollback a una imagen antigua firmada con la misma clave (sin
  suelo autenticado) y re-firma por quien conoce la contraseña.
- Firmware/hardware comprometidos, DMA con el sistema desbloqueado,
  observación de la contraseña. Sin denegabilidad plausible: los
  metadatos LUKS/labels revelan que hay Marock cifrado.

## Qué detiene y qué no, por atacante

| Atacante | Resultado hoy | Por qué |
|---|---|---|
| Escribe SYSTEM sin la contraseña (p. ej. sustituye squashfs/árbol o planta otro LUKS) | Detectado: apagado fail-closed, sin escritorio | No puede firmar con la privada que vive en BOOT cifrado; firma/root hash no cuadran |
| Acceso temporal a la ESP (evil-maid) antes de teclear la contraseña | **No detenido** (G-01) | GRUB/kernel/initrd en claro sustituibles; puede capturar la contraseña y luego re-firmar |
| Conoce/observa la contraseña de arranque | **No detenido** | Abre BOOT, extrae la privada por instalación y re-firma un SYSTEM manipulado |
| Reproduce un SYSTEM antiguo firmado con la misma clave | **No detenido** | Sin suelo anti-rollback autenticado; solo `SECURITY_VERSION ≥ 1` |
| Corrompe bloques en runtime tras el arranque | Pánico del kernel, no lectura silenciosa | `veritysetup open --panic-on-corruption` |
| Firmware/hardware comprometido, DMA con sistema desbloqueado | Fuera de alcance | dm-verity autentica bloques, no la plataforma que los verifica |

## Tests (evidencia ejecutada 2026-12-18)

- `python3 -m unittest
  tests.installer.test_installer_image.TestSecureUnlockVerity
  tests.installer.test_installer_image.TestWizardVerity` →
  **10 tests, OK** (re-ejecutado 2026-12-18, 5,1 s): parser de manifiesto acepta firmado y
  rechaza tamper, mapa de bloques ext2/ext4, tabla dm-linear exacta
  y solapes rechazados, éxito mockeado y fallo de verify →
  poweroff, provisión con padding+firma+privada solo en BOOT 0600,
  preflight fail-closed, llave plantada/ajena rechazada.
- No prueba: apertura dm-verity real en kernel en la Lenovo,
  arranque Secure físico completo, pánico ante corrupción en
  hardware, ni el UUID FAT corto (stub aún con UUID largo, G-31).

## Gates restantes (con criterio de cierre)

1. **Clave offline de release (Mario, G-03):** ceremonia Ed25519
   fuera de repo/CI, pública fijada en initramfs/UKI y huella
   publicada por canal independiente. Cierre: una release firmada
   con ella y verificada por el gate; hasta entonces la clave por
   instalación es ancla de integridad local, no de origen.
2. **Cadena de arranque autenticada (G-01):** MOK enrolada en la
   Lenovo + UKI/GRUB firmados que autentiquen kernel/initrd/
   cmdline. Cierre: evidencia física con `protected=true` solo
   entonces; enrolar sin cadena firmada no cierra nada.
3. **Test G-31:** corregir el stub blkid del test mockeado de
   secure-unlock (hoy UUID largo para `fake-live`; el del wizard ya
   es `4D41-524C`) para devolver el serial FAT corto, exigir éxito y
   que `4D41-524C` quede en `devices-already-tried-to-mount`; más
   QEMU con layout provisionado real (ESP+MAROCKLIVE+BOOT+SYSTEM).
   Hasta entonces: «arreglado en código, sin cobertura del camino
   real», no cerrado.
4. **Evidencia Lenovo:** SETUP COMPLETE, Secure con verity, y
   negativos físicos: un byte alterado en squashfs/árbol → apagado,
   nunca escritorio; firma de otra clave → rechazo; contraseña
   incorrecta; tiempo de boot con verificación completa.
5. **Anti-rollback:** suelo `SECURITY_VERSION` en config firmada
   como mínimo; contador TPM2 NV o variable UEFI autenticada como
   objetivo. Cierre: manifiesto antiguo firmado rechazado en
   prueba negativa.
6. **Actualizaciones:** cada release que invalide imágenes sube
   `SECURITY_VERSION` y regenera árbol+manifiesto; el canal firmado
   entrega el conjunto completo (squashfs rellenado + árbol +
   manifiesto + firma) atómicamente. Sin clave real (gate 1) no hay
   canal operativo: `updates.py` falla cerrado, correctamente.

## Coste operativo y recuperación (honesto)

- La verificación completa lee todo el squashfs en cada arranque
  Secure: es el precio de detectar tamper antes del escritorio, no
  un detalle opcional. El tiempo real en la Kingston/Lenovo **no
  está medido**; no prometer tiempos de boot hasta medirlo en
  hardware (gate 4). Optimizar a verificación bajo demanda
  (`--check-at-most-once`) cambiaría la garantía y exigiría
  decisión explícita, no un ajuste silencioso.
- Si verity rechaza: no hay «arrancar igualmente» ni shell de
  rescate por diseño. La recuperación es reprovisionar desde un
  instalador verificado; los datos en persistencia (frase propia)
  no dependen de SYSTEM. Contraseña de arranque perdida ⇒
  BOOT/SYSTEM irrecuperables.
- Cada actualización que toque el squashfs regenera árbol +
  manifiesto + firma y sube `SECURITY_VERSION`; un update parcial
  (solo squashfs) debe fallar cerrado, nunca «repararse» solo.

## Claims permitidos / prohibidos

- Permitido hoy: «en Secure Mode, el squashfs se verifica completo
  contra un manifiesto Ed25519 firmado con clave por instalación
  guardada en el BOOT cifrado, fail-closed, con tests unitarios;
  sin clave de release, sin cadena Secure Boot propia y sin prueba
  física Lenovo todavía».
- Prohibido hasta cerrar 1–4: «arranque autenticado», «root
  filesystem verificado» sin el matiz por-instalación, «a prueba de
  manipulación», «stable», «auditado», y cualquier claim de venta
  apoyado en ellos. GPL permite vender sin cerrar el código; lo que
  no permite la honestidad es vender como probado lo que no lo está.
