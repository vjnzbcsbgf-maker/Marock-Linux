# Agente 11 — Root Filesystem Engineer: reporte

## Archivos cambiados (solo paths propios)
- `docs/root-filesystem.md` — diseño completo (inglés, según BASELINE).
- `rootfs/verity/build-verity.sh` — construye árbol dm-verity + fragmento de manifiesto.
- `rootfs/verity/verify-verity.sh` — verificación completa fail-closed.
- `rootfs/verity/test-verity.sh` — autoprueba en `${TMPDIR:-/tmp}`.
- `rootfs/verity/README.md`
- `audits/reports/agent-11.md` — este reporte.
Sin git commit/push, sin apt.

## Implementación
- **Decisión:** squashfs read-only (formato upstream Tails/live-boot) sobre
  dm-verity SHA-256 formato 1, bloques 4096/4096, archivos dentro de la
  partición LUKS2 del USB instalado; root hash en el manifiesto firmado
  (clave pineada en initramfs/UKI, agentes 07/08). Solo Secure Mode;
  Normal Mode sin claim de verity.
- LUKS2 por defecto (AES-XTS) da confidencialidad, **no integridad**
  (maleable): por eso verity es obligatorio, no opcional.
- Alternativas evaluadas en el doc: SHA-256 de imagen completa en
  initramfs (rechazado como único mecanismo: TOCTOU tras el boot),
  EROFS+verity (migración futura), fs-verity/composefs, IMA, dm-integrity.
- Parámetros fijos: padding a múltiplo de 4096, `--data-blocks` pinado
  (detecta truncado), salt público fijo de ceros + UUID de superbloque
  derivado del SHA-256 de la imagen ⇒ árbol reproducible byte a byte.
  Overhead ≈0,8 % (~13 MB/1,6 GB). FEC apagado por defecto.
- Boot: `--panic-on-corruption`; prohibidos `--ignore-corruption`,
  `--ignore-zero-blocks`, `--check-at-most-once`. Sin fallback silencioso
  a modo no verificado.
- Anti-modificación persistente: verity ro + squashfs sin driver rw (no
  hay remount,rw), overlay tmpfs (agente 12), persistencia separada con
  whitelist (agente 14), contenedor LUKS2 ro/desmontado tras abrir loops
  `-r`, actualizaciones = imagen completa nueva + manifiesto firmado
  (ideal A/B), sin secretos en cmdline/logs.

## Pruebas ejecutadas (reales, en esta VM)
`shellcheck rootfs/verity/*.sh` → OK. `./rootfs/verity/test-verity.sh`
(mksquashfs 4.6.1, veritysetup 2.7.0, squashfs determinista de 200 704 B,
49 bloques):
- Verificación prístina OK; root hash
  `3cc19ece09cd931cc069e75a30f98440019e1092a09348000907b0daca5f7249`,
  **idéntico en dos corridas separadas**; rebuild ⇒ mismo root hash y
  mismo árbol byte a byte (esto exigió derivar el UUID: veritysetup lo
  aleatoriza por defecto y rompía la reproducibilidad).
- 1 byte alterado ⇒ rechazado (`Verification failed at position 98304`).
- Root hash incorrecto ⇒ rechazado. Imagen truncada ⇒ rechazada.
- `build-verity.sh --dry-run` OK.
- `veritysetup open` (kernel): **no posible aquí** —
  `Cannot initialize device-mapper. Is dm_mod kernel module loaded?`,
  sin `/dev/loop-control`.

## Limitaciones
- Integridad en boot **diseñada y verificada en userspace, no verificada
  en boot**. Prueba exacta pendiente (QEMU+OVMF o Lenovo): boot Secure
  Mode con los 3 archivos en LUKS2, `veritysetup status` OK hasta
  escritorio; flip de 1 byte en el USB ⇒ panic/fail-closed; manifiesto
  con firma mala ⇒ initramfs rechaza.
- `-all-root` del test es solo para la imagen de prueba; el rootfs real
  debe preservar uid/gid/xattrs/capabilities upstream como inputs
  deterministas (agentes 03/04).

## Riesgos restantes
- **Rollback:** manifiesto+imagen viejos válidamente firmados podrían
  reintroducir vulnerabilidades; falta contador monótono (TPM NV o
  confirmación del usuario) — agentes 08/24. Mínimo: mostrar versión del
  manifiesto en boot.
- Root en sesión viva o quien tenga la passphrase puede sobrescribir el
  USB: verity no lo impide, garantiza **detección** en la siguiente
  lectura/boot. Firmware/hardware comprometido: fuera de alcance.
- Panic-on-corruption = un USB con bit-rot no bootea Secure Mode;
  necesita procedimiento de recuperación (agente 28), es el fallo correcto.
- Rendimiento del stack loop+verity+squashfs en el Lenovo sin medir.
