# Firmware: inventario de riesgo de licencias y clearance pendiente

Frente 8.2/60. Documento de producto, **no asesoría legal**. Estado a
2026-12-19, sobre la base fijada en `build/config.env`: Marock
0.3.0-experimental derivado de Tails 7.19.1.

> **Veredicto: clearance por blob PENDIENTE (grieta G-29).** Hay
> inventario por paquete con flags de riesgo, pero todavía no existe la
> correspondencia blob → licencia → permiso de redistribución comercial
> que exige `docs/product/licensing.md` §5/§9. Hasta cerrarla con
> evidencia y revisión legal: distribución gratuita y experimental,
> firmware sin modificar y avisos intactos; nada de vender la USB/imagen
> ni de afirmar que el firmware está «autorizado», «libre» o «auditado».

## 1. Base de evidencia (qué sí está probado)

Fuente única de este inventario: `LICENSES/THIRD-PARTY.md` §4,
producido el 2026-12-17 desde la imagen real, no de memoria:

- ISO upstream `tails-amd64-7.19.1.iso`, SHA-256
  `26722e1b1505997e10a661834f3c7d9c26b9da2970abae4fc27f6b97f2b29c0e`
  (recomputado, coincide con el pin).
- `/live/filesystem.packages`: 1.868 paquetes; de ellos, **25 paquetes
  de firmware/microcódigo** enumerados en §3 de este documento.
- Delta de paquetes de Marock resuelto: **0 altas, 0 bajas, 0 cambios
  de versión** (`rootfs/config/packages.delta.yaml`); Marock no añade
  ningún blob y hereda todos sin modificar.
- 17 de esos paquetes comparten el mismo archivo `copyright` de
  linux-firmware: 458.444 bytes, SHA-256 con prefijo `cf4b1337f9a3`,
  que lista **102 licencias, 77 de ellas `binary-redist-*` de vendor**,
  para todo el árbol linux-firmware, no solo para los blobs que cada
  paquete instala. Ese archivo no mapea cada blob instalado a su
  licencia en stanzas `Files:` legibles por máquina.
- La lectura muestreada de los textos de vendor no encontró ninguna
  cláusula explícita no-comercial, y la búsqueda de prohibiciones
  comerciales en los 1.842 `copyright` de la imagen solo halló
  menciones benignas (`THIRD-PARTY.md` §5). **Eso no es clearance**: es
  una muestra, y las restricciones reales detectadas son de otro tipo
  (uso solo con hardware del vendor, EULA, sin ingeniería inversa).

Lo que **no** existe todavía: lista de archivos instalados en
`/usr/lib/firmware` cruzada con el `WHENCE` de linux-firmware, ni
lectura completa licencia por licencia, ni dictamen de abogado en la
jurisdicción de venta.

## 2. Por qué es riesgo aunque Marock no añada nada

1. **Redistribuir es un acto propio.** Que Debian/Tails distribuyan los
   blobs gratis no transfiere automáticamente el derecho a vender el
   medio que los contiene; varios términos de vendor distinguen uso,
   redistribución binaria y venta.
2. **Las licencias varían por blob, no por imagen.** La GPL-3.0-or-later
   de Marock/Tails no cubre los blobs: quedan bajo licencias de vendor,
   binarios, sin fuente disponible (`NOTICE`, `LICENSES/README.md`).
   La oferta de fuentes GPL nunca debe implicar que existe fuente del
   firmware (`LICENSES/SOURCE-OFFER.md` ya lo dice).
3. **Cláusulas «solo con hardware del vendor».** En el set compartido
   hay 11 apariciones de «only/solely in conjunction with …», p. ej.
   `binary-redist-Qualcomm-Atheros` (redistribución «for use solely in
   conjunction with a Qualcomm Atheros, Inc. chipset») y
   `binary-redist-EULA-Intel-Pro-Wireless` («licensed for use only in
   conjunction with Intel component products», con términos distintos
   OEM/IHV/ISV vs usuario final). Una USB precargada para hardware
   arbitrario es justo el caso que hay que someter a lectura legal.
4. **Condiciones típicas ya detectadas** en la muestra: binario sin
   modificar, reproducir avisos, prohibida la ingeniería inversa,
   prohibido implicar respaldo del vendor. Incumplir cualquiera (p.
   ej. recortar un blob o quitar un aviso al remasterizar) puede
   terminar el permiso aunque la redistribución en sí esté permitida.
5. **Cobrar por hardware/servicio no cura una prohibición.** Presentar
   el precio como USB+preparación+soporte ayuda bajo algunos términos,
   pero no convierte en lícita una redistribución que una licencia
   prohíba (`licensing.md` §5).

Fuera de este inventario (no lo redistribuye Marock, pero sí está en la
frontera de confianza y debe declararse): firmware UEFI de la placa,
AMD PSP/fTPM y demás firmware de plataforma de la Lenovo
(`docs/product/hardware.md` §3). Marock no es una pila 100 % libre.

## 3. Inventario por paquete y nivel de riesgo

Versiones exactas del manifiesto de Tails 7.19.1 (sin normalizar,
incluido el snapshot linux-firmware fechado 2026). Niveles:

- **A — libre**: licencia libre conocida, sin restricción de vendor;
  clearance ordinaria (conservar avisos/fuente según su licencia).
- **B — vendor específico**: licencia propia identificable por paquete;
  falta leerla completa y registrar el permiso comercial.
- **C — set compartido linux-firmware**: el `copyright` común de 102
  licencias no dice qué licencia gobierna cada blob instalado; riesgo
  principal y donde se concentra el trabajo de `WHENCE`.

| Paquete | Versión | Nivel | Flag / qué falta |
|---|---|---|---|
| amd64-microcode | 3.20250311.1 | B | Licencia AMD: redistribución binaria libre con avisos, sin RE, sin respaldo AMD, salvedad de tecnología de terceros. Confirmar venta del medio |
| firmware-amd-graphics | 20261019-1 | C | Set compartido; incluye licencias AMD restrictivas. **Crítico Lenovo**: blobs `picasso_*` de la Vega 10 |
| firmware-ath9k-htc | 1.4.0-110-ge888634+dfsg1-0.4 | A | BSD/GPL, firmware libre |
| firmware-atheros | 20261019-1 | C | Set compartido; cláusula Qualcomm «solo con chipset Qualcomm Atheros». **Crítico Lenovo** variante A: QCA9377 |
| firmware-brcm80211 | 20261019-1 | C | Set compartido (términos Broadcom/Cypress por mapear) |
| firmware-carl9170 | 1.9.9-690-gc6e7ab0-0.3 | A | GPL/ISC/BSD, firmware libre |
| firmware-cirrus | 20261019-1 | C | Set compartido |
| firmware-intel-graphics | 20261019-1 | C | Set compartido (términos Intel por mapear) |
| firmware-intel-misc | 20261019-1 | C | Set compartido |
| firmware-intel-sound | 20261019-1 | C | Set compartido |
| firmware-ipw2x00 | 20261019-1 | C | Set compartido; EULA Intel Pro/Wireless, uso solo con componentes Intel |
| firmware-iwlwifi | 20261019-1 | C | Set compartido (términos Intel por mapear) |
| firmware-libertas | 20261019-1 | C | Set compartido (términos Marvell por mapear) |
| firmware-linux | 20261019-1 | C | Metapaquete sobre el set compartido; verificar si instala archivos propios o solo dependencias |
| firmware-linux-free | 20241210-3 | A | GPL/MPL/CC0 |
| firmware-linux-nonfree | 20261019-1 | C | Metapaquete sobre el set compartido; misma verificación que `firmware-linux` |
| firmware-mediatek | 20261019-1 | C | Set compartido (términos MediaTek/Ralink por mapear) |
| firmware-misc-nonfree | 20261019-1 | C | Set compartido; cajón mixto, mapear blob a blob |
| firmware-nvidia-graphics | 20261019-1 | C | Set compartido (términos NVIDIA por mapear) |
| firmware-realtek | 20261019-1 | C | Set compartido; mezcla Realtek restrictiva y permisiva. **Crítico Lenovo** variante B: RTL8821CE |
| firmware-sof-signed | 2026.09.2-1 | B | Intel/NXP SOF Firmware Release Licence; DSP firmado, solo binario. Leer términos de redistribución/venta |
| firmware-ti-connectivity | 20261019-1 | C | Set compartido (términos TI por mapear) |
| firmware-zd1211 | 1:1.5-13 | A | GPL-2+ |
| intel-microcode | 3.20260925.1~deb13u1 | B | Estilo BSD: redistribución binaria sin modificar, sin respaldo Intel, sin RE. Confirmar venta del medio |
| wireless-regdb | 2026.09.03-1~deb13u1 | A | ISC (base de datos regulatoria, no blob de vendor) |

Recuento: 5 en nivel A, 3 en B, 17 en C. Los nombres restrictivos ya
vistos dentro del set C — `binary-redist-AMD-restrictive`,
`binary-redist-AMD-restrictive-2`, `binary-redist-Realtek-restrictive`,
la EULA de Hauppauge y `binary-redist-EULA-Intel-Pro-Wireless` — son
los primeros textos a leer completos, pero **ningún paquete C se puede
dar por limpio solo porque su vendor no aparezca en esa lista**: sin el
mapeo `WHENCE` no se sabe qué licencia toca a cada archivo.

### 3.1 Blobs críticos para el hardware objetivo

Quitar firmware «por si acaso» rompe el producto; estos son los que la
Lenovo IdeaPad L340-15API (Ryzen 7 3700U / Vega 10) necesita y por
tanto los primeros a despejar (`docs/compatibility-lenovo.md` §3–§4,
`docs/product/hardware.md` §3):

| Función | Paquete | Archivos conocidos | Riesgo si no despeja |
|---|---|---|---|
| GPU Vega 10 (Picasso, `1002:15d8`) | `firmware-amd-graphics` | `amdgpu/picasso_gpu_info.bin`, `picasso_sdma.bin`, `picasso_asd.bin`, `picasso_ta.bin`, `picasso_pfp.bin`, `picasso_me.bin`, `picasso_ce.bin`, `picasso_rlc.bin` | Sin gráficos acelerados/GDM en el hardware objetivo |
| Wi-Fi/BT variante A: Qualcomm QCA9377 (`168c:0042`) | `firmware-atheros` | `ath10k/QCA9377/hw1.0/firmware-6.bin`, `board-2.bin`, BT `qca/rampatch_usb_…` / `nvm_usb_…` | Mitad de la flota sin red; cláusula «solo con chipset» a interpretar |
| Wi-Fi/BT variante B: Realtek RTL8821CE (`10ec:c821`) | `firmware-realtek` | `rtw88/rtw8821c_fw.bin`, BT `rtl_bt/rtl8821c_fw.bin`, `rtl8821c_config.bin` | Otra mitad sin red; mezcla restrictiva/permisiva por separar |
| Microcódigo CPU AMD | `amd64-microcode` | (por paquete, nivel B) | Sin mitigaciones de microcódigo actualizadas |

La imagen debe llevar **ambas** variantes Wi-Fi o la mitad de las
unidades queda sin red; por eso «retirar el blob dudoso» no es gratis
y cualquier retirada exige nota de impacto en hardware, en
fingerprint frente a Tails stock y en la matriz de pruebas.

## 4. Clearance pendiente: procedimiento y evidencia exigida

Gate G-29 / `licensing.md` §5 y §9. Se cierra solo con artefactos, no
con una lectura de pasada:

- [ ] **Listado real de blobs**: extraer de la imagen fijada la lista
      de archivos bajo `/usr/lib/firmware` (y cualquier firmware fuera
      de esa ruta) con SHA-256 y paquete dueño (`dpkg -S` o manifiesto
      equivalente), sobre la misma ISO cuyo hash consta en §1.
- [ ] **Mapeo `WHENCE`**: cruzar cada archivo con el `WHENCE` de
      linux-firmware de la versión fuente correspondiente al snapshot
      20261019-1, registrando licencia exacta por blob; los archivos
      sin entrada o con licencia ambigua quedan marcados, no asumidos.
- [ ] **Lectura completa por licencia** de cada licencia que resulte
      aplicable (empezando por las restrictivas/EULA de §3), anotando
      por cláusula: redistribución binaria sí/no, venta del medio,
      uso-solo-con-hardware, modificación/recorte, avisos a reproducir,
      ingeniería inversa, respaldo/marcas, sublicencia a compradores,
      terminación y territorio/exportación si aparece.
- [ ] **Decisión por blob** en una tabla versionada (CSV o Markdown en
      `LICENSES/`): archivo, paquete, versión, SHA-256, licencia,
      cláusulas relevantes, decisión
      (`keep` / `drop` / `replace` / `permission-needed` /
      `free-distribution-only`), evidencia y fecha. Sin fila, no hay
      clearance de ese blob.
- [ ] **Revisión legal** en la jurisdicción de venta de la tabla
      anterior, con atención a las cláusulas «solo con hardware del
      vendor» aplicadas a una USB vendida para hardware arbitrario, y a
      si cobrar hardware/servicio cambia el análisis.
- [ ] **Remediación** de lo que no despeje: retirar el blob/paquete
      (con nota de impacto §3.1), sustituirlo por firmware libre si
      existe, u obtener permiso escrito del vendor. Nada de «se vende
      igual y ya se verá».
- [ ] **Aserción de build**: la remasterización no borra ni sombrea
      `/usr/share/doc/*/copyright` ni `/usr/share/common-licenses/`, y
      el firmware viaja bit a bit sin modificar; el build falla si no.
      (También cierra parte de G-28: SBOM con licencia por componente
      en vez de `NOASSERTION`.)
- [ ] **Repetición en cada bump de base**: al cambiar Tails/Debian se
      regenera el inventario (`THIRD-PARTY.md`, procedimiento en su
      cabecera) y se re-diferencia la tabla de clearance; un blob
      nuevo sin fila bloquea la venta igual que hoy.

## 5. Qué se puede afirmar mientras tanto

Permitido, porque es verdad comprobable: «basado en Tails 7.19.1»,
«incluye firmware no libre de vendor, sin modificar, necesario para
Wi-Fi/GPU/microcódigo», «experimental, distribución gratuita»,
«clearance comercial del firmware pendiente (G-29)».

Prohibido hasta cerrar §4: vender la imagen/USB precargada, «firmware
autorizado para redistribución comercial», «pila 100 % libre»,
«sin blobs» o cualquier implicación de respaldo de AMD, Intel,
Qualcomm, Realtek o demás vendors. El auditor de producto mantiene
NO-GO para claims de stable/venta; este gate es uno de los motivos,
no el único (`docs/product/licensing.md` §0/§8.1).

## 6. Referencias internas

- `LICENSES/THIRD-PARTY.md` §4–§6 — inventario fuente y flags.
- `docs/product/licensing.md` §5 (firmware), §8–§9 (venta y checklist).
- `docs/product/grietas.md` G-29 (este gate) y G-28 (SBOM/licencias).
- `docs/product/hardware.md` §3/§12 y `docs/compatibility-lenovo.md`
  §3–§4 — blobs críticos de la Lenovo y checklist legal/comercial.
- `NOTICE`, `LICENSES/README.md`, `LICENSES/ATTRIBUTION.md`,
  `LICENSES/SOURCE-OFFER.md` — avisos que deben viajar con la imagen.
