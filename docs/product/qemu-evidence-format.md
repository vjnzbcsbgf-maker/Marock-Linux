# Marock Linux — Formato discriminante de evidencia QEMU (`report.json`)

> Frente 11.3/60, 2026-12-19. Qué significa —y qué **no** significa—
> el `report.json` que deja `tests/qemu-smoke.sh` en
> `build/out/qemu-smoke/<timestamp>-<modo>/`. Complementa
> `docs/qemu-smoke.md` (cómo correrlo); este documento es para
> **leer** un reporte sin inflarlo y sin parchear a ciegas: separar
> fallo de entorno, de pantalla/OCR, de aprovisionamiento y de
> integridad de la imagen original.
>
> Estado honesto: el formato actual **no tiene `schema_version`** ni
> validador en el árbol. Todo lo de §2–§7 describe el
> `write_report()` real de hoy; lo de §8 es propuesta, **no** campos
> que un reporte actual contenga. Un PASS en QEMU no prueba la
> Lenovo física, Wi-Fi, Tor, agentd, firewall/Anti-Chupón, apps ni
> animaciones, y no cierra ningún gate de «stable»/venta.

## 1. Regla de lectura (en este orden)

1. **`detail` contiene `ORIGINAL IMAGE CHANGED`** → es lo primero:
   la imagen original cambió (hash antes ≠ después). El script
   fuerza `verdict: "fail"` y salida 1 aunque la prueba hubiera
   llegado a PASS, y `evidence_level` conserva el nivel alcanzado.
   No leas ese reporte como «casi pass»: es un fallo de integridad
   del harness/imagen, y esa imagen ya no sirve como referencia.
2. **`verdict` + `mode`** → qué se intentó y cómo terminó (§4).
3. **`evidence_level`** → con qué señal se decidió, no «cuánto de
   bueno» es el producto (§3). En un FAIL nombra el método/etapa
   que falló, no una evidencia conseguida.
4. **`checks`** → solo discrimina en `wizard-full` cuando viene
   poblado; `checks: {}` **no** significa «checks en 0» (§5).
5. **`detail`, capturas, `serial.log`, `qemu.log`** → la etapa
   exacta. `detail` es texto libre en inglés, no una API estable:
   sirve para discriminar la etapa, no para parsear con regex
   eternas.

Y la ausencia también discrimina: **si no hay `report.json`**, la
corrida murió antes de crear el directorio de artefactos (uso/
entorno: sin QEMU/OVMF/imagen, opción inválida; salida 2), fue
`--dry-run` o un helper (`--analyse-ppm`/`--check-provisioned`), o
fue interrumpida. Sin reporte no hay veredicto que citar: ni PASS
ni FAIL del producto.

## 2. Campos actuales (exactos)

El reporte es un objeto JSON plano, indentado, con estas 15 claves
y ninguna más:

| Campo | Tipo | Valores / significado |
|---|---|---|
| `test` | string | Siempre `"qemu-smoke"`. Discrimina de otros JSON (p. ej. el del harness), nada más. |
| `mode` | string | `menu` \| `wizard` \| `wizard-full`. **No** registra `--then-secure`: se infiere solo si `evidence_level` contiene `+secure-…` en un PASS, o por `detail` en algunos FAIL. |
| `verdict` | string | `pass` \| `fail` \| `inconclusive` (§4). |
| `evidence_level` | string | Nivel compuesto (§3); `none` = ni siquiera arrancó QEMU o la copia. |
| `detail` | string | Texto libre de la etapa final; puede llevar el sufijo `\| ORIGINAL IMAGE CHANGED (hash mismatch)`. |
| `image` | string | Ruta **absoluta** de la imagen original probada. No lleva versión ni CI: la identidad real es el hash. Ojo al compartir reportes: la ruta expone tu árbol local. |
| `image_sha256_before` | string \| null | SHA-256 del original antes; `null` si se usó `--no-hash-original`. |
| `image_sha256_after` | string \| null | SHA-256 del original después; `null` con `--no-hash-original`. Iguales = original intacto. |
| `accel` | string | `kvm` \| `tcg`. Sin esto, `duration_seconds` no se puede comparar entre corridas. |
| `ovmf_code` | string | Ruta del firmware OVMF usado. Sin versión ni hash: no prueba qué OVMF era. |
| `duration_seconds` | int | Reloj de pared de la corrida completa (hash + copia + esperas + apagado). **No** es tiempo de arranque; en TCG son minutos de emulación. |
| `ocr_text_found` | string \| null | Etiquetas donde OCR encontró el texto, separadas por espacio y **con espacio inicial** (p. ej. `" menu wizard"`): `menu`, `wizard`, `setup-complete`, `secure-menu`. No es el texto OCR (eso va en `ocr-*.txt`). `null` es ambiguo: `--ocr off`, sin tesseract, OCR sin coincidencia o etapa no alcanzada — el reporte no registra `--ocr`, así que no discrimina entre esas causas. |
| `checks` | objeto | Verificación host-side GPT/LUKS/ESP; `{}` salvo en el camino de §5. |
| `screenshots` | array de string | Nombres base de PPM en el mismo directorio (sin ruta ni hash). Puede ir vacío en fallos tempranos. |
| `network` | string | Constante `"none (-nic none)"`: declara cómo se lanzó QEMU, no es una medición de tráfico del guest. |

Lo que el reporte **no** contiene hoy (no lo busques ni lo
infieras): fecha/hora de la corrida (solo está en el nombre del
directorio por defecto), código de salida, `--then-secure`,
`--ocr`, bus (`usb`/`ide`), RAM/CPU, timeouts usados, versión de
QEMU/OVMF, versión/CI de la imagen, ni hashes de las capturas o
logs. El paquete de evidencia no está firmado ni es
tamper-evident: un `report.json` suelto, sin su directorio
(`serial.log`, `qemu.log`, PPM, `ocr-*.txt`,
`provisioned-check.txt` si existe), prueba mucho menos de lo que
parece.

## 3. `evidence_level`: qué señal decidió

| Valor | Señal | Qué prueba / qué no |
|---|---|---|
| `none` | No se llegó a QEMU (copia/redimensionado/arranque). | Fallo de entorno/harness. No dice nada de la imagen. |
| `heuristic` | Forma del framebuffer: pantalla de texto en grises del tamaño esperado, distinta del placeholder de OVMF y del logo TianoCore. | Que apareció una pantalla tipo texto y respondió. **No** prueba el texto exacto; la PPM queda para ojo humano. Es el nivel más débil de un PASS. |
| `serial` | Texto exacto en `serial.log` (GRUB escribe su menú en serial). | El texto esperado apareció de verdad (menú/prompt). No prueba que el framebuffer se viera bien. |
| `ocr` | tesseract encontró el texto esperado en la captura. | El texto estaba en pantalla (con el error propio de OCR). Ojo: OCR **sobrescribe** a `serial` si ambos aciertan — `ocr` no significa «serial falló». |
| `marker` | Verificación host-side sobre la copia: GPT `MAROCK-BOOT`/`MAROCK-SYSTEM`, magic LUKS2 en ambas, marker `marock-provisioned.txt` en la ESP con ambos UUID y `grub.cfg` sin el placeholder (ver `checks`, §5). | La señal más fuerte de aprovisionamiento. No prueba que Secure arranque: eso es `+secure-…`. |
| `marker+ocr` | `marker` + OCR vio «SETUP COMPLETE». | Aprovisionado y pantalla final con ese texto. |
| `marker[+ocr]+secure-heuristic\|serial\|ocr` | Además, reinicio de la copia en Secure Mode: prompt cryptodisk, contraseña de prueba aceptada y menú dentro de BOOT cifrado, detectado con el nivel tras `secure-`. | BOOT cifrado se abre con la contraseña y GRUB llega a su menú. **No** prueba desbloqueo de SYSTEM, escritorio, login ni nada del sistema ya arrancado. |

Pérdida de información al componer: el nivel final conserva solo
la última etapa. Un `wizard` PASS con `serial` no dice cómo se
detectó el menú, y un `wizard-full` PASS con `marker` no dice
cómo se detectaron menú ni wizard. Si necesitas esa cadena, están
`serial.log`, `ocr_text_found` y las capturas — no el nivel.

## 4. Matriz discriminante `mode` × `verdict` × `evidence_level`

| Combinación | Interpretación | Siguiente paso |
|---|---|---|
| `menu` + `pass` + `serial`/`ocr` | OVMF cargó la USB, menú GRUB con texto exacto, cuenta atrás detenida y resaltado de vuelta en Marock Normal. | Nada de wizard/Secure queda probado. Para más: `--mode wizard`. |
| `menu` + `pass` + `heuristic` | Pantalla tipo menú que respondió a Down+Up. | Revisar `menu.ppm`/`menu-final.ppm` o repetir con `--ocr require` antes de citarlo como «menú OK». |
| `wizard` + `pass` + cualquiera | Menú → First-Boot Setup → pantalla TTY del wizard esperando entrada. No se tecleó nada. | No prueba aprovisionamiento ni contraseñas. Para eso: `wizard-full`. |
| `wizard-full` + `pass` + `marker`/`marker+ocr` | Wizard aprovisionó la **copia** (sin recuperación ni persistencia, a propósito) y `checks.provisioned` debe ser 1. | Secure aún sin probar sin `--then-secure`. |
| `wizard-full` + `pass` + `…+secure-…` | Además BOOT cifrado abre y muestra su menú (§3). | Sigue sin probar SYSTEM/escritorio/Lenovo. No es «Secure funciona» a secas. |
| cualquiera + `fail` + `none` | Entorno/harness: copia, redimensionado o arranque de QEMU (`detail` dice cuál; ver `qemu.log`). | Arreglar el host, no la imagen. Salida 2 en estos caminos. |
| cualquiera + `fail` + `heuristic` | Timeout esperando una pantalla (menú, wizard, o en Secure: menú/prompt cryptodisk/menú BOOT). `detail` nombra la etapa. | Mirar `timeout-*.ppm` + `serial.log`: ¿pantalla distinta, guest muerto o solo lento (TCG)? No concluyas «no arranca» sin la captura. |
| cualquiera + `fail` + `ocr` | La pantalla/marker **sí** se alcanzó, pero con `--ocr require` tesseract no encontró el texto. | Puede ser texto cambiado o OCR débil: revisar la PPM y `ocr-*.txt` antes de tocar el producto. No es un fallo de arranque. |
| `menu`/`wizard` + `fail` con nivel de menú en `detail` «menu screen lost…» | El menú apareció pero se perdió tras Down+Up. | Sospecha navegación/teclas o cuenta atrás no detenida; `serial.log` discrimina. |
| `wizard-full` + `fail` + `marker` («guest powered off before ESP marker») | El guest se apagó antes del marker: camino de fallo del wizard. | Capturas del wizard (`wizard-summary.ppm` etc.) y `serial.log`; esto sí apunta al wizard/imagen. |
| `wizard-full` + `inconclusive` + `marker` | Marker no visto en el timeout y el guest seguía vivo. | Indeterminado: aprovisionamiento lento (TCG/Argon2id) o colgado. `provisioning.ppm` discrimina; repetir con más timeout/KVM antes de declarar fallo. Salida 3. |
| `wizard-full` + `inconclusive` + `marker[+ocr]` («did not power off») | Aprovisionado, pero el guest no se apagó tras Enter. Ojo: en este camino `checks` va `{}` aunque el marker existía (§5). | El aprovisionamiento no es el sospechoso; el apagado/foco de teclado sí. |
| `wizard-full` + `fail` + `marker[+ocr]` («QEMU failed to restart for Secure Mode») | Aprovisionamiento OK (`checks` poblado), pero QEMU no rearrancó para Secure. | Entorno, no Secure. Salida 2. |
| cualquiera + `fail` + `detail` con `ORIGINAL IMAGE CHANGED` | Integridad: el original cambió durante la corrida (§1.1). | Detener y averiguar qué escribió la imagen; descartar esa imagen como referencia. |

Códigos de salida del proceso (no van en el JSON): `0` pass ·
`1` fail · `2` uso/entorno · `3` inconcluso. Si un CI guarda solo
el código y tira el reporte, pierde exactamente la discriminación
de esta tabla.

## 5. `checks`: cuándo discrimina y cuándo calla

Solo se puebla en `wizard-full` **después** de ver el marker y de
que el guest se apague limpiamente (incluido el camino
`--then-secure`, donde ya va poblado si el rearranque falla). En
`menu`/`wizard`, y en los FAIL/INCONCLUSIVE de `wizard-full`
anteriores a ese punto, es `{}` — aunque
`provisioned-check.txt` exista en el directorio con datos. Ante
`checks: {}` en un `wizard-full` no-pass, mira ese `.txt` y las
capturas; no afirmes «checks en cero».

Cuando viene poblado, las claves son:

| Clave | Tipo | Significado |
|---|---|---|
| `partitions` | string | Etiquetas GPT de la copia, separadas por coma y ordenadas. |
| `marock_boot_present` / `marock_system_present` | 0/1 | Existen las particiones `MAROCK-BOOT` / `MAROCK-SYSTEM`. |
| `marock_boot_luks_magic` / `marock_system_luks_magic` | 0/1 | Magic LUKS2 al inicio de cada partición. Prueba cabecera LUKS2, no que la contraseña abra el volumen. |
| `esp_found` | 0/1 | Se encontró una partición ESP. Informativo: no forma parte del requisito de `provisioned`. |
| `esp_marker` | 0/1 | Existe `marock-provisioned.txt` en la ESP. |
| `esp_marker_has_uuids` | 0/1 | El marker lleva `boot_uuid=` y `system_uuid=`. |
| `grub_secure_uuid_set` | 0/1 | El `grub.cfg` de la ESP ya no lleva el placeholder `MAROCK_BOOT_UUID` y usa `cryptomount -u`. |
| `provisioned` | 0/1 | 1 solo si todos los anteriores requeridos (salvo `esp_found` y `partitions`) son 1. Es el resumen; si es 0, la clave en 0 dice qué faltó. |

## 6. Capturas (`screenshots`)

Nombres posibles según etapa: `menu.ppm`, `menu-final.ppm`,
`setup-selected.ppm`, `wizard.ppm`, `wizard-summary.ppm`,
`provisioning.ppm`, `setup-complete.ppm`, `secure-prompt.ppm`,
`secure-menu.ppm` y `timeout-<etapa>.ppm` en timeouts. Son PPM
crudos del framebuffer, relativos al directorio del reporte y sin
hash: sirven para inspección humana de **esa** corrida si el
directorio se conserva entero. Un PASS `heuristic` sin su PPM
revisada es una afirmación débil; un FAIL `heuristic` sin mirar
`timeout-*.ppm` es un diagnóstico a ciegas.

## 7. Ejemplos (ilustrativos, forma exacta)

PASS de menú con texto exacto — prueba menú, nada más:

```json
{
  "test": "qemu-smoke",
  "mode": "menu",
  "verdict": "pass",
  "evidence_level": "serial",
  "detail": "GRUB menu reached, countdown stopped, highlight back on default (Marock Normal); screenshots menu.ppm/menu-final.ppm",
  "image": "/ruta/local/build/out/marock-linux-0.3.0-experimental-installer-amd64.img",
  "image_sha256_before": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "image_sha256_after": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "accel": "tcg",
  "ovmf_code": "/usr/share/OVMF/OVMF_CODE_4M.fd",
  "duration_seconds": 56,
  "ocr_text_found": null,
  "checks": {},
  "screenshots": ["menu.ppm", "menu-final.ppm"],
  "network": "none (-nic none)"
}
```

PASS completo con Secure — el techo de lo que QEMU prueba hoy:

```json
{
  "test": "qemu-smoke",
  "mode": "wizard-full",
  "verdict": "pass",
  "evidence_level": "marker+ocr+secure-serial",
  "detail": "wizard-full + Secure Mode reboot: cryptodisk passphrase accepted, BOOT menu screen reached",
  "image": "/ruta/local/build/out/marock-linux-0.3.0-experimental-installer-amd64.img",
  "image_sha256_before": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "image_sha256_after": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "accel": "kvm",
  "ovmf_code": "/usr/share/OVMF/OVMF_CODE_4M.fd",
  "duration_seconds": 376,
  "ocr_text_found": " menu wizard setup-complete",
  "checks": {
    "partitions": "MAROCK-BOOT,MAROCK-ESP,MAROCK-LIVE,MAROCK-SYSTEM",
    "marock_boot_present": 1,
    "marock_boot_luks_magic": 1,
    "marock_system_present": 1,
    "marock_system_luks_magic": 1,
    "esp_found": 1,
    "esp_marker": 1,
    "esp_marker_has_uuids": 1,
    "grub_secure_uuid_set": 1,
    "provisioned": 1
  },
  "screenshots": ["menu.ppm", "setup-selected.ppm", "wizard.ppm", "wizard-summary.ppm", "setup-complete.ppm", "secure-prompt.ppm", "secure-menu.ppm"],
  "network": "none (-nic none)"
}
```

Inconcluso que **no** es un FAIL del wizard:

```json
{
  "test": "qemu-smoke",
  "mode": "wizard-full",
  "verdict": "inconclusive",
  "evidence_level": "marker",
  "detail": "ESP marker not seen within 2400s; guest left running state in provisioning.ppm",
  "image": "/ruta/local/build/out/marock-linux-0.3.0-experimental-installer-amd64.img",
  "image_sha256_before": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "image_sha256_after": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "accel": "tcg",
  "ovmf_code": "/usr/share/OVMF/OVMF_CODE_4M.fd",
  "duration_seconds": 2410,
  "ocr_text_found": " menu wizard",
  "checks": {},
  "screenshots": ["menu.ppm", "setup-selected.ppm", "wizard.ppm", "wizard-summary.ppm", "provisioning.ppm"],
  "network": "none (-nic none)"
}
```

Lectura rápida de un reporte suelto (stdlib, sin instalar nada):

```sh
python3 - build/out/qemu-smoke/<dir>/report.json <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
print(r["mode"], r["verdict"], r["evidence_level"], "|", r["detail"])
assert r["test"] == "qemu-smoke"
if "ORIGINAL IMAGE CHANGED" in r["detail"]:
    print("INTEGRIDAD: imagen original cambiada; no citar como pass")
if r["image_sha256_before"] and r["image_sha256_before"] != r["image_sha256_after"]:
    print("INTEGRIDAD: hashes antes/después distintos")
if r["mode"] == "wizard-full" and r["verdict"] == "pass":
    assert r["checks"].get("provisioned") == 1, "pass sin checks.provisioned=1"
if r["verdict"] == "pass" and r["evidence_level"] == "heuristic":
    print("PASS débil: revisar las PPM o repetir con --ocr require")
PY
```

## 8. Propuesta v2 (no implementada; no esperar estos campos)

Para que el próximo formato discrimine sin leer `detail`, lo
mínimo a añadir en `write_report()` sería: `schema_version: 2`,
`started_at` (UTC ISO-8601), `exit_code`, `stage` como enum
(`preflight|menu|wizard|provisioning|poweroff|secure-prompt|
secure-menu|integrity`), opciones efectivas (`then_secure`,
`ocr_mode`, `disk_bus`, timeouts), identidad de imagen
(nombre base + tamaño, manteniendo el hash), versiones de
QEMU/OVMF, `ocr_text_found` como array, `checks` poblado siempre
que la comprobación host-side se haya ejecutado (también en
FAIL/INCONCLUSIVE), y hashes SHA-256 de capturas y logs para que
el paquete sea verificable. Hasta que eso exista y un test lo
fije, manda §2: 15 claves, sin versión, y `detail` como única
fuente de la etapa en varios FAIL.

## 9. Qué no afirmar con un `report.json` en la mano

- «Secure funciona» por `+secure-serial`: se probó el menú de
  BOOT cifrado en QEMU, no SYSTEM ni el escritorio, y no en la
  Lenovo.
- «Arranca en X segundos» por `duration_seconds`: incluye hash,
  copia, esperas y emulación TCG/KVM.
- «La imagen es la del CI N» por `image`: sin hash coincidente
  con el artefacto, la ruta no identifica nada.
- «Sin red = sin fugas»: `network` declara `-nic none` en el
  harness; no prueba firewall, Tor ni DNS del sistema arrancado.
- «Checks en cero» por `checks: {}`: §5.
- «OCR falló porque el texto no estaba» por `fail`+`ocr` sin
  mirar la captura: §4.
- Nada sobre recuperación, persistencia, Identidades, apps,
  agentd, firewall/Anti-Chupón, Wi-Fi o Tor: este smoke no los
  ejercita (declina recuperación/persistencia a propósito).
