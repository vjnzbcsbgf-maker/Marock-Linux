# QEMU/OVMF smoke test E2E — `tests/qemu-smoke.sh`

Prueba automatizada de arranque del instalador Marock en QEMU con OVMF
(UEFI), sin pantalla y **sin red** (`-nic none`, siempre). Emula la USB
como `usb-storage` tras `qemu-xhci` (o disco IDE con `--disk-bus ide`),
la conduce por el monitor de QEMU (`screendump` + `sendkey`) y deja
evidencia en `build/out/qemu-smoke/<timestamp>-<modo>/`: `report.json`,
capturas PPM de cada etapa, `serial.log` y `qemu.log`.

La imagen original **nunca se escribe**:

- `menu`: disco read-only + `-snapshot` de QEMU.
- `wizard`: copia sparse redimensionada a 16 GiB (el wizard se niega a
  correr sin espacio libre para BOOT+SYSTEM; verificado contra la
  imagen cruda de 2.96 GiB), todavía con `-snapshot`/read-only.
- `wizard-full`: la misma copia, escribible; el aprovisionamiento
  ocurre solo en la copia.
- En todos los modos se verifica el SHA-256 del original antes y después
  (salvo `--no-hash-original`); si cambia, el resultado es FAIL.

## Modos

```sh
# 1) Solo menú GRUB: espera el menú, detiene la cuenta atrás de 10 s
#    (Down+Up, el resaltado vuelve a Marock Normal, la entrada default)
tests/qemu-smoke.sh --mode menu

# 2) Menú -> First-Boot Setup -> pantalla TTY del wizard (no teclea nada)
tests/qemu-smoke.sh --mode wizard

# 3) Wizard completo en la COPIA: contraseña de prueba, sin recuperación,
#    sin persistencia, CREATE, espera el aprovisionamiento y verifica
#    host-side; opcionalmente reinicia la copia en Secure Mode
tests/qemu-smoke.sh --mode wizard-full
tests/qemu-smoke.sh --mode wizard-full --then-secure
```

Sin `--image` usa la `*installer*.img` más reciente de `build/out/`.
`--dry-run` imprime el plan y no toca nada (no necesita QEMU, OVMF ni
imagen; es el modo que ejecuta el harness de CI al descubrir el script).

La contraseña de `wizard-full` es **solo de prueba**
(`zorro-niebla-cobre-7391-luna`, sobrescribible con
`MAROCK_QEMU_TEST_PASSPHRASE`, nunca registrada en el reporte). Protege
una copia desechable; no la uses en una USB real.

## Qué verifica cada modo

| Modo | PASS significa |
|---|---|
| `menu` | OVMF cargó la USB, apareció una pantalla tipo menú GRUB, la navegación Down+Up respondió y el menú siguió vivo. |
| `wizard` | Además: Down Down Enter seleccionó First-Boot Setup y apareció la pantalla TTY estable del wizard (prompt esperando entrada). No se teclea ninguna contraseña. |
| `wizard-full` | Además: el wizard aprovisionó la copia y la verificación host-side confirma particiones GPT `MAROCK-BOOT`/`MAROCK-SYSTEM`, magic LUKS2 en ambas, marker `marock-provisioned.txt` en la ESP con ambos UUID, y `grub.cfg` de la ESP sin el placeholder `MAROCK_BOOT_UUID` (entrada Secure apuntando al BOOT real). El guest se apaga con Enter al final. |
| `--then-secure` | Además: reinicio de la copia provisionada, Secure Mode, contraseña tecleada en el prompt cryptodisk de GRUB y pantalla del menú dentro de BOOT cifrado. |

Ayudas host-side sin QEMU:

```sh
tests/qemu-smoke.sh --check-provisioned build/out/.../work.img
tests/qemu-smoke.sh --analyse-ppm build/out/qemu-smoke/.../menu.ppm
```

## Niveles de evidencia (sin inflar)

El reporte declara `evidence_level`; un PASS heurístico **no** es lo
mismo que texto verificado:

- **`serial`** — GRUB escribe su menú también en la consola serial
  (verificado: menú completo + cuenta atrás en `serial.log`); se
  detecta el texto exacto «Marock Linux (Normal Mode)» y se detiene la
  cuenta atrás de 10 s antes de cualquier OCR/captura. Es la detección
  primaria del menú; el framebuffer es el respaldo.
- **`ocr`** — `tesseract` encontró el texto esperado en la captura
  («Marock Linux», «Contrasena de arranque», «SETUP COMPLETE»…).
  Con `--ocr require`, la ausencia de tesseract o del texto es FAIL.
  Con `--ocr auto` (defecto) se usa si está instalado. Instalar:
  `apt install tesseract-ocr`.
- **`heuristic`** — análisis de framebuffer: pantalla de texto en
  escala de grises del tamaño esperado (densidad medida contra el
  color de fondo dominante: GRUB puede renderizar negro sobre blanco
  o blanco sobre negro según resolución), distinta del placeholder
  «Guest has not initialized the display (yet)» (640×480, 2 colores),
  del logo TianoCore de OVMF (coloreado) y de la pantalla BdsDxe
  (casi vacía). La captura PPM queda guardada para inspección humana.
- **`marker`** — verificación host-side GPT/LUKS/ESP de `wizard-full`
  (la señal más fuerte: el marker solo se escribe al final del
  aprovisionamiento, paso 6/6 del wizard).

Sin OCR, `menu`/`wizard` prueban que el firmware arranca la imagen y
que las pantallas esperadas aparecen y responden al teclado; no prueban
el texto exacto. Eso lo cubren `--ocr require` o la revisión de las
capturas.

## Tiempos

Con KVM (`/dev/kvm` accesible) los timeouts por defecto son minutos
cortos. Sin KVM, TCG es lento y la VM de build además comparte CPU:
defectos 420 s (menú), 600 s (wizard), 2400 s (aprovisionamiento:
Argon2id + copia de ~1.8 GiB bajo emulación) y 900 s (Secure). No leas
tiempos de arranque reales en estos números; para eso está la Lenovo
física. Ajustables con `--menu-timeout`, `--wizard-timeout`,
`--provision-timeout`, `--secure-timeout`.

## Códigos de salida

`0` pass · `1` fail · `2` uso/entorno (sin QEMU/OVMF/imagen) ·
`3` inconcluso (p. ej. marker no visto en el timeout pero el guest
seguía vivo). `report.json` lleva modo, veredicto, nivel de evidencia,
hashes antes/después, aceleración, duración, checks y capturas.

## Límites honestos

- QEMU no es la Lenovo: no prueba Wi-Fi, audio, Secure Boot con MOK
  enrolada, TPM2 ni el comportamiento del firmware real. La prueba
  física sigue siendo la puerta (ver `docs/prueba-instalador-0.2.0.md`
  y `docs/prueba-apps-0.3.0.md`).
- La ISO de transporte no es el objetivo de este script: su ruta UEFI
  como CD-ROM no tiene entrada El Torito EFI (igual que upstream); el
  harness `tests/harness/marock_test.py qemu-boot` cubre ese caso.
- `wizard-full` declina recuperación y persistencia a propósito
  (camino más corto); esos caminos se prueban en unit tests y en la
  prueba física.
- No está cableado en el workflow de CI todavía: en un runner sin KVM
  el modo `menu` tardaría minutos de TCG. Cuando se añada, lo razonable
  es `--mode menu --ocr require` en un job separado/no bloqueante, y
  `wizard-full` solo manual. El `--dry-run` sí corre ya vía harness.

## Verificación registrada (2026-12-17, TCG sin KVM, imagen 0.2.0-experimental)

Contra `marock-linux-0.2.0-experimental-installer-amd64.img`
(sha256 `6df3797a…a41`, hash del original idéntico antes/después en
todas las corridas; artefactos en `build/out/qemu-smoke/verify-*/`):

- `--mode menu`: **PASS (serial)**, 56 s. Menú detectado por texto
  serial, cuenta atrás detenida, resaltado de vuelta en Marock Normal.
- `--mode wizard`: **PASS (heuristic)**, ~107 s, captura revisada:
  prompt «Create boot password:» con 13567 MiB libres en la copia.
- `--mode wizard-full`: **PASS (marker)**, 369 s. Aprovisionamiento
  completo en la copia; checks GPT/LUKS/ESP todos en 1; captura
  «SETUP COMPLETE» revisada.
- `--mode wizard-full --then-secure`: **PASS (marker+secure-serial)**,
  376 s. Prompt cryptodisk por serial, contraseña aceptada, menú
  dentro de BOOT cifrado (Secure Mode + Power off) por serial y captura.

Hallazgos de esa verificación que el script ya incorpora: GRUB escribe
el menú en serial; a 1280×800 el menú es texto puro de 2 colores; el
prompt cryptodisk es una pantalla escasa (nonbg ≈0.0056) que no debe
satisfacer una espera de menú; y el baseline serial debe capturarse
antes de la tecla que dispara el prompt, no al empezar a esperar.
