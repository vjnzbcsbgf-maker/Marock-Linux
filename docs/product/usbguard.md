# USBGuard en Marock: política activa sin romper teclado, ratón ni WiFi USB

Estado: **configuración activa en el overlay** (`apps/rootfs/etc/usbguard/`),
copiada a `/etc/usbguard/` en init-bottom antes de que systemd arranque el
daemon. Falta la prueba física en la Lenovo (checklist al final); hasta
entonces no se reclama como verificado en hardware.

## La grieta que se cierra

Tails 7.19.1 ya trae USBGuard (verificado en la ISO firmada:
`usbguard 1.1.3+ds-3` en `/live/filesystem.packages`, config y reglas
extraídas del squashfs). Su política de serie es razonable —
`PresentDevicePolicy=allow`, `ImplicitPolicyTarget=block`,
`AuthorizedDefault=none` — pero tiene dos huecos en sesión gráfica:

1. `InsertedDevicePolicy=apply-policy` combinado con GNOME
   `usb-protection-level='lockscreen'` (default upstream) hace que, con la
   sesión **desbloqueada**, los dispositivos USB insertados se permitan
   automáticamente. Es decir: BadUSB enchufado con la sesión abierta entra
   como teclado. Es el comportamiento conocido de la integración GNOME
   (ver también CVE-2024-38394 sobre bypass de la política GNOME).
2. `IPCAllowedGroups=root plugdev` deja que la sesión de escritorio hable
   con el daemon: permitir dispositivos y cambiar parámetros desde un
   proceso del usuario. Si la sesión está comprometida, la política USB
   también.

Y el ejemplo anterior de Marock (`rules.conf.marock-example`) era peor que
el stock: permitía HID (clase `03`) y almacenamiento (`08`) por clase. Un
teclado malicioso **es** clase 03 y un USB de exfiltración **es** clase 08.
Ese ejemplo quedó sustituido por un stub `SUPERSEDED — do not
install` en el mismo archivo, con aviso de no reutilizarlo.

## Política activa

`usbguard-daemon.conf` parte de los valores upstream verificados y cambia
solo tres cosas, marcadas `MAROCK DELTA` en el archivo:

| Clave | Upstream Tails | Marock | Por qué |
|---|---|---|---|
| `InsertedDevicePolicy` | `apply-policy` | **`block`** | Insertado tras el arranque = bloqueado antes de mirar reglas; GNOME ya no auto-permite en sesión desbloqueada |
| `IPCAllowedGroups` (+ `IPCAllowedUsers`) | `root plugdev` | **`root`** (ambas) | La sesión de escritorio no puede permitir dispositivos ni voltear la política; aprobaciones solo vía root/agentd de Marock |
| `HidePII` | `false` | **`true`** | Los números de serie USB no quedan en el log de auditoría |

Sin cambios, a propósito: `PresentDevicePolicy=allow` (lo presente al
arrancar el daemon funciona: USB de arranque, webcam/Bluetooth internos,
teclado/ratón/WiFi USB enchufados antes de encender),
`ImplicitPolicyTarget=block`, `AuthorizedDefault=none` (fail-closed si el
daemon muere), `DeviceRulesWithPort=false` (mover el teclado de puerto no
rompe nada ni se persigue el puerto como huella).

`rules.conf` es la segunda capa (decide si un admin vuelve a
`apply-policy`, y es la declaración auditable de qué se auto-permite):
**solo hubs puros** (`allow with-interface equals { 09:00:* }`; un
compuesto hub+HID/almacenamiento/red no coincide y queda bloqueado).
Sin allows por clase, sin `reject` (bloqueado sigue visible y aprobable;
rechazado exigiría re-enchufar) y sin catch-all explícito (el bloqueo
implícito ya cubre, y un `block` temprano taparía aprobaciones
permanentes añadidas después con `allow-device -p`).

## Qué sigue funcionando y qué pide un toque

- **Sin tocar nada:** arrancar desde el USB, teclado/ratón/WiFi USB/dock
  enchufados **antes** de encender, dispositivos internos. Normal Mode
  igual que Secure Mode en esto (el overlay se aplica en ambos).
- **Un toque (aprobación de sesión):** cualquier cosa enchufada en
  caliente — otro teclado, un pendrive, un dongle WiFi, el USB de
  persistencia/clonado — nace bloqueada. Se aprueba ese dispositivo
  exacto, solo para la sesión, sin guardar su serie:

  ```sh
  sudo usbguard list-devices        # id, VID:PID, nombre, interfaces
  sudo usbguard allow-device <id>   # sesión; muere al apagar
  ```

  **Condición que el manual no puede omitir:** `sudo` solo existe si el
  usuario fijó contraseña de administración en el Greeter de Tails; sin
  ella no hay shell root en sesión y, hoy, tampoco botón GUI de
  aprobación general (solo la cámara tiene vía agentd). Es decir, el
  default seguro puede dejar un pendrive/dongle en caliente inutilizable
  hasta reiniciar con él enchufado o fijar contraseña de administración
  en el siguiente arranque. Eso es fail-closed, pero es un coste UX
  real: no venderlo como «aprobación en un clic» hasta que exista la
  vía GUI/agentd con confirmación de presencia cerrada (G-04).
  `HidePII=true` oculta series en el log de auditoría, **no** en la
  salida de `list-devices`: no pegar esa salida cruda en un ticket de
  soporte (serie + VID:PID + nombre = huella del hardware); redactar
  `serial "..."` antes de compartirla.

  El interruptor de cámara de Marock ya hace esto vía agentd (root,
  `privacy.py` llama `usbguard allow/block-device`). Matiz honesto:
  encender la cámara es acción de desprotección y su confirmación de
  presencia sigue **reabierta** (grietas G-04, auditoría 300: el
  código ya no viaja por el bus de sesión, pero faltan test con bus
  real y evidencia GNOME/Lenovo); no dar esa vía por cerrada.
  Pendiente de GUI: botón «permitir este USB» en Control Center sobre la
  misma vía; mientras tanto, shell de administración.
- **Dongles WiFi/módem con mode-switch:** pueden enumerar dos veces
  (primero almacenamiento `08`, luego red `ff`/`e0`/`02`/`0a`). En
  caliente hay que aprobar cada etapa; enchufado antes de encender, no.
  Una vez aprobado, su tráfico sigue sujeto al firewall Tor-only: USB
  no es una vía para saltarse la salida.
- **Suspender/reanudar:** un dispositivo interno que re-enumere al volver
  puede reaparecer como «insertado» y quedar bloqueado (webcam: bien;
  Bluetooth: ya está apagado por defecto). Teclado/touchpad internos de
  la L340 no son USB (PS/2 e I2C), pero hay que confirmarlo en la unidad
  física.

## Límites honestos

- **Presente al arrancar = confiado.** USBGuard arranca tras la
  enumeración del kernel; no deshace la exposición pre-daemon ni la fase
  firmware/GRUB (prompt de contraseña incluido). Regla operativa:
  encender sin nada desconocido enchufado. No se reclama «a prueba de
  BadUSB», se reclama «insertado tras el arranque, bloqueado por defecto
  y aprobable por dispositivo».
- VID:PID y serie son falsificables; por eso la aprobación es de sesión
  y la plantilla permanente de `rules.conf` fija también las interfaces
  exactas (`equals`). Una aprobación permanente con serie es una huella
  del hardware del usuario: solo si la pide, y en persistencia cifrada,
  nunca en la imagen.
- El hub puro permitido es superficie de parseo de descriptores del
  kernel; se acepta porque sin él un dock en caliente no enumera nada, y
  cada dispositivo tras el hub se juzga por separado.
- Si el daemon muere, `AuthorizedDefault=none` mantiene bloqueado lo
  nuevo y lo ya autorizado sigue trabajando (no brickea la sesión).
  Comprobarlo en hardware, no asumirlo.

## Claim permitido, valor premium y checklist legal

| Afirmación | Estado |
|---|---|
| «Insertado tras el arranque, bloqueado por defecto; IPC solo root; sin allows por clase» | ✅ En código/config del overlay, simulado (ver Tests); pendiente evidencia Lenovo |
| «A prueba de BadUSB» / «protege también lo enchufado antes de encender» | ❌ Falso por diseño (`PresentDevicePolicy=allow`, G-13) |
| «Aprobación en un clic desde la GUI» | ❌ No existe aún para dispositivos generales; y la vía cámara depende de G-04 |
| «Verificado en hardware / stable / auditado externamente» | ❌ Sin checklist físico completo ni auditoría externa |

El valor cobrable aquí no es USBGuard (software libre upstream, GPL:
vender Marock no exige ni permite cerrar ese código) sino la
integración probada: política más estricta que el default GNOME/Tails
sin romper arranque/teclado/WiFi, USB provisionada y probada en el
hardware objetivo, soporte que sepa diagnosticar un bloqueo sin pedir
series de dispositivos, y actualizaciones firmadas cuando exista clave
de release (G-03, hoy no). Sin cifras de valor no probadas: el precio
se justifica por hardware + tiempo de provisioning/prueba + soporte +
auditoría cuando se contrate, no por la política en sí.

Checklist legal/comercial antes de cobrar por esta capa: oferta de
fuentes GPL correspondiente a la imagen vendida, licencias de firmware
no-libre revisadas por blob (G-29), ninguna sugerencia de afiliación
con Tails/USBGuard, y la limitación «presente al arrancar = confiado»
visible **antes** de la compra, no solo en este documento.

## Tests

Simulación de política ejecutada sobre los archivos reales del overlay
(parser de config + matcher `equals` de interfaces, primera regla que
coincide, implícito `block`): 10 casos × presente/insertado — USB de
arranque, teclado, ratón, WiFi USB `ff:ff:ff`, WiFi RNDIS
`e0:01:03+0a:00:00`, webcam interna, Bluetooth interno, compuesto
almacenamiento+HID, hub puro, llave FIDO — todos `allow` presente /
`block` insertado; capa de reglas: hub puro `allow`, hub+HID y cada
clase suelta `block`; invariantes: sin allow por clase
`03/08/0e/e0/02/0a/ff`, sin catch-all, sin `reject`, IPC solo root sin
`plugdev`, `HidePII=true`, `AuthorizedDefault=none`. Resultado: OK.
El binario `usbguard` no está en la VM de trabajo, así que la sintaxis
no se validó con el parser real: primera corrida en CI/Lenovo debe
incluir `usbguard list-rules` y `systemctl status usbguard` sin errores.
La simulación de arriba fue manual (2026-12-17) y no quedó como test
automatizado en `tests/`; convertirla en test de regresión sigue
pendiente antes de reclamar la política como cubierta por la suite.
Ojo al interpretar `tests/hardware/check-hardware-security.sh` en la
Lenovo: ejecuta `usbguard list-devices` como el usuario que lo lance,
así que con IPC root-only reportará «daemon not reachable» aunque el
daemon esté sano si no se corre como root; ese WARN/FAIL es del
arnés, no evidencia contra la política. Corregir el script (fuera de
este slice) o correrlo con `sudo` y anotarlo en la evidencia.

## Checklist físico Lenovo (antes de reclamarlo)

- [ ] Arranque Normal y Secure desde Kingston: escritorio, WiFi, audio.
- [ ] Teclado/ratón USB enchufados antes de encender: funcionan.
- [ ] Teclado USB enchufado en caliente: bloqueado, sin tecleos en la
      sesión; `allow-device` lo habilita; al reiniciar vuelve a nacer
      bloqueado en caliente.
- [ ] Pendrive y dongle WiFi en caliente: bloqueados hasta aprobar;
      tras aprobar, WiFi conecta y el tráfico sigue saliendo por Tor.
- [ ] Cámara: interruptor Marock OFF/ON sigue funcionando (agentd root).
- [ ] `kill` al daemon: dispositivo nuevo sigue bloqueado.
- [ ] Suspender/reanudar: teclado/touchpad internos vivos; anotar qué
      re-enumera bloqueado.
- [ ] Sesión desbloqueada + dispositivo nuevo: **no** se auto-permite
      (la grieta GNOME cerrada); bloqueada también con pantalla bloqueada.

## Notas para el integrador

- El overlay no puede borrar archivos upstream: queda
  `/etc/usbguard/IPCAccessControl.d/:plugdev` de Tails. Con
  `IPCAllowedGroups=root` el grupo plugdev ya no puede conectar, pero
  verificar en la Lenovo que `usbguard list-devices` como `amnesia`
  falla y como root funciona.
- Opcional, fuera de mi alcance de archivos: dconf
  `org.gnome.desktop.privacy usb-protection-level='always'` como
  cinturón extra; con IPC root-only ya no es load-bearing.
- Futuro GUI: listar bloqueados + aprobar sesión vía agentd, mostrando
  nombre/VID:PID/interfaces en lenguaje claro, sin opción permanente
  por defecto.
