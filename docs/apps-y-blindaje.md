# Apps Marock y blindaje — qué se añadió y cómo funciona

> Estado: 0.3.0-experimental, sin auditar externamente. Sin etiqueta
> «stable» (ni «10/10») hasta que pasen las puertas del auditor final:
> arranque Secure físico completo en la Lenovo con evidencia, pruebas
> negativas/de manipulación en hardware, MOK enrolada con cadena
> firmada, clave offline de release real, confirmación de presencia
> probada con bus real y en GNOME real, y segunda auditoría. Detalle y
> estado por grieta: `docs/product/grietas.md`.

## Qué pidió Mario y dónde quedó

Todo lo pedido va dentro de la imagen, en **ambos** artefactos (imagen
instaladora `.img` y ISO remasterizada):

- **Apps en el menú GNOME** con herramientas GUI de privacidad y cifrado
  extremo, **wallpaper ML** (letras blancas grandes sobre fondo negro)
  por defecto vía dconf, **elegir red por app** (Tor / sin red),
  **desactivar cámara y micrófono a nivel sistema**, **Duress PIN** en
  app, **Anti-Chupón** y firewall: el árbol vive en `apps/rootfs/`
  (espejo del sistema de archivos destino) y lo construyen los agentes
  de apps.
- **Blindaje (experimental, sin claim «enterprise»)**: particiones BOOT + SYSTEM
  cifradas LUKS2 con una sola clave, wizard TTY en el primer boot,
  prompt de contraseña antes del menú en Secure Mode, y endurecimiento
  de línea de comandos del kernel en las entradas Secure/Setup:
  `lockdown=integrity iommu=force init_on_free=1 slab_nomerge pti=on
  vsyscall=none debugfs=off` (además de los parámetros que Tails ya
  trae: `mds=full,nosmt`, `spec_store_bypass_disable=on`, etc.).

## Inventario de apps (carpeta Marock en GNOME)

| App | Qué hace |
|---|---|
| Marock Control Center | Dashboard: modo, Tor, cámara/mic, Anti-Chupón y puntuación orientativa (no es garantía ni prueba ausencia de fugas; si el daemon no responde, no se inventa cifra) |
| Marock Firewall y Anti-Chupón | Modos normal/secure/lockdown + contadores |
| Marock Red por App | Tor o sin red por aplicación |
| Marock Cámara y Micrófono | Kill de cámara/mic/GPS/Bluetooth + matar Wi-Fi/Ethernet |
| Marock Cifrado | Estado LUKS, contraseña de boot, recuperación |
| Espacio Persistente (Marock) | Persistencia LUKS2 (sustituye la app stock de Tails) |
| Marock Duress PIN | PIN de emergencia (apagado; borrado opcional) |
| Marock Tor — Mapa de Relays | Globo 3D, relays manual/aleatorio, rotación, anti-ISP |
| Marock Perfiles | Perfiles Normal/Blindado/Lockdown/Anti-ISP + personalizados |
| Marock Anti-Stingray | Evil-twin/rogue DHCP-DNS/ARP, pin BSSID, matar WWAN |
| Marock Killswitch | Opcional: corta red si Tor cae + log cifrado entre apagados |
| Marock Borrado Seguro | Sobrescribe archivos/espacio libre (sin garantía física en SSD) |
| Marock Contraseñas | Frases diceware offline; no guarda nada |
| Marock Metadatos | Inspecciona/limpia EXIF/GPS, autor y fechas |
| Marock Verify | SHA-256, SBOM y manifiesto antes de flashear |
| Marock Bienvenida | Bienvenida Marock (no sustituye la Welcome Screen de Tails) |
| Marock Actualizaciones | Estado de updates; sin clave real, el canal firmado falla cerrado |
| Backup cifrado (página del Control Center) | Crear/verificar/listar/restaurar (`RESTAURAR`)/podar (`PODAR`) |
| Slots de arranque (página Cifrado) | `boot_slots`: solo metadatos, no desbloquea ni modifica |

Bluetooth arranca **apagado** por defecto (rfkill + servicio enmascarado
+ blacklist de drivers; el interruptor de la app lo revive en sesión).
Hoja de prueba en hardware: `docs/prueba-apps-0.3.0.md`.

## Cómo llegan las apps a la sesión

1. Al compilar, `apps/rootfs/` se incrusta en el **initrd** de la imagen
   instaladora y de la ISO como `/marock-rootfs`, junto al hook
   `scripts/init-bottom/0060-marock-apps`.
2. Al arrancar, cuando el rootfs vivo ya está montado y antes de
   `switch_root`, el hook copia el árbol a la sesión (preservando
   permisos y enlaces simbólicos, incluidos los `*.wants` de systemd),
   compila las bases dconf (`dconf update`, para que el wallpaper ML y
   los ajustes GNOME apliquen desde el primer login) y refresca la
   caché de librerías solo si las apps traen `.so`.
3. El rootfs vivo es un overlay tmpfs sobre el squashfs de solo
   lectura: la copia es **amnésica**, existe solo en esa sesión y nunca
   escribe en el USB.
4. El hook **ya no es fail-soft en Secure**: si la capa de apps/blindaje
   no se instala completa, en **Secure Mode** el arranque **falla
   cerrado** (apagado en bucle; nada de sesión «blindada» sin firewall
   ni guards y sin aviso). En **Normal Mode** sigue siendo usable
   (fail-soft) pero deja el marcador inconfundible
   `/etc/marock/ARMOR-DEGRADED`. Falta la evidencia física en la Lenovo.

## Normal Mode con particiones cifradas (requisito de Mario)

Aunque el USB ya tenga BOOT + SYSTEM cifrados, **Normal Mode sigue
siendo usable sin los datos encriptados**:

- La entrada por defecto sigue siendo **Marock Normal** (timeout 10 s),
  con los parámetros de kernel de Tails intactos (solo se añade el
  marcador `marock.mode=normal`), para no cambiar su comportamiento ni
  su huella de red.
- El hook de apps corre igual en Normal y en Secure, pero **nunca monta,
  desbloquea ni sondea particiones LUKS**. En Normal Mode las
  particiones cifradas quedan selladas y la sesión simplemente no tiene
  acceso a esos datos; las apps Marock sí están disponibles.
- Secure Mode pide la contraseña en TTY (GRUB cryptodisk sobre BOOT
  cifrado) antes del menú; la clave aleatoria dentro de BOOT desbloquea
  SYSTEM en el initramfs, nunca por la línea de comandos del kernel.

## Límites honestos (no teatro de seguridad)

- **Secure Boot no se afirma**: hay flujo MOK guiado con evidencia,
  pero `protected` es **siempre False** hasta que exista cadena firmada
  por la MOK: enrolar no autentica `grub.cfg`/cmdline/initrd/squashfs.
  Secure Boot activado hoy autentica solo shim/GRUB/kernel de Tails;
  sin eso, la ESP/stage-0 no está autenticada (evil-maid R-01, G-01
  abierta).
- **dm-verity + manifiesto firmado sí se imponen en código** en la ruta
  Secure (árbol sin superblock, manifiesto v2 Ed25519, verificación
  completa fail-closed antes de exponer el squashfs, sin fallback a
  Normal ni a MAROCKLIVE). Límites: la clave de firma es **por
  instalación** y vive dentro del BOOT cifrado — autentica SYSTEM contra
  quien lo escribe sin desbloquear BOOT, pero quien tenga la contraseña
  de arranque puede extraerla y re-firmar, y no prueba origen oficial.
  La clave offline de release sigue siendo el gate (G-03 abierta: no
  existe clave real, todo sigue sin firmar) y el anti-rollback real
  (suelo autenticado) está pendiente. Sin evidencia física Lenovo.
- **Defaults de sensores (G-09)**: solo Bluetooth nace apagado.
  Cámara, micrófono y geolocalización (geoclue/iio-sensor-proxy)
  funcionan hasta que el usuario los apaga con su interruptor
  (blacklist en runtime, no estática). «Blindado» no significa hoy
  sensores apagados por defecto.
- **Confirmación de presencia (G-04) reabierta, no cerrada**: el código
  de un solo uso (90 s, máximo 3 intentos, atado a
  acción+parámetros+uid+pid+starttime; en el canal GUI solo vuelve por
  el socket del daemon a un peer GUI Marock verificado, que debe
  mostrarlo para teclearlo, nunca auto-responder) ya no viaja
  por el bus de sesión — enviarlo en una notificación D-Bus era
  capturable por cualquier proceso uid 1000 vía `BecomeMonitor`/
  eavesdrop, y autenticar bus/destinatario no detecta monitores. Orden
  actual: GUI Marock verificada → tty de consola; la notificación solo
  se envía tras una entrega por tty, como aviso **sin código** (con
  guarda de que no lo contenga), y si ningún canal entrega se falla
  cerrado. Pendiente para cerrar: test con bus de sesión real
  intentando `BecomeMonitor`, actualizar los tests que aún esperan el
  canal viejo y evidencia en GNOME real en la Lenovo. Límite residual:
  ptrace sobre el propio hijo GUI.
- **El Duress PIN es a nivel app** (mínimo 6 dígitos, unificado
  daemon/GUI/módulo), no un slot LUKS de coacción: no borra claves ni
  simula un sistema señuelo a nivel disco.
- **Remanencia en USB reutilizada**: el wizard sobrescribe lógicamente
  la partición completa de BOOT/SYSTEM/PERSIST antes de `luksFormat`
  (con readback y aviso del coste en minutos), pero el wear-leveling
  flash puede retener celdas viejas: no es garantía de borrado físico.
  El espacio sin asignar (~50 GiB en la Kingston) puede retener datos
  recuperables si no se borra explícitamente; nunca se promete por
  defecto. Pendiente: test QEMU con patrón sembrado y tiempo real en
  la Kingston/Lenovo.
- **Red por app = Tor o sin red** (fail-closed sobre el enforcement de
  Tor de Tails); no hay salida directa «clearnet» por app, y
  Anti-Chupón es contabilidad/alertas anti-drenaje transparente, jamás
  evasión de facturación de la operadora.
- En la **ISO**, las entradas Secure/Setup siguen siendo marcadores: el
  wizard y el desbloqueo Secure viven solo en la imagen instaladora
  (una ISO no puede cifrarse con LUKS y seguir arrancando). Las apps sí
  van en la ISO y se instalan en la sesión igual que en el `.img`.
- La línea de kernel real de Secure Mode la genera el wizard dentro de
  BOOT cifrado y ya trae el set completo (`lockdown=integrity
  iommu=force init_on_free=1 slab_nomerge pti=on vsyscall=none
  debugfs=off`); la entrada Secure de la ESP también lo exporta como
  variable GRUB `marock_hardening`.
- **Arranque Secure y recuperación del wizard, sin evidencia física
  aún**: el rechazo del UUID FAT corto de MAROCKLIVE que impedía
  Secure en el layout real (G-31) y la cobertura conductual con stubs
  de BORRAR/validación de disco (G-33) están arreglados en
  código+tests unitarios, pero faltan el QEMU interrumpido
  (provisionar a medias → BORRAR → completar), las ramas
  recovery/persistence con respuestas reales y la prueba completa en
  la Lenovo. Un stub verde no prueba timing de kernel/udev en
  hardware, y Secure no debe darse por probado hasta esa evidencia.
- Compromiso de firmware/hardware y coacción física están fuera del
  alcance del blindaje por software.
