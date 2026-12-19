# Apps de Marock Linux (menú GNOME)

> Estado: 0.3.0-experimental, sin auditar externamente. Nada de lo
> descrito aquí es «stable» ni está probado en hardware real hasta que
> pasen las puertas del auditor final (arranque Secure físico en la
> Lenovo con evidencia, MOK con cadena firmada, clave offline de
> release, confirmación de presencia con bus real y en GNOME real).
> Registro por grieta: `docs/product/grietas.md`.

Todas las tools de Marock viven en el menú de aplicaciones de GNOME, en la
carpeta **Marock**. Son una sola GUI, `marock-control` (Python3 + Gtk3, sin
dependencias externas), abierta en distintas páginas según la entrada.
Toda operación privilegiada la hace el daemon `marock-agentd` por el socket
`/run/marock/agent.sock`; la GUI nunca toca directamente las particiones
cifradas. **En Normal Mode el sistema funciona sin tocar BOOT, SYSTEM ni la
persistencia cifrados**; solo se desbloquean si tú lo pides.

Wallpaper por defecto: **ML** en letras blancas enormes sobre fondo negro,
con línea y punto de acento cian y «MAROCK LINUX» con letras espaciadas
debajo (`usr/share/backgrounds/marock-ml.png`, 3840×2160, generado en el
build por `apps/tools/make-wallpaper.py`, renderer pure-python
sin PIL ni fuentes del host, determinista entre máquinas), aplicado vía dconf junto con tema oscuro, acento
`teal` de GNOME (el más cercano al cian Marock; en GNOME antiguo la clave
se ignora), bloqueo automático de pantalla y automount/autorun
desactivados.

## Branding compartido

Todas las GUI de Marock usan la misma paleta sobre negro: fondo `#000`,
superficies `#111`, bordes `#333`, acento cian `#00e5ff`, ok `#3ddc84`,
aviso `#ffb300`, peligro `#ff5252` y texto secundario `#9e9e9e`. Ventanas
con HeaderBar «ML · Marock …», contenido centrado, llamadas al daemon
asíncronas (hilo + `GLib.idle_add`, spinner y botones deshabilitados
mientras trabaja) y atajos con mnemónicos (Alt+letra subrayada). Las
entradas de la carpeta **Marock** comparten `Categories=System;Security;`
(+`Network;` en las de red), iconos stock Adwaita y `StartupWMClass`.

## Qué hace cada app

- **Marock Control Center** (`--page dashboard`): modo de arranque
  (Normal/Secure), estado de Tor, cámara/micrófono, totales Anti-Chupón y
  la **puntuación del panel (dashboard score)**: un resumen orientativo
  del estado de protección según lo que reporta el daemon. Es una ayuda
  visual, no una garantía: una puntuación alta no prueba que no haya
  fugas, y si el daemon no responde no se inventa ninguna cifra.
  La pantalla de bienvenida (Welcome Screen de Tails) sigue siendo donde
  se configuran idioma, persistencia de Tails y bridges de Tor antes de
  entrar; las apps Marock no la sustituyen ni inventan bridges.
- **Marock Firewall y Anti-Chupón** (`--page firewall`): selector de modo
  Normal / Secure (denegar por defecto, solo Tor sale) / Lockdown, y tabla
  de contadores por app (enviado, recibido, bloqueado).
- **Marock Red por App** (`--page appnet`): cada app en **Tor** o **Sin
  red**. Ninguna app sale directo a Internet: eso rompería el anonimato.
- **Marock Cámara y Micrófono** (`--page privacy`): interruptores a nivel
  sistema; el agente deshabilita el dispositivo para todas las apps.
- **Marock Cifrado** (`--page encryption`): estado LUKS de las particiones,
  cambiar la contraseña de arranque, añadir passphrase de recuperación y
  ver los slots de arranque (`boot_slots`, solo metadatos: no desbloquea
  ni modifica nada).
- **Marock Persistencia Cifrada / Espacio Persistente (Marock)**
  (`--page persistence`): crear, desbloquear, bloquear, cambiar passphrase
  y borrar criptográficamente la persistencia LUKS2 de Marock (con su
  propia passphrase, separada de la de arranque). Esta entrada **sustituye
  a la app stock de Tails** (`org.boum.tails.PersistentStorage.desktop`):
  los presets de bind-mount de Tails quedan reemplazados por la
  persistencia LUKS2 de Marock, y en Normal Mode **no** se desbloquea
  automáticamente.
- **Marock Duress PIN** (`--page duress`): PIN de emergencia de **6 a 12
  dígitos** (mínimo 6 unificado en daemon, GUI y módulo); opcionalmente
  borra la persistencia al dispararse. Es a nivel app, no un slot LUKS
  de coacción ni un sistema señuelo a nivel disco.
- **Marock Backup cifrado** (página `--page backup` del Control Center,
  sin entrada propia en el menú): crear, verificar, listar, restaurar
  (`RESTAURAR`) y podar (`PODAR`) copias `marock-backup-….tar.gpg`;
  restaurar y podar exigen además confirmación de presencia (abajo).
- **Marock Actualizaciones** (`--page updates`): estado de actualización;
  sin clave de firma de release real todavía, el canal firmado falla
  cerrado y no se afirma que haya updates autenticados operativos.
- **Marock Bienvenida** (`marock-welcome`): bienvenida propia de Marock;
  no sustituye la Welcome Screen de Tails (idioma, persistencia de Tails
  y bridges se configuran allí antes de entrar).
- **Marock Tor — Mapa de Relays** (`marock-tor`): globo 3D de relays,
  selección manual/aleatoria, rotación, ubicación en vivo, anti-ISP.
- **Marock Perfiles** (`marock-profiles`): multiperfil GUI
  (Normal/Blindado/Lockdown/Anti-ISP/Ubicación cambiante +
  personalizados guardados en persistencia si está desbloqueada).
- **Marock Anti-Stingray** (`marock-stingray`): detección de redes
  falsas Wi-Fi (evil twin, rogue DHCP/DNS, ARP spoof), pin de BSSID,
  guardia con auto-desconexión y kill de celular/WWAN. Sin SDR no
  detecta un IMSI catcher celular directamente; mata su superficie.
- **Marock Killswitch** (`marock-killswitch`): opcional y apagado por
  defecto; si está armado y Tor cae, corta toda la red. Indicador de
  estado por color (desarmado gris, armado ámbar, activado rojo) y PANIC
  con respuesta inmediata («Cortando red…» antes de que el daemon
  confirme). Log cifrado entre apagados (ver sección abajo).
- **Marock Borrado Seguro** (`marock-wipe --gui`): sobrescribe
  archivos y espacio libre, con advertencias honestas para SSD
  (wear-leveling: sobrescribir no garantiza borrado físico).
- **Marock Contraseñas** (`marock-passwords`): frases diceware
  offline con entropía honesta; no guarda nada.
- **Marock Metadatos** (`marock-metadata`): inspecciona y limpia
  metadatos (EXIF/GPS, autor, fechas) antes de compartir archivos.
- **Marock Verify** (`marock-verify`): verifica SHA-256, SBOM y
  manifiesto de una imagen Marock antes de flashearla.
- **Bluetooth apagado al arrancar** por defecto; se revive desde la
  página de privacidad solo para la sesión.

## Límites honestos

- La GUI solo refleja y pide; la seguridad real la impone `marock-agentd`
  (otro componente). Si el daemon no corre, las páginas muestran el error
  y no simulan éxito.
- El borrado criptográfico y el Duress PIN con borrado son **irreversibles**:
  destruyen las claves LUKS; ni con la passphrase se recuperan los datos.
- Desactivar cámara/micrófono es a nivel de sistema operativo, no un
  interruptor físico: firmware comprometido queda fuera de alcance.
- **Defaults al arrancar: solo Bluetooth nace apagado.** Cámara,
  micrófono y geolocalización (geoclue/iio-sensor-proxy) funcionan
  hasta que los apagas con su interruptor (blacklist en runtime, no
  estática; G-09 en `docs/product/grietas.md`). No des por hecho que
  «blindado» significa sensores apagados por defecto: apágalos tú
  antes de la sesión sensible.
- Red por app es Tor o nada, nunca salida directa.
- La carpeta GNOME y los defaults dconf requieren que el rootfs de apps se
  copie al sistema vivo al arrancar (init-bottom, ambos modos) y que dconf
  compile la base `local` (`dconf update`). Si esa capa no se instala
  completa: en **Secure Mode el arranque falla cerrado** (apagado en
  bucle, sin sesión «blindada» a medias) y en **Normal Mode** arranca con
  el marcador inconfundible `/etc/marock/ARMOR-DEGRADED`.
- Sobrescribir no es borrado físico garantizado: en flash con
  wear-leveling pueden quedar celdas viejas inalcanzables. Igual aplica
  al provisionamiento del wizard (sobrescritura lógica completa de
  BOOT/SYSTEM/PERSIST antes de `luksFormat`, con coste en minutos en USB
  lenta) y al espacio sin asignar de la USB, que puede retener datos
  recuperables de una vida anterior si no se borra explícitamente.

## Confirmación de presencia (acciones que desprotegen)

Acciones como apagar el firewall (`firewall_set normal`), encender
cámara/micrófono/GPS/Bluetooth, fijar relays de salida Tor, restaurar o
podar backups o borrar la persistencia exigen un código de un solo uso
(90 s, máximo 3 intentos, atado a acción+parámetros+uid+pid+starttime
del solicitante) que la persona teclea en la app. Sin código tecleado,
la acción no se ejecuta. En el canal GUI el código solo vuelve por el
socket del daemon a un peer GUI Marock verificado, que debe mostrarlo
para que lo teclees: nunca debe auto-responder con él.

**El código nunca viaja por el bus de sesión.** Una auditoría demostró
que enviarlo en el cuerpo de una notificación D-Bus era capturable por
cualquier proceso del mismo uid vía `BecomeMonitor`/eavesdrop
(`dbus-monitor --session` no necesita privilegios y no hay policy en el
rootfs que lo restrinja): autenticar bus y destinatario no detecta
monitores. El orden actual de entrega es: **GUI Marock verificada**
primero (su diálogo muestra el código) y **tty de consola** después; la
notificación solo se envía tras una entrega por tty, como aviso **sin
código** (con guarda de que el aviso no lo contenga). Si ningún
canal entrega, se falla cerrado: nunca se vuelve a la notificación con
código.

Estado honesto: esta grieta (G-04 en `docs/product/grietas.md`) está
**reabierta, no cerrada**. Faltan el test con bus de sesión real que
intente `BecomeMonitor` como uid 1000 y pruebe que el código no es
capturable, actualizar los tests que aún codifican el canal viejo y
evidencia en sesión GNOME real en la Lenovo (la tty puede no verse desde
la sesión gráfica). Límite residual: quien lance la GUI real obtiene una
ventana, no auto-confirmación, pero ptrace sobre su propio hijo GUI
sigue siendo un límite documentado. No afirmes que la confirmación está
probada en hardware.

## Tor: relay manual/aleatorio, ubicación en vivo y protección ante ISP

La app **Marock Tor — Mapa de Relays** (`marock-tor`) añade:

- **Relay manual**: selecciona cualquier relay disponible de la tabla y
  úsalo como salida o entrada (`ExitNodes`/`EntryNodes=$fingerprint` +
  `StrictNodes`). Es la opción **más identificable** de todas; la app lo
  advierte antes de aplicar y **«Volver a automático»** restaura la
  selección segura de Tor en un clic.
- **Relay aleatorio**: salida, entrada o ambos, elegido con
  `secrets.choice` entre los relays elegibles de mayor ancho de banda
  del consenso (Exit para salida, Guard para entrada). Forzar aleatorios
  tampoco es como Tor elige; opt-in, nunca por defecto.
- **Ubicación Tor en tiempo real**: banner que se actualiza cada 5 s con
  el país del relay de salida actual (geoip, aproximado), resaltado en
  el globo 3D, con registro de cambios de país. No es tu ubicación
  real: es dónde parece estar tu tráfico.
- **Protección ante ISP**: panel con estado de bridges
  (obfs4/Snowflake/meek) y protecciones anti-fugas (firewall solo-Tor,
  DNS solo vía Tor, IPv6/LAN denegados en Secure/Lockdown). Sin bridges
  tu ISP ve que usas Tor; con bridges el tráfico se disfraza, sin
  garantía absoluta. Los bridges solo se activan si ya están
  configurados en torrc desde la Welcome Screen; Marock no inventa
  direcciones ni acepta líneas pegadas de sitios aleatorios (un bridge
  malicioso ve tu IP y que usas Tor: consíguelos solo por la Welcome
  Screen / canales oficiales de Tor y no compartas tus líneas obfs4).
  Cuál elegir: **obfs4** (el más resistente a bloqueo, requiere líneas
  privadas), **Snowflake** (fácil, más lento, proxies voluntarios),
  **meek** (último recurso, el más lento). El panel solo dice
  «ACTIVOS» si Tor confirma bridges en su configuración con su plugin
  de transporte; aplicar verifica el resultado leyéndolo de vuelta y
  si algo falla restaura el estado anterior en vez de dejar una mezcla
  a medias. Las direcciones de bridges nunca se muestran en la app.
  El cambio es **solo de esta sesión**: al reiniciar manda la Welcome
  Screen, y hay que esperar a que el bootstrap llegue al 100% para dar
  la conexión por bridges por confirmada. VPN-sobre-Tor no se ofrece:
  suele dañar el anonimato.

## Anti-rastreo: GPS, Bluetooth y más

La página de privacidad suma interruptores a nivel sistema de
**GPS/Ubicación** (enmascara `geoclue` + `iio-sensor-proxy`, ubicación
GNOME apagada por dconf) y **Bluetooth** (`rfkill block` + servicio
enmascarado: sin radio ni escaneo de beacons), además de un resumen
anti-rastreo: aleatorización MAC Wi-Fi, hostname y zona horaria. La
Lenovo no tiene chip GPS real; se apaga la geolocalización del sistema
(Wi-Fi/IP). Hostname genérico y UTC (defaults de Tails) se mantienen:
personalizarlos crearía huella.

## Killswitch: log cifrado entre apagados

La app **Marock Killswitch** puede guardar un **log cifrado** con
contraseña propia (mín. 12 caracteres): ChaCha20 + HMAC-SHA256
(encrypt-then-MAC), clave derivada con PBKDF2-HMAC-SHA256 de
600 000 iteraciones. Registra eventos (armado, disparo, pánico,
restaurado), tiempo total armado, número de disparos y si el
apagado fue limpio. Cada cambio de estado escribe el log con marca
«pendiente»; al apagar, el unit `marock-killswitch-log.service`
escribe la entrada final `clean=true`. Si hay corte de luz o crash,
la marca queda pendiente.

Al siguiente arranque, al desbloquear el log la app muestra cuánto
tiempo pasó desde el apagado y el historial; **si el killswitch
quedó armado y el apagado no fue limpio, se auto-activa** (corte de
red) hasta que restaures manualmente. La clave derivada vive en
memoria del daemon y en `/run/marock` (tmpfs, 0600) para que el
unit de apagado pueda escribir; nunca en disco en claro.

Límites honestos: sin persistencia desbloqueada el log vive solo en
la sesión y no sobrevive al apagado (la app avisa). El tiempo
transcurrido es aproximado: antes de Tor/NTP el reloj del sistema
puede estar mal. Olvidar la contraseña del log = log ilegible; no
hay recuperación.

## Botón de matar Wi-Fi + Ethernet

En la página de privacidad del Control Center, un solo botón
**«Matar Wi-Fi + Ethernet»** corta ambas redes a nivel sistema
(`rfkill block wlan` + NetworkManager off + interfaces cableadas
`ip link down`) hasta pulsarlo otra vez para restaurar. Es
independiente del killswitch de Tor (que además corta nftables,
WWAN y Bluetooth) y su estado vive en `/run`: al reiniciar, la red
vuelve disponible salvo que el killswitch se dispare.

---

Marock Linux está basado en Tails (uso nominativo). No está afiliado ni
respaldado por Tails ni por el Tor Project. «Tails» es una marca de
The Tor Project, Inc. Identidad de marca: `docs/product/brand.md`.
