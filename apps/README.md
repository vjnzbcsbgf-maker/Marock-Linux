# Apps de Marock Linux (menú GNOME)

Todas las tools de Marock viven en el menú de aplicaciones de GNOME, en la
carpeta **Marock**. Son una sola GUI, `marock-control` (Python3 + Gtk3, sin
dependencias externas), abierta en distintas páginas según la entrada.
Toda operación privilegiada la hace el daemon `marock-agentd` por el socket
`/run/marock/agent.sock`; la GUI nunca toca directamente las particiones
cifradas. **En Normal Mode el sistema funciona sin tocar BOOT, SYSTEM ni la
persistencia cifrados**; solo se desbloquean si tú lo pides.

Wallpaper por defecto: **ML** en letras blancas grandes sobre fondo negro
(`usr/share/backgrounds/marock-ml.png`, 3840×2160, generado por
`apps/tools/make-wallpaper.py`), aplicado vía dconf junto con tema oscuro,
bloqueo automático de pantalla y automount/autorun desactivados.

## Qué hace cada app

- **Marock Control Center** (`--page dashboard`): modo de arranque
  (Normal/Secure), estado de Tor, cámara/micrófono y totales Anti-Chupón.
- **Marock Firewall y Anti-Chupón** (`--page firewall`): selector de modo
  Normal / Secure (denegar por defecto, solo Tor sale) / Lockdown, y tabla
  de contadores por app (enviado, recibido, bloqueado).
- **Marock Red por App** (`--page appnet`): cada app en **Tor** o **Sin
  red**. Ninguna app sale directo a Internet: eso rompería el anonimato.
- **Marock Cámara y Micrófono** (`--page privacy`): interruptores a nivel
  sistema; el agente deshabilita el dispositivo para todas las apps.
- **Marock Cifrado** (`--page encryption`): estado LUKS de las particiones,
  cambiar la contraseña de arranque y añadir passphrase de recuperación.
- **Marock Persistencia Cifrada / Espacio Persistente (Marock)**
  (`--page persistence`): crear, desbloquear, bloquear, cambiar passphrase
  y borrar criptográficamente la persistencia LUKS2 de Marock (con su
  propia passphrase, separada de la de arranque). Esta entrada **sustituye
  a la app stock de Tails** (`org.boum.tails.PersistentStorage.desktop`):
  los presets de bind-mount de Tails quedan reemplazados por la
  persistencia LUKS2 de Marock, y en Normal Mode **no** se desbloquea
  automáticamente.
- **Marock Duress PIN** (`--page duress`): PIN de emergencia; opcionalmente
  borra la persistencia al dispararse.

## Límites honestos

- La GUI solo refleja y pide; la seguridad real la impone `marock-agentd`
  (otro componente). Si el daemon no corre, las páginas muestran el error
  y no simulan éxito.
- El borrado criptográfico y el Duress PIN con borrado son **irreversibles**:
  destruyen las claves LUKS; ni con la passphrase se recuperan los datos.
- Desactivar cámara/micrófono es a nivel de sistema operativo, no un
  interruptor físico: firmware comprometido queda fuera de alcance.
- Red por app es Tor o nada, nunca salida directa.
- La carpeta GNOME y los defaults dconf requieren que el rootfs de apps se
  copie al sistema vivo al arrancar (init-bottom, ambos modos) y que dconf
  compile la base `local` (`dconf update`).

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
  direcciones. VPN-sobre-Tor no se ofrece: suele dañar el anonimato.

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
