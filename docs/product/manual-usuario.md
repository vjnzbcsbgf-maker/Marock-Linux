# Manual de usuario — Marock Linux

> **Estado: experimental.** Marock Linux está derivado de Tails 7.19.1 y
> todavía no es un producto auditado ni «stable». Este manual describe lo
> que el sistema hace hoy, con sus límites honestos. Léelo completo antes
> de confiar datos importantes a Marock.

---

## 1. Qué es Marock Linux

Marock Linux es un sistema operativo *live* (arranca desde USB, sin
instalarse en el disco de la computadora) derivado de Tails, pensado para
enfocado en privacidad:

- **Amnésico por defecto**: al apagar, la sesión desaparece. Nada se
  guarda salvo que tú crees y desbloquees la persistencia cifrada.
- **Todo el tráfico por Tor**: ninguna aplicación sale directo a
  Internet.
- **Arranque cifrado opcional (Secure Mode)**: las particiones BOOT y
  SYSTEM viven cifradas con LUKS2 y se desbloquean con una sola
  contraseña que escribes antes de que cargue el sistema.
- **Apps propias en el menú GNOME** (carpeta **Marock**): firewall y
  Anti-Chupón, red por app, cámara/micrófono/GPS/Bluetooth, cifrado,
  persistencia, mapa 3D de relays Tor, perfiles, anti-stingray,
  killswitch y PIN de emergencia (Duress).
- **Wallpaper por defecto**: «ML» en letras blancas grandes sobre fondo
  negro, tema oscuro, bloqueo automático de pantalla y automount/
  autorun desactivados.

Marock **no** es un Tails «con otro nombre», pero tampoco esconde su
origen: la base es Tails verificado por SHA-256 y firma OpenPGP, y el
modo Normal se comporta como Tails. Lo que Marock añade es la capa de
arranque cifrado y las herramientas de control descritas aquí.

### Lo que Marock no hace

- No protege contra firmware o hardware comprometido, keyloggers
  físicos ni alguien mirando tu contraseña.
- No tiene contraseña maestra ni de recuperación por defecto. Si
  olvidas tu contraseña y no creaste slot de recuperación, los datos
  cifrados se pierden. Por diseño.
- No afirma Secure Boot hasta que enrolas la llave MOK de Marock
  (ver §11).
- Anti-Chupón es contabilidad y denegación transparente sobre la
  imposición de Tor de Tails: nunca salta Tor ni evade cobros o
  controles de telecomunicaciones.

---

## 2. Modos de arranque

Al encender desde la USB verás el menú GRUB (10 segundos; si no tocas
nada arranca la entrada por defecto):

| Entrada | Qué hace |
|---|---|
| **Marock Linux (Normal Mode)** *(por defecto)* | Arranca como Tails. **No toca** las particiones cifradas BOOT, SYSTEM ni la persistencia: quedan selladas. Ideal para uso diario sin desbloquear nada. |
| **Marock Linux (Secure Mode)** | GRUB pide tu contraseña única en una pantalla de texto (TTY) **antes del menú y del sistema**. Desbloquea la partición BOOT cifrada y, desde ahí, SYSTEM. Contraseña incorrecta = no arranca, sin shell de rescate. |
| **Marock First-Boot Setup (TTY wizard)** | Solo la primera vez: crea tu contraseña y provisiona las particiones cifradas (ver §3). |

En ambos modos (Normal y Secure) las apps Marock están en el menú
GNOME. La diferencia es que en Normal los datos cifrados permanecen
cerrados hasta que tú pidas abrirlos desde las apps.

---

## 3. Instalación

### Qué necesitas

- Computadora x86_64 con UEFI (objetivo probado: Lenovo IdeaPad
  L340-15API, Ryzen 7 3700U / Vega 10; otras x86_64 compatibles pueden
  funcionar, sin probar).
- USB de **16 GB o más** para la imagen instaladora (el wizard usa el
  espacio libre para las particiones cifradas). **Todo lo que haya en
  la USB se borra.**
- Una computadora de confianza para verificar la descarga.

### 3.1 Descarga y verifica

Descarga la imagen instaladora
(`marock-linux-<versión>-experimental-installer-amd64.img`) o la ISO
desde la ubicación oficial indicada en las notas de la versión, junto
con `SHA256SUMS`. **Verifica el SHA-256 antes de grabar**; si no
coincide, no la uses.

En PowerShell:

```powershell
Get-FileHash .\marock-linux-0.3.0-experimental-installer-amd64.img
```

En Linux/macOS: `sha256sum <archivo>` y compara contra `SHA256SUMS`.

> La ISO no está cifrada (una imagen ISO9660 no puede estar cifrada con
> LUKS y arrancar): su protección es el checksum y los metadatos de
> versión. El cifrado vive en la USB instalada que crea el wizard.

### 3.2 Flashea la USB

- **Rufus**: selecciona el `.img` y escribe en **modo DD** (con `.img`
  sí aparece la elección).
- **balenaEtcher**: selecciona el `.img` y la USB, directo.

### 3.3 Primer arranque: crea tu contraseña

1. Enciende la computadora y abre el menú de arranque (**F12** en la
   Lenovo), elige la USB. Deja la BIOS en UEFI, sin Legacy.
2. En el menú GRUB baja a **«Marock First-Boot Setup (TTY wizard)»** y
   pulsa Enter.
3. Antes de que cargue el sistema aparece el asistente en TTY:
   - Crea tu **contraseña única de arranque**: mínimo 14 caracteres;
     mejor una frase de 20+ con 3 o más palabras. Se escribe dos
     veces, sin eco en pantalla.
   - **Recovery slot opcional** (recomendado): una passphrase de
     recuperación que debes guardar **fuera** de la USB.
   - **Persistencia cifrada opcional**, con su propia contraseña,
     apagada por defecto.
   - Escribe `CREATE` para confirmar.
4. El wizard provisiona BOOT + SYSTEM cifrados (LUKS2) en el espacio
   libre y copia el sistema (~1.8 GB, unos minutos). **No desconectes
   la USB ni apagues.**
5. Al terminar verás «SETUP COMPLETE»; Enter y el equipo se apaga.

Si el wizard falla, deja un archivo `marock-wizard.log` en la
partición MAROCKESP. **No reintentes el wizard si ya provisionó** sin
revisar antes ese log.

### 3.4 Arranques siguientes

- **Normal**: no toques nada; en 10 s arranca como Tails.
- **Secure**: elige «Marock Linux (Secure Mode)», escribe tu
  contraseña en el prompt TTY y llegarás a la pantalla de bienvenida
  (Greeter).

---

## 4. Primeros pasos en la sesión

1. En la pantalla de bienvenida elige idioma/teclado y pulsa iniciar.
   La contraseña de administración es opcional; Marock no la necesita
   para sus apps (el daemon `marock-agentd` hace las operaciones
   privilegiadas con lista blanca estricta).
2. Conéctate a Wi-Fi como en Tails. Todo saldrá por Tor.
3. Abre **Actividades → carpeta Marock** para ver las apps.
4. **Bluetooth arranca apagado** por defecto; se revive solo para la
   sesión desde la página de privacidad.

> Si el daemon de Marock no está corriendo, las apps muestran el error
> y **no simulan éxito**. Esa es la conducta correcta.

---

## 5. Las apps Marock

Todas viven en la carpeta **Marock** del menú GNOME. Varias son páginas
de una sola GUI (`marock-control`); Tor, Perfiles, Anti-Stingray y
Killswitch son apps propias.

### 5.1 Marock Control Center

Tablero: modo de arranque (Normal/Secure), estado de Tor,
cámara/micrófono y totales Anti-Chupón. Es el punto de partida para
ver «cómo estoy» de un vistazo.

### 5.2 Marock Firewall y Anti-Chupón

Selector de modo de firewall y tabla de contadores por app (enviado,
recibido, bloqueado):

- **Normal**: compatible con Tails; contadores Anti-Chupón activos.
- **Secure**: diseñado para denegar por defecto (solo Tor sale; DNS, IPv6
  y LAN denegados y contados); aún sin prueba de fugas en hardware físico.
- **Lockdown**: Secure + ICMP denegado.

Anti-Chupón cuenta y alerta; **nunca** acepta ni redirige tráfico por
fuera de Tor. En Secure/Lockdown los portales cautivos (Wi-Fi de
hotel/aeropuerto) no funcionarán: cambia a Normal para iniciar sesión
en el portal y vuelve a Secure después.

### 5.3 Marock Red por App

Cada app en **Tor** o **Sin red**. No existe salida directa a Internet:
eso rompería el anonimato. «Sin red» lanza la app en un ámbito sin red
(`PrivateNetwork`), útil para abrir documentos sospechosos. Lanzar la
app desde terminal puede saltarse el envoltorio, pero sigue saliendo
solo por Tor, nunca en claro.

### 5.4 Marock Cámara y Micrófono (privacidad)

Interruptores **a nivel sistema operativo**, no por app:

- **Cámara**: descarga el módulo `uvcvideo`, lo pone en blacklist y
  bloquea la clase de video por USBGuard si está presente.
- **Micrófono**: silencio de captura en PipeWire/ALSA y retirada de
  audio USB. El micrófono interno comparte el chip de audio con las
  bocinas, así que se silencia la captura en vez de matar el módulo
  (documentado en la app).
- **GPS/Ubicación**: enmascara `geoclue` y `iio-sensor-proxy`;
  ubicación de GNOME apagada. La Lenovo no tiene chip GPS real: se
  apaga la geolocalización por Wi-Fi/IP.
- **Bluetooth**: `rfkill block` + servicio enmascarado. Arranca
  apagado siempre; encenderlo dura solo la sesión.
- **Botón «Matar Wi-Fi + Ethernet»**: un clic corta ambas redes a
  nivel sistema (`rfkill`, NetworkManager off, interfaces cableadas
  abajo) hasta pulsarlo otra vez. Es independiente del killswitch y
  al reiniciar la red vuelve disponible.
- Resumen anti-rastreo: aleatorización MAC Wi-Fi, hostname y zona
  horaria. Se mantienen los valores genéricos de Tails (UTC):
  personalizarlos crearía huella.

Desactivar cámara/micrófono es a nivel sistema, **no** un interruptor
físico: firmware comprometido queda fuera de alcance. Para máxima
certeza, tapa la cámara.

### 5.5 Marock Cifrado

Estado LUKS de las particiones (solo metadatos; nunca desbloquea ni
monta nada por su cuenta), **cambiar la contraseña de arranque** y
**añadir passphrase de recuperación** (pide la contraseña actual).
Solo actúa sobre el dispositivo BOOT verificado por etiqueta LUKS.

### 5.6 Espacio Persistente (Marock) / Marock Persistencia Cifrada

Sustituye a la app stock de Tails: los presets de bind-mount de Tails
quedan reemplazados por la **persistencia LUKS2 de Marock**, con su
propia passphrase separada de la de arranque. Puedes:

- **Crear** la persistencia (tamaño a elegir) si el wizard no la creó.
- **Desbloquear / bloquear** cuando tú quieras. En Normal Mode **nunca**
  se desbloquea automáticamente; el desbloqueo es tras iniciar sesión,
  no en la pantalla de bienvenida.
- **Cambiar la passphrase**.
- **Borrado criptográfico**: destruye las claves LUKS. Es
  **irreversible**: ni con la passphrase se recuperan los datos. La
  partición queda, los datos no.

Al desbloquear se montan las carpetas `Persistent/`, `dotfiles/` y
`marock/`; `Persistent/` se enlaza a tu carpeta personal. No replica
los presets de Tails (bookmarks, impresoras, etc. automáticos).

### 5.7 Marock Duress PIN

PIN de emergencia. Al configurarlo puedes activar opcionalmente el
**borrado de la persistencia** al dispararse. Al disparar: corta
radios (`rfkill`), bloquea la sesión, limpia el portapapeles, borra la
persistencia si lo activaste y **apaga el equipo**.

Advertencias:

- Es un PIN **a nivel app**, no de arranque: no sustituye una
  contraseña fuerte ni protege si te obligan a desbloquear antes.
- El borrado es **irreversible**.
- Tras 5 intentos fallidos hay bloqueo temporal (15 min).
- Sin persistencia desbloqueada, el PIN vive solo en la sesión
  (amnésico): hay que reconfigurarlo en cada arranque.
- PIN olvidado = no hay recuperación.

Pruébalo con cuidado y nunca con datos únicos sin respaldo.

### 5.8 Marock Tor — Mapa de Relays

Globo 3D con los relays reales del consenso de Tor (si Tor no corre,
la app lo dice; **nunca inventa relays**), coloreados por función
(guard/exit/intermedio) y arcos de tus circuitos actuales.

- **Ubicación Tor en tiempo real**: banner que se actualiza cada 5 s
  con el país del relay de salida (geoip, aproximado) y registro de
  cambios. No es tu ubicación real: es dónde *parece* estar tu
  tráfico.
- **Nueva identidad** (NEWNYM): circuitos nuevos; no cambia tu guard.
- **Rotación automática**: cada cuántos minutos cambian los circuitos
  (0 = desactivado). Rotar muy seguido puede dañar el anonimato; la
  app avisa si bajas de 10 minutos.
- **Relay aleatorio** (salida/entrada/ambos) y **selección manual** de
  cualquier relay de la tabla como salida o entrada.
- **Fijar país** de salida/entrada o **excluir países**.
- **Protección ante ISP**: estado de bridges (obfs4/Snowflake/meek) y
  protecciones anti-fugas. Sin bridges tu ISP ve que usas Tor (no qué
  haces dentro); con bridges el tráfico se disfraza, sin garantía
  absoluta. Los bridges solo se activan si ya están configurados desde
  la pantalla de bienvenida; Marock no inventa direcciones ni acepta
  líneas pegadas de sitios aleatorios — un bridge malicioso ve tu IP y
  que usas Tor, así que consíguelos solo por la pantalla de bienvenida
  / canales oficiales de Tor y no compartas tus líneas obfs4. Guía
  rápida: **obfs4** es el más resistente a bloqueo (líneas privadas),
  **Snowflake** el más fácil pero más lento, **meek** el último
  recurso. El panel solo dice «ACTIVOS» cuando Tor confirma los
  bridges y su plugin; si el bootstrap no va al 100%, la app avisa de
  que la conexión aún no está confirmada, y si aplicar un modo falla,
  se restaura el estado anterior. Las direcciones nunca se muestran.
  El cambio dura **solo esta sesión**: al reiniciar manda la pantalla
  de bienvenida. VPN-sobre-Tor no se ofrece: suele dañar el anonimato.
- Utilidades: reiniciar Tor, limpiar preferencias de nodos, ver
  circuitos, copiar fingerprints.

> ⚠️ **Advertencia de anonimato**: fijar países o un relay concreto es
> lo **más identificable** que puedes hacer; reduce tu conjunto de
> anonimato. La selección automática de Tor es lo seguro y es el
> defecto. **«Volver a automático»** restaura la selección segura en
> un clic. Usa el pinning solo si entiendes el costo.

### 5.9 Marock Perfiles

Multiperfil GUI. Perfiles incluidos:

| Perfil | Resumen |
|---|---|
| **Normal** | Firewall Normal, cámara/mic/Bluetooth encendidos, GPS apagado, Tor automático, sin rotación ni bridges. |
| **Blindado** | Firewall Secure, todo el rastreo apagado, rotación cada 10 min. |
| **Lockdown** | Firewall Lockdown, todo apagado, rotación cada 5 min. |
| **Anti-ISP** | Firewall Secure, rastreo apagado, bridges Snowflake, rotación 10 min. Requiere bridges configurados en la bienvenida. |
| **Ubicación cambiante** | Firewall Secure, rastreo apagado, rotación 3 min con salida aleatoria. |

Puedes crear **perfiles personalizados** (firewall, bridges, toggles de
cámara/mic/GPS/Bluetooth, rotación, país de salida, salida aleatoria),
guardar el estado actual como perfil, aplicar viendo antes qué
cambia, borrar y exportar/importar en JSON. Aplicar es «best effort»
por paso: si algo falla, la app lo reporta paso a paso. Sin
persistencia desbloqueada, los perfiles viven solo en la sesión.

### 5.10 Marock Anti-Stingray

Defensa contra redes falsas en este hardware (heurísticas experimentales,
 sin claim «enterprise»):

- **Escaneo y análisis Wi-Fi**: evil twin (mismo SSID con seguridad
  inconsistente; un clon abierto de tu red WPA2 es crítico), saltos de
  señal, WEP/TKIP débiles, clones ocultos, anomalías de canal.
- **Fijar red (pin de BSSID)**: fijas tu red de confianza; si aparece
  con otro BSSID o seguridad distinta, salta la alerta.
- **Guardia en segundo plano**: revisa cada 30 s conexión, cambio de
  MAC del gateway (ARP spoof), DHCP rogue y DNS de LAN ofrecido con
  política solo-Tor. Alerta en pantalla y **auto-desconexión** si
  estás unido a un AP sospechoso (activada por defecto, configurable).
- **Matar celular/WWAN**: blacklist de drivers de módem, `rfkill` de
  WWAN y enmascarado de ModemManager.

> Límite honesto: una laptop sin SDR ni módem celular **no detecta
> directamente un IMSI catcher (stingray) celular**. La defensa es
> matar la superficie WWAN y cazar las redes falsas Wi-Fi, que es el
> vector real contra esta máquina. En redes mesh/multi-AP legítimas
> puede haber falsos positivos; por eso la auto-desconexión solo
> actúa si estás conectado al AP sospechoso.

### 5.11 Marock Killswitch

Opcional y **apagado por defecto**. Si lo armas y Tor cae o pierde
bootstrap, corta toda la red al instante (nftables drop-all excepto
loopback + `rfkill` Wi-Fi/WWAN/Bluetooth + NetworkManager off) para
que ni un byte salga fuera de Tor.

- **Botón de pánico**: corte inmediato con confirmación.
- **Restaurar**: siempre manual; la red no vuelve sola. Bluetooth y
  WWAN quedan bloqueados por privacidad al restaurar.
- **Periodo de gracia**: nunca se dispara en los primeros 120 s tras
  arrancar (bootstrap de Tor) ni por caídas breves (<30 s).
- **Log cifrado entre apagados** (opcional, contraseña propia de mín.
  12 caracteres): registra eventos, tiempo total armado, disparos y
  si el apagado fue limpio. Al siguiente arranque, al desbloquearlo,
  la app muestra cuánto tiempo pasó y el historial; **si quedó armado
  y el apagado no fue limpio** (corte de luz, crash), **se auto-activa**
  hasta que restaures manualmente. Sin persistencia desbloqueada el
  log no sobrevive al apagado (la app avisa). El tiempo transcurrido
  es aproximado (reloj pre-Tor/NTP). Contraseña del log olvidada =
  log ilegible, sin recuperación.

El killswitch corta la red, **no borra datos**: para eso está el
Duress PIN.

---

## 6. Tor en Marock: qué esperar

- Todo sale por Tor; el firewall deniega el resto según el modo.
- Tu ISP puede ver que usas Tor salvo que uses **bridges**
  configurados en la pantalla de bienvenida (obfs4/Snowflake/meek).
- La «ubicación» que ven los sitios es la del relay de salida; cambia
  con los circuitos. El mapa 3D la muestra en vivo.
- No fijes relays/países salvo necesidad concreta (ver advertencia en
  §5.8). No uses VPN-sobre-Tor por tu cuenta esperando más anonimato.

---

## 7. Persistencia: reglas de oro

1. Passphrase propia, fuerte y distinta de la de arranque.
2. Desbloquéala solo cuando la necesites; bloquéala al terminar.
3. Lo que guardes fuera de `Persistent/` se pierde al apagar.
4. El borrado criptográfico y el Duress con borrado son irreversibles.
5. Haz respaldo cifrado fuera de la USB de lo que no puedas perder.

---

## 8. Duress y killswitch: antes de activarlos

- Lee §5.7 y §5.11 completos.
- Prueba el killswitch primero sin armar el log: arma, pulsa pánico,
  restaura. Confirma que recuperas red.
- Configura el Duress solo si entiendes que el borrado opcional
  destruye la persistencia para siempre.
- Ninguno de los dos protege contra coerción física ni contra un
  atacante que ya desbloqueó tu sesión.

---

## 9. Actualizaciones

Marock sigue a Tails: cuando Tails publica una versión de seguridad,
Marock se reconstruye sobre ella y se verifica por checksum/firma.
Actualiza descargando la imagen nueva, verificándola (§3.1) y
reflasheando; tu persistencia cifrada vive en su partición separada,
pero **haz respaldo antes** de cualquier reflasheo. No hay
actualización automática silenciosa: tú decides cuándo.

---

## 10. Preguntas frecuentes

**¿Normal Mode es «menos seguro»?**
Es el comportamiento de Tails, con las apps Marock disponibles, pero
sin desbloquear el sistema cifrado. Secure Mode añade el arranque
cifrado con contraseña previa al sistema.

**¿Puedo usar Normal Mode sin tocar mis datos cifrados?**
Sí: es exactamente para eso. BOOT, SYSTEM y persistencia quedan
sellados hasta que tú los abras.

**Olvidé mi contraseña de arranque.**
Usa el recovery slot si lo creaste. Si no, no hay recuperación: por
diseño no existe contraseña maestra.

**¿Por qué no funciona el Wi-Fi del hotel en Secure?**
El portal cautivo necesita DNS/LAN, denegados en Secure/Lockdown.
Cambia el firewall a Normal, inicia sesión en el portal y vuelve a
Secure.

**¿La app dice que el daemon no responde?**
Las apps no simulan éxito. Reinicia la sesión; si persiste, anota el
error exacto y la entrada de arranque que usaste.

**¿Puedo fijar mi salida Tor en un país concreto siempre?**
Puedes, pero te hace más identificable (§5.8). Lo recomendado es
automático.

**¿El anti-stingray detecta un stingray celular?**
No directamente sin SDR/módem (§5.10). Mata la superficie celular y
caza redes Wi-Fi falsas.

**¿Dónde se guardan mis perfiles y ajustes?**
En la sesión (amnésico) salvo que la persistencia esté desbloqueada,
en cuyo caso perfiles, pins Wi-Fi, config del killswitch y su log
cifrado se espejan ahí.

**¿Bluetooth no aparece?**
Arranca apagado a propósito. Enciéndelo desde la página de privacidad
solo para la sesión.

---

## 11. Límites honestos y estado del proyecto

- **Experimental, no auditado.** La auditoría interna mantiene
  NO-GO para llamarlo «stable» hasta completar pruebas físicas de
  arranque Secure, pruebas negativas/de manipulación, MOK + Secure
  Boot probado, dm-verity + manifiesto firmado en la ruta Secure,
  TPM2 y segunda auditoría.
- **Secure Boot no se afirma** sin enrolar la llave MOK de Marock; la
  ESP es FAT32 sin cifrar (UEFI lo exige) y su integridad depende de
  Secure Boot, no del cifrado.
- Las GUIs están probadas por compilación, `--help` y tests de
  protocolo (156 tests de apps); falta evidencia visual completa en
  sesión GNOME real en la Lenovo.
- Las reglas nftables se validan de verdad en CI/Lenovo; el entorno de
  desarrollo no permite `nft -c` con netlink.
- Firmware/hardware comprometido, coerción y observación de la
  contraseña quedan fuera de alcance.
- Una sola clave abre BOOT+SYSTEM por diseño: quien la tenga, entra.
  Protégela como la llave de tu casa.

Si algo falla, guarda foto de la pantalla exacta, la entrada de
arranque elegida y cualquier log que el sistema deje
(`marock-wizard.log` en MAROCKESP si fue el wizard). Eso es lo que
permite corregirlo sin adivinar.
