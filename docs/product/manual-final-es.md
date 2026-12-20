# Marock Linux — Manual de usuario final

> **Estado: 0.3.0-experimental.** Derivado de Tails 7.19.1, para
> x86_64/UEFI (hardware objetivo: Lenovo IdeaPad L340-15API; otros PCs
> sin probar). No es «stable», no tiene auditoría externa y la
> auditoría interna mantiene **NO-GO** para venderlo o llamarlo
> producto terminado. Úsalo sabiendo eso: este manual dice lo que
> hace y lo que **no** garantiza.

## Reglas de oro

1. **Amnésico por defecto:** al apagar, la sesión desaparece. Solo
   sobrevive lo que guardes en la persistencia cifrada desbloqueada.
2. **Todo sale por Tor.** No hay salida directa a Internet por app:
   cada app va por Tor o sin red.
3. **Sin contraseña maestra.** Si olvidas la contraseña de arranque
   (y no creaste slot de recuperación) o la de persistencia, los
   datos se pierden. Por diseño.
4. **Reflashear destruye el acceso** a BOOT/SYSTEM/persistencia y
   **no actualiza Secure Mode** (ver §9). Respalda antes, siempre.
5. Si la pantalla de arranque se ve distinta de lo habitual, **no
   escribas tu contraseña**: fotografía la pantalla y reprovisiona
   desde una imagen verificada (riesgo evil-maid, §11).

## 1. Qué es y qué no es

Marock es un sistema *live*: arranca desde USB sin instalarse en el
disco. Añade sobre Tails: arranque cifrado opcional con una sola
contraseña, suite de apps propias en GNOME (carpeta **Marock**,
wallpaper ML), firewall con Anti-Chupón, identidades aisladas,
killswitch, PIN de emergencia y controles de sensores.

No protege contra firmware/hardware comprometido, keyloggers
físicos, cámaras mirando tu contraseña ni coerción física. No
afirma Secure Boot (enrolar una MOK hoy no autentica `grub.cfg`,
cmdline, initrd ni squashfs). Anti-Chupón cuenta y alerta sobre el
tráfico; nunca salta Tor ni evade cobros de operadora.

## 2. Modos de arranque

Al encender desde la USB aparece GRUB (10 s; sin tocar nada arranca
el modo por defecto):

| Entrada | Qué hace |
|---|---|
| **Marock Linux (Normal Mode)** *(defecto)* | Como Tails, con apps Marock. **No toca** BOOT/SYSTEM/persistencia: quedan sellados. Para uso diario sin desbloquear nada. |
| **Marock Linux (Secure Mode)** | Pide tu contraseña única en TTY **antes del menú y del sistema**; desbloquea BOOT cifrado (LUKS2) y, con la clave interna, SYSTEM. Contraseña mal = no arranca, sin shell de rescate. |
| **Marock First-Boot Setup (TTY wizard)** | Solo la primera vez (y para reprovisionar): crea la contraseña y las particiones cifradas. |

## 3. Instalación

**Necesitas:** PC x86_64 UEFI, USB de **16 GB o más**, corriente
conectada y una computadora de confianza para verificar la descarga.
Flashear destruye el acceso a lo que hubiera en la USB.

1. **Descarga y verifica.** Baja la imagen instaladora
   (`marock-linux-<versión>-experimental-installer-amd64.img`) y
   `SHA256SUMS` de la ubicación oficial de la versión. Verifica el
   SHA-256 antes de grabar (`Get-FileHash` en PowerShell,
   `sha256sum` en Linux/macOS); si no coincide, no la uses. Hoy los
   checksums van **sin firmar** (no existe aún clave de release):
   prueban integridad del archivo, no quién lo publicó. La ISO no
   va cifrada —una ISO no puede cifrarse con LUKS y arrancar—; el
   cifrado vive en la USB que crea el wizard. Secure/Setup solo
   existen en la imagen instaladora, no en la ISO.
2. **Flashea en modo DD.** Rufus: selecciona el `.img` y escribe en
   **modo DD**. balenaEtcher: directo.
3. **Primer arranque.** Menú de arranque de la BIOS (**F12** en la
   Lenovo), elige la USB, UEFI sin Legacy. En GRUB entra a
   **First-Boot Setup**.
4. **Wizard TTY:** crea tu **contraseña única de arranque** (mínimo
   14 caracteres; mejor frase de 20+ con 3 o más palabras; se
   escribe dos veces sin eco), recovery slot opcional recomendado
   (guárdalo **fuera** de la USB), persistencia cifrada opcional
   con contraseña propia (apagada por defecto). Escribe `CREATE`
   para confirmar. El wizard sobrescribe enteras BOOT/SYSTEM/PERSIST
   antes de cifrarlas (minutos en USB lenta; no desconectes ni
   apagues). Es sobrescritura *lógica*: el wear-leveling flash
   puede retener celdas viejas y el espacio sin asignar no se toca;
   si la USB guardó algo sensible, usa una nueva. Al final:
   «SETUP COMPLETE», Enter y se apaga.
5. **Arranques siguientes:** Normal sin tocar nada; Secure
   eligiendo su entrada y escribiendo la contraseña en el TTY.

**Instalación interrumpida:** vuelve a First-Boot Setup; si detecta
particiones a medias sin marcador de provisionada, ofrece escribir
`BORRAR` para borrar **solo** esas particiones parciales y
reintentar sin reflashear. Verifica que el disco mostrado es tu
USB. Si dice que ya está provisionada, no uses Setup: arranca en
Secure. Si no puede leer la ESP o la identidad cambia, se niega
(fail-closed): reflashea desde imagen verificada. Si el wizard
falla, guarda foto de la pantalla exacta y `marock-wizard.log` de
la partición MAROCKESP.

## 4. Primeros pasos en la sesión

1. Pantalla de bienvenida: idioma/teclado e iniciar. La contraseña
   de administración es opcional; las apps Marock no la necesitan.
   Ahí también se configuran los **bridges Tor** si los necesitas.
2. Conéctate a Wi-Fi como en Tails; todo saldrá por Tor.
3. **Actividades → carpeta Marock** para las apps.
4. **Bluetooth nace apagado** (se revive solo para la sesión desde
   Privacidad). Cámara, micrófono y ubicación **no** nacen
   apagados: apágalos en Marock Cámara y Micrófono si no los usas
   (y tapa la cámara para máxima certeza; no es interruptor
   físico).

**Confirmación de presencia:** las acciones destructivas o que
desprotegen (borrar persistencia, bajar firewall, encender
sensores, restaurar red, configurar Duress, fijar relays, restaurar
backups…) exigen un código de un solo uso (90 s, 3 intentos, atado
a la acción). Se muestra solo en la GUI Marock verificada o en
consola, **nunca en una notificación** (esta, si aparece, es aviso
sin código). Teclear `BORRAR`/`RESTAURAR`/`PODAR` es solo seguro
contra errores, no la autorización. Si te piden un código que no
provocaste tú, ignóralo: nada se ejecutará. Si el daemon no
responde, las apps muestran el error y **no simulan éxito**.

## 5. Las apps Marock

| App | Para qué |
|---|---|
| **Control Center** | Estado de un vistazo: modo, Tor, sensores, Anti-Chupón; página de **Backup cifrado**. |
| **Firewall y Anti-Chupón** | Modos Normal / Secure (denegar por defecto, solo Tor sale) / Lockdown (+ICMP denegado) y contadores por app. En Secure/Lockdown los portales cautivos no funcionan: pasa a Normal, inicia sesión y vuelve. |
| **Red por App** | Cada app por **Tor** o **Sin red** (útil para documentos sospechosos). No existe clearnet. |
| **Cámara y Micrófono** | Apagar cámara/mic/GPS/Bluetooth a nivel sistema; botón «Matar Wi-Fi + Ethernet». El mic se silencia en captura (comparte chip con bocinas). |
| **Cifrado** | Estado LUKS, cambiar contraseña de arranque, añadir recuperación. |
| **Persistencia Cifrada / Espacio Persistente** | Crear, desbloquear/bloquear, cambiar passphrase, borrado criptográfico irreversible (§7). Sustituye la app stock de Tails. |
| **Identidades** | Identidad secundaria aislada: vault cifrada propia, home separado y perfil Tor Browser propio (§7). |
| **Tor — Mapa de Relays** | Globo 3D con relays reales, país de salida en vivo, nueva identidad, rotación, relay/país manual, bridges anti-ISP (§6). |
| **Perfiles** | Normal / Blindado / Lockdown / Anti-ISP / Ubicación cambiante + personalizados. Ojo: aplicar Normal enciende cámara/mic/Bluetooth. |
| **Anti-Stingray** | Caza Wi-Fi falsas (evil twin, ARP/DHCP/DNS rogue), pin de BSSID, mata WWAN. Sin SDR/módem no detecta un stingray celular directamente. |
| **Killswitch** | Opcional, apagado por defecto: si Tor cae, corta toda la red; log cifrado entre apagados (§8). |
| **Duress PIN** | PIN de emergencia 6–12 dígitos: corta radios, bloquea, borra persistencia si lo activaste y apaga (§8). |
| **Borrado Seguro** | Sobrescribe archivos/espacio libre (sin garantía física en SSD/flash). |
| **Contraseñas** | Frases diceware offline; no guarda nada. |
| **Metadatos** | Inspecciona/limpia EXIF/GPS, autor y fechas antes de compartir. |
| **Verify** | SHA-256/SBOM/manifiesto antes de flashear. |
| **Actualizaciones** | Estado de updates; sin clave de release, el canal firmado falla cerrado. |
| **Bienvenida** | Bienvenida Marock (no sustituye la de Tails). |

## 6. Tor bien usado

- Tu ISP ve que usas Tor salvo con **bridges** configurados en la
  pantalla de bienvenida (obfs4 el más resistente, Snowflake el más
  fácil y lento, meek último recurso). Consíguelos solo por canales
  oficiales de Tor y no compartas tus líneas obfs4.
- La «ubicación» que ven los sitios es la del relay de salida;
  cambia con los circuitos. **No fijes relay ni país** salvo
  necesidad concreta: es lo más identificable que puedes hacer.
  «Volver a automático» restaura lo seguro. Rotar circuitos muy
  seguido también daña el anonimato (la app avisa bajo 10 min).
- VPN-sobre-Tor no se ofrece: suele dañar el anonimato.

**Si Tor no conecta:** no asumas que es tu Wi-Fi. Anota modo
(Normal/Secure), hora del sistema (un reloj mal puesto rompe Tor),
porcentaje de bootstrap y mensaje exacto, y si falla Tor Browser,
la GUI Marock o ambos. Espera unos minutos en el primer arranque;
revisa si configuraste bridges en la bienvenida (un bridge caído
atasca el bootstrap) y prueba sin bridges si tu red no bloquea
Tor. No debilites nada para «que conecte»: nada debe salir fuera
de Tor.

## 7. Persistencia, identidades y respaldo

**Persistencia:** passphrase propia, fuerte y distinta de la de
arranque; desbloquéala solo cuando la necesites (en Normal nunca
se abre sola; es tras iniciar sesión) y bloquéala al terminar. Lo
guardado fuera de `Persistent/` se pierde al apagar. El borrado
criptográfico destruye las claves: irreversible, ni con la
passphrase se recupera.

**Identidades:** cada una tiene vault cifrada propia, home aislado
y perfil Tor Browser separado; borrarla exige confirmación
`BORRAR`. Límites honestos: **no es un usuario del sistema** tipo
GrapheneOS —comparten uid, kernel, daemon Tor y red; la separación
es de archivos/vault/perfil—. Persisten solo si la persistencia
cifrada está desbloqueada; si no, viven en RAM de sesión.

**Respaldo:** en Control Center → Backup crea respaldos cifrados
en **otro** USB, verifica y prueba restaurar antes de depender de
ellos. Restaurar/podar exige código de presencia. Nunca guardes la
única copia en la misma USB que respaldas.

## 8. Emergencias: tres herramientas distintas

| Situación | Acción | Qué pasa |
|---|---|---|
| Alguien mira la pantalla | **Super+L** | Solo bloquea; red y Tor siguen. |
| Red deja de ser de fiar, equipo en tu poder | **Ctrl+Alt+P** | Bloquea la sesión y corta toda la red. No apaga ni borra; la sesión sigue viva tras el lock y la red se restaura a mano en Killswitch. Depende de la sesión gráfica y del daemon. |
| Tor cae con killswitch armado | Automático | Corte total (gracia de 120 s al arrancar; restauración siempre manual). Corta red, **no borra datos**. |
| Coacción / borrado deliberado | **Duress PIN** | Corta radios, bloquea, limpia portapapeles, borra persistencia si lo activaste y apaga. Es a nivel app, no slot LUKS; sin persistencia desbloqueada hay que reconfigurarlo cada arranque; 5 fallos = bloqueo 15 min; PIN olvidado = sin recuperación. |
| Riesgo de incautación con tiempo | **Apagar** | Cierra sesión y claves en RAM; rearranque Secure exige contraseña. |

Prueba killswitch y Duress sin datos únicos y con respaldo: el
borrado del Duress es irreversible. Ninguno protege contra quien
ya desbloqueó tu sesión.

## 9. Actualizar (léelo antes de reflashear)

No hay actualización automática silenciosa: descargas la imagen
nueva, la verificas (§3) y decides tú.

⚠ **Reflashear no actualiza Secure Mode.** Secure arranca con el
kernel/initrd copiados dentro del BOOT cifrado al provisionar; una
imagen nueva en la USB no los toca. Para que Secure use la versión
nueva hay que **reprovisionar**:

1. Haz **backup cifrado verificado en otro USB** y prueba que
   restaura. Reprovisionar destruye el acceso a la persistencia
   actual: sin backup, se pierde.
2. Flashea la imagen nueva en modo DD y arranca **First-Boot
   Setup**.
3. Escribe `BORRAR` para eliminar las particiones Marock anteriores
   y luego `CREATE` para provisionar de nuevo con tu contraseña.
4. Restaura tu backup y verifica Secure y Normal en tu máquina
   antes de confiar datos.

## 10. Problemas frecuentes

| Problema | Qué hacer |
|---|---|
| No arranca desde USB / cae al disco interno | F12 y elige la USB; UEFI sin Legacy; reflashea en modo DD. |
| GRUB pasa muy rápido | Tienes 10 s; cualquier tecla detiene la cuenta. |
| Secure rechaza la contraseña / se apaga en bucle | Es fail-closed (contraseña, verificación o capa de apps incompleta). No insistas si la pantalla se ve distinta: foto y reprovisiona desde imagen verificada. Normal sigue disponible sin tocar lo cifrado. |
| Wi-Fi de hotel no funciona en Secure | Portal cautivo: firewall a Normal, inicia sesión, vuelve a Secure. |
| Tor atascado | Checklist de §6 (reloj, bootstrap, bridges, GUI vs Browser). |
| Una app no tiene red | Revisa Red por App (¿Sin red?) y el modo de firewall. |
| «El daemon no responde» | Las apps no simulan éxito. Reinicia la sesión; si persiste, anota error exacto y entrada de arranque. |
| Bluetooth no aparece | Nace apagado a propósito; enciéndelo en Privacidad, solo para la sesión. |
| Olvidé mi contraseña | Recovery slot si lo creaste; si no, no hay recuperación. |

## 11. Límites honestos

- **Experimental, NO-GO interno, sin auditoría externa.** Faltan
  con evidencia: prueba física completa en la Lenovo (wizard,
  Secure, Normal, negativos), cadena Secure Boot firmada, clave
  offline de release, confirmación de presencia probada en GNOME
  real y auditoría externa. Lo marcado «en árbol/Unreleased» no
  está en tu imagen hasta construir y probar una nueva.
- **ESP en claro y sin autenticar** (UEFI no lee LUKS): quien tenga
  la USB un rato podría sustituir el prompt de contraseña
  (evil-maid). Secure Boot no se afirma hoy.
- **dm-verity/manifiesto firmado** en Secure (según imagen): la
  clave es por instalación y vive dentro del BOOT cifrado; detecta
  quien escriba SYSTEM sin tu contraseña, no prueba origen
  oficial, y quien tenga la contraseña puede re-firmar.
  Anti-rollback autenticado: pendiente.
- **Una sola clave abre BOOT+SYSTEM** por decisión de diseño;
  persistencia lleva la suya. TPM2: diseñado, no implementado.
- **Sin denegabilidad plausible:** etiquetas y metadatos LUKS
  revelan que la USB lleva Marock cifrado.
- Firewall Secure/Lockdown y varias apps aún sin prueba de fugas
  completa en hardware físico; sensores cámara/mic/GPS no nacen
  apagados (solo Bluetooth).
- Firmware/hardware comprometido y coerción: fuera de alcance de
  cualquier software.

**Reportar un problema:** foto de la pantalla exacta, entrada de
arranque, modo, versión de imagen y log si lo hay
(`marock-wizard.log`). Nunca compartas contraseñas, líneas de
bridge ni contenido de tu persistencia.

## Licencia

Código Marock: GPL-3.0-or-later — puedes usarlo, estudiarlo,
modificarlo y redistribuirlo, también cobrando por soporte,
hardware o distribución, entregando el código fuente bajo la misma
licencia; la GPL no permite cerrar el derivado. Deriva de Tails
(GPL-3.0-or-later, © desarrolladores de Tails) con paquetes Debian
bajo sus licencias (ver `LICENSES/`). Proyecto independiente, sin
afiliación ni respaldo de Tails ni de The Tor Project; «Tails» y
«Tor» son marcas de The Tor Project, Inc.

**La privacidad es arquitectura. La seguridad es verificación.**
