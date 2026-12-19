# Marock Linux 0.3.0-experimental — hoja de prueba física completa (Lenovo)

Para la **Lenovo IdeaPad L340-15API** de Mario (Ryzen 7 3700U / Vega 10,
USB Kingston). Base Tails 7.19.1. Experimental, **no auditada**; Secure
Boot **no** se afirma todavía (falta enrolar la llave MOK de Marock).
Esta hoja sustituye para la 0.3.0 a `prueba-instalador-0.2.0.md` y
`prueba-apps-0.3.0.md`: cubre instalador + wizard + Secure Mode + las
**18 entradas** de la carpeta GNOME «Marock». Esta ejecución es la
evidencia física pendiente de los gates G-04 (presencia), G-31
(Secure en el layout real), G-32 (sobrescritura al provisionar) y
G-33 (BORRAR y ramas recovery/persistencia del wizard) de
`docs/product/grietas.md`: pasarla no convierte la 0.3.0 en «stable»
ni en producto vendible; faltan además clave offline de release,
cadena MOK firmada y auditoría externa.

Reglas de la prueba:

- Ten esta hoja en el teléfono y marca cada casilla con ✅ / ❌ / ⏭️.
- Si algo falla: **foto primero, reiniciar después**. Sin foto no hay
  evidencia y se diagnostica a ciegas.
- Anota en qué modo estabas (Normal o Secure) en cada fallo.
- Nunca fotografíes ni compartas contraseñas, el PIN Duress, frases de
  recuperación ni el contenido de la persistencia.
- Duración estimada completa: 60–90 min, sin contar el soak de Wi-Fi (§11).

| Campo | Valor (rellenar) |
|---|---|
| Fecha / hora inicio | |
| Artifact / corrida de GitHub Actions | |
| SHA-256 de la `.img` descargada | |
| USB (marca, tamaño, puerto usado) | |
| Tarjeta Wi-Fi detectada (§3) | |
| Versión BIOS | |

## 0. Antes de empezar

- [ ] Lenovo conectada a corriente (no pruebes el wizard con batería baja).
- [ ] Respaldo de todo lo que haya en la USB: **se borra entera**.
- [ ] Contraseña de arranque pensada: frase de 20+ caracteres / 3+
  palabras (mínimo 14). Si la olvidas y no hay recovery slot, los datos
  cifrados son **irrecuperables**: no hay puerta trasera.
- [ ] Papel y pluma (o gestor fuera de la USB) para la frase de
  recuperación si la creas.

## 1. Descarga, verifica, flashea

- [ ] Descarga el artifact de la corrida **verde** de GitHub Actions
  (pestaña Actions → corrida → Artifacts; requiere sesión en GitHub).
- [ ] Verifica el SHA-256 contra `SHA256SUMS` **antes** de grabar.
  PowerShell: `Get-FileHash .\marock-*.img`. Debe coincidir exacto.
  Ojo honesto: `SHA256SUMS` aún no va firmado (no existe llave de
  release), así que esto detecta corrupción de descarga, no un
  reemplazo malicioso del artifact completo.
- [ ] USB de **16 GB o más** (32+ recomendado; la Kingston de 64 GB ya
  probada sirve). Rufus en **modo DD** para la `.img` (o balenaEtcher).
  No uses modo ISO para la `.img`: es la causa nº 1 de «no bootea».
- [ ] Puerto **USB-A** de la Lenovo (el USB-C es solo datos y da más
  problemas de arranque en este modelo).

## 2. Arranque y menú GRUB

- [ ] BIOS como está (UEFI, sin tocar Legacy). **F12** al encender,
  elige la USB Kingston.
- [ ] Menú GRUB visible con cuenta de **10 s** y **«Marock Linux
  (Normal Mode)» preseleccionado** por defecto (requisito de Mario).
- [ ] También aparecen «Marock Linux (Secure Mode)» y «Marock
  First-Boot Setup (TTY wizard)».
- [ ] Foto del menú GRUB (evidencia de default + timeout).

## 3. Normal Mode: hardware base (sin tocar lo cifrado)

Deja que el menú cuente solo → Normal Mode. No debe pedir contraseña
de boot y **no debe ver ni desbloquear** los datos cifrados, aunque ya
existan de una prueba anterior.

- [ ] Llega al Greeter (Welcome Screen) y al escritorio.
- [ ] Wallpaper **ML** blanco gigante sobre fondo negro, tema oscuro.
- [ ] Identifica el hardware (terminal, pega la salida en tus notas):
  `lspci -nnk | grep -A2 -i network` → anota si es **Qualcomm QCA9377**
  (`168c:0042`, ath10k) o **Realtek RTL8821CE** (`10ec:c821`, rtw88).
  Esto decide si aplica el soak largo de §11.
- [ ] `cat /sys/devices/virtual/dmi/id/bios_version` → anota la BIOS.
- [ ] **Wi-Fi** conecta a tu red y Tor hace bootstrap (icono verde).
  Anota cuánto tardó desde el escritorio hasta Tor listo.
- [ ] **Ethernet** (si tienes cable): conecta y Tor sigue funcionando.
- [ ] **Audio**: reproduce un tono/video, se oye por altavoces;
  auriculares si tienes a mano.
- [ ] **Bluetooth apagado automáticamente** al arrancar (icono
  ausente/apagado; evidencia: `rfkill list` muestra bluetooth bloqueado).
- [ ] Cámara y micrófono: en Normal sin perfil aplicado pueden estar
  como en Tails stock; el apagado se prueba en §7.
- [ ] Brillo, touchpad, teclado (incl. ñ y acentos en el escritorio) OK.
- [ ] Suspender/reanudar **no** es requisito (modelo amnésico); si lo
  pruebas, anota el resultado pero no lo cuentes como fallo de gate.

## 4. Wizard de primer boot (solo USB nueva o reprovisionada)

⚠️ Destructivo sobre el espacio libre de la USB. Si la USB ya tiene
BOOT/SYSTEM provisionados con datos que quieras, **no** repitas el
wizard: salta a §5.

Reinicia, F12, elige **«Marock First-Boot Setup (TTY wizard)»**.

- [ ] Pantalla TTY en español **antes** de que cargue el sistema, con
  bienvenida, pasos numerados y aviso de teclado US (sin acentos/ñ en
  la TTY: elige una contraseña que puedas teclear en layout US).
- [ ] Crea la **contraseña única** (14+; se escribe dos veces, sin eco).
  Prueba a propósito una demasiado corta primero: debe rechazarla con
  explicación, no tronar.
- [ ] Recovery slot: en esta corrida de gate responde **`s`** (la rama
  `n` es la única que corre el QEMU automático; la rama `s` no tiene
  evidencia). Prueba que rechaza usar la misma frase que la de
  arranque, crea una distinta y guárdala **fuera** de la USB. Anota
  solo «creado sí/no», nunca la frase. Se verifica de verdad en §5.
- [ ] Persistencia del wizard: en esta corrida responde también
  **`s`** (2048 MiB basta), con contraseña propia distinta de la de
  arranque y de la de recuperación — prueba que repetir una de ellas
  se rechaza. Dejarla apagada y crearla luego desde la app **no**
  prueba esta rama; se verifica en §7 (Persistencia).
- [ ] Resumen pre-destructivo correcto (tamaños BOOT 512 MiB /
  SYSTEM 4096 MiB / persistencia) y Enter cancela sin modificar nada
  — pruébalo una vez y vuelve a entrar.
- [ ] El resumen avisa (G-32): BOOT/SYSTEM/PERSIST se sobrescriben
  **enteras** con ceros antes de cifrar (varios minutos extra en USB
  lenta; anota el tiempo total), es sobrescritura **lógica** (el
  wear-leveling flash puede retener celdas viejas: no es garantía de
  borrado físico de una USB reutilizada) y el espacio libre **fuera**
  de esas particiones no se toca (en la Kingston pueden quedar datos
  recuperables ahí). Si falta alguno de esos avisos, foto: es bug de
  honestidad, no detalle cosmético.
- [ ] Solo si aparece «instalación interrumpida» (p. ej. tras un
  intento fallido): escribir `BORRAR` borra solo las particiones
  Marock interrumpidas y permite reintentar **sin reflashear**;
  Enter cancela sin modificar la USB. Prueba también que responder
  otra cosa (p. ej. `borrar` en minúsculas) no borra nada.
- [ ] **BORRAR físico (G-33, solo USB desechable o antes del
  provisionamiento definitivo, nunca con datos que quieras):** en
  una segunda USB de prueba, inicia el wizard, escribe `CREATE` y
  apaga la Lenovo durante la copia (antes de `SETUP COMPLETE`);
  arranca de nuevo en «First-Boot Setup»: debe ofrecer la limpieza
  de instalación interrumpida, `BORRAR` debe dejar reintentar sin
  reflashear y el segundo intento debe llegar a `SETUP COMPLETE`.
  Foto de la oferta de limpieza y del resultado. Si no tienes USB
  desechable, marca ⏭️: G-33 queda sin evidencia física, no aprobada.
- [ ] Escribe `CREATE`: provisiona BOOT + SYSTEM cifrados (LUKS2) y
  copia el sistema (~1.8 GiB, varios minutos). **No desconectes la USB
  ni apagues.** Anota cuánto tardó.
- [ ] Termina en **`SETUP COMPLETE`** y se apaga. Foto de esa pantalla.
- [ ] Si falla: foto exacta + guarda `marock-wizard.log` de la
  partición MAROCKESP (LABEL; PARTLABEL `MAROCK-ESP`). **No reintentes** si ya provisionó: avisa antes.

## 5. Secure Mode

Regresión G-31 (P0): esta prueba debe hacerse en el **layout real
provisionado** — ESP + MAROCKLIVE (FAT32) + BOOT + SYSTEM en la misma
USB, sin una segunda USB de arranque. Antes, el unlock rechazaba el
serial FAT corto de MAROCKLIVE (`XXXX-XXXX`) y Secure moría tras
verificar, en bucle de apagado. Si Secure se apaga solo tras la
contraseña correcta, foto de la última pantalla TTY: es el fallo
G-31 reabierto, no un error tuyo de contraseña.

- [ ] F12 → USB → **«Marock Linux (Secure Mode)»**: GRUB pide la
  contraseña en TTY **antes del menú y del sistema** (prompt cryptodisk).
- [ ] Contraseña correcta → menú BOOT desbloqueado → Greeter →
  escritorio con wallpaper ML. Anota tiempo total de arranque.
- [ ] Contraseña **incorrecta** una vez, a propósito: no arranca, sin
  shell de rescate, fail-closed. Apaga y entra con la buena.
- [ ] Bloq Mayús activado a propósito en un intento: debe fallar igual
  (la contraseña es sensible a mayúsculas); desactívalo y entra.
- [ ] En Secure: Wi-Fi + Tor bootstrap OK, audio OK, Bluetooth sigue
  apagado al arrancar.
- [ ] **Recovery slot de verdad:** reinicia a Secure y teclea la
  **frase de recuperación** en el prompt cryptodisk en vez de la
  contraseña de arranque: debe llegar al escritorio igual. Si la
  rechaza, foto (sin la frase): la rama recovery del wizard no sirve.
- [ ] Vuelve a **Normal Mode**: entra sin contraseña y **sin** ver los
  datos cifrados (requisito de Mario: Normal usable con lo cifrado sellado).

## 6. Carpeta GNOME «Marock»: las 18 entradas

Abre el menú de aplicaciones. Debe existir la carpeta **Marock** con
exactamente estas 18 entradas; marca cada una al abrirla (anota modo):

| # | Entrada | Abre sin error |
|---|---|---|
| 1 | Marock Control Center | [ ] |
| 2 | Marock Firewall y Anti-Chupón | [ ] |
| 3 | Marock Red por App | [ ] |
| 4 | Marock Cámara y Micrófono | [ ] |
| 5 | Marock Cifrado | [ ] |
| 6 | Marock Persistencia Cifrada | [ ] |
| 7 | Marock Duress PIN | [ ] |
| 8 | Marock Tor — Mapa de Relays | [ ] |
| 9 | Marock Perfiles | [ ] |
| 10 | Marock Anti-Stingray | [ ] |
| 11 | Marock Killswitch | [ ] |
| 12 | Marock Metadatos | [ ] |
| 13 | Marock Contraseñas | [ ] |
| 14 | Marock Verify | [ ] |
| 15 | Marock Borrado Seguro | [ ] |
| 16 | Espacio Persistente (Marock) — sustituye a la de Tails | [ ] |
| 17 | Marock Actualizaciones | [ ] |
| 18 | Marock Bienvenida | [ ] |

- [ ] Ninguna ventana se congela al abrir (la UI no debe bloquearse
  esperando al daemon).
- [ ] Todo el texto visible en español; anota cualquier texto en inglés
  o mensaje críptico (foto).
- [ ] Foto del escritorio con la carpeta Marock abierta (evidencia GUI,
  la primera visual real: en el VM de desarrollo no hay Gtk).

## 7. Checklist por app

### Confirmación de presencia (G-04, P0 — probar antes que el resto)
Las acciones que desprotegen (encender cámara/mic/GPS/Bluetooth,
firewall a Normal, fijar relay de salida, restaurar killswitch,
borrar persistencia…) exigen un código de un solo uso (90 s, atado
a acción+parámetros) tecleado por ti. El código **nunca** debe viajar
en una notificación de escritorio: el bus de sesión es monitorizable
por cualquier proceso de tu usuario (BecomeMonitor), así que la
notificación, si aparece, es solo un aviso **sin código**.
- [ ] Pide una acción protegida (p. ej. encender cámara): aparece la
  ventana GUI de Marock (o la tty) con la acción descrita y el código
  solo ahí. **Si el código aparece en una notificación, para y foto:
  G-04 sigue abierta.**
- [ ] Teclea un código **incorrecto**: rechazado, la acción no se aplica.
- [ ] Repite y deja pasar 90 s sin teclear: el código expira y no sirve.
- [ ] Repite y teclea el correcto: la acción se aplica una sola vez;
  reutilizar el mismo código no funciona.
- [ ] Si ningún canal (GUI/tty) puede mostrar el código, la acción
  debe fallar cerrada, nunca «pasar» sin confirmación ni volver a
  enviar el código por notificación.
- [ ] (Avanzado, evidencia G-04) En una terminal deja corriendo
  `dbus-monitor --session` mientras pides otra acción protegida:
  el código que muestra la GUI **no** debe aparecer en esa salida
  (es lo que capturaría un proceso comprometido de tu usuario).
  No fotografíes ni guardes la salida con códigos; anota solo
  «código visible en el bus: sí/no». Si aparece, para: G-04 abierta.

### Control Center (dashboard)
- [ ] Muestra modo (Normal/Secure), estado de Tor, cámara/mic/GPS/
  Bluetooth y totales Anti-Chupón sin errores.
- [ ] La puntuación de postura cambia al aplicar cambios (p. ej. apagar
  cámara) y ningún estado desconocido se muestra como «apagado».
- [ ] Página **Backup**: crear/restaurar/podar exigen escribir
  `RESTAURAR`/`PODAR` y confirmación de presencia; un backup con
  symlinks que escapen del destino debe rechazarse, no escribir fuera.
- [ ] **Boot slots**: solo metadatos informativos; no promete rollback
  autenticado (anti-rollback real sigue pendiente).

### Firewall y Anti-Chupón
- [ ] Contadores se mueven al navegar (Tor Browser).
- [ ] Cambia a modo **Secure**: Tor sigue funcionando; DNS/IPv6/LAN
  quedan bloqueados y contados.
- [ ] Vuelve a **Normal**: si tu red tiene portal cautivo, debe abrir.
  (Secure/Lockdown pueden bloquear portales cautivos: es esperado.)
- [ ] Anti-Chupón solo cuenta y alerta: nunca promete «datos gratis»
  ni evasión de cobro de operadora (si ves ese texto, es bug: foto).

### Red por App
- [ ] Pon una app en **«Sin red»**, ábrela desde su lanzador y confirma
  que no conecta; devuélvela a **Tor** y confirma que sí.
- [ ] No existe opción «directo/clearnet»: solo Tor o Sin red, por diseño.

### Cámara y Micrófono (privacidad)
- [ ] Apaga **cámara**: una app que la use no te ve (módulo uvcvideo
  bloqueado). Vuelve a encenderla y confirma que regresa.
- [ ] Apaga **micrófono**: grabadora no capta tu voz. (Honesto: el mic
  interno comparte `snd_hda_intel` con los altavoces; se silencia la
  captura, no se descarga el módulo.)
- [ ] **GPS/ubicación** apagado en el resumen anti-rastreo (la Lenovo
  no tiene chip GPS; se mata geolocalización por Wi-Fi/IP).
- [ ] **Bluetooth**: apagado al boot; actívalo desde la app, confirma
  que enciende, reinicia y confirma que **vuelve apagado solo**.
- [ ] Botón **«Matar Wi-Fi + Ethernet»**: la red cae al instante;
  otro clic y vuelve (Wi-Fi reconecta, Tor re-bootstrap).

### Cifrado
- [ ] Estado LUKS correcto: BOOT y SYSTEM presentes (y persistencia si
  existe), sin mostrar secretos.
- [ ] (Opcional) Añade passphrase de recuperación con tu contraseña
  actual; una contraseña actual incorrecta debe rechazarse.
- [ ] (Opcional, solo si vas a reprovisionar) Cambiar contraseña de
  boot: la nueva entra en Secure, la vieja ya no.

### Persistencia cifrada / Espacio Persistente (Marock)
- [ ] La app stock de Tails **no** aparece: la sustituye la de Marock.
- [ ] Crea persistencia (passphrase propia 14+, tamaño a elegir) si no
  la creó el wizard; si ya existe, crear de nuevo debe rechazarse.
- [ ] Desbloquea, guarda un archivo de prueba en `Persistent/`, bloquea.
- [ ] Reinicia (Normal **y** Secure, una vez cada uno): la persistencia
  **no** se desbloquea sola en ningún modo; desbloquea a mano y el
  archivo sigue ahí.
- [ ] Passphrase incorrecta: rechazada sin montar nada.
- [ ] Borrar persistencia exige escribir `BORRAR` y es irreversible:
  pruébalo **solo** con la persistencia de prueba, sin datos reales.
- [ ] Honesto: los presets de Tails (marcadores, Thunderbird, etc.)
  **no** están replicados; si los esperabas, anótalo como límite, no bug.

### Tor — Mapa de Relays
- [ ] Globo 3D con relays **reales** del consenso (si Tor aún no
  bootstrap, debe decirlo claro, no inventar relays).
- [ ] Banner de ubicación en vivo (país de salida aproximado) se
  actualiza solo cada pocos segundos.
- [ ] **«Nueva identidad»** (NEWNYM): el país de salida puede cambiar;
  el guard no cambia (la app debe advertirlo).
- [ ] Relay **aleatorio** y relay **manual** por huella: solo para
  probar los diálogos de advertencia de anonimato; después pulsa
  **«volver a automático»** y confirma que queda automático.
- [ ] Rotación cada X minutos (p. ej. 10): se guarda y se respeta;
  rotación muy frecuente (<10 min) muestra advertencia.
- [ ] Puentes (obfs4/snowflake): solo si ya los configuraste en la
  Welcome Screen; la app nunca inventa direcciones de puente.
- [ ] Panel anti-ISP presente con explicación honesta (tu ISP ve que
  usas Tor salvo puentes; no promete invisibilidad total).

### Perfiles
- [ ] Aplica **Blindado**: rastreo apagado (cámara/mic/GPS/BT), firewall
  endurecido. Luego **Normal**: todo vuelve.
- [ ] Aplica **Lockdown** y **Anti-ISP** (snowflake si hay puente) sin
  errores; vuelve a Normal.
- [ ] Crea un perfil personalizado, guárdalo, aplícalo, expórtalo e
  impórtalo (JSON), bórralo.
- [ ] Si un paso del perfil falla, la app lo dice por paso (no finge
  éxito completo).

### Anti-Stingray
- [ ] Escaneo lista tus redes Wi-Fi con hallazgos (o «sin hallazgos»).
- [ ] Fija tu red de casa (**pin BSSID**); la guardia no te desconecta
  de tu red legítima.
- [ ] Botón **«Matar celular/WWAN»** sin errores (la Lenovo no tiene
  módem celular: se mata la superficie, no se «detecta» un IMSI catcher).
- [ ] La app declara su límite: sin SDR/módem **no** detecta stingrays
  celulares directamente; defiende contra evil twins Wi-Fi y rogue
  DHCP/DNS/ARP. Si promete más, foto: es sobreventa.
- [ ] Falsos positivos: si tu red tiene varios AP/mesh y salta alerta,
  anótalo con foto (dato para afinar heurísticas).

### Killswitch (+ log cifrado)
- [ ] Viene **apagado por defecto** (opcional). Ármalo desde la app.
- [ ] **PANIC** manual: red cortada al instante (nft drop-all + rfkill).
  **Restaurar** manual: la red vuelve; Bluetooth/WWAN quedan bloqueados.
- [ ] Configura el **log cifrado** (contraseña 12+; requiere
  persistencia desbloqueada para sobrevivir al apagado — sin ella la
  app debe advertirlo).
- [ ] Apaga **limpio**, arranca, desbloquea el log: muestra historial,
  duración armado y tiempo desde el apagado, y **no** se auto-activa.
- [ ] (Solo si Mario quiere) Apagado **sucio** con killswitch armado
  (mantén power): al arrancar y desbloquear el log debe detectar el
  apagado no limpio y auto-activarse. Anota el resultado.
- [ ] Con killswitch armado y Tor caído >30 s tras la gracia de boot
  (120 s), debe disparar pánico solo. (Opcional; tarda unos minutos.)

### Duress PIN ⚠️
- [ ] Configúralo **sin** borrado de persistencia primero (PIN 6–12
  dígitos). 5 intentos fallidos → bloqueo temporal de 15 min.
- [ ] Dispáralo solo sabiendo que: corta radios, bloquea sesión, limpia
  portapapeles y **apaga la máquina**. Debe pedir confirmación antes.
- [ ] Tras dispararlo, arranca normal y confirma que el sistema sigue
  íntegro y la persistencia (sin borrado activado) sigue ahí.
- [ ] **Nunca** actives el borrado de persistencia con datos que
  necesites: es crypto-erase irreversible. Es PIN a nivel app, no
  slot LUKS de arranque: la app debe decirlo.

### Metadatos (nueva)
- [ ] Toma una foto con el teléfono (con GPS si puedes), pásala a la
  Lenovo, **inspecciona**: muestra EXIF/GPS/autor/fechas reales.
- [ ] **Limpia** una copia: re-inspecciona y los metadatos ya no están;
  el archivo original no se toca sin que lo pidas.
- [ ] Archivo sin metadatos o formato no soportado: mensaje claro, sin crash.

### Contraseñas (nueva)
- [ ] Genera frase diceware (7 palabras por defecto): muestra entropía
  honesta en bits (12 bits/palabra) y **no guarda nada** en disco.
- [ ] Cambia palabras (4–12), separador, mayúscula aleatoria y dígito:
  la entropía se recalcula bien.
- [ ] Copiar al portapapeles funciona; al cerrar no queda rastro en
  recientes/historial.

### Verify (nueva)
- [ ] Verifica la propia `.img`/ISO descargada contra su SHA-256:
  veredicto OK en local, sin red.
- [ ] Cambia un carácter del hash esperado: debe dar **fallo**, no OK.
- [ ] Muestra SBOM/manifiesto si se los das y advierte que un
  `SHA256SUMS` sin firmar no prueba autenticidad (sin llave de
  release todavía: fail-closed honesto).

### Actualizaciones y Bienvenida (nuevas)
- [ ] **Bienvenida** abre y explica Normal vs Secure sin prometer
  «stable» ni anonimato absoluto.
- [ ] **Actualizaciones**: sin llave de release real debe fallar
  cerrada (deshabilitada con explicación), nunca instalar nada sin
  firma verificada. El flujo MOK guiado, si aparece, declara
  `protected=false`: enrolar la MOK hoy no autentica
  grub.cfg/cmdline/initrd/squashfs.

### Borrado Seguro (nueva)
- [ ] Crea un archivo de prueba, bórralo con la app (1 pasada):
  desaparece y la app confirma.
- [ ] `--dry-run`/vista previa (si la GUI lo expone) lista qué se
  borraría sin borrar nada.
- [ ] La advertencia SSD/flash es visible: sobrescribir en USB/SSD
  **no** garantiza borrar las celdas físicas (wear-leveling); la
  protección real es el cifrado. Si falta esa advertencia, foto.
- [ ] Nunca pruebes espacio libre sobre la persistencia con datos reales.

## 8. Amnesia y sellado (la promesa central)

- [ ] En Normal, crea un archivo en el escritorio, reinicia a Normal:
  el archivo **ya no está** (amnesia, salvo persistencia desbloqueada).
- [ ] Sin desbloquear persistencia, nada de sesiones anteriores
  (Wi-Fi guardado, historial) reaparece por sí solo.
- [ ] Con particiones cifradas provisionadas, Normal sigue sin pedir
  contraseña y sin montar BOOT/SYSTEM/persistencia.

## 9. Rendimiento y estabilidad (anota números)

- [ ] Tiempo encendido → Greeter (Normal): ____ s · (Secure): ____ s.
- [ ] Tiempo escritorio → Tor listo: ____ s.
- [ ] Control Center y Tor Mapa abren en <5 s sin congelar el escritorio.
- [ ] 30 min de uso mixto (navegar, apps, perfiles): sin cuelgues,
  sin ventilador desbocado, temperatura razonable.
- [ ] Apagado limpio desde el menú: apaga del todo, sin quedarse colgada.

## 10. Qué NO se prueba todavía (límites declarados)

No marques como fallo; son gates abiertos conocidos:

- **Secure Boot / MOK**: sin enrolar; si tu BIOS lo exige, anótalo,
  pero no se afirma soporte todavía (riesgo evil-maid abierto).
- **dm-verity + manifiesto firmado** en la ruta Secure: impuestos en
  código (verificación fail-closed antes de montar el squashfs, clave
  por instalación dentro del BOOT cifrado — no prueba origen oficial),
  pero esta hoja es su primera evidencia física; la clave offline de
  release y el anti-rollback autenticado siguen pendientes. No
  manipules SYSTEM de tu USB principal para «probar» el tamper: ese
  negativo va en QEMU o en una USB desechable.
- **TPM2**: sellado pendiente de enrolar en este hardware.
- **Actualizaciones firmadas**: backend listo pero **sin llave de
  release** → deshabilitado fail-closed; no hay página GUI aún.
- **nft/AppArmor**: primera validación real con netlink/parser es esta
  prueba en la Lenovo (en el VM de desarrollo no se pudo).
- Reproducibilidad entre hosts: compara el SHA-256 del artifact CI con
  el local si Mole te lo pasa; si difieren, anota ambos.

## 11. Soak de Wi-Fi (solo si tu tarjeta es RTL8821CE)

La Realtek RTL8821CE tiene reportes de congelamientos por ahorro de
energía. Si §3 dice RTL8821CE:

- [ ] Sesión continua ≥4 h con Wi-Fi activo y Tor navegando a ratos:
  sin caídas ni congelamiento total. Anota hora de inicio/fin y caídas.
- [ ] Si se congela: foto, hora, qué hacías, y si Ethernet te rescata.
- [ ] Si tu tarjeta es QCA9377, marca esta sección ⏭️ y anota «ath10k».

## 12. Qué fotografiar si algo falla

1. La pantalla exacta donde se detuvo (TTY, GRUB, Greeter o la app).
2. Qué entrada del menú elegiste y si era Normal o Secure.
3. El mensaje de error completo de la app (no recortes la foto).
4. Si el wizard falló: `marock-wizard.log` de la partición MAROCKESP (LABEL; PARTLABEL `MAROCK-ESP`).
5. Hora aproximada y qué hiciste justo antes (app, botón, cambio).
6. Nunca: contraseñas, PIN, frases de recuperación, datos personales.

## 13. Veredicto de la prueba

| Gate | ✅/❌ | Evidencia (foto/nota) |
|---|---|---|
| GRUB default Normal 10 s | | |
| Normal sin contraseña, datos sellados | | |
| Wizard TTY → SETUP COMPLETE | | |
| Secure pide contraseña, fail-closed | | |
| Wi-Fi + Tor + audio (Normal y Secure) | | |
| Bluetooth apagado al boot, vuelve apagado | | |
| 18 entradas GNOME abren | | |
| Secure arranca en layout real ESP+MAROCKLIVE+BOOT+SYSTEM (G-31) | | |
| Presencia: código solo en GUI/tty, nunca en notificación (G-04) | | |
| Wizard: avisos wipe completo/wear-leveling/espacio libre (G-32) | | |
| Wizard recovery=`s`: frase distinta y desbloquea Secure (§5) | | |
| Wizard persistencia=`s`: se crea y desbloquea en §7 | | |
| BORRAR físico en USB desechable → reintento sin reflashear (G-33) | | |
| Persistencia sobrevive reinicio, no auto-desbloquea | | |
| Killswitch panic/restore + log cifrado | | |
| Duress sin borrado dispara y apaga | | |
| Amnesia comprobada | | |
| Soak Wi-Fi (si RTL8821CE) | | |

Con esta hoja completa y fotos, el siguiente paso es cerrar gates
(MOK/Secure Boot, dm-verity impuesto, llave de firma, segunda
auditoría) antes de hablar de «stable» o de venderlo. Hasta entonces:
**0.3.0-experimental**, honesto y verificable.
