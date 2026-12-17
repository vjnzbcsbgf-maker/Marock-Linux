# Marock Linux 0.3.0-experimental — hoja de prueba de apps (Lenovo)

Para la imagen 0.3.0-experimental con la suite de apps GNOME (
el número de versión lo confirma Mario antes de publicar). Base Tails
7.19.1. Experimental, no auditada. Secure Boot **no** se afirma todavía
(falta enrolar la llave MOK). Imprime o ten esta hoja en el teléfono y
marca cada casilla; si algo falla, foto primero, reiniciar después.

## 0. Descarga, verifica, flashea

- [ ] Descarga el artifact de la corrida verde de GitHub Actions.
- [ ] Verifica SHA-256 contra `SHA256SUMS` antes de grabar
  (PowerShell: `Get-FileHash .\marock-*.img`).
- [ ] USB de **16 GB o más**, Rufus en **modo DD** (o balenaEtcher).
  Todo lo que haya en la USB se borra.
- [ ] Lenovo: UEFI como está, menú de arranque con **F12**, elige la USB.

## 1. Normal Mode: apps y wallpaper (sin tocar lo cifrado)

Deja que el menú GRUB cuente solo: el default es **Marock Linux (Normal
Mode)**, 10 s.

- [ ] Llega al Greeter y al escritorio sin pedir contraseña de boot.
- [ ] Wallpaper **ML** blanco gigante sobre fondo negro.
- [ ] Menú de aplicaciones: carpeta **Marock** con 12 entradas
  (Control Center, Firewall y Anti-Chupón, Red por App, Cámara y
  Micrófono, Cifrado, Persistencia Cifrada, Duress PIN, Tor — Mapa de
  Relays, Perfiles, Anti-Stingray, Killswitch y Espacio Persistente).
- [ ] **Bluetooth apagado** al arrancar (icono ausente/apagado;
  `rfkill list` en terminal si quieres evidencia).
- [ ] Wi-Fi conecta y Tor hace bootstrap (icono de Tor en verde).
- [ ] Audio funciona (video o tono de prueba).

## 2. Wizard de primer boot (solo USB nueva)

Reinicia, F12, elige **«Marock First-Boot Setup (TTY wizard)»**.

- [ ] Pantalla TTY antes del sistema; crea tu **contraseña única**
  (14+ caracteres, mejor frase de 20+; dos veces, sin eco).
- [ ] Recovery slot opcional (recomendado; guárdalo fuera de la USB).
- [ ] Persistencia opcional con su propia contraseña (puedes dejarla
  apagada y crearla luego desde la app).
- [ ] Escribe `CREATE`; provisiona BOOT + SYSTEM cifrados sin
  desconectar la USB. Termina en **SETUP COMPLETE** y se apaga.
- [ ] Si falla: foto de la pantalla exacta y guarda `marock-wizard.log`
  de la partición MAROCKESP. **No reintentes** si ya provisionó.

## 3. Secure Mode

- [ ] Elige **«Marock Linux (Secure Mode)»**: GRUB pide la contraseña en
  TTY **antes del menú y del sistema**.
- [ ] Contraseña correcta → Greeter → escritorio con wallpaper ML.
- [ ] Contraseña incorrecta (prueba una vez, a propósito): no arranca,
  sin shell de rescate. Apaga y entra con la buena.
- [ ] Normal Mode sigue entrando **sin** contraseña y sin ver los datos
  cifrados (requisito de Mario).

## 4. Checklist por app (en Secure o Normal, anota en cuál)

- [ ] **Control Center**: muestra modo, Tor, cámara/mic y totales
  Anti-Chupón sin errores.
- [ ] **Firewall y Anti-Chupón**: contadores se mueven al navegar;
  cambia a Secure y confirma que Tor sigue funcionando; vuelve a
  Normal si un portal cautivo te bloquea.
- [ ] **Red por App**: pon una app en «Sin red», ábrela y confirma que
  no conecta; devuélvela a Tor.
- [ ] **Cámara y Micrófono**: apaga ambos; abre una app que los use y
  confirma que no te ve ni te oye. GPS y Bluetooth apagados en el
  resumen anti-rastreo. Botón **«Matar Wi-Fi + Ethernet»**: la red cae;
  otro clic y vuelve.
- [ ] **Cifrado**: estado LUKS correcto; (opcional) añade passphrase de
  recuperación con tu contraseña actual.
- [ ] **Espacio Persistente (Marock)**: crea persistencia (passphrase
  propia 14+, tamaño a elegir), desbloquea, guarda un archivo en
  `Persistent/`, bloquea, reinicia, desbloquea y el archivo sigue ahí.
- [ ] **Tor — Mapa de Relays**: globo 3D con relays reales, banner de
  ubicación en vivo actualizándose, «Nueva identidad» cambia el país
  de salida, rotación a 10 min se guarda. **No fijes relay manual**
  salvo para probar el diálogo de advertencia; vuelve a automático.
- [ ] **Perfiles**: aplica **Blindado** (todo el rastreo se apaga),
  luego **Normal** (vuelve). Crea un perfil tuyo y bórralo.
- [ ] **Anti-Stingray**: escaneo lista redes con hallazgos; fija tu red
  de casa (pin BSSID); botón «Matar celular/WWAN» sin errores.
- [ ] **Killswitch**: ármalo, pulsa **PANIC** → red cortada al instante;
  **Restaurar** → red vuelve. Configura el **log cifrado** (contraseña
  12+), apaga limpio, arranca, desbloquea el log: muestra historial y
  tiempo desde el apagado. (La auto-activación tras apagado sucio se
  prueba solo si Mario quiere: armar + apagar a la fuerza.)
- [ ] **Duress PIN**: ⚠️ **pruébalo con cuidado**. Configúralo **sin**
  borrado de persistencia primero; dispáralo solo sabiendo que bloquea
  sesión, corta radios y **apaga la máquina**. Nunca actives el borrado
  con datos que necesites: es irreversible.

## 5. Qué fotografiar si algo falla

1. La pantalla exacta donde se detuvo (TTY, GRUB, Greeter o la app).
2. Qué entrada del menú elegiste y si era Normal o Secure.
3. El mensaje de error completo de la app (no recortes la foto).
4. Si el wizard falló: `marock-wizard.log` de MAROCKESP.
5. Hora aproximada y qué hiciste justo antes (app, botón, cambio).

Con eso se diagnostica sin adivinar. Sin foto, no hay evidencia.
