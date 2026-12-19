# Marock Linux — Registro de grietas (privacidad / seguridad / anonimato)

Auditoría de grietas restantes sobre todo el árbol, 2026-12-17.
Método: lectura de código/config de `apps/rootfs/`, instalador/initramfs,
boot/GRUB, firewall nft, build/CI y docs; contraste con
`THREAT_MODEL.md` (R-01…R-20), `audits/final-audit.md` (Gate P NO-GO) y
`docs/product/auditoria-producto.md`. No se repiten como "nuevas" las
grietas ya registradas: se enlazan y se añaden las encontradas aquí.

Etiquetas de evidencia: **[código]** verificado leyendo el árbol ·
**[sin evidencia]** diseñado/unit-testeado pero no probado en hardware
real · **[límite]** fuera de alcance declarado. Nada de esto autoriza
claims de "stable", "auditado" ni "más anónimo que Tails": el NO-GO
sigue vigente hasta cerrar P0 con evidencia.
---

## Estado tras la pasada de 95 agentes (2026-12-18, sin push)

Cerrado en código+tests (evidencia local/QEMU según cada punto; nada
de esto es «stable» ni «10/10»):

- **G-02 dm-verity impuesto en Secure**: el wizard genera árbol
  dm-verity (sin superblock, salt aleatorio) + manifiesto v2 firmado
  Ed25519 y `marock-secure-unlock` verifica firma+árbol completo
  fail-closed (poweroff, sin fallback a Normal ni a MAROCKLIVE)
  antes de exponer el squashfs verificado. La clave de firma es
  **por instalación** y vive dentro del BOOT cifrado: autentica
  SYSTEM contra quien lo escribe sin desbloquear BOOT, pero quien
  tenga la contraseña de arranque puede extraerla y re-firmar, y no
  prueba origen oficial. La clave offline de release de Mario sigue
  siendo el gate. Anti-rollback real (suelo autenticado) pendiente.
- **G-04 confirmación de presencia en agentd — REABIERTA por la
  auditoría 300 (ver § siguiente)**: el código de un solo uso (90 s,
  atado a acción+params+uid+pid) ya no basta como cierre si viaja por
  el bus de sesión. La entrega por notificación con peer/owner
  verificados **no** era un canal seguro (BecomeMonitor/eavesdrop del
  mismo uid); el código actual ordena GUI Marock verificada → tty y
  deja la notificación como aviso sin código, pero faltan test con
  bus real, actualización de los tests que aún esperan el canal
  viejo y evidencia en sesión GNOME real (Lenovo). No dar por cerrada.
- **G-05 init-bottom fail-closed en Secure**: si la capa de apps/
  blindaje no se instala completa, Secure apaga en bucle; Normal
  arranca con marcador `ARMOR-DEGRADED` inconfundible.
- **Backup**: cadena de symlinks cerrada (dir_fd+O_NOFOLLOW, preflight
  completo), wiring daemon (6 acciones, RESTAURAR/PODAR + presencia)
  y página GUI en Control Center; GNUPGHOME efímero para gpg root.
- **Duress PIN mínimo 6** unificado daemon/GUI/módulo; **boot_slots**
  en daemon y GUI (solo metadatos).
- **MOK**: flujo guiado con evidencia (`mok.py`); `protected` es
  siempre False hasta que exista cadena firmada por la MOK: enrolar
  no autentica grub.cfg/cmdline/initrd/squashfs. Secure Boot activado
  hoy autentica solo shim/GRUB/kernel de Tails. **G-01 sigue abierta.**
- **Firma de releases**: ceremonia offline documentada y tooling
  fail-closed con staging anti-TOCTOU (se valida y firma/verifica
  exactamente los bytes en copia privada). **G-03 sigue abierta**:
  no existe clave real; todo sigue sin firmar.
- Guard init-top: entradas Setup/Secure de la ISO y `break=` fallan
  cerradas (poweroff) en vez de arrancar Normal disfrazado.

Sigue requiriendo hardware/clave/auditoría externa: prueba física
Lenovo completa (wizard SETUP COMPLETE, Secure, Normal, BORRAR,
negativos), enrolamiento MOK + cadena firmada, ceremonia de clave
offline, auditoría externa y revisión legal. NO-GO stable/venta
sigue vigente.

## Corrección auditoría 300 (2026-12-18): tres hallazgos que reabren/añaden gates

Verificado leyendo el árbol tras los arreglos en curso de esta misma
pasada; donde el código ya cambió se dice, y donde falta evidencia
también. Ninguno autoriza «stable», «10/10» ni venta como producto.

### G-04 (reabierta, P0). El código de presencia viajaba en claro por el bus de sesión
`_deliver_confirmation` enviaba el código en el body de
`org.freedesktop.Notifications.Notify` sobre `/run/user/{uid}/bus` y
un comentario afirmaba que otros clientes de la sesión no podían
escucharlo. Falso: en el bus de sesión, `BecomeMonitor`/eavesdrop
está permitido al propio uid (política por defecto de `session.conf`;
`dbus-monitor --session` sin privilegios) y el rootfs no incluye
policy que lo restrinja. Autenticar bus y destinatario
(peer/owner) no detecta monitores. Ataque: un proceso uid 1000
comprometido se hace monitor, pide p. ej. `camera_set` o
`firewall_set normal`, captura el código y lo devuelve desde su
propio pid dentro de los 90 s — la atadura uid+pid+params le
favorece. Bypass completo sin presencia humana.
**Estado:** el código en árbol ya no entrega el secreto por el bus
(GUI Marock verificada primero, tty después, notificación solo como
aviso sin código, con guarda de que el aviso no contenga el código).
**Pendiente para cerrar:** (1) test con bus de sesión real que intente
`BecomeMonitor` como uid 1000 y pruebe que el código no es
capturable; (2) actualizar los tests que aún esperan el canal viejo
— al 2026-12-18 `test_channel_order_and_gui_gate` **falla** porque
espera `notification` con el código en el body, es decir, la suite
todavía codifica el comportamiento inseguro; (3) evidencia en GNOME
real en la Lenovo (tty de consola puede no ser visible desde la
sesión gráfica: si ningún canal entrega, debe fallar cerrado, nunca
volver a la notificación con código); (4) límite residual: un
atacante que lance la GUI real obtiene ventana, no auto-confirmación,
pero ptrace sobre su propio hijo GUI sigue siendo límite documentado.

### G-31 (nueva, P0). Secure moría en el layout real: UUID FAT corto de MAROCKLIVE rechazado
`block_installer_fallback` exigía `is_uuid` (8-4-4-4-12) sobre el
UUID de MAROCKLIVE, pero MAROCKLIVE es FAT32
(`mformat -F -v MAROCKLIVE -N 4d41524c`): blkid reporta el serial
corto `4D41-524C`. Resultado: rechazo siempre → `die` tras la
verificación completa → Secure nunca arrancaba en el layout real
provisionado (ESP+MAROCKLIVE+BOOT+SYSTEM en la misma USB). El test
enmascaraba el bug: su stub blkid devolvía un UUID largo
(`11111111-2222-…`) que una FAT nunca produce.
**Estado:** el código en árbol acepta el formato FAT `XXXX-XXXX`
(`is_fat_uuid`, sin ensanchar `is_uuid` que guarda los UUID LUKS/ext)
y lo escribe tal cual en `devices-already-tried-to-mount`, que es el
valor que live-boot compara vía blkid; bloquea además **todas** las
MAROCKLIVE presentes, no solo la primera.
**Pendiente para cerrar:** el stub ya devuelve `4D41-524C` y exige
éxito (suite instalador: 38 tests OK, 1 skipped, 2026-12-18); falta
re-ejecutar QEMU y el arranque Secure físico en la Lenovo con el
layout provisionado real. Sin eso es «arreglado en código+unit», no
probado en hardware.

### G-32 (nueva, P1). Remanencia en claro dentro de BOOT/SYSTEM/PERSIST en USB reutilizada
El resumen del wizard prometía que el espacio de BOOT/SYSTEM/PERSIST
«se sobrescribe», pero `wipe_partition_signatures` solo ponía a cero
los primeros y últimos 16 MiB. `luksFormat` no cifra sectores no
escritos: el interior conservaba plaintext anterior legible en crudo
sin la clave — peor en PERSIST, que el wizard nunca abre ni formatea
por dentro tras `luksFormat`. Distinto del espacio sin asignar fuera
de las particiones: esto era **dentro** de las particiones cifradas y
contradecía el texto mostrado antes de CREATE.
**Estado:** el código en árbol sobrescribe la partición completa con
ceros antes de `luksFormat` (con readback directo de
inicio/medio/fin y post-check de firmas), el resumen avisa del coste
en minutos en USB lenta y del límite honesto: sobrescritura lógica,
el wear-leveling flash puede retener celdas viejas inalcanzables; no
es garantía de borrado físico de una USB usada. Test de regresión
con patrón sembrado en el interior de una partición de 64 MiB:
**pasa** localmente (`test_wipe_overwrites_whole_partition_interior`).
**Pendiente para cerrar:** test QEMU sembrando patrón en el hueco
libre y verificando que no aparece en crudo tras provisionar (el
test unitario de interior ya pasa; QEMU no), tiempo
real de wipe en la Kingston/Lenovo, y decisión explícita sobre el
espacio sin asignar (~50 GiB pueden retener datos recuperables):
ofrecer borrado como opción o documentarlo antes de CREATE, nunca
prometerlo por defecto.

### G-33 (nueva, P1). Cobertura de BORRAR/validación: stubs sí, QEMU interrumpido no
La auditoría 300 encontró que `offer_interrupted_cleanup`,
`find_installer`, `validate_installer`, `revalidate_installer`,
`provision_partitions` y `free_mib` solo tenían asserts de texto y
que el único e2e era el camino feliz: la recuperación BORRAR —el
fallo real de la Lenovo 2026-12-17— nunca corría automatizada.
**Estado:** ya hay tests conductuales con stubs PATH
(blkid/parted/mount/…) en `tests/installer/test_installer_image.py`:
BORRAR feliz borra en orden, y marker presente, ESP ilegible,
partlabel ajeno, identidad cambiada o respuesta ≠BORRAR no llaman a
`parted rm`; etiquetas duplicadas rechazadas. Suite: 38 OK/1 skipped.
**Pendiente para cerrar:** modo QEMU `wizard-interrupted`
(provisionar a medias, reiniciar en Setup, teclear BORRAR y
completar), ramas recovery/persistence del wizard con respuestas
reales (hoy wizard-full teclea `n`/`n`), y la prueba física Lenovo.
Un stub verde no prueba timing de kernel/udev en hardware.

## P0 — Bloqueantes (no vender / no claim de seguridad sin esto)

### G-01. ESP sin autenticar: evil-maid captura la contraseña [código]
Sin MOK enrolada, `grub.cfg`/kernel/initrd de la ESP son texto plano
editable; un atacante con acceso temporal sustituye el prompt de
cryptodisk y captura la única clave (abre BOOT+SYSTEM por diseño).
Es R-01 del threat model. Cierre: ceremonia de clave real + enrolado
MOK probado en la Lenovo + UKI firmado verificado (`boot/uefi/`), o
renuncia explícita y visible en cada superficie de venta.

### G-02. dm-verity + manifiesto firmado no impuestos en Secure Mode [código]
> **Actualización 2026-12-18:** impuesto en código (ver «Estado tras la pasada de 95»); sigue sin evidencia física Lenovo ni clave offline de release. El texto siguiente es el hallazgo original.
Diseñados y unit-testeados (`encryption/authenticated-boot/`), pero el
camino Secure real (GRUB cryptodisk → initramfs keyfile → squashfs) no
verifica verity/manifiesto antes de montar. Cifrado ≠ autenticación:
quien escriba SYSTEM con la clave (o sustituya la partición entera por
otra LUKS con keyfile conocido) no es detectado. Cierre: gate en
initramfs fail-closed + test negativo de tamper en QEMU y Lenovo.

### G-03. Sin clave de firma Marock: descargas y updates sin autenticar [código]
`SHA256SUMS` sin firmar y `updates.py` falla cerrado porque no existe
`/etc/marock/release-key.pub` (correcto), pero eso significa que hoy
quien reemplace la descarga reemplaza también los hashes, y no hay
canal de actualización firmado operativo. Un producto de seguridad sin
updates caduca con el siguiente parche de Tails (R-18). Cierre:
ceremonia offline de Mario (`docs/product/updates.md`), huella
publicada por canal independiente, firma de sums/manifiesto por release.

### G-04. Cualquier proceso uid 1000 puede desarmar Marock vía agentd [código] — NUEVA
> **Actualización 2026-12-18:** confirmación implementada pero **reabierta** por el canal de notificación capturable vía BecomeMonitor (ver «Corrección auditoría 300»). El texto siguiente es el hallazgo original.
`marock-agentd` acepta uid 0 y 1000 sin confirmación por acción. Una
app/documento malicioso corriendo como `amnesia` (actor T8) puede, sin
que el usuario toque nada: `firewall_set normal`, `camera_set/mic_set/
bluetooth_set/gps_set enabled=true`, `network_kill_set false`,
`killswitch_restore/set`, `profile_apply`, fijar relays/país de salida
Tor, `persistence_erase` (con `confirm="BORRAR"`, que es un string
público en el código, no un secreto) y `duress_setup` para rearmar el
PIN. Las acciones con secreto (cambio de contraseña, unlock) sí exigen
la frase actual; las de "desproteger" no exigen nada. Cierre: acciones
destructivas/de-desprotección con confirmación interactiva fuera del
alcance del proceso solicitante (polkit con agente de la sesión, o
token de un solo uso mostrado en GUI y tecleado), y/o lista separada
"acciones seguras para uid 1000" vs "acciones que requieren presencia".
Mientras tanto, documentar que la frontera real es "código como
amnesia = puede desarmar las tools", igual que puede leer ~/Persistent
desbloqueado.

### G-05. Instalación de apps fail-soft también en Secure Mode [código] — NUEVA
> **Actualización 2026-12-18:** init-bottom fail-closed en Secure en código; falta evidencia física. El texto siguiente es el hallazgo original.
`0060-marock-apps` (init-bottom) registra el error y sigue booteando si
la copia de `/marock-rootfs` falla total o parcialmente. En Normal Mode
es la decisión correcta; en Secure Mode significa sesión sin firewall
Marock, sin Bluetooth-off, sin guards y sin aviso visible al usuario,
que cree estar blindado. Cierre: en `marock.mode=secure`, copia
incompleta = aviso en consola/Greeter o poweroff fail-closed (decisión
de Mario); como mínimo, marcador `/run/marock/apps-incomplete` que el
dashboard muestre en rojo y que el posture score castigue a 0.

### G-06. Nada de la capa Marock está probado en hardware real [sin evidencia]
Wizard+Secure solo en QEMU/OVMF (base 7.19; ni siquiera re-ejecutado
e2e en 7.19.1), GUIs nunca vistas corriendo (VM sin Gtk), reglas nft
nunca validadas con netlink real, perfil AppArmor nunca parseado por
`apparmor_parser` ni confirmado con `aa-status` (y ojo: perfil sobre
un script Python — hay que verificar que realmente se adjunta al
proceso y no solo al intérprete), sandbox systemd de agentd
(`ReadWritePaths` + `PrivateMounts=no`) nunca ejercitado: si rompe
persistence/modprobe, las tools fallan en silencio y el usuario queda
desprotegido creyendo lo contrario. Cierre: hoja
`docs/prueba-apps-0.3.0.md` ejecutada en la Lenovo con fotos, captura
de egreso host-side (tcpdump en el router/AP) en Normal y Secure, y
`aa-status`/`systemctl status` archivados como evidencia.

---

## P1 — Graves (cerrar antes de beta pública)

### G-07. Restore de backup: cadena de symlinks escapa del staging [código] — NUEVA
`backup.py._safe_member` valida cada symlink por separado, pero no las
cadenas: `a -> b`, `b -> ..` pasa la validación individual (el destino
normalizado de `b` es `.`) y un miembro posterior `a/evil` escribe
fuera del staging, saltándose además la detección de colisiones y el
`confirm="RESTAURAR"`. Igual en el move final: un directorio symlink
preexistente en el destino redirige `os.replace` fuera de la
persistencia. Y el manifiesto tar se lee sin límite de tamaño
(`fh.read()`), sin tope de bytes totales/miembros: un backup hostil
llena la persistencia o la RAM. Cierre: en `sink`, rechazar escribir a
través de cualquier componente symlink del staging; en el move,
verificar padres del destino sin symlinks; topes de tamaño/miembros;
tests con tar hostil artesanal. (No tocado aquí: `backup.py` estaba en
edición concurrente durante la auditoría.)

### G-08. Canal DHCP en el firewall Secure [código]
La cadena output acepta `skuid 0 udp sport 68 dport 67` sin límite de
destino ni tamaño: cualquier proceso root (o daemon comprometido)
puede exfiltrar payload arbitrario en UDP/67 hacia la LAN/ISP saltándose
el default-deny; la cadena input acepta `sport 67 dport 68` de
cualquier origen (inyección rogue-DHCP llega a NM; la detección es de
Anti-Stingray, heurística). Cierre: limitar tamaño (`meta length`),
destino broadcast/servidor conocido cuando sea posible, y documentar
que root siempre puede exfiltrar (la defensa real es que nada corra
como root salvo daemons acotados).

### G-09. Cámara/micrófono/ubicación encendidos por defecto [código]
Solo Bluetooth nace apagado. Cámara y micrófono funcionan hasta que el
usuario usa el switch (blacklist en runtime, no estática), y
geoclue/iio-sensor-proxy corren hasta `gps_set off` (dconf solo apaga
el flag de GNOME). Para un producto "blindadísimo", el default seguro
es OFF y encender explícito, como Bluetooth. Cierre: blacklists
estáticas + mask por defecto, switches GUI para encender, reboot
vuelve a OFF. Tradeoff: videollamada requiere un clic previo; es el
precio correcto.

### G-10. Anonimato: las tools pueden encoger el anonymity set [código]
Fijar relay/país, rotación frecuente, perfiles "ubicación cambiante" y
bridges reducen anonimato y pueden fingerprintar; está advertido en
GUI/docs y los defaults son automáticos (bien), pero el perfil
precargado y el mapa 3D invitan a tocar. Además: wallpaper ML, apps
Marock y NM hardening hacen la máquina distinguible en LAN de un Tails
stock (tradeoff aceptado de marca/control; el fingerprint de Tor
Browser no se toca, bien). Cierre: mantener defaults, advertencias
antes de aplicar (ya), y nunca persistir pins de relay entre sesiones
sin aviso; medir con captura que Normal Mode no emite nada que Tails
stock no emita (salvo lo documentado).

### G-11. DoH y DNS "por Tor" dependen de la app [código/límite]
El firewall bloquea 53/853/5353/5355 en Secure, pero DoH en 443 es
indistinguible de HTTPS: una app puede resolver por DoH a través de
Tor (el resolver ve consultas ligadas al circuito) o, en Normal Mode,
contar con que Tails fuerce Tor. No hay bloqueo posible por puertos.
Cierre: documentado (ya en el .nft); considerar lista de resolvers DoH
conocidos en lockdown con aviso de falsos positivos. No prometer
"DNS siempre por Tor" sin este matiz.

### G-12. Persistencia Marock sin presets y unlock post-login [código]
La app modificada no replica los presets de Tails (bookmarks,
Thunderbird, etc.) y desbloquea tras login, no en Greeter: el usuario
puede creer que su persistencia Tails "desapareció" o guardar datos
fuera de `~/Persistent` que se pierden. Riesgo de pérdida de datos y
de guardar secretos en sitios amnésicos creyéndolos persistentes.
Cierre: aviso en la app y manual (parcialmente hecho), presets o
migración guiada antes de vender.

### G-13. USBGuard: presente-al-boot = confiado [código/límite]
`PresentDevicePolicy=allow` (necesario para boot stick/teclado) deja
pasar BadUSB enchufado antes de encender y no deshace la enumeración
pre-daemon. Documentado en `rules.conf`; cierre real: ninguno en
software — instrucción al usuario de bootear sin periféricos no
confiables y, a futuro, aprobación por puerto/serial en persistencia
cifrada.

### G-14. Keyfile SYSTEM y secretos en RAM sin wipe garantizado [código/límite]
El keyfile vive en el initrd cpio en RAM; `shred` en tmpfs/initramfs
no garantiza borrado físico de páginas (init_on_free ayuda al liberar).
Cold-boot/DMA con la máquina encendida o recién apagada queda fuera
[T10/límite], pero conviene: `mem_sleep` nunca, shutdown con wipe de
RAM tipo Tails verificado en la Lenovo, y no prometer anti-forense
con equipo encendido.

---

## P2 — Medias

- **G-15. Anti-Stingray sin SDR** [límite]: no detecta IMSI catcher
  celular; defensa = matar WWAN + anti evil-twin Wi-Fi heurístico con
  falsos positivos en mesh. Nunca venderlo como "bloqueo de
  Stingrays" a secas.
- **G-16. Duress app-level** [código]: no es slot LUKS ni decoy;
  sesión sin persistencia = PIN efímero; hash en persistencia stock en
  claro (solo hash PBKDF2 600k, ok) pero su mera presencia revela que
  Marock se usa. Lockout con fsync ya mitiga reset por corte.
- **G-17. Killswitch depende de persistencia desbloqueada** [código]:
  sin ella el log cifrado no sobrevive y la auto-reactivación tras
  apagado no limpio no ocurre; reloj aproximado pre-Tor afecta
  elapsed. Documentado; la GUI debe decirlo antes de armar.
- **G-18. Alertas/estado legibles por otros procesos** [código]:
  `alerts.json` y estado de privacidad 0644 en /run: cualquier proceso
  local aprende SSID/BSSID, postura y horarios. Bajar a 0640 grupo
  amnesia donde la GUI lo permita; SSID en notificaciones/journal
  también es metadato de ubicación.
- **G-19. `--skip-pgp` en fetch-verify** [código]: existe flag para
  saltar OpenPGP (SHA/IDF siguen). Que CI/release nunca lo use y que
  el manifiesto lo registre (ya); considerar exigir variable de
  entorno explícita además del flag.
- **G-20. CI: actions por tag, no por SHA; contenedor sin digest**
  [código]: `actions/checkout@v4` etc. y `debian:trixie` móviles =
  supply-chain. Pin por SHA/digest en workflow v2 (Mario pega).
- **G-21. Normal Mode sin hardening de cmdline** [código, por diseño]:
  indistinguibilidad vs lockdown/iommu/init_on_free. Decisión válida;
  que la GUI muestre el modo real y no sugiera blindaje en Normal.
- **G-22. Metadatos de particiones visibles en Normal** [límite]:
  labels/UUID LUKS revelan que hay Marock cifrado aunque no se abra.
  Inherente a LUKS; no prometer denegabilidad plausible.
- **G-23. TCP timestamps / fingerprint LAN** [código]: no se tocan
  (stock Tails tampoco); cambiarlos distingue de Tails. Decidir con
  captura comparativa, no por intuición.
- **G-24. `hidepid` no aplicado** [código, documentado en sysctl]:
  procesos visibles entre usuarios; ptrace_scope=2 mitiga. Añadir
  remount /proc hidepid=2 con test de regresión GNOME/polkit.
- **G-25. io_uring / user namespaces abiertos** [código]: superficie
  de exploits del kernel; `unprivileged_userns` lo necesitan
  marock-run (fallback) y sandboxes. Evaluar `kernel.io_uring_disabled`
  y no cerrar userns sin medir qué se rompe.

## P3 — Higiene

- **G-26.** `__pycache__/*.pyc` por todo el árbol y scratch
  (`boot/uefi/.scratch/`, `encryption/tpm2/.tmp/` con imagen LUKS de
  test): no deben viajar en snapshot/release. `.gitignore` reforzado
  en esta auditoría; falta limpieza del árbol y gate en CI.
- **G-27.** Versión inconsistente (0.1.0-prototype / 0.2.0 / 0.3.0)
  entre config, instalador, daemon y tags: unificar antes de firmar
  nada (ver release-engineering.md).
- **G-28.** SBOM sin inventario dpkg completo del squashfs y licencias
  `NOASSERTION`: completar desde la imagen verificada antes de vender.
- **G-29.** Firmware no-libre: licencias de redistribución comercial
  sin revisar por blob (licensing.md §5) — gate legal, no técnico.
- **G-30.** Sin proceso de divulgación de vulnerabilidades con buzón
  ni SLA de parcheo tras release de Tails: definir antes de beta.

---

## Verificado limpio en esta pasada [código]

- Sin `shell=True`, `os.system`, `eval/exec` ni `pickle` en código de
  producción; subprocess siempre argv-list. Secretos por keyfile 0600
  o stdin, nunca argv/cmdline; redacción de secretos en logs de agentd.
- LUKS2: BOOT PBKDF2 2M iter. (GRUB) + Argon2id 512 MiB t=4; SYSTEM
  Argon2id con keyfile aleatorio 64 B dentro de BOOT; gate de entropía
  `/dev/random` en el wizard; passphrase ≥14 con denylist.
- Firewall Secure: default-deny, categorías antes que established,
  ct-mark para no heredar flujos clearnet de Normal, anti-spoofing
  loopback, forward drop. Anti-Chupón solo contadores, sin
  ACCEPT/REDIRECT (sin evasión de facturación).
- NM: MAC aleatoria con OUI preservado, sin hostname en DHCP, DUID/
  client-id estables por boot/conexión, mDNS/LLMNR/LLDP off, sin
  connectivity check. Tor: SafeLogging, ClientOnly, sin pinning por
  defecto, bridges nunca inventados.
- Amnesia: journal volátil, coredumps off por 4 capas, swap/zram off,
  /tmp y /var/tmp tmpfs nosuid/nodev/noexec, lid=lock sin suspend.
- Fetch de Tails: IDF + SHA-256 pin + OpenPGP con fingerprint pin,
  fail-closed ante re-release upstream.

## Arreglos triviales aplicados en esta auditoría

1. `.gitignore`: `**/.scratch/`, `**/.tmp/`, `*.log.enc`,
   `marock-wizard.log`, `killswitch.log.enc` (G-26).
2. dconf: `show-full-name-in-top-bar=false`.
3. (torrc `WarnPlaintextPorts` propuesto y retirado: el archivo estaba
   en reescritura concurrente — otro agente retiró `WarnUnsafeSocks`
   por inválido en Tor 0.4.9.18; reevaluar con `tor --verify-config`.)

Todo lo demás queda como registro priorizado: P0 antes que cualquier
claim, P1 antes de beta, y cada cierre con evidencia en hardware,
no solo con tests unitarios.
