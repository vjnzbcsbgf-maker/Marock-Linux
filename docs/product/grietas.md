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

## P0 — Bloqueantes (no vender / no claim de seguridad sin esto)

### G-01. ESP sin autenticar: evil-maid captura la contraseña [código]
Sin MOK enrolada, `grub.cfg`/kernel/initrd de la ESP son texto plano
editable; un atacante con acceso temporal sustituye el prompt de
cryptodisk y captura la única clave (abre BOOT+SYSTEM por diseño).
Es R-01 del threat model. Cierre: ceremonia de clave real + enrolado
MOK probado en la Lenovo + UKI firmado verificado (`boot/uefi/`), o
renuncia explícita y visible en cada superficie de venta.

### G-02. dm-verity + manifiesto firmado no impuestos en Secure Mode [código]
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
