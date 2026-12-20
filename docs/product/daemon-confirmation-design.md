# Confirmación interactiva de `marock-agentd` — auditoría y diseño no cosechable

**Estado: NO-GO para afirmar «confirmación de presencia no cosechable».
G-04 sigue abierta.** Auditoría de código del 2026-12-19 sobre
`apps/rootfs/usr/local/sbin/marock-agentd` (3.088 líneas),
`apps/rootfs/usr/local/lib/marock/confirm.py`, las GUI que lo usan y los
módulos delegados. Sin evidencia en GNOME/Lenovo real en esta pasada:
todo lo de abajo es lectura de código + la suite existente
(`tests/apps/test_agentd_confirmation.py`: 24 tests, OK), que — como se
detalla en §5 — no cubre los huecos principales.

Veredicto en una frase: el mecanismo actual (código de un solo uso,
90 s, atado a acción+params+uid+pid+starttime, nunca por el bus de
sesión) es un buen freno contra un proceso uid-1000 *pasivo*, pero
(a) hay acciones destructivas/de exfiltración que no pasan por él,
(b) una acción declarada confirmable en realidad no se desafía, y
(c) el código sí entra en un proceso uid-1000 (la GUI verificada), de
donde un proceso del mismo uid que controle esa GUI — su padre, vía
ptrace posterior al chequeo, accesibilidad o un diálogo falso — puede
cosecharlo. «No cosechable» exige que el secreto nunca entre en la
sesión uid-1000 (§6), no endurecer más la entrega actual.

## 1. Modelo de amenaza y alcance

- **Atacante en alcance:** cualquier proceso como uid 1000 (`amnesia`)
  en la sesión viva — app comprometida, script del usuario engañado,
  binario descargado. Puede conectar a `/run/marock/agent.sock`
  (0660, grupo `amnesia`), monitorizar el bus de sesión
  (`BecomeMonitor`/eavesdrop, permitido por el `session.conf` por
  defecto), lanzar las GUI reales de Marock como hijas, mostrar
  diálogos propios indistinguibles y leer/escribir todo lo del uid.
- **Fuera de alcance:** root (si el atacante es root, el daemon ya no
  es frontera; por eso el llamante uid 0 no se desafía, a propósito),
  kernel/firmware, acceso físico con la sesión desbloqueada, y la
  persona tecleando el código donde no debe *tras* ver un resumen
  fiel de la acción (eso es consentimiento, no cosecha; el problema
  actual es que el resumen no es fiel, §4.3).
- **Activo a proteger:** que desproteger o destruir requiera a la
  persona presente y enterada de *qué* exactamente, no solo a un
  proceso de su uid. Las palabras públicas (`BORRAR`, `RESTAURAR`,
  `PODAR`) son guardas anti-clic, nunca autorización: cualquier
  proceso las conoce.

## 2. Inventario: las 77 acciones y su clase real

`ACTIONS` tiene 77 entradas; `CONFIRMABLE_ACTIONS` 28
(agentd:1846); `READONLY_ACTIONS` 28; quedan 21 mutantes no
confirmables. La clase *efectiva* hoy, no la declarada:

### 2.1 Desafiadas de verdad (27 de las 28 declaradas)

Solo en la dirección desprotectora/destructiva; la dirección
protectora no se desafía (correcto: no debe haber fricción para
cerrar): `firewall_set` (solo bajada de rango), `camera_set`,
`mic_set`, `gps_set`, `bluetooth_set` (solo `enabled=true`),
`killswitch_set` (solo `enabled=false`), `network_kill_set` (solo
`killed=false`), `stingray_guard_set` (solo desactivar guardia o
autodesconexión), `tor_set_rotation` (solo `minutes=0`, ver §3.5),
`update_set_channel` (solo `experimental`), `tor_set_exit_country`,
`tor_set_entry_country`, `tor_exclude_country` (solo fijar país;
limpiar con `null` no), y siempre: `persistence_erase`,
`persistence_create`, `duress_setup`, `killswitch_restore`,
`killswitch_apply_boot_decision`, `killswitch_log_setup`,
`profile_apply`, `profile_delete`, `tor_set_exit_relay`,
`tor_set_entry_relay`, `tor_random_relay`, `tor_set_bridges`
(incluso `off`: sobre-confirmación menor), `backup_restore`,
`backup_prune`.

La 28.ª, `identity_delete`, está en la lista y en `_CONFIRM_REASONS`
pero **no tiene rama en `_confirmation_reason`** (agentd:1898–2004):
cae al `return None` final y se ejecuta sin reto (§3.1).

### 2.2 Autenticadas por un secreto vigente (sin reto, defendible)

`boot_password_change`, `recovery_add` (exige la passphrase actual),
`persistence_unlock`, `persistence_change_passphrase`,
`identity_unlock`, `killswitch_log_unlock`, `duress_trigger`
(PIN + rate-limit propio 5/5 min). Conocer el secreto *es* la
presencia; el riesgo residual es cosecha del secreto por diálogo
falso y quemado del presupuesto global de intentos
(`SECRET_LIMITER` 10/5 min compartido: un proceso uid-1000 puede
agotarlo y denegar desbloqueos legítimos durante 5 min; duress está
exento a propósito). `duress_setup` además se desafía, bien: crear/
cambiar el PIN no debe bastar con conocer el anterior.

### 2.3 Protectoras / emergencia (sin reto, a propósito, con coste)

`killswitch_panic`, `cellular_kill`, `network_kill_set(killed=true)`,
`persistence_lock`, `tor_new_identity`, `tor_restart`,
`tor_clear_node_prefs`, `killswitch_test` (dry-check, clasificada
readonly). Un proceso uid-1000 puede abusar de ellas como DoS de
disponibilidad (cortar red/celular, bloquear persistencia en uso,
reiniciar Tor), nunca para desproteger. Es el intercambio correcto
para pánico, pero debe documentarse como tal: «sin confirmación»
aquí significa «cualquiera en tu sesión puede cortarte la red».

### 2.4 Solo lectura (28)

`status`, `antichupon_stats`, `appnet_list`, `tracking_status`,
`encryption_status`, `boot_slots`, `duress_status`,
`persistence_status`, `backup_status`, `backup_verify`,
`backup_list`, `tor_status`, `tor_circuits`, `tor_relays`,
`tor_location`, `tor_isp_status`, `profile_list`, `identity_list`,
`stingray_scan`, `stingray_status`, `cellular_status`,
`killswitch_status`, `killswitch_log_status`, `killswitch_test`,
`network_kill_status`, `update_status`, `update_check`,
`update_verify_artifact`. Matices: `update_check` escribe el fichero
de estado y sale por Tor (no es readonly pura; está fuera de
`MUTATION_LOCK` a propósito para no bloquear el pánico),
`backup_verify`/`backup_list` son oráculos de passphrase acotados
por `SECRET_LIMITER`, y `tor_location`/`tor_isp_status` revelan
información de red a cualquier proceso uid-1000 (aceptable en el
modelo, pero no «gratis»).

### 2.5 Mutantes sin reto que no deberían estarlo (§3)

`identity_delete` (declarada, no aplicada), `backup_create`,
`appnet_set`, `profile_save`, `profile_save_current`,
`stingray_pin`, `stingray_unpin`, `identity_create`,
`stingray_guard_check` (puede disparar autodesconexión: protectora),
más los desajustes de dirección de §3.5.

## 3. Hallazgos

### 3.1 P0 — `identity_delete` se ejecuta sin presencia

`CONFIRMABLE_ACTIONS` y `_CONFIRM_REASONS` la incluyen, pero
`_confirmation_reason` no tiene rama para ella: devuelve `None`,
`handle_request` (agentd:2805) la trata como dirección benigna,
despoja `challenge_id`/`confirm_code` y despacha. Lo único que exige
`identities.delete()` es `confirm="BORRAR"`, palabra pública que la
propia GUI rellena como constante tras su diálogo
(`marock-identities`:99-100). Un proceso uid-1000 borra la vault y
el home aislado de cualquier identidad con una línea JSON. Agravante:
`marock-identities` **no está en `MAROCK_GUI_BINARIES`**
(agentd:2157), así que ni siquiera cuando se arregle la rama recibirá
el código por GUI: caerá a tty. Y el test que la «cubre»
(`tests/apps/test_lenovo_ci27_root.py`) solo comprueba que la cadena
`"identity_delete"` aparece en el texto de `CONFIRMABLE_ACTIONS`:
falsa garantía por grep.

### 3.2 P0 — `backup_create` exfiltra sin presencia ni secreto vigente

`backup_create` no está en `CONFIRMABLE_ACTIONS` y no pide ningún
secreto *vigente*: el llamante elige `dest_dir` (confinado a
`/media/amnesia/<volumen>`) y la credencial *nueva* — passphrase
conocida por él o, peor, un `recipient` age cuya clave privada tiene
él. Con la persistencia desbloqueada y un volumen montado, cualquier
proceso uid-1000 obtiene una copia cifrada-para-él de
`/live/persistence/marock` completa, legible fuera de la sesión, sin
que la persona teclee nada. Es la acción de exfiltración más limpia
del daemon y hoy es de las menos protegidas. Debe desafiarse siempre
(y el resumen debe mostrar destino y destinatario/huella, §6.3).

### 3.3 P1 — `appnet_set(mode="tor")` desprotege sin reto

Los modos son `tor`/`nonet` (sin `direct`, bien). Pero pasar una app
de `nonet` a `tor` borra el override que le cortaba la red: es la
dirección desprotectora, y `appnet_set` no es confirmable. La suite
incluso lo codifica como benigno (`BENIGN` en
test_agentd_confirmation.py:101). Desafiar `mode="tor"` cuando existe
override `nonet` (o siempre: es infrecuente).

### 3.4 P1 — Perfiles: sobrescritura libre + aplicación atada solo al nombre

`profile_save`/`profile_save_current` sobrescriben cualquier perfil
custom existente sin reto. `profile_apply` sí se desafía, pero la
huella del reto ata solo `{"name": ...}`: entre emisión y
verificación (90 s) un proceso uid-1000 puede sobrescribir ese
perfil con settings desprotectores (firewall `normal`, cámara/mic
on, bridges, relay aleatorio) y el código que la persona teclea para
«aplicar Casa» aplica otra cosa. Además `_profile_ctx`
(agentd:1273) llama a las `act_*` directamente, saltándose
`_confirmation_reason` de cada sub-acción: la única puerta es el reto
de `profile_apply`, atado a un nombre mutable. Arreglo: atar el reto
al hash del contenido del perfil + mostrar el diff de postura en el
resumen; desafiar la sobrescritura de un perfil existente.

El mismo patrón de sustitución de objeto afecta, en menor grado, a
`backup_restore` (ata ruta+credencial, no el hash del archivo: el
fichero en el volumen puede cambiarse entre emisión y verificación),
`backup_prune` (ata destino+`keep`, no la lista de candidatos a
borrar), `profile_delete`/`identity_delete` (nombre reutilizable
tras borrar/recrear) y `killswitch_restore` (sin params: un pánico
*nuevo* posterior a la emisión puede deshacerse con el código viejo
dentro de su ventana). La huella debe atar el *efecto canónico y la
identidad del objeto* (§6.3), no solo los params crudos.

### 3.5 P2 — Direcciones mal calibradas

- `tor_set_rotation`: solo `minutes=0` se desafía; `minutes=1440`
  (24 h, máximo aceptado) desactiva la rotación en la práctica para
  toda la sesión sin reto. Desafiar por encima de un umbral (p. ej.
  >60) o cualquier aumento sobre el valor vigente.
- `tor_set_bridges(mode="off")` se desafía siendo la dirección
  protectora en muchos contextos: fricción que entrena a aprobar sin
  leer. Calibrar por estado vigente, no por valor absoluto, donde el
  estado sea legible de forma fiable (como ya hace `firewall_set`
  con el rango; ojo: `firewall_mode()` lee el fichero de modo, no el
  ruleset nft vivo — si divergen, la dirección calculada miente).
- `stingray_pin` fija la confianza en los BSSID actuales de un SSID
  (y lo persiste en la copia en persistencia) y `stingray_unpin`
  borra ese ancla: ambas sin reto. Fijar confianza en un AP es
  desproteger; desafiar ambas.
- `identity_create` sin reto permite *squatting* de nombres (crear
  «Trabajo» con passphrase del atacante antes que la persona:
  confusión futura, no borrado). Menor; desafiar o al menos registrar.

### 3.6 P1 — El canal GUI es cosechable por diseño actual

Cuando el peer se verifica como GUI Marock, el código viaja **en la
respuesta del socket a ese proceso uid-1000** (agentd:2106-2109) y
`confirm.py` lo muestra en un `Gtk.Label` para teclearlo en el entry
contiguo. La verificación del peer es extensa y buena (exe =
python3 del sistema root-owned, `-I` obligatorio, argv fijado a la
allowlist, entorno sin `LD_*`/`PYTHON*`/módulos Gtk, sin
usercustomize/.pth, `TracerPid=0`, script root-owned no escribible,
estabilidad starttime+cmdline+environ entre dos lecturas), pero
autentica *qué binario* es, no *quién lo controla*:

1. **Padre que traza después.** El propio código lo admite: ptrace
   del hijo GUI tras el chequeo queda como límite documentado. Un
   proceso que lanza la GUI real puede adjuntarse (relación
   padre-hijo, típicamente permitida incluso con yama scope=1) y
   leer el código de memoria, o conducir la GUI.
2. **Accesibilidad / captura en la sesión.** El código se renderiza
   como texto en una ventana de la sesión uid-1000: superficie
   AT-SPI (si a11y está activo, otro proceso del uid puede leer el
   árbol de widgets y activar controles) y captura de pantalla
   según compositor. No probado en esta pasada en GNOME real; es
   exactamente la prueba que G-04 exige antes de afirmar nada.
3. **Diálogo falso (cosecha por la persona).** Si el atacante inicia
   el reto desde un proceso no-GUI, el código va a la tty y la
   notificación sin código avisa; pero el reto está atado a *su*
   pid, así que solo necesita que la persona teclee el código en un
   entry *suyo* que imite al de Marock. El diseño actual entrena a
   «teclea el código que veas en la ventana que te lo pida», y esa
   ventana puede ser del atacante. Ídem con el código mostrado en la
   GUI real: nada impide a un diálogo falso pedirlo «para confirmar».
4. **`exec` tras la emisión.** La verificación ata pid+starttime,
   que sobreviven a `execve`: el proceso verificado como GUI puede
   convertirse en otro binario y responder el reto. `_verify_challenge`
   no re-verifica identidad GUI/exe.
5. **Resumen insuficiente para consentir.** El diálogo muestra
   acción + motivo genérico («aplicar un perfil», «fijar un relay de
   salida Tor»), no los parámetros: qué perfil y con qué postura,
   qué fingerprint/país, qué ruta de backup, firewall de qué a qué,
   qué identidad. La atadura criptográfica a params protege contra
   *cambiar* la acción, pero la persona no puede detectar que la
   acción emitida no es la que ella pidió (p. ej. reto iniciado por
   el atacante en una GUI que él lanzó, código tecleado por la
   persona que cree estar confirmando lo suyo). Sin resumen fiel no
   hay consentimiento informado, solo presencia.

### 3.7 P2 — Canal tty y notificación: correctos, con fugas menores

- El código **nunca** va por el bus de sesión y la alerta sin código
  verifica peer del bus (exe + cgroup `user@<uid>.service` +
  `dbus.service`) y dueño de `org.freedesktop.Notifications`
  (gnome-shell) antes de enviar: bien, y hay test con bus real y
  `BecomeMonitor`. Pero la alerta sí filtra acción+motivo+momento a
  cualquier monitor del bus: metadato útil para temporizar un
  diálogo falso (§3.6.3). Considerar alerta genérica sin acción.
- `_write_tty` escribe en la VT activa o `/dev/console`: en sesión
  Wayland la VT está en modo gráfico y el texto puede no verse hasta
  cambiar de VT (usabilidad), y queda en el scrollback de la VT tras
  caducar (higiene: no se limpia). No es legible por uid-1000 vía
  `/dev/vcsa` en una instalación normal, pero es un secreto impreso
  en un sitio persistente a la vista física.
- Sin canal = `confirmation_unavailable`, fail-closed. Bien. Sin pid
  de peer (llamada interna) también. Bien.

### 3.8 P2 — Fatiga y denegación del propio mecanismo

- Emisión limitada (3/acción/5 min, 10 global/5 min) y cada emisión
  nueva invalida el reto anterior de la misma acción+uid: un proceso
  uid-1000 puede quemar el presupuesto (el contador se registra
  antes de comprobar capacidad y antes de entregar; si la entrega
  falla, el presupuesto ya se gastó) y denegar confirmaciones
  legítimas 5 min, o invalidar repetidamente el reto que la persona
  está a punto de teclear. Fail-closed para seguridad, pero es un
  DoS de la función de seguridad y un entrenador de fatiga
  («otra vez el código, teclea y listo»).
- Intentos: 3 por reto; un intento con atadura incorrecta destruye
  el reto de inmediato. Quien aprenda un `challenge_id` puede quemar
  el reto ajeno (el id solo va al iniciador, así que exige ya estar
  en la GUI o ser el iniciador).
- No hay cooldown tras denegar/cancelar ni coalescencia de retos
  idénticos: el atacante puede re-pedir hasta agotar el límite,
  cada vez con su aviso.

### 3.9 Lo que está bien y debe conservarse

Peer-creds por conexión y una petición por conexión (el fd no puede
heredarse a otro proceso conservando identidad); allowlist estricta
de acciones y de parámetros por acción; JSON estricto (sin duplicados
ni NaN); código de 8 símbolos de alfabeto de 31 (~39,6 bits) con
`secrets`, TTL 90 s monótono, 3 intentos, un solo uso (se borra
antes de ejecutar: si la acción falla, código nuevo); huella de
params y digest del código con HMAC y clave por arranque (los params
con PIN/passphrase no son fuerza-bruteables desde un volcado);
comparaciones en tiempo constante; normalización del código
(mayúsculas/sin separadores) sin reducir entropía útil; redacción de
secretos en logs/errores; rate-limits de emisión, mutación y
secretos; serialización de mutaciones con carril de emergencia que
no se encola tras un LUKS lento; dirección protectora sin fricción;
root sin reto como decisión explícita; y la regla de oro ya
cumplida: **ningún secreto por el bus de sesión**.

## 4. Por qué «más endurecimiento de la entrega» no basta

El defecto estructural es que el secreto de presencia se *muestra
dentro* de la sesión que se quiere distinguir de la persona, y se
*devuelve* a través de un proceso de esa sesión. Todo canal dentro
de uid-1000 (GUI verificada, notificación, portapapeles, a11y) es
legible o imitable por el atacante del modelo; todo código que la
persona teclea en una ventana de la sesión es cosechable por una
ventana falsa. Verificar el binario GUI sube el coste (hay que
lanzar/trazar/conducir la GUI real) pero no cambia la clase: sigue
siendo «un proceso uid-1000 puede acabar conociendo o usando el
código». La afirmación vendible hoy es «freno fuerte contra malware
pasivo y clics accidentales», no «presencia no cosechable».

## 5. Huecos de test que permitieron lo anterior

- `PROTECTED` (test_agentd_confirmation.py:51) no incluye
  `identity_delete`, `backup_restore`, `backup_prune` ni
  `firewall_set` en la tabla principal; `BENIGN` codifica
  `appnet_set(tor)` como benigno. Nada obliga a que
  `CONFIRMABLE_ACTIONS` ⊆ ramas de `_confirmation_reason`, ni a que
  toda acción nueva se clasifique: añadir una acción sin clasificar
  pasa la suite en silencio.
- No hay test de sustitución de objeto (perfil/backup cambiado entre
  emisión y verificación), de `exec` tras emisión, de cosecha vía
  GUI hija trazada/AT-SPI, ni de diálogo falso (este último es de
  diseño/UX: se prueba mostrando el resumen, §6.3).
- El test con bus real prueba que el código no va por el bus; no
  prueba el canal GUI en GNOME real ni la tty en la Lenovo. G-04
  exige esa evidencia física; sigue pendiente.

## 6. Diseño objetivo: confirmación no cosechable

Principio rector: **el secreto de presencia nunca entra en un
proceso uid-1000, nunca se muestra en la sesión gráfica del usuario
y nunca lo teclea la persona en una ventana de esa sesión.** La
aprobación ocurre en una vía de confianza separada y el daemon
ejecuta directamente; al solicitante no se le devuelve ningún código
ni token reutilizable.

### 6.1 Vía de confianza (elegir una principal, una de reserva)

1. **Agente de confirmación con uid propio** (p. ej.
   `marock-confirm`, usuario de sistema sin shell): proceso separado
   que recibe la petición del daemon por socket root-only (peer-creds
   = ese uid), muestra el resumen y recoge aprobar/denegar. Al ser
   otro uid, un proceso uid-1000 no puede ptracearlo, leer su
   memoria ni — en Wayland, donde cada cliente solo ve sus ventanas
   y no puede inyectar input a otros sin protocolos privilegiados —
   leer su ventana ni conducirla, siempre que el agente no se
   registre en AT-SPI ni exponga interfaces en el bus de sesión.
   Riesgos a prototipar antes de prometer: cómo dibuja en la sesión
   del usuario siendo otro uid (socket Wayland y `XDG_RUNTIME_DIR`
   son del uid-1000; puede requerir un compositor/VT propio o un
   mecanismo tipo polkit donde el agente corre en la sesión pero la
   credencial no se muestra), y que GNOME Shell (uid-1000, parte de
   la TCB) no filtre la ventana vía captura/extensiones.
2. **VT de confirmación (reserva y nivel máximo):** el daemon (root)
   presenta el resumen en una VT libre, cambia a ella, y la persona
   aprueba tecleando allí una palabra/código que solo existe en esa
   VT; al terminar se vuelve a la VT gráfica y se limpia la pantalla.
   Es la vía tipo «secure attention»: el malware de la sesión
   gráfica no lee otra VT ni inyecta teclas en ella (verificar que
   uid-1000 no puede forzar cambios de VT ni leer `/dev/vcs*` en la
   imagen real). Coste de usabilidad alto: reservarlo al nivel 1
   (§6.2) o como reserva cuando no haya agente.
3. **Llave FIDO2 (opcional, presencia física):** aserción firmada
   sobre el hash del efecto canónico; el toque prueba presencia y
   la firma no es cosechable ni reutilizable para otra acción. Sin
   pantalla en la llave no prueba consentimiento *informado* sobre
   los parámetros: combinar con el resumen del agente/VT, no
   sustituirlo. PIN de la llave ≠ código mostrado.
4. **Descartado como vía principal:** contraseña tipo polkit tecleada
   en la sesión. No se muestra (mejor que el código actual), pero un
   diálogo falso la cosecha y es reutilizable — peor botín que un
   código de un solo uso. Solo aceptable si la introduce el agente
   de uid propio / VT.

### 6.2 Niveles por acción

- **Nivel 1 — irreversible o exfiltración** (VT o FIDO2+resumen;
  agente uid-propio solo si su aislamiento está probado):
  `persistence_erase`, `identity_delete`, `backup_create`,
  `backup_restore`, `backup_prune`, `duress_setup`,
  `persistence_create`, `recovery_add`, `boot_password_change`
  (estos dos ya exigen secreto vigente; el nivel añade presencia).
- **Nivel 2 — desproteger** (agente uid-propio; VT de reserva):
  bajada de `firewall_set`, sensores on, `killswitch_set(off)`,
  `killswitch_restore`, `killswitch_apply_boot_decision`,
  `network_kill_set(false)`, `stingray_guard_set` desprotector,
  `stingray_pin`/`unpin`, pinning Tor (relay/país/bridges/rotación
  alta), `profile_apply` con diff desprotector, `profile_delete`,
  sobrescritura en `profile_save`, `appnet_set(tor)` con override,
  `update_set_channel(experimental)`, `killswitch_log_setup`.
- **Nivel 0 — sin confirmación:** dirección protectora, emergencia,
  lectura, y lo autenticado por secreto vigente no listado en
  nivel 1. La fricción se concentra donde hay daño.

### 6.3 Protocolo

1. El solicitante envía la acción como hoy. Si requiere nivel ≥1, el
   daemon **no ejecuta ni devuelve código**: valida, calcula el
   *descriptor de efecto canónico* y responde
   `confirmation_pending` con un id opaco. El descriptor incluye
   acción, parámetros normalizados (aliases resueltos:
   `country`/`cc`, mayúsculas de fingerprint, nombre de perfil
   recortado), estado vigente relevante (firewall de→a, postura
   actual vs perfil), identidad del objeto (hash del contenido del
   perfil; hash+manifiesto del archivo de backup; lista exacta de
   candidatos de prune; inodo/versión de la vault) y una *época de
   estado* (contador que cambia con pánico/restauración/etc. para
   invalidar aprobaciones anteriores a un cambio de contexto).
2. El daemon pasa el descriptor al agente/VT por el canal root-only.
   El resumen humano se genera **en el daemon** (no lo redacta el
   solicitante) y muestra: qué va a pasar en lenguaje llano, los
   parámetros decisivos, qué proceso lo pide (exe verificado, pid,
   app de escritorio si consta) y «si no lo pediste tú, deniega».
   Denegar es el defecto; Enter/Espacio nunca aprueban; timeout
   (90 s) = denegar.
3. La persona aprueba o deniega **en la vía de confianza**. No hay
   código que teclear en la sesión ni token que devolver: el agente
   responde al daemon por su socket autenticado y el daemon ejecuta
   él mismo la acción almacenada (params en RAM, zeroizados al
   expirar/ejecutar; los secretos de los params no se persisten ni
   se registran). El solicitante solo puede consultar el resultado
   con su id, atado a pid+starttime+exe verificados de nuevo al
   consultar — y ese resultado no le da capacidad nueva: la acción
   ya se ejecutó o no.
4. Antes de ejecutar, el daemon revalida que el objeto y la época
   siguen siendo los aprobados (hash del perfil/backup, lista de
   prune, época de killswitch); si cambiaron, aborta y exige nueva
   confirmación. Esto cierra §3.4 por construcción.
5. Anti-fatiga: una sola confirmación pendiente global (cola de 1;
   las idénticas se coalescen), cooldown tras denegar (p. ej.
   10 min para esa acción+exe solicitante, sin bloquear que la
   persona inicie desde la GUI con un gesto nuevo tras el cooldown),
   presupuesto de emisión que no se quema si la entrega falla, y
   registro de auditoría sin secretos: acción, hash del descriptor,
   solicitante, decisión, hora. Un aviso en la sesión, si lo hay,
   es genérico («hay una confirmación esperando») y sin código ni
   parámetros: nada cosechable ni temporizable con precisión.
6. Sin vía de confianza disponible = fail-closed
   (`confirmation_unavailable`), como hoy. Root sigue sin reto,
   documentado como decisión, no como descuido.

### 6.4 Migración desde el mecanismo actual

Orden sugerido, cada paso con su test antes de afirmar nada:

1. **Cerrar los P0/P1 de cobertura con el mecanismo actual:**
   rama de `identity_delete` en `_confirmation_reason` +
   `marock-identities` en `MAROCK_GUI_BINARIES`; `backup_create`,
   `appnet_set(tor con override)`, sobrescritura de `profile_save`,
   `stingray_pin`/`unpin` a confirmables; umbral en
   `tor_set_rotation`. Tabla de clasificación exhaustiva en tests:
   toda acción de `ACTIONS` tiene clase declarada y
   `CONFIRMABLE_ACTIONS` ⊆ ramas con reto efectivo (test que emite
   un reto real por cada una, no grep).
2. **Resumen fiel en el diálogo actual** (parámetros decisivos,
   solicitante, de→a) y atadura al hash del objeto para
   perfil/backup/prune, aunque el código siga yendo a la GUI:
   convierte el consentimiento en informado mientras llega la vía
   separada.
3. **Re-verificar identidad al responder** (exe/GUI, no solo
   pid+starttime) y alerta de sesión genérica sin acción.
4. **Prototipar el agente uid-propio** y probar en GNOME real:
   lectura AT-SPI, captura, ptrace, inyección de input y diálogo
   falso desde uid-1000 deben fallar; si el aislamiento gráfico no
   se sostiene, nivel 1 va a VT y el agente solo cubre nivel 2 con
   el límite escrito.
5. **Retirar el código de la respuesta al solicitante** en cuanto
   exista vía separada: que `confirm_code` deje de existir en el
   protocolo es la señal de que G-04 puede cerrarse, junto con la
   evidencia física en la Lenovo (bus real con `BecomeMonitor`,
   GUI hija trazada, AT-SPI, VT) — no antes.

## 7. Afirmaciones permitidas hoy

- ✅ «Desproteger o borrar exige teclear un código de un solo uso
  que caduca en 90 s y está atado a la acción exacta; nunca viaja
  por notificaciones ni por el bus de sesión.»
- ✅ «Sin canal de entrega, la acción no se ejecuta.»
- ❌ «La confirmación de presencia detiene al malware local» /
  «no cosechable»: falso hoy por §3.1, §3.2 y §3.6.
- ❌ «Todas las acciones destructivas piden confirmación»: falso
  hoy por §2.5.
- ⚠️ Todo lo anterior, además, sin evidencia en GNOME/Lenovo real:
  código+tests, G-04 abierta.
