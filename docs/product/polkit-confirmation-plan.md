# Marock Linux — Plan de confirmación polkit/GUI sin D-Bus cosechable

Frente 5.5/60. Estado verificado leyendo el árbol el 2026-12-19.
Este documento es un **plan de integración**, no una claim: nada de lo
aquí propuesto levanta el NO-GO de stable/venta de `grietas.md`, y la
grieta **G-04 sigue abierta** hasta que exista la evidencia de la §7.
«Polkit» en el título es el modelo de interacción (confirmación
interactiva de presencia para acciones privilegiadas), no
necesariamente el daemon `polkitd`: la §3 evalúa usar polkit real y
explica por qué hoy no encaja.

## 1. Problema y amenaza

`marock-agentd` (root) escucha en `/run/marock/agent.sock` y acepta
uid 0 y uid 1000 (`amnesia`) vía `SO_PEERCRED`. Sin confirmación, un
proceso uid 1000 comprometido (app/documento malicioso, actor T8)
podría desarmar Marock sin que la persona toque nada:
`firewall_set normal`, activar cámara/micrófono/Bluetooth/GPS,
restaurar la red, fijar relays/país de salida Tor,
`persistence_erase` (el `confirm="BORRAR"` es un string público, no
un secreto), etc. Es la grieta G-04 de `grietas.md`.

La confirmación debe distinguir **a la persona presente** de **un
proceso del mismo uid**. Todo canal que un proceso uid 1000 pueda
leer, suplantar o auto-responder no sirve, aunque esté «autenticado».

### 1.1. Por qué el bus de sesión D-Bus está descartado como canal

Verificado en la auditoría 300 y en el código actual:

- En el bus de sesión (`/run/user/1000/bus`), cualquier proceso del
  mismo uid puede hacerse monitor (`BecomeMonitor`/eavesdrop) con la
  política por defecto de `session.conf`; `dbus-monitor --session`
  no necesita privilegios, y el rootfs de Marock no incluye policy
  que lo restrinja.
- Autenticar el peer del bus y el dueño de
  `org.freedesktop.Notifications` (lo que hacen
  `_verify_session_bus_peer` / `_verify_notification_owner` en
  agentd) autentica los **extremos**, no la ausencia de monitores.
- Por tanto: **ningún secreto viaja jamás por el bus de sesión** —
  ni el código de confirmación, ni una contraseña, ni un token
  equivalente — en notificaciones, señales, propiedades o respuestas
  de método. La notificación solo puede ser un aviso **sin código**
  («se emitió un reto, mira la tty»), como ya hace
  `_deliver_confirmation` con guarda explícita de que el aviso no
  contiene el código.
- Lo mismo aplica a cualquier bus de sesión equivalente (AT-SPI de
  accesibilidad, portal de captura de pantalla): ver §6.

Regla permanente para todo el frente: si un diseño necesita que un
secreto pase por el bus de sesión para funcionar, el diseño está mal,
no «pendiente de endurecer».

## 2. Estado actual en el árbol (verificado 2026-12-19)

Ya existe una confirmación de presencia estilo polkit, sin polkitd:

- **Daemon** (`apps/rootfs/usr/local/sbin/marock-agentd`):
  `CONFIRMABLE_ACTIONS` (28 acciones: firewall a la baja, cámara/mic/
  GPS/Bluetooth ON, killswitch OFF/restore, red restaurada,
  `duress_setup`, `persistence_create/erase`, pins Tor,
  `profile_apply/delete`, `stingray_guard_set` OFF,
  `update_set_channel experimental`, `backup_restore/prune`,
  `identity_delete`). `_confirmation_reason` decide por acción **y
  dirección**: la dirección protectora (apagar cámara, subir
  firewall, panic) y las acciones ya autenticadas por un secreto
  actual (cambio de contraseña, unlock) no piden reto. Root no pide
  reto.
- **Reto**: código de un solo uso, 8 caracteres de alfabeto de 31
  símbolos (~39,6 bits), TTL 90 s, 3 intentos, creación rate-limitada
  (3/acción y 10 globales por 300 s, máx. 32 retos vivos), atado a
  acción + fingerprint HMAC de params + uid + pid + starttime del
  proceso. Solo se guardan digests HMAC con clave por arranque; el
  código no se loguea. Sin pid de peer (llamada interna) o sin canal
  de entrega: **fail-closed** (`confirmation_unavailable`), nunca se
  ejecuta la acción.
- **Entrega, en orden**: (1) `gui` — si el peer se verifica como GUI
  Marock real (`_is_marock_gui`: exe = python3 del sistema
  root-owned, script en allowlist `MAROCK_GUI_BINARIES` root-owned
  no escribible por grupo/otros, flag `-I` obligatorio, sin env de
  inyección `LD_*`/`PYTHON*`/módulos Gtk, sin `usercustomize`/`.pth`
  plantados, sin tracer, identidad estable entre dos lecturas), el
  código viaja **solo en la respuesta del socket** a ese peer para
  que lo muestre y la persona lo teclee de vuelta; nunca se
  auto-responde. (2) `tty` — escritura en la VT activa/`/dev/console`
  + aviso D-Bus **sin código**. (3) Nada → fail-closed.
- **Cliente GUI** (`apps/rootfs/usr/local/lib/marock/confirm.py`):
  `agent_call` compartido; ante `confirmation_required` pide el
  código con el prompt registrado (`set_confirmation_prompt` +
  `gtk_confirmation_prompt`, diálogo modal en el hilo Gtk) y reintenta
  **una vez** desde el mismo proceso (la atadura a pid lo exige).
  Sin prompt o con cancelación, no hay reintento. El entry empieza
  vacío, no se pre-rellena, Enter no confirma por accidente
  (default = Cancelar).
- **GUIs con prompt registrado hoy** (7): `marock-control`,
  `marock-tor`, `marock-profiles`, `marock-stingray`,
  `marock-killswitch`, `marock-welcome`, `marock-identities`.
- **Tests**: `tests/apps/test_agentd_confirmation.py` cubre reto,
  atadura, expiración, intentos, rate-limit, fail-closed, orden de
  canales y — clave — `test_become_monitor_cannot_capture_code`:
  bus de sesión **real** (`dbus-daemon --session`), un monitor del
  mismo uid captura el aviso sin código (control positivo: la ruta
  de captura funciona) y el código solo llega a la tty. Nota: el
  texto de G-04 en `grietas.md` aún dice que ese test falta y que
  `test_channel_order_and_gui_gate` falla; en el árbol actual ambos
  existen — actualizar `grietas.md` es tarea de otro frente, no de
  este documento.

### 2.1. Huecos verificados en el árbol

1. **`marock-identities` no está en `MAROCK_GUI_BINARIES`**
   (agentd, allowlist de 10: control, tor, profiles, stingray,
   killswitch, welcome, passwords, metadata, verify, wipe). Su GUI sí
   registra prompt y llama `identity_delete` (confirmable), pero el
   daemon nunca la verifica como GUI → entrega siempre por tty, que
   en sesión GNOME/Wayland puede no ser visible (§6). Resultado
   probable en hardware: borrar una identidad es imposible o
   confuso, no inseguro (fail-closed), pero es un fallo funcional.
2. **Allowlist ≠ prompt**: `marock-passwords`, `marock-metadata`,
   `marock-verify` y `marock-wipe` están en la allowlist GUI pero no
   importan `marock.confirm` ni registran prompt. Hoy no llaman
   acciones confirmables (verificar al integrar), pero si alguna lo
   hiciera, el daemon le entregaría el código por socket y nadie lo
   mostraría: reto quemado sin ejecución. La allowlist debe reflejar
   «GUI que sabe mostrar el reto», no «GUI Marock en general».
3. **Sin evidencia en sesión GNOME real**: todo lo anterior es
   código + unit tests + bus real en test. Falta la Lenovo: diálogo
   visible, tty no visible/no necesaria, monitor cosechando en
   sesión real, comportamiento con la GUI lanzada desde .desktop
   (`python3 -I /usr/local/bin/marock-*`, ya así en los Exec).
4. **Sin polkit real**: no hay `.policy`, reglas polkit ni agente de
   autenticación propios en el rootfs; lo que traiga la base Tails
   (polkit para udisks/NetworkManager/GNOME) no está inventariado ni
   probado como parte de Marock.

## 3. Opción A: polkit real (`polkitd` + agente de sesión)

Cómo sería: acciones `org.marock.*` en un `.policy`
(`allow_active=auth_admin` o `auth_self`), agentd llamando a
`org.freedesktop.PolicyKit1.Authority.CheckAuthorization` por el
**bus del sistema** con el subject = proceso solicitante, y el
agente de autenticación de GNOME mostrando el diálogo. La contraseña
viaja del agente a polkitd por el bus del sistema (donde eavesdrop
sin privilegios está denegado por defecto) vía helper setuid: ese
canal **no** es cosechable como el de sesión. Aun así, hoy no
encaja:

- **No hay contraseña admin que pedir.** En Tails/Marock no hay
  contraseña de administrador por defecto (solo si la persona la
  fija en la Welcome Screen; `docs/BASELINE.md`: «no admin password
  by default»). `auth_admin` sería inutilizable para la mayoría o
  forzaría a fijar contraseña admin — cambiando el modelo amnésico
  y creando un secreto nuevo que proteger. `auth_self` sin
  contraseña degenera en «yes» o en pedir la contraseña de
  `amnesia`, que tampoco existe como tal. Polkit autentica
  *identidad con contraseña*; Marock necesita *presencia sin
  contraseña*. Son problemas distintos.
- **Sin atadura a parámetros.** Polkit autoriza un `action_id`, no
  «`firewall_set` con `mode=normal` desde este pid con estos
  params». Habría que crear una acción por combinación relevante y
  aun así la autorización no queda atada al fingerprint de la
  petición: entre el `CheckAuthorization` y la ejecución hay ventana
  para que otro proceso del uid reuse una autorización cacheada
  (`auth_admin_keep`/`auth_self_keep` quedan prohibidos, y aun sin
  keep, el resultado es del subject, no de la petición).
- **Fatiga y suplantación de prompt.** Cualquier proceso uid 1000
  puede disparar el diálogo polkit en el momento que quiera; el
  texto lo fija el `.policy` (genérico), no la petición concreta.
  El reto actual muestra acción + motivo + params implícitos en la
  atadura, y solo lo dispara la GUI verificada o cae a tty.
- **Dependencia no inventariada.** Habría que verificar en la imagen
  real qué polkit trae la base Tails, su agente, reglas por defecto
  (p. ej. que ninguna regla upstream conceda `yes` a sesión activa
  para nuestras acciones) y su comportamiento sin contraseña admin.
  Nada de eso está probado hoy.

**Veredicto**: no adoptar polkitd como mecanismo principal. Revisitar
solo si Marock introduce algún día una contraseña admin obligatoria
(decisión de producto de Mario, fuera de este frente); incluso
entonces, polkit sería un factor *adicional*, no sustituto de la
atadura acción+params+pid.

## 4. Opción B (recomendada): endurecer la confirmación actual

Mantener el reto de presencia de agentd como mecanismo «polkit-style»
y cerrar los huecos de la §2.1. Es lo que ya está construido,
testeado y no depende de contraseñas inexistentes ni del bus de
sesión.

### 4.1. Integración daemon

1. Añadir `marock-identities` a `MAROCK_GUI_BINARIES` y retirar de la
   allowlist toda GUI sin prompt registrado (passwords, metadata,
   verify, wipe) **o** registrarles prompt si van a llamar acciones
   confirmables. Regla: allowlist == GUIs con
   `set_confirmation_prompt` + `agent_call` compartido. Añadir test
   de consistencia que cruce allowlist ↔ GUIs que registran prompt
   (grep/AST sobre `apps/rootfs/usr/local/bin/marock-*`), para que
   una GUI nueva no repita el hueco de identities en silencio.
2. Mantener invariantes actuales como contrato, con test cada una:
   código nunca en D-Bus (ya: `test_deliver_notify_payload_never_carries_code`,
   `test_become_monitor_cannot_capture_code`), nunca en logs/argv/
   entorno, nunca auto-respondido por la GUI, fail-closed sin canal,
   atadura acción+params+uid+pid+starttime, un solo uso, TTL e
   intentos acotados, rate-limit de creación.
3. Revisar la lista `CONFIRMABLE_ACTIONS` contra cada acción nueva
   que se añada a agentd: toda acción destructiva o de
   desprotección entra confirmable **antes** de exponerse a la GUI;
   test de cobertura que liste acciones mutantes no confirmables y
   exija justificación explícita (dirección protectora o secreto
   actual). Identities ya entró así; que sea la norma, no la
   excepción.
4. No bajar el TTL ni subir intentos «por usabilidad» sin pasar por
   este documento: 90 s / 3 intentos / ~39,6 bits es el equilibrio
   actual entre teclearlo a mano y adivinarlo.

### 4.2. Integración GUI

1. Toda GUI que llame acciones confirmables usa
   `marock.confirm.agent_call` + `gtk_confirmation_prompt` (ya 7;
   identities incluida). Prohibido duplicar `agent_call` propio sin
   manejo de `confirmation_required`: un cliente que no entiende el
   reto debe fallar visible, nunca reintentar a ciegas ni cachear el
   código.
2. El diálogo muestra siempre acción + motivo en lenguaje llano
   («activar la cámara», «bajar el nivel del firewall») y caducidad;
   el código solo se muestra cuando la entrega fue `gui`. Si fue
   `tty`, el diálogo dice dónde mirar y que nunca llega por
   notificación. Cancelar es el default; cerrar el diálogo cancela.
3. El código no se guarda en variables de larga vida, portapapeles,
   historial de entry ni logs de la GUI; se destruye con el diálogo
   (`dlg.destroy()` ya) y el reintento es único e inmediato.
4. Accesibilidad sin cosecha: el código se muestra como texto de un
   `Gtk.Label`, legible por AT-SPI si la accesibilidad está activa
   (§6). Antes de cerrar G-04 hay que decidir y probar: excluir el
   label del árbol accesible, o aceptar el límite documentado con
   AT-SPI activo. No prometer ambas cosas.

### 4.3. Canal tty como fallback, no como vía principal

La tty es el fallback cuando el solicitante no es GUI verificada
(p. ej. un script de la persona). En GNOME/Wayland la VT está en
modo gráfico y el texto puede no verse hasta cambiar de VT: por eso
el aviso sin código existe, y por eso la vía principal debe ser la
GUI verificada. Si en hardware la tty resulta invisible y la GUI no
verifica, el resultado correcto es fail-closed con error claro,
**nunca** degradar a notificación con código.

## 5. Opción C: agente de confirmación dedicado (futuro, no ahora)

Un proceso propio `marock-confirm-agent` (GUI mínima, root-owned,
lanzado por systemd user o por agentd vía socket propio con
`SO_PEERCRED`) que reciba la petición de confirmación por un socket
Unix dedicado — no por D-Bus — y muestre acción+params para
aprobar/denegar sin código tecleado. Ventajas: un solo diálogo
auditable, sirve a solicitantes no-GUI, sin código que cosechar.
Costes: hay que autenticar al agente frente a suplantación por el
mismo uid (mismo problema de verificación de peer que hoy resuelve
`_is_marock_gui`, pero para un proceso permanente: quién lo lanza,
qué pasa si el atacante lo mata y pone el suyo, cómo sabe la persona
que la ventana es la real), y una ventana de aprobación sin código
es más vulnerable a clic inducido/fatiga que teclear un código.
Solo merece la pena si aparecen muchos solicitantes no-GUI legítimos.
Queda registrada como opción, no como trabajo aprobado.

## 6. Límites honestos (documentar, no simular)

- **Proceso que lanza la GUI real**: obtiene una ventana, no una
  auto-confirmación; la persona aún debe teclear el código. Pero
  puede generar fatiga de prompts (mitigado por rate-limit) y
  ventanas falsas idénticas para pescar el código que la persona
  lea en la tty o en la GUI real (phishing local): el código es de
  un solo uso y está atado al pid solicitante, así que un código
  pescado solo sirve si el atacante es el solicitante atado — que es
  justo el caso tty. Mitigación parcial: motivo/acción siempre
  visibles; si no pediste la acción, cancela.
- **ptrace sobre la propia GUI hija**: el código en el árbol lo
  documenta como límite; `kernel.yama.ptrace_scope=2` ya viaja en
  `99-marock-hardening.conf` (solo `CAP_SYS_PTRACE` puede ptracear),
  lo que debería cerrar también el ptrace padre→hijo, pero está
  **sin verificar en hardware** (sysctl aplicado en ambos modos,
  GUI funcionando). No afirmarlo hasta la evidencia de la §7.
  `hidepid=2` sigue sin aplicar (G-24).
- **AT-SPI / captura de pantalla**: con accesibilidad activa, otro
  proceso uid 1000 podría leer el label con el código vía el bus de
  accesibilidad; un portal de captura con consentimiento previo
  podría fotografiar el diálogo. Wayland impide la captura
  silenciosa arbitraria, pero no la lectura AT-SPI. Decisión
  pendiente en §4.2.4.
- **Mismo uid = misma sesión**: quien ejecuta código como `amnesia`
  ya puede leer `~/Persistent` desbloqueado y matar la GUI. La
  confirmación impide *desarmar Marock en silencio*, no convierte
  uid 1000 en una frontera de seguridad general. Así debe decirse
  en el manual, sin inflar.
- **Root no confirma**: cualquier cosa que ya corra como root
  (incluido un exploit que escale) está fuera de este mecanismo.

## 7. Fases y evidencia para cerrar G-04

1. **Código** (sin hardware): fix allowlist identities + test de
   consistencia allowlist↔prompt (§4.1.1); test de cobertura de
   acciones confirmables (§4.1.3); suite
   `test_agentd_confirmation.py` verde completa, incluido el test
   con bus real y monitor.
2. **QEMU/GNOME**: sesión gráfica en VM si el entorno lo permite —
   diálogo de confirmación visible desde `marock-control` e
   `marock-identities`, cancelación no ejecuta, código erróneo quema
   intentos, `dbus-monitor --session` durante el reto no muestra el
   código.
3. **Lenovo real** (la evidencia que cierra): en Normal y en Secure,
   para al menos una acción de cada familia (firewall a la baja,
   cámara ON, `identity_delete`, `persistence_erase`):
   - la GUI verificada muestra el código y teclearlo ejecuta;
   - cancelar/cerrar no ejecuta nada;
   - un proceso uid 1000 no-GUI que pide la acción recibe reto por
     tty o `confirmation_unavailable`, y con `dbus-monitor --session`
     corriendo el código no aparece en el bus;
   - `sysctl kernel.yama.ptrace_scope` = 2 en sesión real;
   - fotos/logs archivados como evidencia, sin el código en claro
     en ningún log.
4. **Docs**: actualizar G-04 en `grietas.md` con el resultado real
   (cerrada solo con la fase 3; si algo falla, queda abierta con el
   fallo descrito) y el manual de usuario con el límite de la §6.

Hasta completar la fase 3, el estado honesto es: **confirmación
implementada y testeada en código + bus real en test, sin evidencia
en GNOME/Lenovo; G-04 abierta; NO-GO intacto.**

## 8. Fuera de alcance

- Introducir contraseña admin obligatoria o polkitd como mecanismo
  principal (§3): decisión de producto separada.
- Confirmación para acciones de solo lectura o dirección protectora:
  pedir reto para proteger entrena a teclear códigos sin leer.
- USBGuard y otros daemons con IPC propio: sus aprobaciones van por
  agentd/root según `docs/product/usbguard.md`; si algún día piden
  confirmación GUI, reutilizan este mecanismo, no un canal D-Bus
  nuevo.
- Cualquier canal de entrega nuevo (notificación con código, señal
  D-Bus, archivo en `/run/user/1000`, portapapeles): prohibido por
  la §1.1 salvo que se demuestre no cosechable por el mismo uid con
  test equivalente al de BecomeMonitor.
