# Marock — Auditoría de anonimato Tor (fingerprint vs Tails)

> Agente 37/80, 2026-12-17; estado revisado 2026-12-18 contra el árbol
> (0.3.0-experimental, Tails 7.19.1). Alcance: `torrc` snippet, guards, timing y
> las funciones Tor de Marock que pueden hacer a un usuario Marock
> distinguible de un usuario Tails stock. No es una auditoría de Tor ni
> de Tails; es una auditoría de **nuestras divergencias**.

## 0. Principio

El cliente Tor más anónimo es el que se parece a todos los demás. Cada
directiva, rotación o pin que Marock añade por encima de Tails stock
reduce el conjunto de anonimato o crea una señal temporal/distribucional
que un observador (ISP, red local, guard, exit, destino) puede usar para
separar «usuarios Marock» de «usuarios Tails». Por eso la regla del
snippet es: **solo valores iguales al default de Tor o sin efecto en el
cable**, y todo lo demás opt-in con advertencia.

## 1. Método y evidencia

No se auditó de memoria. Se extrajo de la ISO verificada en caché
(Tails 7.19.1):

- `/etc/tor/torrc` stock y `tor-service-defaults-torrc` del squashfs.
- El binario real `tor` 0.4.9.18-1~d13.trixie+1, ejecutado en local
  (DisableNetwork) para leer defaults con `GETCONF` y validar la
  configuración combinada stock + snippet con `--verify-config` y
  arranque real + `GETCONF`.

Torrc stock de Tails 7.19.1 (resumen fiel): SocksPort 9050/9062/9063 y
10.200.1.1:9050 con aislamiento, **ControlPort 127.0.0.1:9052**, DNSPort
5353, TransPort 9040, **Sandbox 1**, **AvoidDiskWrites 1**,
WarnPlaintextPorts 23,109, Log notice syslog, DisableNetwork 1 (la
pantalla de bienvenida lo levanta). Defaults Debian: ControlSocket
/run/tor/control, CookieAuthentication 1, cookie
/run/tor/control.authcookie.

## 2. Puerto de control: hallazgo cerrado en código (2026-12-18)

El hallazgo original era real: `torctl.py` y `marock-tor-rotate`
apuntaban a 9051 (puerto clásico de Tor Browser) mientras Tails stock
escucha en **9052** (verificado en el torrc extraído y en arranque real:
«Opened Control listener connection on 127.0.0.1:9052»). **Ya está
corregido en el árbol**: `CONTROL_PORT = 9052` en `torctl.py` y
`create_connection(("127.0.0.1", 9052))` en `marock-tor-rotate`.
No re-reportarlo como abierto. Lo que sigue sin evidencia es el
funcionamiento en sesión GNOME real en la Lenovo (ver §7.6); un test
que contraste el puerto contra el torrc stock esperado sigue siendo
útil como guarda anti-regresión en cada bump de Tails.

## 3. Snippet `99-marock.conf`: antes vs después

El `%include` se añade **al final** de `/etc/tor/torrc`, así que cada
línea nuestra gana sobre upstream. Eso obliga a re-auditar el archivo en
cada bump de Tails.

| Directiva | Tor default (GETCONF) | Tails stock | Marock antes | Veredicto |
|---|---|---|---|---|
| SafeLogging 1 | 1 | — | 1 | Igual; explícito OK |
| AvoidDiskWrites 1 | 0 | **1** | 1 | Duplicaba upstream → retirado |
| HardwareAccel 1 | 0 | — | 1 | **Única divergencia real** → retirado |
| ClientOnly 1 | 0 | — | 1 | Local, sin efecto en cable (sin ORPort); se queda |
| DisableDebuggerAttachment 1 | 1 | — | 1 | Igual; explícito OK |
| DormantClientTimeout 24h | 86400 s | — | 24h | Igual al default; el comentario «reduce fingerprint» era falso → retirado |
| WarnUnsafeSocks 1 | obsoleta | — | 1 | Tor 0.4.9.18: «Skipping obsolete configuration option» → retirado |

Notas:

- **HardwareAccel** selecciona motores criptográficos de OpenSSL; no es
  lo que activa AES-NI (OpenSSL lo usa automáticamente). Sin beneficio de
  anonimato, con posible diferencia de timing/rendimiento y warnings en
  OpenSSL 3. Fuera.
- El comentario anterior sobre Sandbox («breaks pluggable transports»)
  era engañoso: **Tails ya pone Sandbox 1** y su helper lo desactiva al
  configurar transports. Marock no debe tocarlo; ahora el snippet lo
  dice así.
- Añadidos como defaults explícitos de anonimato (todos verificados
  iguales al default del binario): `UseEntryGuards 1`,
  `ReducedCircuitPadding 0`, `ReducedConnectionPadding 0`,
  `FetchUselessDescriptors 0`, `DownloadExtraInfo 0`,
  `EnforceDistinctSubnets 1`, `ClientDNSRejectInternalAddresses 1`,
  `TestSocks 0`, `MaxCircuitDirtiness 600`, `NewCircuitPeriod 30`.
  Valor: un arranque fresco siempre vuelve a la línea base stock aunque
  la GUI haya tocado runtime, y nadie «optimiza» el padding a la baja
  sin que se note en diff. Coste: si un Tails futuro cambia alguno en
  su torrc, nuestro include ganaría; por eso la re-auditoría por bump
  es obligatoria y está escrita en la cabecera del archivo.
- **No** se fijan `CircuitPadding`/`ConnectionPadding`: quedan en
  `auto` para seguir los parámetros de consenso igual que stock.
  Forzarlos a 1 divergiría si el consenso cambia.
- **No** se fija `ClientUseIPv6`: forzar IPv4 sería en sí mismo una
  diferencia visible frente a stock; IPv6 es asunto del firewall.
- **No** `SafeSocks` (rompe apps), **no** pinning, **no**
  FascistFirewall: como antes, y ahora documentado el porqué de cada
  ausencia.

Verificación post-cambio: `--verify-config` válido sin warnings del
snippet; arranque real stock+snippet con GETCONF confirmando Sandbox=1,
AvoidDiskWrites=1 (de upstream), HardwareAccel=0, ClientOnly=1,
padding sin reducir, ControlPort 9052 intacto, DisableNetwork intacto.
Tests: `tests.apps.test_tor` 60/60 OK.

## 4. Guards

- Marock no toca la selección de guards por defecto: `UseEntryGuards 1`
  explícito, sin `NumEntryGuards`/`GuardLifetime` propios (defaults 0 =
  lógica interna de Tor). Correcto.
- El estado de guards vive en `/var/lib/tor` amnésico: cada arranque
  muestrea guard nuevo, igual que Tails stock. Es el tradeoff conocido
  de Tails (frente a Tor Browser, que pinnea meses); Marock ni lo
  empeora ni debe «arreglarlo» persistiendo estado Tor en la
  persistencia cifrada sin un análisis propio: un guard persistente
  entre sesiones también enlaza sesiones.
- **Riesgo real: pinning de entrada.** `set_entry_relay` y
  `random_relay(role="entry"|"both")` sustituyen el guard pinneado por
  Tor por uno elegido por Marock/usuario con StrictNodes. Eso anula la
  defensa anti guard-discovery y es de lo más identificable que hay.
  Está opt-in con advertencias, pero la recomendación es más dura:
  retirar el rol `entry` del relay aleatorio y tratar el pin de entrada
  como función experta con doble confirmación, o eliminarlo. El pin de
  **salida** ya es muy identificable; el de entrada además debilita el
  modelo de guards.
- NEWNYM no cambia el guard (documentado en GUI/backend, correcto).

## 5. Timing y distribución (la divergencia que sí se ve)

El snippet ya no diverge; las funciones opt-in sí, y conviene decirlo
sin maquillaje:

1. **Rotación periódica exacta.** `marock-tor-rotate` dispara NEWNYM en
   intervalos exactos (timer cada 1 min, sin jitter) y
   `set_rotation` fija `MaxCircuitDirtiness = minutos*60`. Un observador
   en el guard/ISP ve circuitos nuevos con cadencia de reloj
   (3/5/10 min según perfil), algo que un cliente Tails stock no hace.
   Además rotar seguido aumenta la probabilidad de tocar un exit
   hostil y enlaza actividad por timing. **Corregido en parte
   (2026-12-18):** Blindado, Lockdown y Anti-ISP ya aplican rotación 0
   («Tor automático sin rotación forzada»); solo Ubicación cambiante
   mantiene 3 min + salida aleatoria, con advertencia explícita de que
   reduce el anonimato. Sigue pendiente: jitter aleatorio ±25 % si se
   conserva la función y un mínimo recomendado (p. ej. 10 min) también
   en perfiles/GUI — hoy `set_rotation` acepta 1..1440 sin suelo.
2. **Relay aleatorio uniforme top-300.** Tor elige exits ponderando por
   ancho de banda; Marock elige uniforme entre los 300 de más banda.
   La distribución resultante sobre-representa exits medianos del top
   y sub-representa los mayores: un exit (o un observador de exits)
   puede distinguir población Marock estadísticamente. Opt-in con
   advertencia; no hay forma de hacerlo «igual que Tor» sin dejar de
   pinnear, que es justo el default seguro.
3. **Pin de país/relay con StrictNodes.** Conjunto de anonimato mínimo;
   ya advertido en GUI. `clear_node_prefs` («Volver a automático») solo
   resetea Exit/Entry/Exclude/StrictNodes: **no** resetea rotación,
   MaxCircuitDirtiness ni bridges, así que el botón promete más de lo
   que restaura. Recomendación: que «automático» restaure también
   rotación 0 y bridges off, o renombrar el botón a lo que hace.
4. **Bridges.** Snowflake/obfs4 cambian la huella frente al ISP (es su
   propósito anti-censura), pero un usuario Marock con Snowflake en una
   red sin censura se distingue de la población Tails sin bridges.
   Opt-in correcto; el perfil Anti-ISP debe seguir exigiendo bridges
   configurados en la bienvenida y no inventar direcciones (ya lo hace).
5. **Polling local.** La GUI sondea ubicación/estado cada ~5 s por el
   puerto de control: tráfico loopback, invisible en el cable. Sin
   problema de fingerprint; solo coste local.
6. **Firewall Secure/Lockdown.** Dropear LAN/DNS/IPv6/ICMP cambia lo que
   ve la red local frente a Tails stock (que permite LAN). Es una
   mejora de seguridad local pagada con distinguibilidad local y
   portales cautivos rotos; está documentado y es opt-in por modo.
   El observador remoto (exit/destino) no ve diferencia.
7. **Arranque.** El oneshot de hardening es trivial y anterior a Tor;
   no altera el timing de bootstrap de forma apreciable. Sin captura
   host-side stock-vs-Marock no se puede afirmar indistinguibilidad de
   bootstrap: queda como prueba pendiente en Lenovo (captura de tiempos
   y destinos de directorio/guard en ambos sistemas, misma red).

## 5bis. Presencia (G-04 reabierta): no protege aún el pinning

Fijar relay/país de entrada o salida, relay aleatorio y bridges son
acciones de desprotección en `marock-agentd` y exigen confirmación de
presencia. Pero esa confirmación **no debe citarse como cerrada**: la
auditoría 300 demostró que el código viajaba en claro en una
notificación D-Bus capturable por cualquier proceso uid 1000 vía
`BecomeMonitor`/eavesdrop del bus de sesión (ver `grietas.md` G-04).
El árbol ya ordena GUI Marock verificada → tty y deja la notificación
como aviso sin código (con guarda de que el aviso no contiene el
código); en el canal GUI el código viaja solo por el socket de
`marock-agentd` al peer verificado (python del sistema + script
root-owned de la allowlist + entorno sin inyección + sin tracer), que
debe mostrarlo para que el usuario lo teclee, nunca auto-responder.
Aun así faltan: (1) test con bus de sesión real que intente
`BecomeMonitor` como uid 1000 y pruebe que el código no es
capturable; (2) corregir la suite que aún codifica el canal inseguro
— `test_channel_order_and_gui_gate` **falla hoy** (espera
`notification`, el código devuelve `gui`; verificado 2026-12-18,
22 tests, 1 fallo); (3) evidencia en GNOME real en la Lenovo (la tty
puede no verse desde Wayland: si ningún canal entrega, debe fallar
cerrado, nunca volver a la notificación con código). Límite residual
documentado en el propio daemon: quien lance la GUI real obtiene
ventana, no auto-confirmación, pero ptrace sobre su propio hijo GUI
tras la verificación sigue fuera del modelo.

Dos huecos de presencia que sí afectan al anonimato y no están en
G-04: **activar** la rotación (`tor_set_rotation` con minutos > 0) no
exige confirmación — solo la exige desactivarla (minutos = 0), al
tratarse como «desproteger» — y `tor_new_identity` (NEWNYM) tampoco.
Un proceso uid 1000 comprometido puede por tanto imponer la cadencia
exacta de §5.1 sin presencia humana, aunque no pueda pinnear relays.
Hasta que activar rotación/NEWNYM repetido exija presencia o un
rate-limit propio, no afirmar que «desanonimizar vía agentd requiere
presencia»: requiere presencia para pinnear/bridges, no para rotar.

## 6. Qué no afirmar

- «Más anónimo que Tails»: falso con rotación/pinning activos y no
  demostrado sin ellos; como mucho, «Tor igual que Tails por defecto,
  con controles extra opt-in que pueden reducir el anonimato».
- «Dormant reduce tu huella», «HardwareAccel/AES-NI protege», «rotar
  cada X minutos te hace más anónimo», «relay aleatorio = selección de
  Tor»: ninguno se sostiene; los dos primeros ya salieron del snippet.
- Indistinguibilidad total: Marock se distingue localmente (wallpaper,
  apps, firewall Secure, MAC/DHCP endurecidos) aunque el tráfico Tor
  por defecto sea el de stock. El anonimato Tor protege el contenido y
  el destino frente a ISP/destino; no oculta a la red local que hay un
  cliente tipo Tails/Marock.

## 7. Recomendaciones priorizadas

1. ~~Corregir el puerto de control 9051 → 9052~~ — hecho en código
   (§2); falta evidencia en Lenovo y guarda anti-regresión por bump.
2. ~~Rotación 0 en Blindado/Lockdown/Anti-ISP~~ — hecho (§5.1);
   pendiente jitter y suelo mínimo si se conserva la rotación.
3. Retirar o endurecer el pin/aleatorio de **entrada** (guard).
4. «Volver a automático» que restaure de verdad todo (nodos + rotación
   + bridges) o renombrarlo.
5. Re-auditar `99-marock.conf` en cada bump de Tails contra el torrc
   stock y los defaults del binario nuevo (método de §1, ~15 min).
6. Captura comparativa stock vs Marock en la Lenovo (bootstrap,
   destinos, cadencia de circuitos con y sin rotación) antes de
   cualquier claim de indistinguibilidad.
7. Presencia también al **activar** rotación (minutos > 0) y
   rate-limit/presencia para NEWNYM repetido (§5bis); cerrar G-04
   con test de bus real + suite corregida + evidencia GNOME/Lenovo
   antes de citar la confirmación como protección del pinning.
