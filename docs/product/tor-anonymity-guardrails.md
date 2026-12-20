# Marock — Guardrails de anonimato Tor (torrc, perfiles, rotación, bridges)

> Frente 2.4/60, 2026-12-19. Auditoría del árbol actual
> (`99-marock.conf`, `torctl.py`, `profiles.py`, `marock-tor-rotate`,
> units systemd, GUI `marock-tor`, clasificación de presencia en
> `marock-agentd` y tests `test_tor.py`/`test_profiles.py`).
> Documento **normativo**: qué defaults son seguros, qué no se toca y
> qué cambios se rechazan en revisión. Complementa, no sustituye:
> `anonimato-tor.md` (fingerprint vs Tails, evidencia GETCONF),
> `tor-rendimiento.md` (velocidad sin bajar anonimato) y
> `privacy/tor.md` (contrato de preservación upstream).
> Esto es auditoría de código/árbol, **no** evidencia en hardware:
> ninguna afirmación de indistinguibilidad de bootstrap está probada
> en la Lenovo todavía.

## 0. Regla de oro

El cliente Tor más anónimo es el que se parece a todos los demás.
**Default seguro = Tor/Tails stock sin tocar.** Todo lo que Marock
añade por encima (rotación forzada, pinning, relay aleatorio,
bridges) es opt-in, con advertencia honesta, reversible en un clic
y nunca presentado como «más anónimo» ni «más rápido». Si una
propuesta no puede demostrar con evidencia upstream que es neutra en
el cable, la respuesta por defecto es **no**.

Corolarios que se aplican a cada PR que toque esta superficie:

1. Nada de pinning, rotación ni bridges **horneado en torrc**: un
   torrc fijado fingerprinta a todos los usuarios Marock igual.
   Runtime por puerto de control, o no va.
2. Ningún perfil de «seguridad máxima» puede activar rotación,
   pinning ni relay aleatorio. Esos controles reducen el conjunto
   de anonimato; meterlos en Blindado/Lockdown es mentir con el
   nombre.
3. Desanonimizar exige presencia humana; proteger, no. Nunca al
   revés (ver hallazgo H3).
4. «Volver a automático» debe restaurar **todo** o llamarse como lo
   que hace (ver H5).
5. Sin bridges inventados, empaquetados ni pegados de sitios
   aleatorios; sin direcciones de bridge en GUI, logs ni errores.

## 1. Defaults seguros (estado que hay que mantener)

### 1.1 torrc: `apps/rootfs/etc/tor/torrc.d/99-marock.conf`

Correcto hoy y congelado como referencia. Solo valores iguales al
default del binario enviado (Tor 0.4.9.18 en Tails 7.19.1,
verificados con GETCONF, ver `anonimato-tor.md` §3) o locales sin
efecto en el cable:

`SafeLogging 1`, `ClientOnly 1`, `DisableDebuggerAttachment 1`,
`UseEntryGuards 1`, `ReducedCircuitPadding 0`,
`ReducedConnectionPadding 0`, `FetchUselessDescriptors 0`,
`DownloadExtraInfo 0`, `EnforceDistinctSubnets 1`,
`ClientDNSRejectInternalAddresses 1`, `TestSocks 0`,
`MaxCircuitDirtiness 600`, `NewCircuitPeriod 30`.

- El `%include` se añade **al final** de `/etc/tor/torrc`
  (`marock-tor-hardening.service`, idempotente, oneshot antes de
  Tor): cada línea nuestra gana sobre upstream. Por eso estos
  defaults explícitos son una foto, no una verdad eterna:
  **re-auditar contra torrc stock + GETCONF del binario nuevo en
  cada bump de Tails** (método en `anonimato-tor.md` §1). Si
  upstream cambia un valor, el snippet se actualiza o se retira la
  línea; nunca se deja pisando el cambio en silencio.
- No se fijan `CircuitPadding`/`ConnectionPadding` (quedan en
  `auto`, siguiendo parámetros de consenso como stock),
  `ClientUseIPv6` (forzar IPv4 sería en sí una diferencia visible;
  IPv6 es asunto del firewall), `SafeSocks` (rompe apps de Tails),
  `HardwareAccel` (no activa AES-NI; OpenSSL lo usa solo),
  `DormantClientTimeout` ni `WarnUnsafeSocks` (default/obsoleta).
- El test guardián actual
  (`test_torrc_hardening_no_pinning_no_sandbox`) es **estrecho**:
  solo fija SafeLogging/ClientOnly y ausencia de
  Sandbox/ExitNodes/EntryNodes. Ampliarlo a los valores exactos de
  arriba y a la ausencia de las perillas de §4 antes de fiarse de
  él en un bump.

### 1.2 Perfiles builtin (`profiles.py: BUILTIN_PROFILES`)

| Perfil | Rotación | Bridges | Pinning/random | Veredicto |
|---|---|---|---|---|
| Normal | 0 | off | no | ✅ default seguro |
| Blindado | 0 | off | no | ✅ (firewall secure es divergencia local, no Tor) |
| Lockdown | 0 | off | no | ✅ (idem, lockdown) |
| Anti-ISP | 0 | snowflake | no | ⚠️ solo si hay censura y Snowflake está configurado en Welcome; ver H6 |
| Ubicación cambiante | **3 min** | off | **relay de salida aleatorio** | ⚠️ excepción pedida explícitamente, con advertencia; ver H1 |

`DEFAULT_SETTINGS` es el default correcto (rotación 0, bridges off,
sin país de salida, sin random) y todo preset parte de él. Que
siga así: un preset nuevo que sobreescriba Tor necesita
justificación escrita en su descripción y en este documento.

### 1.3 Rotación y NEWNYM

- Default: **desactivada**. `ROTATION_MINUTES=0`, timer
  `marock-tor-rotate.timer` no habilitado de fábrica (test
  `test_rotate_timer_not_enabled_by_default`), conf en
  `/etc/marock/tor-rotation.conf` de sesión (amnésica).
- NEWNYM construye circuitos nuevos y **no cambia el guard**; eso
  es diseño de Tor contra guard-discovery y la GUI/backend ya lo
  dicen. Nunca ofrecer «cambiar guard» como función.
- Lo automático de Tor ya rota: `MaxCircuitDirtiness 600` +
  pre-construcción cada `NewCircuitPeriod 30`. Rotar a mano solo
  tiene sentido puntual (una salida concreta falla/CAPTCHA), un
  clic, no un temporizador.

### 1.4 Bridges

Lo que ya está bien y no debe regresionar (`torctl.set_bridges` /
`isp_status`):

- **Runtime-only** por puerto de control: no reescribe torrc, no
  sobrevive al reinicio; al arrancar manda la Welcome Screen.
- Solo activa líneas `Bridge` **ya configuradas** en torrc
  (Welcome Screen/Greeter). No inventa direcciones ni acepta
  líneas pegadas. Validación estructural por transporte
  (obfs4 exige `cert=`, snowflake/meek `url=`, meek además
  `front(s)=`), tope de 16 líneas aplicadas, sin caracteres que
  rompan el SETCONF entrecomillado.
- Comprueba que el `ClientTransportPlugin` del modo existe antes
  de aplicar; aplica todas las líneas en **un solo SETCONF**
  (comandos separados dejarían solo la última); lee de vuelta y
  verifica; si falla, **rollback** al estado runtime anterior en
  vez de éxito parcial.
- Las direcciones nunca salen del módulo: GUI/logs/errores solo
  ven modos y conteos. `UseBridges=1` sin líneas no cuenta como
  cobertura anti-ISP.
- Modos ofrecidos: `off|obfs4|snowflake|meek`. `webtunnel` se
  reconoce al leer plugins pero **no** es seleccionable: no
  afirmar «todos los transportes» ni añadirlo sin auditoría
  upstream propia (plugin, líneas, Welcome Screen, firewall).

Default seguro: **bridges off salvo censura real**. Sin censura,
Tor directo es lo más rápido y lo más común (mejor conjunto); un
bridge es tu guard con un conjunto mucho menor, y Snowflake en una
red sin censura distingue a ese usuario de la población Tails sin
bridges. Bridges ocultan el uso de Tor al ISP **sin garantía
absoluta**: un ISP hostil puede bloquear/throttlear igual.

## 2. Hallazgos abiertos (auditoría 2026-12-19)

Ordenados por riesgo de anonimato, no por facilidad. Ninguno se
arregla en este documento; quedan como guardrails hasta que el
código los cierre con tests.

### H1. «Ubicación cambiante» es el único builtin que desanonimiza

3 min de rotación + pin de salida aleatoria uniforme top-300.
Está advertido en su descripción y existe porque se pidió, pero:
no debe copiarse como plantilla a otros perfiles, no debe
presentarse como perfil de seguridad y su cadencia exacta de
3 min es una firma temporal (H2). Si se conserva, jitter y suelo
de H2 le aplican igual que a la rotación manual.

### H2. Rotación sin suelo, sin jitter y con dirtiness acoplada

- `torctl.set_rotation` y `profiles.validate_settings` aceptan
  **1..1440** minutos. La confirmación GUI para <10 min es solo
  GUI: backend y perfiles personalizados aceptan 1 min sin
  fricción. Un perfil custom puede guardar rotación 1, país de
  salida fijo, bridges y random, y persistir en la persistencia
  cifrada si está desbloqueada, para reaplicarse en otra sesión.
- `marock-tor-rotate` dispara NEWNYM en intervalos **exactos**
  (tick cada 1 min, stamp en minutos enteros, sin jitter): un
  observador en guard/ISP ve cadencia de reloj que un Tails stock
  no produce.
- `set_rotation` acopla `MaxCircuitDirtiness = minutos*60`: con
  1440 min son 24 h reutilizando salida (enlaza un día de
  actividad en un exit; si es hostil, lo ve todo) y con <10 min
  mata circuitos antes de amortizarlos (más lento y menos
  anónimo). Guardrail: suelo de 10 min en backend (o rechazo con
  presencia + advertencia explícita), jitter aleatorio ±25 % si
  la función se conserva, y desacoplar/capar la dirtiness para
  que «rotar cada X» nunca suba el default de 600 s.
- `set_rotation` devuelve `ok: True` con `warnings` si el SETCONF
  de dirtiness o el `systemctl enable/disable` del timer fallan,
  y escribe la conf **antes**: estado parcial que un perfil puede
  marcar como aplicado. Bridges ya hacen verify+rollback (§1.4);
  rotación debe hacer lo mismo (leer de vuelta dirtiness/timer y
  fallar cerrado) o el resultado debe ser error, no éxito con
  asterisco.

### H3. Presencia invertida: activar rotación y NEWNYM no exigen nada

En `marock-agentd._confirmation_reason`: pinnear país/relay,
relay aleatorio y cambiar bridges exigen confirmación de
presencia, y `profile_apply` también (siempre). Pero
`tor_set_rotation` solo la exige con `minutes == 0`
(**desactivar**), y `tor_new_identity` (NEWNYM) no la exige
nunca. Un proceso uid 1000 comprometido puede imponer la cadencia
exacta de H2 o NEWNYM repetido sin humano presente, aunque no
pueda pinnear. Guardrail: presencia también al **activar**
rotación (minutos > 0) y rate-limit o presencia para NEWNYM
repetido. Hasta entonces no afirmar «desanonimizar vía agentd
requiere presencia»: requiere presencia para pinnear/bridges y
para aplicar perfiles, no para rotar.
Además G-04 sigue reabierta (`grietas.md`, `anonimato-tor.md`
§5bis): la confirmación no se cita como cerrada sin test con bus
de sesión real (`BecomeMonitor` como uid 1000), suite corregida y
evidencia GNOME en la Lenovo. Nunca volver a enviar el código por
notificación del bus de sesión; si ningún canal entrega, fallar
cerrado.

### H4. Pin de entrada / relay aleatorio de entrada sigue existiendo

`set_entry_country`, `set_entry_relay` y
`random_relay(role="entry"|"both")` sustituyen el guard pinneado
por Tor con `StrictNodes 1`: anulan la defensa anti
guard-discovery y son de lo más identificable que hay. El pin de
salida ya encoge el conjunto; el de entrada además rompe el
modelo de guards. Guardrail: retirar el rol `entry` del relay
aleatorio y tratar todo pin de entrada como función experta con
doble confirmación, o eliminarlo. Mientras exista: nunca en
perfiles builtin, nunca por defecto, advertencia específica de
guard (no la genérica de país) y presencia siempre.
Lo mismo, en menor grado, para `exclude_country`: acumula países
con `StrictNodes 1` y cada exclusión encoge el conjunto; solo
con motivo claro y reversible desde «automático».

### H5. «Volver a automático» no restaura todo

`clear_node_prefs` solo resetea
`ExitNodes/EntryNodes/ExcludeNodes/StrictNodes`. No toca
rotación/`MaxCircuitDirtiness` ni bridges, pero la GUI lo vende
como «↩ Volver a automático (seguro)». Guardrail: o restaura
también rotación 0 + bridges al estado de Welcome Screen, o se
renombra a «Limpiar preferencias de nodos» en todas partes
(GUI, backend, docs). Prometer de más en el botón de rescate es
el peor sitio para prometer de más.

### H6. Los perfiles fuerzan bridges: off por defecto, snowflake en Anti-ISP

`profiles.apply` siempre ejecuta `tor_set_bridges` con el modo
del perfil. Como el default es `off`, aplicar Normal, Blindado,
Lockdown o Ubicación cambiante **apaga en sesión los bridges que
la Welcome Screen configuró** — en una red con censura eso puede
dejar a Tor sin conectar o exponer su uso al ISP justo al aplicar
el perfil «seguro». Y Anti-ISP impone `snowflake`: si el usuario
configuró obfs4/meek, el paso falla (perfil parcial, badge
limpiado) o cambia de transporte sin pedirlo. Guardrail: semántica
«no tocar» para bridges en perfiles que no sean anti-censura
(omitir el paso), y Anti-ISP debe usar el transporte ya
configurado en Welcome o fallar antes de tocar nada con un
mensaje accionable — nunca cambiar de transporte en silencio ni
apagar bridges como efecto colateral de otro perfil.
La misma lógica aplica a cualquier ajuste futuro de perfil:
«ausente» debe significar «no tocar», no «apagar».

### H7. `bridges_in_use` puede decir «ACTIVOS» antes de bootstrap 100 %

`isp_status` marca `bridges_in_use` con UseBridges + líneas +
plugin, y añade warning si bootstrap <100 %, pero la GUI imprime
«bridges ACTIVOS: tu ISP ve tráfico disfrazado» con el warning
detrás. Configurado ≠ conectado. Guardrail de copy/estado: hasta
bootstrap 100 % decir «bridges configurados, conectando (X %)»;
«activos/protegido» solo con bootstrap completo. Nunca dar por
confirmada la cobertura anti-ISP por el solo SETCONF verificado.

## 3. Qué no tocar (upstream congelado)

Sin cita upstream, diff revisado y leak-test, no se toca:

| Pieza | Regla |
|---|---|
| `/etc/tor/torrc` stock | Solo el `%include` idempotente de `99-marock.conf`. Nada de reescribirlo, reordenarlo ni generar uno propio. |
| `Sandbox 1`, `AvoidDiskWrites 1` | Los pone Tails; su helper desactiva Sandbox con transports. Duplicarlos o pisarlos crea divergencia futura. |
| SocksPorts e aislamiento (9050/9062/9063, flags `Isolate*`, netns de Tor Browser) | Congelados. App nueva → 9050 o revisión tipo upstream; nunca compartir 9062/9063 ni el netns del navegador; nada de SOCKS4 (DNS local). |
| `DNSPort` / resolv.conf / NetworkManager DNS | DNS solo vía Tor. Sin DoH/DoT, sin resolver LAN/público, sin «fallback». |
| `TransPort 9040` + automap `.onion` | Solo usuario `amnesia`, solo `.onion` mapeados. No REDIRECT general ni torsocks «para todo». |
| Puerto de control 127.0.0.1:**9052** + cookie | Es el de Tails stock (no 9051). Solo `marock-agentd`/`torctl.py` como root; ninguna app uid 1000 habla directo ni lee la cookie; no abrir `ControlPort` nuevo ni exponerlo fuera de loopback. |
| `DisableNetwork` y Welcome Screen | La bienvenida manda en bridges/transporte al arrancar. Marock no la salta ni pre-configura conexión. |
| `ClientTransportPlugin` y líneas `Bridge` de Welcome | Se leen, no se inventan ni se editan. Sin bridge empaquetado ni guard pre-sembrado. |
| Estado de Tor / guards (`/var/lib/tor`) | Amnésico como Tails. No persistir guard/estado en la persistencia cifrada «para ir más rápido»: enlaza sesiones y deja rastro forense. Requiere análisis de amenaza propio, hoy prohibido. |
| ferm/firewall upstream, IPv6 | Anti-Chupón y modos Secure/Lockdown solo añaden deny/contadores en tablas propias; nunca ACCEPT/REDIRECT/bypass, nunca IPv6 «por compatibilidad». Secure/Lockdown divergen localmente de stock: no afirmar perfil de red idéntico. |
| Tor Browser (prefs, extensiones, UA, ventana, nivel de seguridad, buscador, WebRTC) | Uniformidad de huella con millones de usuarios; cualquier «optimización» la rompe. |
| Versión de Tor/Tor Browser | La de Tails. Si upstream actualiza, Marock rebasea; nunca pinnear un Tor viejo ni forkear parámetros. |
| Relay/bridge/exit propio, onion services por defecto | Marock es cliente (`ClientOnly 1`). Nada de correr infraestructura Tor en la máquina del usuario por defecto. |

## 4. Perillas prohibidas (en torrc, perfiles y GUI)

Ninguna entra como «modo rápido», «modo seguro» ni default de
perfil. Varias existen hoy solo como opt-in manual con
advertencia (pinning); eso no las convierte en defaults
aceptables.

| Perilla | Por qué no |
|---|---|
| `EntryNodes`/`ExitNodes`/`ExcludeNodes`/`StrictNodes` por país o fingerprint | Conjunto mínimo y huella única; velocidad no garantizada. Solo opt-in experto (H4), nunca builtin. |
| `UseEntryGuards 0`, `NumEntryGuards`/`GuardLifetime` propios | Ataque del predecesor: guard hostil eventual casi seguro. |
| `MaxCircuitDirtiness` ↓ o ↑↑, NEWNYM temporizado frecuente | Reconstrucción + CAPTCHAs + timing enlazable, o un día entero en una salida (H2). |
| `NewCircuitPeriod` muy bajo, `CircuitBuildTimeout` bajo, `LearnCircuitBuildTimeout 0` | Patrón distinguible / mata circuitos viables en redes lentas; el adaptativo de Tor ya hace esto. |
| `ReducedCircuitPadding 1`, `CircuitPadding 0`, `ConnectionPadding 0`, `KeepalivePeriod` agresivo | Firma de tráfico distinta a todo Tails stock. Padding en `auto`/default, punto. |
| `FascistFirewall` / `ReachableAddresses` | Rompe bridges/obfs4; no acelera ni anonimiza. |
| `HardwareAccel`, `FetchUselessDescriptors 1`, `DownloadExtraInfo 1` | Divergencia sin beneficio; tráfico de directorio extra es fingerprint de volumen/timing. |
| VPN antes/después de Tor, proxy chains, SSH tunnels | Punto único de correlación/confianza y distinguible. No se ofrece; la GUI ya lo dice. |
| DNS propio/DoH «rápido», NTP clearnet, telemetría/updates directos | Fuga fuera de Tor. Todo egress es Tor o no es. |
| Relay aleatorio uniforme (top-300) como «selección de Tor» | Tor pondera por ancho de banda; lo uniforme sobre-representa exits medianos y distingue población Marock estadísticamente. Opt-in advertido o nada. |
| Bridges por defecto «por si acaso» / transporte impuesto | Conjunto menor y huella frente al ISP sin necesidad; el transporte lo elige la censura local + Welcome, no un preset (H6). |

## 5. Copy: qué se puede y qué no se puede afirmar

Permitido (si es verdad en esa sesión):

- «Tor igual que Tails por defecto, con controles extra opt-in
  que pueden reducir el anonimato.»
- «Sin bridges tu ISP ve que usas Tor (no qué haces); con bridges
  el tráfico se disfraza, sin garantía absoluta» — y solo con
  bootstrap 100 % (H7).
- «Nueva identidad pide circuitos nuevos; tu guard no cambia.»
- «Ubicación Tor = país del relay de salida según geoip de Tor,
  aproximado; no es tu ubicación real.»

Prohibido:

- «Más anónimo que Tails», «blindadísimo» aplicado a Tor,
  «indetectable», «protección ante tu ISP» como garantía.
- «Rotar cada X minutos te hace más anónimo», «relay aleatorio =
  selección de Tor», «salida cercana/rápida», Mbps o «Tor
  acelerado» (ver `tor-rendimiento.md` §10: la velocidad no es
  un tier).
- «Dormant/HardwareAccel reduce tu huella» (ya salieron del
  snippet por falsos).
- «Volver a automático» mientras H5 siga abierto, y cualquier
  claim de indistinguibilidad total: Marock se distingue
  localmente (apps, wallpaper, firewall Secure, MAC/DHCP
  endurecidos) aunque el tráfico Tor por defecto sea el de stock.

## 6. Checklist de revisión y tests guardianes

Todo cambio en torrc/perfiles/rotación/bridges debe pasar:

- [ ] ¿El default resultante es idéntico a Tails/Tor stock en el
      cable? Si no, ¿es opt-in, advertido, reversible y con
      presencia (H3)? ¿Está fuera de torrc?
- [ ] ¿Algún builtin nuevo/modificado activa rotación, pinning,
      random o bridges forzados? Rechazar salvo excepción
      documentada tipo H1/H6.
- [ ] ¿Aplicar un perfil puede apagar bridges de Welcome o
      cambiar de transporte en silencio (H6)? ¿Un paso fallido
      deja éxito parcial marcado como aplicado (H2)?
- [ ] ¿Direcciones de bridge, destinos, IPs o dominios pueden
      llegar a GUI/logs/errores/diagnósticos? Solo modos, conteos
      y agregados.
- [ ] Bump de Tails: re-auditar `99-marock.conf` contra torrc
      stock + GETCONF, confirmar puerto de control y transports
      de Welcome, y correr `tests/tor-leaks/` (gate en
      `privacy/tor.md` §4).

Tests a añadir/mantener (hoy faltan los marcados ⚠️):

- ⚠️ torrc: valores exactos de §1.1 y ausencia de perillas de §4
  (`NumEntryGuards`, `CircuitBuildTimeout`, `CircuitPadding`,
  `ConnectionPadding`, `FascistFirewall`, `ReachableAddresses`,
  pinning, `Sandbox`, `Bridge`, `UseBridges`).
- ⚠️ Ningún builtin salvo «Ubicación cambiante» rota (<10 min o
  en absoluto), pinnea ni usa random; Anti-ISP es el único con
  bridges y solo en modo «no tocar/configurado» tras H6.
- ⚠️ Backend rechaza o exige presencia para rotación 1..9 y para
  activarla en general (H2/H3); NEWNYM repetido tiene rate-limit.
- ⚠️ «Automático» restaura nodos + rotación + bridges, o el
  nombre del botón coincide con su alcance (H5).
- ⚠️ Aplicar Normal/Blindado/Lockdown con bridges de Welcome
  activos no los apaga; Anti-ISP con solo obfs4 configurado no
  impone snowflake (H6).
- ⚠️ `set_rotation` con SETCONF/timer fallando no devuelve éxito
  ni marca perfil aplicado (H2); `isp_status` con bootstrap <100 %
  no se presenta como «activo» (H7).
- Mantener: timer no habilitado por defecto, bridges exigen
  líneas previas + plugin + verify/rollback en un solo SETCONF,
  direcciones nunca devueltas, pinning advierte y exige
  presencia, perfiles builtin no borrables ni sombreados por
  customs.

## 7. Resumen para el integrador

Mantener: snippet defaults-only, perfiles de seguridad con
rotación 0 y sin pinning, bridges runtime-only desde Welcome con
verify/rollback, timer apagado de fábrica, advertencias honestas
ya presentes en GUI/backend.

Corregir antes de cualquier claim nuevo de anonimato: H3
(presencia al activar rotación/NEWNYM), H6 (perfiles que apagan o
imponen bridges), H5 («automático» parcial), H2 (suelo/jitter/
dirtiness/éxito parcial), H4 (pin de entrada), H7 (copy de
bootstrap) y el test guardián estrecho de §1.1. Y la evidencia
que falta no es de código: captura comparativa stock vs Marock en
la Lenovo (bootstrap, destinos de directorio/guard, cadencia con
y sin rotación) antes de afirmar indistinguibilidad.
