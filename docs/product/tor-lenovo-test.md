# Marock Linux — Hoja discriminante de Tor en Lenovo: Tor Browser vs GUI

> Frente 2.5/60, 2026-12-19. Hoja de prueba en hardware real (Lenovo
> IdeaPad L340-15API) para cuando «Tor no conecta»: separar en **una
> misma sesión** si falla el daemon Tor (bootstrap), la GUI de Marock
> (`Marock Tor`, puerto de control, agentd), Tor Browser, el modo
> (Secure/Normal), la hora, o el tipo de conexión (directa vs bridge).
> Sin esta separación, cada parche es a ciegas. Complementa
> `tor-rendimiento.md` (lentitud) y `anonimato-tor.md`; no sustituye
> la prueba general de Lenovo ni prueba «stable».
>
> **Regla de oro:** entre la prueba de la GUI y la de Tor Browser no
> cambies nada — ni perfil, ni bridge, ni modo de firewall, ni
> «Nueva identidad» (NEWNYM), ni reiniciar Tor. Si cambias algo, ya
> no sabes qué arregló o rompió qué: anótalo como fase 2 (§6).

## 1. Cabecera de la sesión (rellenar antes de tocar nada)

| Campo | Valor |
|---|---|
| Fecha y hora real (tu teléfono) | |
| Imagen / CI probada (p. ej. `marock-linux-29-experimental-img`) | |
| ¿Provisionada con **esta** imagen? (Setup → BORRAR → CREATE) | sí / no / no sé |
| Modo de arranque | Secure / Normal |
| Hora que muestra el sistema (fecha + hora, tal cual) | |
| Diferencia aprox. vs hora real en UTC | ___ min (ver §2) |
| Wi-Fi conectado y con señal | sí / no · señal: buena / débil |
| Portal cautivo (hotel, etc.) pendiente | sí / no / no aplica |
| Perfil Marock aplicado | ninguno / Normal / Blindado / Lockdown / Anti-ISP / Ubicación cambiante / personalizado |
| Firewall / Anti-Chupón | modo: ___ · ¿error `agent.sock`? sí / no |
| Killswitch armado | sí / no |
| Rotación automática / relay o país fijado | ___ min / ninguno |
| **Conexión Tor** | **directa / bridge obfs4 / Snowflake / meek / no sé** |
| Bridge configurado en la pantalla de bienvenida | sí / no / no aplica |

Notas de la cabecera:

- **Provisionada con esta imagen:** si solo reflasheaste sin
  BORRAR → CREATE, Secure puede seguir usando el initrd viejo
  copiado en la partición BOOT cifrada al provisionar; un fallo en
  Secure así no prueba nada sobre la imagen nueva. Anótalo, no lo
  ocultes.
- **Nunca** pegues en la hoja ni en fotos: líneas de bridge obfs4,
  contraseñas, IP de salida, ni el nombre de tu red si no quieres.
  Basta el **tipo** de conexión (directa/obfs4/Snowflake/meek).

## 2. Hora del sistema (antes de culpar a Tor)

Tor no bootstrapea con el reloj muy desfasado, y Marock/Tails usa
**UTC**: que la hora mostrada no sea tu hora local de Mazatlán es
normal, no un error. No la «corrijas» a hora local.

1. Mira la fecha/hora del sistema y anótala en la cabecera.
2. Compara con tu teléfono convertido a UTC (Mazatlán = UTC−7 en
   horario estándar; verifica el desfase vigente ese día).
3. Anota la diferencia en minutos. Diferencia de horas o fecha
   equivocada = sospechoso principal, sobre todo en Secure, donde
   el firewall puede bloquear la sincronización de hora previa a
   Tor (ver `firewall.md`).

## 3. Línea de tiempo del bootstrap (%)

Desde que confirmas la conexión en la bienvenida / asistente de
conexión Tor, sin tocar nada más:

| Momento | Bootstrap % | Texto exacto si hay error |
|---|---|---|
| Al conectar (t=0) | | |
| ~1 min | | |
| ~3 min | | |
| ~5 min | | |
| ~10 min (directa/obfs4) | | |
| ~15 min (solo Snowflake/meek, más lentos) | | |
| Valor final / donde se queda atascado | ___ % tras ___ min | |

- Anota el **% exacto donde se atasca** y cuánto esperaste; «no
  conecta» sin % ni tiempo no discrimina nada.
- Guía orientativa (las fases varían por versión; manda el texto
  exacto, no esta tabla): % bajo ≈ contactando directorios/bridge;
  % medio ≈ descargando consenso/descriptores; 80–95 % ≈ conectando
  con el guard y estableciendo circuito; 100 % = Tor puede construir
  circuitos. Atascarse siempre en el mismo % en dos arranques es un
  dato; atascarse en % distinto cada vez sugiere red inestable.
- Si llega a 100 %, anota cuánto tardó. Eso también es un resultado.

## 4. Prueba A — GUI de Marock (`Marock Tor`), misma sesión

Sin cambiar nada de §1–§3:

| Pregunta | Respuesta |
|---|---|
| ¿Abre la app sin error? | sí / no · error exacto: |
| ¿Qué bootstrap % muestra? | ___ % (¿coincide con §3?) |
| ¿Banner de ubicación / país de salida? | sí / no / «aún no confirmado» |
| ¿Tabla de relays / circuitos con datos reales? | sí / no / vacía |
| ¿Panel Protección ante ISP dice bridges ACTIVOS? | sí / no / no aplica (directa) |
| ¿Algún error de `agent.sock` o de presencia? | sí / no · texto exacto: |

La GUI lee Tor por el puerto de control local (9052): si la GUI
falla pero Tor Browser navega (§5), el daemon está bien y el fallo
es de GUI/control/agentd — cambiar bridges o perfil no lo arregla.

## 5. Prueba B — Tor Browser, misma sesión, justo después

Sin NEWNYM, sin reiniciar Tor, sin cambiar perfil/bridge entre §4 y §5:

| Pregunta | Respuesta |
|---|---|
| ¿Abre Tor Browser sin error? | sí / no · error exacto: |
| ¿Carga `check.torproject.org` y dice que usas Tor? | sí / no / no carga |
| ¿Carga una página normal cualquiera? | sí / no · error exacto: |
| Si no carga, ¿qué dice: proxy, timeout, DNS, otro? | |

- Anota solo **sí/no** del chequeo: no copies ni fotografíes la IP
  de salida que muestra la página.
- Tor Browser usa el mismo daemon que la GUI; por eso el contraste
  A vs B en la misma sesión es lo que discrimina.

## 6. Matriz de decisión (qué significa cada combinación)

| GUI (§4) | Tor Browser (§5) | Bootstrap | Interpretación | Siguiente paso |
|---|---|---|---|---|
| OK, 100 % | OK | 100 % | Tor funciona en este modo y conexión | Repetir en el otro modo (§7); un modo no prueba el otro |
| OK, 100 % | Falla | 100 % | Daemon bien; fallo de Tor Browser (perfil, aislamiento, sitio concreto) | No tocar bridges/perfil; anotar error exacto del navegador |
| Falla / sin datos | OK | 100 % (según navegador) | Daemon bien; fallo GUI / puerto de control / agentd | Foto del error GUI; no cambiar conexión Tor |
| Falla | Falla | Atascado <100 %, mismo % | Bootstrap del daemon: hora, red local, bridge/directa o firewall del modo | Revisar §2 (hora) y §7–§8 cambiando **una** variable |
| Falla | Falla | 100 % en GUI pero nada navega | Circuitos no útiles o salida/DNS; no es bootstrap | Anotar errores exactos; un NEWNYM como fase 2, una sola vez |
| Error `agent.sock` | Lo que sea | Lo que sea | agentd/firewall, no necesariamente Tor | Anotar por separado; no mezclar con el diagnóstico Tor |

## 7. Contraste de modo: Secure vs Normal (segundo arranque)

Solo si §6 apunta al daemon, o para cerrar la prueba. Mismo Wi-Fi,
misma conexión (directa o mismo tipo de bridge), misma franja
horaria, y rellena otra cabecera completa (§1) para el segundo modo:

| | Secure | Normal |
|---|---|---|
| Provisionada con esta imagen (BORRAR → CREATE) | | no aplica |
| Hora del sistema / diferencia vs UTC | | |
| Conexión: directa / obfs4 / Snowflake / meek | | |
| Bootstrap final y tiempo | ___ % en ___ min | ___ % en ___ min |
| GUI OK / Tor Browser OK | / | / |

- **Normal OK y Secure falla** (todo lo demás igual) → sospechoso
  específico de Secure: firewall Secure/Lockdown (LAN/DNS/IPv6,
  portal cautivo, sincronización de hora), o BOOT/initrd viejo si
  no hubo BORRAR → CREATE. No es «tu Wi-Fi».
- **Ambos fallan igual** → causa común: hora, red, bridge/directa o
  daemon, no el modo.
- **Secure OK y Normal falla** → anótalo tal cual con errores
  exactos; no lo fuerces a encajar en lo esperado.

## 8. Contraste de conexión: directa vs bridge (una variable)

Solo como fase 2, un cambio por arranque, anotando cada intento
como fila nueva (modo y hora incluidos). Los bridges se configuran
en la pantalla de bienvenida; Marock nunca inventa direcciones.

| # | Modo | Conexión | Hora OK | Bootstrap final / tiempo | GUI | Browser |
|---|---|---|---|---|---|---|
| 1 | | directa | | | | |
| 2 | | obfs4 / Snowflake / meek | | | | |

- **Directa OK, bridge falla** → bridge/plugin/configuración de
  bienvenida; Tor y la red están bien.
- **Bridge OK, directa falla** → posible bloqueo de Tor directo en
  esa red; el bridge es la vía, no un parche temporal.
- **Ambas fallan en el mismo %** → vuelve a hora/red/firewall del
  modo (§2, §7); cambiar de bridge otra vez no discrimina.
- Sin censura, la conexión directa es lo normal y lo más rápido;
  no actives bridges «por si acaso» durante la prueba
  (`tor-rendimiento.md` §6).

## 9. Qué no hacer durante la prueba

- No reiniciar Tor, aplicar perfiles ni pulsar NEWNYM entre la
  prueba A y la B; cada intervención empieza una fase nueva y se
  anota con su hora y su %.
- No cambiar a la vez modo + bridge + perfil: tres variables, cero
  conclusiones.
- No fijar relay/país «para probar»: reduce el anonimato y contamina
  el diagnóstico. La selección automática es la línea base.
- No declarar «Tor arreglado» por un solo modo o una sola sesión:
  lo probado es «GUI 100 % + Tor Browser OK, en Secure, conexión
  directa, esta imagen, esta red, esta fecha» — y lo mismo aparte
  para Normal si se afirma.

## 10. Reporte corto para enviar (copiar y rellenar)

```text
Imagen/CI:
Provisionada con esta imagen (BORRAR→CREATE): sí/no
Modo: Secure/Normal
Hora sistema vs UTC: dif. ___ min
Conexión: directa/obfs4/Snowflake/meek · Wi-Fi OK: sí/no
Perfil/firewall: ___ · error agent.sock: sí/no
Bootstrap: ___ % tras ___ min (atascado en ___ %)
GUI Marock Tor: OK/falla · error exacto:
Tor Browser: OK/falla · check.torproject sí/no · error exacto:
Fotos: escritorio, GUI y error (sin IP de salida ni líneas de bridge)
```

Con esos datos en la misma sesión se puede decidir si el siguiente
parche va al daemon/bootstrap, a la GUI/agentd, a Tor Browser, al
firewall de Secure o a la configuración de bridges — en vez de
parchear a ciegas y repetir el ciclo.
