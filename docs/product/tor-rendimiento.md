# Marock Linux — Rendimiento de Tor sin bajar el anonimato

Mejora 72/80, 2026-12-17; actualizado 2026-12-18 (auditoría 300):
perfiles ya sin rotación forzada y torrc corregido, ver §1–§2.
Producto 0.3.0-experimental, NO-GO «stable»/venta (`grietas.md`):
ninguna cifra de velocidad Tor está medida en hardware todavía. Alcance: circuitos, guard de entrada y
rendimiento percibido. Complementa `privacy/tor.md` (contrato de
preservación upstream) y `docs/product/performance.md` (arranque/CPU
local). No se tocó código en esta pasada; las propuestas accionables
están en §7 para el integrador.

## 0. Veredicto en una frase

**El Tor más rápido que Marock puede ofrecer sin bajar el anonimato es
el Tor de Tails sin tocar.** Casi todo "truco de velocidad" que circula
(fijar relays rápidos, rotar circuitos, acortar timeouts, quitar
padding, elegir guard cercano) compra milisegundos pagando con conjunto
de anonimato, y varios ni siquiera aceleran: añaden reconstrucciones de
circuito, re-handshakes TLS y salidas nuevas que disparan CAPTCHAs.
Las ganancias reales y seguras están en tres sitios aburridos: la red
local del usuario, no estorbar a Tor con rotaciones forzadas, y que el
software de Marock (GUI/daemon) no consuma CPU ni sondee de más.

## 1. Estado actual auditado

| Pieza | Estado | Efecto en rendimiento |
|---|---|---|
| `etc/tor/torrc.d/99-marock.conf` | Solo valores = default de Tor 0.4.9.18 (verificados con GETCONF) o locales sin efecto en el cable: `SafeLogging 1`, `ClientOnly 1`, `DisableDebuggerAttachment 1`, `UseEntryGuards 1`, `ReducedCircuitPadding 0`, `ReducedConnectionPadding 0`, `FetchUselessDescriptors 0`, `DownloadExtraInfo 0`, `EnforceDistinctSubnets 1`, `ClientDNSRejectInternalAddresses 1`, `TestSocks 0`, `MaxCircuitDirtiness 600`, `NewCircuitPeriod 30`. **No** fija `Sandbox` (lo pone Tails), `AvoidDiskWrites`/`DormantClientTimeout` (ya upstream/default), `HardwareAccel` (retirado: no es lo que activa AES-NI, OpenSSL lo usa solo) ni `WarnUnsafeSocks` (obsoleto en Tor 0.4.9.18). Sin pinning. | Correcto y neutro en rendimiento. Al ir el `%include` al final, re-auditar en cada bump de Tails para no pisar un cambio upstream. Nada que acelerar aquí sin riesgo. |
| Rotación forzada (`marock-tor-rotate` + timer 1 min) | Desactivada por defecto (`ROTATION_MINUTES=0`); opt-in desde GUI/perfiles. | El timer en reposo cuesta ~0. El problema son los perfiles, ver §2. |
| `torctl.py` (backend) | Caché de consenso+geoip indexada por (ruta, mtime, tamaño); solo cachea éxitos. | Bien: antes cada sondeo re-parseaba ~7k relays y ~200k líneas geoip. Ya resuelto en la auditoría 11/30. |
| GUI `marock-tor` | Sondeo de ubicación cada 5 s (`GLib.timeout_add(5000, poll_location)`), con guardas anti-solape; tabla capada a 100 filas y globo a 400 puntos. | Red: cero (control port local). CPU: pequeña pero constante con la ventana abierta. Mejorable, §6. |
| Perfiles (`profiles.py`) | Blindado/Lockdown/Anti-ISP: `tor_rotation_minutes=0` (Anti-ISP suma Snowflake). Solo «Ubicación cambiante»: 3 min + relay aleatorio, con advertencia de que reduce anonimato. | ✅ Freno autoimpuesto retirado, §2. Snowflake sigue siendo el transporte lento por diseño. |
| Test guardián | `test_torrc_hardening_no_pinning_no_sandbox` verifica SafeLogging/ClientOnly y ausencia de pinning/Sandbox. | ⚠️ Estrecho: no fija los defaults explícitos (padding, guards, dirtiness) que el snippet ahora declara, §7. |

## 2. Rotación forzada en perfiles: retirado (era el freno autoimpuesto)

`set_rotation(minutes)` programa `SIGNAL NEWNYM` cada N minutos **y**
fija `MaxCircuitDirtiness = N*60`. El default de Tor es 10 minutos: un
circuito se reutiliza para streams nuevos durante 10 min desde su
primer uso, y Tor pre-construye circuitos (`NewCircuitPeriod` = 30 s)
para que casi nunca esperes a que se construya uno. Rotar a 5 o 3 min
mata circuitos antes de amortizar su construcción: cada rotación paga
construcción (3 hops) + TLS nuevo + posible salida lenta y CAPTCHAs.
Es más lento **y** menos anónimo: más salidas distintas por hora = más
oportunidades de caer en una salida hostil y más timing correlacionable.

Estado 2026-12-18, verificado en `profiles.py`: **Blindado, Lockdown y
Anti-ISP ya llevan `tor_rotation_minutes=0`** y sus textos lo dicen
(«Tor automático sin rotación forzada; rotar seguido reduce
anonimato»). Solo «Ubicación cambiante» conserva 3 min + relay
aleatorio, porque es la función pedida explícitamente y lleva la
advertencia. La rotación manual sigue disponible opt-in desde la GUI
con su advertencia para intervalos <10 min, nunca como valor de fábrica
de un perfil de seguridad máxima. Queda pendiente un test que fije que
ningún perfil builtin salvo ese rota <10 min (§7), para que no regrese
en silencio.

Nota de interacción: aplicar un perfil que desprotege (p. ej. volver a
firewall normal o fijar salida) pasa por la confirmación de presencia
de agentd (G-04 reabierta en `grietas.md`: el código ya no viaja por
el bus de sesión; falta evidencia GNOME real). Esa espera humana no es
lentitud de Tor y no debe atajarse debilitando la confirmación.

## 3. Circuitos: qué ya hace Tor por ti (y no hay que "ayudar")

- **Selección ponderada por ancho de banda:** Tor ya elige relays con
  probabilidad proporcional a su capacidad medida. Fijar "el relay más
  rápido" de la tabla de la GUI no gana velocidad sostenida (ese relay
  se congestiona, y su ancho de banda del consenso es histórico, no
  instantáneo) y te convierte en el único usuario con esa preferencia:
  huella perfecta. La GUI ya lo advierte; el mensaje de producto debe
  ser "la tabla es para mirar, no para optimizar".
- **Timeout adaptativo:** `LearnCircuitBuildTimeout` (default 1) aprende
  cuánto tarda tu red en construir circuitos y abandona los atascados en
  el percentil adecuado. Bajar `CircuitBuildTimeout` a mano en una red
  lenta (Wi-Fi de hotel, Snowflake) mata circuitos que habrían
  funcionado y entra en bucle de reintentos: más lento, no menos.
- **Control de congestión (desde Tor 0.4.7, tipo Vegas) y Conflux:**
  upstream ya gestiona colas y, donde aplica, reparte entre dos
  circuitos. No hay perilla de cliente que Marock deba tocar; la forma
  de "activarlo" es llevar el Tor de Tails al día, no parchearlo.
- **Stream isolation:** Tor Browser usa circuitos separados por sitio.
  Eso cuesta construcciones extra y es **intencionado**: compartir
  circuito entre sitios los correlaciona. Nunca "optimizar" compartiendo
  SOCKS auth ni apuntando apps al puerto equivocado (contrato en
  `privacy/tor.md` §1–2).
- **Padding de circuito:** queda en el default a propósito, fijado
  explícitamente a ese default (`ReducedCircuitPadding 0`,
  `ReducedConnectionPadding 0` en el snippet; `CircuitPadding`/
  `ConnectionPadding` sin fijar para seguir los parámetros de consenso
  como stock). Reducirlo ahorra bytes y regala
  una firma de tráfico distinguible de todo Tails stock. Prohibido.

## 4. Guard de entrada: lento de cambiar a propósito

El guard es el único relay que conoce tu IP real. Tor elige un conjunto
pequeño de guardias primarias y se queda con ellas **meses** (vida media
~120 días, máximo ~9 meses en el algoritmo actual). Cambiar de guard
seguido no es "más aleatorio = más anónimo": es comprar muchos boletos
de lotería hasta que uno sea hostil. Por eso:

- `NEWNYM` **no** cambia el guard, y eso es correcto. La GUI ya lo dice;
  nunca ofrecer un botón "cambiar guard" como función de velocidad o de
  privacidad. Si un guard es lento de verdad, Tor mismo lo degrada por
  inalcanzable/fallo; forzar `EntryNodes` a un guard "cercano" reduce el
  conjunto a los usuarios de ese guard y además la cercanía geográfica
  no predice el RTT del circuito completo (middle+exit mandan).
- **Amnesia vs persistencia de guard:** en Tails/Marock el estado de Tor
  vive en RAM; cada arranque puede tocar un guard nuevo y hay que
  descargar consenso y bootstrapear desde cero. Eso hace el primer
  minuto más lento que un Tor Browser de escritorio con estado
  persistente, y es el precio correcto: persistir guard/estado entre
  sesiones enlaza sesiones entre sí y deja rastro forense en la USB.
  No "arreglarlo" guardando estado de Tor en la persistencia cifrada
  sin una revisión de amenaza específica; el contrato actual
  (`privacy/tor.md` §2.7) lo prohíbe y este documento lo respalda.
- Lo que sí acelera el bootstrap sin tocar anonimato: hora correcta
  (htpdate ya lo hace upstream), red local estable antes de abrir el
  navegador, y no competir con descargas clearnet del portal cautivo.

## 5. Perillas prohibidas (rendimiento que cuesta anonimato)

Ninguna de estas debe entrar en torrc, perfiles ni GUI como "modo
rápido". Varias ya están prohibidas en `privacy/tor.md` §2; aquí queda
el porqué de rendimiento para responder a quien las proponga:

| Perilla | Promesa | Realidad |
|---|---|---|
| `EntryNodes`/`ExitNodes`/`ExcludeNodes`/`StrictNodes` por país o relay | "salida cercana/rápida" | Conjunto de anonimato mínimo y huella única; velocidad no garantizada. Solo opt-in manual con advertencia (ya existe). |
| `UseEntryGuards 0`, `NumEntryGuards` alto | "más guardias, más rápido" | Ataque del predecesor: eventual guard hostil casi seguro. |
| `MaxCircuitDirtiness` ↓ / NEWNYM frecuente | "circuitos frescos" | Reconstrucción + TLS + CAPTCHAs; más lento y menos anónimo (§2). |
| `MaxCircuitDirtiness` ↑↑ (horas) | "reutilizar circuito rápido" | Enlaza actividad de horas en una salida; si la salida es hostil, ve todo. |
| `CircuitBuildTimeout` bajo / `LearnCircuitBuildTimeout 0` | "descartar circuitos lentos" | En redes lentas mata circuitos viables; bucle de reintentos. |
| `NewCircuitPeriod` muy bajo | "siempre circuitos listos" | Carga extra a la red Tor y patrón distinguible; el default ya pre-construye. |
| `ReducedCircuitPadding 1` / `CircuitPadding 0` | "menos overhead" | Firma de tráfico distinta a Tails stock. |
| `ConnectionPadding 0`, `KeepalivePeriod` agresivo | "menos bytes/latencia" | Idem: distinguible; ganancia despreciable en cliente. |
| `FascistFirewall` / `ReachableAddresses` | "solo puertos rápidos" | Rompe puentes/obfs4; no acelera. |
| VPN antes/después de Tor | "VPN rápida + Tor" | Punto único de correlación y confianza; distinguible. Ya rechazado en GUI/docs. |
| DNS propio/DoH "para resolver rápido" | "DNS instantáneo" | Fuga de DNS fuera de Tor. El DNS va por Tor, punto. |
| Tor Browser: extensiones, prefs de rendimiento, quitar aislamiento | "navegador rápido" | Rompe uniformidad de huella con millones de usuarios. |

## 6. Ganancias seguras (donde sí trabajar)

1. **Red local primero.** Ethernet > Wi-Fi 5 GHz cerca del AP > Wi-Fi
   saturado. En la Lenovo, verificar que el driver (ath10k/rtw88 según
   variante) no entre en power-save agresivo que añada latencia; eso es
   compatibilidad de hardware (`docs/product/hardware.md`), no tuning
   de Tor. Completar el portal cautivo antes de culpar a Tor.
2. **Puentes solo si hay censura.** Sin censura, Tor directo es lo más
   rápido y lo más común (mejor conjunto). Con censura: obfs4 suele
   rendir mejor que Snowflake y meek es el último recurso, pero el
   orden real depende de la red/censura local: no prometerlo como
   ranking garantizado ni como «modo rápido». Nunca
   puentes por defecto "por si acaso": un bridge es tu guard, con
   conjunto mucho menor.
3. **No pelear con la rotación:** perfiles sin rotación forzada (§2) y
   NEWNYM manual solo cuando una salida concreta falla (un clic, no un
   temporizador).
4. **Higiene de sesión:** cerrar pestañas/descargas que compiten por el
   mismo circuito; descargas grandes por Tor serán lentas por diseño
   (red de voluntarios), y paralelizar con gestores agresivos castiga a
   la red y crea patrón. Nada de torrents sobre Tor: lentos, abusivos
   para las salidas y con fugas por trackers/DHT en clientes mal
   configurados.
5. **Servicios .onion cuando existan:** no salen a clearnet ni dependen
   de una salida; no prometas "más rápido" (son más hops), promete
   "sin salida que te bloquee o te espíe".
6. **Overhead local de Marock:** sondeo GUI de ubicación adaptativo —
   5 s solo con ventana visible y bootstrap <100 % o ubicación
   cambiante; 15–30 s (o pausa) con ventana oculta/minimizada y
   ubicación estable. El coste es CPU local, no red, pero en una
   IdeaPad con batería cuenta y es gratis de ahorrar. Ídem revisar que
   ningún guard (killswitch/stingray) sondee el control port más de lo
   necesario; ya tienen backoff (ver `performance.md`).
7. **Mantener Tor al día vía Tails:** cada rebase de Tails trae mejoras
   de congestión/Conflux y parches. La "optimización" de Marock es no
   quedarse atrás de upstream, nunca forkear parámetros.

## 7. Propuestas accionables para el integrador (priorizadas)

1. ~~Perfiles sin rotación forzada~~ **hecho** (§2). Falta solo el test
   que fije que ningún perfil builtin salvo «Ubicación cambiante»
   rota <10 min, para que no regrese en silencio.
2. **Sondeo GUI adaptativo** (§6.6): pausa con ventana no visible,
   backoff a 15–30 s si la ubicación no cambia en N sondeos.
3. **Ampliar el test guardián de torrc**: el snippet ahora declara
   defaults explícitos, así que el test debe fijar sus **valores**
   (`UseEntryGuards 1`, `ReducedCircuitPadding 0`,
   `ReducedConnectionPadding 0`, `MaxCircuitDirtiness 600`,
   `NewCircuitPeriod 30`) y la ausencia de las perillas de §5 que no
   deben aparecer (`NumEntryGuards`, `CircuitBuildTimeout`,
   `CircuitPadding`, `ConnectionPadding`, `FascistFirewall`,
   `ReachableAddresses`, pinning, `Sandbox`). En cada bump de Tails,
   re-verificar con GETCONF que siguen siendo los defaults upstream.
4. **Diagnóstico de lentitud de solo lectura en la GUI:** bootstrap %,
   circuitos construidos/pendientes, país de guard/salida y antigüedad
   del consenso, con árbol de decisión ("¿bootstrap <100 %? → red/
   puentes/hora; ¿bootstrap 100 % y un sitio lento? → NEWNYM una vez;
   ¿todo lento siempre? → red local"). Sin registrar destinos, IPs ni
   dominios: contadores y estados, nunca historial.
5. **Texto de producto:** en manual/landing, "rápido" solo como "sin
   frenos añadidos sobre Tails; Tor es una red de voluntarios y su
   velocidad varía". Prohibido prometer Mbps o "Tor acelerado".

## 8. Cómo medir sin mentir (pendiente en la Lenovo)

Ninguna cifra de velocidad de Tor puede publicarse desde la VM de
build. Protocolo mínimo en hardware real, misma red y franja horaria,
alternando orden para no sesgar por hora:

- **Bootstrap:** tiempo de encendido de Tor a 100 %, mediana y p95 de
  ≥10 arranques, Marock vs Tails stock misma versión.
- **Primer byte:** carga de una página de prueba fija (clearnet y
  .onion), ≥20 repeticiones por sistema, mediana/p95.
- **Throughput:** descarga de un archivo de tamaño fijo desde un
  espejo .onion, ≥10 repeticiones; reportar dispersión, no solo media
  (Tor varía mucho entre circuitos; una sola corrida no dice nada).
- **Criterio de aceptación:** Marock no regresa >10 % en mediana frente
  a Tails stock en ninguna métrica; si regresa, buscar overhead local
  (CPU/sondeos/perfiles), nunca "compensar" con perillas de §5.
- Anotar en cada corrida perfil aplicado, rotación (debe ser 0 salvo
  «Ubicación cambiante»), tipo de puente y modo Normal/Secure: sin eso
  las cifras no son comparables ni atribuibles.
- Registrar solo agregados locales; jamás destinos visitados durante la
  medición más allá de los endpoints de prueba declarados.

## 9. Límites honestos

- Tor es lento comparado con clearnet y seguirá siéndolo: 3 hops de
  voluntarios, aislamiento por sitio y padding son el precio del
  anonimato. Marock no puede ni debe prometer otra cosa.
- Un guard o salida lentos ocurren por azar; la respuesta correcta es
  esperar al recambio natural o un NEWNYM puntual, no fijar relays.
- Nada de esto se ha medido aún en la Lenovo física (gate del auditor
  final); §8 es el protocolo, no resultados.

## 10. Producto y soporte: la velocidad no es un tier

Ningún tier de pago puede vender «Tor más rápido»: no hay relays
propios, prioridad ni salidas premium que ofrecer sin encoger el
conjunto de anonimato (§5), y el código GPL es el mismo para quien
paga y quien no. Lo vendible con honestidad es hardware probado
(USB rápida: arranque/aprovisionamiento, no Tor), soporte que
diagnostique bien y auditoría/configuración revisada. Copy permitido:
«sin frenos añadidos sobre Tails; Tor es una red de voluntarios y su
velocidad varía». Copy prohibido: Mbps, «Tor acelerado», «salida
cercana/rápida incluida», comparativas de velocidad sin el protocolo
de §8 en hardware real.

### Triage «Tor va lento» (sin pedir destinos ni historial)
| Síntoma | Causa probable | Acción segura |
|---|---|---|
| Bootstrap <100 % | Red local, portal cautivo, hora, puente caído | Red/hora/puente; no tocar torrc |
| Bootstrap 100 %, un sitio lento o CAPTCHA | Salida concreta | NEWNYM una vez; no fijar salida |
| Todo lento siempre | Wi-Fi/red local, Snowflake/meek, perfil con rotación | Ethernet/5 GHz, revisar perfil (§2, §6) |
| Lento solo en Secure al arrancar | dm-verity/PBKDF2/USB, no Tor | `performance.md` §3.2; no «optimizar» Tor |
| Lento tras aplicar perfil | Rotación/salida aleatoria («Ubicación cambiante») o puentes | Volver a perfil sin rotación |

Registrar solo: modo, perfil, tipo de puente, bootstrap %, mediana/p95
de §8 y fecha. Nunca dominios, IPs de destino ni historial: el
diagnóstico de rendimiento no debe crear el rastro que Marock existe
para evitar.
