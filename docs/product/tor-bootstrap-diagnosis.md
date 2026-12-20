# Marock Linux — Diagnóstico de bootstrap de Tor (sin debilitar el anonimato)

> **Estado: 0.3.0-experimental, NO-GO «stable»/venta.** Documento de
> diagnóstico (frente 2.1), no de resultados: a 2026-12-19 Tor no
> conectaba / iba lento en la Lenovo con CI #26/#27 y **ninguna causa
> está probada en hardware**. Este documento ordena las causas
> posibles por cómo se discriminan con evidencia de la *misma sesión*,
> para no «arreglar» a ciegas tocando torrc, ferm o el firewall.
> Complementa `firewall.md` (capas y contadores), `anonimato-tor.md`
> (qué no tocar), `tor-rendimiento.md` (lento ≠ atascado) y
> `privacy/tor.md` (contrato upstream congelado).

## 0. Regla de oro

**Ningún paso de diagnóstico abre clearnet.** Prohibido como «prueba»:
desactivar el firewall/ferm, añadir ACCEPT/REDIRECT, DNS del ISP o
DoH, NTP clearnet, VPN, fijar guard/salida «rápidos», quitar padding,
persistir estado de Tor, o navegar con una app fuera de Tor para ver
si «hay internet». Todo eso o filtra o huella, y además no discrimina:
si Tor conecta tras abrir clearnet, no sabes qué lo bloqueaba.
Las únicas palancas permitidas son las que ya existen por diseño:
modo `normal` del firewall Marock (cuenta y pasa a ferm, que sigue
default-deny), Unsafe Browser para portal cautivo, puentes desde el
Welcome Screen / asistente de conexión de Tails, y corregir la hora.

Segunda regla: **capturar antes de tocar**. Cambiar de modo, reiniciar
Tor o reflashear destruye la evidencia (contadores, TAG de bootstrap,
journal) y convierte un fallo reproducible en una anécdota.

## 1. Mapa auditado (qué puede bloquear qué)

Orden real de salida de un paquete, según el árbol actual:

| Capa | Dónde | Prioridad | Qué puede hacer a Tor |
|---|---|---|---|
| Anti-Chupón | `inet marock_antichupon` | -400 | Nada: solo contadores, sin veredicto. Si esta tabla falta, Tor no se entera. |
| Killswitch (opcional) | `inet marock_killswitch` | -300 | Drop total no-loopback. No se carga al boot; solo pánico o guard armado (§3.7). |
| Firewall Marock | `inet marock_firewall` | -5 | En `secure`/`lockdown` corta por categoría **antes** del accept de Tor (§3.3). Un drop aquí es final. |
| ferm (Tails) | iptables(-nft), `ferm.conf` upstream | filter 0 | Default-deny; solo `debian-tor` abre TCP a Internet; UDP/ICMP a Internet caen salvo allowlist upstream. Un accept de Marock **no** lo salta. |
| Tor | `tor@default`, control 127.0.0.1:9052, SOCKS 9050 | — | Snippet Marock = defaults de Tor 0.4.9.18 (`99-marock.conf`); sin pinning, sin Sandbox propio. |
| agentd / torctl | socket local → control port | — | Solo *reporta* y aplica modos/puentes runtime. Si agentd cae, la GUI miente, pero Tor puede estar perfecto (§3.8). |

Hechos del código que importan para discriminar:

- `marock-firewall.service` va `After=ferm.service nftables.service`
  y `Before=NetworkManager.service`, pero **sin `Requires=`**: si
  falla (p. ej. falta `debian-tor` o `nft`), NetworkManager arranca
  igual y solo ferm impone. Eso es degradado, pero Tor debería
  conectar como en Tails stock: *firewall Marock caído no explica por
  sí solo un Tor que no conecta*.
- En `secure`, las categorías DNS (53/853/5353/5355), IPv6 y LAN
  (incluye `100.64.0.0/10` CGNAT, multicast, rangos de documentación)
  se evalúan **antes** que el accept por uid `debian-tor` y antes que
  established/related. Tor no puede usarlas ni como side channel:
  es intencionado, y es la primera sospecha si solo falla en Secure.
- El accept de Tor marca el flujo con ct-mark `0x4d52`; las respuestas
  solo entran si llevan esa marca. Un flujo de Tor abierto *antes* de
  cargar la tabla (o antes de aplicar `secure` vía agentd) no lleva
  marca: sus respuestas caen en `secure` y la conexión se atasca
  hasta que Tor reconecta. Síntoma típico: «conectaba, apliqué
  Secure/perfil y se murió».
- La cadena limpia el packet-mark al entrar (`meta mark set 0`, -5,
  antes del filter de ferm). Si ferm o appnet dependieran de marks,
  se rompería en silencio; no está verificado contra un ruleset
  upstream booteado (`firewall.md`, límites conocidos).
- El forward-drop es incondicional en **todos** los modos, también
  `normal`. El netns `clearnet` upstream (Unsafe Browser y
  `tails-get-network-time`) vive tras un veth: si ese camino necesita
  forwarding/NAT del host, `normal` **no** es equivalente a stock
  para portal cautivo ni para sincronizar la hora. Sin probar en
  hardware (checklist 5 de `firewall.md`).
- `torctl.status()` reporta `bootstrap_percent`, circuitos y
  `node_prefs`, pero **no** `DisableNetwork` ni `UseBridges`
  (eso solo lo mira `isp_status`). La GUI puede mostrar «atascado al
  X %» cuando Tor está apagado a propósito por el Welcome Screen.
- Los puentes aplicados desde la GUI son runtime-only (control port):
  no sobreviven al reinicio; manda lo elegido en el Welcome Screen.
- El killswitch armado con `trigger_on_tor_down` dispara si Tor está
  ausente o con bootstrap conocido <100 % durante 30 s tras 120 s de
  gracia de boot. Una vez cargada la tabla -300, Tor ya no puede
  recuperarse solo: es un pestillo (§3.7).

## 2. Captura mínima de la misma sesión (antes de tocar nada)

En la sesión que falla, sin cambiar de modo ni reiniciar Tor. Todo es
lectura; nada de esto abre red. No compartir líneas de puente, MAC,
SSID ni IPs de guard: bastan TAG, contadores y estados.

```sh
date -u; uptime                       # hora UTC real vs la del sistema
cat /proc/cmdline                     # ¿marock.mode=secure? ¿qué imagen?
cat /etc/marock/firewall.mode 2>&1    # modo reportado (archivo, no prueba)
systemctl --failed --no-pager
systemctl status tor@default marock-firewall marock-antichupon \
  marock-agentd marock-tor-hardening ferm NetworkManager --no-pager
sudo nft list tables                  # ¿están las 3 tablas Marock? ¿killswitch?
sudo nft -j list counters table inet marock_firewall
sudo nft -j list counters table inet marock_antichupon
id -u debian-tor
grep '^define' /run/marock/marock-firewall.rendered.nft 2>&1
nmcli -t -f STATE,CONNECTIVITY general
ip -brief addr; ip route; ip -6 route
ss -tlnp | grep -E '9050|9052|5353'   # ¿Tor escucha?
ps -eo user,comm | grep -E 'tor|obfs4|snowflake|meek'
journalctl -b -u tor@default --no-pager | tail -n 80
```

Y el dato que más discrimina y hoy la GUI no da: el **TAG de
bootstrap** literal (`status/bootstrap-phase` vía GUI Tor de Tails,
asistente de conexión, o `torctl` `tor_status` → campo `bootstrap`,
que incluye `PROGRESS=` y `TAG=`). Anotar % + TAG + `SUMMARY` y la
hora. Después, **delta de contadores**: repetir los dos
`nft -j list counters` tras 60 s sin tocar nada y restar. Qué contador
crece dice en qué capa mueren los paquetes:

| Delta en 60 s | Lectura |
|---|---|
| `fw_out_tor` crece, `fw_blocked` no | Tor sale por Marock; el bloqueo está en ferm, en la red o en el guard/puente. |
| `fw_ipv6` + `fw_blocked` crecen | Tor intenta IPv6 y `secure` lo corta (§3.3). |
| `fw_lan` + `fw_blocked` crecen | Destino LAN/CGNAT/reservado: puente en LAN o guard inalcanzable por categoría. |
| `fw_dns` + `fw_blocked` crecen | Algo resuelve en claro: transporte PT o app, no Tor pelado. |
| `fw_final` + `fw_blocked` crecen, `fw_out_tor` plano | Sale un uid que no es `debian-tor` (PT con otro uid, §3.3) o `TOR_UID` mal renderizado (§3.6). |
| `ks_*_dropped` crece | Killswitch cargado: pestillo, §3.7. |
| Ningún contador Marock se mueve y no hay tabla | La tabla no cargó o la imagen no trae el overlay (§3.1); manda ferm. |
| `ac_out_total` crece pero `fw_*` no | Tráfico loopback/local (SOCKS): Anti-Chupón cuenta `lo`, no es salida real. |

Ojo con los contadores: se resetean al recargar su tabla (cambiar de
modo borra `fw_*`), las categorías se solapan (un paquete suma en
varias) y en `normal` la GUI reporta 0 bloqueados por política aunque
el contador crudo suba. Por eso delta y contador crudo, nunca la
cifra de la GUI sola.

## 3. Causas discriminantes

Ordenadas por probabilidad dado el historial CI #26/#27 (mismos
errores tras reflashear, Tor no conecta, Wi-Fi descartado por Mario:
no volver a culpar a su Wi-Fi sin evidencia nueva).

### 3.1 La imagen booteada no es la imagen que creemos

Secure usa el initrd copiado a la partición BOOT cifrada al
aprovisionar: reflashear sin BORRAR + CREATE deja el Secure viejo, y
un builder puede empaquetar sin el overlay de apps (ya pasó: faltaba
`/etc/marock` y las unidades caían con 226/NAMESPACE). Síntoma:
errores «iguales» tras un CI verde, unidades Marock ausentes o
fallando, `/etc/marock` inexistente, GUI sin agentd.
**Discrimina:** `systemctl --failed`, existencia de
`/etc/nftables/marock-firewall.nft` y `/usr/local/sbin/marock-agentd`
en la sesión, y si el modo booteado fue Normal o Secure (sin ese dato
no hay diagnóstico: Normal y Secure fallan por causas distintas).
**Arreglo seguro:** reaprovisionar BORRAR + CREATE con la imagen
nueva y repetir la captura; no tocar red.

### 3.2 Hora incorrecta + sincronización clearnet cortada

Tor rechaza consensos fuera de su ventana de validez: con el reloj
mal, bootstrap se atasca aunque la red sea perfecta. En `secure` no
hay exención para el usuario `clearnet`, así que
`tails-get-network-time` no puede corregir la hora; y el forward-drop
incondicional puede romper ese mismo camino también en `normal`
(§1). Es la causa que mejor explica «Wi-Fi bien, Tor nunca».
**Discrimina:** `date -u` contra una hora real conocida (el móvil) y
avisos de *clock skew* / consenso aún no válido o expirado en el
journal de Tor. Desfase de minutos u horas = culpable hasta demostrar
lo contrario.
**Arreglo seguro:** corregir la hora (BIOS/manual o sesión en
`normal` + Unsafe Browser/asistente upstream) y reintentar. Nunca un
daemon NTP clearnet nuevo: eso es fuga y huella (`privacy/tor.md`).

### 3.3 `secure`/`lockdown` corta lo que Tor o su transporte necesitan

Las categorías van antes que el accept de Tor (§1). Casos reales:
puente en dirección LAN (bloqueado por diseño en secure), guard o
puente solo-IPv6 o red IPv6-only/NAT64 (`64:ff9b::/96` está en
`lan_v6`: en secure no hay salida), intentos IPv6 de Tor cayendo en
bucle antes del fallback IPv4 (lentitud, no siempre fallo total), y
transporte PT (obfs4/snowflake/meek) corriendo con un uid distinto de
`debian-tor` o resolviendo el broker en claro: en secure cae por
`fw_final`/`fw_dns`, y snowflake además necesita UDP WebRTC que ferm
solo deja si upstream lo permite para ese uid.
**Discrimina:** delta de contadores (§2) + `ps -eo user,comm` del PT +
si en `normal` (misma sesión, tras capturar) Tor conecta y en
`secure` no. Esa comparación normal-vs-secure es la prueba reina:
si falla igual en `normal`, Marock-firewall no es la causa principal.
**Arreglo seguro:** puentes públicos vía Welcome Screen, red con
IPv4, o `normal` solo para el portal y volver a `secure`. No abrir
LAN/DNS/IPv6 «para Tor»: eso deshace el modo.

### 3.4 Tor apagado a propósito: Welcome / `DisableNetwork`

Tails arranca con Tor en `DisableNetwork 1` hasta que el usuario
completa el Welcome Screen / asistente de conexión. Si ese flujo no
se completó (o un perfil/GUI lo dejó así), bootstrap se queda bajo
sin error de red, y `tor_status` no lo reporta (§1).
**Discrimina:** asistente de conexión de Tails mostrando «sin
conectar» por elección, TAG temprano sin intentos de conexión, y
contadores planos (Tor ni lo intenta: `fw_out_tor` no crece).
**Arreglo seguro:** completar el asistente upstream. Mejora de
producto pendiente: que `tor_status` incluya `DisableNetwork` y
`UseBridges` para que la GUI diga «apagado por Welcome» en vez de
«atascado».

### 3.5 Portal cautivo / red que intercepta

Asociación Wi-Fi y DHCP correctos, pero la red exige login web o
intercepta TCP: los intentos al guard mueren o se resetean. En
`secure` el portal no puede funcionar (LAN/DNS cortados, por diseño)
y el chequeo de conectividad de NM está desactivado en Marock, así
que nada avisa. El forward-drop puede romper además el Unsafe
Browser incluso en `normal` (§1): eso sería bug nuestro, no del
portal.
**Discrimina:** en `normal`, Unsafe Browser llega al portal (o no:
si ni eso, sospechar forward-drop/netns); journal de Tor con
conexiones al guard que se resetean; contadores Marock sin bloqueos
de categoría.
**Arreglo seguro:** login por Unsafe Browser en `normal`, luego
`secure`. Nunca una app clearnet «de prueba» fuera del netns upstream.

### 3.6 Render del firewall: `TOR_UID` o modo que no coinciden con lo cargado

La plantilla lleva `TOR_UID = 0` y ambos cargadores se niegan a
aplicarla sin sustituir; agentd exige exactamente un `define` por
nombre. Pero el modo *reportado* puede divergir del *cargado* (unidad
fallida sin escribir `firewall.mode`, escritura fallida tras cargar,
archivo corrupto tras el boot: ver `firewall.md`). Y un flujo abierto
antes de cargar la tabla pierde las respuestas en secure (§1).
**Discrimina:** `id -u debian-tor` contra el `skuid` en
`nft list chain inet marock_firewall output` y contra el render en
`/run/marock/`; modo del archivo contra los `MODE_*` renderizados;
si el fallo empezó justo al aplicar un perfil/modo con Tor ya
conectado.
**Arreglo seguro:** reaplicar el modo con Tor reiniciado por el
asistente upstream; a medio plazo, que agentd lea el modo de la tabla
cargada, no del archivo.

### 3.7 Killswitch en pestillo

Si el usuario lo armó con disparo por Tor caído, un bootstrap lento
(>30 s bajo 100 % tras la gracia de boot) carga la tabla -300 y Tor
ya no puede completar nunca: el síntoma «Tor no conecta» es entonces
*consecuencia* del killswitch, no su causa. Desarmado por defecto;
solo aplica si Mario lo armó.
**Discrimina:** `nft list tables` muestra `marock_killswitch` y
`ks_out_dropped` crece; alerta del guard en el journal.
**Arreglo seguro:** restaurar desde la GUI (borra la tabla) y no
armar el disparo por Tor caído hasta que el bootstrap en hardware
sea fiable; un guard que se dispara con bootstrap lento convierte
lentitud en corte total.

### 3.8 Falso negativo de GUI/agentd (Tor bien, Marock no lo ve)

agentd caído (226/NAMESPACE sin `/etc/marock`, AppArmor, socket),
cookie de control ilegible o puerto equivocado hacen que la GUI Tor
diga «sin conexión» con Tor al 100 %. El control es 9052 (no 9051) y
`torctl` ya lo usa; la cookie vive en `/run/tor/control.authcookie`.
**Discrimina:** Tor Browser / asistente de Tails al 100 % mientras la
GUI Marock falla; `ss` muestra 9050/9052 escuchando;
`systemctl status marock-agentd`.
**Arreglo seguro:** arreglar agentd/overlay; no tocar Tor ni red por
un fallo de telemetría.

### 3.9 Pinning o puentes runtime heredados de un perfil/GUI

País/relay fijado (`EntryNodes`/`ExitNodes`/`ExcludeNodes` con
`StrictNodes`), rotación agresiva o puentes runtime de una sesión
anterior pueden hacer bootstrap lento o imposible si ese relay/puente
cae, y reducen el conjunto de anonimato. `tor_status` sí reporta
`node_prefs`: si no están vacíos, hay pinning activo.
**Discrimina:** `node_prefs` no nulos, `isp_status` con puentes
activos que el usuario no eligió en el Welcome, perfil «Ubicación
cambiante» aplicado.
**Arreglo seguro:** «Volver a automático» (`clear_node_prefs`) y
puentes solo desde el Welcome Screen. Nunca fijar un guard «cercano»
para salir del atasco.

### 3.10 ferm / interacción de doble pila nft+iptables

Marock (-5, `inet`) corre antes que el filter de ferm; un accept
nuestro no salta ferm, y el packet-mark se limpia antes de ferm
(§1). Un reinicio manual de `nftables.service`/`ferm.service` en
sesión puede además borrar tablas ajenas según su configuración
(`flush ruleset`), dejando un estado que no es ni stock ni Marock.
Sin verificar en hardware: es hipótesis, no hecho.
**Discrimina:** `nft list ruleset` completo en la sesión que falla
(tablas `ip`/`ip6` de ferm presentes, Marock presente, prioridades
-400/-300/-5), y si Tor conecta en `normal` con la tabla Marock
presente: si sí, ferm está bien y el problema es de modo/categoría.
**Arreglo seguro:** ninguno sobre ferm (congelado, `privacy/tor.md`);
si hay interacción, se arregla en la tabla Marock o en el orden de
unidades, nunca editando `ferm.conf`.

### 3.11 Red/ISP: censura, MTU, IPv6 preferida

Censura de Tor por el ISP (guard inalcanzable, reset al handshake),
PMTU blackhole (en `lockdown` el ICMP saliente cae; las respuestas
ICMP relacionadas sí entran) o una red que anuncia IPv6 sin salida
real pueden atascar bootstrap con todo lo demás correcto. Snowflake
es lento por diseño; meek, último recurso.
**Discrimina:** TAG atascado en conexión/handshake con guard con
contadores Marock limpios y hora correcta; mismo fallo en `normal`;
funciona con puentes obfs4 del Welcome en la misma red.
**Arreglo seguro:** puentes vía Welcome Screen. No bajar timeouts de
circuito ni `CircuitBuildTimeout`: en red lenta mata circuitos
viables y huella (`tor-rendimiento.md` §5).

### 3.12 torrc / snippet Marock

El snippet solo fija defaults de Tor y se incluye al final vía
`marock-tor-hardening.service`. Si la unidad falla, Tor arranca
stock (sin daño); si el snippet quedara inválido en un bump de Tails,
Tor ni arranca: no hay listener 9050/9052 y el journal lo dice.
**Discrimina:** `systemctl status tor@default`, journal con error de
configuración, ausencia de listeners. Bootstrap «atascado» con
listeners presentes descarta esta causa.
**Arreglo seguro:** re-auditar el snippet en cada bump de Tails
(GETCONF contra defaults); nunca «arreglar» bootstrap editando torrc
con valores no-default.

## 4. Árbol de decisión (una sesión, en orden)

1. ¿La GUI Marock falla pero Tor Browser/asistente Tails llega al
   100 %? → §3.8, telemetría. Fin.
2. ¿Faltan unidades/tablas Marock o `/etc/marock`, o Secure no se
   reaprovisionó tras reflashear? → §3.1. Capturar y reaprovisionar.
3. ¿`date -u` desfasada o aviso de clock skew? → §3.2. Corregir hora.
4. ¿Asistente de conexión sin completar / contadores planos? →
   §3.4 (`DisableNetwork`).
5. ¿Tabla `marock_killswitch` presente? → §3.7. Restaurar.
6. Delta de contadores 60 s (§2): categoría que crece → §3.3/§3.6;
   `fw_out_tor` crece sin bloqueos → red/ferm/guard: seguir.
7. Tras capturar, comparar `normal` vs `secure` en la misma red:
   solo falla secure → §3.3; falla igual → §3.5/§3.10/§3.11.
8. `node_prefs`/puentes no elegidos → §3.9. Volver a automático.
9. Todo limpio y TAG en handshake con guard → §3.11: puentes Welcome.

Cada paso deja registrado: modo (Normal/Secure + firewall.mode),
% + TAG, delta de contadores, hora UTC y si hubo portal/puentes.
Sin esos cinco datos, el siguiente CI se prueba a ciegas otra vez.

## 5. Qué no hacer (aunque «funcione»)

- Desactivar ferm/firewall o añadir ACCEPT «temporal» para probar.
- DNS del ISP, DoH/DoT, NTP clearnet o «ping a 8.8.8.8» como test.
- Fijar guard/salida, bajar padding/timeouts, `UseEntryGuards 0`.
- Persistir estado/guard de Tor entre sesiones para «arrancar rápido».
- Puentes por defecto o pegados en logs/docs (las líneas de puente
  no se comparten ni se registran; solo modo y conteo).
- Declarar «arreglado» por un boot en QEMU o un CI verde: la prueba
  es bootstrap 100 % en la Lenovo, en Normal y en Secure
  reaprovisionado, con la captura de §2 adjunta.

## 6. Mejoras de producto que este diagnóstico pide (sin tocar red)

1. `tor_status` debe incluir `DisableNetwork`, `UseBridges` y el TAG
   de bootstrap en lenguaje claro («apagado por Welcome», «esperando
   red», «handshake con guard»), para que la GUI discrimine sola.
2. La GUI de firewall debe mostrar el modo *cargado* (leído de la
   tabla) y avisar si diverge del archivo o si la tabla no existe.
3. Aviso visible si el reloj está desfasado y el modo es `secure`
   (la sincronización clearnet está cortada por diseño): decir
   «revisa la hora / pasa a normal para sincronizar», no fallar en
   silencio.
4. No armar por defecto el disparo del killswitch por Tor caído
   hasta tener bootstrap fiable en hardware (§3.7).
5. Test estructural que fije: categorías antes que accept de Tor,
   forward-drop documentado como no-equivalente a stock, y
   `tor_status` con los campos del punto 1.

## 7. Evidencia pendiente (gate)

Nada de lo anterior sustituye la prueba en la Lenovo: captura §2 en
Normal y en Secure (reaprovisionado BORRAR + CREATE), bootstrap a
100 % o TAG de atasco con delta de contadores, hora verificada, y
comparación normal-vs-secure en la misma red. Hasta entonces, Tor
«no conecta» sigue siendo un síntoma con doce causas posibles, no un
bug localizado, y no se vende ni se etiqueta como arreglado.
