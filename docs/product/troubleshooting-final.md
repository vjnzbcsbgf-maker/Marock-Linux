# Marock Linux — Troubleshooting final: Tor, agentd, firewall y BOOT obsoleto

> Guía única de diagnóstico para los cuatro fallos que más se repiten
> en hardware real. Marock sigue siendo `0.3.0-experimental`: no es
> «stable», no está auditado externamente y ningún arreglo de esta
> guía debe presentarse como probado en la Lenovo hasta verificarlo
> en la Lenovo, en el modo (Secure/Normal) del que se habla.
>
> **Regla de oro:** antes de diagnosticar Tor, agentd o firewall,
> descarta el BOOT obsoleto (§1). Reflashear actualiza Normal Mode;
> Secure Mode sigue arrancando el `vmlinuz` + `initrd.img` guardados
> en la partición cifrada `MAROCK-BOOT` el día del aprovisionamiento.
> «Reflasheé y sigue igual» en Secure, sin reaprovisionar, no prueba
> nada sobre la imagen nueva: prueba que Secure sigue con el initrd
> viejo, con sus errores viejos.

## 0. Orden de diagnóstico (no lo saltes)

1. **¿BOOT obsoleto?** (§1) — si Secure no fue reaprovisionado con
   esta imagen, todo lo demás puede ser el error viejo ya corregido.
2. **¿agentd vivo?** (§2) — sin `marock-agentd` no hay
   `/run/marock/agent.sock`, y la GUI (firewall, Tor, apps) falla en
   cascada aunque el daemon Tor esté bien.
3. **¿Firewall/Anti-Chupón cargados y en qué modo?** (§3) — el modo
   que muestra la GUI es un archivo, no prueba de reglas cargadas.
4. **¿Tor bootstrapea?** (§4) — solo con 1–3 descartados tiene
   sentido tocar bridges, perfil o conexión.

Anota siempre, en la misma sesión: imagen/CI, modo (Secure/Normal),
si se reaprovisionó con esta imagen, hora del sistema vs UTC,
bootstrap % exacto y texto exacto del error. «No conecta» sin esos
datos no discrimina nada. Nunca compartas contraseñas, líneas de
bridge obfs4 ni la IP de salida de Tor.

## 1. BOOT obsoleto: «mismos errores después de reflashear»

### Síntomas

- Normal Mode nuevo y funcionando, pero Secure Mode con los errores
  de la imagen anterior (apps que no abren, `agent.sock`, firewall,
  animaciones, Tor lento o sin conectar).
- El fallo «ya corregido» en una CI verde reaparece idéntico en
  Secure.
- La versión/comportamiento de Secure no cambia entre reflasheos.

### Causa

El aprovisionamiento copia kernel e initrd (con el overlay de apps
Marock) dentro de `MAROCK-BOOT` cifrada. Reflashear solo reescribe
la ESP y `MAROCKLIVE` (Normal). Sin un mecanismo de sincronización
de BOOT en la imagen arrancada, Secure ejecuta el initrd del día
del aprovisionamiento indefinidamente.

### Qué hacer hoy

1. **Respaldo cifrado verificado** de la persistencia en otro USB
   antes de tocar nada: reaprovisionar **no conserva** la
   persistencia ni las identidades sin respaldo restaurable.
2. Arranca **Setup** con la imagen nueva y reaprovisiona completo:
   `BORRAR` y después `CREATE`, siguiendo el wizard hasta
   `SETUP COMPLETE`. No interrumpas ni retires la USB.
3. Arranca **Secure Mode** (que Normal funcione no prueba Secure) y
   verifica en esa sesión: apps Marock, firewall/Anti-Chupón,
   agentd sin error de `agent.sock` y Tor al 100 %.
4. Solo entonces restaura el respaldo y desbloquea la persistencia
   con su contraseña (distinta de la de arranque).

### Qué no hacer

- No copies `vmlinuz`/`initrd.img` a mano dentro de BOOT: sin
  verificación de hash, compatibilidad con el squashfs de
  `MAROCK-SYSTEM` y escritura atómica, puedes dejar Secure sin
  arranque o con un kernel incompatible.
- No escribas `BORRAR` «para probar» sin respaldo: retira
  BOOT/SYSTEM/PERSIST de la instalación anterior.
- No des por hecho Boot Sync: el flujo de actualización sin borrar
  está definido en `boot-sync-user-flow.md`, pero solo debe usarse
  cuando la imagen arrancada muestre esa entrada de menú y sus
  notas lo declaren. Si no aparece, el camino vigente es el de
  arriba (respaldo → reflashear → reaprovisionar).

## 2. agentd / `agent.sock`: la GUI falla en cascada

### Síntomas

- Error de `agent.sock` o de presencia en las apps Marock.
- Firewall/Anti-Chupón, panel Tor o toolbox sin datos o sin
  responder, aunque Tor Browser navegue.
- Varias apps Marock fallan a la vez tras arrancar.

### Causas conocidas

- **BOOT obsoleto (§1):** el initrd viejo trae el agentd viejo.
  Es la primera sospecha si el error ya se corrigió en la imagen.
- **`/etc/marock` ausente:** las unidades con
  `ReadWritePaths=/etc/marock` morían con `226/NAMESPACE` si el
  directorio no existía en la imagen, tumbando agentd, firewall y
  apps a la vez. Las imágenes actuales lo crean
  (`ConfigurationDirectory=marock` y el directorio en el overlay);
  si reaparece en una imagen nueva y reaprovisionada, es regresión:
  repórtala con foto del error exacto, no la «arregles» creando
  directorios a mano en sesión (no sobrevive al reinicio y oculta
  la causa).
- **Overlay de apps ausente o parcial:** una imagen sin el overlay
  arranca «como Tails» sin herramientas Marock. Las builds actuales
  deben fallar cerradas si falta el overlay (centinela); si la
  imagen arrancó sin apps Marock, no es un problema de tu sesión:
  es la imagen. Anota su CI/hash y no sigas diagnosticando Tor
  sobre ella.

### Comprobación (solo lectura)

Con contraseña de administración definida en la bienvenida; si no
la definiste, no improvises: fotografía el error de la GUI y el
modo/versión, que eso ya discrimina.

```bash
systemctl status marock-agentd marock-firewall marock-antichupon --no-pager
ls -l /run/marock/agent.sock /etc/marock
journalctl -u marock-agentd -b --no-pager | tail -n 50
```

- `agent.sock` ausente + unidad fallida = agentd, no Tor. Cambiar
  bridges o perfil no lo arregla.
- Unidad activa y socket presente pero la GUI falla = anota el
  error exacto de la GUI; puede ser la app o el puerto de control
  de Tor (§4), no el daemon.
- No reinicies agentd en bucle ni desactives AppArmor/seccomp para
  «probar»: enmascara la causa y baja el blindaje que se está
  probando. Un reinicio anotado como fase 2, con su error previo
  guardado, es lo máximo.

## 3. Firewall / Anti-Chupón: modo mostrado ≠ reglas cargadas

Detalle completo y límites honestos en `firewall.md`. Para
diagnóstico basta esto:

### Síntomas y lectura correcta

- **«0 bloqueados» en modo `normal`:** es política de la GUI, no
  «ningún paquete cayó». En `normal` la capa Marock cuenta y deja
  pasar a la cadena de Tails (con caídas siempre activas: inválidos,
  spoofing de loopback, forwarding). No lo vendas ni lo leas como
  prueba de fuga o de ausencia de fuga.
- **Contadores que no cuadran entre sí:** Anti-Chupón cuenta también
  loopback (SOCKS local de Tor incluido) y las categorías se solapan
  (un paquete puede contar en varias). Son diagnóstico, nunca se
  suman, y no son «bytes que salieron de la máquina».
- **Modo en la GUI distinto de lo esperado:** el modo mostrado sale
  de `/etc/marock/firewall.mode`; si la unidad de arranque falló o
  la escritura del archivo falló tras cargar reglas, lo mostrado y
  lo cargado pueden divergir. Hasta que el daemon lea el modo de la
  tabla cargada, «modo en la GUI» es una afirmación sobre un
  archivo, no prueba de enforcement.
- **Sin tabla Marock:** si `debian-tor` o `nft` faltan al arrancar,
  la tabla Marock no se carga y solo enforce el firewall de Tails:
  estado degradado, no fail-closed de Marock. Debe reportarse como
  tal, no como «firewall funcionando».

### Comprobación (solo lectura)

```bash
cat /etc/marock/firewall.mode
sudo nft list ruleset | grep -E 'table inet marock_|priority'
systemctl status marock-firewall marock-antichupon --no-pager
```

Esperado: `inet marock_antichupon` (-400, solo contadores),
`inet marock_firewall` (-5, modo) y `inet marock_killswitch`
(-300) **solo** si el killswitch está armado/cargado; su ausencia
en un arranque normal no es un fallo.

### Interacciones que parecen «Tor roto» y son firewall

- **Portal cautivo / bridge en LAN:** en `secure`/`lockdown` la LAN
  se corta; inicia sesión del portal en `normal` y vuelve a
  `secure`. Bajar el modo exige confirmación de presencia; no la
  saltes ni la automatices.
- **Reloj muy desfasado en Secure:** sin exención para la
  sincronización de hora clearnet, Tor puede no bootstrapear hasta
  corregir la hora o pasar a `normal`. Revisa §4 antes de culpar a
  los bridges.
- No edites reglas `nft` a mano ni vacíes tablas para «que
  conecte»: si Tor solo conecta sin la capa Marock, eso es el dato
  a reportar (modo, tabla, contador que sube), no un arreglo.

## 4. Tor no conecta

La hoja discriminante completa, para rellenar en una misma sesión
en la Lenovo, es `tor-lenovo-test.md`; lentitud (no fallo) es
`tor-rendimiento.md`. Resumen operativo:

1. **Descarta §1–§3 primero.** BOOT viejo, agentd caído o firewall
   en `secure` con reloj mal explican «Tor no conecta» sin que el
   daemon Tor tenga ningún problema. Y no culpes al Wi-Fi del
   usuario sin datos: si Normal conecta y Secure no, con la misma
   red, el sospechoso es Secure (firewall/BOOT), no la red.
2. **Hora:** Marock/Tails muestra UTC; que no sea tu hora local es
   normal. Anota la diferencia en minutos contra tu teléfono en
   UTC. Diferencia de horas o fecha errónea = sospechoso principal.
3. **Bootstrap % y tiempo:** anota el % exacto donde se atasca y
   cuánto esperaste (directa/obfs4 ~10 min; Snowflake/meek son más
   lentos, ~15 min). Atascarse siempre en el mismo % en dos
   arranques es un dato; % distinto cada vez sugiere red inestable.
4. **GUI vs Tor Browser, misma sesión, sin tocar nada entre
   ambas:** la GUI lee el daemon por el puerto de control local
   (9052) y Tor Browser usa el mismo daemon.
   - GUI falla, Browser navega → daemon bien; fallo de
     GUI/control/agentd (§2). No cambies bridges.
   - GUI 100 %, Browser falla → daemon bien; fallo de Tor Browser
     o del sitio. No toques bridges/perfil.
   - Ambas fallan, bootstrap atascado <100 % → daemon/bootstrap:
     hora, red local, directa vs bridge o firewall del modo.
     Cambia **una** variable por arranque y anótala.
   - Error `agent.sock` → §2, por separado; no lo mezcles con el
     diagnóstico Tor.
5. **Directa vs bridge:** sin censura, directa es lo normal y lo
   más rápido; no actives bridges «por si acaso» durante la
   prueba. Directa OK y bridge falla = bridge/plugin/configuración
   de bienvenida. Bridge OK y directa falla = posible bloqueo de
   Tor directo en esa red. Marock nunca inventa direcciones de
   bridge: se configuran en la pantalla de bienvenida.
6. **No contamines la prueba:** nada de NEWNYM («Nueva identidad»),
   reiniciar Tor, cambiar perfil o fijar relay/país entre la
   prueba de GUI y la de Browser; cada intervención es una fase 2
   anotada con su hora y su %. Fijar relay/país además reduce el
   anonimato: la selección automática es la línea base.
7. **No declares «Tor arreglado»** por un modo o una sesión. Lo
   probado se enuncia completo: «GUI 100 % + Tor Browser OK, en
   Secure, conexión directa, esta imagen, esta red, esta fecha» —
   y lo mismo aparte para Normal si se afirma.

## 5. Matriz rápida síntoma → primera sospecha

| Síntoma | Primera sospecha | Sección |
|---|---|---|
| Mismos errores tras reflashear, solo en Secure | BOOT/initrd obsoleto | §1 |
| Normal bien, Secure mal (apps/Tor/firewall) | BOOT obsoleto o firewall Secure | §1, §3 |
| Error `agent.sock`, varias apps Marock caídas | agentd (o `/etc/marock` en imagen vieja) | §2 |
| Sin apps Marock, arranca «como Tails» | Overlay ausente: es la imagen | §2 |
| GUI Tor sin datos, Browser navega | GUI / puerto de control / agentd | §2, §4 |
| GUI 100 %, Browser no carga | Tor Browser o sitio, no daemon | §4 |
| Bootstrap atascado en el mismo % | Hora, red, bridge/directa, firewall del modo | §3, §4 |
| Tor conecta en Normal, no en Secure | Firewall Secure, reloj o BOOT viejo | §1, §3, §4 |
| Portal cautivo no abre en Secure | LAN cortada en `secure`: pasar por `normal` | §3 |
| «0 bloqueados» en `normal` | Política de conteo, no un fallo | §3 |
| Contadores Anti-Chupón «imposibles» | Loopback incluido, categorías solapadas | §3 |

## 6. Qué no hacer (en ningún caso)

- No desactivar firewall, AppArmor, dm-verity ni verificaciones
  para «que arranque/conecte»: si solo funciona sin blindaje, eso
  es el hallazgo a reportar, no la solución.
- No copiar archivos a mano dentro de BOOT, ni editar reglas `nft`,
  ni crear `/etc/marock` en sesión como «arreglo» permanente.
- No cambiar modo + bridge + perfil a la vez: tres variables, cero
  conclusiones.
- No teclear la contraseña de arranque en una pantalla distinta de
  la habitual: fotografía y trata la USB como sospechosa
  (`evil-maid.md`, `docs/recovery.md`).
- No afirmar «arreglado/stable» sin la verificación en hardware,
  en el modo afirmado, con la imagen reaprovisionada.

## 7. Reporte corto para pedir ayuda

```text
Imagen/CI y hash:
Reaprovisionada con esta imagen (BORRAR→CREATE): sí/no
Modo: Secure/Normal
Hora sistema vs UTC: dif. ___ min
Conexión Tor: directa/obfs4/Snowflake/meek · Wi-Fi OK: sí/no
Perfil/firewall: ___ · error agent.sock: sí/no
Bootstrap: ___ % tras ___ min (atascado en ___ %)
GUI Marock Tor: OK/falla · error exacto:
Tor Browser: OK/falla · check.torproject sí/no · error exacto:
systemctl/nft (si se pudo): estado de agentd/firewall/antichupon
Fotos: pantalla de error exacta (sin contraseñas, sin IP de
salida, sin líneas de bridge)
```

Con eso, en una sola sesión, se puede decidir si el siguiente
parche va al BOOT, a agentd, al firewall, al daemon Tor, a la GUI
o a la configuración de bridges — en vez de parchear a ciegas y
repetir el ciclo.
