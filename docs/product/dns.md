# Marock — DNS: resolución del sistema vía Tor (con excepciones declaradas)

> **Estado (0.3.0-experimental, no stable):** configuración y tests
> estáticos en el árbol; sin auditoría externa y sin la captura
> host-side en la Lenovo que cierra el gate de fuga (G-06 en
> `grietas.md`). Este documento describe el diseño y sus límites,
> no una garantía probada en campo. Relacionado: G-11 (DoH en
> 443) y G-10 (las tools pueden encoger el anonymity set).

Principio de diseño: **la resolución del sistema (glibc) no va al
router, al ISP ni a un resolvedor público**: va a Tor y se resuelve en
el nodo de salida. No hay resolvedor «de respaldo» para glibc: si Tor
no resuelve, esa vía falla, nunca cae a DNS directo. Esto **no** es
«ninguna consulta jamás»: quedan fuera, declaradas abajo, el Unsafe
Browser (clearnet upstream), una app que haga DoH por su cuenta en
443 y un proceso root comprometido (p. ej. el canal DHCP de G-08).
Frase comercial permitida: «DNS del sistema solo vía Tor, con
excepciones documentadas». Prohibido: «sin fugas DNS probado»,
«DNS siempre por Tor» sin matiz, «más anónimo que Tails».

## Cómo funciona (verificado en el squashfs de Tails 7.19.1)

Valores leídos directamente de la imagen oficial verificada, no de
documentación histórica:

| Pieza | Valor real upstream | Qué hace Marock |
|---|---|---|
| `torrc` | `DNSPort 5353`, `AutomapHostsOnResolve 1`, sufijos `.exit,.onion` | No lo toca: sin override de DNSPort ni resolvedor propio |
| `/etc/resolv.conf` | `nameserver 127.0.0.1` | Lo fija en el overlay + `options ndots:0 timeout:2 attempts:2 single-request`, sin `search`/`domain` |
| ferm | UDP `127.0.0.1:53` → `REDIRECT` a 5353; UDP a Internet bloqueado | El firewall Marock (Secure/Lockdown) además descarta y cuenta 53/853 salientes |
| NetworkManager | `conf.d/dns.conf`: `dns=none`; `dhcp=internal`; hostname DHCP desactivado | Añade `99-marock-dns.conf`: `dns=none` + `rc-manager=unmanaged` + `ipv4/ipv6.ignore-auto-dns=true` |
| `nsswitch.conf` | `hosts: files dns` (sin mDNS, sin `resolve`) | Lo fija idéntico en el overlay; el guardián vigila deriva |
| systemd-resolved | No instalado | Debe seguir así: ningún stub local que responda a la LAN |
| Avahi | Habilitado, wide-area DNS-SD activo, `publish-workstation=no` | `marock-dns-guard` lo enmascara en runtime cada arranque |

Flujo de una consulta: app → glibc → `127.0.0.1:53` → ferm redirige a
Tor `DNSPort 5353` → circuito Tor → el exit resuelve. El ISP y la LAN
solo ven tráfico Tor; el resolvedor del exit ve la consulta pero no
quién la hace (ese es el modelo Tor, no una fuga de Marock).
`.onion` se automapea localmente y nunca sale como consulta DNS.

## Quién ve qué (modelo honesto)

| Observador | Qué puede ver | Qué no debería ver |
|---|---|---|
| LAN / AP / ISP | Que hay tráfico Tor (o bridges), volumen y tiempos; DHCP de unión | Nombres consultados ni consultas al resolvedor del router |
| Nodo de salida / su resolvedor | Nombres resueltos y destino final | Tu IP real (salvo correlación fuera de este alcance) |
| Proveedor DoH elegido por una app | Las consultas de esa app, ligadas a su circuito | — (por eso se bloquea en Tor Browser; ver límites) |
| Unsafe Browser | Todo lo que resuelvas ahí lo ve la red local | Nada de la sesión principal: es un netns separado |

Comparativa sin maquillaje: frente a un Debian/Windows típico, aquí
no hay resolvedor del ISP ni DoH de proveedor por defecto; frente a
Tails stock, el modelo DNS es **el mismo de upstream** y Marock solo
añade fijación, guardián y contadores — no se afirma «más anónimo
que Tails». Una VPN con su propio DNS cambia el observador (el
proveedor VPN ve consultas y origen a la vez); Tor separa ambas
cosas, a cambio de que el exit resuelve y puede mentir (HTTPS y
`.onion` mitigan).

| Modo | DNS |
|---|---|
| Normal | resolv.conf/NM/nsswitch/DoH-policy/guardian activos; firewall Marock solo cuenta, manda el de Tails |
| Secure/Lockdown | Además, 53/853 salientes descartados y contados; portal cautivo no funciona (ver excepción) |

## Capas Marock

1. **resolv.conf fijado** (`apps/rootfs/etc/resolv.conf`): solo
   `127.0.0.1`, sin sufijos `search`/`domain` de DHCP (filtrarían
   nombres internos dentro de las consultas Tor) y `ndots:0` para que
   glibc no expanda sufijos jamás.
2. **NetworkManager** (`99-marock-dns.conf`): `dns=none` y
   `rc-manager=unmanaged` — NM nunca reescribe `resolv.conf` — e
   `ignore-auto-dns` v4/v6: un AP rogue o un router hostil ni siquiera
   puede *proponer* resolvedor. Esto vale también en Normal Mode.
3. **nsswitch fijado**: `hosts: files dns`. Sin módulos mDNS
   (broadcasts `.local` que anuncian presencia en la LAN) y sin
   `resolve` (stub de systemd-resolved). Re-diferenciar contra
   upstream en cada bump de Tails.
4. **DoH del navegador bloqueado por política**
   (`usr/local/lib/tor-browser/distribution/policies.json`):
   `DNSOverHTTPS: {Enabled: false, Locked: true}`, preservando la
   política upstream `DisableAppUpdate: true` que el overlay
   sobrescribe. Tor Browser ya trae DoH apagado por defecto; la
   política lo *bloquea* para que ni un clic ni un perfil heredado lo
   encienda. DoH dentro de Tor no filtraría al ISP, pero centralizaría
   todas las consultas en un proveedor (Cloudflare/Google) y rompería
   el modelo de resolución en el exit: por eso se prohíbe, no se
   «mejora» con un DoH «privado» elegido por Marock (eso además
   huellaría a todos los usuarios Marock igual).
5. **Firewall** (Secure/Lockdown): UDP 53/853/5353/5355 y TCP 53/853
   salientes descartados y contados (`fw_dns`) antes que el accept
   del UID de Tor y que el de established (Tor no necesita DNS
   directo: resuelve en el exit). Ojo a dos excepciones de orden en
   la cadena: loopback se acepta antes (es la vía a DNSPort) y el
   cliente DHCP root (UDP 68→67) también (G-08). DoQ (UDP 784/8853),
   DNSCrypt (5443) y NetBIOS (137) no tienen categoría propia: para
   un uid que no sea Tor caen en el default-deny final de Secure;
   el uid de Tor sí puede egresar a puertos no categorizados, porque
   necesita conectar a relays/bridges — la garantía es sobre apps,
   no sobre un Tor comprometido. En Normal Mode esta capa solo
   cuenta y manda el firewall de Tails.
6. **marock-dns-guard** (`usr/local/sbin/marock-dns-guard` +
   servicio systemd endurecido, sin red propia): cada 60 s audita
   `resolv.conf`; si aparece un nameserver no-loopback o sufijos
   search/domain, lo reescribe atómicamente a la forma Tor-only y lo
   registra. Audita deriva de nsswitch (solo la reporta, no la
   reescribe), enmascara Avahi en runtime **una vez al arrancar el
   guardián** (si alguien lo desenmascara después, no se re-enmascara
   hasta reiniciar el servicio) y deja estado en
   `/run/marock/dns-status.json` (tmpfs, 0644, solo sesión, sin
   nombres consultados; G-18). Fail-soft: nunca bloquea el arranque,
   y entre pasadas hay una ventana de hasta 60 s en la que un
   `resolv.conf` manipulado por root seguiría vigente — el firewall
   Secure es la barrera en esa ventana, no el guardián. Matiz de
   lectura del estado: `ok` puede ser `true` si resolv.conf se
   reparó aunque queden issues de nsswitch en la lista; lee
   `issues`, no solo `ok`. Un `nameserver ::1` se considera loopback
   válido y no se reescribe, pero ferm solo redirige IPv4: esa vía
   fallaría cerrada, no filtraría.

## Excepción honesta: portal cautivo

El **Unsafe Browser** vive en el netns clearnet de Tails, con su
propio `resolv.conf`, para poder pasar portales cautivos. Es diseño
upstream, está marcado visualmente como inseguro y Marock no lo
amplía: ninguna app Marock corre ahí. Todo lo que resuelvas en el
Unsafe Browser lo ve la red local — úsalo solo para el portal y
ciérralo. En Secure/Lockdown el portal ni siquiera funcionará
(LAN/DNS denegados): pasa a Normal, autentica, vuelve a Secure.

## Límites (sin maquillaje)

- **DoH en apps no-navegador**: una app que haga DoH por su cuenta
  dentro de un circuito Tor entrega sus consultas a ese proveedor
  DoH (no al ISP). El puerto 443 no se puede bloquear sin romper
  HTTPS; la defensa es Tor-only egress + no instalar apps que lo
  hagan. No mantenemos blocklist de IPs DoH: es frágil y huellaría.
- **El exit resuelve**: el resolvedor del nodo de salida ve los
  nombres; Tor separa quién pregunta de qué se pregunta, pero un
  exit malicioso puede mentir en respuestas DNS (mitigado por HTTPS
  y por `.onion`, que no usa DNS).
- **Avahi enmascarado** rompe descubrimiento `.local` de impresoras/
  servicios. Reversible por sesión:
  `systemctl unmask --runtime avahi-daemon.service avahi-daemon.socket`
  y `systemctl start avahi-daemon.service`. Al reiniciar vuelve a
  estar enmascarado.
- **SNI/ECH no es DNS**: el nombre en el ClientHello TLS lo ve el
  exit (y con ECH, no); eso es capa TLS, fuera de este documento.
- La evidencia es de código + squashfs upstream + tests; la captura
  host-side en la Lenovo (tcpdump fuera del USB) sigue siendo la
  prueba de fuga definitiva y está pendiente como gate.

## Verificación en la Lenovo

```sh
cat /etc/resolv.conf                 # solo 127.0.0.1, sin search
cat /run/marock/dns-status.json      # "ok": true
grep '^hosts:' /etc/nsswitch.conf    # files dns
systemctl is-enabled avahi-daemon    # masked (runtime)
dig @192.168.1.1 example.org         # debe fallar/timeout (Secure)
dig @8.8.8.8 example.org             # debe fallar/timeout (Secure)
getent hosts example.org             # resuelve vía Tor
# Tor Browser: about:policies -> DNSOverHTTPS bloqueado;
# Ajustes > Privacidad > DNS sobre HTTPS no editable.
```

Tests: `tests/apps/test_dns.py` (config, política DoH, lógica del
guardián, puertos del firewall) y `tests/tor-leaks/` para sondas en
el sistema arrancado.

## Criterio de cierre del gate (evidencia, no opinión)

El gate se cierra solo con captura **fuera** del USB (router/AP o
segunda máquina) en la Lenovo, en Normal y en Secure, archivada con
fecha y hash de imagen, donde: (1) no aparezca ninguna consulta
53/853/5353/5355 saliente ni DoH a un proveedor conocido durante
arranque, unión a red, navegación y reconexión; (2) `dig` directo a
router y a 8.8.8.8 falle en Secure; (3) `getent hosts` y Tor Browser
resuelvan; y (4) el Unsafe Browser sea la única excepción visible y
esté cerrado al terminar. Hasta entonces: «diseñado y testeado en
código», nunca «sin fugas probado».

## Matriz de evidencia (qué prueba qué)

| Afirmación | Evidencia hoy | Evidencia que falta |
|---|---|---|
| Config fijada (resolv.conf/NM/nsswitch/DoH-policy) | Tests estáticos `test_dns.py` verdes | — |
| Puertos 53/853/5353/5355 caen en Secure | Lectura del .nft + test de puertos | netlink real + captura host-side (G-06) |
| Sin consultas en claro en la LAN | Diseño upstream + capas Marock | Captura fuera del USB en Lenovo, Normal y Secure |
| DoH de apps de terceros | Límite declarado (443) | Ninguna posible por puertos; no prometerlo |

## Checklist antes de publicar cualquier claim DNS

- [ ] Captura host-side archivada con fecha + hash de imagen (gate de abajo).
- [ ] Texto revisado contra «frase permitida/prohibida» del encabezado.
- [ ] Bump de Tails re-diferenciado: torrc, ferm, NM `dns.conf`, nsswitch.
- [ ] Unsafe Browser descrito como excepción en la misma superficie.
