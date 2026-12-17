# Marock — DNS seguro: solo vía Tor

Principio: **ninguna consulta DNS sale en claro, ninguna va al router,
al ISP ni a un resolvedor público elegido por una app.** Toda
resolución ocurre dentro de Tor y se resuelve en el nodo de salida.
No hay resolvedor «de respaldo»: si Tor no resuelve, no se resuelve
(fail-closed), nunca se cae a DNS directo.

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
5. **Firewall** (Secure/Lockdown): UDP/TCP 53 y 853 (DoT) salientes
   descartados y contados (`fw_dns`) antes que cualquier accept,
   incluido el UID de Tor (Tor no necesita DNS directo: resuelve en
   el exit). DoQ (UDP 784/8853), DNSCrypt (5443), mDNS (5353), LLMNR
   (5355) y NetBIOS (137) caen en el default-deny final. En Normal
   Mode esta capa solo cuenta y manda el firewall de Tails, que ya
   bloquea UDP saliente y DNS a la LAN.
6. **marock-dns-guard** (`usr/local/sbin/marock-dns-guard` +
   servicio systemd endurecido, sin red propia): cada 60 s audita
   `resolv.conf`; si aparece un nameserver no-loopback o sufijos
   search/domain, lo reescribe atómicamente a la forma Tor-only y lo
   registra. Audita deriva de nsswitch, enmascara Avahi en runtime y
   deja estado en `/run/marock/dns-status.json` (tmpfs, solo sesión,
   sin nombres consultados). Fail-soft: nunca bloquea el arranque.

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
