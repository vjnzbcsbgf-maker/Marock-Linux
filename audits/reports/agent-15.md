# Agente 15 — Network Architecture Engineer: reporte

## Archivos cambiados
- `docs/network-security.md` (nuevo, 197 líneas, en inglés según BASELINE)
- `audits/reports/agent-15.md` (este reporte)
- Nada más. Sin commit/push, sin apt.

## Implementación
Modelo de red estricto sobre Tails 7.19 sin tocar el Tor enforcement
upstream. Contenido:
- 6 clases de egreso exhaustivas (E1 Tor/`debian-tor`, E2 apps vía
  SOCKS/transparente, E3 time-sync `clearnet`, E4 Unsafe Browser en
  netns `clearnet`, E5 DHCP/RA/asociación, E6 LAN); todo lo demás es
  defecto. Fail-closed: sin Tor no hay Internet, nunca fallback clearnet.
- Inventario esperado de interfaces (lo, Ethernet, Wi-Fi, tethering USB,
  WWAN, Bluetooth, netns clearnet; puentes/VPN/TUN ausentes) y de
  servicios/listeneres (NetworkManager, wpa_supplicant, Tor; ausentes:
  SSH, Avahi, CUPS, Samba, UPnP, telemetría), con comandos read-only de
  verificación (`ss -tulnp`, `nmcli`, `ip route`, `resolv.conf`,
  `nft list ruleset`/`iptables-save`) y criterios de aprobación.
- Minimización: nada escucha por defecto, MAC aleatoria antes de
  asociar, sin fuga de hostname/mDNS/LLMNR, updates solo vía Tor,
  kill-switch fail-closed.
- Normal vs Secure Mode: Secure cierra el hueco upstream de LAN abierta
  (default-deny a LAN salvo DHCP/RA y excepciones por sesión), radios
  apagadas hasta acción del usuario, sin auto-join.
- Fronteras sin duplicar: Agente 16 mide/alerta sobre las clases aquí
  definidas; 17 posee config Tor/puertos/leak-tests; 18 implementa las
  reglas; 19 fingerprinting; 27 automatiza las verificaciones §3.
- 7 tests de aceptación de arquitectura de red.

Hechos upstream verificados en la doc oficial de diseño de Tails
(Network filter): ferm/iptables default-block, excepciones `debian-tor`
y `clearnet` (sin loopback), Unsafe Browser en netns, LAN RFC1918
abierta con DNS LAN prohibido, automap `127.192.0.0/10`, IPv6 a Tor no
soportado (tails#20490), UDP/ICMP descartados.

## Pruebas ejecutadas y resultados
- Cobertura de temas obligatorios por grep: 12/12 OK (`debian-tor`,
  `clearnet`, Anti-Chupón, Agentes 16/17/18, `ss -tulnp`, fail-closed,
  MAC randomization, Secure/Normal Mode, `127.192.0.0/10`).
- Sanidad Markdown (python3): 12 encabezados, fences balanceados,
  197 líneas / 1875 palabras.
- Fuentes contrastadas vía web: diseño Network filter de tails.net y
  release 7.19 (2026-12-08) coinciden con BASELINE.

## Limitaciones
- Inventario §3 es *esperado*, no medido: aún no hay imagen Marock
  booteada donde correr `ss -tulnp` real. Debe confirmarse contra la
  ISO 7.19 remasterizada (Agentes 04/27) y cualquier listener no
  listado bloquea release.
- Puertos SOCKS exactos no fijados aquí a propósito: son de Agente 17
  (leer `torrc` en la imagen, no asumir 9050).
- El lockdown LAN de Secure Mode es política especificada, no reglas:
  implementación y prueba de no-regresión (captive portal, impresoras)
  son de Agente 18.

## Riesgos restantes
- E3 (time-sync clearnet) y E4 (Unsafe Browser) son egresos clearnet
  reales: si no se acotan en tiempo/UX, son la vía de fuga más probable.
- LAN abierta en Normal Mode hereda el riesgo upstream; documentarlo al
  usuario, no presentarlo como seguro.
- IPv6: mientras Tor no lo soporte, cualquier RA/SLAAC mal filtrado es
  canal lateral; depende de reglas de 18 + leak-tests de 17.
- Tethering USB/Bluetooth PAN/WWAN pueden crear un segundo egreso si no
  heredan el mismo enforcement; test de aceptación §8.2/§8.7 debe
  cubrirlos en hardware real (Lenovo L340, Agente 26).
