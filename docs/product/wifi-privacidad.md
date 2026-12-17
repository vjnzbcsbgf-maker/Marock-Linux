# Privacidad Wi-Fi / MAC / hostname — Marock Linux

Qué identificadores puede filtrar un portátil en la red local antes de
que Tor entre en juego, y qué hace Marock con cada uno. La configuración
vive en `apps/rootfs/etc/NetworkManager/conf.d/99-marock-wifi.conf` y se
verifica con tests estáticos en `tests/apps/test_wifi_privacidad.py`.

## El problema

Tor protege el tráfico que sale a Internet, pero al unirte a una red
Wi-Fi o Ethernet tu máquina habla primero con la red local, y ahí puede
dejar identificadores estables que permiten seguirla entre redes y
reinicios aunque todo lo demás vaya por Tor:

| Fuga | Quién la ve | Mitigación en Marock |
|---|---|---|
| MAC real en *probe requests* al escanear | Cualquiera con una antena cerca, sin asociarte | `wifi.scan-rand-mac-address=yes` |
| MAC real/stable al asociarte (Wi-Fi y Ethernet) | AP, switch, peers LAN, portal cautivo | `cloned-mac-address=stable` + máscara OUI (ver abajo) |
| Hostname en DHCP (opción 12/FQDN) | Servidor DHCP / operador de la red | `ipv4/ipv6.dhcp-send-hostname=false` |
| DHCP client-id / DUID / IAID derivados de MAC o machine-id | Servidor DHCP | `=stable` sembrados por `connection.stable-id=${CONNECTION}/${BOOT}` |
| IPv6 IID tipo EUI-64 (lleva la MAC dentro) | Red local e Internet si hay IPv6 | `ipv6.addr-gen-mode=stable-privacy` + `ip6-privacy=2` |
| Anuncios mDNS/LLMNR (hostname a los peers) y LLDP (identidad al switch) | Toda la LAN | `connection.mdns/llmnr/lldp=0` |
| *Connectivity check* en claro al unirte | Servidor de la distro + red local | `[connectivity] enabled=false` |
| Que el DHCP te renombre el host | Sesiones/logs posteriores | `hostname-mode=none` |
| Deauth/disassoc falsificados (evil twin) | Atacante Wi-Fi cercano | `wifi.pmf=2` (PMF preferido) |

## Decisiones de diseño

**Estable por conexión y por arranque, no aleatorio en cada activación.**
`connection.stable-id=${CONNECTION}/${BOOT}` hace que MAC, client-id,
DUID, IAID e IID IPv6 sean constantes dentro de una sesión en una red
(el portal cautivo y el lease DHCP sobreviven a una reconexión) pero
distintos en cada red y en cada arranque. `${MAC}` no se usa a
propósito: sembraría desde la dirección permanente del hardware.

**Máscara que preserva el OUI (`FE:FF:FF:00:00:00`).** Solo se aleatoriza
la parte NIC, igual que el *spoofing* de Tails. Una MAC totalmente
aleatoria con el bit *locally-administered* es en sí misma una huella
que distingue al cliente de un Tails normal; preservar el OUI hace que
la dirección en el aire parezca la de la misma tarjeta de siempre, pero
de otro ejemplar.

**Relación con Tails.** Tails ya aleatoriza la parte NIC vía udev y pone
`cloned-mac-address=preserve` para que NetworkManager no toque la MAC.
El archivo de Marock (`99-`, ordena último y gana) añade la capa de NM
encima con la misma forma de máscara, y además protege si el usuario
desactivó el *MAC spoofing* en la Welcome Screen. Contrapartida
honesta: quien desactivó el spoofing a propósito para una red
restringida con *allowlist* de MAC seguirá recibiendo una parte NIC
aleatoria y puede que esa red lo rechace. Es el precio de no filtrar
nunca la MAC real por accidente.

**No se tocan `dhcp=` ni `dns=`.** Son de Tails (`dhcp=internal`,
`dns=none` para el DNS de Tor); sobreescribirlos podría romper el
comportamiento upstream de portal cautivo/Tor. El cliente DHCP interno
de NM tampoco envía *vendor-class* por defecto.

## Probe requests: el límite que queda

Con el escaneo aleatorizado, los probes de difusión (SSID comodín) salen
con MAC aleatoria. Pero las redes **ocultas** guardadas generan *probes
dirigidos* con el nombre de la red en claro: es la única forma de
encontrarlas, y revela a cualquiera que escuche a qué redes ocultas te
has conectado antes. Recomendación: no guardar perfiles de SSID oculto;
si una red es oculta, conéctate manualmente y borra el perfil después
(en Marock/Tails, sin persistencia, los perfiles mueren con la sesión).

## Límites honestos

- Son **valores por defecto de conexión**: un perfil guardado que fije
  explícitamente `cloned-mac-address=permanent` (o similar) gana sobre
  este archivo. Revisa perfiles importados.
- La **huella DHCP** (orden de opciones, option 55) sigue pareciendo la
  del cliente interno de NetworkManager/Debian, como en Tails. No se
  intenta imitar a otro sistema operativo.
- Nada de esto oculta la **presencia** de un cliente Wi-Fi ni su
  localización aproximada por señal; y un AP al que te asocias siempre
  ve la MAC (aleatorizada) de esa sesión.
- Actividad de red a nivel BIOS/firmware (p. ej. Intel AMT) está fuera
  del alcance del sistema operativo.
- Sin verificar aún en hardware: falta la captura en la Lenovo
  (segunda máquina escuchando) que confirme MAC ≠ permanente en probes
  y asociación, y ausencia de hostname en el DHCP. Hasta entonces esto
  es configuración + tests estáticos, no evidencia de campo.

## Cómo verificarlo (Lenovo / segunda máquina)

1. En Marock: `nmcli -f all connection show <perfil> | grep -E
   'cloned-mac|dhcp-send-hostname|stable-id|mdns|llmnr|lldp'` y
   `ip link show` — la MAC activa no debe ser la permanente
   (`ethtool -P <iface>` / etiqueta del equipo).
2. Reinicia y vuelve a la misma red: la MAC debe cambiar. Reconecta
   sin reiniciar: debe ser la misma.
3. Con una segunda máquina en modo monitor/captura: probes con MAC
   aleatoria (mismo OUI), DHCP sin opción 12 (hostname), sin mDNS/LLMNR.
4. Portal cautivo: debe seguir funcionando dentro de la sesión; si un
   portal exige MAC registrada entre reinicios, es la contrapartida
   esperada de rotar por arranque.
