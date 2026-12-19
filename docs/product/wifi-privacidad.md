# Privacidad Wi-Fi / MAC / hostname — Marock Linux

> **Estado (0.3.0-experimental, no stable):** configuración de
> NetworkManager + tests estáticos; sin auditoría externa y sin
> captura en hardware real todavía (gate G-06 en `grietas.md`).
> Nada aquí oculta tu presencia en la red ni te hace «más anónimo
> que Tails»: la forma de la MAC imita a propósito el spoofing de
> Tails para no destacar. Ver también G-10 (fingerprint de las
> tools Marock en LAN) y G-18 (SSID/BSSID en estado/alertas
> locales legibles por otros procesos).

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
| MAC real en *probe requests* al escanear | Cualquiera con una antena cerca, sin asociarte | `wifi.scan-rand-mac-address=yes` + máscara de escaneo `FE:FF:FF:00:00:00` |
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
la parte NIC, igual que el *spoofing* de Tails. Contrapartida: el OUI
sigue revelando el fabricante (y acota el modelo de tarjeta) a quien
escuche; es el precio deliberado de parecerse a un Tails stock en vez
de destacar con una MAC locally-administered. No prometer «MAC
totalmente aleatoria» ni «irreconocible en la LAN». Una MAC totalmente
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

- `wifi.pmf=2` es **preferido, no requerido**: con un AP sin PMF
  (o evil twin que no lo ofrezca) la conexión sigue y los deauth
  falsificados vuelven a ser posibles. Subirlo a requerido
  rompería APs viejos; es un compromiso, no un bloqueo.
- La aleatorización de probes depende de que el driver/firmware
  de la tarjeta la soporte; en hardware que la ignore, el escaneo
  puede salir con la MAC real. Solo la captura en la Lenovo lo
  confirma para ese equipo concreto.
- El canal DHCP sigue existiendo por necesidad (obtener lease):
  en Secure el firewall acepta UDP 68→67 de root sin límite de
  destino/tamaño (G-08); un daemon root comprometido podría
  exfiltrar por ahí. La defensa real es que casi nada corra
  como root, no este archivo.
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

## Criterio de cierre del gate

Captura con segunda máquina (monitor) + registro DHCP del AP, en
la Lenovo y con hash de imagen archivado: probes y asociación con
MAC ≠ permanente y mismo OUI, MAC distinta tras reiniciar e igual
tras reconectar sin reiniciar, DHCP sin opción 12/FQDN ni
client-id derivado de la MAC real, y sin mDNS/LLMNR/LLDP. Si el
driver ignora la aleatorización de escaneo, se documenta como
límite de ese hardware, no se maquilla. Checklist del usuario:
no guardar SSID ocultos, revisar perfiles importados que fijen
`cloned-mac-address=permanent`, y asumir que el AP siempre ve
presencia, señal y la MAC de sesión.

## Lo que esta capa no toca (no venderlo como cubierto)

- **Huella 802.11**: capacidades/IEs del cliente, canales soportados,
  tasas y timing de asociación pueden fingerprintar el modelo/driver
  aunque la MAC rote. Marock no los normaliza (Tails tampoco).
- **El AP/portal siempre ve la sesión**: MAC de sesión, señal,
  horarios y volumen; un portal cautivo puede ligar esa MAC a una
  identidad (habitación, cuenta, pago) dentro de la sesión.
- **Ethernet**: el switch ve el puerto físico; rotar la MAC no oculta
  en qué toma estás enchufado.
- **Radios fuera de NM**: Bluetooth (nace apagado en Marock, pero si
  lo enciendes anuncia su propia dirección), WWAN/módem y NFC no los
  gobierna este archivo. Anti-Stingray no detecta IMSI catchers
  celulares (G-15): no vender «bloqueo de stingrays».
- **Mismo arranque = misma identidad de red**: reconectar, cambiar de
  AP del mismo perfil o reanudar dentro de la sesión conserva MAC e
  identificadores a propósito (portal/lease). La rotación es por
  arranque y por perfil de conexión, no por reconexión ni por hora.

## Matriz de evidencia

| Afirmación | Evidencia hoy | Falta |
|---|---|---|
| Valores NM fijados | Tests estáticos verdes | — |
| MAC ≠ permanente en aire | Diseño + forma Tails | Captura monitor en Lenovo (G-06) |
| DHCP sin hostname/client-id real | Config `stable`/`false` | Registro DHCP del AP en captura |
| Driver respeta scan-rand | Sin evidencia en este hardware | Captura de probes; si ignora, límite de hardware |

Frase permitida: «identificadores de red local rotan por arranque y
perfil, con la misma forma que Tails». Prohibido: «invisible en
Wi-Fi», «anti-stingray» a secas, «más anónimo que Tails».
