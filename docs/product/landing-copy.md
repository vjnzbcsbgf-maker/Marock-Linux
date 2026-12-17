# Marock Linux — Copy de landing (ES primario, titulares EN)

> **Regla de honestidad de esta página:** cada feature lleva su calificador real.
> Marock Linux hoy es **experimental** (v0.3.0-experimental),
> sin auditoría independiente completada y con veredicto interno **NO-GO para
> claims de "stable"** hasta cerrar las puertas de la auditoría final. Nada en
> esta página debe leerse como garantía de anonimato, seguridad o aptitud para
> un propósito concreto. Ver § Disclaimers.

---

## Hero

**Titular (ES):** Tu USB. Tu clave. Tu sistema.
**Subtitular:** Marock Linux es un sistema live enfocado en privacidad, derivado
de Tails: arranque cifrado con una sola clave, cortafuegos que solo deja
salir a Tor, y una suite de apps GNOME para controlar tu exposición —
cámara, micrófono, GPS, Bluetooth, relays de Tor y killswitch — sin tocar
tus datos cifrados cuando no quieres.

**CTA primario:** Descargar experimental (ISO + imagen instaladora)
**CTA secundario:** Leer el modelo de amenazas

**Headline variants (EN):**
- "Your USB. Your key. Your system."
- "Encrypted boot. Tor-only egress. You hold the switch."
- "A privacy live system that asks your password before it asks anything else."

**Nota bajo el CTA (obligatoria):** Versión experimental. No auditada de
forma independiente todavía. No la uses como única protección si tu
seguridad depende de ello.

---

## Qué es (y qué no es)

Marock Linux parte de la base probada de Tails —amnesia, Tor por defecto,
sin dejar rastro en el equipo anfitrión— y añade la capa que Tails no trae:
**cifrado de arranque y control de exposición a nivel sistema**, con
herramientas gráficas propias.

No es un Tails "mejorado" en anonimato: **nadie puede prometer más
anonimato que la red Tor y tu propio comportamiento**. Lo que Marock añade
es control sobre tu máquina: qué arranca, qué sale, qué sensores
están vivos y qué pasa si algo sale mal.

---

## Features (con calificador honesto)

### 🔐 Arranque cifrado, una sola clave
Wizard TTY en el primer boot crea tu contraseña antes de que cargue el
sistema operativo. BOOT y SYSTEM viven en particiones LUKS2; la clave del
sistema nunca viaja en la línea de comandos del kernel.
*Calificador: el pipeline de firma/MOK está probado solo con claves
desechables; Secure Boot **no se reclama** hasta enrolar una clave real y
probarlo en hardware. Sin MOK inscrito, un atacante con acceso físico repetido podría
manipular la partición de arranque sin cifrar (evil-maid).*

### 🧱 Normal Mode sin tocar tus datos
Arranca como Tails normal, con tus particiones cifradas selladas: ni se
desbloquean ni se montan. El modo Secure pide tu clave en TTY antes del menú.
*Calificador: en Normal Mode la protección es la de Tails; el blindaje
Marock completo vive en Secure Mode.*

### 🛡️ Cortafuegos + Anti-Chupón
nftables diseñado para default-deny en modo Secure: solo el usuario de Tor
puede salir; DNS, IPv6 y LAN denegados. Anti-Chupón cuenta el tráfico que
intenta salir por fuera y te lo muestra.
*Calificador: reglas aún sin prueba de fugas en hardware físico.
Anti-Chupón es contabilidad y alerta transparente, nunca
redirección ni "datos gratis"; no evade facturación de operadoras.*

### 🌍 Mapa 3D de relays de Tor
Globo interactivo con los relays reales del consenso, tus circuitos en vivo,
ubicación de salida en tiempo real, rotación programable y selección manual
o aleatoria de relays.
*Calificador: fijar países o relays manualmente **reduce** tu anonimato; la
app lo advierte y el default es automático, como Tor recomienda. La
ubicación es el país del relay de salida según GeoIP: aproximada.*

### 👁️ Sensores bajo tu control
Cámara, micrófono, GPS/ubicación y Bluetooth apagados a nivel sistema
(Bluetooth y GPS desde el arranque), con interruptores GUI y botón de matar
Wi-Fi + Ethernet de un clic.
*Calificador: el micrófono interno comparte driver con los altavoces; se
silencia la captura a nivel PipeWire/ALSA, no se descarga el módulo. Root
puede revertir cualquier interruptor.*

### 📡 Anti-Stingray / redes falsas
Detección de evil twins Wi-Fi, fijado de BSSID, vigilancia de gateway/DHCP/
DNS rogue, superficie celular/WWAN eliminada y desconexión automática ante
una red sospechosa.
*Calificador: una laptop sin SDR no detecta directamente un IMSI catcher
celular; la defensa es matar la superficie WWAN y cazar redes Wi-Fi falsas.
Las heurísticas pueden dar falsos positivos en redes mesh legítimas.*

### 🔀 Perfiles multiperfil GUI
Normal, Blindado, Lockdown, Anti-ISP y Ubicación cambiante, más perfiles
personalizados exportables. Un clic aplica firewall, sensores, rotación y
puentes en orden seguro.
*Calificador: sin persistencia desbloqueada, los perfiles viven solo en la
sesión. Los puentes Anti-ISP requieren configuración previa en la pantalla
de bienvenida.*

### ⛔ Killswitch opcional con memoria cifrada
Si Tor cae estando armado, corta toda la red. Antes de apagar guarda un log
cifrado; al volver, la app te dice cuánto tiempo pasó y se reactiva sola si
el apagado no fue limpio.
*Calificador: opcional y apagado por defecto. El log entre sesiones requiere
persistencia desbloqueada y su contraseña; olvidarla lo hace ilegible.*

### 🆘 Duress PIN
Un PIN de coacción en app: corta radios, bloquea la sesión y apaga; con
borrado criptográfico de la persistencia solo si tú lo activas al crearlo.
*Calificador: es a nivel app, no de arranque. Sin persistencia, el PIN vive
solo en la sesión.*

### 💾 Persistencia cifrada Marock
La app de Espacio Persistente, modificada: volumen LUKS2 Argon2id con su
propia contraseña, desbloqueo explícito, cambio de clave y borrado
criptográfico con confirmación.
*Calificador: no replica los presets automáticos de Tails (bookmarks,
impresoras…); es un volumen cifrado con carpeta persistente y dotfiles.*

### 🎨 Identidad ML
Fondo negro, **ML** blanco gigante, carpeta Marock en GNOME y 12 apps
propias en el menú. Sin apps de relleno: cada una controla algo real.

---

## Comparación justa vs Tails stock

Tails es un proyecto excelente y Marock existe gracias a él. Esto no es
"Marock gana, Tails pierde": es **qué añade cada uno**.

| | Tails (stock) | Marock Linux |
|---|---|---|
| Amnesia + Tor por defecto | ✅ probado, auditado, años en producción | ✅ heredado de Tails |
| Partición de sistema | Sin cifrar (FAT32/ESP), sin integridad de arranque propia | BOOT + SYSTEM LUKS2, clave única, wizard TTY |
| Persistencia | LUKS con presets automáticos maduros | LUKS2 Argon2id, desbloqueo explícito, sin presets |
| Cortafuegos | ferm, solo Tor sale | nftables default-deny + Anti-Chupón con contadores GUI |
| Sensores (cámara/mic/GPS/BT) | Control del usuario en sesión | Apagado a nivel sistema + toggles GUI |
| Relays de Tor | Automático (lo recomendado) | Mapa 3D, rotación, selección manual con advertencias |
| Killswitch / Duress | No | Opcional, con log cifrado / PIN en app |
| Anti evil-twin | No | Detección + BSSID pinning + auto-desconexión |
| Madurez | **Estable, auditado, comunidad enorme** | **Experimental, sin auditoría independiente aún** |
| Soporte | Documentación y foro oficiales | Proyecto independiente, soporte limitado |

**Cuándo usar Tails stock:** si necesitas la opción probada y auditada hoy.
**Cuándo probar Marock:** si quieres arranque cifrado y control de sensores/
red a nivel sistema, aceptando que es experimental.

---

## Pricing (placeholder)

> **Estado: sin precio definido. No hay checkout activo.**

- **Experimental (hoy):** descarga gratuita desde GitHub Actions/Releases.
  Sin garantía, sin soporte garantizado.
- **Futuro (en evaluación):** posibles vías — soporte pagado, USB
  preinstalado verificado, o donaciones. Ninguna está activa; cualquier
  precio se anunciará aquí antes de cobrar un peso.
- El código fuente seguirá disponible bajo sus licencias (ver LICENSES/).

*No pagues a nadie que venda "Marock Linux" fuera de los canales oficiales
enlazados en esta página: hoy no existe venta oficial.*

---

## FAQ

**¿Marock es más anónimo que Tails?**
No lo reclamamos. El anonimato depende de Tor y de tu comportamiento.
Marock añade control sobre tu máquina, no anonimato extra garantizado.

**¿Está auditado?**
Todavía no de forma independiente. Nuestro auditor interno mantiene NO-GO
para llamarlo "stable" hasta cerrar puertas concretas: prueba física
Secure en hardware, MOK/Secure Boot, dm-verity con manifiesto firmado en la
ruta Secure, y segunda pasada de auditoría.

**¿Qué pasa si olvido mi contraseña de arranque?**
Sin ranura de recuperación creada por ti, los datos cifrados no se pueden
recuperar. Ni nosotros podemos. Crea la recuperación y guárdala fuera del USB.

**¿Puedo usar Normal Mode sin mi clave?**
Sí: arranca como Tails, con las particiones cifradas selladas sin tocar.

**¿Fijar mi país de salida me protege más?**
Normalmente lo contrario: te hace más distinguible. La app lo permite
porque es tu máquina, pero advierte y el default es automático.

**¿El Anti-Chupón me da datos gratis?**
No. Cuenta y bloquea tráfico fuera de Tor; no evade facturación de ninguna
operadora.

**¿Detecta Stingrays de verdad?**
Detecta redes Wi-Fi falsas y elimina la superficie celular de la laptop.
Un IMSI catcher celular no se detecta directamente sin equipo de radio
especializado; decir lo contrario sería mentir.

**¿En qué hardware funciona?**
x86_64 UEFI; probado en Lenovo IdeaPad L340-15API (Ryzen 7 3700U/Vega 10).
Otros equipos: experimental, cuéntanos qué pasa.

**¿Puedo venderlo / redistribuirlo?**
Revisa LICENSES/ y las licencias de cada componente (Tails, Tor, Debian).
Marock no puede darte derechos sobre marcas ajenas.

---

## Disclaimers

- **Experimental:** Marock Linux se ofrece "tal cual", sin garantía de
  ningún tipo, expresa o implícita, incluida aptitud para un propósito
  particular. Úsalo bajo tu propio riesgo.
- **Sin afiliación:** Marock Linux es un proyecto independiente. No está
  afiliado ni respaldado por Tails ni por The Tor Project. "Tails" es marca
  de The Tor Project, Inc.; "Tor" y el logo Onion son marcas de The Tor
  Project, Inc. Su mención aquí es nominativa, para describir la base
  técnica y la comparación.
- **Anonimato:** ninguna herramienta garantiza anonimato. Tor, Tails y
  Marock reducen riesgos concretos; tu comportamiento, tu hardware y tu
  entorno siguen importando. Firmware/hardware comprometido y coerción
  física están fuera del alcance del software.
- **Cifrado ≠ autenticación:** donde la autenticación de arranque aún no
  está cerrada (MOK sin inscribir, dm-verity/manifiesto pendientes en ruta
  Secure), esta página lo dice en la feature correspondiente.
- **Datos:** si pierdes tus contraseñas sin recuperación, tus datos
  cifrados se pierden. Haz copias de lo importante fuera del USB.
- **Legal:** verifica que el uso de Tor, puentes y cifrado sea legal en tu
  jurisdicción. Marock no facilita evasión de facturación ni acceso no
  autorizado a redes ajenas.
- **Precios:** sección placeholder; no existe venta oficial activa.

---

## Titulares EN adicionales (banco de variantes)

- "Encrypted boot, Tor-only network, sensors off — until you say otherwise."
- "The live system that shows you every byte that tries to leave."
- "Twelve tools. One key. Zero trust in the host machine."
- "Built on Tails. Armored like it matters." *(usar solo con el calificador
  experimental visible junto al titular)*
