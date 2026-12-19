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
de Tails: arranque cifrado con una sola clave, cortafuegos diseñado para
que en modo Secure solo salga Tor, y una suite de apps GNOME para controlar tu exposición —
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

Marock Linux parte de la base probada de Tails —amnesia y Tor por defecto,
diseñado para no dejar rastro en el equipo anfitrión— y añade la capa que Tails no trae:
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
*Calificador: dm-verity con manifiesto firmado está implementado en código
y probado localmente/QEMU, con clave por instalación dentro del BOOT
cifrado —autentica SYSTEM, no prueba origen oficial—. El pipeline MOK está
probado solo con claves desechables; Secure Boot **no se reclama** hasta
enrolar una clave real y probarlo en hardware. Sin MOK inscrita, un
atacante con acceso físico repetido podría manipular la partición de
arranque sin cifrar (evil-maid). La prueba física completa de Secure
sigue pendiente.*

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
Bluetooth nace apagado a nivel sistema; cámara, micrófono y GPS/ubicación
se apagan con interruptores GUI a nivel sistema, más botón de matar
Wi-Fi + Ethernet de un clic.
*Calificador: cámara y micrófono **no** nacen apagados hoy: hay que
apagarlos en la GUI (o aplicar un perfil que lo haga). El micrófono interno comparte driver con los altavoces; se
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
Fondo negro, **ML** blanco gigante, carpeta Marock en GNOME y entradas
propias en el menú. Sin apps de relleno: cada una controla algo real.

---

## Estado verificable hoy (sin maquillar)

| Afirmación | Evidencia hoy | Lo que falta |
|---|---|---|
| dm-verity impuesto en Secure, init-bottom fail-closed, backup anti-symlink, duress PIN ≥6 | Código + tests locales/QEMU | Evidencia física completa en la Lenovo |
| Confirmación de presencia para desproteger (firewall, sensores, relays…) | Código reordenado a GUI verificada → tty, notificación solo como aviso sin código, tras descubrirse que el código viajaba capturable por el bus de sesión (`BecomeMonitor`, grieta G-04) | Test con bus real, suite actualizada y prueba en GNOME real: **no** la des por cerrada |
| Arranque Secure en el layout real provisionado | Corregido en código el rechazo del UUID FAT corto de MAROCKLIVE que lo mataba siempre (G-31) | Stub del test corregido, QEMU y arranque Secure físico |
| Provisionar sobre una USB reutilizada | El código ya sobrescribe la partición completa antes de cifrar (G-32), con límite honesto de wear-leveling | Test QEMU con patrón sembrado, tiempos reales y decisión sobre el espacio sin asignar |
| Secure Boot / firma de releases | Flujo MOK guiado y tooling de firma fail-closed, probados con claves desechables | Clave offline real, MOK enrolada y cadena firmada |
| Auditoría externa | No existe todavía | Contratarla y publicar el informe |

Si una fila te importa para tu seguridad, hoy la respuesta honesta es
esperar —o usar Tails stock— hasta que su evidencia exista.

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
| Firma / Secure Boot | Cadena de Tails establecida | Sin clave de release real ni MOK enrolada todavía |
| Madurez | **Estable, auditado, comunidad enorme** | **Experimental, sin auditoría independiente aún** |
| Soporte | Documentación y foro oficiales | Proyecto independiente, soporte limitado |

**Cuándo usar Tails stock:** si necesitas la opción probada y auditada hoy.
**Cuándo probar Marock:** si quieres arranque cifrado y control de sensores/
red a nivel sistema, aceptando que es experimental.

---

## Pricing (orientativo, sin venta activa)

> **Estado: no hay checkout ni venta oficial hoy.** Precios futuros en
> evaluación, en USD, envío e impuestos aparte. La descarga seguirá
> gratuita y el software podrá redistribuirse bajo sus licencias GPL:
> pagar nunca compra exclusividad ni anonimato garantizado.

| Tier futuro | Precio orientativo | Qué pagaría |
|---|---:|---|
| Comunidad | Gratis | Descarga, fuente, hashes y documentación; sin soporte garantizado |
| USB Verificada 32/64 GB | 39–49 / 49–59 USD | Medio de marca grabado y verificado unidad a unidad, sello de manipulación, guía en español, soporte inicial 30 días y garantía del medio |
| USB + Arranque Asistido | 89–119 USD | Lo anterior + 1 h remota de puesta en marcha |
| Equipo / ONG / prensa | 499–1,499 USD | 5–10 medios, entrenamiento y plan de recuperación |
| Soporte continuo | 15–29 USD/mes | Respuesta prioritaria en horario publicado |

¿Por qué pagaría una USB si el software es libre? Por el hardware, la
preparación, la verificación, el soporte y la reposición —no por el
código—. Una parte fija por unidad se apartaría a financiar la auditoría
externa pendiente, con saldo publicado; eso no significa «auditado»
hasta que exista el informe. La misma imagen descargada y verificada
por ti no es criptográficamente inferior a la USB: si necesitas hoy la
opción madura y auditada, usa Tails stock.

Sin preventas, depósitos, precio ancla inventado ni escasez artificial:
mientras el NO-GO siga vigente, como mucho habrá lista de espera
gratuita y sin compromiso. El precio final, si algún día hay venta,
mostrará envío e impuestos antes de pagar y separará la garantía del
medio físico de la ausencia de garantía del software experimental.

*No pagues a nadie que venda "Marock Linux" fuera de los canales oficiales
enlazados en esta página: hoy no existe venta oficial.*

---

## FAQ

**¿Marock es más anónimo que Tails?**
No lo reclamamos. El anonimato depende de Tor y de tu comportamiento.
Marock añade control sobre tu máquina, no anonimato extra garantizado.

**¿Está auditado?**
Todavía no de forma independiente. Nuestro auditor interno mantiene NO-GO
para llamarlo "stable" hasta cerrar puertas concretas: Secure
físico completo, MOK/Secure Boot con clave real, clave offline de
release, confirmación de presencia probada en sesión real, sanitización
de medios reutilizados y auditoría externa.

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
x86_64 UEFI; el equipo de referencia es una Lenovo IdeaPad L340-15API
(Ryzen 7 3700U/Vega 10), pero la prueba física completa —wizard,
Secure, Normal y negativos— sigue pendiente en ella. Otros equipos:
experimental, cuéntanos qué pasa.

**¿Por qué pagar si es software libre?**
Por hardware verificado, preparación, soporte y garantía del medio.
La descarga es gratuita y la GPL permite redistribuir el software;
ningún tier cierra el código ni promete anonimato absoluto.

**¿Una USB reutilizada queda limpia al provisionarla?**
No lo garantizamos hoy. Se encontró que solo se sobrescribían los
extremos de cada partición y datos anteriores podían sobrevivir en
claro en el interior (G-32); el código ya sobrescribe la partición
completa antes de cifrar, pero falta la prueba QEMU con patrón
sembrado, el tiempo real en hardware y decidir el espacio sin
asignar, y el wear-leveling de la flash puede retener celdas viejas
inalcanzables: sobrescritura lógica no es borrado físico garantizado.
Para datos sensibles usa un medio nuevo; un medio devuelto nunca se
revendería como verificado sin sanitización probada.

**¿Puede un proceso de mi sesión apagar las protecciones sin mí?**
Las acciones de desprotección exigen un código de presencia de un solo
uso atado a la acción. La auditoría 300 encontró que ese código viajaba
en una notificación por el bus de sesión, capturable por otro proceso
de tu mismo usuario (G-04); el código ya lo entrega por GUI verificada
o tty y la notificación ya no lleva el secreto, pero aún falta probarlo
con bus real y en GNOME real. Hasta entonces, no trates la confirmación
como frontera probada frente a código malicioso corriendo como tu
usuario.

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
- **Cifrado ≠ autenticación:** dm-verity/manifiesto están implementados en
  código con clave por instalación, pero MOK sin inscribir y sin clave
  offline de release la autenticación de origen sigue abierta; esta
  página lo dice en la feature correspondiente.
- **Datos:** si pierdes tus contraseñas sin recuperación, tus datos
  cifrados se pierden. Haz copias de lo importante fuera del USB.
- **Legal:** verifica que el uso de Tor, puentes y cifrado sea legal en tu
  jurisdicción. Marock no facilita evasión de facturación ni acceso no
  autorizado a redes ajenas.
- **Precios:** orientativos y sin checkout; no existe venta oficial activa.

---

## Titulares EN adicionales (banco de variantes)

- "Encrypted boot, Tor-only network, sensors off — until you say otherwise."
- "The live system that shows you every byte that tries to leave."
- "Tools you can see. One key. Zero trust in the host machine."
- "Built on Tails. Armored like it matters." *(usar solo con el calificador
  experimental visible junto al titular)*
