# Marock Linux — Política de privacidad y términos de uso (BORRADOR)

> **Estado: borrador interno, versión 0.2 — 2026-12-18.**
> Este documento es un borrador de trabajo para revisión. **No es asesoría
> legal** ni sustituye la revisión de un abogado en la jurisdicción donde
> Marock Linux se distribuya o venda. Antes de cualquier venta o
> distribución comercial debe ser revisado por asesoría legal calificada,
> en especial en materia de protección al consumidor, garantías,
> responsabilidad por software de seguridad y control de exportaciones de
> criptografía.

Marock Linux 0.3.0-experimental es un sistema operativo live enfocado en
privacidad, derivado de Tails 7.19.1, con arranque cifrado (Secure Mode), aplicaciones GUI propias de
seguridad y operación amnésica por defecto. Este documento describe, en
lenguaje claro, qué datos trata (casi ninguno), qué promete y — igual de
importante — qué **no** promete.

---

## 1. Política de privacidad

### 1.1 Principio rector: local por diseño

Marock Linux está diseñado para funcionar **sin cuentas, sin nube y sin
telemetría**:

- **Sin telemetría.** Marock no envía estadísticas de uso, reportes de
  fallos, identificadores de dispositivo ni "phone home" de ningún tipo.
  No hay servidor de Marock que reciba datos de tu sesión.
- **Sin cuentas.** No necesitas registrarte, iniciar sesión ni proporcionar
  correo, nombre o ningún dato personal para usar el sistema.
- **Sin rastreadores.** No se incluyen SDKs de analítica, publicidad ni
  rastreo de terceros.
- **Procesamiento local.** Las aplicaciones Marock (Control Center,
  Anti-Chupón, Killswitch, Perfiles, Anti-Stingray, mapa de relays Tor,
  etc.) procesan su información **en tu equipo**. Los contadores de
  tráfico, alertas, perfiles, registros del killswitch y demás estado se
  guardan localmente, en la sesión o — si tú lo activas — en tu
  persistencia cifrada.
- **Amnesia por defecto.** Como Tails, la sesión vive en RAM y se borra al
  apagar. Solo persiste lo que tú guardes explícitamente en el
  almacenamiento persistente cifrado, protegido con tu propia contraseña.

### 1.2 Qué datos pueden salir de tu equipo

Marock en sí no envía datos a su desarrollador. Sin embargo, al usarlo,
tu equipo necesariamente se comunica con redes y servicios de terceros,
bajo las reglas de esos servicios:

- **Red Tor.** Tu tráfico sale a través de la red Tor (relays operados por
  voluntarios independientes). El cortafuegos de Marock está diseñado para
  que solo Tor pueda salir a la red en Secure/Lockdown, pero ningún
  sistema puede garantizar anonimato absoluto (ver §3).
- **Tu proveedor de Internet (ISP)** puede ver que te conectas a Tor,
  salvo que uses puentes (bridges) — e incluso con puentes, la ocultación
  no es absoluta.
- **Sitios y servicios que visites** reciben lo que tú les envíes y pueden
  aplicar sus propias políticas de privacidad, cookies y huella digital
  del navegador dentro de los límites del Tor Browser.
- **Descargas y actualizaciones** que tú inicies (imágenes, paquetes,
  archivos) contactan a los servidores correspondientes.
- **Red local.** En Normal Mode, el comportamiento de red es el de Tails
  upstream (incluido el navegador inseguro para portales cautivos, si lo
  usas). En Secure/Lockdown, LAN/DNS/IPv6 directos se deniegan por diseño.

### 1.3 Datos que Marock guarda localmente

Solo si tú lo configuras, y siempre en tu USB:

- Persistencia cifrada LUKS2 (contraseña propia, apagada por defecto).
- Perfiles personalizados, redes Wi-Fi fijadas (Anti-Stingray), log
  cifrado del killswitch y configuración de aplicaciones, dentro de la
  persistencia cifrada si está desbloqueada; si no, solo durante la sesión.
- Ninguno de estos datos se transmite al desarrollador.
- **Metadatos locales visibles:** algunos estados y alertas locales pueden
  ser legibles por otros procesos de la sesión (p. ej. SSID/BSSID, postura
  de seguridad u horarios), y las etiquetas/UUID de particiones LUKS son
  visibles aunque estén cerradas: revelan que existe Marock cifrado. No
  hay denegabilidad plausible del medio.
- **Cámara y micrófono:** a diferencia de Bluetooth, no nacen apagados por
  defecto en el estado actual; apágalos con los interruptores Marock si tu
  amenaza lo exige y verifica el estado antes de una sesión sensible.
- **Soporte:** si tú envías fotos, registros o diagnósticos para pedir
  ayuda, revisa antes que no contengan contraseñas, SSID, datos personales
  ni contenido de persistencia. Marock no los envía por ti.

### 1.4 Menores, datos sensibles y uso responsable

Marock es una herramienta de propósito general. No está dirigida a
menores de edad ni recopila datos de ellos. Eres responsable del uso que
hagas del sistema y de cumplir las leyes aplicables en tu jurisdicción.

### 1.5 Cambios a esta política

Si una versión futura cambiara el tratamiento de datos (por ejemplo, un
servicio opcional de actualización), esta política se actualizará antes
de publicar esa versión y el cambio se anunciará en las notas de la
versión. La ausencia de telemetría es un compromiso de diseño del
producto, no una configuración temporal.

---

## 2. Términos de uso

### 2.1 Licencia y software de terceros

Marock Linux se construye sobre Tails, Debian, Tor y otro software libre,
cada componente bajo su propia licencia (GPL y otras licencias libres).
Marock no está afiliado ni respaldado por The Tor Project ni por el
proyecto Tails. Las marcas de terceros pertenecen a sus titulares. El
código propio de Marock se distribuye bajo la licencia indicada en el
repositorio. Nada en estos términos limita los derechos que las
licencias libres te otorgan sobre el software correspondiente.

La GPL permite cobrar por copias, medio físico, instalación o soporte,
pero no cerrar el código cubierto por ella: quien distribuya Marock debe
cumplir las obligaciones de cada licencia, incluida la entrega u oferta
del código fuente correspondiente. Si algún día hay precio, deberá
justificarse por hardware, preparación, soporte o auditoría realmente
prestados, no por exclusividad sobre software libre ni por un valor de
seguridad no probado. Ninguna valoración interna no auditada puede
presentarse como precio probado, ahorro demostrado o valor de mercado.

### 2.1.1 Niveles de oferta honestos (cuando dejen de ser NO-GO)

| Nivel | Qué puede cobrarse | Qué no incluye por sí solo |
|---|---|---|
| Descarga experimental | Nada, o donación voluntaria claramente separada | Soporte garantizado, estabilidad ni auditoría |
| USB preparado | Medio físico, preparación/verificación, embalaje y envío | Exclusividad sobre Tails/Debian/Tor ni anonimato garantizado |
| Instalación y soporte | Horas reales, alcance, canal y tiempos escritos en la oferta | SLA o reembolso no escritos; recuperación de contraseñas |
| Despliegue/auditoría a medida | Trabajo contratado y, solo si se contrata de verdad, auditor externo identificado con alcance e informe | Llamar «auditado» a una revisión interna o a tests locales |

La fórmula publicable es coste de hardware + tiempo + envío/impuestos +
soporte realmente asumido + margen declarado. Cada nivel debe enlazar
esta sección §3 y `grietas.md`; si una puerta sigue abierta, la oferta
debe decir «experimental» en el mismo tamaño y lugar que el precio.

### 2.2 Uso aceptable

Al usar Marock aceptas:

- No usarlo para actividades ilícitas. Marock es una herramienta de
  privacidad; la responsabilidad de tus actos es tuya.
- Entender que es software **experimental** en su estado actual (ver §3)
  y no confiarle información cuya pérdida o exposición te cause un daño
  grave sin antes evaluar los límites documentados y hacer tus propias
  pruebas.
- Mantener tus contraseñas en secreto. Si pierdes la contraseña de
  arranque o de persistencia y no tienes llave de recuperación, **los
  datos cifrados son irrecuperables por diseño**. Ni el desarrollador
  puede recuperarlos.

### 2.3 Sin garantía (warranty disclaimer)

EN LA MÁXIMA MEDIDA PERMITIDA POR LA LEY APLICABLE, MAROCK LINUX SE
PROPORCIONA **"TAL CUAL" Y "SEGÚN DISPONIBILIDAD", SIN GARANTÍAS DE
NINGÚN TIPO**, EXPRESAS O IMPLÍCITAS, INCLUIDAS — SIN LIMITARSE A —
GARANTÍAS DE COMERCIABILIDAD, IDONEIDAD PARA UN FIN PARTICULAR,
SEGURIDAD, ANONIMATO, DISPONIBILIDAD O NO INFRACCIÓN. No se garantiza
que el sistema sea invulnerable, que proteja contra todos los ataques,
que funcione en todo hardware, ni que esté libre de errores.

Si Marock se vende como producto (por ejemplo, USB preinstalado o
soporte), las garantías obligatorias de protección al consumidor que la
ley de tu jurisdicción no permita excluir seguirán aplicando, y cualquier
garantía comercial adicional deberá constar por escrito en la oferta
concreta de venta. Este borrador no crea por sí solo ninguna garantía
comercial.

### 2.4 Limitación de responsabilidad

EN LA MÁXIMA MEDIDA PERMITIDA POR LA LEY, EL DESARROLLADOR NO SERÁ
RESPONSABLE DE DAÑOS INDIRECTOS, INCIDENTALES, ESPECIALES O
CONSECUENCIALES, NI DE PÉRDIDA DE DATOS, PÉRDIDA DE BENEFICIOS O
EXPOSICIÓN DE INFORMACIÓN, DERIVADOS DEL USO O LA IMPOSIBILIDAD DE USAR
MAROCK LINUX, INCLUSO SI SE LE HUBIERA ADVERTIDO DE LA POSIBILIDAD DE
TALES DAÑOS. Nada en esta sección excluye la responsabilidad que la ley
no permita excluir (por ejemplo, por dolo o negligencia grave, según la
jurisdicción).

### 2.5 Copias de seguridad

El cifrado fuerte significa que los errores son definitivos. Eres
responsable de mantener copias de seguridad de tus datos importantes en
un medio separado y seguro, y de guardar tu llave de recuperación fuera
del USB.

### 2.6 Exportación y criptografía

Marock incluye criptografía fuerte (LUKS2, Argon2id, Tor). Algunos países
regulan la importación, exportación o uso de criptografía. Es tu
responsabilidad verificar que su uso sea legal donde te encuentres.

### 2.7 Terminación y cambios

Puedes dejar de usar Marock en cualquier momento borrando el medio. Estos
términos pueden actualizarse en versiones futuras; la versión aplicable
es la publicada con la versión del sistema que uses.

---

### 2.8 Checklist antes de cualquier venta o distribución comercial

Este borrador no habilita por sí solo una venta. Antes de cobrar deben
constar y revisarse, como mínimo: responsable legal y jurisdicción;
derechos de consumidor, garantía comercial, devoluciones y soporte
concretos de la oferta; cumplimiento GPL y de licencias de firmware;
control de exportaciones de criptografía; impuestos y facturación;
clave offline de firma de releases y canal de actualizaciones; buzón
de seguridad y ventana de soporte/parches; oferta de código fuente y
plazos GPL; marcas y firmware por componente; justificación escrita de
cada precio según §2.1.1; y evidencia física/auditoría suficiente para
cada afirmación comercial. Comparativa honesta obligatoria: frente a
Tails stock, Marock añade arranque cifrado y herramientas propias a
cambio de más superficie, menor madurez, posible distinguibilidad en
LAN y ninguna auditoría externa completada; Tails sigue siendo la
referencia madura hasta demostrar lo contrario con evidencia.
Sin eso, la distribución honesta es gratuita y experimental, o
donaciones/beta claramente etiquetadas.

## 3. Límites de las afirmaciones de seguridad (claims)

Marock se vende — si se vende — con honestidad técnica. Lo siguiente es
parte esencial de estos términos y de cualquier descripción comercial:

1. **Experimental.** La versión actual (0.3.0-experimental) no es un
   producto estable ni auditado externamente. Sigue vigente un veredicto
   interno **NO-GO** para afirmaciones de lanzamiento estable o venta
   como producto real hasta cerrar con evidencia, entre otras puertas:
   arranque Secure y wizard completos en hardware físico, pruebas
   negativas/de manipulación, cadena de arranque firmada con MOK,
   clave offline de release, anti-rollback autenticado, reproducibilidad
   y auditoría externa. Que una función exista en código o pase tests
   locales/QEMU no equivale a probarla en tu equipo.
2. **Sin anonimato garantizado.** Tor y Tails reducen la exposición, pero
   un adversario global, el análisis de tráfico, errores del usuario
   (iniciar sesión con tu identidad, abrir documentos que llamen a la
   red, etc.) o malware pueden desanonimizarte. Fijar relays o países
   manualmente, rotar circuitos con frecuencia o usar ubicación cambiante
   **reduce** el conjunto de anonimato; la app lo advierte y el default
   es automático.
3. **Secure Boot no se afirma.** El flujo guiado de MOK no basta:
   enrolar una clave no autentica por sí solo `grub.cfg`, cmdline, initrd
   ni squashfs, y el estado reportado sigue siendo `protected=false`
   hasta existir y verificarse una cadena firmada por esa MOK. Sin eso,
   la ESP no está autenticada por firmware y un atacante con acceso
   físico ("evil maid") podría manipular el arranque para capturar tu
   contraseña.
4. **Cifrado ≠ autenticación, y dm-verity tiene alcance limitado.** En el
   código actual Secure verifica dm-verity y un manifiesto firmado antes
   de exponer SYSTEM, de forma fail-closed. Pero la clave de firma es
   por instalación y vive dentro de BOOT cifrado: autentica SYSTEM frente
   a quien lo modifica sin desbloquear BOOT, no prueba origen oficial, y
   quien tenga la contraseña de arranque podría extraerla y re-firmar.
   No hay aún anti-rollback autenticado ni evidencia física completa.
5. **Hardware y firmware fuera de alcance.** Firmware comprometido,
   procesadores de seguridad cerrados (p. ej. AMD PSP), firmware Wi-Fi
   cerrado, implantes de hardware y coerción física están fuera del
   blindaje de software. La Lenovo no tiene chip GPS; el kill de GPS mata
   la geolocalización por software (GeoClue/sensores).
6. **Anti-Stingray con límites.** Una laptop sin SDR ni módem celular no
   detecta directamente un IMSI catcher celular. La defensa es eliminar
   la superficie WWAN/celular y detectar redes Wi-Fi falsas (evil twin,
   DHCP/DNS rogue, ARP spoofing) con heurísticas que pueden dar falsos
   positivos en redes mesh legítimas.
7. **Duress PIN (mínimo 6 dígitos) a nivel app**, no de arranque ni slot LUKS señuelo. Sin persistencia, el PIN
   es solo de sesión. El borrado de persistencia solo ocurre si lo
   activas expresamente al configurarlo.
8. **Killswitch y log cifrado.** El killswitch corta la red; no borra
   datos. El log cifrado solo sobrevive entre sesiones si la persistencia
   está desbloqueada al apagar; el tiempo transcurrido es aproximado
   (reloj del sistema antes de sincronizar).
9. **Anti-Chupón** es contabilidad y alertas locales de tráfico. Nunca
   redirige ni acepta tráfico y **no** es un mecanismo para evadir
   cobros de operadoras ni obtener datos gratuitos.
10. **Compatibilidad.** Probado principalmente en Lenovo IdeaPad
    L340-15API. Otro hardware puede fallar (Wi-Fi, audio, gráficos,
    suspensión). La compatibilidad general no se garantiza.
11. **Sin antivirus de firmas.** La defensa anti-malware es inmutabilidad,
    confinamiento (AppArmor/seccomp), denegación de salida y amnesia. Un
    documento malicioso puede atacar a su visor dentro de su sandbox hasta
    el reinicio.
12. **USB reutilizada: remanencia y límites del borrado (G-32).** El
    código actual sobrescribe lógicamente la partición completa de
    BOOT/SYSTEM/PERSIST antes de `luksFormat`, con comprobaciones
    puntuales de lectura, y un test unitario siembra un patrón en el
    interior. Eso no borra el espacio sin asignar de la USB (puede ser
    grande y retener datos recuperables), no garantiza borrado físico
    de celdas flash retenidas por wear-leveling y aún faltan la prueba
    QEMU de patrón tras provisionar y el tiempo real en hardware. Para
    datos sensibles previos usa un medio nuevo o un borrado seguro
    verificable del dispositivo completo; no interpretes «sobrescrito»
    como destrucción forense certificada.
13. **Confirmación de presencia no cerrada (G-04).** Un código secreto
    nunca debe viajar por el bus de sesión D-Bus, porque otro proceso del
    mismo usuario puede monitorizarlo (BecomeMonitor/eavesdrop). El canal
    se está corrigiendo a GUI verificada/tty con la notificación solo
    como aviso sin código, pero faltan prueba con bus real y evidencia en
    sesión GNOME física. Hasta entonces no afirmes que un proceso
    comprometido como `amnesia` no puede desarmar protecciones.
14. **Sin firma oficial de releases todavía.** El tooling de firma es
    fail-closed, pero no existe aún clave real de release publicada por
    canal independiente; un SHA-256 obtenido del mismo sitio que la
    imagen detecta corrupción, no autentica origen. No hay canal de
    actualización firmado operativo que prometer.
15. **Arranque Secure y recuperación aún sin evidencia física completa
    (G-31/G-33/G-06).** La auditoría encontró que Secure rechazaba el
    UUID FAT corto real de MAROCKLIVE y moría en el layout provisionado;
    el arreglo y tests con stubs ya están en código, pero faltan QEMU
    del layout/recuperación interrumpida (BORRAR) y la prueba completa
    en la Lenovo. «Pasa unit/QEMU» no significa «arranca en tu equipo».
16. **Secure puede fallar cerrado.** Si la verificación de integridad,
    la capa de blindaje o el desbloqueo no se completan, Secure está
    diseñado para apagarse en vez de arrancar disfrazado de protegido.
    Eso protege contra falsos claims, pero puede dejarte sin arranque:
    conserva medio de recuperación y copias separadas.

Ninguna descripción comercial, página de venta o material promocional de
Marock debe contradecir esta sección. Si un material afirma más que
esto, prevalece este documento y el material debe corregirse.

---

## 4. Contacto y procedencia

- Repositorio y documentación: el repositorio oficial de Marock Linux
  indicado en la imagen y en `docs/`.
- Reportes de seguridad: sigue `SECURITY.md` del repositorio. Aún no hay
  buzón dedicado ni clave PGP publicada; no publiques detalles
  explotables ni incluyas datos personales o contraseñas en un issue.
- Este borrador no designa aún un responsable legal, domicilio ni
  jurisdicción; esos datos deben completarse antes de cualquier venta.

---

*Fin del borrador. Pendiente: revisión legal, datos del responsable,
jurisdicción, política de reembolsos/soporte si hay venta, y versión en
inglés.*
