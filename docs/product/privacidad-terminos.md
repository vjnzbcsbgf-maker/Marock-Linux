# Marock Linux — Política de privacidad y términos de uso (BORRADOR)

> **Estado: borrador interno, versión 0.1 — 2026-12-17.**
> Este documento es un borrador de trabajo para revisión. **No es asesoría
> legal** ni sustituye la revisión de un abogado en la jurisdicción donde
> Marock Linux se distribuya o venda. Antes de cualquier venta o
> distribución comercial debe ser revisado por asesoría legal calificada,
> en especial en materia de protección al consumidor, garantías,
> responsabilidad por software de seguridad y control de exportaciones de
> criptografía.

Marock Linux es un sistema operativo live enfocado en privacidad, derivado de
Tails, con arranque cifrado (Secure Mode), aplicaciones GUI propias de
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

## 3. Límites de las afirmaciones de seguridad (claims)

Marock se vende — si se vende — con honestidad técnica. Lo siguiente es
parte esencial de estos términos y de cualquier descripción comercial:

1. **Experimental.** Las versiones actuales (0.2.x/0.3.x experimental) no
   son un producto estable ni auditado. El auditor final independiente
   del proyecto emitió veredicto **NO-GO** para afirmaciones de
   lanzamiento estable hasta que se cumplan las puertas de evidencia
   (arranque Secure físico verificado, pruebas negativas y de
   manipulación, Secure Boot con MOK inscrito, dm-verity y manifiesto
   firmado aplicados en la ruta Secure, TPM2, reproducibilidad entre
   hosts y segunda auditoría).
2. **Sin anonimato garantizado.** Tor y Tails reducen la exposición, pero
   un adversario global, el análisis de tráfico, errores del usuario
   (iniciar sesión con tu identidad, abrir documentos que llamen a la
   red, etc.) o malware pueden desanonimizarte. Fijar relays o países
   manualmente, rotar circuitos con frecuencia o usar ubicación cambiante
   **reduce** el conjunto de anonimato; la app lo advierte y el default
   es automático.
3. **Secure Boot no se afirma** hasta inscribir la clave MOK de Marock en
   tu equipo y verificarlo. Sin eso, la partición ESP de arranque no está
   autenticada por firmware y un atacante con acceso físico ("evil maid")
   podría manipular el stub de arranque para capturar tu contraseña.
4. **Cifrado ≠ autenticación.** El cifrado LUKS2 protege datos en reposo;
   la integridad verificada (dm-verity/manifiesto firmado) está diseñada
   y probada por unidad, pero aún no aplicada en la ruta Secure.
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
7. **Duress PIN a nivel app**, no de arranque. Sin persistencia, el PIN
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

Ninguna descripción comercial, página de venta o material promocional de
Marock debe contradecir esta sección. Si un material afirma más que
esto, prevalece este documento y el material debe corregirse.

---

## 4. Contacto y procedencia

- Repositorio y documentación: el repositorio oficial de Marock Linux
  indicado en la imagen y en `docs/`.
- Reportes de seguridad: por el canal indicado en el repositorio
  (issues privados / contacto del mantenedor). No incluyas datos
  personales ni contraseñas en reportes.
- Este borrador no designa aún un responsable legal, domicilio ni
  jurisdicción; esos datos deben completarse antes de cualquier venta.

---

*Fin del borrador. Pendiente: revisión legal, datos del responsable,
jurisdicción, política de reembolsos/soporte si hay venta, y versión en
inglés.*
