# Marock Linux — Scorecard honesto hacia el 10/10: cerrable vs. externo

> Frente 12.4/60, 2026-12-19. Foto del árbol y de los registros en esa
> fecha. Marock sigue **0.3.0-experimental**, con auditor interno
> **NO-GO** para «stable», «Marock Real», venta como producto real y
> cualquier claim de «10/10» ([`audits/final-audit.md`](../../audits/final-audit.md), Gate P).
>
> Este documento no otorga una nota de marketing. Mide **preparación
> demostrada hacia Gate P** y, sobre todo, separa lo que se puede
> cerrar dentro del repo de lo que ningún agente puede cerrar por
> Mario ni por un tercero. Si este scorecard discrepa de
> [`grietas.md`](grietas.md) o de `../../audits/final-audit.md`, mandan esos
> registros.

## Veredicto en una línea

**4,2/10 de preparación demostrada hacia Gate P; techo solo-repo
≈ 6,8/10.** Aunque el repo quedara perfecto, los ≈ 3,2 puntos
restantes exigen evidencia externa: Lenovo física, custodia de claves
offline, enrolamiento MOK en firmware real, auditoría independiente,
revisión legal y operación sostenida (updates/soporte). Un promedio
nunca anula un bloqueante: con un P0 abierto, Gate P es NO-GO aunque
la media suba.

La nota es baja a propósito: puntúa **prueba**, no cantidad de
funciones. Marock tiene mucha ingeniería; lo que falta es evidencia en
el mundo real. Contar apps, líneas o agentes no suma puntos.

## Qué significaría un 10/10 (y qué no)

Un 10/10 aquí significa únicamente: **los diez ejes de abajo están en
1,0 con evidencia fechada, sobre una imagen concreta identificada por
hash, dentro del modelo de amenazas declarado** ([`THREAT_MODEL.md`](../../THREAT_MODEL.md)).
Incluso entonces, la frase honesta sería «Gate P superado el
<fecha> para la versión <X>», no «seguridad absoluta» ni «nivel
agencia». Quedan fuera, y ningún scorecard puede prometerlos:

- firmware/hardware comprometidos, coerción del usuario, adversario
  global capaz de correlacionar tráfico Tor;
- evil-maid si Secure Boot está apagado o la MOK no está enrolada:
  la ESP en claro se puede sustituir y capturar la única clave
  (G-01/R-01);
- borrado físico absoluto de una USB reutilizada: la sobrescritura es
  lógica y el wear-leveling flash puede retener celdas inalcanzables
  (G-32);
- BadUSB ya enchufado antes de encender (G-13) y DNS-over-HTTPS
  indistinguible de HTTPS en el puerto 443 (G-11);
- Identidades como usuario de SO tipo GrapheneOS: hoy comparten uid,
  kernel y daemon Tor; la separación es vault + home + perfil de
  navegador ([`identidades.md`](identidades.md)). Reclamar equivalencia
  total exigiría rediseño, no un parche;
- que una sola clave abre BOOT+SYSTEM (decisión de diseño) y que GRUB
  solo hace PBKDF2 para LUKS2 (mitigado, no eliminado).

## Reglas de puntuación (anti-inflación)

Cada eje vale como máximo 1,0. Los topes por tipo de evidencia son
duros:

| Evidencia máxima disponible | Tope del eje |
|---|---:|
| Idea, diseño o documentación | 0,25 |
| Código + tests unitarios/stubs | 0,50 |
| Integración en CI/QEMU con el mecanismo real | 0,70 |
| Hardware físico o captura host-side real | 0,90 |
| Verificación independiente + operación sostenida | 1,00 |

Reglas que acompañan a la tabla:

1. **Sin evidencia enlazada no hay punto.** Evidencia = hash exacto del
   artefacto, fecha, entorno (versión QEMU/OVMF o hardware), salida
   cruda y umbral definido antes de probar. Una captura de pantalla no
   prueba propiedades criptográficas ni de red.
2. **Un stub que presupone la propiedad probada vale cero.** Es la
   lección de G-31 (stub con UUID largo que una FAT nunca produce) y
   de G-04 (comentario que afirmaba que el bus de sesión no se podía
   espiar).
3. **Código en el árbol ≠ imagen entregada.** Lo «Unreleased» no
   puntúa para la imagen descargable. Esta foto puntúa el árbol según
   los registros; la imagen 0.3.0-experimental publicada puntuaría
   menos (p. ej. no impone dm-verity) y no se le transfiere esta nota.
4. **Negativos obligatorios.** Contraseña errónea, tamper de un byte,
   manifiesto corrupto, downgrade a Normal, fuga DNS/IPv6: si el test
   negativo no existe o no falla cerrado, el eje no pasa de 0,50.
5. **Nadie se audita a sí mismo para el último tramo.** Agentes del
   proyecto pueden preparar y pre-auditar; el salto a 1,0 en los ejes
   de auditoría, hardware y release exige ojos o manos externas.
6. **La nota caduca.** Nueva imagen, nueva base Tails/kernel/Tor,
   aviso de seguridad upstream o regresión reabren el eje afectado.
   Sin re-puntuación con evidencia nueva, la nota vieja no se cita.
7. **Sin redondeo hacia arriba** y sin convertir la nota en precio,
   valor probado ni claim comercial. La GPL permite cobrar por
   hardware/soporte; no convierte puntos en euros ni en dólares.

## Scorecard por eje

«Techo repo» = máximo alcanzable solo con trabajo dentro del repo
(código, tests, CI/QEMU, docs). «Para el 1,0» = lo externo que falta
después de agotar el repo.

| # | Eje | Hoy | Techo repo | Estado honesto y qué falta para el 1,0 |
|---|---|---:|---:|---|
| 1 | Arranque autenticado / evil-maid (G-01) | 0,3 | 0,6 | BOOT cifrado y flujo MOK guiado existen, pero `protected=false`: enrolar no autentica `grub.cfg`/cmdline/initrd/squashfs y la ESP sigue en claro. Repo: cadena UKI firmada completa + tests de tamper con claves dummy. Externo: clave MOK real offline, enrolamiento en la Lenovo y rechazo probado de un UKI manipulado. |
| 2 | Cifrado e integridad del rootfs (G-02, G-32) | 0,6 | 0,8 | LUKS2 BOOT+SYSTEM con una clave, dm-verity + manifiesto v2 impuestos en el árbol y sobrescritura completa de partición. Pero la clave de firma es por instalación (no prueba origen oficial), falta anti-rollback autenticado y no hay evidencia física. Repo: tamper QEMU, remanencia con patrón sembrado, suelo anti-rollback. Externo: Secure físico en la Lenovo y clave offline de release como ancla de origen. |
| 3 | Red, Tor, firewall y Anti-Chupón (G-08/10/11) | 0,5 | 0,7 | Hereda el forzado Tor de Tails; nftables default-deny y contadores Anti-Chupón están diseñados y testeados en unidad. Sin captura host-side no hay «sin fugas» demostrado; el canal DHCP y DoH tienen límites documentados, y Tor en la Lenovo sigue sin diagnosticar con datos de la misma sesión. Repo: acotar DHCP, harness de fugas, captura QEMU. Externo: captura en router/AP real, Wi-Fi/ISP reales, bootstrap Tor medido en hardware. |
| 4 | Daemon, presencia y superficie local (G-04) | 0,4 | 0,8 | Confirmación de presencia de un solo uso ya fuera del bus de sesión en el árbol, pero G-04 está **reabierta**: falta test con bus real intentando `BecomeMonitor`, queda un test que codifica el canal inseguro y no hay evidencia GNOME real; AppArmor/seccomp sin verificar en sesión. Repo: test de bus real en CI, corregir el test viejo, parsear perfil AppArmor. Externo: sesión GNOME en la Lenovo, fallar cerrado sin canal seguro. |
| 5 | Amnesia, persistencia, Identidades y recuperación (G-07/12/32/33) | 0,5 | 0,8 | Persistencia LUKS2 propia, backup sin escape por symlinks, Identidades con vault/home/perfil separados. Sin presets tipo Tails, unlock post-login, Identidades solo en RAM sin persistencia desbloqueada y recuperación BORRAR sin QEMU interrumpido ni prueba física. Repo: QEMU `wizard-interrupted`, ramas recovery/persistence con respuestas reales, avisos de pérdida de datos. Externo: drill físico de recuperación y BORRAR → CREATE en la Kingston real. |
| 6 | Hardware y UX reales (G-06, G-31) | 0,3 | 0,5 | Solo la 0.1.0 booteó en la Lenovo física (Wi-Fi/audio). Wizard+Secure, las apps GNOME, animaciones y Tor no están probados de extremo a extremo en hardware con la imagen vigente; hubo fallos reales de overlay/agentd/firewall. Repo: E2E QEMU del layout real (serial FAT corto), hojas de prueba exactas. Externo: hoja completa en la L340-15API — Normal, Secure, apps, Tor, Identidades — con fotos sin secretos. |
| 7 | Build y cadena de suministro (G-19/20/26/28) | 0,6 | 0,9 | Base Tails fijada y verificada (SHA-256 + OpenPGP), build en CI con artefacto. Faltan pins por SHA/digest, SBOM dpkg completo, inventario diff vs. upstream, secret-scan sobre imagen extraída y reproducibilidad cross-host comparada. Repo: casi todo. Mixto: Mario pega los workflows que GitHub no deja subir a la app; un tercero debe poder reconstruir y comparar hashes. |
| 8 | Release firmada y actualizaciones (G-03) | 0,3 | 0,6 | Tooling de firma fail-closed y ceremonia documentada, pero **no existe clave real**: descargas sin firmar y canal de updates inoperante (correctamente cerrado). Repo: tooling, tests, ceremonia simulada con clave de juguete. Externo: ceremonia offline de Mario, huella publicada en ≥2 canales que él controle, release firmada y un ciclo real de actualización tras un parche upstream. |
| 9 | Auditoría independiente y divulgación (Gate P, G-30) | 0,3 | 0,5 | Auditorías internas extensas y criterios publicados; la segunda pasada del auditor final y la auditoría externa no existen, y no hay buzón de seguridad ni SLA de parcheo. Repo: segunda pasada interna, proceso de divulgación escrito, corregir hallazgos. Externo: auditor independiente sobre la imagen firmada, informe publicado íntegro, re-verificación de correcciones y buzón/SLA operando en el tiempo. |
| 10 | Producto, legal y soporte | 0,4 | 0,6 | Documentación y copy inusualmente honestos; sin revisión legal (firmware por blob, marca Tails, oferta de fuente GPL, garantías/devoluciones), sin entidad/soporte definidos y sin precio justificable hoy. Repo: checklists, textos, preparación de la oferta de fuente. Externo: abogado, decisiones de negocio de Mario y soporte real sostenido; el precio, si lo hay, se ancla en hardware+soporte+auditoría, nunca en esta nota. |
| | **Total** | **4,2** | **6,8** | **NO-GO Gate P.** El tramo 6,8 → 10,0 no es trabajo de repo: es evidencia externa. |

## Cerrable en el repo (sin pedirle nada a Mario)

Esto se puede cerrar con código, tests y CI/QEMU, y debe cerrarse
**antes** de pedir otra reflasheada: cada ciclo físico de Mario cuesta
una descarga, un flasheo y una sesión de fotos.

- G-04: test con bus de sesión real (`BecomeMonitor` como uid 1000 no
  captura ningún secreto), actualizar el test que espera el canal
  viejo y verificar que sin canal seguro la acción falla cerrada.
- G-31/G-33: QEMU con el layout provisionado real (MAROCKLIVE FAT con
  serial corto), modo `wizard-interrupted` con BORRAR completando, y
  ramas recovery/persistence con respuestas reales, no solo `n`/`n`.
- G-32: QEMU sembrando patrón en el interior de BOOT/SYSTEM/PERSIST y
  verificando ausencia en crudo tras provisionar; decisión escrita
  sobre el espacio sin asignar (opción explícita o aviso, nunca
  promesa por defecto).
- G-08/G-09/G-18/G-24: acotar el canal DHCP, defaults seguros de
  cámara/mic/ubicación, permisos de estado/alertas y `hidepid` con
  test de regresión — o documentar por qué no, con el tradeoff.
- Cadena firmada en seco: UKI + manifiesto + anti-rollback probados
  con claves dummy, incluido el rechazo de tamper de un byte en cada
  componente (ESP, cmdline, initrd, squashfs, manifiesto).
- Suministro: pins de actions por SHA y contenedor por digest
  (preparados en repo), SBOM completo desde la imagen, inventario
  diff vs. Tails, secret-scan de repo e imagen, versión única en todo
  el árbol (G-26/27/28) y dos builds limpios con hashes comparados.
- Claims: tabla claim → mecanismo → test → evidencia (criterio I1 del
  auditor final); todo claim sin fila se borra o se rebaja a límite.
- Harness de fugas reutilizable (DNS/IPv6/LAN/pre-Tor) listo para
  correr en QEMU hoy y en el router de Mario mañana sin reescribirlo.

Cerrar todo esto lleva el scorecard a ≈ 6,8/10 y, más importante,
hace que la siguiente prueba física pruebe algo nuevo en vez de
repetir el fallo anterior.

## Externo: lo que ningún agente puede cerrar

Detalle accionable en
[`external-gates-mario.md`](external-gates-mario.md); aquí solo la
clasificación y por qué es externo.

### Solo Mario (manos, hardware y custodia)

| Gate | Por qué no es cerrable en repo | Evidencia que lo cierra |
|---|---|---|
| Prueba física Lenovo completa (G-06/G1) | El hardware, la Kingston y su Wi-Fi están en su mesa; QEMU no sustituye firmware, Vega 10, timing udev ni Tor en su ISP | Hoja de prueba llenada por imagen/hash, BORRAR → CREATE con esa imagen, fotos sin secretos, versión de firmware |
| Clave offline de release (G-03) | Si un agente genera o custodia la privada, ya no es la clave de Mario: el origen dejaría de ser verificable | Pública + huella (64 hex) + acta de ceremonia sin secretos; huella en ≥2 canales suyos |
| MOK y Secure Boot (G-01/B5) | Enrolar ocurre en MokManager sobre su firmware; encolar no es enrolar | `enrolado_verificado`, Secure arrancando con Secure Boot activo y tamper rechazado |
| Pegar workflows en GitHub | La app de GitHub no tiene permiso para crearlos; es una limitación de la cuenta, no del código | Workflow en `main` y run verde sobre el commit exacto |
| Decisiones de producto | Precio, entidad, soporte y cuánto riesgo legal asumir son del fundador | Decisión escrita; sin ella el eje 10 no pasa de documentación |

Nunca deben salir de Mario: passphrases, claves privadas (release o
MOK), líneas de bridge ni fotos donde se vean. Solo huellas, salidas
de verificación y pantallas sin secretos.

### Terceros (independencia real)

- **Auditoría externa** sobre la imagen firmada y probada, con
  informe PASS/FAIL publicado íntegro y re-verificación de lo
  corregido. Auditar antes de firmar/probar obliga a re-auditar.
- **Revisión legal**: licencias de firmware por blob, uso nominativo
  de la marca Tails, oferta de fuente GPL ≥3 años por binario/USB,
  garantías, devoluciones, exportación de criptografía y el hecho de
  que el procesador de pagos identifica al comprador.
- **Reconstrucción independiente**: alguien que no sea el autor
  sigue las instrucciones en un host Debian+KVM y obtiene el mismo
  hash, o las diferencias quedan explicadas byte a byte.
- **Walkthrough de docs por un no-autor**: instalación y recuperación
  seguidas al pie de la letra; cada desviación es un bug de docs.

### Tiempo (no se puede comprimir con más agentes)

- Un **ciclo real de actualización**: Tails publica parche de
  seguridad → Marock publica imagen firmada dentro del SLA declarado.
  Hasta que eso ocurra una vez, «actualizaciones» es diseño.
- **Buzón de divulgación operando**: acuse, triage y parche en los
  plazos de [`SECURITY.md`](../../SECURITY.md), demostrados con un caso real o un simulacro
  externo.
- **Soporte sostenido** si se cobra: respuestas, reposiciones y
  compatibilidad más allá de una sola Lenovo. Una máquina probada no
  es «funciona en PCs» en general.

## Orden que maximiza puntos por esfuerzo

1. **Repo primero** (sección «Cerrable»): G-04, G-31/G-33 en QEMU,
   G-32, cadena firmada en seco, suministro y tabla de claims.
   Objetivo: acercarse al techo 6,8 sin gastar ciclos físicos.
2. **Lenovo** con la imagen ya corregida y reprovisionada
   (BORRAR → CREATE): cierra el eje 6 y da evidencia a los ejes
   2–5. Sin esto, firmar y enrolar es prematuro.
3. **Clave offline de release** y primera release firmada (eje 8).
4. **MOK enrolada** y tamper rechazado en firmware real (eje 1).
5. **Auditoría externa + legal** sobre esa imagen firmada (ejes 9–10).
6. **Un ciclo de update real** y operación de divulgación/soporte:
   el último tramo hasta 1,0 en varios ejes es tiempo, no código.

Con los pasos 1–5 evidenciados se reevalúa Gate P; con uno que falte,
sigue siendo experimental y se dice así. El paso 6 decide si el
«10/10» se puede siquiera pronunciar como Gate P superado, y aun así
solo para esa versión y esa fecha.

## Cómo actualizar esta nota

- Cada subida de eje cita la evidencia nueva (hash, fecha, entorno,
  salida) y el ID que cierra (G-xx, criterio del auditor final o gate
  externo). Sin cita, la nota no se mueve.
- Cada regresión o hallazgo nuevo baja el eje afectado en la misma
  edición que lo registra en `grietas.md`; no se espera a la próxima
  foto.
- La foto se rehace por imagen candidata a release, no por semana:
  puntuar el árbol en movimiento produce notas que ninguna imagen
  concreta ha ganado.
