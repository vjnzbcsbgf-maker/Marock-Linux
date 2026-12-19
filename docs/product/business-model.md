# Marock Linux — Modelo de negocio

> **Estado honesto (2026-12-18):** Marock Linux es **0.3.0-experimental**.
> El auditor final mantiene **NO-GO para venderlo como producto estable**
> hasta que pasen las puertas de evidencia (arranque Secure físico completo
> en la Lenovo —wizard, Secure, Normal y negativos—, MOK enrolada con cadena
> firmada, clave offline de release real, confirmación de presencia no
> capturable por procesos de la sesión, sanitización completa de medios
> reutilizados, reproducibilidad entre hosts y auditoría externa). dm-verity
> y la confirmación de presencia están implementados en código con tests
> locales/QEMU; eso **no** equivale a probado en hardware ni a auditado.
> Este documento es el plan comercial para cuando esas puertas pasen; **no** es autorización para vender hoy como si ya pasaron.
> Vender seguridad que aún no está probada destruye el activo principal del
> proyecto: la confianza.
>
> **Gates reabiertos/añadidos por la auditoría 300 (ver
> `docs/product/grietas.md`, no darlos por cerrados):** **G-04** — el
> código de presencia viajaba en claro por el bus de sesión
> (capturable vía `BecomeMonitor` por el mismo uid); el código en árbol
> ya entrega por GUI verificada → tty y deja la notificación como aviso
> sin código, pero faltan test con bus real, actualizar el test que aún
> codifica el canal viejo y evidencia en GNOME real. **G-31** — Secure
> moría en el layout real porque se exigía UUID largo a MAROCKLIVE
> (FAT32, serial corto tipo `4D41-524C`); el código ya acepta el formato
> FAT, pero faltan corregir el stub del test, re-ejecutar QEMU y el
> arranque Secure físico en la Lenovo. **G-32** — datos previos podían
> sobrevivir en claro dentro de BOOT/SYSTEM/PERSIST; el código ya
> sobrescribe la partición completa (sobrescritura lógica, con límite
> de wear-leveling flash), pero faltan test QEMU con patrón sembrado,
> tiempo real en la Kingston/Lenovo y decisión sobre el espacio sin
> asignar. Ningún tier, anuncio ni beta de pago puede apoyarse en
> «presencia probada», «Secure probado en hardware» o «medio
> reutilizado limpio» hasta que cada gate tenga su evidencia.

## 1. La regla de oro: qué se puede vender y qué no

Marock es un derivado de Tails. El código propio de Marock es
**GPL-3.0-or-later**, Tails es GPL-3.0-or-later (© desarrolladores de
Tails) y los paquetes Debian/firmware conservan sus licencias (ver
`LICENSES/`). Eso define el negocio:

### Sí se puede vender

- **Hardware precargado**: una USB de calidad con Marock instalado,
  verificado (hash firmado), lista para el wizard de primer arranque. Se
  vende el medio físico, la preparación, la verificación y la comodidad —
  no el software en exclusiva.
- **Soporte**: instalación, recuperación, entrenamiento, SLA de respuesta.
- **Servicios profesionales**: despliegue para periodistas, ONG, despachos,
  equipos de seguridad; builds personalizadas; auditoría de configuración;
  capacitación.
- **Conveniencia y confianza**: actualizaciones verificadas, canal de
  descarga firmado, documentación en español, garantía del medio físico.
- **Donaciones y patrocinios**: Open Collective, Liberapay, GitHub
  Sponsors, cripto (con la contabilidad fiscal correspondiente).
- **Merchandising** con la marca ML (la marca sí es propia y defendible).

La GPL **permite cobrar cualquier precio por copias** del software. Lo que
no permite es impedir que quien lo recibe lo copie y lo redistribuya
gratis. Por tanto, el precio nunca puede basarse en escasez artificial del
software: se basa en hardware, servicio, soporte y confianza.

### No se puede vender / no se debe hacer

- **No vender "Tails"**: ni el nombre, ni dar a entender afiliación o
  respaldo de Tails. Uso nominativo únicamente: "basado en Tails".
  Nunca "Marock Tails", "Tails Edition" ni logos de Tails (ver
  `docs/product/brand.md`).
- **No cerrar el código**: nada de versiones "Pro" con funciones
  propietarias enlazadas al código GPL, licencias que restrinjan copia o
  modificación, DRM, activación con llave que limite derechos GPL, ni
  cobrar por el código fuente más allá del costo de distribución. Toda
  distribución binaria (ISO o USB) lleva la oferta de fuente
  correspondiente (`LICENSES/SOURCE-OFFER.md`, válida ≥3 años).
- **No vender garantías de anonimato/seguridad absoluta**: ni "inhackeable",
  ni "grado militar", ni "100% anónimo". La marca es afirmaciones medidas
  con evidencia y límites declarados. Prometer de más es riesgo legal
  (publicidad engañosa) y reputacional.
- **No vender datos ni telemetría**: contradice el principio del producto
  ("Your Data, Your Own"). Sin rastreadores en el sitio de ventas más allá
  de lo mínimo del procesador de pagos, declarado.
- **No vender circumvención**: Anti-Chupón es contabilidad anti-drenaje
  transparente; nunca se vende como "datos gratis" ni evasión de cobro de
  operadoras.
- **No revender hardware genérico como "seguro" sin cadena de suministro**:
  una USB barata de origen dudoso puede traer firmware malicioso; eso es
  exactamente el ataque que el producto dice mitigar.

## 2. Modelos de ingreso (ordenados por viabilidad)

### A. Descarga gratuita + donaciones (base, desde ya)

La ISO/imagen se descarga gratis con hashes y firma. Donaciones
voluntarias. Ingreso esperado: bajo e irregular, pero construye comunidad,
reputación y la base de clientes de hardware/soporte. Costo: casi cero
(GitHub Actions/Releases hoy; espejo propio después).

### B. USB precargada verificada (producto principal)

USB 32/64 GB de marca reconocida (Kingston/SanDisk/Samsung), grabada con
la imagen instaladora, verificada contra el hash firmado, sello de
evidencia de manipulación, tarjeta con instrucciones en español y código
de verificación. El cliente paga hardware + preparación + verificación +
envío + soporte inicial.

Diferenciador real: el cliente no tiene que confiar en una descarga ni en
su propio flasheo; recibe un medio probado en hardware real. Riesgo: la
cadena de envío (evil maid en tránsito) — mitigación: sello, hash impreso
para verificar al recibir, y el wizard crea la contraseña en el primer
arranque del cliente, nunca antes. **Nunca** se envía una USB ya
provisionada con contraseña conocida.

**Devoluciones:** un medio devuelto o reutilizado **nunca** vuelve a
inventario como «verificado» por simple reformateo: la sanitización de
particiones reutilizadas aún no está probada de extremo a extremo
(remanencia en sectores no sobrescritos) y el desgaste de la flash impide
garantizar borrado físico. Política: devolución = destrucción/reciclaje
del medio y reposición con uno nuevo; el coste va en la reserva de
garantía (§3), no se traslada al siguiente cliente.

### C. Soporte y servicios Pro

- Soporte por incidentes o plan mensual (respuesta en 24–72 h, español).
- Puesta en marcha remota/presencial para equipos (periodistas, ONG,
  abogados, activistas): threat modeling, perfiles, persistencia,
  recuperación, entrenamiento de 2–4 h.
- Builds a medida para organizaciones (perfiles, políticas, branding
  interno) — siempre entregando fuente GPL completa.
- Auditoría de configuración y revisión de cadena de suministro de medios.

Este es probablemente el ingreso más rentable por hora: se vende
conocimiento, no copias.

### D. Patrocinios y grants

Fundaciones de derechos digitales, programas de seguridad para prensa,
sponsors corporativos de código abierto. Requiere entidad o fiscal host
(Open Collective) y reportes transparentes.

### E. Merch y comunidad

Playeras/stickers ML, membresía de comunidad con acceso anticipado a
betas (sin restringir el software: acceso anticipado a *servicios* y
comunidad, el código sigue libre).

## 3. Costos

### Costos variables por USB (estimación, verificar con cotizaciones reales)

| Concepto | Estimación USD |
|---|---:|
| USB 32 GB de marca (mayoreo pequeño) | 6–10 |
| USB 64 GB de marca | 9–15 |
| Grabado + verificación (tiempo/mano de obra) | 2–5 |
| Empaque + sello + tarjeta | 1–3 |
| Envío nacional (México) | 5–10 |
| Envío internacional | 15–40 |
| Comisión procesador de pago (~3–5% + fijo) | según precio |
| Devoluciones/garantía del medio (reserva) | 3–5% del precio |

### Costos fijos / de operación

- Dominio + sitio estático + correo: ~10–30 USD/mes.
- CI/build: hoy GitHub Actions gratuito; runner propio si crece.
- Claves de firma: HSM/token hardware (YubiKey o similar) 50–100 USD,
  respaldo offline; ceremonia de firma documentada.
- Auditoría de seguridad externa (antes de vender como estable):
  miles de USD; es la puerta, no un lujo.
- Legal/fiscal: constitución o alta fiscal, contabilidad, términos de
  venta, garantía, privacidad; asesoría en México (SAT) y, si se vende a
  EE. UU./UE, impuestos de importación/IVA y protección al consumidor.
- Soporte: el costo oculto principal. Cada USB vendida genera preguntas;
  presupuestar 15–30 min de soporte promedio por unidad al inicio.
- Reemplazos por defectos y logística inversa.

### Costos que no se deben recortar

Verificación de cada medio, fuente correspondiente disponible, firma de
releases, y tiempo de respuesta a vulnerabilidades (upstream Tails publica
actualizaciones de seguridad; Marock debe rebasar rápido o dejar de
venderse hasta ponerse al día).

## 4. Escenarios de precio (ilustrativos, no cotización)

Precios en USD; en México se cobra en MXN al tipo de cambio del día con
impuestos desglosados según asesoría fiscal.

| Escenario | Oferta | Precio | Margen bruto aprox. por unidad* |
|---|---|---:|---:|
| Comunidad | Descarga + donación sugerida | 0 / 5–20 | — |
| USB 32 GB verificada | Medio + sello + guía ES + soporte 30 días | 39–49 | 15–25 |
| USB 64 GB verificada | Igual + persistencia amplia | 49–59 | 18–30 |
| USB + sesión de puesta en marcha | Medio + 1 h remota | 89–119 | 45–70 |
| Soporte Pro mensual | Respuesta prioritaria, 1 equipo | 15–29/mes | según tickets |
| Despliegue equipo (ONG/prensa) | 5–10 medios + entrenamiento 4 h | 499–1,499 | según alcance |
| Build a medida | Perfil/política organizacional | desde 999 | según alcance |

\* Antes de impuestos, envío internacional y costo de soporte real.
Con 100 USB/mes a ~20 USD de margen: ~2,000 USD/mes antes de fijos y
soporte — un ingreso complementario sólido, no una empresa. El salto
económico real está en servicios Pro y despliegues, no en volumen de USB.

Reglas de precio:
- Nunca cobrar por el software como si fuera exclusivo; la página debe
  decir que la descarga es gratuita y qué paga exactamente la USB.
- Descuento para prensa/ONG/activistas en riesgo, financiado por
  donaciones/patrocinios, con criterio público.
- Precio de reposición del medio defectuoso: gratis en garantía.

### 4.1 Tiers premium: qué paga exactamente cada precio

«Premium» aquí no significa software cerrado ni una promesa mayor de
anonimato. Significa medio de marca, verificación unidad a unidad,
soporte en español, reposición y financiación transparente de la
auditoría externa pendiente. La descarga sigue gratuita y quien recibe
el software puede redistribuirlo bajo GPL: ningún tier compra
exclusividad, anonimato garantizado, recuperación de una clave perdida
ni una auditoría que aún no ocurrió.

| Tier | Precio orientativo USD | Qué paga | Qué no compra |
|---|---:|---|---|
| Comunidad | 0 (donación opcional) | Descarga, fuente, hashes, docs | Soporte garantizado ni medio físico |
| USB Verificada 32/64 GB | 39–49 / 49–59 | Medio de marca, grabado, verificación contra hash, sello, guía ES, 30 días de soporte inicial, garantía del medio | Software exclusivo ni arranque ya provisionado con clave ajena |
| USB + Arranque Asistido | 89–119 | Lo anterior + 1 h remota de puesta en marcha y modelo de amenazas básico | Certificación de seguridad del equipo del cliente |
| Equipo / ONG / prensa | 499–1,499 | 5–10 medios, entrenamiento 4 h, perfiles y plan de recuperación | SLA 24/7 ni responsabilidad sobre su operación |
| Soporte continuo | 15–29/mes por equipo | Respuesta prioritaria en horario publicado, ayuda con updates y recuperación documentada | Recuperación de datos sin clave/slot de recuperación |

Descuento prensa/ONG/activistas en riesgo: criterio público, financiado
por donaciones/patrocinios, nunca a cambio de testimonios ni datos.

### 4.2 Desglose de un precio (ejemplo aritmético, no cotización)

USB 64 GB a 54 USD, envío e impuestos aparte, supuestos de §3:

| Concepto | USD |
|---|---:|
| Medio 64 GB de marca | 12.00 |
| Grabado + verificación + empaque/sello/tarjeta | 5.50 |
| Comisión de pago (~4 %) | 2.16 |
| Reserva garantía/devoluciones (4 %; incluye destruir devueltos) | 2.16 |
| Reserva soporte inicial (20 min a 18 USD/h) | 6.00 |
| **Coste variable estimado** | **27.82** |
| **Contribución antes de fijos e impuestos** | **26.18** |

De esa contribución se apartan **5 USD/unidad a un fondo de auditoría
externa** hasta financiarla, publicado con saldo y destino; apartar el
dinero no autoriza decir «auditado» antes de que exista informe. Tras
el fondo quedan 21.18 USD/unidad: con unos fijos ilustrativos de
300 USD/mes, el equilibrio serían 15 unidades/mes (300 / 21.18 = 14.2),
sin contar impuestos, envíos internacionales ni el tiempo del fundador
fuera de la reserva de soporte. Si las cotizaciones reales rompen estos
supuestos, se corrige el precio o el alcance del soporte: no se recorta
la verificación ni se infla el claim.

**Sensibilidad (mismo ejemplo, 54 USD):** el soporte es la variable que
rompe el tier. A 18 USD/h, 20 min reservados son 6.00 USD; si el promedio
real sube a 45 min (13.50 USD), la contribución tras el fondo de
auditoría cae de 21.18 a 13.68 USD y el equilibrio con 300 USD/mes de
fijos pasa de 15 a 22 unidades/mes. Si además las devoluciones (con
destrucción del medio, §2.B) superan la reserva del 4 %, el tier USB
deja de sostenerse solo y debe subir de precio, acotar el soporte
incluido o apoyarse en servicios — nunca recortar verificación ni
revender devueltos. El fondo de 5 USD/unidad tampoco promete fecha de
auditoría: sin cotización externa firmada no hay objetivo ni plazo que
anunciar, solo saldo publicado y destino.

### 4.3 Comparativa honesta por categoría

Sin precios de terceros no verificados: se compara el tipo de oferta.

| Opción | Coste para el usuario | Esfuerzo | Aseguramiento real |
|---|---|---|---|
| Tails stock, descarga propia | Gratis | Medio: flashear y aprender | El mayor hoy: maduro y auditado por su comunidad |
| Marock, descarga propia | Gratis | Medio-alto: wizard y modos | Experimental; control extra, evidencia aún incompleta |
| Marock USB Verificada (futuro) | Tier §4.1 | Bajo: primer arranque guiado | Igual software que la descarga; mejora medio, verificación y soporte, no la criptografía |
| Despliegue con consultor | Por proyecto | Bajo para el equipo | Depende del alcance contratado y su evidencia, no del logo |

La USB no puede venderse como «más segura» que la misma imagen
descargada y verificada por el cliente: vende comodidad y cadena de
custodia documentada. Quien necesite hoy la opción probada debe usar
Tails stock, y la página de venta debe decirlo.

### 4.4 Checklist legal y de claims (puertas, no consejos)

Requiere asesoría profesional en la jurisdicción de venta; cada fila
necesita evidencia archivada antes de abrir checkout.

| Puerta | Antes de | Evidencia mínima |
|---|---|---|
| Entidad/persona capaz de contratar, alta fiscal (p. ej. SAT en México), facturación e impuestos por destino | Primera venta | Registro y criterio fiscal escrito |
| GPL: fuente correspondiente y oferta ≥3 años en cada binario/USB; sin restricciones extra | Primera distribución comercial | `LICENSES/SOURCE-OFFER.md` en el medio y URL viva |
| Firmware/paquetes: licencia de redistribución comercial por blob/paquete (grieta G-29) | Primera USB vendida | Inventario SBOM con licencia por componente |
| Marcas: uso nominativo de Tails/Tor, sin afiliación implícita; marca ML propia | Publicar landing de venta | Revisión contra `brand.md` |
| Consumidor: precio total, envío, garantía del medio, devoluciones, reposición y destrucción de devueltos | Checkout | Términos publicados antes de pagar |
| Privacidad del sitio/pagos: mínimo de datos, procesador declarado, sin rastreadores ocultos | Checkout | Aviso de privacidad acorde al flujo real |
| Criptografía/exportación y legalidad de Tor/puentes por país destino | Envío internacional | Lista de destinos permitidos revisada |
| Publicidad: cada claim público enlazado a evidencia fechada (hardware, test, informe) y retirado si una regresión lo invalida | Cada campaña/release | Registro de claims con fecha y prueba |
| Vulnerabilidades: buzón de divulgación, SLA de parcheo tras release de Tails, canal firmado de updates | Beta pública | Proceso publicado y clave de release real |
| Soporte: horario, alcance, idioma y qué no se recupera sin clave, escritos antes de pagar | Vender soporte | Página de alcance/SLA realista |
| Preventas/depósitos: prohibidos mientras el NO-GO siga vigente; lista de espera gratuita y sin compromiso, sin escasez artificial ni cuenta atrás | Captar interés | Página sin checkout ni cobro anticipado |
| Precio ancla/valoración: prohibido inventar MSRP, «valor» del software o descuento sobre un precio nunca cobrado; cada cifra pública sale de §4.2 con supuestos fechados | Publicar precios | Desglose vigente y cotizaciones archivadas |
| Garantía separada: medio físico (reposición) ≠ software experimental (sin garantía de anonimato ni aptitud); ambas redactadas sin mezclar | Checkout | Términos con las dos garantías separadas |

## 5. Riesgos

- **Seguridad/producto**: vender antes de pasar las puertas del auditor =
  daño reputacional y posible responsabilidad. Mitigación: etiquetas
  experimental/beta honestas, sin claims absolutos, proceso de divulgación
  de vulnerabilidades.
- **Cadena de suministro**: USB falsificadas o manipuladas, evil maid en
  envío. Mitigación: proveedor confiable, sello, hash verificable,
  contraseña creada por el cliente en primer arranque.
- **Upstream**: Tails cambia; cada release de seguridad exige rebasing,
  re-pruebas y re-grabado de inventario. Inventario precargado envejece:
  lotes pequeños, grabado bajo demanda.
- **Legal/fiscal**: impuestos, aduanas, garantía al consumidor, regulación
  de exportación de criptografía en algunos países, procesador de pagos
  que bloquea productos de privacidad. Mitigación: asesoría previa,
  múltiples rieles de pago, términos claros.
- **Marca**: confusión con Tails o reclamo de marca. Mitigación: reglas de
  `brand.md`, registrar marca ML cuando haya ingreso.
- **Soporte**: usuarios no técnicos con contraseñas olvidadas (sin
  recuperación por diseño). Mitigación: onboarding claro, advertencias,
  recovery slot opcional recomendado, expectativas escritas antes de pagar.
- **Competencia gratuita**: cualquiera puede copiar la imagen. Es un
  hecho GPL, no un riesgo a combatir: se compite en confianza y servicio.
- **Edad/entidad**: contratos, cuentas de pago y responsabilidad requieren
  una persona/entidad legalmente capaz de obligarse; resolver la forma
  legal/fiscal antes de la primera venta, no después.

## 6. Ruta recomendada

1. **Ahora (experimental)**: descarga gratuita, donaciones, comunidad,
   hoja de prueba en Lenovo, cerrar puertas del auditor. Nada se vende
   como estable.
2. **Beta cerrada**: lote pequeño de USB (10–25) a probadores conocidos,
   precio de costo o simbólico, a cambio de reportes. Validar soporte y
   logística.
3. **Lanzamiento**: USB verificada + soporte, sitio con límites honestos
   visibles, fuente y hashes firmados, proceso de actualizaciones.
4. **Pro**: servicios a equipos/ONG/prensa, despliegues y entrenamiento.
5. **Escala**: patrocinios/grants, auditoría externa anual, marca
   registrada, espejos de descarga.

La tesis comercial de Marock no es "un fork de Tails": es **arranque
cifrado verificable + suite de seguridad usable + honestidad medible**,
vendido como hardware verificado y conocimiento. El software libre es el
canal de confianza; el ingreso viene de todo lo que lo rodea.
