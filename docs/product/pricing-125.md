# Marock Linux — Justificación del precio de 125 USD

> **Estado honesto (2026-12-19):** Marock Linux es **0.3.0-experimental**
> y el auditor final mantiene **NO-GO** para venderlo como producto
> estable o terminado (ver [`../../audits/final-audit.md`](../../audits/final-audit.md)
> y [`business-model.md`](business-model.md)). Este documento justifica
> un precio **futuro** de 125 USD para una oferta concreta de
> hardware + soporte + fondo de auditoría. **No autoriza cobrarlo hoy**:
> mientras el NO-GO siga vigente no hay checkout, preventa ni depósito a
> este precio; como mucho, lista de espera gratuita y sin compromiso.
> La beta cerrada, si se hace, va a precio de costo o simbólico a cambio
> de reportes, no a 125 USD ([`business-model.md`](business-model.md) §6).
>
> Todos los costes son **supuestos ilustrativos fechados**, heredados de
> [`business-model.md`](business-model.md) §3–§4.2, no cotizaciones
> reales. Antes de abrir checkout hay que sustituirlos por cotizaciones
> archivadas y recalcular; si los números reales no sostienen el precio,
> se corrige el precio o el alcance del soporte, nunca la verificación
> ni la honestidad del claim.

## 1. Qué es exactamente la oferta de 125 USD

No es «el software». Es el tier superior de
[`business-model.md`](business-model.md) §4.1, definido así:

| Incluye | Alcance exacto |
|---|---|
| Medio físico | 1 USB **nueva** de 64 GB de marca reconocida, de proveedor confiable. Nunca una devuelta o reutilizada revendida como «verificada» |
| Preparación | Grabado bajo demanda (lotes pequeños: el inventario precargado envejece con cada release de seguridad de Tails), verificación unidad a unidad contra el hash firmado de la release, sello de evidencia de manipulación, guía en español y tarjeta con hash y oferta de fuente |
| Primer arranque | Lo hace el cliente con el wizard y crea **su** contraseña. Jamás se envía una USB ya provisionada con una clave conocida por el vendedor |
| Puesta en marcha asistida | 1 sesión remota de **90 minutos** en español: modelo de amenazas básico, modos Normal/Secure, persistencia, slot de recuperación, actualizaciones y, explícitamente, qué Marock **no** hace |
| Soporte inicial | **30 días**, hasta **60 minutos adicionales** o 2 incidentes (lo que ocurra primero), respuesta en 24–72 h en horario publicado |
| Garantía del medio | Reposición con medio nuevo si el físico es defectuoso; el devuelto se destruye/recicla, no vuelve a inventario |
| Fondo de auditoría | **15 USD por unidad** apartados para la auditoría externa, con saldo y destino publicados (ver §5) |

Precio: **125 USD, envío e impuestos aparte**. En México se cobra en
MXN al tipo de cambio del día, con impuestos desglosados según asesoría
fiscal, y el checkout debe mostrar el **precio total** antes de pagar.
Envío internacional aparte y solo a destinos revisados (criptografía y
Tor tienen restricciones en algunos países; ver
[`licensing.md`](licensing.md) §8).

### Qué no compra, dicho antes de pagar

- Software exclusivo ni funciones cerradas «Pro»: la descarga gratuita
  es **el mismo software** (ver §2).
- Más anonimato o más seguridad que la misma imagen descargada y
  verificada por el propio cliente. La USB vende medio, verificación,
  cadena de custodia documentada y tiempo humano; no mejora la
  criptografía. Quien necesite hoy la opción madura y probada debe usar
  Tails stock, y la página de venta debe decirlo
  ([`business-model.md`](business-model.md) §4.3).
- Una auditoría externa ya realizada, el estatus «stable», «10/10» ni
  ninguna valoración monetaria probada: nada de eso existe hoy
  ([`licensing.md`](licensing.md) §8.1).
- Anonimato garantizado, «inhackeable», «grado militar» ni aptitud para
  un fin concreto.
- Recuperación de una contraseña perdida o de datos sin clave/slot de
  recuperación: por diseño no existe.
- Certificación de seguridad del equipo del cliente, SLA 24/7, soporte
  ilimitado, ni responsabilidad sobre su operación.
- Datos, telemetría ni circumvención: Anti-Chupón es contabilidad
  anti-drenaje transparente, nunca «datos gratis».
- Respaldo de Tails o Tor: uso nominativo «basado en Tails», sin logos
  ni afiliación implícita ([`brand.md`](brand.md)).

## 2. Por qué esto es compatible con la GPL

Marock es un derivado de Tails: el código propio y Tails son
**GPL-3.0-or-later** y los paquetes Debian/firmware conservan sus
licencias (ver [`../../LICENSES/`](../../LICENSES/) y
[`licensing.md`](licensing.md)).

- La GPL **permite cobrar cualquier precio por copias** del software.
  Lo que prohíbe es impedir que quien lo recibe lo copie, lo modifique
  y lo redistribuya, gratis o cobrando. Por tanto, los 125 USD no se
  apoyan en escasez artificial del código: se apoyan en hardware,
  preparación/verificación, soporte y financiación de auditoría.
- Quien compre la USB puede copiar la imagen, compartirla y hasta
  vender copias bajo la GPL. Eso no es un riesgo a combatir con DRM,
  activación o licencias extra: es un hecho de la licencia, y competir
  contra él sería ilegal además de contrario al principio del producto
  («Your Data, Your Own»).
- Toda distribución binaria (descarga o USB) lleva la **fuente
  correspondiente** y la oferta escrita válida **≥3 años**
  ([`../../LICENSES/SOURCE-OFFER.md`](../../LICENSES/SOURCE-OFFER.md),
  GPL-3.0 §6), sin placeholders y con contacto monitorizado. La fuente
  no se cobra más allá del costo de distribución si se pide en medio
  físico.
- El tier de pago no puede retener la fuente de las actualizaciones,
  retrasar parches de seguridad a quien no paga de un modo que lo
  ponga en peligro, ni añadir restricciones adicionales (GPL-3.0 §4).
  Lo premium legítimo es conveniencia y tiempo humano, no derechos.
- La garantía que se vende es la del **medio físico** y el alcance del
  **soporte**, redactadas por separado de la ausencia de garantía del
  software (GPL-3.0 §15–16). La ley de consumo aplicable puede imponer
  obligaciones pese a esa cláusula: términos revisados por asesoría
  legal/fiscal antes de la primera venta
  ([`business-model.md`](business-model.md) §4.4).

En una frase para la página de venta: *«La descarga es gratuita y es el
mismo software. Los 125 USD pagan la USB verificada, 2,5 horas de ayuda
humana en español, la garantía del medio y 15 USD para financiar la
auditoría externa. Puedes copiar y redistribuir Marock bajo la GPL.»*

## 3. Desglose de los 125 USD

Supuestos de [`business-model.md`](business-model.md) §3–§4.2
(2026-12-18): medio 64 GB de marca 9–15 USD, grabado/verificación/
empaque 5,50 USD en el ejemplo de 54 USD, comisión de pago ~4 %,
reserva de garantía/devoluciones 4 %, tiempo interno valorado a
18 USD/h solo como supuesto aritmético. Envío e impuestos aparte.

| Concepto | USD | Justificación |
|---|---:|---|
| Medio USB 64 GB de marca, nuevo | 12,00 | Punto medio del rango 9–15. Marca y proveedor confiable: una USB barata de origen dudoso puede traer firmware malicioso, justo el ataque que el producto dice mitigar |
| Grabado + verificación + empaque/sello/tarjeta | 6,00 | Grabado bajo demanda, verificación contra hash firmado unidad a unidad, sello, guía ES y tarjeta de fuente/hash |
| Comisión del procesador de pago (~4 %) | 5,00 | 4 % de 125; el rango estimado es 3–5 % + fijo |
| Reserva garantía/devoluciones (4 %) | 5,00 | Incluye reposición con medio nuevo y **destrucción** del devuelto, que nunca se revende |
| Soporte reservado: 150 min a 18 USD/h | 45,00 | 90 min de puesta en marcha + 60 min/2 incidentes en 30 días. El tiempo humano es el coste principal del tier |
| Fondo de auditoría externa | 15,00 | Apartado por unidad, saldo y destino publicados (ver §5) |
| **Coste variable + fondo** | **88,00** | |
| **Contribución antes de fijos e impuestos** | **37,00** | Cubre fijos, rebasing tras cada release de Tails, respuesta a vulnerabilidades, documentación en español, infraestructura y desarrollo |
| **Precio** | **125,00** | |

### Puente desde el tier USB de 54 USD

La diferencia de 71 USD frente al ejemplo de
[`business-model.md`](business-model.md) §4.2 se explica sin inventar
un «valor» del software ni un precio ancla nunca cobrado:

| Diferencia | USD |
|---|---:|
| Soporte: 150 min (45,00) frente a 20 min reservados (6,00) | +39,00 |
| Fondo de auditoría: 15,00 frente a 5,00 | +10,00 |
| Comisión de pago y reserva de garantía, proporcionales al precio | +5,68 |
| Preparación/empaque (6,00 frente a 5,50) | +0,50 |
| Contribución tras el fondo, antes de fijos (37,00 frente a 21,18: en el ejemplo de 54 USD el fondo de 5 USD sale de la contribución de 26,18) | +15,82 |
| **Total** | **+71,00** |

Es decir: el salto de precio es, en su mayor parte, **tiempo de una
persona ayudando a arrancar bien** y una aportación triple al fondo de
auditoría. El medio es el mismo.

### Sensibilidad

El soporte sigue siendo la variable que rompe el tier
([`business-model.md`](business-model.md) §4.2), por eso va acotado por
minutos e incidentes escritos antes de pagar:

| Escenario adverso (uno a la vez) | Contribución resultante |
|---|---:|
| Base | 37,00 |
| La sesión se pasa 60 min sin cobrar | 19,00 |
| Medio a 15 USD en vez de 12 | 34,00 |
| Comisión de pago al 5 % (6,25) | 35,75 |
| Devoluciones al 10 % del precio (12,50) frente a reserva de 5,00 | 29,50 |
| Todo lo anterior a la vez (coste 117,75) | 7,25 |

Con unos fijos ilustrativos de 300 USD/mes
([`business-model.md`](business-model.md) §4.2), el equilibrio sería
~9 unidades/mes en el escenario base (300 / 37 = 8,1) y ~42 en el
adverso combinado (300 / 7,25 = 41,4), sin contar impuestos ni envíos
internacionales. No es una previsión de ventas: es la prueba de que el
precio solo se sostiene si el alcance del soporte se respeta y las
devoluciones se mantienen bajas. Si los datos reales rompen los
supuestos, se sube el precio, se acota el soporte o el tier se apoya
en servicios a equipos — nunca se recorta la verificación, se revende
un devuelto o se infla el claim.

El descuento para prensa/ONG/activistas en riesgo se financia con
donaciones/patrocinios y criterio público; el precio de lista no se
infla en secreto para subsidiarlo.

## 4. Por qué el hardware cuesta lo que cuesta

- **Cadena de suministro**: medio de marca de proveedor confiable, no
  genérico «seguro» sin origen. La prima sobre una USB barata paga
  reducir el riesgo de firmware malicioso y de falsificaciones.
- **Verificación unidad a unidad** contra el hash firmado, con el hash
  impreso en la tarjeta para que el cliente re-verifique al recibir.
  El sello es evidencia de manipulación, no prueba de ausencia de
  evil maid en tránsito: la página debe decirlo así.
- **Grabado bajo demanda en lotes pequeños**: Tails publica releases de
  seguridad y Marock debe rebasar y re-probar rápido o dejar de
  venderse hasta ponerse al día; el inventario precargado envejece y
  ese coste de rotación va en la contribución, no en vender medios
  desactualizados.
- **Nunca provisionada**: la contraseña nace en el primer arranque del
  cliente. Preparar el medio no incluye tocar sus secretos, y eso
  también es parte de lo que el precio paga: comodidad sin ceder
  confianza.

## 5. Por qué 15 USD van a auditoría — y qué no significan

La auditoría de seguridad externa cuesta miles de USD y es una puerta
del auditor final, no un lujo ([`business-model.md`](business-model.md)
§3). Apartar 15 USD/unidad es aritmética de financiación, no una
promesa: 67 unidades ≈ 1.005 USD, 200 ≈ 3.000 USD, 334 ≈ 5.010 USD.
Sin cotización externa firmada no hay objetivo ni plazo que anunciar,
solo saldo publicado y destino.

Reglas del fondo:

- Decir «parte del precio financia una auditoría futura» es marketing
  lícito; insinuar que la auditoría ya pasó, no
  ([`licensing.md`](licensing.md) §8.2). Ningún comprador compra el
  estatus «auditado» ni «stable» con este tier.
- Antes del primer cobro hay que publicar: destino exacto del fondo,
  cómo se aparta contablemente, cadencia de publicación del saldo y
  qué ocurre si la auditoría no se realiza (destino alternativo
  declarado de antemano o reembolso proporcional), con asesoría
  fiscal. Sin eso, no se cobra el componente de auditoría.
- Si para cuando se abra el checkout la primera auditoría ya la
  financiaron donaciones o grants, el componente se reetiqueta como
  fondo de **re-auditoría/mantenimiento** o el precio baja: no se
  cobra dos veces por la misma justificación caducada.
- El fondo no sustituye las demás puertas: clave offline de release,
  MOK enrolada con cadena firmada, arranque Secure físico completo en
  la Lenovo con negativos, sanitización de medios, reproducibilidad y
  clearance de firmware por blob siguen siendo requisitos previos a
  vender como estable, y el checkout de este tier exige el GO escrito
  del auditor para **esta oferta y estos claims exactos**.

## 6. Puertas antes de cobrar 125 USD

Resumen operativo; el detalle vive en
[`business-model.md`](business-model.md) §4.4 y
[`licensing.md`](licensing.md) §8–§9. Todas con evidencia archivada:

1. GO escrito del auditor final para la venta comercial con estos
   claims; NO-GO vigente = sin checkout, preventa ni depósito.
2. Cotizaciones reales (medio, envío, procesador de pagos) que
   confirmen o corrijan el desglose de §3, con supuestos fechados.
3. Oferta de fuente completa, sin placeholders, dentro del medio y en
   URL viva, válida ≥3 años; inventario SBOM con licencia por
   componente y clearance comercial de firmware.
4. Clave de release real y hash firmado verificable por el cliente;
   proceso de divulgación de vulnerabilidades y de actualizaciones.
5. Entidad/persona capaz de contratar, alta fiscal (p. ej. SAT en
   México), facturación e impuestos por destino, con asesoría.
6. Términos publicados antes de pagar: precio total, envío, garantía
   del medio separada del software, devoluciones con destrucción,
   alcance y horario del soporte, y qué no se recupera sin clave.
7. Sitio de venta con mínimo de datos, procesador declarado, sin
   rastreadores ocultos y sin claims prohibidos por
   [`licensing.md`](licensing.md) §8.1.

## 7. Respuestas honestas para la página de venta

- **¿Por qué pagar si la descarga es gratis?** Por la USB de marca
  verificada, 2,5 horas de ayuda en español, la garantía del medio y
  financiar la auditoría externa. El software es el mismo y sigue
  siendo libre.
- **¿Puedo copiarla y compartirla?** Sí. Es GPL-3.0-or-later: copiar,
  modificar y redistribuir está permitido, también comercialmente.
- **¿La USB comprada es más segura que la que yo flashee?** No en
  criptografía. Mejora el medio, la verificación y la cadena de
  custodia documentada. Si verificas tu descarga contra el hash
  firmado, el software es idéntico.
- **¿Ya está auditado / es estable?** Solo se podrá decir cuando
  exista el informe y el GO del auditor. Hasta entonces, la etiqueta
  honesta es experimental, y este precio ni siquiera se cobra.
- **¿Y si pierdo mi contraseña?** Sin clave ni slot de recuperación no
  hay recuperación, pagues o no. La sesión de puesta en marcha existe
  en parte para dejar eso configurado y entendido el primer día.
- **¿125 USD es el total?** No: envío e impuestos van aparte y el
  checkout muestra el total en tu moneda antes de pagar.
