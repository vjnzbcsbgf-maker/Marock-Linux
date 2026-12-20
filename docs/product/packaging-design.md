# Marock Linux — Diseño de empaque USB premium (125 USD)

> **Estado honesto:** Marock Linux es **0.3.0-experimental** y sigue en
> **NO-GO** para venderse como producto estable o terminado. Este documento
> diseña el empaque de la oferta futura de 125 USD definida en
> [`pricing-125.md`](pricing-125.md); **no autoriza producir inventario para
> venta, cobrar, ni retirar la etiqueta experimental**. Hasta que los gates
> de [`brand.md`](brand.md), [`release-trust-chain.md`](release-trust-chain.md)
> y la auditoría final cierren con evidencia, cualquier muestra física debe
> decir «experimental / no a la venta» en el exterior.
>
> Regla de diseño: el empaque debe verse premium por materiales, orden y
> verificación clara, no por promesas. Un sello bonito no firma código, un
> QR no autentica origen y una caja negra no convierte un build sin firmar
> en «verificado».

## 1. Qué vende la caja y qué no

La oferta de 125 USD paga medio USB nuevo de 64 GB, grabado y verificación
unidad a unidad, empaque sellado, guía en español, puesta en marcha asistida,
soporte inicial, garantía del medio y fondo de auditoría
([`pricing-125.md`](pricing-125.md) §1). El software es el mismo de la
descarga gratuita y redistribuible bajo GPL.

Por tanto, el empaque:

- **Sí** comunica: versión exacta, hash de la imagen grabada, estado
  experimental, límites, oferta de fuente, cómo verificar antes del primer
  arranque y qué hacer si un sello llega roto.
- **No** comunica exclusividad, «Pro», anonimato garantizado, auditoría
  externa, Secure Boot probado, «inhackeable», «grado militar», puntuación
  de seguridad ni valor monetario probado.
- **No** contiene contraseña, PIN, slot de recuperación precreado ni USB ya
  provisionada con una clave conocida por el vendedor. La contraseña la crea
  el cliente en el primer arranque.
- **No** contiene activación, cuenta, registro de serie, NFC/RFID, código
  único de cliente ni ningún mecanismo para saber quién abrió la caja.

## 2. Concepto visual

Identidad según [`brand.md`](brand.md): negro `#000000`, blanco `#FFFFFF`,
ámbar `#F5C211` solo para estado experimental/advertencia, verde `#2EC27E`
solo para un estado realmente verificado y rojo `#E01B24` solo para peligro.
Sin logos de Tails/Tor, sin cebolla, sin morado Tor, sin ® y sin holograma
decorativo que imite una certificación inexistente.

- Frente sobrio: marca **ML** grande, «MAROCK LINUX», tagline
  «La privacidad es arquitectura. La seguridad es verificación.»
- Una franja ámbar fina, visible sin abrir: «0.3.0-experimental — lee los
  límites antes del primer arranque». Cuando exista una versión apta para
  venta, la franja mostrará su estado real; nunca se retira por estética.
- Tipografía sans legible, hash en monoespaciada, contraste blanco/negro
  alto. Nada de texto gris pequeño para información de seguridad.
- Acabado mate, sin brillos plásticos ni ventana transparente: la USB no se
  exhibe, se protege. Premium = rigidez, encaje, papel grueso y cero ruido.

## 3. Estructura física propuesta

Medidas orientativas para prototipo, a validar con la USB real elegida y con
prueba de caída antes de producir:

| Pieza | Especificación de prototipo | Función |
|---|---|---|
| Sobre/caja de envío exterior | Opaco, acolchado o corrugado, sin nombre del producto ni marca ML visible | Discreción en tránsito; no anuncia «USB de privacidad» a terceros |
| Caja interior | Rígida o semirrígida mate negra, aprox. 130 × 90 × 28 mm, cierre con solapa | Presentación y protección; se abre sin herramientas |
| Inserto | Cartón troquelado o pulpa de papel moldeada, sin espuma plástica si el costo lo permite | Inmoviliza la USB; evita golpes y fricción del conector |
| Bolsa de la USB | Bolsa sellable opaca o translúcida antiestática, con sello frangible propio | Segunda barrera de evidencia de manipulación |
| USB | Nueva, 64 GB, marca/proveedor confiable; etiqueta ML pequeña que no cubra conector, ventilación ni grabados del fabricante | Medio grabado y verificado; nunca devuelta/reutilizada |
| Tarjeta de verificación | Cartulina gruesa, aprox. 120 × 80 mm, doble cara | Hash impreso, QR offline, sellos y pasos previos al primer arranque |
| Guía rápida | Pliego ES (EN al reverso o segunda hoja) | Primer arranque, modos Normal/Secure, límites y recuperación |
| Tarjeta legal/fuente | Hoja separada | GPL, oferta de fuente ≥3 años, aviso de marcas, garantía del medio y soporte |

No incluir: pegatinas promocionales con QR de marketing, folleto de
«comunidad» con enlaces de seguimiento, tarjeta de registro, cupones con
código único, ni sobre para guardar la contraseña junto a la USB. Si se
incluye una tarjeta en blanco para notas de recuperación, debe decir en
grande: «No la guardes con la USB» y no llevar campos de contraseña
impresos que inviten a hacerlo.

### Presupuesto de empaque

En [`pricing-125.md`](pricing-125.md) §3 hay 6,00 USD para «grabado +
verificación + empaque/sello/tarjeta» como supuesto ilustrativo. El diseño
debe caber en una cotización real archivada o el precio/alcance se recalcula:
**nunca se recorta la verificación para pagar una caja más lujosa**. Orden de
prioridad si el costo aprieta: 1) medio confiable, 2) verificación unidad a
unidad, 3) sellos frangibles, 4) tarjeta legible, 5) rigidez de la caja,
6) acabados decorativos. Una caja semirrígida bien impresa con sellos reales
es más premium —y más honesta— que una caja rígida con un sello falso.

## 4. Sellos: evidencia de manipulación, no «a prueba de manipulación»

Tres capas, cada una con una función distinta y un límite declarado:

1. **Cierre de envío:** cinta o precinto del paquete exterior. Solo protege
   el tránsito postal; el transportista puede abrir por inspección legal.
2. **Sello de caja:** etiqueta frangible («void» / se rompe al despegar) que
   cruza la solapa de la caja interior, con texto «Si este sello está roto o
   despegado, no arranques: contacta soporte». Debe romperse antes de que la
   solapa abra; si se puede despegar intacto con calor o vapor en la prueba
   de prototipo, no sirve.
3. **Sello de bolsa USB:** segunda etiqueta frangible sobre la bolsa. Permite
   distinguir «abrieron la caja» de «tocaron la USB».

### Código de sello sin registro de personas

- Cada sello de caja puede llevar un código aleatorio corto impreso también
  en la tarjeta de verificación **dentro** de la caja. Al abrir, el cliente
  comprueba que ambos coinciden: eso detecta una caja resellada con otro
  sello, sin necesidad de consultar ningún servidor.
- El código **no se registra asociado a nombre, correo, dirección ni pedido**,
  no se escanea en almacén para «activar» nada y no aparece en la factura.
  Si producción necesita control de lote, se usa lote de versión/fecha
  genérico, idéntico para muchas unidades, nunca un identificador de cliente.
- Límite honesto impreso en la tarjeta: quien tenga acceso a sellos y
  tarjetas en blanco podría sustituir ambos. El sello detecta manipulación
  casual y errores de custodia; **no prueba origen oficial** contra un
  atacante con acceso a la cadena de suministro. Eso solo lo cierra la firma
  offline de release con huella confirmada fuera de banda (G-03, hoy abierta).

Prohibido: hologramas «de seguridad» sin verificación real, lacre decorativo
presentado como garantía, purpurina/esmalte sobre la USB vendida como sello
profesional, y cualquier texto «tamper-proof». El término correcto es
**tamper-evident**: evidencia de manipulación.

## 5. Hash impreso y QR de verificación sin trackers

### Qué se imprime

En la tarjeta de verificación, en texto legible sin teléfono:

```text
MAROCK LINUX 0.3.0-experimental
Imagen grabada: marock-<versión>.img
SHA-256 de la imagen:
<64 hex en 8 grupos de 8, monoespaciada>
Lote de grabado: <AAAA-MM>   Medio: USB 64 GB nueva
Estado de firma: SIN FIRMAR (detecta corrupción, no origen)
```

- El hash es el de la imagen final grabada, recalculado desde el archivo
  enviado a producción, nunca copiado de un documento ni de dentro de la
  propia imagen (misma regla que [`source-offer.md`](source-offer.md)).
- Mientras no exista la llave Ed25519 offline (G-03), la tarjeta dice
  «SIN FIRMAR» en ámbar. Cuando exista, se añade la huella de la llave
  pública y la instrucción de confirmarla por un canal independiente; la
  tarjeta de una versión vieja nunca se reutiliza para otra imagen.
- La versión impresa coincide carácter a carácter con la del menú de
  arranque, instalador y `SHA256SUMS`. Si difieren, la unidad no sale.

### QR: texto offline, no enlace de seguimiento

- **Un solo QR**, en la tarjeta interior (no en el exterior de la caja: nadie
  debe poder escanear unidades en tránsito o en una foto de almacén).
- El QR codifica **texto plano**, no una URL: versión, nombre de imagen,
  SHA-256 completo y estado de firma. Ejemplo de payload:

  ```text
  MAROCK LINUX 0.3.0-experimental
  image=marock-<versión>.img
  sha256=<64 hex>
  signature=unsigned-experimental
  verify=compare-with-published-SHA256SUMS-via-independent-channel
  ```

- Sin URL corta, sin parámetros `utm_*`, sin código por unidad, sin dominio
  de analítica, sin «escanea para registrar tu garantía». Escanearlo con el
  teléfono en modo avión debe mostrar el texto completo; esa es la prueba de
  aceptación del QR.
- Si en el futuro se añade una URL de documentación, será la canónica,
  idéntica para todas las unidades, sin query, y la tarjeta advertirá:
  «abrir el enlace revela tu IP al servidor; el QR de verificación no lo
  necesita». La verificación nunca depende de abrirla.
- Corrección de errores QR nivel M o Q, tamaño impreso ≥25 × 25 mm, zona de
  silencio completa y prueba con dos lectores distintos sobre la prueba de
  imprenta, no sobre la pantalla.

### Cómo verifica el cliente (resumen impreso en la tarjeta)

1. Sellos de caja y bolsa intactos; código de sello = código de la tarjeta.
   Si no, no arrancar y contactar soporte.
2. Comparar el SHA-256 impreso con el `SHA256SUMS` publicado, obtenido por
   un canal independiente del paquete (descarga propia, no solo el QR que
   venía dentro: un atacante que sustituye la caja sustituye también su QR).
3. Opcional, antes del primer arranque y en un equipo de confianza: leer la
   USB en solo lectura y comprobar que el hash de la región grabada coincide
   con el impreso, con el procedimiento exacto de la guía. Tras el primer
   arranque la USB cambia (provisioning) y ese hash ya no coincidirá: la
   tarjeta debe decirlo para que nadie «verifique» después y entre en pánico
   o, peor, ignore una discrepancia real antes de arrancar.
4. Entender el límite: hoy el hash detecta corrupción y sustitución solo si
   el valor de referencia vino por un canal que el atacante no controla; no
   prueba que Mario publicó esos bytes. Ver
   [`release-trust-chain.md`](release-trust-chain.md) y
   [`evil-maid.md`](evil-maid.md).

## 6. Textos de caja (borrador ES, EN equivalente al reverso)

**Frente**

```text
ML
MAROCK LINUX
La privacidad es arquitectura. La seguridad es verificación.
USB 64 GB · grabada y verificada unidad a unidad
[franja ámbar] 0.3.0-experimental — lee los límites antes del primer arranque
```

**Reverso**

```text
Qué contiene: USB nueva de 64 GB con Marock Linux <versión>, guía rápida
en español, tarjeta de verificación con SHA-256 y oferta de código fuente.
El mismo software está en descarga gratuita; el precio paga el medio, la
verificación, el soporte y el fondo de auditoría. Puedes copiar y
redistribuir Marock bajo la GPL.

Antes de arrancar: comprueba que los sellos están intactos y compara el
hash de la tarjeta con el publicado por un canal independiente.
Sin firma de release todavía: el hash detecta corrupción, no prueba origen.
No hay recuperación de contraseña: la crearás tú en el primer arranque.

Basado en Tails 7.19.1. Marock Linux no está afiliado ni respaldado por
Tails ni por The Tor Project. Sin cuentas, sin telemetría, sin activación.
```

**Interior de la solapa** (lo primero que se ve al abrir):

```text
1. ¿Sellos intactos?  2. ¿Hash comparado?  3. Recién entonces, primer arranque.
Si algo no coincide, no arranques: escríbenos con la versión y el lote
(no envíes contraseñas, fotos de tu pantalla de arranque ni la USB).
```

Ningún texto exterior promete resultados («navega anónimo», «protege tu
identidad»): solo mecanismo + límite, según la voz de [`brand.md`](brand.md).

## 7. Privacidad de envío y posventa

- Exterior discreto: sin marca, sin «privacidad/anonimato/Tor» en la etiqueta;
  remitente neutro y descripción aduanera **veraz y genérica** (p. ej.
  «memoria USB / soporte de software») donde aplique — discreción no es
  mentir en aduana. Destinos internacionales solo tras revisar restricciones
  de criptografía/Tor ([`licensing.md`](licensing.md) §8).
- Ningún dato del comprador impreso en caja, tarjeta o USB. La garantía del
  medio se acredita con el comprobante de compra que el cliente conserva, no
  con registro de serie; si eso hace la garantía más incómoda, se dice antes
  de pagar en vez de crear una base de datos de propietarios de una USB de
  privacidad. Coherente con [`privacy-terms-sale.md`](privacy-terms-sale.md):
  sin trackers también fuera del software.
- Devoluciones: una USB devuelta **nunca** vuelve a inventario ni se resella;
  se destruye/recicla el medio y se repone con uno nuevo
  ([`pricing-125.md`](pricing-125.md) §1). El empaque de reposición es
  idéntico, sin marca de «reacondicionado» sobre un medio que no lo es.
- Soporte: la tarjeta da el canal y horario reales publicados; ningún QR de
  soporte con identificador de unidad. Pedir al cliente «versión y lote» es
  suficiente para diagnosticar sin identificarlo.

## 8. Producción y QA de cada unidad

Checklist por unidad (firmado por quien graba, archivado por lote, sin datos
del comprador):

- [ ] USB nueva de proveedor aprobado; modelo/lote del medio anotados.
- [ ] Imagen final identificada por versión; SHA-256 recalculado del archivo.
- [ ] Grabado completo y **lectura de vuelta** de la región grabada con hash
      coincidente antes de sellar. Si no coincide, la unidad se descarta,
      no se «reintenta hasta que pase» sin registrar el fallo.
- [ ] Tarjeta impresa con esa versión/hash/lote; QR escaneado en modo avión
      y payload comparado carácter a carácter con el hash impreso.
- [ ] Código de sello de caja = código impreso en la tarjeta interior.
- [ ] Sellos frangibles colocados cruzando solapa y bolsa; foto de lote
      (sin datos de cliente) solo si hace falta evidencia de proceso.
- [ ] Guía, tarjeta legal/fuente y aviso de marcas incluidos; ninguna
      contraseña ni papel con datos personales dentro.
- [ ] Caja cerrada, paquete exterior discreto, etiqueta sin marca del
      producto.

Pruebas de prototipo antes de producir en serie: sello que se rompe al
despegar (también tras calor/frío razonables), caída desde altura de mesa sin
que la USB se suelte del inserto, QR legible con luz baja, hash legible sin
lupa, y apertura completa por una persona que no conozca el producto
siguiendo solo la tarjeta.

## 9. Gates antes de imprimir para venta

- [ ] NO-GO levantado con evidencia en hardware y claims de caja revisados
      contra [`grietas.md`](grietas.md); si un claim de la caja contradice el
      registro, la caja está mal.
- [ ] Llave offline de release existente y huella publicable fuera de banda,
      o la tarjeta sigue diciendo «SIN FIRMAR» y el precio/claim se ajustan
      a eso (G-03).
- [ ] Cotización real de medio + empaque + sellos archivada y desglose de
      125 USD recalculado ([`pricing-125.md`](pricing-125.md) §3).
- [ ] Oferta de fuente válida ≥3 años con contacto monitorizado y textos
      GPL/marcas en la caja ([`source-offer.md`](source-offer.md),
      [`trademark-notice.md`](trademark-notice.md)).
- [ ] Prueba de imprenta aprobada: versión, hash de ejemplo sustituido por
      el real, QR offline, franja experimental y aviso Tails/Tor presentes.
- [ ] Canal de soporte con horario real impreso; nada de SLA que nadie cubra.

## 10. Resumen en una frase

Caja negra mate y discreta por fuera, ML y estado experimental sin disimulo,
dos sellos frangibles con código gemelo no registrado, hash impreso legible
y un único QR de texto offline sin URL ni identificador: el cliente puede
verificar qué recibió sin crear cuenta, sin escanear ningún tracker y sin
que el empaque prometa una firma que hoy todavía no existe.
