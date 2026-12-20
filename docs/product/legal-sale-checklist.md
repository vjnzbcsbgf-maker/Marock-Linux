# Marock Linux — Checklist legal previo a la venta

Frente 8.1/60. Checklist interno de preparación para una eventual venta
de Marock Linux (descarga de pago, USB preparado, hardware preinstalado
o soporte cobrado): GPL y demás licencias, firmware no libre, marcas,
protección al consumidor y exportación de criptografía.

> **Esto no es asesoría legal definitiva ni habilita por sí solo una
> venta.** Es una lista de verificación y de preguntas para revisión
> externa. Antes de cobrar, un abogado de la jurisdicción de venta —y,
> si se vende fuera, de cada jurisdicción de destino relevante— debe
> revisar los términos, el empaque, la página de venta y las decisiones
> marcadas aquí como «confirmar». Lo fiscal (RFC/CFDI/IVA, impuestos de
> importación) lo revisa un contador; este documento solo lo señala
> donde toca al consumidor. Ninguna casilla marcada por el propio
> proyecto sustituye esa revisión.

Documentos base, que este checklist no reemplaza:
[`licensing.md`](licensing.md) (análisis GPL/firmware/marcas y oferta de
fuente), [`brand.md`](brand.md) (claims prohibidos y uso de marcas),
[`business-model.md`](business-model.md) (qué puede cobrar cada nivel),
[`privacidad-terminos.md`](privacidad-terminos.md) (borrador de términos)
y [`grietas.md`](grietas.md) (gates técnicos abiertos).

## 0. Estado actual y regla de uso

- Marock es **0.3.0-experimental** y sigue vigente el **NO-GO** interno
  para venderlo como producto estable, auditado o «listo»: faltan, entre
  otras, evidencia física completa de Secure Mode, clave offline de
  firma de releases y auditoría externa. Este checklist prepara el
  camino legal; no levanta ese NO-GO.
- Lo máximo vendible hoy, si el resto de gates de este documento se
  cumple, es acceso **experimental/beta claramente etiquetado** o
  donación voluntaria separada del producto — nunca «estable»,
  «auditado», «10/10» ni una valoración monetaria no probada
  (`licensing.md` §8.1, `brand.md`).
- **Gratis no elimina obligaciones.** Distribuir la imagen sin cobrar ya
  activa deberes GPL (fuente correspondiente, avisos), de licencias de
  firmware, de marcas y, según destino, de exportación. Cobrar añade
  sobre todo consumidor, garantía, publicidad e impuestos.
- Una casilla solo se marca con **evidencia enlazada**: artefacto,
  versión/hash al que aplica, responsable y fecha. «Revisado» sin
  documento archivado cuenta como pendiente.
- Estados por ítem: `pendiente` · `evidencia lista` ·
  `revisado externo` · `N/A justificado` (con el motivo escrito; un
  N/A sin motivo es un pendiente).
- **Stop-gate:** cualquier ítem marcado **P0** sin cerrar bloquea la
  primera venta del canal afectado. No se compensa un P0 abierto con
  otros ítems cerrados ni con una nota al pie en la página de venta.

### 0.1 Alcance que hay que fijar antes de revisar nada

La respuesta legal cambia según estas decisiones; sin fijarlas, la
revisión externa no puede cerrar.

- [ ] **P0** Vendedor identificado: persona física o entidad, domicilio
      y jurisdicción desde la que se vende, y quién firma términos,
      garantía y oferta de fuente.
- [ ] **P0** Canal(es) exactos: descarga de pago / USB preparado /
      hardware preinstalado / soporte o instalación cobrados. Cada
      canal activa secciones distintas de este checklist.
- [ ] **P0** Países de venta y envío (lista cerrada, no «todo el
      mundo») y tipo de comprador (consumidor final, empresa,
      institución). Vender a consumidores activa §4 completo.
- [ ] Precio desglosado por componentes reales (medio, preparación,
      envío, soporte, fondo de auditoría, impuestos): el precio no
      compra exclusividad sobre el software GPL ni anonimato garantizado
      (`business-model.md` §4).
- [ ] Idioma(s) de venta y de los términos: el comprador debe poder
      leer antes de pagar todo lo que §4 exige mostrar.

## 1. GPL y demás licencias libres

Base: `licensing.md` §1–§4 y §7. Marock propio y Tails son
GPL-3.0-or-later; Debian, kernel (GPL-2.0-only + excepción syscall),
Tor (BSD-3-Clause), Tor Browser (MPL-2.0 y componentes) y el resto de
paquetes conservan sus licencias. La imagen es una obra combinada, no
mera agregación: no cabe ningún componente propietario enlazado al
sistema, tampoco un módulo «premium» cerrado.

### 1.1 Inventario y avisos

- [ ] **P0** SBOM/inventario completo generado desde la imagen exacta
      que se vende (paquetes, versiones, licencia por componente),
      sin licencias `NOASSERTION` sin resolver (gate G-28). Hoy
      [`../../LICENSES/THIRD-PARTY.md`](../../LICENSES/THIRD-PARTY.md)
      cubre la base Tails 7.19.1 (1,868 paquetes); hay que regenerarlo
      o verificarlo contra cada imagen vendida, no copiarlo de la
      anterior.
- [ ] Avisos de copyright y textos de licencia dentro de la imagen
      intactos: `/usr/share/common-licenses/` y
      `/usr/share/doc/<pkg>/copyright` de cada paquete, con aserción de
      build que falle si el overlay de Marock borra o tapa alguno.
      Los paquetes sin copyright propio resuelven a un aviso en imagen
      (hueco conocido en `THIRD-PARTY.md`).
- [ ] Encabezados SPDX en todo el código propio, con la puerta
      automática en verde (`tests/test-spdx-headers.py`); el estado se
      verifica en el commit vendido, no se hereda de una corrida
      anterior.
- [ ] Avisos de modificación fechados en todo archivo derivado de
      Tails que Marock toque (GPL-3.0 §5a), sin relicenciar código
      ajeno ni alterar avisos upstream.
- [ ] Política de contribuciones decidida y escrita antes de aceptar
      código externo (recomendación registrada: inbound=outbound
      GPL-3.0-or-later, sin CLA; si algún día se quiere doble licencia,
      el CLA tendría que existir antes de la primera contribución).

### 1.2 Fuente correspondiente y oferta

- [ ] **P0** Para cada binario vendido existe la fuente correspondiente
      completa y localizable: fuente de Marock en el commit exacto
      etiquetado de la imagen (con scripts de build), pin exacto de
      Tails, snapshot de Debian y manifiesto de paquetes/delta que
      permita mapear binario → paquete fuente. Incluye lo copiado al
      initrd (cryptsetup y librerías, módulos del kernel).
- [ ] **P0** Mecanismo de entrega elegido por canal y confirmado con el
      abogado: descarga junto al binario sin costo extra mientras se
      ofrezca (GPL-3.0 §6d), o en USB físico la oferta escrita §6b
      incluida en el medio/empaque, o fuente en el propio medio (§6a)
      combinada con oferta para lo que no cabe.
- [ ] **P0** Oferta de fuente completada desde
      [`../../LICENSES/SOURCE-OFFER.md`](../../LICENSES/SOURCE-OFFER.md)
      **sin ningún placeholder**: versión, nombre y SHA-256 de la
      imagen, commit, pin de Tails verificado contra el manifiesto de
      esa imagen (no copiado de memoria), snapshot, contacto real
      monitorizado y **fecha calendario de fin de vigencia** (≥3 años
      desde que el comprador recibe el producto en la vía §6b). Una
      comprobación de release debe fallar si queda algún campo vacío.
- [ ] Archivo y calendario de cumplimiento: las fuentes y la oferta se
      conservan y atienden durante toda su vigencia aunque el producto
      se descontinúe, cambie el repositorio o cierre la tienda; hay un
      responsable y una fecha de revisión antes de que expire.
- [ ] Si se vende hardware con Marock preinstalado: información de
      instalación para que el comprador pueda instalar versiones
      modificadas (claves MOK reemplazables, sin bloqueo anti-rollback
      de builds del usuario) — confirmar alcance exacto de GPL-3.0 §6
      con el abogado.

### 1.3 Sin restricciones adicionales

- [ ] **P0** Términos de venta, EULA si lo hubiera, activación y
      soporte revisados: nada limita copiar, modificar o redistribuir
      bajo la GPL (sin «uso personal», sin anti-redistribución, sin DRM
      ni llave de activación que condicione derechos GPL, sin exigir
      conservar la marca Marock en builds modificados más allá de la
      política de marcas de §3). El contrato puede condicionar el
      *servicio*, nunca los derechos sobre el software.
- [ ] Ningún nivel de pago retiene la fuente de actualizaciones ni
      retrasa correcciones de seguridad de forma que deje en riesgo a
      quien no paga; lo premium es conveniencia (medio verificado,
      instalación asistida, respuesta prioritaria), no código cerrado.
- [ ] Componentes no-GPL revisados en sus propios términos (MPL-2.0 de
      Tor Browser, BSD de Tor/shim, Apache-2.0 de OpenSSL, GFDL/CC de
      documentación): avisos y, donde aplique, oferta de fuente de esos
      componentes.
- [ ] Sin códecs ni componentes con patentes conocidas (p. ej. H.264)
      añadidos sin revisión específica; la concesión de patentes de
      GPL-3.0 §11 cubre a los contribuyentes, no a terceros.

## 2. Firmware y blobs no libres

Base: `licensing.md` §5 y `THIRD-PARTY.md` §4; gate G-29. Es el riesgo
comercial principal: la base Tails 7.19.1 trae 25 paquetes de
firmware/microcódigo de `non-free-firmware`, heredados sin modificar.
Que Debian/Tails los redistribuyan en descarga gratuita no demuestra
que puedan venderse en un medio cobrado: cada blob tiene términos del
fabricante y algunos restringen el uso (p. ej. «solo en conjunción con»
el chipset del fabricante, EULA de Intel Pro/Wireless, variantes
«restrictive» de AMD/Realtek). La lectura muestreada hasta hoy no
encontró una cláusula explícita de no-comercialidad; **eso no es una
autorización** y no debe presentarse como tal.

- [ ] **P0** Inventario por blob, no por paquete: lista real de
      `/usr/lib/firmware` de la imagen vendida cruzada con el archivo
      `WHENCE` de linux-firmware, porque el copyright compartido lista
      102 licencias de todo el árbol sin mapear cada blob a sus
      términos.
- [ ] **P0** Matriz de autorización completada y archivada, una fila
      por blob/paquete: licencia aplicable · ¿permite redistribución
      comercial en medio vendido? · condiciones (sin modificar, avisos,
      solo con hardware del fabricante, no ingeniería inversa, sin
      implicar aval) · decisión (mantener / retirar / sustituir /
      pedir permiso) · evidencia · quién lo revisó y cuándo.
- [ ] **P0** Decisión escrita para cada blob con cláusula de
      uso-solo-con-hardware-del-fabricante cuando el USB se vende para
      hardware arbitrario: o el abogado confirma que el uso vendido
      encaja, o se retira el blob, o se acota y anuncia el hardware
      soportado. «El precio es por el hardware/servicio, el software es
      gratis» ayuda en algunos términos pero no cura una prohibición
      explícita.
- [ ] Blobs retirados o sustituidos: impacto funcional probado (Wi-Fi,
      GPU, Bluetooth, microcódigo) y reflejado en la compatibilidad
      anunciada; nunca se promete hardware cuyo firmware se retiró.
- [ ] Firmware sin modificar, avisos intactos, y ningún material afirma
      o implica que exista fuente de los blobs ni aval del fabricante.
      Microcódigo AMD/Intel y firmware firmado (p. ej. SOF) revisados
      en sus términos propios, no solo en el conjunto compartido.
- [ ] La matriz se regenera en cada cambio de base Tails o de paquetes
      de firmware; una autorización de la imagen anterior no se hereda.

## 3. Marcas, nombre y publicidad

Base: `licensing.md` §6 y `brand.md`. La GPL no concede derechos de
marca: el código es libre, los nombres no.

### 3.1 Marcas de terceros

- [ ] **P0** Uso solo nominativo y factual de Tails y Tor (marcas de
      The Tor Project, Inc.), Debian (Software in the Public Interest,
      Inc.), Linux (Linus Torvalds) y demás componentes (GNOME, etc.):
      «basado en Tails 7.19.1» sí; nombre de producto, logos, trade
      dress, «official/certified/powered by» o cualquier implicación de
      aval, no. Sin logo de la cebolla ni colores de marca Tor como
      identidad propia.
- [ ] Revisión de todas las superficies, no solo la landing: empaque,
      etiqueta del USB, factura, dominio, redes sociales, SEO/metadatos,
      anuncios, comparativas y nombre de la tienda. La frase de no
      afiliación («no está afiliado ni respaldado por el proyecto Tails,
      The Tor Project, Inc. o Debian», o su equivalente en el idioma de
      venta) aparece donde `brand.md` la exige.
- [ ] Política de marcas de Tor consultada para cualquier uso más allá
      de la atribución en texto plano, y dudas concretas llevadas al
      abogado antes de imprimir empaque o comprar dominio.

### 3.2 Marca propia Marock / ML

- [ ] Búsqueda de anterioridades de «Marock» y del monograma ML en los
      mercados de venta (clases de software/hardware) antes de gastar
      en marketing o empaque; registro donde el abogado lo recomiende
      (p. ej. IMPI si se vende desde/en México, USPTO si se vende en
      EE. UU., EUIPO si se vende en la UE) — confirmar clases y
      territorios, no asumir cobertura mundial.
- [ ] Titularidad clara: quién es dueño de la marca y del artwork, y
      separación escrita entre la licencia GPL del código/artwork y los
      derechos de marca (la GPL del logo no autoriza a usarlo como marca
      de otro producto).
- [ ] Política de marca publicada y breve: builds sin modificar pueden
      conservar el nombre; builds modificados deben renombrarse
      (mecanismo tipo GPL-3.0 §7e, a confirmar en redacción). Sin usar
      la marca para reintroducir por la puerta trasera las restricciones
      que §1.3 prohíbe sobre el código.

### 3.3 Claims comerciales

- [ ] **P0** Cada afirmación de la página/empaque/anuncio tiene fila en
      el expediente de justificación: afirmación exacta, evidencia
      archivada *antes* de publicar, fecha y gate que la sostiene.
      Sin evidencia, la afirmación no sale; la tabla de claims
      prohibidos de `licensing.md` §8.1 y `brand.md` es el mínimo
      (nada de «stable», «auditado», «más anónimo que Tails»,
      «anti-stingray», «100% anónimo», «grado militar», valoración
      monetaria inventada ni precio ancla nunca cobrado).
- [ ] Comparativas (Tails stock, descarga DIY, otros sistemas) con las
      mismas dimensiones para todos e incluyendo donde Marock pierde
      hoy: madurez, auditoría externa, firma de releases, evidencia en
      hardware. El software del nivel pagado es el mismo que el de la
      descarga libre y eso se dice junto al precio.
- [ ] El estado experimental, si sigue vigente, aparece con la misma
      prominencia que el precio — no en letra pequeña — y los límites
      honestos quedan alcanzables desde cualquier página de venta.

## 4. Consumidor: oferta, garantía, devoluciones y datos

Base: `licensing.md` §8, `privacidad-terminos.md` §2. La exención de
garantía de la GPL (§15–§16) no elimina las garantías obligatorias que
la ley de consumo del comprador no permita excluir (p. ej. LFPC en
México, directivas de consumo en la UE, ley estatal en EE. UU.):
confirmar con el abogado qué es irrenunciable en cada destino y
redactar en consecuencia. Nada de esta sección fija plazos ni montos:
los fija la ley aplicable y la oferta concreta.

### 4.1 Información previa a la compra

- [ ] **P0** Antes de pagar, en el idioma de venta y sin buscar en
      letra pequeña: identidad y contacto del vendedor, precio total
      con impuestos y envío (o cómo se calculan), moneda, plazo y coste
      de entrega, y qué incluye y qué no incluye cada nivel.
- [ ] **P0** Estado experimental y límites esenciales junto al precio:
      sin anonimato ni seguridad garantizados, compatibilidad probada
      limitada (hoy principalmente Lenovo IdeaPad L340-15API; otro
      hardware puede fallar), y enlace a los límites honestos.
- [ ] **P0** Hechos irreversibles dichos antes de pagar: contraseña
      perdida sin llave de recuperación = datos irrecuperables por
      diseño (no hay recuperación que vender), necesidad de copias de
      seguridad separadas, y que el comprador puede copiar/redistribuir
      el software bajo la GPL.
- [ ] Alcance real del soporte: canal, horario, tiempo de respuesta
      objetivo, duración e idioma — solo lo que haya personal para
      cumplir; sin SLA que nadie atienda. Ventana de actualizaciones y
      parches tras releases de Tails y fecha o criterio de fin de
      soporte definidos (relacionado con G-30).
- [ ] Versión de términos aceptada en cada compra archivada con la
      orden (texto, fecha, captura del checkout), para poder probar qué
      se prometió a cada comprador.

### 4.2 Garantía, devoluciones y responsabilidad

- [ ] **P0** Garantías separadas y sin mezclar: (a) medio físico
      (reposición si el USB falla, plazo y procedimiento), (b) servicio
      contratado (instalación/soporte, alcance y remedio), (c) software
      experimental sin garantía más allá de lo que la ley obligue.
      Cada una por escrito en la oferta concreta.
- [ ] **P0** Política de devolución/reembolso/desistimiento conforme a
      cada destino (incluido, si aplica, el régimen de contenido
      digital y de venta a distancia), con plazos, costes de envío de
      retorno y excepciones redactados por el abogado — no copiados de
      otra tienda.
- [ ] Medio devuelto o reutilizado **nunca** se revende como
      «verificado» tras un reformateo: destrucción/reciclaje y
      reposición con medio nuevo, costeado en la reserva de garantía
      (remanencia flash y wear-leveling, G-32). Es deber hacia el
      siguiente comprador y hacia los datos del anterior.
- [ ] Limitación de responsabilidad redactada para la jurisdicción de
      venta, sin pretender excluir lo que la ley no permite excluir
      (dolo, negligencia grave, daños personales según destino) y sin
      contradecir las garantías obligatorias de §4.2.
- [ ] Si se vende hardware: requisitos del producto físico en destino
      (etiquetado, seguridad eléctrica si aplica, gestión de residuos
      electrónicos, instrucciones en el idioma exigido) confirmados
      antes del primer envío.
- [ ] Facturación e impuestos al consumidor (IVA incluido o no en el
      precio mostrado, CFDI si se vende en México, impuestos de
      importación en destino) confirmados con contador y reflejados
      igual en página, checkout y factura.

### 4.3 Datos del comprador y pagos

- [ ] **P0** Aviso de privacidad de la tienda/soporte acorde al flujo
      real: qué datos se recogen (mínimo: orden y contacto), finalidad,
      retención y borrado, encargados/procesador de pago declarado, y
      derechos del comprador según su jurisdicción. Sin rastreadores
      ocultos en la tienda de un producto de privacidad.
- [ ] Dicho antes de pagar que el procesador de pago y el envío
      identifican al comprador de un producto de privacidad, y qué
      alternativas hay si existen (p. ej. donación separada); nunca se
      promete compra anónima si el flujo no lo es.
- [ ] Soporte sin pedir jamás contraseñas, llaves, contenido de
      persistencia ni logs con secretos; procedimiento escrito para
      diagnosticar sin recibirlos, y borrado de datos de soporte al
      cerrar el caso.

## 5. Exportación, criptografía y destinos

Base: `licensing.md` §8 y `privacidad-terminos.md` §2.6. Marock incluye
criptografía fuerte (LUKS2/Argon2id) y Tor. Que el software de
criptografía de mercado masivo suela ser exportable en algunos regímenes
**no** es una conclusión aplicable sin clasificar este producto y cada
destino; y una cláusula de «es tu responsabilidad verificar tu ley» en
los términos no traslada al comprador los deberes del exportador.

- [ ] **P0** Clasificación y revisión por destino antes del primer
      envío o descarga de pago internacional: régimen de exportación
      aplicable desde el origen (p. ej. Wassenaar, EAR si hay nexo con
      EE. UU., normativa UE de doble uso, reglas mexicanas si se exporta
      desde México) y restricciones de importación/uso de criptografía
      y de herramientas de anonimato/Tor en destino. Confirmar con
      especialista; no autocalificar el producto.
- [ ] **P0** Lista cerrada de destinos permitidos y bloqueados
      (sanciones/embargos, partes denegadas, destinos donde Tor o los
      puentes estén restringidos), aplicada en checkout y en descarga
      de pago, con fecha de revisión: las listas cambian.
- [ ] Descarga y envío físico tratados como actos distintos: la
      descarga transfronteriza también puede ser exportación; el USB
      añade aduana (clasificación arancelaria, declaración veraz del
      contenido — nunca etiquetar como otra cosa —, impuestos y
      restricciones del medio).
- [ ] Cribado de comprador/uso final proporcional y compatible con §4.3:
      lo que exija la ley de sanciones/exportación, sin recolectar datos
      de identidad extra «por si acaso» en un producto de privacidad.
      Conflicto entre ambos deberes, si aparece, lo resuelve el abogado
      por escrito antes de vender a ese destino.
- [ ] Restricciones de plataformas revisadas: procesador de pago,
      marketplace o tienda de apps pueden prohibir o limitar productos
      de privacidad/criptografía aunque la ley los permita; términos
      aceptados y plan B definidos antes de depender de un solo canal.
- [ ] Registro por envío internacional: destino, fecha, versión/hash
      enviado, clasificación aplicada y revisión vigente, conservado el
      plazo que indique el especialista.

## 6. Expediente por release y por canal

Ninguna venta sale sin este paquete archivado y referenciado por
versión/hash de imagen. Es la evidencia de las casillas anteriores.

| Artefacto | Contenido mínimo |
|---|---|
| Manifiesto de release | Commit etiquetado, pin de Tails, snapshot Debian, manifiesto de paquetes/delta, SHA-256 de la imagen |
| SBOM + matriz de firmware | §1.1 y §2, regenerados de esa imagen |
| Oferta de fuente completada | §1.2, sin placeholders, con fecha de fin de vigencia |
| Textos vendidos | Página de venta, empaque/etiqueta, términos, garantía, devoluciones, aviso de privacidad, tal como los vio el comprador |
| Expediente de claims | §3.3, afirmación → evidencia, fechado antes de publicar |
| Revisiones externas | Dictamen/notas del abogado (y contador/especialista export) con alcance, jurisdicción y fecha |
| Destinos | Lista permitida/bloqueada vigente y clasificación de exportación aplicada |
| Calendario | Vencimientos: oferta de fuente, soporte/parches, retención de datos y de registros de exportación |

- [ ] **P0** Paquete completo y enlazado desde la orden de venta o el
      registro de release; si falta un artefacto, el canal no abre.
- [ ] Disparadores de re-revisión definidos y cumplidos: cambio de base
      Tails, de paquetes/firmware, de canal, de país, de hardware, de
      precio/nivel, de claim, de procesador de pago o de términos
      upstream — cada uno reabre las secciones afectadas, no solo la
      fecha.

## 7. Preguntas para la revisión externa

Para llevar al abogado (y, según el tema, contador/especialista de
exportación), con los documentos base de este repo:

1. ¿La oferta de fuente elegida por canal (§1.2) cumple GPL-3.0 §6 para
   descarga, USB y hardware preinstalado en la jurisdicción de venta?
2. ¿Qué blobs de la matriz de firmware (§2) impiden vender el medio para
   hardware arbitrario, y basta retirar/acotar o hace falta permiso?
3. ¿El uso nominativo de Tails/Tor/Debian en página, empaque y dominio
   (§3.1) se mantiene fuera de infracción y de implicación de aval?
4. ¿Conviene registrar Marock/ML, dónde y en qué clases, antes de
   vender (§3.2)?
5. ¿Qué garantías y derechos de desistimiento/devolución son
   irrenunciables para consumidores en cada destino, y la redacción de
   §4 los respeta sin prometer de más?
6. ¿La limitación de responsabilidad y el aviso experimental son
   eficaces tal como están redactados, o la venta como beta pagada
   exige otra figura?
7. ¿Cómo se clasifica el producto a efectos de exportación de
   criptografía desde el origen, qué destinos deben bloquearse y qué
   registros hay que conservar (§5)?
8. ¿Qué obligaciones fiscales y de facturación nacen con el primer
   cobro en cada canal y destino (contador)?
9. ¿El aviso de privacidad y el flujo de pagos (§4.3) cumplen la ley de
   datos aplicable sin recolectar de más?

## 8. Cierre go / no-go

Una fila por canal y destino; sin fila firmada no hay venta en ese
canal/destino. Firmar aquí registra una decisión interna informada por
la revisión externa; no convierte este documento en asesoría legal.

| Canal / destino | P0 abiertos | Revisión externa (quién, fecha, alcance) | Decisión go/no-go | Responsable y fecha |
|---|---|---|---|---|
| Descarga de pago / ____ | ____ | ____ | ____ | ____ |
| USB preparado / ____ | ____ | ____ | ____ | ____ |
| Hardware preinstalado / ____ | ____ | ____ | ____ | ____ |
| Soporte cobrado / ____ | ____ | ____ | ____ | ____ |

- [ ] **P0** Todos los P0 de las secciones aplicables al canal/destino
      cerrados con evidencia en el expediente de §6.
- [ ] **P0** El NO-GO de producto (experimental, sin auditoría externa)
      sigue reflejado en la oferta tal como se vende, o fue levantado
      con evidencia en `grietas.md`/`auditoria-producto.md` — nunca solo
      en el texto comercial.
