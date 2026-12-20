# Marock Linux — Términos de soporte y garantía (tier USD 125)

> **BORRADOR interno — 2026-12-19. No publicar ni cobrar con este texto
> todavía.** No es asesoría legal. Antes de cualquier cobro debe revisarlo
> asesoría legal/fiscal calificada en la jurisdicción de venta, completarse
> todos los campos entre corchetes y cumplirse la lista de activación de §11.
>
> **Estado honesto:** Marock Linux es **0.3.0-experimental**, no es
> «stable», no tiene auditoría externa completada y sigue vigente el
> veredicto interno **NO-GO para venderlo como producto estable o
> terminado**. Este borrador define qué podría incluir un tier de
> **USD 125** y qué no; no levanta ese NO-GO ni autoriza preventas,
> depósitos o checkout. Mientras el NO-GO siga vigente, cualquier acceso
> de pago solo podría ofrecerse —si las demás puertas legales lo permiten—
> como **beta experimental claramente etiquetada**, con estos límites
> visibles antes de pagar, nunca como producto final.

## Resumen que debe leerse antes de pagar

Si este tier se activa algún día, el comprador debe aceptar expresamente,
en el mismo tamaño y lugar que el precio, que:

1. El software es libre (GPL) y la misma imagen puede descargarse gratis;
   los USD 125 no compran exclusividad, una licencia especial ni una
   versión «más segura» del código.
2. Marock está basado en Tails, sin afiliación ni respaldo de Tails o del
   Tor Project. Hoy **Tails stock es la opción madura y probada**; Marock
   añade arranque cifrado y herramientas propias a cambio de menor
   madurez y evidencia todavía incompleta.
3. **No hay recuperación de contraseña ni de datos sin contraseña.** Ni
   soporte, ni pagando más, ni con una llave maestra: no existe.
4. Ningún precio compra anonimato garantizado, invulnerabilidad,
   «grado militar», detección celular de IMSI catchers ni protección
   contra firmware/hardware comprometido o coerción física.
5. La garantía comercial propuesta cubre el **medio USB físico** y el
   **servicio de soporte descrito**, no que el software experimental sea
   apto para un fin concreto ni que arranque en cualquier computadora.
6. El precio de USD 125 es **antes de envío e impuestos**, salvo que la
   oferta final diga expresamente otra cosa; el total exacto debe
   mostrarse antes de confirmar el pago. Nunca se anunciará «USD 125
   total» si el checkout cobra más.

Detalle de límites técnicos: `privacidad-terminos.md` §3, `grietas.md` y
`soporte-faq.md`. Si un anuncio contradice esos documentos, prevalecen
esos documentos y el anuncio debe corregirse o retirarse.

## 1. Qué incluye el tier de USD 125 (propuesta)

Nombre de trabajo: **USB Verificada + Arranque Asistido + Soporte 90 días**.

- Una (1) memoria USB nueva de marca reconocida, 64 GB, grabada con la
  imagen instaladora de Marock indicada en la oferta, verificada contra
  su SHA-256 publicado y con hoja de QA por unidad (versión, hash,
  fecha de grabado y comprobación de arranque del instalador).
- Sello de evidencia de manipulación, tarjeta de verificación con el
  hash impreso y guía breve en español.
- **Nunca** una USB ya provisionada con contraseña conocida por el
  vendedor: la contraseña de arranque la crea el comprador en su primer
  arranque. Si el sello llega roto o el hash no coincide, no debe
  provisionarse; aplica §6.
- Una (1) sesión remota de puesta en marcha de hasta **60 minutos**,
  agendada dentro de los 30 días siguientes a la entrega: modelo de
  amenazas básico, wizard, contraseñas, persistencia opcional, respaldo
  y plan de recuperación por reprovisionamiento.
- Soporte durante **90 días naturales** desde la entrega, con el alcance
  y límites de §3–§4 (tope total de tiempo en §3.3).
- Garantía del medio físico según §5 y ventana de devolución según §6.
- Código fuente correspondiente y licencias según §8.

No incluye: computadora, envío, impuestos/aranceles, soporte 24/7,
respuesta a incidentes, auditoría de seguridad del equipo u organización
del comprador, ni ningún servicio no escrito en esta lista.

### 1.1 Desglose honesto del precio

Cifras de planificación en USD; **antes de vender deben sustituirse por
cotizaciones/facturas reales y tarifas de mano de obra reales**, y si el
desglose real no suma USD 125 se corrige el precio o el alcance, no se
recorta la verificación ni se infla el claim (ver `business-model.md`
§4.2 y `brand.md`, «Pricing worksheet»).

| Concepto | USD |
|---|---:|
| Medio USB 64 GB de marca, nuevo | 15 |
| Grabado, verificación de hash y QA por unidad | 20 |
| Empaque, sello y tarjeta de verificación/guía | 5 |
| Sesión de puesta en marcha (hasta 60 min) | 25 |
| Reserva de soporte 90 días (tope §3.3) | 25 |
| Reserva de garantía/devoluciones (incluye destruir devueltos, §6.3) | 10 |
| Aportación al fondo de auditoría externa (§1.2) | 10 |
| Comisión estimada del procesador de pago | 5 |
| Contribución a operación/margen antes de fijos e impuestos | 10 |
| **Total del tier, antes de envío e impuestos** | **125** |

Reglas del desglose:

- Ninguna línea paga «el software», exclusividad ni un supuesto valor de
  mercado no probado. La GPL permite cobrar por copias, medio y
  servicio; no permite cerrar el código ni impedir la redistribución.
- Prohibido inventar un precio de lista, «valor» o descuento sobre un
  precio nunca cobrado. Si hay descuento prensa/ONG/activistas, su
  criterio debe ser público y no puede pagarse con testimonios ni datos.
- Las unidades en venta se limitan a las horas de soporte realmente
  atendidas. Agotar el tier es honesto; vender un SLA que nadie atiende,
  no.

### 1.2 Fondo de auditoría externa

USD 10 por unidad se apartan a un fondo destinado a financiar una
auditoría externa independiente, con saldo y destino publicados. Apartar
el dinero **no** autoriza decir «auditado», prometer fecha de auditoría
ni dar por hecho que el fondo alcanzará: sin cotización externa firmada
no hay objetivo ni plazo que anunciar. Si el fondo se gasta en otra
cosa, debe publicarse antes, no después.

## 2. Compatibilidad y estado experimental

- La compatibilidad probada principalmente es la clase de hardware
  documentada en `docs/compatibility-lenovo.md` (Lenovo IdeaPad
  L340-15API). Otro hardware puede fallar en Wi-Fi, audio, gráficos o
  suspensión; la compatibilidad general no se garantiza.
- Antes de pagar, la oferta debe pedir al comprador confirmar modelo de
  equipo y arranque UEFI desde USB. Si su equipo está fuera de lo
  probado, debe decírsele que compra una beta experimental sin garantía
  de arranque en ese equipo, con la devolución de §6 como única salida.
- Funciones marcadas experimentales pueden cambiar o retirarse en
  versiones futuras. Secure Mode es *fail-closed*: ante una verificación
  fallida puede apagarse en vez de arrancar degradado; eso es la
  protección actuando, no un defecto que soporte deba «saltar».
- Límites vigentes que el comprador debe conocer (detalle en
  `privacidad-terminos.md` §3): ESP sin autenticar por firmware
  (evil-maid si la USB queda desatendida), descargas con SHA-256 pero
  sin firma oficial de release todavía, Secure Boot no afirmado,
  cámara/micrófono/GPS que pueden nacer encendidos (solo Bluetooth nace
  apagado), y remanencia posible en espacio sin asignar/wear-leveling si
  se reutiliza un medio. Ningún tier de pago elimina estos límites.

## 3. Soporte incluido

### 3.1 Canal, horario e idioma

- Canal: [correo/ticket por definir y publicar antes de cobrar].
- Horario propuesto: [días y horas, zona America/Mazatlan, por confirmar
  contra capacidad real de atención]. Fuera de horario no hay guardia.
- Idioma: español. Inglés solo si la oferta final lo declara atendido.
- El soporte es para **un comprador, una USB y un equipo principal**.
  Equipos adicionales u organización requieren oferta separada.

### 3.2 Tiempo de respuesta (objetivo, no SLA penalizado)

- Objetivo de primera respuesta: **2 días hábiles** dentro del horario
  publicado. Es un objetivo de servicio, no una garantía de resolución
  ni un SLA 24/7; no se promete resolver en un plazo fijo porque las
  causas (hardware, red, upstream) no siempre están en manos de soporte.
- Si el objetivo se incumple de forma reiterada, el remedio propuesto es
  extender el periodo de soporte por los días de retraso atribuibles al
  vendedor o, si el servicio no se prestó en absoluto, reembolsar la
  parte de soporte no prestada según §6.4, sin perjuicio de los derechos
  obligatorios del consumidor.
- Urgencias de seguridad (vulnerabilidad explotable) van por el canal de
  divulgación de `SECURITY.md`, no por la cola comercial, y no requieren
  haber pagado.

### 3.3 Alcance y tope de tiempo

Cubre, dentro de los 90 días:

- Arranque/USB, wizard de primer arranque, Normal/Secure Mode.
- Wi-Fi, Tor y puentes ya configurados por el usuario, portal cautivo.
- Persistencia cifrada, perfiles/identidades, killswitch, firewall,
  anti evil-twin y demás apps Marock de la versión entregada.
- Interpretación de errores y logs seguros (ver §4.2).
- Ayuda para actualizar reflashando una imagen verificada cuando exista
  una versión nueva publicada; hoy no se promete un canal de
  actualización firmado operativo.
- La sesión de puesta en marcha de §1 (60 min) más hasta **60 minutos
  adicionales** de soporte efectivo dentro de los 90 días. Alcanzado el
  tope, se ofrece extensión cotizada por escrito o se sigue por la
  documentación/FAQ gratuita; no hay soporte ilimitado encubierto.

### 3.4 Cómo se presta

- Por escrito por defecto. Sesión remota solo si el comprador la inicia
  y la acepta en ese momento; nunca acceso desatendido ni permanente.
- Soporte **jamás** pedirá contraseña/PIN, código de confirmación de
  presencia, respaldo de cabecera LUKS, contenido de la persistencia ni
  desactivar una verificación de integridad. Quien lo pida en nombre de
  Marock no es soporte: es un ataque (ver `soporte-faq.md`).
- Diagnóstico seguro: versión y modo, modelo de equipo, marca/tamaño de
  USB, paso exacto que falla, mensaje literal y, si aplica,
  `marock-wizard.log`. Nada más.

## 4. Qué no cubre el soporte, a ningún precio

- Recuperar contraseñas, PIN o datos cifrados sin contraseña válida, ni
  «saltarse» LUKS2/Argon2id. Reprovisionar con contraseñas nuevas sí se
  puede guiar; los datos anteriores no vuelven.
- Garantizar anonimato, desanonimización por adversario global/análisis
  de tráfico, errores del usuario (iniciar sesión con su identidad,
  fijar relays/país de salida, reutilizar identidades) o malware.
- Detectar directamente IMSI catchers celulares sin equipo de radio; la
  defensa es matar WWAN y detectar evil twins Wi-Fi con heurísticas.
- Firmware/hardware comprometido, implantes, coerción física, ni
  sistemas ajenos instalados en el mismo equipo.
- Que Tor conecte en una red que lo bloquea, velocidad de la red,
  portales cautivos hostiles o políticas del ISP/operadora. Anti-Chupón
  es contabilidad anti-drenaje: nunca se vende ni se soporta como
  evasión de cobro ni «datos gratis».
- Pérdida de datos por no tener copias separadas, por escribir `BORRAR`,
  por interrumpir el provisionamiento o por reflashear sin respaldo.
- Modificaciones del comprador, imágenes de terceros, o versiones
  distintas de la entregada/actualizada por el canal oficial.
- Asesoría legal, fiscal o de seguridad personal más allá del modelo de
  amenazas básico de la sesión inicial.

## 5. Garantía del medio físico (separada del software)

Hay dos garantías distintas y no deben mezclarse en la oferta:

- **Medio físico:** garantía comercial propuesta de **12 meses** desde
  la entrega contra defectos de fabricación del USB (no detectado por
  el equipo, errores de lectura/escritura, capacidad falsa o menor a la
  anunciada) y contra llegada muerta o con sello/hash incorrectos.
- **Software:** experimental y «tal cual» en la máxima medida permitida
  por la ley, sin garantía de anonimato, seguridad, comerciabilidad o
  aptitud para un fin particular (ver `privacidad-terminos.md` §2.3).
  Los derechos obligatorios de protección al consumidor que la ley no
  permita excluir siguen aplicando y prevalecen sobre este borrador.

Remedio de la garantía del medio, a elección razonable del vendedor y
sin perjuicio de la ley aplicable: **reposición por una USB nueva**
grabada y verificada igual, o reembolso del tier según §6 si la
reposición no es posible. No se repara ni se devuelve el mismo medio
provisionado, y la garantía no incluye recuperar datos que hubiera en él.

Exclusiones del medio: pérdida/robo, daño físico, agua, calor,
conectores doblados, desgaste por uso ajeno a Marock, reflasheo con
otras imágenes (la garantía del hardware puede seguir, pero el soporte
Marock de esa unidad termina hasta regrabar imagen oficial verificada) y
medios alterados por terceros.

Para reclamar: comprobante de compra, descripción del fallo y, si se
pide, foto/video del error. **Nunca** enviar contraseñas ni la USB
provisionada con datos sin instrucción expresa de devolución (§6.3);
primero se diagnostica sin el medio.

## 6. Devoluciones y reembolsos

### 6.1 Ventana propuesta

- **30 días naturales desde la entrega**, con sello intacto y sin
  provisionar: devolución y reembolso del precio del tier. El envío de
  retorno lo paga [comprador/vendedor: definir antes de cobrar y
  publicarlo]; los impuestos/aranceles no recuperables se rigen por la
  ley del destino y deben declararse antes de pagar.
- Llegada muerta, sello roto, hash que no coincide o medio equivocado:
  reposición nueva o reembolso completo, con envío de retorno a cargo
  del vendedor.
- Ya provisionada y sin defecto del medio: por higiene de datos esa USB
  no puede revenderse (§6.3), así que la devolución por simple cambio
  de opinión puede limitarse a lo que la ley obligue; si la ley da
  derecho de desistimiento, se honra y el medio se destruye, no se
  recicla a otro cliente. Esta consecuencia debe decirse antes de pagar,
  no descubrirse al devolver.

### 6.2 Reembolso de servicios no prestados

- Sesión de puesta en marcha no realizada por causa del vendedor:
  reprogramación o reembolso de su línea del desglose (USD 25).
- Soporte no prestado en absoluto por causa del vendedor: reembolso
  proporcional de la reserva de soporte (USD 25) según días transcurridos
  sin servicio disponible.
- Servicios ya prestados y tiempo de soporte ya consumido no se
  reembolsan por cambio de opinión, sin perjuicio de derechos
  obligatorios del consumidor.
- Plazo y método de reembolso: [definir: mismo método de pago, días
  hábiles, quién absorbe comisiones no devueltas por el procesador].

### 6.3 Destrucción de medios devueltos

Un medio devuelto o reutilizado **nunca** vuelve a inventario como
«verificado» por simple reformateo: la sanitización completa no está
probada de extremo a extremo (espacio sin asignar, wear-leveling) y
revenderlo pondría en riesgo al siguiente comprador. Política:
devolución = destrucción/reciclaje del medio y, si aplica, reposición
con uno nuevo; el coste sale de la reserva de garantía de §1.1.

Si se instruye devolver una USB provisionada, el comprador debe saber
que el vendedor no intentará acceder a sus particiones cifradas y que el
medio se destruirá al recibirlo; aun así, quien tenga datos muy
sensibles puede optar por destruirla localmente y aportar evidencia
acordada en vez de enviarla, según se pacte en el caso concreto.

### 6.4 Lo que no genera reembolso por sí solo

Contraseña olvidada, incompatibilidad declarada antes de pagar fuera de
la ventana de §6.1, Tor bloqueado por la red del comprador, lentitud de
Tor, o que una función experimental cambie en una versión futura. Nada
de esto limita derechos obligatorios del consumidor ni el remedio por
publicidad engañosa si la oferta afirmó más que estos términos.

## 7. Actualizaciones y fin de soporte

- Durante los 90 días, soporte ayuda a pasar a versiones nuevas
  publicadas por el canal oficial reflashando imagen verificada y
  reprovisionando si hace falta, avisando qué se pierde en el proceso.
- Las correcciones de seguridad del código libre no se retienen a quien
  no pagó ni se venden como exclusiva: el tier paga ayuda y tiempo, no
  parches. Retener un parche de seguridad para forzar pago contradice el
  producto y la GPL en espíritu y en letra si restringe derechos.
- Si upstream (Tails) publica una corrección de seguridad y Marock aún
  no la incorpora, la oferta y el soporte deben decirlo y puede
  suspenderse la venta hasta ponerse al día; vender una imagen sabiendo
  que está desactualizada en seguridad no es una opción.
- Terminados los 90 días: quedan la descarga gratuita, la documentación
  y el FAQ; la garantía del medio sigue hasta su mes 12. Extensiones de
  soporte, si se ofrecen, se cotizan por escrito con alcance y horario.

## 8. Licencia, transferencia y reventa

- El código propio de Marock es GPL-3.0-or-later; Tails, Debian, Tor y
  firmware conservan sus licencias. Cada USB lleva licencias y oferta de
  código fuente correspondiente válida ≥3 años
  (`LICENSES/SOURCE-OFFER.md` completada sin placeholders).
- El comprador puede copiar, modificar y redistribuir el software bajo
  la GPL. Nada en estos términos añade restricciones a esos derechos,
  ni DRM, ni activación que los limite.
- Lo que no se transfiere automáticamente al revender/regalar la USB es
  el soporte de los 90 días ni la sesión de puesta en marcha; la
  garantía del medio se transfiere con el comprobante de compra, salvo
  que la ley aplicable disponga otra cosa. Compartir la propia USB
  provisionada comparte las particiones cifradas: para otra persona se
  provisiona un medio nuevo con sus contraseñas.
- Marcas de terceros con uso nominativo únicamente («basado en Tails»);
  sin logos de Tails/Tor ni afiliación implícita (ver `brand.md`).

## 9. Datos del comprador y del soporte

- Se recogen solo los datos mínimos de pedido, envío, facturación y
  ticket de soporte, declarando procesador de pago y cualquier tercero
  antes de cobrar. Sin rastreadores ocultos en la tienda.
- Nunca se piden ni se almacenan contraseñas, PIN, códigos de presencia,
  cabeceras LUKS ni contenido de persistencia. Si un comprador los envía
  por error, se borran del ticket y se le avisa que los rote.
- Retención propuesta: [definir plazos de pedidos/facturas por obligación
  fiscal y de tickets de soporte, y cómo pedir borrado]. La política de
  privacidad de la tienda debe existir y enlazarse antes del checkout;
  este borrador no la sustituye.
- El producto en sí no tiene telemetría ni cuentas (ver
  `privacidad-terminos.md` §1); comprar soporte no cambia eso.

## 10. Responsabilidad, ley aplicable y cambios

- En la máxima medida permitida por la ley, la responsabilidad total por
  el tier se limita al precio pagado por él, sin excluir la que la ley
  no permita excluir (dolo, negligencia grave, derechos obligatorios
  del consumidor). Sin responsabilidad por daños indirectos, pérdida de
  datos o exposición de información derivada del uso experimental, en
  los términos de `privacidad-terminos.md` §2.4.
- Responsable legal, domicilio, jurisdicción, impuestos/facturación y
  destinos de envío permitidos (incluido control de exportación de
  criptografía): [completar antes de cobrar; sin esto no hay venta].
- Cambios a estos términos aplican a compras futuras; a una compra ya
  hecha se le aplica la versión aceptada al pagar, salvo mejora para el
  comprador o exigencia legal. La versión vigente y su fecha deben
  archivarse con cada pedido.

## 11. Lista de activación: sin esto, el tier no se vende

Este borrador queda **inactivo** hasta que todo lo siguiente tenga
evidencia archivada (ver también `business-model.md` §4.4 y
`licensing.md` §9):

- [ ] Puertas del auditor cerradas o, en su defecto, oferta limitada a
      beta experimental etiquetada que un abogado apruebe como tal;
      ningún claim «stable/auditado» mientras el NO-GO siga vigente.
- [ ] Responsable legal capaz de contratar, alta fiscal, facturación e
      impuestos por destino; asesoría legal revisó este texto.
- [ ] Desglose de §1.1 sustituido por cotizaciones y tarifas reales;
      precio total con envío e impuestos visible antes de pagar.
- [ ] Canal, horario e idioma de soporte reales y atendidos; tope de
      unidades según horas disponibles; objetivo de respuesta medible.
- [ ] Garantía del medio, devoluciones, destrucción de devueltos y
      reembolsos operativos, con logística de retorno probada.
- [ ] GPL: fuente correspondiente y oferta ≥3 años sin placeholders en
      cada unidad; licencias de firmware/paquetes revisadas por
      componente.
- [ ] Política de privacidad de la tienda/pagos publicada; mínimo de
      datos, sin rastreadores ocultos.
- [ ] Buzón de divulgación de vulnerabilidades y criterio de suspensión
      de venta si Marock queda detrás de una corrección de Tails.
- [ ] Página de venta que muestra el resumen inicial de este documento
      antes del pago y no afirma más que `privacidad-terminos.md` §3.

---

*Fin del borrador. Pendiente: revisión legal/fiscal, datos del
responsable, canal y horario reales de soporte, cotizaciones reales del
desglose, plazos de reembolso/retención, y versión en inglés.*
