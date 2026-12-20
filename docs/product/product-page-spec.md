# Marock Linux — Especificación de la página de producto

> **Estado: especificación, no página publicada.** Este documento define cómo
> debe construirse la página pública de Marock Linux cuando exista. Hoy no hay
> dominio, hosting ni canal oficial de descarga definidos en el repo, y esta
> spec no los inventa (ver §13). Marock es **0.3.0-experimental**, sin
> auditoría independiente y con veredicto interno **NO-GO** para claims de
> «stable» o venta como producto terminado; la página debe decirlo donde se
> decide descargar, no enterrado en el pie.
>
> **Precedencia de fuentes:** si esta spec, el copy o el diseño contradicen
> `grietas.md`, gana `grietas.md` y el copy está mal. Después mandan
> `brand.md` (claims prohibidos, marca, colores) y `landing-copy.md` (texto
> ES primario con calificadores). Esta spec manda sobre *cómo* se presenta;
> nunca autoriza un claim que esas fuentes prohíban.

Requisitos numerados `PP-nn` para poder verificarlos uno a uno en revisión.

---

## 1. Objetivos y no-objetivos

**Objetivos**

1. Que una persona entienda en una visita qué es Marock, qué añade sobre la
   base Tails, qué **no** promete y qué evidencia falta hoy.
2. Que pueda descargar la imagen experimental y verificarla (hash, tamaño,
   versión, fecha) sin crear cuenta, sin ejecutar JavaScript y sin ser
   rastreada.
3. Que la página sea usable con teclado, lector de pantalla, zoom alto,
   conexión lenta, Tor Browser en nivel de seguridad alto y sin CSS/JS.
4. Que cada afirmación de seguridad lleve su calificador y su evidencia al
   lado, conforme a la escalera de `brand.md` (diseñado → implementado y
   probado en QEMU → probado en hardware → auditado externamente).

**No-objetivos (v1)**

- No es tienda: sin checkout, precios con botón de compra, preventas,
  depósitos ni lista de espera con formulario mientras el NO-GO siga
  vigente. Si algún día hay venta, será otra spec (pago, impuestos,
  devoluciones, privacidad del canal de venta).
- No es blog, foro, documentación completa ni soporte: enlaza a los docs del
  repo; no los duplica (duplicar = desincronizar los límites honestos).
- No mide audiencia. Sin métricas de visitas no hay «optimización de
  conversión»: se decide por claridad y por preguntas reales de soporte.
- No promete anonimato, ni siquiera de la propia visita (ver §4.4).

## 2. Principios

- **PP-01 Honestidad junto al claim.** Ninguna feature se presenta sin su
  calificador real en el mismo bloque visual y en el mismo orden de lectura
  para lector de pantalla. Prohibido: titular fuerte arriba y matiz en un
  acordeón, tooltip, nota al pie lejana o página enlazada.
- **PP-02 Estado experimental inseparable del CTA.** Toda llamada a descargar
  va acompañada, antes del enlace en orden de lectura, de: versión exacta,
  «experimental», «sin auditoría independiente» y enlace a límites/grietas.
- **PP-03 Cero rastreo verificable.** «Sin trackers» no es un eslogan: es una
  lista de prohibiciones comprobable en la pestaña de red (§4) y una prueba
  automática en cada despliegue (§11).
- **PP-04 Funciona sin JavaScript.** Todo el contenido y todas las acciones
  (navegar, descargar, leer FAQ, cambiar de idioma) funcionan con JS
  desactivado. JS, si existe, solo mejora; nunca revela contenido oculto.
- **PP-05 Accesible por construcción, no por parche.** HTML semántico
  primero; ARIA solo donde el HTML nativo no llega. Sin overlays de
  accesibilidad de terceros (son trackers y no arreglan el DOM).
- **PP-06 Ligera y aburrida técnicamente.** HTML/CSS estáticos, assets
  propios, fuentes del sistema. La sofisticación va en el contenido
  verificado, no en animaciones.
- **PP-07 Español primario, inglés paritario.** ES es la versión de
  referencia; EN no se publica a medias (§8).

## 3. Arquitectura técnica

- **PP-10 Sitio estático.** HTML + CSS (+ JS opcional mínimo) generados o
  escritos a mano; sin servidor de aplicación, sin base de datos, sin CMS
  con cuentas de visitante. El artefacto desplegado debe poder inspeccionarse
  entero: cada archivo servido está en el repo o se genera desde él en CI.
- **PP-11 Mismo origen para todo.** CSS, JS, imágenes, iconos y fuentes (si
  las hubiera) se sirven desde el mismo origen que la página. Cero CDN, cero
  Google Fonts, cero embeds (vídeo, mapas, redes sociales, comentarios,
  chat, CAPTCHA). Un vídeo, si algún día hace falta, será enlace de texto o
  archivo propio con `<video controls>` sin autoplay y con transcripción.
- **PP-12 Fuentes del sistema.** Pila tipográfica del sistema operativo
  (`system-ui` y monoespaciada del sistema para hashes/comandos). No se
  descarga ninguna fuente: elimina una petición, un fingerprint y un fallo
  de carga. La marca ML es texto/SVG propio, no una fuente.
- **PP-13 Presupuesto de peso (primera carga, sin contar la descarga del
  sistema):** HTML ≤ 60 KB sin comprimir por idioma; CSS total ≤ 30 KB;
  JS total ≤ 10 KB y **0 KB obligatorios**; imágenes ≤ 60 KB en total;
  ≤ 8 peticiones en total, todas al mismo origen. Sin imagen hero raster:
  la marca ML se dibuja con texto o SVG inline. Si un presupuesto se supera,
  se recorta contenido decorativo antes que accesibilidad o calificadores.
- **PP-14 Sin dependencias de runtime.** Nada de frameworks JS, librerías de
  animación ni icon-fonts. Iconos: SVG inline con `aria-hidden="true"` cuando
  son decorativos (casi siempre: el texto manda).
- **PP-15 URLs estables y legibles.** `/es/` y `/en/` como raíces de idioma;
  anclas de sección estables (`#descargar`, `#limites`, `#comparacion`,
  `#faq`) que no cambian entre versiones: los enlaces desde soporte y docs
  deben seguir funcionando. Sin parámetros de campaña en enlaces propios.
- **PP-16 Imprimible.** Hoja `@media print`: fondo blanco, texto negro,
  enlaces de descarga con su URL escrita, sin elementos fijos. Quien imprime
  la ficha para verificar un hash en otra máquina obtiene lo necesario.

## 4. Sin trackers: definición operativa

### 4.1 Prohibido, sin excepciones en v1

- **PP-20** Analítica de cualquier tipo (propia o de terceros), píxeles,
  balizas (`sendBeacon`), mapas de calor, grabación de sesión, A/B testing,
  fingerprinting (canvas, audio, fuentes, WebGL, batería, etc.).
- **PP-21** Cookies: ni de terceros ni propias, ni «técnicas» para idioma o
  tema. El idioma vive en la URL (§8); el tema sigue al sistema (§6.4). La
  respuesta de la página no lleva cabecera `Set-Cookie`.
- **PP-22** Almacenamiento en el cliente: nada de `localStorage`,
  `sessionStorage`, IndexedDB ni Cache Storage escrito por la página. Un
  service worker queda fuera de v1 (persistencia sin necesidad).
- **PP-23** Peticiones a terceros de cualquier clase, incluidas las
  «inofensivas»: fuentes, iconos, avatares, badges de CI, contadores de
  visitas/descargas, widgets de GitHub, `preconnect`/`dns-prefetch` a
  dominios ajenos. Los badges de estado, si se muestran, son texto con fecha
  («CI #NN verde el AAAA-MM-DD»), no imagen remota.
- **PP-24** Formularios que recojan datos (newsletter, lista de espera,
  contacto web). El contacto, si se publica, es un enlace a un canal ya
  existente con su aviso de qué no enviar nunca (contraseñas, logs con
  secretos, contenido de persistencia), según `soporte-faq.md`.

### 4.2 Enlaces salientes

- **PP-25** Inventario cerrado de destinos externos (repo, docs, Tails/Tor
  para la comparación, canal de soporte si existe). Cada enlace externo se
  revisa en el checklist de publicación; ninguno carga recursos, solo navega
  cuando la persona hace clic.
- **PP-26** `rel="noopener noreferrer"` en enlaces externos y cabecera
  `Referrer-Policy: no-referrer` (§5): visitar Marock no se filtra al
  destino. Nada de parámetros `utm_*` en enlaces salientes ni entrantes
  propios; si llega tráfico con parámetros ajenos, la página los ignora (no
  los lee, no los reenvía, no los guarda).

### 4.3 Qué sí ocurre (y hay que decirlo)

- **PP-27** Sin trackers no significa sin registros: el hosting verá la IP y
  la petición en sus logs de servidor, como cualquier web. La página enlaza
  una nota de privacidad breve y veraz que diga: qué se sirve, que no hay
  cookies ni analítica ni cuentas, qué logs genera el hosting elegido y su
  retención, y que quien necesite ocultar la visita use Tor Browser. Esa
  nota no se publica hasta que el hosting esté elegido y sus logs sean un
  hecho comprobado, no una suposición (§13).
- **PP-28** Criterios de hosting derivados de lo anterior: estático, HTTPS,
  posibilidad de fijar cabeceras (§5), retención de logs corta y declarada,
  sin inyección de scripts ni «optimización» del proveedor, y salida fácil
  (el sitio es archivos: migrar = copiar). Si el hosting no permite
  cabeceras, se documenta qué protección falta en vez de fingirla.
- **PP-29** Un espejo `.onion` es deseable a futuro pero **no** se anuncia
  hasta que exista y se mantenga con el mismo contenido y hashes; anunciar
  un onion caído o desactualizado es peor que no tenerlo.

### 4.4 Descargas sin rastreo

- **PP-30** Descargar no exige cuenta, correo ni aceptar marketing. No se
  cuentan descargas por persona; si el hosting da un total agregado, no se
  publica como prueba social («N descargas») sin metodología y fecha.
- **PP-31** El bloque de descarga muestra, en texto seleccionable (no en
  imagen): nombre exacto de archivo, versión, fecha, tamaño, SHA-256
  completo y enlace al `SHA256SUMS`. Y el aviso honesto vigente: los hashes
  detectan corrupción; **las releases aún no están firmadas** (sin clave
  offline de release, G-03), así que un hash servido junto a la imagen no
  prueba origen oficial. Instrucción de verificación en 3 pasos con comando
  copiable, enlazando el manual para el detalle.

## 5. Seguridad de la propia página

- **PP-35** Cabeceras (ajustar solo con motivo documentado):
  `Content-Security-Policy: default-src 'none'; style-src 'self';
  img-src 'self' data:; script-src 'self'; base-uri 'none';
  form-action 'none'; frame-ancestors 'none'` — si no hay JS, se retira
  `script-src` y queda denegado por defecto. Sin `report-uri` a terceros;
  si se recogen informes CSP, será a un endpoint propio con la misma
  política de logs de §4.3, o no se recogen.
- **PP-36** `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`,
  `Permissions-Policy` denegando cámara/micrófono/geolocalización/etc.,
  `Cross-Origin-Opener-Policy: same-origin`. HSTS cuando el dominio sea
  definitivo y HTTPS esté probado (no antes: HSTS sobre un dominio
  provisional es una trampa).
- **PP-37** Sin contenido mixto, sin `target="_blank"` por defecto (si se
  usa, aviso en el texto del enlace: «se abre en otra pestaña»).
- **PP-38** La página no pide nunca contraseñas ni códigos. Si algún día
  aparece un formulario pidiendo la clave de arranque en nombre de Marock,
  la FAQ debe poder citar esta spec: es fraude, no soporte.

## 6. Accesibilidad — WCAG 2.2 AA como objetivo verificable

Objetivo: cumplir **WCAG 2.2 nivel AA**. No se afirmará «certificado» ni
«100 % accesible»: se publica, como mucho, una declaración de accesibilidad
con fecha, alcance, método de prueba y limitaciones conocidas, y un canal
para reportar barreras. Un escaneo automático en verde no es conformidad.

### 6.1 Estructura y navegación

- **PP-40** Landmarks nativos: `header`, `nav` con `aria-label`, un solo
  `main`, `footer`. Enlace «Saltar al contenido» como primer elemento
  enfocable, visible al recibir foco.
- **PP-41** Un solo `h1`; jerarquía de encabezados sin saltos y que por sí
  sola resuma la página (quien navega por encabezados debe oír también
  «límites» y «experimental», no solo features).
- **PP-42** Orden de lectura = orden visual = orden de tabulación. Sin
  `tabindex` positivo. Foco siempre visible: contorno ≥ 3 px con contraste
  ≥ 3:1 contra el fondo adyacente (ámbar `#F5C211` sobre negro: 12,6:1) y
  nunca recortado por `overflow` ni tapado por cabeceras fijas; si hay
  cabecera fija, `scroll-margin-top` en las secciones ancla.
- **PP-43** Objetivos táctiles ≥ 24×24 px CSS (mínimo AA) y ≥ 44×44 px en
  navegación y CTA. Enlaces dentro de párrafo exentos solo si el texto que
  los rodea los distingue sin depender del color (§6.3).
- **PP-44** Nada depende de hover, de arrastrar, de gestos ni de puntero
  preciso. Sin menús que solo se abran con hover; la navegación principal
  son enlaces visibles o un `details` nativo operable con teclado.

### 6.2 Contenido y texto

- **PP-45** Idioma declarado (`lang="es"` / `lang="en"`) y cambios de idioma
  marcados (`lang="en"` en titulares EN dentro de la página ES).
- **PP-46** Enlaces con propósito claro fuera de contexto: nada de «aquí» o
  «más info». El enlace de descarga nombra archivo, tipo y tamaño
  («Descargar marock-linux-…-amd64.img, imagen instaladora, N GiB»).
- **PP-47** Texto alternativo: la marca ML decorativa junto al nombre lleva
  `alt=""`; cualquier imagen informativa (captura de la GUI, diagrama de
  arranque) lleva alt que transmita el dato, no «captura de pantalla», y la
  información no existe solo dentro de la imagen. Sin texto en imágenes
  salvo la marca ML.
- **PP-48** Tablas (comparación con Tails, estado verificable) con `th` de
  fila y columna, `caption` que diga qué se compara y cuándo, y lectura
  lineal sensata en móvil: si la tabla no cabe a 320 px, se convierte en
  lista de definiciones por fila, no en scroll horizontal con la primera
  columna perdida. Los ✅/❌ de la comparación nunca van solos: texto
  («sí», «no», «experimental») junto al símbolo, porque el símbolo no se
  anuncia igual en todos los lectores ni significa lo mismo en todas las
  culturas.
- **PP-49** FAQ con `details`/`summary` nativos: funciona sin JS, con
  teclado y con lector de pantalla sin ARIA añadido. Nada de acordeones
  JS que oculten respuestas a buscadores o a quien no ejecuta JS.
- **PP-50** Lenguaje claro: frases cortas, siglas expandidas la primera vez
  (LUKS2, TTY, MOK), y los calificadores en el mismo registro que el claim,
  no en letra pequeña legal. La letra pequeña no existe: el aviso
  experimental usa el mismo tamaño base que el cuerpo.

### 6.3 Color y contraste

Paleta de `brand.md`, con contraste calculado (WCAG) sobre negro `#000000`:

| Color | Sobre negro | Uso permitido en la página |
|---|---:|---|
| Blanco `#FFFFFF` | 21,0:1 | Texto principal |
| Gris `#9A9996` | 7,4:1 | Texto secundario (supera AA y AAA de texto normal) |
| Ámbar `#F5C211` | 12,6:1 | Avisos/experimental, foco; texto negro sobre ámbar también vale |
| Verde `#2EC27E` | 9,1:1 | Estado verificado, siempre con texto que lo diga |
| Rojo `#E01B24` | 4,4:1 | **No** para texto normal sobre negro (AA pide 4,5:1): solo bordes, iconos grandes o texto grande ≥ 24 px; el peligro se escribe en blanco con marco rojo y la palabra «Peligro» |

- **PP-51** Texto normal ≥ 4,5:1, texto grande ≥ 3:1, componentes de UI y
  foco ≥ 3:1, medidos sobre el fondo real de cada elemento (también sobre
  estados hover/focus y sobre ámbar/verde si llevan texto encima: texto
  negro, nunca blanco sobre ámbar o verde).
- **PP-52** El color nunca es el único canal: experimental, verificado y
  peligro llevan siempre palabra o icono con texto. Quien no distingue
  rojo/verde lee lo mismo.
- **PP-53** Tema oscuro por defecto (marca), respetando
  `prefers-color-scheme` si se ofrece variante clara — con su propia tabla
  de contraste: ámbar, verde y gris de marca **no** valen como texto sobre
  blanco (1,7:1, 2,3:1 y 2,9:1) y exigen variantes oscurecidas probadas.
  Sin selector de tema guardado (PP-21/22): manda el sistema.
- **PP-54** Modo de colores forzados (`forced-colors: active`, Windows High
  Contrast): bordes y foco con colores del sistema (`CanvasText`,
  `Highlight`), sin depender de fondos de marca para delimitar tarjetas o
  el bloque de descarga.

### 6.4 Movimiento, zoom y pantallas

- **PP-55** Sin animación necesaria para entender nada; sin autoplay, sin
  parallax, sin carruseles, sin contadores animados. Cualquier transición
  decorativa se anula con `prefers-reduced-motion: reduce` y dura ≤ 200 ms.
  Nada parpadea; nada se mueve solo.
- **PP-56** Reflow a 320 px CSS de ancho y zoom del 400 % sin scroll
  horizontal ni pérdida de contenido; texto redimensionable al 200 % sin
  solapes. Unidades relativas (`rem`), sin alturas fijas que recorten
  texto, y tolerancia a los ajustes de espaciado de texto de WCAG
  (interlineado 1,5, espaciado de párrafo 2×, entre letras 0,12em).
- **PP-57** Tamaño base ≥ 16 px, interlineado ≥ 1,5 en cuerpo, medida de
  línea ≤ ~75 caracteres. Hashes y comandos en monoespaciada con
  `overflow-wrap` que permita copiarlos enteros sin que rompan el layout;
  el hash completo nunca se trunca con «…».

## 7. Estructura de contenido (orden obligatorio)

Una sola página por idioma, en este orden. El orden es parte de la spec:
los límites van antes que la comparación y la descarga se repite solo con
su aviso (PP-02).

1. **Cabecera:** marca ML + «Marock Linux», navegación a secciones, selector
   de idioma como enlaces (ES | EN) a la URL equivalente, no a la raíz.
2. **Hero:** titular y subtítulo de `landing-copy.md`, tagline de marca,
   CTA primario a `#descargar` y secundario al modelo de amenazas. Nota
   experimental obligatoria bajo el CTA, mismo tamaño que el cuerpo.
3. **Qué es y qué no es:** base Tails nominativa con versión, qué añade
   Marock, y la frase de no-anonimato-extra. Sin logos de Tails/Tor.
4. **Features con calificador** (PP-01): cada una con mecanismo + límite +
   peldaño de evidencia («probado en QEMU», «pendiente en hardware»).
   Iconos decorativos; el encabezado de cada feature ya dice el qué.
5. **Estado verificable hoy** (`#limites`): la tabla de evidencia/falta de
   `landing-copy.md`, fechada. Si una fila cambia, cambia primero
   `grietas.md`, luego esta tabla (§10).
6. **Descargar** (`#descargar`): bloque PP-31 completo, requisitos
   (x86_64/UEFI, USB ≥ 16 GiB, hardware de referencia Lenovo IdeaPad
   L340-15API y «otros equipos sin probar»), qué imagen es cuál (instaladora
   `.img` en modo DD frente a ISO) y enlace al manual. **Si no hay artefacto
   oficial enlazable, esta sección dice eso y enlaza al repo: nunca un botón
   de descarga muerto, de relleno o a un espejo no oficial.**
7. **Comparación justa con Tails stock:** mismas dimensiones en ambas
   columnas, incluidas las filas donde Marock pierde (madurez, auditoría,
   firma, presets), según `brand.md`. Recomendación explícita de Tails
   stock para quien necesite hoy la opción probada.
8. **Precio/estado comercial:** mientras dure el NO-GO, una sola afirmación:
   descarga gratuita, sin venta oficial activa, no pagar a terceros que
   vendan «Marock». Los tiers orientativos de `landing-copy.md`, si se
   muestran, van etiquetados «orientativo, sin checkout» y sin botones.
9. **FAQ** (`#faq`): las de `landing-copy.md`, en `details` nativos (PP-49).
10. **Pie:** disclaimers completos (experimental, sin afiliación con Tails ni
    The Tor Project y marcas, anonimato no garantizado, pérdida de
    contraseñas, legalidad local), licencias GPL y oferta de fuente,
    nota de privacidad de la propia página (PP-27), declaración de
    accesibilidad y fecha de última actualización del contenido.

## 8. Idiomas

- **PP-60** ES en `/es/`, EN en `/en/`, con `hreflang` recíproco y `x-default`
  a ES. Sin redirección automática por IP ni por `Accept-Language`: la raíz
  `/` es una página mínima de elección de idioma (enlaces grandes, sin JS)
  o sirve ES con selector visible. Detectar idioma en servidor exige leer y
  a veces registrar cabeceras: no compensa.
- **PP-61** Paridad de contenido: EN no se publica hasta traducir también
  calificadores, límites, tabla de estado y disclaimers. Una EN solo con el
  hero y las features es marketing sin la parte honesta: prohibida.
- **PP-62** Fechas, tamaños y números en formato del idioma; versión y hash
  idénticos carácter a carácter en ambos. Los nombres de modo no se traducen
  (`Marock Linux (Normal Mode)`, `(Secure Mode)`, `Marock First-Boot Setup`,
  según `brand.md`).

## 9. Descubrimiento sin rastreo

- **PP-65** Metadatos veraces: `title` y descripción con «experimental» si
  mencionan seguridad; sin claims prohibidos en metadatos, Open Graph ni
  datos estructurados (la prohibición de `brand.md` incluye SEO). Sin
  `AggregateRating`, sin ofertas con precio mientras no haya venta, sin
  testimonios inventados ni contadores de escasez.
- **PP-66** Imagen social propia y estática (ML sobre negro) servida del
  mismo origen, con el texto alternativo en `og:image:alt`. `sitemap.xml` y
  `robots.txt` simples; canonical solo cuando el dominio sea definitivo.
- **PP-67** Sin píxeles de redes sociales: compartir es copiar la URL. Si se
  ofrecen enlaces de compartir, son enlaces de texto a la URL de compartir
  de cada red, sin scripts ni iframes, y el inventario PP-25 los recoge.

## 10. Gobierno del contenido

- **PP-70 Registro de claims:** cada afirmación de la página tiene fila en un
  registro (en el repo, junto al sitio) con: texto exacto, peldaño de
  evidencia, fuente (`grietas.md` G-nn, test, foto de hardware, informe),
  fecha de verificación y responsable. Claim sin fila no se publica.
- **PP-71** Disparadores de revisión obligatoria: nueva imagen, cambio en
  `grietas.md`, cierre de una puerta del auditor, cambio de versión de la
  base Tails, o 90 días sin revisar. La fecha de «última actualización» del
  pie refleja la última revisión de contenido, no del CSS.
- **PP-72** Prohibidos en cualquier superficie de la página, incluidos
  alt, metadatos y nombres de archivo: los de la tabla de `brand.md`
  («stable», «10/10», valor monetario probado, «más anónimo que Tails»,
  «arranque totalmente cifrado», «descargas firmadas/verificadas» hoy,
  «bloquea stingrays», «cámara/micrófono apagados por defecto» hoy, etc.).
- **PP-73** Ningún número sin método: tamaños y hashes salen del artefacto
  real; tiempos o conteos nombran subsistema, carga y método o no se
  publican. Sin mezclar cifras de arranque en frío con restauración de
  snapshot, ni de un subsistema con otro.

## 11. Verificación antes de publicar (y en cada despliegue)

Automático en CI sobre el artefacto construido, no sobre el código fuente:

- [ ] Cero peticiones a orígenes externos y cero `Set-Cookie` al cargar cada
      idioma, con JS activado y desactivado (prueba de red, no inspección
      visual). Falla el despliegue si aparece una.
- [ ] HTML válido, un solo `h1`, `lang` correcto, enlaces internos y anclas
      existentes, enlaces externos dentro del inventario PP-25.
- [ ] Auditoría de accesibilidad automática (p. ej. axe-core) sin errores
      críticos/serios, y presupuestos PP-13 cumplidos.
- [ ] Cabeceras PP-35/36 presentes en la respuesta real del hosting.
- [ ] Hash y tamaño del bloque de descarga coinciden con el artefacto y su
      `SHA256SUMS` (comparación mecánica, no a ojo).

Manual, antes de la primera publicación y cuando cambie estructura o copy:

- [ ] Recorrido completo solo con teclado: orden lógico, foco siempre
      visible, saltar al contenido funciona, `details` y selector de idioma
      operables, sin trampas de foco.
- [ ] Lector de pantalla (al menos uno de escritorio y uno móvil): landmarks,
      encabezados, tabla de comparación, FAQ y bloque de descarga se
      entienden sin ver la pantalla; el aviso experimental se oye antes que
      el enlace de descarga.
- [ ] Zoom 400 % / 320 px, espaciado de texto WCAG, colores forzados,
      `prefers-reduced-motion`, tema claro si existe, y sin CSS el contenido
      sigue en orden y completo.
- [ ] Tor Browser con seguridad alta (sin JS): descargar y verificar es
      posible de principio a fin.
- [ ] Revisión de claims contra `grietas.md` y el registro PP-70 por alguien
      distinto de quien escribió el copy.

## 12. Definición de hecho

La página está lista para publicarse cuando: cumple PP-01…PP-73 o documenta
cada desviación con motivo y fecha; pasa §11 entero; la nota de privacidad
(PP-27) describe el hosting real ya elegido; el bloque de descarga enlaza un
artefacto oficial o declara que aún no lo hay; y ES y EN están en paridad o
EN no existe todavía. Publicar «para ir enseñando algo» con trackers del
hosting por defecto, EN a medias o descarga de relleno incumple esta spec
aunque el diseño se vea terminado.

## 13. Decisiones abiertas (no inventar)

| Decisión | Qué bloquea | Criterio para cerrarla |
|---|---|---|
| Dominio definitivo | Canonical, HSTS, metadatos absolutos | Nombre registrado a nombre del proyecto; hasta entonces, nada de URLs absolutas inventadas en copy o docs |
| Hosting estático | Nota de privacidad (PP-27), cabeceras (PP-35/36) | Cumple PP-28 y se comprueban logs y cabeceras reales |
| Canal oficial de descarga | Bloque `#descargar` con artefacto | Artefacto + `SHA256SUMS` publicados en canal controlado por el proyecto; firma cuando exista la clave offline (G-03) |
| Canal de contacto/soporte público | Enlaces de soporte y de barreras de accesibilidad | Canal existente y atendido, con aviso anti-fraude (PP-38); sin formulario web |
| Espejo `.onion` | Mención en la página | Existe, se actualiza con cada release y sirve los mismos hashes (PP-29) |
| Venta / tiers | Sección comercial más allá del aviso actual | NO-GO levantado con evidencia y spec comercial separada; hoy: sin checkout |

## 14. Referencias internas

- `landing-copy.md` — texto ES/EN con calificadores (fuente del copy).
- `brand.md` — marca, colores, claims prohibidos, escalera de evidencia.
- `grietas.md` — registro de huecos abiertos; gana en caso de conflicto.
- `privacidad-terminos.md` — sin telemetría ni rastreadores en el producto;
  la página aplica el mismo principio a la web.
- `soporte-faq.md`, `manual-usuario.md` / `user-manual.md` — destino de los
  enlaces de ayuda y verificación; la página no los duplica.
- `business-model.md`, `auditoria-producto.md` — por qué no hay venta ni
  claims de producto terminado mientras el NO-GO siga vigente.
