# Marock Linux — Dirección de arte de la página de producto

> **Arte 8/10 · Página premium, claims medidos**
>
> Estado que la página debe mostrar sin rebajarlo visualmente:
> **0.3.0-experimental**, sin auditoría independiente completada y con
> NO-GO interno para presentarlo como producto terminado. La dirección
> de arte no puede “resolver” ese estado con estética: debe hacerlo
> legible, elegante y comprobable.
>
> Fuentes que mandan sobre esta dirección: `brand.md` (identidad y
> claims prohibidos), `landing-copy.md` (copy y calificadores),
> `grietas.md` / `auditoria-producto.md` (límites vigentes) y
> `store-copy-es.md` (oferta, si algún día se publica como beta).
> Si un recurso visual sugiere más de lo que esas fuentes prueban,
> el recurso está mal, aunque se vea bien.

---

## 1. Idea central

**Negro, blanco y evidencia.**

Marock se presenta como un instrumento de precisión, no como una
película de hackers ni como un producto de miedo. La página premium
nace de cuatro decisiones visibles:

1. **Negro puro y marca ML enorme**, sin degradados decorativos.
2. **Tipografía editorial grande** y mucho aire; cada pantalla dice
   una sola cosa.
3. **Capturas y diagramas reales**, con versión y contexto; nada de
   interfaces inventadas para la foto.
4. **Los límites en blanco, a plena luz.** La sección de evidencia y
   límites cambia a fondo blanco y tipografía negra. No es letra
   pequeña: es el momento de transparencia de la página y debe verse
   tan cuidado como el hero.

Frase de marca, sin añadirle superlativos:

> **La privacidad es arquitectura. La seguridad es verificación.**
> *Privacy is architecture. Security is verification.*

Titular de producto ya aprobado en el copy:

> **Tu USB. Tu clave. Tu sistema.**

El lujo aquí es contención: pocos colores, pocas palabras, ninguna
promesa inflada y cada afirmación importante acompañada de su
mecanismo, su límite y su evidencia.

## 2. Regla de claims para arte, foto y movimiento

La imagen también afirma. Antes de aprobar cualquier pieza, aplicar
esta prueba:

- ¿Qué creería una persona razonable al verla durante tres segundos?
- ¿Eso es exactamente lo que hoy está probado, en ese modo y en ese
  hardware?
- ¿El calificador se lee en el mismo bloque, sin abrir un acordeón,
  sin hover y sin bajar a una nota al pie?

Si alguna respuesta falla, se rediseña la pieza.

### 2.1 Prohibido en lo visual, aunque no se escriba

- Escudos, bóvedas, murallas, candados gigantes o cualquier metáfora
  de protección absoluta.
- Capuchas, máscaras, callejones, código cayendo en verde, globos
  con arcos luminosos y demás iconografía genérica de “hacker”.
- Logos de Tails o Tor, imaginería de cebolla o morado de marca Tor
  usados como aval. La base se nombra de forma nominativa y factual.
- Sellos, medallas, estrellas, puntuaciones, barras de “nivel de
  seguridad” o comparativas que solo muestren ventajas.
- Testimonios, logos de clientes, cifras de usuarios o prensa que no
  existan y no puedan enlazarse.
- Cuenta atrás, escasez artificial, precio tachado inventado o
  cualquier patrón oscuro de compra.
- Capturas retocadas para ocultar avisos, errores, estado
  experimental o pasos que el usuario real sí verá.
- Imágenes generadas que parezcan foto de producto, hardware real o
  una pantalla real de Marock. Los diagramas se dibujan con código
  (SVG) y se etiquetan como diagramas.

La lista literal de claims prohibidos y sus sustitutos honestos vive
en `brand.md`; esta dirección no la repite ni la suaviza. Todo texto
nuevo de la página pasa por esa tabla antes de diseño final.

### 2.2 Cómo se ve un claim correcto

Cada bloque de función sigue el mismo patrón visual de tres líneas:

```text
FUNCIÓN                    [rung de evidencia]
Mecanismo, en una frase comprobable.
Límite, en el mismo tamaño de lectura que el beneficio.
```

Ejemplo de jerarquía, no copy nuevo aprobado:

```text
ARRANQUE CIFRADO           CÓDIGO + QEMU
BOOT y SYSTEM en LUKS2; una sola clave creada en el wizard TTY.
El stub ESP va en claro; Secure Boot no se reclama hoy.
```

El límite nunca va en gris diminuto, nunca tras “ver más” y nunca
solo en la FAQ. Si no cabe con dignidad en la tarjeta, la tarjeta
crece o la función sale de la página.

### 2.3 Rungs de evidencia como sistema gráfico

Usar las cuatro escalas de `brand.md` como etiquetas sobrias, no
como medallas:

| Etiqueta visible | Significado | Tratamiento |
|---|---|---|
| `DISEÑADO` | Está en el modelo/docs | Contorno neutro |
| `CÓDIGO + TESTS/QEMU` | Implementado y probado localmente | Contorno neutro, punto ámbar |
| `PROBADO EN HARDWARE` | Ejecutado en el equipo clase objetivo, con hoja de prueba | Punto verde solo en esa fila |
| `AUDITORÍA EXTERNA` | Informe independiente publicado | Solo cuando exista el informe |

- Verde significa “este estado concreto está verificado”, nunca
  “producto seguro” en general.
- Ámbar acompaña siempre a “experimental” y a evidencia incompleta.
- Rojo se reserva para peligro real (killswitch, duress, red falsa);
  jamás como acento decorativo ni para vender urgencia.
- Ninguna etiqueta sube de rung por diseño. Primero cambia la
  evidencia y `grietas.md`; después cambia la página.

## 3. Identidad visual

### 3.1 Color

Tokens exactos de `brand.md`; no inventar una paleta paralela:

```css
:root {
  --marock-black: #000000;
  --marock-white: #ffffff;
  --signal-red: #e01b24;    /* solo peligro */
  --signal-amber: #f5c211;  /* experimental / aviso */
  --signal-green: #2ec27e;  /* estado verificado concreto */
  --neutral-gray: #9a9996;  /* texto secundario sobre negro */
  --ink-on-white: #111111;  /* texto en la sección de evidencia */
  --paper: #f7f7f5;         /* fondo claro, sin tinte de marca */
  --line-on-black: #2a2a2a;
  --line-on-white: #d8d8d2;
}
```

- Base de la página: negro. Sección de evidencia/límites y, si hace
  falta, comparación: papel claro.
- Sin degradados de marca, sin neón, sin morado y sin dorados.
  Premium = contraste, escala y espacio, no brillo.
- Los colores de señal son semánticos. Un botón de compra no es
  verde; un aviso experimental no se disfraza de detalle dorado.
- Comprobar contraste WCAG AA en cada combinación real, incluidos
  gris sobre negro y ámbar sobre negro en texto pequeño. Si el gris
  no alcanza para cuerpo de texto, sube a blanco y el gris queda
  para metadatos grandes o decorativos no esenciales.

### 3.2 Marca ML

- **ML** blanco, audaz, sobre negro puro, generado de forma
  reproducible por `apps/tools/make-wallpaper.py`.
- En el hero puede ocupar el ancho como pieza tipográfica, recortada
  por el borde inferior de la primera pantalla; nunca como marca de
  agua tenue tras texto.
- Área de respeto: al menos la altura del trazo de la “M” por lado.
  Tamaño mínimo 24 px de ancho; por debajo, solo wordmark en texto.
- No recolorear, contornear, degradar, rotar ni poner sobre foto.
  Fondo negro o transparente; letras blancas.
- Nunca combinarla con logos ajenos ni con símbolos de otras
  comunidades, órdenes o proyectos.

### 3.3 Tipografía

- Una sola familia sans humanista/grotesca para titulares y cuerpo,
  y una mono solo para versión, hashes, rutas y etiquetas técnicas.
- Fuentes autoalojadas con licencia verificada o pila del sistema;
  **ninguna petición a terceros** para cargar fuentes. Una página de
  privacidad no filtra la visita a un CDN tipográfico.
- Pila segura de partida:
  `system-ui, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`
  y `ui-monospace, "SF Mono", Menlo, Consolas, monospace`.
- Escala fluida con `clamp()`, sin saltos por breakpoint:

| Rol | Tamaño orientativo | Peso / tracking |
|---|---|---|
| Hero | `clamp(3rem, 9vw, 7.5rem)` | 700, `-0.03em`, interlínea 0.95 |
| Titular de sección | `clamp(2.25rem, 5vw, 4.5rem)` | 700, `-0.02em`, interlínea 1.02 |
| Subtitular | `clamp(1.125rem, 2vw, 1.5rem)` | 400–500, interlínea 1.45 |
| Cuerpo | `1.0625–1.125rem` | 400, interlínea 1.65, máx. 68 caracteres |
| Calificador/límite | Igual que el cuerpo del bloque | 400–500, nunca “letra pequeña” |
| Etiqueta técnica | `0.75–0.8125rem` mono | 500, `0.08em`, mayúsculas |

- Español primero en la página de producto; titulares EN solo como
  variante de idioma completa, no mezclados por efecto.
- Alineación a la izquierda. Centrado solo en el hero si la
  composición ML lo pide y en micro-etiquetas.
- Nada de texto sobre foto. Nada de titulares en contorno hueco que
  sacrifiquen legibilidad por estilo.

### 3.4 Retícula y espacio

- Contenedor máximo 1240 px; márgenes laterales
  `clamp(20px, 5vw, 72px)`.
- Retícula de 12 columnas en escritorio, 6 en tableta y 4 en móvil;
  canalón 24 px (16 px en móvil).
- Ritmo vertical en múltiplos de 8 px; separación entre secciones
  `clamp(96px, 14vw, 192px)`. El aire es el material premium.
- Bordes de 1 px (`--line-on-black` / `--line-on-white`) en lugar de
  sombras. Radios pequeños y constantes: 4 px en controles, 8 px en
  tarjetas y capturas. Sin cristal esmerilado ni sombras de neón.
- Una idea por pantalla en escritorio; en móvil, el orden de lectura
  es el orden del DOM y ningún calificador queda tras la imagen que
  matiza si eso lo separa de su claim.

## 4. Arquitectura de la página

Orden pensado para vender claridad antes que deseo: qué es, qué
hace, qué no promete, cuánto cuesta y cómo verificarlo.

### 4.1 Barra superior

- Fija, negra, 64 px, borde inferior de 1 px al hacer scroll.
- Izquierda: ML pequeño + “Marock Linux”. Centro o derecha: enlaces
  a Modos, Herramientas, Evidencia y límites, Precio, FAQ.
- Derecha: selector ES/EN si existe versión completa y CTA
  “Descargar experimental”.
- Píldora ámbar permanente junto a la marca o bajo la barra:
  `0.3.0-experimental`. No desaparece al bajar.
- Sin cuenta atrás, sin banner de cookies si no hay rastreadores
  (no debe haberlos) y sin pop-ups de captación.

### 4.2 Hero

Composición en dos tiempos dentro de la primera pantalla:

1. Arriba, bloque editorial: etiqueta mono
   `SISTEMA LIVE · BASE TAILS 7.19.1 · EXPERIMENTAL`, titular
   “Tu USB. Tu clave. Tu sistema.” y subtítulo del copy aprobado.
2. Abajo, la ML gigante en blanco sobre negro, o una captura real
   del escritorio Marock enmarcada con borde de 1 px si la captura
   corresponde a la imagen descargable vigente.

- CTA primario blanco sobre negro: **Descargar experimental**.
- CTA secundario con contorno: **Leer evidencia y límites**.
- Bajo los CTA, en cuerpo legible y con punto ámbar: versión
  experimental, sin auditoría independiente todavía y aviso de no
  usarlo como única protección si la seguridad depende de ello.
- Metadatos mono en una fila: versión exacta, arquitectura
  `x86_64 UEFI`, enlace a hash y a código fuente. Sin cifras de
  rendimiento sin método, carga y subsistema junto a la cifra.
- Nada de USB flotando con reflejos imposibles ni manos tecleando en
  penumbra. Si hay foto, es el medio real sobre fondo negro mate.

### 4.3 Qué es / qué no es

Dos columnas editoriales con filete superior:

- **Lo que añade:** arranque cifrado y control local de red y
  sensores sobre la base heredada.
- **Lo que no promete:** más anonimato que la base, garantías
  absolutas ni madurez que hoy no tiene.

Esta sección va antes que las funciones. Colocar el “qué no es”
después del precio sería esconderlo.

### 4.4 Dos modos, un diagrama

Pieza central dibujada en SVG con código, no una ilustración
atmosférica:

- **Normal Mode:** arranque cercano a la base, particiones cifradas
  selladas, sin desbloquear ni montar.
- **Secure Mode:** wizard/clave en TTY antes del sistema, BOOT y
  SYSTEM en LUKS2, persistencia separada y apagada por defecto.
- El diagrama muestra también el stub ESP en claro con su etiqueta.
  Ocultarlo para que el dibujo parezca “todo cifrado” está prohibido.
- Interacción opcional: conmutador Normal/Secure que cambia el
  diagrama y el texto a la vez, operable por teclado y sin depender
  del color para entenderse. Sin animación automática en bucle.
- Cada modo lleva su rung de evidencia y su límite en el mismo panel.

### 4.5 Herramientas

Retícula de tarjetas sobrias, sin emojis como iconos:

- Icono lineal propio derivado de la geometría ML: trazo 1.5 px,
  esquinas rectas o radio 2 px, blanco sobre negro. Nada de iconos
  genéricos de candado/escudo repetidos en cada tarjeta.
- Título en español de la función, mecanismo en una frase, límite
  en la misma tarjeta y etiqueta de evidencia.
- Captura real solo donde aporta prueba (centro de control,
  cortafuegos/Anti-Chupón, mapa de relays, Identidades). Captura
  con pie mono: versión, modo y fecha de la imagen capturada.
- Si una herramienta no está probada en hardware, su tarjeta lo dice
  con la etiqueta correspondiente; no se compensa con una imagen
  más espectacular.
- Identidades se explica con su límite literal: vault, home y perfil
  separados, compartiendo sesión, kernel y Tor; no usuarios del
  sistema operativo separados. El diagrama no dibuja “compartimentos”
  que sugieran aislamiento mayor del real.

### 4.6 Evidencia y límites — sección en blanco

El giro visual de la página: fondo papel, texto tinta, filetes
grises. Titular directo, por ejemplo “Estado verificable hoy”.

- Tabla afirmación / evidencia hoy / lo que falta, tomada del copy
  y de `grietas.md`, con filas donde Marock pierde hoy: auditoría
  externa, cadena de firma, evidencia física completa y madurez.
- En móvil la tabla se convierte en fichas apiladas con las tres
  etiquetas repetidas; nunca scroll horizontal para leer un límite.
- Enlaces a modelo de amenazas, registro de grietas y código fuente
  como botones de texto con flecha, no como notas al pie.
- Frase de cierre visible: si una fila importa para tu seguridad,
  hoy la respuesta honesta puede ser esperar o usar la base stock.
  Esa frase se diseña como titular secundario, no como descargo.

### 4.7 Comparación justa

- Misma tabla, mismas dimensiones para todas las columnas, incluidas
  filas favorables a la alternativa madura: auditoría, firma,
  comunidad, presets de persistencia y años en producción.
- Sin coronas, sin columna ganadora iluminada y sin celdas vacías
  que insinúen ausencia sin fuente. Cada celda: fuente enlazada o
  marca de “sin verificar”.
- Cierre en dos frases: cuándo usar la opción probada hoy y cuándo
  probar Marock aceptando su estado experimental.

### 4.8 Precio sin humo

Presentación tipo recibo editorial, no tabla de planes con un plan
“recomendado” brillando:

- La descarga gratuita ocupa el mismo ancho y dignidad visual que
  cualquier pack pagado. Pagar no compra el código ni un nivel de
  anonimato: compra medio, verificación, ayuda y soporte si se
  ofrecen.
- Desglose visible por líneas (medio, preparación/verificación,
  sesión asistida, soporte, garantía del medio, fondo de auditoría
  si aplica) con importes reales de `pricing-125.md` /
  `store-copy-es.md` cuando estén confirmados. Sin precio ancla, sin
  “valor” inventado y sin porcentaje de descuento sin referencia real.
- Antes del precio y de cualquier botón: aviso experimental en ámbar
  sobre negro o tinta sobre ámbar, legible sin hover.
- Estados de la página según puerta vigente:
  1. **Sin venta:** CTA de descarga y lista de espera gratuita si
     existe; ningún botón de compra deshabilitado como reclamo.
  2. **Beta experimental:** solo con aceptación explícita del estado
     antes de pagar y todos los `[PENDIENTE]` resueltos.
  3. **Producto terminado:** solo tras cerrar las puertas con
     evidencia; hasta entonces este estado no se diseña como si ya
     hubiera llegado.
- Envío, impuestos, devoluciones, garantía del medio y ausencia de
  recuperación de contraseña se leen antes del checkout, en cuerpo
  normal.

### 4.9 Descarga y verificación

- Bloque mono sobrio: nombre exacto de imagen, versión, SHA-256
  completo con botón de copiar, enlace a fuente y a instrucciones.
- Explicar junto al hash qué prueba y qué no: detecta corrupción;
  no sustituye una cadena de firma que hoy no se reclama.
- Requisitos mínimos y hardware de referencia con su estado de
  prueba. Compatibilidad general no se sugiere con una fila de
  logos de fabricantes.

### 4.10 FAQ y pie

- FAQ en acordeones accesibles, pero ningún límite esencial vive
  solo dentro de un acordeón cerrado: lo esencial ya apareció en
  hero, funciones, evidencia y precio.
- Pie negro con ML, tagline, licencia y oferta de fuente, canal de
  divulgación de vulnerabilidades y aviso de marcas: proyecto
  independiente, sin afiliación ni respaldo de Tails ni de The Tor
  Project; menciones nominativas.
- Sin rastreadores, sin píxeles sociales, sin mapa incrustado de
  terceros y sin widgets que llamen a dominios externos.

## 5. Fotografía, capturas y diagramas

### 5.1 Fotografía

- Solo hardware real: la USB vendida/descrita y el equipo de
  referencia, sobre negro mate, luz lateral suave, sin personas ni
  rostros.
- Sin números de serie, etiquetas con datos, pantallas con cuentas
  ni reflejos que revelen el entorno. Retirar metadatos EXIF y
  ubicación antes de publicar.
- El sello de manipulación, si se muestra, es el sello real del
  empaque real; no un precinto de stock.
- Una foto buena y grande vale más que una galería. Si no hay foto
  real digna, se usa la ML tipográfica; no se sustituye por stock.

### 5.2 Capturas

- Capturas de la imagen vigente, en el modo que dice el pie, sin
  recortar avisos ni barras que el usuario verá.
- Marco de 1 px y radio 8 px; sin maquetas de portátil flotante ni
  reflejos de cristal.
- Texto alternativo que describe la pantalla y su estado, no que
  repite el claim comercial.
- Al cambiar la imagen descargable, las capturas caducan: se
  renuevan o se retiran. Una captura de otra versión es un claim
  falso aunque el texto sea correcto.

### 5.3 Diagramas

- SVG dibujado con código, trazo 1.5 px, etiquetas mono y leyenda
  en el mismo bloque. Exportar también una versión estática legible
  sin JavaScript.
- Particiones, flujo de clave y modos se dibujan a escala conceptual
  declarada (“diagrama, no a escala”) si no es literal.
- Ninguna flecha sugiere que un secreto viaja por donde no viaja;
  en particular, la clave del sistema no se dibuja en la línea de
  comandos del kernel.
- Los diagramas muestran las piezas en claro y los límites, no solo
  las piezas cifradas.

## 6. Movimiento e interacción

- Movimiento escaso y funcional: aparición suave de bloques
  (opacidad + 8 px, 240 ms), conmutador de modos y copia de hash con
  confirmación textual.
- Sin parallax, sin vídeo automático, sin ML girando, sin contadores
  animados y sin scroll secuestrado.
- `prefers-reduced-motion`: sin desplazamientos ni transiciones no
  esenciales; el contenido aparece completo.
- Hover nunca revela el único texto importante. Foco visible con
  contorno de 2 px en blanco sobre negro o tinta sobre papel, con
  separación del elemento.
- Objetivos táctiles mínimos de 44 × 44 px; CTA principales de
  52 px de alto en móvil y ancho completo si el bloque lo pide.

## 7. Accesibilidad y rendimiento como parte del lujo

- HTML semántico, un solo `h1`, orden de encabezados sin saltos y
  enlace “saltar al contenido”.
- Contraste AA verificado en estados normal, hover, foco y
  deshabilitado; el color nunca es el único portador de significado
  (etiquetas de evidencia y avisos llevan texto).
- Página legible sin JavaScript: claims, límites, precio y enlaces
  de descarga en el HTML inicial.
- Sin peticiones a terceros: fuentes, iconos, diagramas y analítica
  —si algún día existe, autoalojada y declarada— viven en el mismo
  origen. Ideal: ninguna analítica.
- Presupuesto orientativo: HTML+CSS+JS inicial por debajo de 200 KB
  comprimido; imágenes en formatos modernos con tamaños por
  breakpoint y `loading="lazy"` fuera del hero; ninguna imagen del
  hero por encima de lo que la pantalla puede mostrar.
- Hoja de impresión para evidencia, límites, precio y verificación:
  fondo blanco, tinta negra, URLs de enlaces esenciales visibles.
  Lo que se imprime no puede prometer más que la pantalla.

## 8. Componentes mínimos a construir

1. Barra superior con píldora experimental persistente.
2. Hero editorial con ML o captura vigente y nota bajo CTA.
3. Bloque “qué es / qué no es”.
4. Conmutador de modos con diagrama SVG accesible.
5. Tarjeta de función con mecanismo, límite y rung de evidencia.
6. Tabla de evidencia en claro y su versión móvil en fichas.
7. Tabla de comparación justa con fuentes por celda.
8. Recibo de precio con desglose y estados sin venta/beta.
9. Bloque de descarga y verificación con hash copiable.
10. FAQ accesible y pie con marcas, licencia y divulgación.

Cada componente se entrega con sus estados: normal, foco, móvil,
sin JavaScript, movimiento reducido e impresión cuando aplique.

## 9. Lista de aprobación antes de publicar

- [ ] Versión, imagen, hash y capturas corresponden entre sí.
- [ ] Píldora experimental visible en barra, hero y precio.
- [ ] Cada función muestra mecanismo, límite y rung en su bloque.
- [ ] Sección de evidencia en claro, enlazada desde el hero.
- [ ] Comparación con filas donde Marock pierde hoy y fuentes.
- [ ] Precio desglosado sin ancla inventada; descarga gratuita con
      igual dignidad; estado de venta correcto según la puerta.
- [ ] Sin logos ajenos, sin testimonios ni cifras sin enlace.
- [ ] Texto revisado contra la tabla de claims de `brand.md` y
      contra `grietas.md` en la fecha de publicación.
- [ ] Contraste AA, teclado completo, foco visible y 200 % de zoom
      sin pérdida de límites ni CTA.
- [ ] Cero peticiones a terceros comprobadas en el navegador.
- [ ] Metadatos sociales y SEO con el mismo estado experimental que
      la página; la imagen social es la ML sobre negro, sin claims.
- [ ] EXIF retirado de fotos; sin series, cuentas ni datos personales
      en capturas.

## 10. Criterio de “premium” alcanzado

La página está terminada cuando una persona puede responder, sin
salir de ella y sin leer letra pequeña: qué es Marock, en qué se
diferencia de su base, qué está probado y dónde, qué no promete,
cuánto cuesta y qué paga exactamente, y cómo descargar y verificar
la imagen. Si además recuerda una sola imagen, que sea la ML blanca
sobre negro y la sección de límites a plena luz.

Eso es el acabado premium de Marock: no parecer más seguro de lo que
la evidencia permite, sino hacer que la evidencia misma se vea
impecable.
