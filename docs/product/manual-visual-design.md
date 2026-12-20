# Marock Linux — Diseño visual del manual impreso y digital

> **Estado de este documento: propuesta de diseño, no un manual ya
> producido.** Especifica cómo maquetar el contenido existente sin
> cambiar su significado. No crea una edición nueva ni autoriza
> imprimir, vender o distribuir el manual como producto terminado.
>
> **Estado del producto que debe verse en portada y contraportada:
> 0.3.0-experimental**, derivado de Tails 7.19.1, para x86_64/UEFI,
> con auditoría interna **NO-GO** para llamarlo «stable», producto
> terminado o venderlo como tal. Si el diseño y
> [`brand.md`](brand.md), [`grietas.md`](grietas.md) o
> [`auditoria-producto.md`](auditoria-producto.md) entran en conflicto,
> ganan esos documentos y el diseño está mal.

**La privacidad es arquitectura. La seguridad es verificación.**

## 1. Objetivo y alcance

Diseñar un sistema visual único para publicar el mismo manual en tres
salidas, sin mantener tres textos divergentes:

| Salida | Uso principal | Formato rector |
|---|---|---|
| **Libreto impreso** | Acompañar una USB, leer junto al equipo sin red ni sesión abierta | A5 vertical, grapado o encuadernado; interior claro |
| **PDF imprimible en casa** | Imprimir en impresora doméstica y fotocopiar | A4/Carta vertical, dúplex, blanco y negro viable |
| **Digital en pantalla** | Leer, buscar, enlazar y usar lector de pantalla | HTML refluible + PDF etiquetado generado de la misma fuente |

La fuente editorial de referencia es
[`manual-final-es.md`](manual-final-es.md) y su par
[`manual-final-en.md`](manual-final-en.md). El manual largo
([`manual-usuario.md`](manual-usuario.md) / [`user-manual.md`](user-manual.md))
es material de consulta; no se mezcla con el final sin una decisión
editorial explícita. La [`quickstart-card.md`](quickstart-card.md)
sigue siendo una pieza separada de una hoja: el manual puede resumirla
y enlazarla, pero no debe absorberla ni sustituir su reverso de
emergencia.

### No-objetivos

- No reescribir procedimientos, suavizar límites ni «hacer bonito» un
  riesgo. La jerarquía visual debe hacer los límites **más** visibles,
  no menos.
- No simular capturas, pantallas TTY, resultados de Tor, estados
  «verificados» ni hardware probado. Toda imagen de interfaz es real,
  fechada y de la versión declarada, o se etiqueta como esquema.
- No usar la estética para sugerir auditoría externa, Secure Boot,
  anonimato garantizado, cifrado total del arranque ni ninguna claim
  prohibida en [`brand.md`](brand.md).
- No introducir trackers, QR acortados, fuentes remotas ni recursos
  que exijan red para leer el manual digital local.
- No pedir ni dejar espacio para escribir contraseñas, PIN, códigos
  de presencia, líneas de bridge o contenido de persistencia. Solo se
  pueden rellenar a mano versión y fecha de provisionado, como en la
  tarjeta rápida.

## 2. Principios de diseño

1. **Negro de marca, papel legible.** Portada, contraportada y
   separadores usan el negro Marock. El cuerpo impreso va sobre papel
   blanco: consume menos tinta, fotocopia bien y se lee con luz mala.
   El negro total nunca es fondo de páginas completas de texto impreso.
2. **El estado experimental no es letra pequeña.** Aparece en portada,
   página de créditos/estado, pie de cada pliego y contraportada, con
   el mismo tamaño base que el cuerpo o mayor. Nunca solo en ámbar.
3. **Color semántico, nunca único canal.** Peligro, aviso, verificado
   y experimental llevan palabra, icono y patrón de borde además de
   color. Una fotocopia en blanco y negro conserva todo el significado.
4. **Un paso, una acción.** Instalación, wizard, actualización y
   emergencias se maquetan como pasos numerados comprobables, no como
   párrafos densos. Lo destructivo se anuncia **antes** del paso que
   lo ejecuta.
5. **Mecanismo + límite en la misma vista.** Ningún diagrama de
   cifrado, Tor, identidades o killswitch puede quedar en una página
   y su límite honesto en otra. Si no cabe, se reduce el diagrama.
6. **Densidad tranquila.** Mucho aire, reglas finas, nada de
   degradados, brillos, candados de stock, capuchas, matrices verdes
   ni iconografía «hacker». La identidad es ML, tipografía y orden.
7. **Mismo contenido, tres salidas.** Cambian página, márgenes y
   navegación; no cambian orden, numeración de secciones, figuras ni
   advertencias. ES y EN comparten plantilla y numeración.

## 3. Identidad aplicada

### 3.1 Marca ML y wordmark

- Marca **ML** blanca sobre negro puro, tal como la genera
  `apps/tools/make-wallpaper.py`; no recolorear, contornear, rotar,
  degradar ni poner sobre fotografía.
- Área de respeto: al menos la altura del trazo de la «M» por cada
  lado. Tamaño mínimo impreso: **12 mm de ancho**; por debajo, solo
  el wordmark «MAROCK LINUX» en texto.
- En interior claro, la ML va dentro de su bloque negro (nunca letras
  negras sueltas sobre blanco, que crearían una variante no aprobada),
  o no va: el encabezado de página usa texto.
- Nunca combinar la ML con logos de Tails/Tor, cebollas ni morado
  Tor. La atribución a Tails es texto nominativo en créditos y
  contraportada, con la frase de no afiliación de `brand.md`.

### 3.2 Color

Paleta de [`brand.md`](brand.md), con su uso restringido a estado:

| Token | Pantalla | Uso en el manual | En blanco y negro |
|---|---|---|---|
| Marock Black | `#000000` | Portada, separadores, texto sobre papel | Negro 100 % |
| Marock White | `#FFFFFF` | ML y texto sobre negro | Papel |
| Signal Red | `#E01B24` | Solo peligro: marco e icono de «Peligro» | Borde grueso + trama diagonal |
| Signal Amber | `#F5C211` | Aviso y marcador experimental | Borde doble + palabra «Aviso»/«Experimental» |
| Signal Green | `#2EC27E` | Estado verificado/protegido, siempre con texto | Borde continuo + ✓ + palabra |
| Neutral Gray | `#9A9996` | Texto secundario **solo sobre negro** | Gris medio, nunca texto esencial |
| Cyan de acento | `#00E5FF` | Solo la línea/punto ya presentes en wallpaper e iconos ML | Gris claro decorativo; se puede omitir al imprimir |

Reglas:

- **Discrepancia a resolver antes de producir:** el cyan `#00E5FF`
  existe en el wallpaper y los iconos, pero no está en la tabla de
  color de `brand.md`, que reserva el acento a estado semántico. En
  este diseño el cyan es decorativo heredado de la ML: nunca texto,
  nunca enlaces, nunca estado, nunca fondo de aviso. Si Mario no lo
  aprueba como token de marca, se retira de las piezas nuevas y queda
  solo dentro del arte ML existente.
- Contraste ya calculado en
  [`product-page-spec.md`](product-page-spec.md) §6.3 sobre negro:
  blanco 21,0:1; gris 7,4:1; ámbar 12,6:1; verde 9,1:1; rojo 4,4:1.
  Por tanto el rojo **no** es texto normal sobre negro (AA pide
  4,5:1): el peligro se escribe en blanco o negro con marco rojo y
  la palabra «Peligro».
- Sobre papel blanco, ámbar, verde y gris de marca no sirven como
  texto (1,7:1, 2,3:1 y 2,9:1). En interior claro esos colores solo
  aparecen como borde/icono grueso junto a texto negro; si un
  elemento necesita texto de color, se define una variante oscurecida
  y se mide antes de usarla, no se improvisa en maquetación.
- Impresión profesional: negro de texto como K100 (no negro rico, que
  emborrona texto pequeño); portada negra puede usar negro rico solo
  si la imprenta lo pide y con prueba física. Los colores señal se
  convierten a CMYK con prueba de imprenta y se comprueba que rojo y
  verde siguen distinguiéndose **por patrón**, no solo por tono.
- Ninguna página interior depende de fondos de color grandes: los
  avisos son caja con borde, icono y título sobre papel.

### 3.3 Tipografía

Fuentes libres, incrustables y disponibles sin red, con cobertura
completa de español e inglés (á é í ó ú ü ñ ¡ ¿ « » — · ✓ ⚠):

| Rol | Fuente propuesta | Notas |
|---|---|---|
| Titulares y cuerpo | **Noto Sans** (Regular, Bold) | Legible en papel y pantalla; misma familia ES/EN |
| Comandos, rutas, hashes, TTY | **Noto Sans Mono** o DejaVu Sans Mono | Distingue `0/O`, `1/l/I`; imprescindible para hashes y `BORRAR`/`CREATE` |
| Marca ML | Arte existente, no fuente | No recrear la ML tecleando letras |

- Se fija versión y hash de los archivos de fuente en el repo de
  producción; la salida no puede depender de las fuentes que tenga la
  máquina que compila (misma lección que el wallpaper reproducible).
- Sin fuentes remotas en HTML: fuentes del sistema o archivos locales
  servidos junto al manual. Nada de Google Fonts.
- Cuerpo impreso: **10,5–11 pt** en A5, **11 pt** en A4/Carta,
  interlineado 1,45–1,55, alineación a la izquierda (sin justificar:
  los ríos de espacio perjudican la lectura y el español técnico).
- Medida de línea: 55–72 caracteres. Si una tabla o comando no cabe,
  se parte la tabla o se permite corte del hash completo con
  continuación marcada; **nunca** se trunca un hash con «…».
- Titulares: H1 de capítulo 20–24 pt, H2 14–16 pt, H3 11,5–12,5 pt,
  todos en negro sobre papel o blanco sobre negro, con numeración
  idéntica a la del Markdown fuente (§1–§11).
- Teclas y literales: `Ctrl+Alt+P`, `Super+L`, `CREATE`, `BORRAR` en
  monoespaciada dentro de una pastilla de borde fino; el literal que
  hay que teclear no se traduce ni se «corrige» entre idiomas.
- Énfasis: negrita para la acción o el dato; cursiva solo para
  títulos y términos. Nada de subrayado salvo enlaces digitales, y
  nada de mayúsculas sostenidas en párrafos (solo en literales TTY).

## 4. Formatos y retícula

### 4.1 Libreto A5 (impresión profesional)

- Página **148 × 210 mm**, vertical. Sangrado 3 mm en portada y
  separadores negros; interior sin sangrado obligatorio.
- Márgenes: interior (lomo) 16 mm, exterior 13 mm, superior 14 mm,
  inferior 15 mm. Zona segura: nada esencial a menos de 8 mm del
  corte ni del lomo.
- Retícula: una columna de texto (119 mm útiles) + columna marginal
  ocasional de 28 mm para iconos de aviso y referencias cruzadas
  («→ §9») solo en separadores y emergencias; el cuerpo nunca se
  parte en dos columnas estrechas.
- Extensión objetivo: **32–40 páginas** para el manual final ES/EN.
  Es una meta de maquetación, no una promesa: si el contenido honesto
  no cabe, crece el libreto; no se encoge la letra ni se recortan
  límites para llegar a un número redondo.
- Encuadernación: grapado si ≤ 48 páginas; si crece, rústica cosida.
  Lomo (solo rústica): ML pequeña + «MAROCK LINUX — Manual de usuario
  — 0.3.0-experimental» + idioma. En grapado no hay texto de lomo.
- Papel: interior mate 90–100 g/m² (se escribe encima con lápiz y no
  transparenta la página negra siguiente); portada 250–300 g/m² mate.
  Sin plastificado brillante: refleja y delata huellas.

### 4.2 PDF casero A4/Carta

- Página A4 (210 × 297 mm) y variante Carta (216 × 279 mm) generadas
  de la misma fuente; márgenes ≥ 18 mm para impresoras domésticas.
- Pensado para **dúplex por borde largo**, escala 100 %, blanco y
  negro. Portada en negro opcional: se ofrece también portada clara
  (ML en bloque negro pequeño) para no gastar un cartucho por copia.
- Sin sangrados ni fondos a página completa en el interior. Cada
  capítulo empieza en página nueva para poder reimprimir solo el
  capítulo corregido; el pie indica versión para no mezclar pliegos
  de versiones distintas.

### 4.3 Digital (HTML + PDF en pantalla)

- HTML de una página por idioma con índice lateral/anclas, o páginas
  por capítulo si el sitio lo exige; en ambos casos, orden y
  numeración idénticos al impreso y enlaces profundos estables por
  sección (`#9-actualizar`).
- Base ≥ 16 px, interlineado ≥ 1,5, medida ≤ ~75 caracteres, reflow
  a 320 px y zoom 400 % sin scroll horizontal (mismos criterios que
  `product-page-spec.md` PP-55–PP-57).
- Tema oscuro por defecto en pantalla (marca), respetando
  `prefers-color-scheme` si se ofrece claro, con tabla de contraste
  propia para cada tema; sin selector guardado ni cookies.
- PDF digital: etiquetado (PDF/UA como objetivo), con marcadores por
  capítulo, enlaces internos, texto seleccionable y metadatos sin
  datos personales. El PDF «para pantalla» no sustituye al HTML para
  lector de pantalla; ambos salen de la misma fuente.
- Sin animación necesaria para entender nada; cualquier transición
  decorativa se anula con `prefers-reduced-motion`.

### 4.4 Cabecera, pie y foliación

- Cabecera interior: «Marock Linux — Manual de usuario» a un lado y
  capítulo actual al otro, en 8,5 pt gris oscuro sobre papel (o gris
  de marca sobre negro). Nunca compite con el titular.
- Pie: número de página exterior, y en el interior del pliego:
  `0.3.0-experimental · ES · <fecha de la edición>`. Si el lector
  mezcla páginas de dos ediciones, el pie lo delata.
- Las páginas de emergencia (§8) llevan además una pestaña lateral
  negra con «EMERGENCIAS §8» visible con el libreto cerrado, para
  encontrarlas con prisa y sin luz de pantalla.

## 5. Componentes

### 5.1 Cajas de aviso (único vocabulario)

Cuatro tipos, siempre con icono + palabra + borde; ningún otro color
de aviso se inventa por capítulo:

| Tipo | Título | Borde/patrón | Cuándo |
|---|---|---|---|
| **Peligro** | «Peligro —» + consecuencia | Rojo grueso, trama diagonal en la esquina | Pérdida irreversible, coacción, no escribir la contraseña |
| **Aviso** | «Aviso —» + condición | Ámbar doble | Experimental, portal cautivo, reflashear no actualiza Secure |
| **Verificado** | «Verificado —» + método | Verde continuo + ✓ | Solo con evidencia citada (hardware, test, hash); nunca como adorno |
| **Nota** | «Nota —» | Gris fino | Aclaración sin riesgo (atajos, dónde está una app) |

- La caja dice primero la consecuencia y luego el porqué:
  «Peligro — sin recovery slot, contraseña olvidada = datos
  perdidos», no «Importante: recuerda…».
- Máximo una caja Peligro por pliego; si un procedimiento tiene dos,
  el procedimiento se parte en dos pasos con pausa de comprobación.
- En digital, la caja es un `aside` con encabezado propio, no un
  `div` de color: el lector de pantalla anuncia «Peligro» antes que
  el contenido.

### 5.2 Pasos y listas de comprobación

- Pasos numerados con círculo negro y número blanco (o cuadrado en
  emergencias, para distinguirlos al tacto visual). Cada paso empieza
  con verbo: «Verifica…», «Flashea…», «Escribe `CREATE`…».
- Antes de un paso destructivo va una línea de comprobación con
  casilla vacía ☐: «☐ Backup cifrado verificado en **otro** USB».
  Las casillas son para lápiz; no se imprimen marcadas.
- El resultado esperado se muestra tras el paso en línea separada:
  «Debes ver: `SETUP COMPLETE`». Si no se ve eso, la siguiente línea
  es qué hacer, no el paso siguiente.
- Tiempo y espera se declaran donde importan («minutos en USB lenta;
  no desconectes») junto a un icono de reloj, sin prometer duraciones
  exactas que dependen del hardware.

### 5.3 Tablas

- Cabecera negra con texto blanco o regla gruesa sobre papel; filas
  con regla fina; sin bandas de color que mueran en fotocopia.
- Tablas de decisión (modos de arranque, emergencias, síntomas) con
  primera columna «Situación/Síntoma» en negrita: se leen buscando la
  fila, no de arriba abajo.
- En digital, `th` de fila y columna y `caption` con qué se compara;
  a 320 px la tabla se convierte en lista por fila, sin scroll
  horizontal con la primera columna perdida (PP-48).
- Ningún ✓/✗ va solo: siempre con palabra («sí», «no»,
  «experimental», «sin probar»).

### 5.4 Diagramas (esquemas, no decoración)

Solo diagramas que expliquen una decisión o un límite, dibujados con
líneas y texto (SVG en digital, vector en PDF), nunca render 3D ni
fotografía de stock:

1. **Arranque:** USB → GRUB (10 s) → Normal / Secure / Setup, con el
   prompt TTY de Secure antes del sistema y la ESP en claro marcada
   como tal.
2. **Particiones:** ESP (en claro) · BOOT (LUKS2) · SYSTEM (LUKS2) ·
   PERSIST (opcional, apagada por defecto), con qué contraseña abre
   qué y la frase «una sola clave abre BOOT+SYSTEM».
3. **Red por app:** app → Tor o sin red; la flecha «directo/clearnet»
   aparece tachada y etiquetada «no existe», no omitida.
4. **Identidades:** vault/home/perfil separados dentro de la misma
   sesión, con uid/kernel/Tor compartidos dibujados como base común;
   el límite va dentro del propio diagrama.
5. **Actualización:** reflashear ≠ actualizar Secure; flecha de
   reprovisionar con `BORRAR` + `CREATE` y backup previo obligatorio.

Cada diagrama lleva número de figura, título que afirma el límite
(«Figura 2 — La ESP va en claro; BOOT y SYSTEM van cifrados») y texto
alternativo que transmite el dato completo. Si el alt necesita más de
~40 palabras, el diagrama lleva además una lista equivalente en el
cuerpo: la información nunca existe solo dentro de la imagen.

### 5.5 Capturas y pantallas TTY

- Capturas solo reales, de la versión y modo declarados en el pie
  («Secure Mode, imagen 0.3.0-experimental, Lenovo objetivo,
  2026-…»). Sin capturas de otra versión «parecida».
- Recorte al elemento relevante con marco fino y llamada numerada
  fuera de la imagen; no se dibuja sobre la captura ni se tapa un
  error con una flecha.
- Antes de capturar: sin contraseñas, códigos, SSID personales,
  nombres de red, bridges ni contenido de persistencia en pantalla.
  Lo que haya que ocultar se oculta **antes** de capturar, no con un
  borrón posterior que invite a adivinar.
- Pantallas TTY/GRUB se transcriben en bloque monoespaciado con el
  literal exacto y se etiquetan «transcripción», salvo foto real de
  la pantalla con su fecha. Nunca se compone una TTY falsa con
  tipografía para que parezca foto.
- Resolución: ≥ 300 ppp al tamaño impreso para capturas con texto;
  en digital, imagen con ancho máximo del contenedor y versión
  ampliable sin recomprimir el texto hasta hacerlo ilegible.

### 5.6 Enlaces, QR y referencias

- En impreso, toda URL va escrita completa en monoespaciada pequeña
  junto al QR. El QR es comodidad, nunca la única vía, y codifica
  exactamente la URL impresa: sin acortadores, sin parámetros de
  seguimiento, sin redirecciones propias.
- Ningún QR apunta a descarga sin que el texto adyacente diga qué se
  descarga, versión y que el SHA-256 se verifica antes de grabar.
  El manual impreso no puede garantizar que un enlace siga vivo: por
  eso la edición lleva fecha y la instrucción de verificar la versión
  vigente antes de flashear.
- Referencias cruzadas por sección («→ §9 Actualizar»), no por
  «página siguiente»: la paginación cambia entre A5, A4 y HTML, la
  numeración de secciones no.

## 6. Estructura y mapa de páginas

Orden idéntico al manual final; los límites no se relegan a un
apéndice que nadie abre. Extensión orientativa en A5:

| Bloque | Contenido | Tratamiento visual |
|---|---|---|
| Portada | ML, título, tagline, `0.3.0-experimental`, idioma | Negro total, ML grande, aviso experimental en banda ámbar con texto negro |
| Interior de portada | Estado honesto + reglas de oro (5) | Papel, numeradas grandes; es la página que se lee primero |
| Créditos y estado | Versión, base Tails 7.19.1, hardware objetivo, NO-GO, licencia, no afiliación | Tabla de estado; fecha de edición |
| Índice | Capítulos §1–§11 + figuras | Con puntos guía; en digital, enlaces |
| §1 Qué es y qué no es | Alcance y no-protecciones | Dos columnas «hace / no hace» en tabla, no en prosa |
| §2 Modos de arranque | Normal / Secure / Setup | Figura 1 + tabla de decisión |
| §3 Instalación | Descarga, hash, DD, wizard, `CREATE` | Pasos con casillas; caja Peligro de pérdida de datos antes de flashear |
| §4 Primeros pasos | Bienvenida, Wi-Fi/Tor, sensores, código de presencia | Captura real de carpeta Marock; caja Aviso de cámara/mic no apagados |
| §5 Las apps | Tabla de apps + fichas breves | Icono real de cada app a 8 mm; sin iconos inventados |
| §6 Tor bien usado | Bridges, relays, Tor no conecta | Figura 3; checklist de diagnóstico en caja |
| §7 Persistencia e identidades | Passphrases, vault, backup | Figuras 2 y 4; límite de identidades dentro del diagrama |
| §8 Emergencias | Super+L, Ctrl+Alt+P, killswitch, Duress, apagar | Pliego con pestaña lateral; tabla situación→acción a página completa |
| §9 Actualizar | Reflashear ≠ Secure; reprovisionar | Figura 5; caja Peligro de backup antes de `BORRAR` |
| §10 Problemas frecuentes | Síntoma → qué hacer | Tabla buscable; foto/log que pedir y qué nunca compartir |
| §11 Límites honestos | Gates abiertos, ESP, dm-verity, sin denegabilidad | Sin ilustración que suavice; lista con estado por gate |
| Licencia y contraportada | GPL, atribución, tagline, estado experimental, versión/fecha rellenables | Negro; «Nunca escribas contraseñas en este manual» |

### Portada (esquema)

```text
┌──────────────────────────────────┐
│  ML                              │  ← marca blanca, área de respeto
│                                  │
│  MAROCK LINUX                    │
│  Manual de usuario               │
│                                  │
│  La privacidad es arquitectura.  │
│  La seguridad es verificación.   │
│                                  │
│  ▓ 0.3.0-EXPERIMENTAL ▓          │  ← banda ámbar, texto negro
│  Base Tails 7.19.1 · x86_64/UEFI │
│  ES · edición <fecha>            │
└──────────────────────────────────┘
```

### Pliego interior tipo (esquema)

```text
┌────────────────┬────────────────┐
│ §3 Instalación │  paso 4 de 5   │  ← cabecera + progreso
│                │                │
│ 3. Flashea en  │ ☐ Backup en    │
│    modo DD…    │   otro USB     │
│                │                │
│ [Peligro —     │ 4. Wizard TTY: │
│  flashear      │    contraseña  │
│  destruye el   │    única…      │
│  acceso…]      │                │
│                │ Debes ver:     │
│ Figura 2 …     │ SETUP COMPLETE │
├────────────────┴────────────────┤
│ 0.3.0-experimental · ES   p. 12 │
└─────────────────────────────────┘
```

## 7. Accesibilidad

Objetivo verificable: **WCAG 2.2 AA** en digital y equivalente
práctico en papel. No se afirma «certificado» ni «100 % accesible»;
se publica, como mucho, declaración con fecha, alcance, método y
limitaciones conocidas.

- Contraste: texto normal ≥ 4,5:1, texto grande ≥ 3:1, bordes de
  aviso e iconos ≥ 3:1, medidos sobre el fondo real de cada pieza
  (incluidos hover/foco en HTML y la banda ámbar con texto negro).
- Nada depende solo del color, del hover, de un gesto o de ver la
  imagen: avisos con palabra, diagramas con lista equivalente,
  capturas con pie que dice qué mirar.
- HTML: un solo `h1`, jerarquía sin saltos, landmarks, enlace
  «Saltar al contenido», foco visible ≥ 3 px, objetivos ≥ 24×24 px
  (≥ 44×44 en navegación), `lang` correcto y cambios de idioma
  marcados, alt que transmite el dato (ML decorativa con `alt=""`).
- PDF: etiquetas con orden de lectura igual al visual, marcadores,
  enlaces con propósito claro fuera de contexto (nada de «aquí»),
  tablas con cabeceras asociadas. Un escaneo automático en verde no
  es conformidad: se prueba con lector de pantalla real.
- Papel: cuerpo ≥ 10,5 pt, interlineado ≥ 1,45, sin texto sobre
  fotografía ni sobre negro en páginas de cuerpo, papel mate sin
  brillo. Se ofrece el PDF casero en A4 como edición de letra grande
  de facto y se dice así en créditos.
- Lenguaje claro: siglas expandidas la primera vez (LUKS2, TTY, ESP,
  MOK), frases cortas en pasos, y el calificador en el mismo tamaño
  que el claim. La letra pequeña legal no existe en este manual.

## 8. Localización ES/EN

- Misma plantilla, misma numeración, mismas figuras; el texto inglés
  y el español se maquetan por separado y se comparan pliego a
  pliego. Ninguna edición hereda la paginación de la otra.
- Reserva de expansión: los titulares y cajas admiten +30 % de texto
  sin romper la retícula; si una caja Peligro crece, crece la caja,
  no se encoge la letra.
- Literales no traducibles (`CREATE`, `BORRAR`, nombres de entrada
  GRUB, rutas, comandos) idénticos en ambas ediciones y en
  monoespaciada. Los nombres de app siguen la regla de `brand.md`
  (función en el idioma del usuario).
- Sin texto dentro de imágenes salvo la ML: las llamadas de captura
  y los diagramas se rotulan en la maquetación, para poder
  traducirlos sin rehacer la imagen.
- Fechas en formato inequívoco (`2026-12-19`) y versión siempre como
  `0.3.0-experimental`, sin abreviar a «0.3» en portada ni pies.

## 9. Producción reproducible

1. **Una fuente:** el Markdown del manual final (ES y EN) es la
   fuente; la maquetación se genera con plantilla versionada
   (p. ej. Typst o HTML/CSS para impresión) desde esa fuente. Nadie
   edita el PDF a mano: una corrección entra en el Markdown y se
   regeneran las tres salidas.
2. **Entradas fijadas:** versión de la herramienta, archivos de
   fuente con hash, diagramas como SVG en el repo y capturas con
   fecha/versión en el nombre o en un manifiesto. La salida no
   depende de la máquina que compila.
3. **Sin metadatos personales:** PDF sin autor personal, sin rutas
   locales, sin marcas de tiempo no reproducibles; fecha de edición
   explícita en el contenido y `SOURCE_DATE_EPOCH` fijado si la
   herramienta lo soporta.
4. **Nombres de salida** (propuesta, a confirmar con la convención de
   release vigente):
   `marock-linux-manual-es-0.3.0-experimental-a5.pdf`,
   `…-a4.pdf`, `…-carta.pdf`, `…-digital.pdf` y equivalentes `-en-`.
   El nombre lleva idioma, versión y estado: un archivo suelto en una
   carpeta de descargas debe delatar qué es.
5. **Prueba física obligatoria** antes de dar por buena una edición:
   un libreto impreso y leído junto a la Lenovo objetivo siguiendo
   §3 y §8 al pie de la letra, una fotocopia en blanco y negro de
   los pliegos de avisos/emergencias, y una impresión casera dúplex
   A4/Carta. Lo que falle en papel se corrige en plantilla, no con
   una fe de erratas suelta.
6. **Control de cambios visible:** cada edición lleva fecha y lista
   breve de cambios respecto a la anterior en créditos; si cambia un
   procedimiento destructivo, el cambio se anuncia también en la
   caja del propio procedimiento.

## 10. Lista de verificación antes de imprimir o publicar

- [ ] Portada, créditos, pies y contraportada dicen
      `0.3.0-experimental`, base Tails 7.19.1 y hardware objetivo.
- [ ] Ninguna claim prohibida de `brand.md` en texto, diagramas,
      pies de foto, metadatos ni nombre de archivo.
- [ ] Frase de no afiliación con Tails/The Tor Project en créditos y
      contraportada; sin logos Tails/Tor en ninguna página.
- [ ] Cada diagrama lleva su límite en la misma vista y su lista
      equivalente en texto.
- [ ] Capturas reales, fechadas, sin secretos ni datos personales;
      TTY transcritas o fotografiadas, nunca compuestas.
- [ ] Avisos legibles en fotocopia B/N: palabra + patrón, no solo
      color. Rojo nunca como texto normal sobre negro.
- [ ] Hashes y comandos completos, copiables en digital y legibles
      en monoespaciada en papel; ningún hash truncado.
- [ ] QR = URL impresa, sin acortador ni tracking; la URL escrita
      funciona sin QR.
- [ ] ES y EN comparados pliego a pliego: misma numeración, mismos
      literales, ninguna advertencia perdida en traducción.
- [ ] HTML/PDF probados con teclado y lector de pantalla; contraste
      medido, no estimado; reflow a 320 px sin scroll horizontal.
- [ ] Prueba física: libreto, fotocopia B/N y dúplex casero leídos
      siguiendo el procedimiento real.
- [ ] Sin campos para contraseñas/PIN/códigos; solo versión y fecha
      rellenables, con el aviso de no escribir secretos.

## 11. Decisiones abiertas (no inventar)

1. **Cyan `#00E5FF`:** ¿token de marca aprobado solo como acento de
   la ML, o se retira de piezas nuevas hasta unificar `brand.md`?
2. **Formato rector impreso:** ¿A5 libreto como edición principal, o
   A4/Carta casero primero y libreto solo si hay tirada real?
3. **Herramienta de maquetación:** Typst frente a HTML/CSS de
   impresión; debe generar A5 + A4/Carta + PDF etiquetado desde el
   Markdown sin edición manual del PDF.
4. **Capturas:** ¿hay capturas reales de la imagen vigente en la
   Lenovo para §4–§5, o la primera edición sale solo con diagramas
   y transcripciones hasta tenerlas?
5. **Distribución:** el manual impreso acompaña a una USB solo bajo
   las reglas de venta experimental de `brand.md`; este diseño no
   decide precio, tirada ni canal.

---

*Marock Linux es código GPL-3.0-or-later derivado de Tails
(GPL-3.0-or-later, © desarrolladores de Tails) con paquetes Debian
bajo sus licencias; ver `LICENSES/`. Proyecto independiente, sin
afiliación ni respaldo del proyecto Tails ni de The Tor Project;
«Tails» y «Tor» son marcas de The Tor Project, Inc.*
