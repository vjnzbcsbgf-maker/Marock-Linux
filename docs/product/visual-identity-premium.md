# Marock Linux — Sistema de identidad visual premium

> **Estado vinculante:** Marock Linux es hoy **0.3.0-experimental**. No es
> «stable», no está auditado externamente y no está aprobado para venderse
> como producto de seguridad terminado. Este documento define un sistema
> visual; **no** convierte esa situación en otra. Si algo aquí contradice
> `brand.md`, `grietas.md` o `auditoria-producto.md`, ganan esos documentos
> y esta página está mal.
>
> **Alcance:** especificación de arte y diseño. Escribirla no significa que
> cada pantalla, icono o superficie comercial ya la cumpla. La deuda actual
> está listada al final, sin maquillar.

## 1. Qué significa «premium» en Marock

Premium no es dorado, no es un sello, no es una nota de seguridad y no es un
precio. En Marock, premium es:

1. **Restricción:** negro, blanco, un solo acento y señales semánticas.
   Nada decorativo compite con el estado del sistema.
2. **Precisión:** la misma geometría, los mismos tokens y la misma grilla en
   arranque, GNOME, instalador, web, documentos y etiqueta física.
3. **Reproducibilidad:** cada activo nace de código revisable en el repo,
   sin depender de la máquina que lo genera.
4. **Honestidad visible:** el estado experimental, lo desconocido y los
   límites se diseñan con la misma jerarquía que las funciones. No se
   esconden en letra pequeña.
5. **Discreción:** la identidad puede bajar su volumen — variante
   *stealth*, pantalla de bloqueo sobria — sin dejar de ser Marock.

La frase que ordena el sistema sigue siendo la de `brand.md`:

> **La privacidad es arquitectura. La seguridad es verificación.**
> *Privacy is architecture. Security is verification.*

De ahí sale la metáfora visual: **arquitectura en negro** — estructura,
medida y vacío. No «hacker de película», no neón sobre fotografía, no
escudo heráldico, no candado gigante como promesa.

## 2. Original y código-dibujado

La identidad Marock es original y se dibuja con código. Reglas duras:

- **Sin generación de imágenes por IA** para marca, iconos, fondos,
  ilustraciones o material comercial. Sin bancos de imágenes, sin
  fotografía de stock y sin iconos de terceros recoloreados.
- **Sin logos ni imaginería de Tails o Tor:** nada de cebollas, nada de
  morado de marca Tor, nada que sugiera afiliación o respaldo. Tails se
  nombra solo de forma nominativa y factual («derivado de Tails 7.19.1»),
  con el aviso de no afiliación donde pida `brand.md`.
- **Sin símbolos prestados** de otros proyectos, fraternidades o
  imaginarios de «sociedad secreta»: ni ojo en triángulo, ni compases, ni
  sellos dorados. Marock se reconoce por **ML**, no por misterio.
- **Toda forma es geometría declarada:** segmentos, arcos, rectángulos y
  círculos con coordenadas en el código fuente del generador.
- **Determinismo:** los bytes de un activo dependen solo del generador en
  el repo. Nada de fuentes del host, semilla aleatoria, hora, nombre de
  usuario, hostname ni metadatos personales. El mismo activo para todas
  las instalaciones: personalizar el fondo crearía una imagen única e
  identificable, justo lo contrario de lo que Marock promete cuidar.
- **Licencia y origen en el activo:** los generadores y SVG llevan
  `SPDX-License-Identifier: GPL-3.0-or-later` y copyright del proyecto,
  como ya hacen `apps/tools/make-wallpaper.py` y `apps/tools/make-icons.py`.

### 2.1 Generadores canónicos hoy

| Activo | Generador | Estado real |
|---|---|---|
| Fondos ML 3840×2160 | `apps/tools/make-wallpaper.py` | 5 variantes definidas en código; en `apps/rootfs/usr/share/backgrounds/` solo viaja hoy `marock-ml.png` (classic) |
| Iconos de apps 64×64 SVG | `apps/tools/make-icons.py` | 17 SVG generados en `apps/rootfs/usr/share/icons/hicolor/scalable/apps/`; regenerar debe dar los mismos bytes (`--check`) |

Ambos son Python *stdlib* puro, sin fuentes ni librerías gráficas del host:
los glifos son segmentos en una caja unidad y el PNG/SVG se escribe a mano.
Ese es el patrón a seguir para cualquier activo nuevo (etiqueta USB,
cabeceras de documento, gráfico de landing): primero el generador
reproducible, después el activo. Un PNG suelto sin generador no entra.

### 2.2 Proceso para un activo nuevo

1. Dibujar con primitivas en un generador del repo (o extender uno
   existente), usando solo los tokens de la §4.
2. Regenerar y revisar el *diff* visual y de bytes; si cambia un activo
   histórico byte-estable (p. ej. el fondo classic), es una decisión
   explícita, no un efecto colateral.
3. Comprobar a tamaño mínimo y en escala de grises (§10).
4. Añadir o actualizar la prueba que fija los bytes, como ya exigen los
   iconos.
5. Si el activo afirma algo — un check, un escudo, un distintivo — pasar
   por la tabla de claims de la §11 antes de mergear.

## 3. La marca ML

### 3.1 Construcción

La marca son las letras **ML** como trazo geométrico, no como fuente:

- Caja unidad por glifo: ancho `0.72`, alto `1.0`, avance `0.92`
  (definición en `GLYPHS` de `make-wallpaper.py`).
- La **M**: dos verticales y vértice central a `0.42` de altura. Ese
  vértice bajo — por debajo de la mitad — es el rasgo reconocible: una
  estructura que carga en el centro.
- La **L**: vertical y pie de `0.66`. Sin serifas, sin curva.
- Trazo grueso con extremos redondos; en el fondo classic, trazo `215`
  sobre altura de caja `1240` (≈ 17 % de la altura). En icono 64×64,
  trazo `5.5` para el ML.
- Bajo el ML, la **línea de acento cian con punto central** y el wordmark
  `MAROCK LINUX` en mayúsculas con tracking amplio, también como trazo
  código-dibujado (glifos `M A R O C K   L I N U X`), nunca como texto de
  una fuente instalada.

Forma canónica en retícula de icono (64×64, la que ya genera
`make-icons.py` para el Control Center):

```svg
<rect x="2" y="2" width="60" height="60" rx="13"
      fill="#000000" stroke="#ffffff" stroke-width="2.5"/>
<path d="M13 44V20l10 13 10-13v24M40 20v24h11"
      fill="none" stroke="#ffffff" stroke-width="5.5"
      stroke-linecap="round" stroke-linejoin="round"/>
<rect x="13" y="50" width="38" height="3.5" fill="#00e5ff"/>
```

### 3.2 Versiones permitidas

| Versión | Uso |
|---|---|
| ML blanco sobre negro puro + acento cian | Principal: fondo, arranque, cabeceras, etiqueta |
| ML blanco sobre transparente (solo sobre negro o neutro muy oscuro) | Superposiciones controladas |
| ML atenuado (`#262626` aprox. sobre negro; en código `(38,38,38)`) | Variante *stealth*: discreción en público, sin wordmark ni acento |
| ML gris medio bajo en el lienzo | Pantalla de bloqueo: el reloj y el desbloqueo mandan |
| Solo wordmark `MAROCK LINUX` | Tamaños donde el ML ya no se lee (< 24 px de ancho) |

### 3.3 Espacio, tamaño y prohibiciones

- **Área de respeto:** al menos el grosor del trazo de la M por cada lado.
  Nada entra ahí: ni texto, ni bordes de ventana, ni otros logos.
- **Tamaño mínimo:** 24 px de ancho para el ML; por debajo, wordmark.
  En físico, 8 mm de ancho para el ML en etiqueta/caja.
- **No** recolorear el ML (blanco, o los grises de *stealth*/bloqueo),
  no degradarlo, no contornearlo, no rotarlo, no estirarlo, no ponerlo
  sobre fotografía ni sobre fondos claros, no añadir sombra ni brillo,
  no meterlo dentro de un escudo, círculo de «sello» o medalla.
- El acento cian es **una línea y un punto**. Si un diseño necesita más
  cian para funcionar, el diseño está mal, no la marca.
- Nunca combinar el ML con logos de Tails/Tor/GNOME/Debian en un mismo
  lockup. Los componentes se nombran en texto, de forma nominativa.

## 4. Paleta: tokens canónicos

### 4.1 La deriva actual, dicha en voz alta

Hoy conviven dos paletas: `brand.md` declara negro/blanco y señales
`#E01B24` / `#F5C211` / `#2EC27E` / `#9A9996`, pero el código que el
usuario ve usa además el cian `#00E5FF` (fondo, iconos y apps) y variantes
más claras de señal en la GUI (`#FF5252`, `#FFB300`, `#3DDC84`, `#9E9E9E`)
sobre superficies `#111111` con bordes `#333333`. El cian ni siquiera
aparece en `brand.md`: es deuda documental, no un secreto.

Esta sección unifica sin reescribir la historia: los valores de marca se
quedan para rellenos e iconos, y las variantes claras quedan como
**tokens de texto sobre negro**, porque son las que pasan contraste AA
para texto normal. Cuando se toque el código, se migra a estos tokens;
mientras tanto, nadie afirma que ya está unificado.

### 4.2 Tokens

Contraste medido contra negro puro `#000000` (fórmula WCAG 2.x).

| Token | Valor | Rol | Contraste s/ negro |
|---|---|---|---|
| `--marock-black` | `#000000` | Fondo base: arranque, escritorio, apps, web | — |
| `--marock-surface` | `#111111` | Tarjetas, headerbar, botones, entradas | 1.11:1 (superficie) |
| `--marock-surface-2` | `#0D0D0D` | Tarjeta sobre negro en Control Center | 1.08:1 (superficie) |
| `--marock-hover` | `#1C1C1C` | Hover de botón/superficie | 1.23:1 (superficie) |
| `--marock-border` | `#333333` | Bordes de tarjeta, botón, separadores | 1.66:1 (no textual) |
| `--marock-white` | `#FFFFFF` | ML, texto primario sobre negro | 21.00:1 |
| `--marock-muted` | `#9E9E9E` | Texto secundario, subtítulos, deshabilitado | 7.84:1 |
| `--marock-accent` | `#00E5FF` | **El** acento: línea/punto ML, foco, selección, enlace, estado activo | 13.65:1 |
| `--marock-accent-dim` | `#00333D` | Fondo de selección (treeview, fila activa) | 1.54:1 (superficie) |
| `--marock-danger` | `#E01B24` | Peligro en relleno/icono: pánico, duress, anti-stingray | 4.35:1 |
| `--marock-danger-text` | `#FF5252` | Peligro como **texto** sobre negro | 6.58:1 |
| `--marock-warn` | `#F5C211` | Aviso/experimental en relleno, borde, distintivo | 12.61:1 |
| `--marock-warn-text` | `#FFB300` | Aviso como texto en GUI (valor actual de las apps) | 11.70:1 |
| `--marock-ok` | `#2EC27E` | Verificado/protegido en relleno/icono | 9.13:1 |
| `--marock-ok-text` | `#3DDC84` | Verificado como texto en GUI (valor actual) | 11.77:1 |
| `--marock-stealth` | `#262626` | ML atenuado *stealth* sobre negro | 1.39:1 (intencionado) |

Notas de uso:

- `#E01B24` sobre negro da 4.35:1: **no** sirve para texto normal
  (AA pide 4.5:1). Para texto de peligro se usa `--marock-danger-text`;
  el rojo de marca queda para rellenos, iconos y texto grande/negrita.
  En el botón de pánico, texto negro sobre relleno rojo, como ya hace
  `marock-killswitch`.
- `--marock-muted` sustituye en la práctica al `#9A9996` de `brand.md`
  (7.37:1); ambos pasan AA, pero debe quedar **uno**. El canónico es el
  del código, `#9E9E9E`, y `brand.md` se corrige en su momento.
- Los grises de la variante *architecture* del fondo — rejilla
  `(10,24,28)` = `#0A181C`, marco `(0,55,64)` = `#003740`, fondo
  `(2,6,8)` = `#020608` — son tintes del acento para ese activo
  concreto, no tokens de interfaz. No se reutilizan en GUI.
- **Proporción orientativa:** ≈ 92 % negro/neutros, ≈ 6 % blanco y gris
  de texto, ≤ 2 % acento + señales. Si una pantalla se ve «cian», sobra
  acento; si se ve «de colores», las señales están decorando, y las
  señales nunca decoran: significan estado.
- Tema oscuro por defecto en todas partes. No hay tema claro de marca;
  documentos impresos usan negro sobre blanco con el ML en su versión
  de wordmark y el acento reducido a una línea (ver §9.5).

### 4.3 Semántica de color (vinculante)

| Color | Significa | Nunca significa |
|---|---|---|
| Cian | Activo, seleccionado, foco, «esto es Marock» | «Seguro», «protegido», «verificado» |
| Verde | Estado verificado/protegido **con evidencia en esa sesión** | «Probablemente bien», marketing, «premium» |
| Ámbar | Aviso, experimental, degradado, acción que exige atención | Decoración, «pro» |
| Rojo | Peligro, pánico, duress, alerta crítica, acción destructiva | Urgencia comercial, oferta, «importante» genérico |
| Gris | Secundario, desconocido, no comprobado, deshabilitado | — |

Reglas que salen de la tabla:

- **Desconocido no es verde.** Si un estado no se pudo comprobar (agente
  caído, sin evidencia, modo no confirmado), se pinta gris o ámbar con
  texto explícito («no comprobado»), jamás verde por defecto.
- **El color nunca va solo:** cada estado lleva icono y/o texto. Rojo y
  verde no se distinguen para todo el mundo; la palabra «Peligro» o
  «Verificado» sí.
- El distintivo **experimental** es ámbar con borde y texto
  `0.3.0-experimental`, visible junto al titular en web/caja/descarga,
  no una nota al pie.

## 5. Tipografía

### 5.1 Dos sistemas, no uno

1. **Letra dibujada (marca):** ML y `MAROCK LINUX` son trazos de código
   (§3). Nunca se componen con una fuente, ni siquiera «parecida».
2. **Letra de interfaz y texto:** fuente del sistema. Marock no descarga
   fuentes web en el sistema operativo (sería una petición de red y un
   vector de fingerprinting en un OS de privacidad) y no incrusta fuentes
   propietarias.

Pila objetivo para GUI/web/documentos — a verificar contra el
`fontconfig` real de la imagen antes de afirmar qué viaja dentro:

```css
--marock-font-ui: "Adwaita Sans", Cantarell, "Noto Sans",
                  "DejaVu Sans", system-ui, sans-serif;
--marock-font-mono: "Adwaita Mono", "DejaVu Sans Mono",
                    ui-monospace, monospace;
```

- **Monoespaciada** para lo que se compara carácter a carácter: hashes,
  huellas, códigos de presencia, rutas, comandos, versiones. Nunca para
  párrafos.
- **Números tabulares** donde se alineen cifras (porcentajes de Tor,
  contadores, tamaños): si la fuente no los da, monoespaciada.
- Español primero en interfaz y soporte; inglés en docs de desarrollo.
  La pila debe cubrir á é í ó ú ñ ü ¡ ¿ « » — sin glifos de sustitución.

### 5.2 Escala

Base 4 px. Tamaños de GUI tomados de lo que las apps ya usan
(11/15/20/26), ordenados:

| Rol | Tamaño / peso | Interlineado | Uso |
|---|---|---|---|
| Caption | 11 px regular | 1.35 | Subtítulo de headerbar, notas, metadatos |
| Body | 14–15 px regular | 1.45 | Texto de interfaz, listas, ajustes |
| Body fuerte | 15 px bold | 1.4 | Nombre de perfil/identidad, fila principal |
| Título de app | 20 px bold | 1.25 | Título dentro de ventana |
| Título mayor | 26 px bold | 1.2 | Control Center, bienvenida |
| Display | 32–44 px bold | 1.1 | Solo web/documento; en GUI, excepcional |
| Wordmark | Tracking +0.35 em, mayúsculas | — | Solo lockups; nunca titulares largos |

- Mínimo legible: 11 px solo para metadatos; nada importante por debajo
  de 14 px. El estado experimental y los límites no van en caption.
- Mayúsculas con tracking solo en wordmark y etiquetas cortas
  (`EXPERIMENTAL`, `SECURE MODE`); nunca en frases de aviso.
- Longitud de línea en documentos/web: 60–75 caracteres. En GUI, el
  texto en español manda: diseñar para la cadena larga (ES suele crecer
  frente a EN) y probar con escala de texto 100 % y 200 %.

## 6. Grilla y espaciado

### 6.1 Unidad y ritmo

- **Unidad base: 4 px.** Espaciados permitidos: 4, 8, 12, 16, 24, 32, 48.
  Nada de 7, 13 o 19 «a ojo».
- Padding de tarjeta: 12 px (lo que ya usan las apps) o 16 px en
  superficies premium/documento. Padding de botón: 6×14 px.
- Radio: 6 px controles, 8–10 px tarjetas, 13 px baldosa de icono
  (64×64). Sin radios «pastilla» salvo interruptores del sistema.
- Bordes: 1 px `--marock-border`; 2 px solo para foco y tarjeta activa
  (borde cian, como `.card-active` actual).
- **Sin sombras, sin cristal (glass), sin degradados.** La jerarquía sale
  de superficie (`#000` → `#0D0D0D`/`#111` → `#1C1C1C`), borde y espacio.
  Un degradado en Marock es un error de diseño, no un adorno.
- Foco de teclado: contorno cian de 2 px con desplazamiento de 2 px,
  siempre visible; nunca `outline: none` sin sustituto.

### 6.2 Grillas por superficie

| Superficie | Grilla |
|---|---|
| Icono | Lienzo 64×64, baldosa inset 2, radio 13, trazo 4.5 (5.5 en ML y diagonales de peligro), un solo acento |
| Fondo 3840×2160 | ML centrado; variante *architecture*: rejilla cada 240 px, marco inset 72 px, trazo 3 px |
| App GNOME | Headerbar `#111` con borde inferior 1 px; contenido en tarjetas 12 px; una columna salvo listas maestro-detalle |
| Web/landing | 12 columnas, canal 24 px, ancho de texto ≤ 75ch, márgenes ≥ 24 px móvil / 48 px escritorio |
| Documento A4/A5 | Márgenes ≥ 18 mm, rejilla de 4 mm, cabecera con wordmark y línea cian de 0.5 mm |
| Etiqueta USB | ML ≥ 8 mm, wordmark, versión y `EXPERIMENTAL` en ámbar; nada más compite |

### 6.3 Movimiento

- Animaciones de 120–180 ms, *ease-out*, solo para cambio de estado
  (abrir tarjeta, confirmar acción). Sin parallax, sin flotación
  decorativa, sin parpadeo de alerta (el rojo fijo + texto ya alerta).
- Respetar el ajuste del sistema de reducir/desactivar animaciones:
  si GNOME las apaga, Marock no las fuerza. (Que las animaciones
  funcionen en el hardware objetivo es evidencia pendiente, no un
  claim de esta página.)

## 7. Iconografía

Sistema ya existente en `make-icons.py`; esta es su norma escrita:

- Baldosa negra con borde blanco 2.5 y radio 13; glifo blanco de trazo
  4.5, extremos y uniones redondos; **un** acento por icono: cian, o
  rojo de marca solo en duress, killswitch y anti-stingray.
- Metáforas actuales (no cambiar sin motivo): ML = Control Center;
  tres nodos = red por app; triángulo de aviso = duress; candado =
  cifrado; muro de ladrillo = firewall/Anti-Chupón; símbolo de power =
  killswitch; USB = persistencia; cámara tachada = privacidad;
  dos figuras = perfiles; antena tachada = anti-stingray; globo con
  meridianos = Tor (**sin cebolla**); etiqueta = metadatos; llave =
  contraseñas; escudo con check = verificación; flecha circular =
  actualizaciones (sin afirmar «firmadas» mientras no exista clave de
  release: ver §11); arco de entrada = bienvenida; trituradora =
  borrado seguro.
- El escudo y el candado son metáforas de función, **no** garantías:
  ningún icono promete por sí solo que algo esté cifrado o verificado;
  el estado lo dice el texto de la app con su evidencia (§11).
- Icono nuevo = glifo nuevo en `make-icons.py` + regeneración + prueba
  de bytes. Nada de SVG pegado de fuera, nada de `<text>` en el SVG
  (dependería de fuentes), nada de emoji como icono de interfaz.
- Deuda conocida: Identidades reutiliza hoy el icono de Perfiles
  (`Icon=marock-profiles`) y el autostart de bienvenida usa
  `security-high` del tema. Ambos rompen el sistema y deben pasar a
  glifos ML propios; hasta entonces no se afirma «iconos propios en
  todo».

## 8. Fondos y pantalla de bloqueo

Variantes definidas en `make-wallpaper.py` (3840×2160, PNG sin metadatos):

| Variante | Archivo | Uso |
|---|---|---|
| classic | `marock-ml.png` | Defecto en ambos modos; bytes históricos estables |
| minimal | `marock-ml-minimal.png` | Más negro, ML menor |
| stealth | `marock-ml-stealth.png` | Solo ML atenuado: discreción en público |
| architecture | `marock-ml-architecture.png` | Rejilla y marco técnicos sutiles |
| lockscreen | `marock-ml-lockscreen.png` | ML gris bajo; reloj/desbloqueo sobre negro |

- Idénticas en todas las instalaciones (§2): elegir variante es lo
  único que varía, y aun así conviene el defecto común en contextos
  donde destacar sea un riesgo. *Stealth* reduce contraste; **no** hace
  invisible a nadie ni se vende como anonimato.
- Solo classic viaja hoy en el rootfs. Afirmar «5 fondos incluidos»
  exige empaquetar y probar las cinco en la imagen, no solo en el
  generador.
- Nada de fondos fotográficos, paisajes ni arte generado: el vacío
  negro es la identidad y además no filtra gustos ni origen.

## 9. Superficies

### 9.1 Arranque (GRUB)

Texto blanco sobre negro, sin tema gráfico pesado que retrase o rompa el
arranque. Entradas con los nombres exactos de `brand.md`
(**Marock Linux (Normal Mode)**, **Marock Linux (Secure Mode)**,
**Marock First-Boot Setup**) y timeout de 10 s con Normal por defecto,
como exige el producto. El menú no promete lo que el modo no ha probado:
si una entrada es *fallback* sin verificación de firma, lo dice en su
propio texto, como ya hace la entrada de rescate actual.

### 9.2 Instalador / primer arranque (TTY)

El asistente TTY es interfaz de marca aunque sea texto: cabecera
`MAROCK LINUX` + línea de separación, pasos numerados, destructivo en
rojo con la palabra exacta que hay que teclear (`BORRAR` / `CREATE`)
destacada, y límites dichos antes de la acción, no después. Sin arte
ASCII decorativo que oculte información.

### 9.3 GNOME y apps

- Carpeta «Marock» con las apps, iconos ML propios (§7), tema oscuro,
  fondo classic por defecto en Normal y Secure.
- Cada app: headerbar `#111`, título 15 px, subtítulo 11 px gris,
  tarjetas `#0D0D0D`/`#111` con borde `#333`, acento cian solo en
  activo/selección/foco.
- Los interruptores de privacidad muestran estado **comprobado** o
  «no comprobado» (§4.3); un interruptor en verde sin evidencia del
  agente es un bug visual y de honestidad a la vez.
- Códigos de presencia y hashes en monoespaciada, grandes y copiables
  solo donde el diseño de seguridad lo permite; nunca en notificaciones
  (ver `brand.md`: la notificación es aviso sin código).

### 9.4 Web, landing y tienda

- Hero: ML o wordmark, tagline, distintivo ámbar
  `0.3.0-experimental` junto al titular y enlace visible a límites
  conocidos. CTA honesto: «Descargar experimental», no «Descargar
  ahora» a secas si eso sugiere producto terminado.
- Capturas reales de la versión que se ofrece, con versión y modo en el
  pie. Nada de *mockups* que enseñen funciones no presentes en la
  imagen, y nada de fotos de hardware ajeno como si fuera prueba
  propia.
- Precio, si lo hay: desglose por medio físico, provisionado, soporte y
  fondo de auditoría (`brand.md`), nunca «valor» mágico ni sello de
  «premium» como justificación.

### 9.5 Impreso, caja y etiqueta USB

- Negro sobre blanco o blanco sobre negro; el ML en negro solo aparece
  como wordmark/tinta única en documento, nunca como «versión clara»
  de la marca para pantalla.
- En la cara principal: ML, `MAROCK LINUX`, versión exacta,
  `EXPERIMENTAL` en ámbar, aviso de no afiliación con Tails/Tor y el
  hecho de que no hay recuperación de contraseña. Si no cabe, sobra
  marketing, no sobra el aviso.
- La etiqueta no lleva número de serie que identifique al comprador ni
  código que enlace la unidad con una persona.

## 10. Accesibilidad

- Contraste AA mínimo (4.5:1 texto normal, 3:1 texto grande e iconos
  esenciales) con los tokens de la §4; el par peligro/negro ya está
  resuelto con token de texto propio.
- Estado nunca solo por color (§4.3); foco siempre visible (§6.1);
  objetivos táctiles/de clic ≥ 40 px en acciones principales.
- Funciona en escala de grises: ML, iconos y estados se distinguen por
  forma y texto. Prueba obligatoria antes de publicar un activo.
- Texto al 200 % sin recortes en español; cadenas largas probadas en
  headerbar y botones destructivos.
- Sin parpadeos, sin movimiento forzado (§6.3), sin sonido como único
  canal de alerta.

## 11. Claims honestos: lo que el diseño no puede decir

El diseño también afirma: un sello, un check verde o un escudo dorado
dicen «esto está garantizado» aunque el texto calle. Por eso esta tabla
vincula a arte igual que a copy. Detalle y reemplazos completos en
`brand.md` §«Prohibited claims»; aquí, la versión visual:

| Nunca dibujar/escribir | En su lugar |
|---|---|
| «Stable», «production-ready», nota «10/10» o medidor de seguridad | Distintivo ámbar `0.3.0-experimental` + enlace a `grietas.md` |
| Sello «auditado/certificado», laurel, medalla, escudo dorado | «Auditorías internas; auditoría externa pendiente» |
| «Premium» como prueba de valor o de seguridad, precio como prestigio | Desglose de costes reales (§9.4) |
| Check verde permanente en logo/hero («protegido») | Verde solo para estado verificado en sesión, con texto |
| «Arranque totalmente cifrado» con candado cerrado | «BOOT/SYSTEM LUKS2; stub ESP en claro hasta cadena MOK probada» |
| «Descarga firmada/verificada» con sello | «SHA-256 detecta corrupción; releases sin firmar aún» |
| «Más anónimo que Tails», silueta con capucha, ojo que todo lo ve | Base Tails nominativa + límites; sin imaginería de anonimato |
| «Bloquea stingrays» con antena prohibida como garantía | «Corta WWAN y avisa heurísticamente de evil twins» |
| Cámara/micrófono/GPS tachados como «off por defecto» general | Estado comprobado por sensor en la app; hoy solo Bluetooth off al arrancar |
| Landlock o cualquier mecanismo no presente en el código | Solo mecanismos con código y evidencia citada |
| Captura o foto que simule prueba en hardware no realizada | Captura real con versión/modo, o ninguna |
| Comparativa donde Marock gana en todo | Tabla con filas donde Marock pierde hoy (madurez, auditoría, firma) |

Escalera de evidencia visual (de `brand.md`): diseñado →
implementado y probado en unit/QEMU → probado en hardware objetivo →
auditado externamente. El arte no puede vestir un peldaño con la ropa
del siguiente: nada de insignias de «verificado en hardware» por pasar
tests, ni de «auditado» por muchas revisiones internas.

## 12. Deuda actual y puertas de aceptación

Conocido y pendiente; esta página no lo da por hecho:

- [ ] `brand.md` no declara el acento cian `#00E5FF` ni los tokens de
      superficie/borde; unificar documentos y código en los tokens §4.
- [ ] Dos grises secundarios (`#9A9996` doc / `#9E9E9E` código) y dos
      juegos de señales (marca/GUI) conviven; migrar a token único por
      rol, con regeneración y pruebas de bytes.
- [ ] Icono propio para Identidades (hoy reutiliza Perfiles) y para el
      autostart de bienvenida (hoy `security-high`).
- [ ] Empaquetar y probar en imagen las variantes de fondo minimal,
      stealth, architecture y lockscreen; hoy solo viaja classic.
- [ ] Verificar la pila tipográfica contra el `fontconfig` real de la
      imagen y fijar la que viaja; no afirmar fuentes no comprobadas.
- [ ] Evidencia en hardware objetivo (Lenovo, Normal y Secure):
      fondo, bloqueo, carpeta Marock, animaciones y estados de las
      apps fotografiados en la misma sesión que se afirme.
- [ ] Cadenas de arranque idénticas entre ISO e imagen instaladora,
      con los nombres exactos de `brand.md`.

Puerta para decir «sistema aplicado»: tokens únicos en código, activos
regenerados byte a byte, contraste y escala de grises comprobados,
capturas reales de ambos modos y distintivo experimental presente en
toda superficie comercial. Hasta entonces, esto es la especificación
premium de Marock: precisa, original, código-dibujada — y experimental,
dicho en ámbar y en grande.

## Apéndice: tokens en CSS (especificación)

```css
:root {
  --marock-black: #000000;
  --marock-surface: #111111;
  --marock-surface-2: #0d0d0d;
  --marock-hover: #1c1c1c;
  --marock-border: #333333;
  --marock-white: #ffffff;
  --marock-muted: #9e9e9e;
  --marock-accent: #00e5ff;
  --marock-accent-dim: #00333d;
  --marock-danger: #e01b24;
  --marock-danger-text: #ff5252;
  --marock-warn: #f5c211;
  --marock-warn-text: #ffb300;
  --marock-ok: #2ec27e;
  --marock-ok-text: #3ddc84;
  --marock-stealth: #262626;

  --marock-font-ui: "Adwaita Sans", Cantarell, "Noto Sans",
                    "DejaVu Sans", system-ui, sans-serif;
  --marock-font-mono: "Adwaita Mono", "DejaVu Sans Mono",
                      ui-monospace, monospace;

  --marock-space-1: 4px;
  --marock-space-2: 8px;
  --marock-space-3: 12px;
  --marock-space-4: 16px;
  --marock-space-6: 24px;
  --marock-space-8: 32px;
  --marock-space-12: 48px;

  --marock-radius-control: 6px;
  --marock-radius-card: 10px;
  --marock-radius-icon: 13px; /* sobre lienzo 64x64 */
}
```

En GTK, los mismos valores como `@define-color marock-accent #00e5ff;`
etc. Hoy cada app repite sus hex en su CSS embebido; extraerlos a un
único archivo de tokens compartido es trabajo de código pendiente, no
algo que este documento ya haya hecho.
