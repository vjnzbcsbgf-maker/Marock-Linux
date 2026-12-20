# Marock Linux — Sistema de iconos GUI (auditoría + especificación)

> **Arte 3/10.** Este documento audita los iconos que hoy embarca la GUI y
> fija la especificación coherente para completarlos. Es una especificación,
> no una afirmación de que ya está implementada: cada hueco encontrado se
> marca como tal y la migración (§9) es trabajo futuro. Marock sigue siendo
> **0.3.0-experimental** (`brand.md`); nada de lo aquí escrito es evidencia
> de hardware ni cambia ese estado.
>
> Regla de origen, sin excepciones: **todo icono Marock es código-dibujado**
> —paths SVG escritos a mano en `apps/tools/make-icons.py`, reproducibles
> byte a byte—. Nada de generación de imágenes por IA, nada de trazar
> rásters, nada de fuentes de iconos externas ni de assets descargados.

## 1. Auditoría del estado actual

### 1.1 Lo que existe (verificado en el árbol)

| Pieza | Estado |
|---|---|
| Generador | `apps/tools/make-icons.py`: diccionario `ICONS` (17 glifos) + plantilla única. Determinista (sin timestamps, LF, orden alfabético), `--check` pasa hoy sobre el árbol. |
| Iconos embarcados | 17 SVG en `apps/rootfs/usr/share/icons/hicolor/scalable/apps/`, 525–645 B cada uno. Canvas 64×64, baldosa negra `#000000` con borde blanco 2.5 y `rx=13`, glifo blanco de trazo 4.5 con extremos redondos, un acento cian `#00e5ff` (rojo `#e01b24` en duress/killswitch/stingray). Sin `<text>`, sin `<image>`, sin referencias externas: no dependen de fuentes instaladas. |
| Cobertura `.desktop` | 19 entradas (18 Marock + override `org.boum.tails.PersistentStorage`) y las 19 resuelven a un SVG embarcado. `tests/apps/test_icons.py` fija cobertura, paleta, ausencia de texto/externos, distinción entre iconos y reproducibilidad del generador. |
| Tema | `icon-theme='Adwaita'` en dconf; los iconos viven en `hicolor/scalable/apps`, el fallback freedesktop que todo tema hereda, así que `Icon=marock-*` resuelve sin tema propio. Carpeta GNOME «Marock» definida en `00-marock` con las 19 entradas. |
| Licencia | SPDX GPL-3.0-or-later en generador y en cada SVG. Correcto. |

Esto es una base buena y poco común: un solo generador, un solo estilo,
tests que lo protegen. Los problemas no son de estilo base, son de
**cobertura, semántica y coherencia con `brand.md`**.

### 1.2 Huecos de cobertura (P1)

1. **Identidades no tiene icono propio.** `marock-identities.desktop` usa
   `Icon=marock-profiles` y la ventana hace `set_icon_name("marock-profiles")`.
   En la carpeta Marock, Perfiles e Identidades se ven idénticos: el usuario
   no puede distinguirlos sin leer el nombre. Además la metáfora actual de
   Perfiles (dos figuras humanas) describe *personas*, no perfiles de
   seguridad — es, en realidad, el icono de Identidades puesto en la app
   equivocada.
2. **Backup no tiene icono ni entrada.** El Control Center tiene 9 páginas
   (`dashboard, firewall, appnet, privacy, encryption, persistence, duress,
   backup, updates`); ocho tienen `.desktop` + icono, `backup` («Backup
   cifrado») no tiene ninguno de los dos. Si algún día gana entrada propia,
   nacerá sin icono salvo que se especifique ahora (§5).
3. **Icono de ventana ausente en 6 de 11 GUI.** Solo `marock-control`,
   `marock-tor`, `marock-profiles`, `marock-stingray` e `marock-identities`
   (con el icono ajeno) llaman `set_icon_name`. `marock-killswitch`,
   `marock-metadata`, `marock-passwords`, `marock-verify`, `marock-welcome`
   y `marock-wipe` no: en el dock/overview y en Alt-Tab pueden caer al icono
   genérico de GTK en vez del suyo, rompiendo la correspondencia
   lanzador↔ventana que el resto del sistema sí mantiene.
4. **Notificaciones con icono de Adwaita.** `notify.py` envía
   `notify-send -i security-high`: es el único icono no-Marock en una
   superficie Marock, y es el mismo para toda alerta (killswitch, stingray,
   duress…), así que no distingue origen ni gravedad. (El checklist de
   `brand.md` aún dice «today three apps share `security-high`»: eso ya no
   es cierto para las apps; queda solo en notificaciones. Actualizar
   `brand.md` es parte de la migración, §9.)
5. **Sin variante simbólica ni de estado.** No hay iconos `-symbolic`
   (16 px, monocromos) para barra superior, menús o botones, ni set de
   estado. En su lugar las GUI usan glifos Unicode de texto —`✓ ⚠ ✗ ✕ ℹ ?`—
   en `marock-welcome` (`STATE_SYMBOL`), `marock-verify` y
   `marock-control`. Esos glifos dependen de la fuente instalada, `⚠` puede
   renderizarse como emoji a color según la pila de fuentes, y su peso
   óptico no casa con el trazo 4.5 del resto. Es el mismo problema que el
   generador evita en los SVG («no `<text>`») reapareciendo dentro de la GUI.
6. **La carpeta «Marock» usa el icono de carpeta de Adwaita.** La primera
   superficie que ve el usuario en el menú de aplicaciones no lleva la
   marca ML. GNOME permite `icon` por carpeta de aplicaciones; no está
   fijado.

### 1.3 Incoherencias de paleta y semántica (P1/P2)

- **El cian no existe en `brand.md`.** La paleta de marca lista negro,
  blanco, rojo `#E01B24`, ámbar `#F5C211`, verde `#2EC27E` y gris `#9A9996`,
  y dice «accent colors are semantic (state), never decorative branding».
  Pero los 17 iconos y todas las GUI usan cian `#00e5ff` como acento de
  marca decorativo, y el wallpaper también. La práctica ya decidió; el
  documento de marca no. O el cian entra en `brand.md` como acento de
  marca, o los iconos incumplen la marca. §4.3 lo resuelve a favor de la
  práctica, con límites.
- **Dos rojos, dos verdes, dos ámbares, dos grises.** Iconos: rojo
  `#e01b24`. GUI (CSS repetido en cada binario): peligro `#ff5252`, ok
  `#3ddc84`, aviso `#ffb300`, atenuado `#9e9e9e`. Marca: `#E01B24`,
  `#2EC27E`, `#F5C211`, `#9A9996`. Tres paletas para los mismos cuatro
  significados. Los valores GUI son en realidad mejores sobre negro
  (contraste §4.3), pero nadie lo ha declarado: cada binario copia su CSS
  y ya hay deriva —`marock-metadata` usa otra escala de grises
  (`#0a0a0a/#1a1a1a/#263238/#2a2a2a/#444444`) y **ningún cian**;
  `marock-identities` no tiene CSS propio; `marock-wipe` y
  `marock-stingray` introducen `#222222`/`#00333d` únicos—.
- **El rojo no significa una sola cosa.** En iconos marca peligro
  (duress, killswitch) pero en stingray convive con cian (dos acentos, el
  único icono así) y la diagonal roja de «prohibido» compite con la
  diagonal cian de «prohibido» en privacy. La barra diagonal debería
  significar siempre lo mismo y con el mismo color (§4.4).
- **`<title>` idéntico en los 17 SVG** («Marock Linux»): inútil para
  accesibilidad y para quien inspeccione el asset. Cada icono debe titularse
  con su función.

### 1.4 Legibilidad a tamaño pequeño (P2)

El canvas es 64 y el trazo 4.5 escala a ≈1.1 px a 16 px: el trazo aguanta,
pero el detalle interior no. A 16–24 px (dock, lista, Alt-Tab) colapsan:
las juntas del muro de firewall (7 líneas interiores), los meridianos de
Tor, los dos puntos del conector USB de persistence, el punto central de
appnet y la segunda figura de profiles. No es un defecto del dibujo a
64 px —a tamaño de menú (64/96) se leen bien—; es que **un solo dibujo no
sirve para todos los tamaños**. La solución estándar freedesktop es la
variante simbólica simplificada (§6), hoy ausente.

### 1.5 Inventario por icono

Metáfora actual y veredicto. «OK» = se mantiene tal cual en la migración.

| Icono | Metáfora | Veredicto |
|---|---|---|
| `marock-control` | Marca ML + barra cian | OK. Es la baldosa de marca; no tocar. |
| `marock-welcome` | Arco + punto clave cian | OK. Distinta y tranquila, como debe ser la bienvenida. |
| `marock-firewall` | Muro de ladrillos, un ladrillo cian | OK a 64; simbólica sin juntas interiores. |
| `marock-appnet` | Tres nodos unidos, centro cian | OK; simbólica sin punto central. |
| `marock-privacy` | Cámara tachada en cian | Metáfora parcial: la página es cámara+mic+GPS+Bluetooth y solo se dibuja la cámara. Aceptable como sinécdoque si la diagonal pasa a ser la «prohibido» estándar (§4.4); no intentar dibujar 4 sensores. |
| `marock-encryption` | Candado, ojo de cerradura cian | OK. |
| `marock-persistence` | USB + punto cian | OK; compartido a propósito con el override de Tails (test lo fija). Simbólica sin puntos del conector. |
| `marock-duress` | Triángulo de aviso, `!` rojo | OK. Único uso legítimo del triángulo en todo el sistema (§4.4). |
| `marock-tor` | Globo con meridianos + punto relay | OK y sin imaginería onion (regla de marca). Simbólica: círculo + un meridiano. |
| `marock-profiles` | Dos figuras, segunda cian | **Reasignar**: describe identidades, no perfiles. Perfiles pasa a deslizadores (§5). |
| `marock-identities` | — (usa profiles) | **Crear** (§5). |
| `marock-stingray` | Torre/antena tachada en rojo, ondas cian | Simplificar: un solo acento. Ondas blancas, diagonal roja estándar. |
| `marock-killswitch` | Símbolo power, vástago rojo | OK. |
| `marock-passwords` | Llave, centro cian | OK. No confundir con encryption (candado): llave≠candado se distingue bien. |
| `marock-wipe` | Trituradora, tira central cian | OK. |
| `marock-verify` | Escudo + check cian | OK. El escudo queda reservado a verificación (§4.4). |
| `marock-metadata` | Etiqueta + ojete cian | OK como icono; su GUI es la que deriva en paleta (§1.3). |
| `marock-updates` | Flecha circular, cabeza cian | OK. |
| `marock-backup` | — (página sin icono) | **Crear** aunque siga sin `.desktop` (§5), para uso en la pestaña/página. |

## 2. Principios

1. **Código-dibujado o no existe.** Todo glifo nace como path en
   `make-icons.py`, revisable en diff. Prohibido: generación por IA, trazar
   rásters, importar paths de otros temas (Adwaita, Papirus…), fuentes de
   iconos, emoji como icono.
2. **Una metáfora por función, una función por metáfora.** Si dos apps se
   parecen, una de las dos está mal dibujada (caso profiles/identities).
3. **El color es semántica, no decoración** —con la única excepción
   declarada del acento de marca cian, limitado en §4.3—.
4. **Nunca solo color.** Todo estado se distingue también por forma
   (check/triángulo/aspa/círculo), para daltonismo y para pantallas
   monocromas.
5. **Determinismo total.** Mismos bytes en cualquier máquina, sin fuentes,
   sin red, sin reloj. `--check` en tests, como hoy.
6. **Honestidad visual.** Ningún icono promete lo que la función no hace:
   sin escudos genéricos de «seguro», sin candados en funciones que no
   cifran, sin imaginería Tor/Tails (regla de marca vigente).

## 3. Geometría (rejilla de construcción)

Se conserva la baldosa actual —es reconocible y ya está en manos del
usuario— y se formaliza:

- **Canvas** 64×64, `viewBox="0 0 64 64"`. Baldosa: rect `x=2 y=2 60×60`,
  `rx=13`, relleno `#000000`, borde `#ffffff` de 2.5. No se toca sin
  cambiar todos los iconos a la vez.
- **Área segura del glifo:** caja 11–53 en ambos ejes (42×42). Ningún trazo,
  contando su grosor, sale de 9–55. El glifo se centra ópticamente en
  (32, 32); las metáforas asimétricas (llave, etiqueta) pueden desplazar
  hasta 2 unidades para compensar masa visual, documentado en el comentario
  del glifo.
- **Trazo principal:** 4.5, `stroke-linecap/linejoin=round`, sin relleno
  salvo puntos de acento. Trazo enfático (diagonal de prohibido, vástago
  de power, `!` de duress): 5.5. Ningún otro grosor salvo el borde de
  baldosa (2.5) y la marca ML (5.5, ya existente).
- **Mínimos:** hueco entre trazos paralelos ≥4 unidades; rasgo mínimo
  (punto, ojete) Ø≥5.5; longitud de trazo suelto ≥7. Lo que no cumpla esto
  a 64 px no se dibuja: se simplifica la metáfora.
- **Un acento por icono:** exactamente un elemento en color de acento
  (cian o rojo según §4.4), ≤15 % de la tinta del glifo. Stingray es la
  única violación actual y se corrige en la migración.
- **Sin texto.** Ni `<text>` ni letterforms salvo la marca ML de
  `marock-control`, que ya es path.

## 4. Color

### 4.1 Tokens únicos

Una sola tabla para iconos, GUI y marca. Los valores GUI actuales se
adoptan como tokens de texto/estado porque su contraste sobre negro es
mejor que el de los valores de marca; los de marca quedan para superficies
grandes (impresión, web) donde el contraste manda menos.

| Token | Valor | Uso |
|---|---|---|
| `black` | `#000000` | Baldosa, fondo GUI |
| `white` | `#ffffff` | Glifo, texto primario |
| `accent` (cian Marock) | `#00e5ff` | Acento de marca en iconos; foco/enlace en GUI |
| `danger-icon` | `#e01b24` | Solo glifo de peligro a tamaño ≥32 px |
| `danger` | `#ff5252` | Texto/icono de peligro en GUI, estado bad |
| `warn` | `#ffb300` | Estado warn |
| `ok` | `#3ddc84` | Estado ok/verificado |
| `muted` | `#9e9e9e` | Texto secundario, estado unknown |
| `surface` | `#111111` | Superficie GUI |
| `border` | `#333333` | Bordes GUI |

Quedan fuera de paleta los grises únicos de metadata/wipe/stingray
(`#0a0a0a`, `#1a1a1a`, `#263238`, `#2a2a2a`, `#444444`, `#222222`,
`#00333d`): la migración los sustituye por `surface`/`border`/`black`.

### 4.2 Contraste (calculado, sobre `#000000`)

| Color | Ratio | Lectura |
|---|---|---|
| `#ffffff` | 21.0:1 | — |
| `#00e5ff` | 13.65:1 | Acento legible incluso a 16 px |
| `#ffb300` | 11.7:1 | — |
| `#3ddc84` | 11.77:1 | — |
| `#9e9e9e` | 7.84:1 | Texto secundario OK (≥4.5) |
| `#ff5252` | 6.58:1 | Peligro en texto OK |
| `#e01b24` | 4.35:1 | **Solo glifo grande**, nunca texto ni icono <32 px: por eso existe `danger` |

### 4.3 El cian, declarado

El cian `#00e5ff` pasa a ser **acento de marca oficial** (iconos, wallpaper,
foco GUI) y `brand.md` debe recogerlo en su tabla de colores en la
migración. Su uso decorativo se limita a: un elemento por icono (§3),
línea/punto de la marca ML y estados de foco. Nunca como fondo de baldosa,
nunca tiñendo el glifo entero, nunca como color de estado (para eso están
`ok/warn/danger`).

### 4.4 Semántica de acento y formas reservadas

- **Cian** = función normal Marock. Es el acento por defecto.
- **Rojo** (`danger-icon`) = la función misma es destructiva o de
  emergencia: duress, killswitch, stingray. Ninguna otra app lo usa, y
  ninguna app roja usa además cian.
- **Diagonal de prohibido:** de (15,51) a (49,15), trazo 5.5, siempre en el
  color de acento de la app (cian en privacy, rojo en stingray). Significa
  «esto queda desactivado/bloqueado» y nada más.
- **Triángulo de aviso:** solo duress en iconos de app; en estados, solo
  `warn` (§6.2). No usarlo como decoración.
- **Escudo:** solo verify. **Candado:** solo encryption y, como elemento
  secundario, backup. **Power:** solo killswitch. **Globo:** solo Tor.
  Reutilizar una forma reservada en otra app exige cambiar esta sección
  primero.

## 5. Iconos nuevos y reasignados (especificación de dibujo)

Paths orientativos sobre la rejilla §3; el dibujo final se ajusta en el
generador y se revisa en contact sheet (§8) antes de embarcar.

- **`marock-identities`** — identidad aislada en su compartimento: baldosa
  interior redondeada (rect 16,14 32×36, `rx=6`, blanco) con figura mínima
  dentro (cabeza círculo Ø9 en (32,28), hombros arco) y punto cian en la
  esquina inferior del compartimento como «sello» de la vault. Se distingue
  de profiles porque hay *una* figura *encerrada*, no dos sueltas.
- **`marock-profiles`** (redibujo) — perfiles de seguridad como tres
  deslizadores horizontales (líneas y=22/32/42 de x=15 a 49) con mandos
  circulares Ø9 en x=38/24/42; el mando central en cian. Lee como «niveles
  ajustables», que es lo que la app hace (Normal/Blindado/Lockdown…).
  La metáfora de dos figuras se retira; no se reasigna a identities para
  no arrastrar la confusión de quien ya la vio en Perfiles.
- **`marock-backup`** — caja de archivo (rect 14,24 36×26) con tapa
  (línea y=24 extendida a 12–52) y punto cian de sello en (32,37); sin
  flecha circular (reservada a updates) y sin candado grande (reservado a
  encryption): el cifrado del backup lo dice el punto-sello y el nombre.
- **`marock-folder`** — marca ML sobre baldosa sin barra cian inferior
  (para no confundirse con Control Center en la misma carpeta), para la
  carpeta GNOME «Marock» vía clave `icon` de app-folders. Si la versión de
  GNOME del objetivo ignora esa clave, se documenta y se deja el icono de
  Adwaita: no se parchea GNOME por un icono.

## 6. Variantes

### 6.1 Simbólica (`-symbolic`, 16 px)

Para barra superior, botones, menús y cualquier contexto ≤24 px.

- Canvas 16×16, **sin baldosa**, glifo monocromo en `currentColor`
  (convención freedesktop/GNOME: el tema tiñe), trazo equivalente a 1.5 px
  a ese tamaño, formas simplificadas según §1.4 (firewall = muro sin
  juntas; tor = círculo + meridiano; persistence = USB sin puntos;
  appnet = tres nodos sin centro; profiles = dos deslizadores).
- Se genera desde el mismo `make-icons.py` (segundo diccionario
  `SYMBOLIC`), a `hicolor/scalable/apps/marock-<func>-symbolic.svg`.
  Solo para apps que de verdad aparecen a tamaño pequeño (control,
  killswitch, tor, privacy, firewall, stingray, duress, updates); no se
  dibujan 17 simbólicas por completismo.
- La diagonal de prohibido y el rojo no existen en simbólica: el color lo
  pone el contexto y la forma ya dice «bloqueado».

### 6.2 Estado (`marock-state-*`)

Sustituye los glifos Unicode `✓ ⚠ ✗ ✕ ℹ ?` de welcome/verify/control.

| Nombre | Forma | Color GUI |
|---|---|---|
| `marock-state-ok` | Check en círculo | `ok` |
| `marock-state-warn` | Triángulo con `!` | `warn` |
| `marock-state-bad` | Aspa en círculo | `danger` |
| `marock-state-info` | `i` (punto + vástago, path) en círculo | `accent` |
| `marock-state-unknown` | `?` como path en círculo punteado | `muted` |

Canvas 16, trazo 1.5, en `hicolor/scalable/status/`. En GUI se cargan con
`Gtk.Image.new_from_icon_name` y se tiñen por CSS/clase, nunca como texto.
Forma y color redundantes (§2.4): ok/bad/info/unknown comparten círculo y
se distinguen por el interior; warn se distingue ya por el contorno.

### 6.3 Notificaciones

`notify.py` deja `security-high`: icono = el de la app que alerta
(`marock-killswitch`, `marock-stingray`, `marock-duress`…) y, para alertas
sin app, `marock-control`. La urgencia la sigue llevando `-u`, no el icono.

## 7. Nomenclatura y ubicación

- App: `marock-<función>.svg` en `hicolor/scalable/apps/`, donde
  `<función>` es el sufijo del `.desktop` y del binario. Sin excepciones
  tipo identities→profiles: si hay `.desktop`, hay icono homónimo.
- Simbólica: `marock-<función>-symbolic.svg`, mismo directorio.
- Estado: `marock-state-<estado>.svg` en `hicolor/scalable/status/`.
- `Icon=` en `.desktop` y `set_icon_name` en ventana: siempre el nombre de
  tema, nunca ruta ni extensión (contrato ya fijado por tests).
- `<title>` de cada SVG: `Marock <Función>` (p. ej. «Marock Identidades»),
  no el genérico actual.
- Nada de PNG por tamaños: SVG escalable único por variante. Si algún
  consumidor futuro exige PNG (instalador, web), se rasteriza desde el SVG
  en build, no se commitea el ráster.

## 8. Generador y tests (contrato)

`apps/tools/make-icons.py` sigue siendo la única fuente. Extensiones
previstas, sin romper el contrato de determinismo:

1. Diccionarios `ICONS` (app), `SYMBOLIC` y `STATE`; plantilla por variante;
   `--check` cubre los tres conjuntos y también detecta SVG huérfanos en
   disco que ya no estén en el generador.
2. Primitivas compartidas como constantes (diagonal de prohibido, punto de
   acento, círculo de estado) para que la forma reservada sea literalmente
   el mismo path en todos los iconos.
3. Modo `--contact-sheet` (solo desarrollo, no embarca): rasteriza todos
   los iconos a 16/24/32/64/128 px sobre negro y sobre blanco en una sola
   imagen para revisión visual. Requiere un rasterizador SVG del sistema
   (`rsvg-convert` o equivalente); si no está, falla con mensaje claro y
   no genera nada a medias.

Tests a añadir en `tests/apps/test_icons.py` (los actuales se mantienen):

- **Paridad ventana↔lanzador:** toda GUI con `.desktop` llama
  `set_icon_name` con su propio icono (cierra el hueco §1.2.3 por test, no
  por memoria).
- **Sin glifos de estado en texto:** ningún binario GUI contiene
  `✓ ⚠ ✗ ✕ ℹ` como símbolo de estado.
- **Notificaciones:** `notify.py` no referencia `security-high` ni iconos
  ajenos a `marock-*`.
- **Paleta cerrada:** los colores de cualquier SVG ⊆ tokens §4.1; rojo solo
  en {duress, killswitch, stingray}; un solo acento por icono (cian XOR
  rojo, nunca ambos).
- **Geometría:** coordenadas del glifo dentro del área segura §3 (parseo de
  paths/primitivas, aproximación conservadora basta).
- **Título propio** por icono y distinto entre iconos.
- **Reproducibilidad** de las tres variantes, como hoy la de apps.

La revisión visual en contact sheet a 16 px es puerta de aceptación de
cualquier glifo nuevo o redibujado: si a 16 px no se distingue de sus
vecinos de carpeta, no entra, aunque a 64 px sea precioso. La verificación
en GNOME real (Lenovo) sigue siendo la evidencia que cuenta para dar el
sistema por bueno en hardware; el contact sheet no la sustituye.

## 9. Migración (orden sugerido, trabajo futuro)

1. `marock-identities` nuevo + `marock-profiles` redibujado + actualizar
   `.desktop`/ventana de identities. (El hueco más visible para el usuario.)
2. `set_icon_name` en las 6 GUI que no lo llaman + test de paridad.
3. `notify.py`: icono por app alertante; corregir la línea obsoleta de
   `security-high` en el checklist de `brand.md` y añadir el cian a su
   tabla de colores.
4. Set de estado §6.2 y sustitución de glifos Unicode en
   welcome/verify/control + test.
5. `marock-backup` (y su uso en la página del Control Center);
   `marock-folder` + clave `icon` en dconf, verificada en GNOME real.
6. Stingray a un solo acento; `<title>` propios; tokens §4.1 en el CSS de
   las GUI (sustituir grises únicos de metadata/wipe/stingray y dar CSS a
   identities o heredar el común).
7. Simbólicas §6.1 solo para las apps que aparezcan a ≤24 px, cuando esa
   superficie exista (barra superior/menús), no antes.

Cada paso es un cambio pequeño con su test; ninguno exige tocar el resto
del sistema ni reflash para validarse fuera de la imagen (contact sheet +
tests), salvo el 5 (carpeta) y la comprobación final en el Lenovo.

## 10. Límites honestos

- Esta auditoría es del árbol fuente, no de una sesión GNOME en hardware:
  que `Icon=marock-*` resuelva en la imagen CI #29 y se vea bien en el
  Lenovo es evidencia que aún debe recogerse en la próxima prueba física,
  junto al resto de la GUI.
- El sistema de iconos no aporta seguridad: un icono bonito no verifica
  nada. Su trabajo es que el usuario encuentre la herramienta correcta y
  no confunda Perfiles con Identidades ni una alerta de killswitch con una
  genérica. Eso, en una GUI de seguridad, ya es bastante.
- Adwaita sigue siendo el tema del resto del escritorio (apps upstream);
  Marock no debe redibujar iconos de terceros ni imitar los de Tails/Tor.
