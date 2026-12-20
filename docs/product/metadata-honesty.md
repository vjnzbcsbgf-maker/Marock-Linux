# Marock — Honestidad del limpiador de metadatos (`marock-metadata`)

> Frente 6.2/60, 2026-12-19. Alcance: auditoría de
> `apps/rootfs/usr/local/bin/marock-metadata` (1.111 líneas, GUI Gtk3 + CLI),
> sus tests (`tests/apps/test_metadata.py`) y los claims que lo rodean.
> Solo se creó este archivo; no se tocó código ni se hizo push.
> Estado: 0.3.0-experimental. Nada de esto autoriza «stable» ni
> «limpieza garantizada».

## 0. Veredicto

La herramienta tiene una base honesta (ver §2), pero su frase central —
**«verificado limpio»** — hoy no es verdad en general. La verificación
re-inspecciona la salida **con el mismo inspector que tiene los puntos
ciegos**: todo lo que el inspector no sabe ver, la limpieza puede dejarlo
y aun así declarar éxito. Peor: hay exclusiones explícitas
(`icc`, `pdf-revisions`, `unknown`) que convierten hallazgos reales en
«verificado limpio», y formatos declarados como soportados (EPUB) cuyo
metadato principal ni se inspecciona ni se limpia.

Hasta cerrar los P0 de §6, el claim honesto máximo es:

> «Quita los metadatos que sabe detectar en JPEG/PNG/GIF/PDF/Office/
> MP3/FLAC/WAV y avisa de los que quedan **de esa lista**. No garantiza
> que el archivo esté limpio ni anonimiza el contenido.»

## 1. Método y evidencia

- Lectura completa del binario y de los tests.
- Suite existente ejecutada: **29 tests, OK** (`python3 -m unittest
  tests.apps.test_metadata`). Cubren el camino feliz de cada formato
  puro, copia por defecto, `--in-place`, symlink rechazado, error
  honesto sin exiftool (mock) y CLI/desktop. No cubren ninguno de los
  huecos de §4–§5: los archivos sintéticos de los tests solo contienen
  los metadatos que el inspector ya conoce.
- **Sondas adversariales independientes** (archivos sintéticos propios,
  fuera de los tests): cada fila de §4 marcada [sonda] se reprodujo
  ejecutando `inspect_bytes`/`clean_bytes`/`clean_file` sobre bytes
  construidos a mano y comprobando si el dato identificador sobrevivía
  y si el resultado se habría declarado `verified_clean`.
- `exiftool` **no está instalado en esta VM** y **no aparece en ninguna
  lista de paquetes del repo** (grep en `apps/`, `build/`, `scripts/`,
  `rootfs/`, `.github/`): solo lo nombran el propio binario y la keyword
  `mat2` del `.desktop`. Si la base Tails lo trae, no hay evidencia en
  el árbol; hay que verificarlo en la imagen real antes de prometer
  TIFF/WebP/MP4/HEIC. El camino exiftool solo está probado con mock.

## 2. Lo que sí está bien (no romper)

- Detección por **magic bytes**, nunca por extensión.
- Por defecto **no toca el original**: escribe `nombre.clean.ext`;
  `--in-place` es explícito, rechaza symlinks, escribe a temporal en el
  mismo directorio y renombra con `os.replace` (atómico).
- `mtime` de salida normalizado a 2000-01-01 UTC salvo `--keep-time`;
  fechas internas ZIP normalizadas igual; comentario y extra fields
  del ZIP desaparecen al reescribir [sonda].
- Si el formato necesita exiftool y no está, **error claro**; no finge.
- El docstring y la GUI ya declaran límites reales: el contenido no se
  anonimiza (caras, matrículas, texto, marcas de agua, esteganografía),
  PDF solo blanquea `/Info`/XMP sin comprimir con la misma longitud
  (xref válido), ICC se conserva salvo `--drop-icc`, inspección de
  MP4 y similares es superficial.
- GIF: la limpieza elimina **todas** las extensiones salvo Graphic
  Control y NETSCAPE2.0 (incluida Plain Text, que la inspección ni
  reporta [sonda]) — es el formato puro más completo.
- ZIP-Office: sustituye `docProps/{core,app,custom}.xml` y `meta.xml`
  por XML vacío, borra miniaturas, preserva orden y tipo de compresión
  por entrada (el `mimetype` de ODT/EPUB sobrevive si venía bien).

## 3. El problema central: verificación circular [sonda]

`clean_file` calcula:

```python
remaining = [f for f in after
             if severity >= medium
             and f["kind"] not in ("icc", "pdf-revisions", "unknown")]
verified_clean = not remaining
```

Consecuencias reproducidas:

1. **Formato desconocido + exiftool que no hace nada ⇒ «verificado
   limpio».** Un SVG con `<dc:creator>Mario</dc:creator>` se detecta
   como `unknown`, va al motor exiftool; con un runner mock que
   devuelve rc=0 sin tocar el archivo, el resultado es
   `verified_clean=True` con «Mario» intacto en la salida, porque el
   hallazgo `unknown` está excluido. Lo mismo aplica a cualquier
   formato que exiftool no sepa o no quiera limpiar (BMP, MKV, OGG…):
   la herramienta no distingue «exiftool limpió» de «exiftool pasó».
2. **PDF con revisiones incrementales ⇒ «verificado limpio»** aunque el
   propio inspector reporta `pdf-revisions` (alta): está excluido de
   `remaining`. El docstring avisa del límite, pero la CLI imprime
   «verificado limpio» y la GUI «Copia limpia verificada» sin mencionar
   las revisiones. El aviso y el veredicto se contradicen.
3. **Puntos ciegos compartidos**: inspección y verificación son el
   mismo código. Cada hueco de §4 produce a la vez «Sin metadatos
   detectados» al inspeccionar y «verificado limpio» al limpiar.
4. Hallazgos `low` (ICC) nunca bloquean el veredicto — declarado y
   aceptable, pero «limpio» debería decir «salvo perfil ICC» cuando
   el ICC está presente.

La verificación independiente de verdad exige un segundo parser
(exiftool `-json -G -a` sobre la salida, o mat2) o, como mínimo, que
`unknown`/`pdf-revisions` **impidan** el veredicto «limpio» y lo
degraden a «limpieza parcial / no verificable».

## 4. Límites por formato (motor puro)

| Formato | Qué quita | Qué sobrevive con «verificado limpio» [sonda salvo nota] |
|---|---|---|
| JPEG | APP1 (EXIF/XMP), APP13 (IPTC), COM | **APP0 JFXX con miniatura** (puede llevar su propio EXIF), **APP2 MPF** («MP Extension», IFD con datos de cámara), APP12 (Ducky), APP14 Adobe y cualquier APPn no listado: la limpieza es lista negra de 3 marcadores, no lista blanca. **Datos tras el EOI** (`FFD9`): el segmento SOS se copia hasta fin de archivo, así que un adjunto pegado tras la imagen sobrevive entero. |
| PNG | `tEXt/iTXt/zTXt/eXIf/tIME` (+`iCCP` con `--drop-icc`) | Chunks ancillary no listados: **`sPLT`** (nombre de paleta), **chunks privados** (`prVt`…), `pHYs`, `gAMA/cHRM/sRGB` (huella de pantalla/software). Sin validación CRC. Un chunk con longitud corrupta detiene el parser: la limpieza **trunca el resto** (pierde `IDAT`/`IEND`, imagen rota) y aun así «verifica limpio». Lo tras `IEND` se descarta al limpiar (bien) pero no se reporta al inspeccionar. |
| GIF | Todas las extensiones salvo GCE/NETSCAPE | El más sólido. Inspección débil (substring `21 FE` puede dar falso positivo dentro de datos de imagen; Plain Text/XMP parcial), pero la limpieza cubre más que la inspección. |
| PDF | Blanquea valores `/Info` entre paréntesis y XMP `<x:xmpmeta>` sin comprimir, misma longitud | **Autor en hex string** (`/Author <FEFF…>`) intacto; **paréntesis escapados**: `(Mario \(x\) Soto Mazatlan)` blanquea solo hasta el primer `)` y deja «Soto Mazatlan» visible e indetectado; **`/ID` del trailer** (huella del documento) intacto; **archivos adjuntos** (`EmbeddedFile`), anotaciones, campos de formulario, JavaScript, capas, `PieceInfo`: ni inspeccionados ni tocados. Info/XMP en **object streams comprimidos**: invisibles. Falso positivo destructivo: un content stream con el texto visible `/Author (Mario)` se blanquea como si fuera metadato. La inspección solo busca la **primera** aparición de cada clave. |
| ZIP-Office (docx/xlsx/pptx/odt/ods/**epub**) | `docProps/*.xml`, `meta.xml`, miniaturas | **EPUB: `dc:creator`/`dc:identifier` del OPF intactos y ni inspeccionados**, pese a que el docstring declara epub soportado. **DOCX: autor/fecha de control de cambios** (`w:ins w:author=…`), `word/comments.xml`, `people.xml`, `customXml/*`, `settings.xml` (rsid) intactos. **Imágenes embebidas** (`word/media/*.jpg`) conservan su EXIF/GPS. **ODT: `dc:creator` en tracked-changes de `content.xml`** intacto. Cualquier ZIP (jar, apk…) se trata como «zip-office» y se reescribe. |
| MP3 | ID3v2 inicial (con footer) e ID3v1 final | **APEv2** (`APETAGEX`) intacto y no inspeccionado; Lyrics3 igual [código]. Cabecera Xing/LAME (encoder) queda [código]. Inspección de frames ID3v2.2 (IDs de 3 chars) no parsea, aunque la limpieza sí retira la etiqueta entera. |
| FLAC | Vorbis comment (4) y PICTURE (6) | **PADDING (1) con restos de metadatos antiguos** intacto; **APPLICATION (2)** intacto; SEEKTABLE/CUESHEET quedan [código]; el MD5 de STREAMINFO identifica la grabación exacta [código]. Nada de esto se inspecciona. |
| WAV | `LIST/INFO` y `bext` | **Chunk `id3 `** intacto; **`iXML`** (metadatos de producción) intacto; `LIST/adtl`, `cue`, `smpl`, `acid`, `_PMX` (XMP) quedan [código]. RF64 no se detecta. Chunk con tamaño mayor que el archivo: se copia truncado sin error. |

### Formatos sin motor puro (exiftool o nada)

- Detección: TIFF, WebP, MP4/MOV, HEIC (brands `heic/heix/mif1/heim`).
  **No detectados** (`unknown`): SVG (puede llevar `dc:creator` y rutas
  de Inkscape), OGG/Opus (Vorbis comments), MKV/WebM, AVI, BMP, AIFF,
  PSD, JPEG XL/2000, AVIF (cae en `mp4` por `ftyp`). RAW tipo CR2/NEF/
  DNG caen en TIFF por magic.
- Inspección genérica por substring de tokens (`udta`, `©too`, `Exif`,
  `XMP_`): **WebP con chunk `XMP `** (con espacio) no casa con `XMP_`
  y se reporta «sin parser» [sonda]; **MP4 con `mvhd` (fechas de
  creación) y GPS `©xyz`** tampoco se detecta [sonda]. Falsos
  positivos posibles si el token aparece en datos comprimidos.
- Inspección TIFF solo mira IFD0 (6 tags) + GPS + subIFD EXIF (fechas y
  nº de serie): no ve IFD1/miniatura, XMP (tag 700), IPTC (33723),
  Photoshop (34377), `ImageDescription` (270), tags XP (40091+),
  GeoTIFF [código]. La limpieza TIFF depende entera de exiftool.
- `exiftool -all=` es un motor fuerte, pero: (a) su presencia en la
  imagen no está evidenciada en el repo (§1); (b) se ejecuta sobre un
  temporal **sin extensión**, y algunos formatos se detectan peor así;
  (c) `-all=` no borra todo lo estructural (p. ej. fechas `mvhd/tkhd`
  o descripciones de handler en MP4 pueden quedar según formato) y la
  re-inspección superficial no lo notaría; (d) sin `-P` ni flags de
  fecha, el `mtime` lo arregla el `utime` posterior, correcto.

## 5. Manejo de archivos y otros límites

- **El nombre de archivo no se limpia**: `Mario-en-Mazatlan.jpg` →
  `Mario-en-Mazatlan.clean.jpg`. Para una herramienta «antes de
  compartir», el nombre es metadato; ni se avisa.
- **La copia `.clean` existente se sobrescribe en silencio** [sonda]:
  si ya había un archivo con ese nombre, se pierde sin preguntar.
- **`--in-place` rompe hardlinks**: renombra un inodo nuevo; el otro
  nombre sigue apuntando al original con metadatos [sonda]. También se
  pierden propietario, ACLs y xattrs (solo se conserva `mode & 0o777`).
  Sin `fsync` antes del `replace`: un corte de luz puede dejar el
  archivo a medias pese al renombrado atómico.
- **Todo el archivo se carga en RAM** (inspección y limpieza): un vídeo
  de varios GB puede agotar memoria en la Lenovo; no hay límite ni
  streaming.
- El `mtime` fijo 2000-01-01 y las fechas ZIP idénticas son en sí una
  **huella de «archivo limpiado»** (igual que hace mat2): honesto
  decirlo, no es anonimato.
- La inspección **imprime los valores** (autor, modelo, comentarios) en
  terminal/JSON/GUI: es su función, pero conviene recordar que esa
  salida también es sensible si se comparte una captura.
- TOCTOU menor en el camino exiftool: se inspecciona el original leído
  en RAM pero exiftool copia el archivo de disco; si cambia entre
  medias, `findings_before` puede no describir lo limpiado. La
  verificación sí es sobre la salida real.

## 6. Claims que hoy exceden la evidencia

1. CLI/GUI: «verificado limpio» / «Copia limpia verificada» (§3).
2. Inspección sin hallazgos: «Sin metadatos detectados» — cierto solo
   para el subconjunto que el inspector conoce (§4).
3. Docstring: «documentos ZIP (docx/xlsx/pptx/odt/ods/**epub**)» —
   EPUB no se limpia (§4).
4. `docs/prueba-apps-0.3.0.md` y `docs/prueba-lenovo-0.3.0.md`:
   «re-inspecciona (sin metadatos…)» / «los metadatos ya no están» —
   la prueba de hardware así redactada daría por bueno el punto ciego.
5. `build/installer/security-policy.json`: declara «**MAT2 cleaning**
   for files leaving the system», pero la implementación es propia
   (stdlib + exiftool opcional); no hay invocación a mat2 en el árbol.
   O se integra mat2 o se corrige la política.
6. `apps/README.md` / `.desktop`: «inspecciona y limpia metadatos
   (EXIF/GPS, autor, fechas)» — aceptable como resumen si el veredicto
   interno deja de prometer limpieza total.

## 7. Correcciones recomendadas (orden de prioridad)

**P0 — honestidad del veredicto**

1. `unknown` y `pdf-revisions` impiden `verified_clean`; nuevo estado
   «limpieza parcial / no verificable» en CLI, GUI y JSON
   (`verified_clean: false` + motivo). Si exiftool no cambió ningún
   byte en un formato `unknown`, error, no éxito.
2. Verificación independiente: si exiftool está presente, re-inspeccionar
   la salida con `exiftool -json -G -a -s` y fallar el veredicto si
   quedan tags no estructurales; sin exiftool, el veredicto puro se
   renombra a «sin hallazgos de la lista conocida».
3. EPUB: limpiar/inspeccionar el OPF (`dc:*`, `meta`) o retirar «epub»
   del docstring y tratarlo como no soportado. Igual para el resto de
   huecos de §4 que se decida no cubrir: declararlos en GUI/docstring.

**P1 — cobertura de limpieza**

4. JPEG por lista blanca de segmentos (conservar APP0 JFIF sin JFXX,
   APP2 solo ICC, DQT/DHT/SOF/SOS…; descartar resto y todo lo tras EOI).
5. PNG por lista blanca de chunks (críticos + `tRNS/gAMA/cHRM/sRGB`
   según política ICC) y error si un chunk está corrupto en vez de
   truncar en silencio; reportar datos tras `IEND`.
6. PDF: autor hex y paréntesis escapados/anidados; avisar de `/ID`,
   adjuntos y object streams como «no limpiables con el motor puro»
   (degradan el veredicto) en vez de ignorarlos.
7. Office: comentarios, control de cambios, `people.xml`, `customXml`,
   imágenes embebidas (limpiar recursivamente o avisar), tracked-changes
   en ODT. MP3: APEv2/Lyrics3. FLAC: PADDING/APPLICATION fuera o
   blanqueados. WAV: `id3 `/`iXML`/`_PMX`/`LIST` no-INFO fuera.
8. Confirmar en la imagen real si exiftool (y/o mat2 de la base Tails)
   está presente; si no, añadir el paquete o rebajar el claim de
   TIFF/WebP/MP4/HEIC a «no soportado». Corregir `security-policy.json`.

**P2 — manejo de archivos**

9. No sobrescribir `.clean` existente sin avisar (sufijo o error);
   avisar de que el nombre de archivo se conserva; avisar del hardlink
   en `--in-place`; `fsync` del temporal antes de `replace`; límite de
   tamaño o lectura por bloques para archivos grandes.

**Tests de aceptación**: convertir cada sonda de §3–§5 en test de
regresión (aguja identificadora que no debe sobrevivir **o** veredicto
que no debe ser «limpio»), más un corpus de archivos reales de teléfono
(JPEG/HEIC/MP4) verificados con exiftool como oráculo independiente y
comprobación de que la salida sigue decodificando (imagen, ZIP
`testzip`, PDF). Sin eso, «verificado» seguirá siendo circular.

## 8. Texto honesto propuesto para GUI/CLI

> Limpia los metadatos que Marock sabe detectar (EXIF/GPS, autor,
> fechas, comentarios) en JPEG, PNG, GIF, PDF, documentos Office,
> MP3, FLAC y WAV; otros formatos necesitan exiftool. Al terminar
> re-inspecciona la copia y avisa si queda algo **de esa lista**: no
> es una garantía de que el archivo esté limpio. El contenido (caras,
> texto, marcas de agua), el nombre del archivo y, en PDF con
> revisiones antiguas o adjuntos, pueden seguir identificándote.
