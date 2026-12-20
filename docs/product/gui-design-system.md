# Marock Linux — Sistema de diseño GUI (Gtk)

Norma visual y de estados para las apps Marock. Objetivo: que todas se
vean como un solo producto y, sobre todo, que **ninguna pantalla afirme
más seguridad de la que puede probar**. En Marock un estado mal pintado
no es un fallo cosmético: un verde falso («Tor conectado», «cámara
apagada», «verificado») puede hacer que una persona se exponga.

> **Estado (2026-12-19):** Marock es **0.3.0-experimental**, sin
> auditoría externa y con NO-GO para venta como producto acabado
> (`grietas.md`, `brand.md`). Este documento describe el sistema que
> las GUI deben seguir; donde el código actual aún no lo cumple, se
> marca como deuda (§11), no se da por hecho.

## 1. Base técnica real

- **Gtk 3 + Python (`gi.repository`)**, sin dependencias externas. No
  hay Gtk 4 ni libadwaita: no existen `Adw.Toast`, `Adw.Banner`,
  `Adw.StatusPage` ni `Adw.AlertDialog` en estas apps. Quien diseñe
  con widgets Adwaita está diseñando para otro producto.
- Tema del sistema por dconf (`apps/rootfs/etc/dconf/db/local.d/00-marock`):
  `Adwaita-dark`, `color-scheme='prefer-dark'`, acento GNOME `teal`
  (aproximación al cian Marock; GNOME ≥ 47 solo acepta su paleta fija),
  animaciones activadas, wallpaper ML blanco sobre negro.
- Cada app carga hoy su propio `Gtk.CssProvider` con una copia del CSS
  (Control Center, Tor, Perfiles, Killswitch, Anti-Stingray, Wipe,
  Verify, Metadata, Passwords, Welcome). `marock-identities` aún no
  carga CSS propio. La duplicación es deuda conocida: el destino es un
  único módulo compartido (§11), mientras tanto **toda copia debe ser
  idéntica a la hoja canónica de §4**.
- Las operaciones privilegiadas van a `marock-agentd` por
  `/run/marock/agent.sock` (JSON por línea), en hilo con
  `GLib.idle_add`; la GUI nunca toca particiones cifradas directamente.
  Toda pantalla que dependa del agente debe diseñar su estado «agente
  caído» (§7), porque ya ocurrió en hardware (CI #26: `agent.sock`
  fallando junto a firewall/Anti-Chupón).
- Español primero en la UI, cadenas envueltas en `_()` (gettext,
  dominio `marock`), mnemónicos con `_` conservados en traducción.

## 2. Principios

1. **Desconocido no es «apagado» ni «seguro».** Sin datos se pinta
   «desconocido (sin datos del agente)», nunca el estado deseado. Ya es
   la regla en código (`state_text()` en `marock-control`): `None`
   jamás se renderiza como desactivado.
2. **El color es semántico, nunca decorativo.** Verde = comprobado,
   ámbar = atención/experimental, rojo = peligro o fallo, cian =
   acento/acción, gris = secundario o sin datos. Un adorno verde
   entrena a ignorar el verde que importa.
3. **Ningún estado se comunica solo con color.** Siempre icono o marca
   (`✓` / `✗` / `?` / `⚠`) + texto. Daltonismo, foto de pantalla y
   lector de pantalla deben recibir la misma información.
4. **Aceptado ≠ verificado.** Que el agente responda `ok` no prueba que
   la regla nftables, el corte de radio o el borrado ocurrieran. Si la
   GUI no releyó el estado tras actuar, dice «solicitud aceptada», no
   «protegido».
5. **Progreso real o ninguno.** Sin barras fingidas ni porcentajes
   inventados: spinner + texto de qué se está haciendo, o porcentaje
   solo si se mide de verdad (bytes copiados, bootstrap de Tor).
6. **Fail-closed también en la interfaz.** Si algo falla a mitad, la
   pantalla muestra el estado resultante real (incluido «no sé en qué
   estado quedó») y no restaura visualmente el estado anterior como si
   nada hubiera pasado.
7. **La limitación viaja con la función.** Cada pantalla que ofrece una
   protección nombra su límite en la misma vista (ver ejemplos §8), sin
   esconderlo en un «Acerca de».

## 3. Tokens

### 3.1 Color

Paleta canónica de GUI. Es la que ya usan las apps; difiere de los
colores de señal de `brand.md` (`#E01B24` / `#F5C211` / `#2EC27E`)
porque esos están pensados para marca/impreso: el rojo de marca sobre
negro da contraste 4,35:1 y **no pasa** para texto normal (mínimo
4,5:1). Regla: en pantalla mandan estos tokens; los de marca solo en
rellenos grandes con texto blanco encima (blanco sobre `#E01B24` =
4,83:1), nunca como texto sobre negro.

| Token | Valor | Uso | Contraste s/ `#000` |
|---|---|---|---|
| `bg` | `#000000` | fondo de ventana | — |
| `surface` | `#0d0d0d` | tarjeta (`.card`) | — |
| `surface-2` | `#111111` | headerbar, botón, entry, pestaña | — |
| `hover` | `#1c1c1c` | botón al pasar el ratón | — |
| `border` | `#262626` tarjeta / `#333333` control | bordes 1 px | — |
| `text` | `#ffffff` | texto principal | 21,0:1 |
| `text-2` | `#9e9e9e` | subtítulo, secundario, sin datos | 7,84:1 |
| `accent` | `#00e5ff` | acento, enlace, switch activo, pestaña activa | 13,65:1 |
| `ok` | `#3ddc84` | verificado/protegido | 11,77:1 |
| `warn` | `#ffb300` | aviso, experimental, parcial | 11,70:1 |
| `danger` | `#ff5252` | peligro, error, destructivo | 6,58:1 |

- Texto sobre acento/ok/warn: **negro** (`#000`), nunca blanco.
- Texto sobre rojo de marca `#E01B24`: blanco. Sobre `danger`
  `#ff5252`: negro.
- Prohibido introducir hex nuevos en una app. Si un estado no encaja
  en la tabla, se propone token aquí primero; el `grep` de §11 lo
  vigila. (Hoy quedan residuos únicos —`#444444`, `#263238`,
  `#00333d`…— a eliminar en la migración.)
- Nada de degradados, sombras de marca ni fotografía de fondo en las
  apps. La marca ML es blanco sobre negro; el único acento gráfico es
  la línea cian del icono.

### 3.2 Tipografía, espaciado, forma

- Fuente del sistema (Adwaita Sans); no embeber fuentes propias.
- Escala actual, a respetar: `.title` 26 px negrita, `.score` 44 px
  negrita, cuerpo = tamaño del sistema, `.subtitle` cuerpo en
  `text-2`. No bajar de 11 px equivalente para texto de seguridad:
  si no cabe, se acorta el texto o crece la ventana, no la letra
  pequeña.
- Espaciado en múltiplos de 2 con ritmo 6/8/12: `spacing=6` dentro de
  tarjeta, `8–12` entre controles, `12` de padding de tarjeta,
  `6px 14px` en botón.
- Radios: botón/entry 6 px, tarjeta 10 px, icono de app 13 px sobre
  64. Sin píldoras ni radios > 12 px: la forma es sobria, no «app de
  consumo».
- Ventana mínima usable a 800×600 y con escala de texto 1,25× sin
  cortar texto de seguridad: todo contenido largo va en
  `Gtk.ScrolledWindow` y las etiquetas de estado usan `wrap=True`.
  Nunca `ellipsize` en un mensaje de error o de estado.

## 4. Hoja CSS canónica (Gtk 3)

Única fuente de verdad hasta que exista el módulo compartido. Toda app
carga exactamente esto (más, como mucho, clases propias documentadas
aquí: `.panic`, `.badge`, `.profile-name`, `.card-active`).

```css
* { background-image: none; }
window, dialog, notebook, scrolledwindow, viewport, stack,
headerbar, messagedialog { background-color: #000000; color: #ffffff; }
headerbar { background-color: #111111; color: #ffffff;
            border-bottom: 1px solid #333333; }
label, button, entry, combobox, checkbutton, radiobutton
    { color: #ffffff; }
button { background-color: #111111; border: 1px solid #333333;
         border-radius: 6px; padding: 6px 14px; }
button:hover { background-color: #1c1c1c; }
button:active, button:checked { border-color: #00e5ff; }
button:disabled { color: #9e9e9e; border-color: #262626; }
button:focus, entry:focus, combobox:focus, checkbutton:focus,
radiobutton:focus, switch:focus, notebook tab:focus
    { outline: 2px solid #00e5ff; outline-offset: -2px; }
button.suggested-action { background-color: #00e5ff; color: #000000;
                          font-weight: bold; border-color: #00e5ff; }
button.destructive-action { background-color: #e01b24; color: #ffffff;
                            font-weight: bold; border-color: #e01b24; }
entry { background-color: #111111; border: 1px solid #333333;
        border-radius: 6px; padding: 6px 8px; }
entry selection, label selection { background-color: #00e5ff;
                                  color: #000000; }
switch { background-color: #333333; border-radius: 12px; }
switch:checked { background-color: #00e5ff; }
switch slider { background-color: #ffffff; border-radius: 10px; }
checkbutton check:checked, radiobutton radio:checked
    { background-color: #00e5ff; color: #000000; }
.title { font-size: 26px; font-weight: bold; color: #ffffff; }
.subtitle { color: #9e9e9e; }
.accent { color: #00e5ff; font-weight: bold; }
.ok { color: #3ddc84; }
.warn { color: #ffb300; }
.danger { color: #ff5252; font-weight: bold; }
.dim { color: #9e9e9e; }
.card { background-color: #0d0d0d; border: 1px solid #262626;
        border-radius: 10px; padding: 12px; }
.card-active { border-color: #00e5ff; }
.badge { border: 1px solid #333333; border-radius: 6px;
         padding: 2px 8px; font-weight: bold; }
.score { font-size: 44px; font-weight: bold; }
notebook, notebook header { background-color: #000000; }
notebook tab { background-color: #111111; color: #ffffff;
               padding: 8px; border: 1px solid #333333; }
notebook tab:checked { color: #00e5ff; }
treeview { background-color: #0d0d0d; color: #ffffff; }
treeview:selected { background-color: #00e5ff; color: #000000; }
progressbar trough { background-color: #262626; border-radius: 4px; }
progressbar progress { background-color: #00e5ff; border-radius: 4px; }
infobar { background-color: #111111; color: #ffffff;
          border-bottom: 1px solid #ffb300; }
infobar.error { border-bottom-color: #ff5252; }
tooltip { background-color: #111111; color: #ffffff;
          border: 1px solid #333333; }
```

Notas Gtk 3 que no se negocian:

- `:focus` visible siempre. Quitar el contorno «por estética» deja la
  app inusable con teclado; en una app de seguridad eso es un fallo,
  no un gusto.
- `button:disabled` en gris **con motivo visible** (§6): un control
  apagado sin explicación se lee como «roto» — ya pasó con las apps de
  la caja de herramientas en CI #26.
- Nada de `opacity` para estados: baja el contraste por debajo del
  mínimo sin que se note en la revisión.

## 5. Componentes

| Componente | Widget Gtk 3 | Reglas |
|---|---|---|
| Ventana | `Gtk.Window` + `Gtk.HeaderBar` | Título `Marock <Función>`; subtítulo = modo de arranque si afecta a la función («Normal: sin tocar particiones cifradas») |
| Navegación | `Gtk.Notebook` (Control Center) o lista + `Gtk.Stack` | Pestaña activa en cian; mnemónicos en cada pestaña; ninguna pestaña oculta por falta de datos: se muestra con su estado «sin datos» |
| Tarjeta de estado | `Gtk.Box` `.card` | Título `.accent`, valor grande, detalle `.subtitle` seleccionable (copiar para soporte sin foto) |
| Fila de estado | etiqueta `✓/✗/?` + texto | Una comprobación por línea; `?` = desconocido y cuenta en contra, nunca se omite |
| Insignia | `Gtk.Label` `.badge` | Texto corto en mayúsculas (`ACTIVO`, `RAM`, `EXPERIMENTAL`); el color acompaña, no sustituye |
| Interruptor | `Gtk.Switch` | Solo para estados binarios reales y reversibles al instante. Si aplicar tarda o puede fallar, no es un switch: es botón + estado (§6) |
| Casilla | `Gtk.CheckButton` | Opciones que se aplican al confirmar; etiqueta completa, no «activado» a secas |
| Campo secreto | `Gtk.Entry` `visibility=False` | Sin eco ni asteriscos reveladores de longitud en pantalla compartida; aviso de Bloq Mayús; nunca pre-rellenado |
| Selector | `Gtk.ComboBoxText` | Cada opción con su consecuencia en el texto («Lockdown (máximo)»), no solo el nombre |
| Tabla | `Gtk.TreeView` | Cabeceras en español; fila seleccionada cian/negro; estado vacío explícito («Sin relays que mostrar: Tor aún no conecta»), nunca tabla en blanco |
| Progreso | `Gtk.Spinner` + etiqueta / `Gtk.ProgressBar` | Spinner siempre con texto («Consultando al agente…»); barra solo con fracción medida |
| Aviso en línea | `Gtk.InfoBar` o etiqueta `.warn/.danger` en la tarjeta | Para estados persistentes de la vista (agente caído, modo Normal). No se cierra solo |
| Diálogo | `Gtk.MessageDialog` | Solo para: confirmar destructivo, reto de presencia, error que bloquea. Lo demás va en línea; un diálogo por cada refresco entrena a pulsar «Entendido» sin leer |
| Barra de estado | spinner + etiqueta inferior | Sustituye al toast de Adwaita: resultado de la última acción, con hora si puede quedar viejo |

Iconos: SVG propio por app en
`usr/share/icons/hicolor/scalable/apps/marock-*.svg` — cuadrado negro
borde blanco, trazo blanco, línea cian. Sin iconos de Tails/Tor, sin
cebolla, sin morado Tor (regla de marca). Iconos simbólicos del tema
Adwaita para acciones genéricas (actualizar, buscar); nunca un icono
genérico como única etiqueta de una acción de seguridad.

## 6. Modelo de estados

Toda vista que muestra o cambia estado de seguridad recorre estos
estados. Si un estado no puede ocurrir, se dice por qué en el código;
no se deja sin diseñar «porque no debería pasar».

| Estado | Cómo se pinta | Ejemplo de texto |
|---|---|---|
| Cargando | Spinner + qué se consulta; valores anteriores atenuados con «(anterior)» o `—`, nunca como actuales | «Consultando al agente…» |
| Vacío | Explicación + acción siguiente | «Sin identidades creadas. Crea la primera…» |
| Desconocido / sin datos | `?` + gris, cuenta en contra en cualquier puntuación | «Cámara: desconocido (sin datos del agente)» |
| Parcial | Ámbar + qué falta y cobertura | «⚠ 2 comprobación(es) sin datos (cobertura 71%): no cuentan como buenas» |
| Obsoleto | Valor + antigüedad visible; refresco manual siempre disponible | «Tor: conectado (hace 4 min)» |
| Agente caído | Aviso en línea persistente; controles dependientes deshabilitados **con motivo**; lo que no depende del agente sigue usable | «Agente Marock: no disponible (…). Las acciones de esta página necesitan marock-agentd» |
| Sin permiso / reto de presencia | Diálogo con código de un solo uso; sin código no hay reintento | §8.3 |
| Aplicando | Control deshabilitado + spinner + texto; el resto de la ventana responde | «Aplicando firewall Lockdown…» |
| Aceptado, sin verificar | Ámbar/neutro, no verde | «Solicitud aceptada por el agente; estado aún sin verificar» |
| Verificado | Verde `✓` solo tras releer el estado real | «✓ Firewall en modo Lockdown (verificado)» |
| Aviso | Ámbar `⚠`, la función sigue pero con límite | «Identidad solo en RAM: se pierde al apagar» |
| Peligro / error | Rojo `✗` + plantilla de error (§7) | «✗ Tor sin conexión» |
| Destructivo pendiente | Botón `destructive-action`, confirmación según §8 | «Borrar la persistencia para siempre» |
| Deshabilitado | Gris + motivo adyacente o tooltip con la condición que lo habilita | «Disponible solo en modo Secure» |
| Experimental / no probado | Insignia `EXPERIMENTAL` ámbar + qué falta por probar | «Sin probar aún en hardware real» |

Reglas transversales:

- **Puntuación de postura** (Control Center, 0–100): es un resumen de
  comprobaciones locales con pesos declarados, **no** una nota de
  seguridad del producto (prohibida como claim, `brand.md`). Siempre
  acompañada de la lista `✓/✗/?`, la cobertura y la recomendación;
  sin datos muestra `— / 100`, nunca 0 ni 100. Desconocido suma 0
  dentro de su peso: la ignorancia no infla la nota.
- **Modo de arranque siempre visible** donde cambia el significado:
  Normal no toca BOOT/SYSTEM/persistencia cifrados y la GUI lo dice en
  la misma vista; Secure no se sugiere como «blindado» sin el estado
  real de cada protección.
- **Refrescos** no apilan llamadas ni parpadean: si ya hay una consulta
  en curso, la siguiente espera; el spinner refleja trabajo real.
- **Cancelar** solo se ofrece si cancela de verdad. Si la operación ya
  fue al agente y no hay protocolo de cancelación, el botón dice
  «Cerrar» y el texto aclara que la acción puede completarse igual.

## 7. Errores honestos

### 7.1 Plantilla

Todo error visible responde, en este orden y en español llano:

1. **Qué pasó** — una frase, sin jerga ni códigos pelados.
2. **Qué NO pasó / en qué estado quedó** — lo que la persona teme:
   ¿se aplicó a medias?, ¿sigue protegida?, ¿se perdió algo?
3. **Qué hacer ahora** — acción concreta y segura; si no hay acción,
   decirlo («espera», «reinicia en Secure») en vez de un «Reintentar»
   que no puede funcionar.
4. **Detalle técnico** — mensaje del agente/sistema, seleccionable y
   copiable para soporte, **sin secretos** (nunca contraseñas, códigos
   de presencia ni rutas con nombre de identidad en un texto que se
   invita a pegar en un foro).

> ✗ **No se pudo aplicar el firewall.**
> El modo anterior (Secure) sigue activo; no quedaste sin reglas.
> Comprueba que marock-agentd está en marcha y vuelve a intentarlo.
> Detalle: `nft no disponible: …`

Prohibido: «Error desconocido» a secas, traceback en pantalla, culpar
al usuario o a su red sin evidencia («no es tu Wi-Fi» es una lección
aprendida: el fallo de Tor en CI #27 no era la red de Mario), y
«Inténtalo de nuevo» cuando reintentar es inseguro (ver timeout).

### 7.2 Casos que toda app debe resolver

| Caso | Tratamiento |
|---|---|
| Agente inalcanzable (`agent.sock` ausente/permiso) | Estado «agente caído» (§6), no diálogo modal en bucle; la app abre igual y muestra lo que sí sabe (modo de arranque) |
| Timeout esperando al agente | Resultado **desconocido**: «No sé si la acción se aplicó. Verifica el estado antes de repetirla». Nunca reintento automático de acciones destructivas o no idempotentes |
| Respuesta inválida del agente | Error con detalle acotado; la acción se da por no ejecutada solo si el protocolo lo garantiza, si no, desconocido |
| Tor arrancando vs caído | Distinguir «arrancando (bootstrap NN%)», «sin conexión» y «sin datos». Sin porcentaje si no se mide; sin culpar a la Wi-Fi |
| Herramienta ausente (`nft`, `usbguard`…) | Nombrar la pieza y la consecuencia («sin nft no hay firewall Marock; quedan las reglas de Tails»), no un genérico «falló» |
| Función no disponible en este modo | Explicar el modo requerido y cómo llegar; no esconder la página |
| Entrada inválida | Re-preguntar en línea junto al campo, con el requisito y lo tecleado («14 caracteres mínimo; llevas 9»), sin borrar lo escrito ni cerrar el diálogo |
| Gtk ausente al arrancar | Mensaje claro por stderr y salida ≠ 0, sin traceback (patrón ya usado en las apps) |
| Fallo parcial en lote | Lista de qué salió y qué no, por elemento; nada de «completado con errores» sin detalle |

### 7.3 Lo que un error nunca hace

- No convierte un fallo en éxito visual (verde, switch encendido,
  tarjeta «protegido») ni restaura el estado anterior en pantalla si
  el estado real es otro o desconocido.
- No filtra secretos al detalle, al log ni a la notificación.
- No bloquea el resto de la app si el fallo es de una página.
- No se repite como diálogo modal en cada refresco automático: una
  vez en línea, persistente, hasta que el estado cambie.

## 8. Confirmaciones y acciones sensibles

Tres niveles, sin excepciones por prisa:

1. **Reversible e inocua** (refrescar, cambiar vista): sin confirmación.
2. **Sensible** (cambiar firewall, matar radios, restaurar copia):
   diálogo con acción + consecuencia + estado resultante, botón
   seguro por defecto y foco inicial en **Cancelar**; `Esc` cancela.
   Cuando el agente exige reto de presencia, el código de un solo uso
   (90 s, atado a acción+parámetros+uid+pid) se teclea en la GUI
   Marock verificada o en tty; la notificación de sesión es solo una
   alerta **sin código**, porque cualquier proceso del mismo uid puede
   monitorizar el bus de sesión. La GUI nunca auto-responde el código
   aunque viaje en la respuesta: lo teclea la persona. Un código
   inesperado es una alarma, no un trámite: el diálogo lo dice.
3. **Destructiva e irreversible** (borrar persistencia, podar copias):
   texto exacto tecleado por la persona (`BORRAR`, `RESTAURAR`,
   `PODAR`), campo que empieza vacío, sin placeholder con la respuesta,
   botón insensible hasta coincidencia carácter a carácter, y
   revalidación del texto en el daemon. Si el daemon no revalida una
   acción, el diálogo no promete esa protección: sería teatro
   (`marock/confirm.py` documenta el registro vigente).

Excepción única: **pánico** (`Ctrl+Alt+P` / Killswitch) actúa sin
confirmar —bloqueo de sesión primero, corte de red después— porque
confirmar derrotaría su propósito. A cambio, su pantalla explica antes
de armarlo qué hace y qué no (no apaga, no borra; la red se restaura a
mano tras desbloquear), y tras dispararlo el estado se muestra como
verificado solo si se releyó.

Textos de límite que acompañan a su función (ejemplos normativos):

- Identidades: «Aislada en su bóveda y su perfil de Tor Browser;
  comparte sesión, kernel y Tor con el resto. Sin persistencia
  desbloqueada vive solo en RAM». Nunca «como GrapheneOS».
- Anti-Stingray: «Corta WWAN y avisa de posibles redes Wi-Fi falsas
  (heurística). No detecta IMSI catchers celulares».
- Wipe: «Sobrescritura lógica; la memoria flash puede retener celdas
  viejas. No es garantía de borrado físico».
- Verify/actualizaciones: «SHA-256 detecta corrupción; las releases
  aún no están firmadas». MOK enrolado ≠ arranque verificado
  (`protected=false` hasta probar la cadena).
- Cámara/micrófono/GPS: el estado mostrado es el leído del sistema;
  si no se pudo leer, «desconocido», aunque el diseño sea «apagado».

## 9. Notificaciones

- Sin contenido sensible: ni códigos, ni nombres de identidad, ni
  SSID, ni rutas. «Marock: acción sensible esperando confirmación» y
  nada más; el detalle vive en la app.
- Nada legible con pantalla bloqueada (dconf:
  `show-in-lock-screen=false`); la GUI no debe puentearlo con diálogos
  que se queden sobre el bloqueo.
- Una notificación por evento real; los refrescos periódicos no
  notifican. Si el usuario debe actuar, la app conserva el aviso en
  línea hasta que actúe o el estado cambie.

## 10. Accesibilidad y entrada

- Contraste mínimo 4,5:1 en texto (tabla §3.1 ya lo cumple sobre
  negro y tarjetas); texto grande (`.title`, `.score`) ≥ 3:1.
- Todo operable con teclado: orden de tabulación = orden visual,
  mnemónicos sin colisión por ventana, foco siempre visible (§4),
  `Esc` cierra diálogos cancelando.
- Nombre accesible (`get_accessible().set_name`) en spinner, switch,
  puntuación y todo control cuyo texto visible no baste («Postura de
  seguridad: 72 de 100, nivel media» ya es el patrón).
- Animaciones: activadas por defecto en Marock, pero la GUI respeta
  `enable-animations` del sistema; ninguna información depende de una
  animación, y ningún spinner es la única señal de trabajo.
- Objetivos táctiles/clic ≥ 32 px de alto en controles principales;
  el botón de pánico, más grande y separado de «Restaurar» para no
  confundirlos con prisa.
- Textos que sobreviven a traducción: frases completas en `_()`, sin
  concatenar fragmentos, con hueco para +40% de longitud (alemán) sin
  cortar. Los tokens estables (`BORRAR`, `CREATE`, `SETUP COMPLETE`)
  no se traducen.

## 11. Deuda actual y migración

Honesto, para que este documento no se lea como «ya está»:

- [ ] Extraer el CSS duplicado a un módulo compartido
      (`marock/theme.py` o equivalente) y que cada app lo importe;
      hasta entonces, copias idénticas a §4 y revisión por `grep` de
      hex fuera de la paleta.
- [ ] `marock-identities` sin CSS propio: aplicar la hoja canónica.
- [ ] Eliminar hex residuales fuera de tokens (`#444444`, `#263238`,
      `#00333d`, `#2a2a2a`, `#222222`, `#1a1a1a`, `#0a0a0a`).
- [ ] Unificar clases divergentes entre apps (`.dim` vs `.subtitle`,
      `.danger` como texto vs botón) según §4.
- [ ] Matriz de capturas por app × estado (§6) con agente simulado:
      caído, timeout, parcial, sin datos, error de herramienta.
      Sin captura, el estado no se da por diseñado.
- [ ] Verificación en hardware (Lenovo/Kingston): las GUI han pasado
      por QEMU y unit tests; animaciones, `agent.sock` y varias apps
      fallaron en CI #26 en real. Ninguna pantalla se declara
      «probada» sin foto/prueba en el equipo destino.
- [ ] Revisar que ninguna app muestre verde por respuesta `ok` sin
      relectura (principio 4) y que todo `disabled` lleve motivo.

## 12. Checklist para una pantalla nueva

1. ¿Qué estados de §6 puede mostrar? ¿Están todos pintados, incluido
   agente caído y desconocido?
2. ¿Algún verde afirma más de lo verificado? ¿La limitación de la
   función está en la misma vista?
3. ¿Los errores siguen la plantilla §7.1 y el timeout se trata como
   resultado desconocido?
4. ¿La confirmación es del nivel correcto (§8) y el foco inicial es
   el botón seguro?
5. ¿Solo tokens de §3, solo clases de §4, sin hex nuevos?
6. ¿Teclado completo, foco visible, nombres accesibles, color nunca
   como única señal?
7. ¿Cadenas en `_()`, mnemónicos sin colisión, hueco para traducción?
8. ¿Captura de cada estado y, si toca hardware, prueba en la Lenovo
   antes de llamarlo hecho?
