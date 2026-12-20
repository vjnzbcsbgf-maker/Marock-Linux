# Marock Linux — Manual de accesibilidad e idiomas / Accessibility & i18n Manual

> **Estado honesto (verificado en el árbol, 2026-12-19): experimental.**
> Marock Linux 0.3.0-experimental sigue bajo NO-GO para venta/stable
> (ver `grietas.md`). La GUI de Marock está hoy **en español fijo**:
> no se envía ningún catálogo `.mo`, así que elegir inglés en la
> pantalla de bienvenida traduce Tails/GNOME y los nombres del menú,
> pero **no** el interior de las apps Marock. La accesibilidad de
> GNOME/Tails está disponible; la de las apps Marock es **parcial y
> no probada con Orca en hardware real**. No afirmamos conformidad
> WCAG. Este manual dice qué funciona, qué no, y cómo ajustarlo.
>
> **Honest status (verified against the tree, 2026-12-19): experimental.**
> Marock Linux 0.3.0-experimental remains under a NO-GO for sale/stable
> claims (see `grietas.md`). The Marock GUI is currently **Spanish-only**:
> no `.mo` catalog ships, so choosing English at the Welcome Screen
> localizes Tails/GNOME and the menu names, but **not** the inside of
> the Marock apps. GNOME/Tails accessibility is available; Marock-app
> accessibility is **partial and untested with Orca on real hardware**.
> We do not claim WCAG conformance. This manual says what works, what
> does not, and how to adjust it.

Documentos relacionados / Related docs: `i18n-plan.md` (inventario y
checklist), `gettext-plan.md` (plan de traducción), `manual-usuario.md`
/ `user-manual.md`, `installer-ux.md`, `strings-en.json` (catálogo EN
en borrador).

---

## Parte I — Español

### 1. Idioma: qué se traduce hoy y qué no

| Superficie | Hoy | Nota |
|---|---|---|
| Pantalla de bienvenida de Tails (idioma, teclado, región) | Idioma elegido | Heredado de Tails; ahí se elige antes de entrar |
| GNOME y apps de Tails | Idioma elegido | Localización upstream completa |
| Menú GNOME, carpeta **Marock** (19 entradas) | ES/EN | Todas llevan `Name[en]`/`Comment[en]`; es el único inglés visible de Marock hoy |
| Interior de las 11 apps GUI Marock | **Solo español** | Control, Tor, Perfiles, Identidades, Killswitch, Anti-Stingray, Metadatos, Contraseñas, Verificar, Bienvenida, Borrado |
| Menú GRUB | Inglés | Como upstream Tails; no se traduce |
| Wizard TTY de primer arranque | Español | Selección EN/ES planificada, no implementada |
| Mensajes de error del daemon | Inglés técnico / códigos | La GUI traducirá por código en el futuro |
| Manuales | ES y EN | `manual-usuario.md` y `user-manual.md` |

Por qué: el catálogo inglés es un borrador (`strings-en.json`, 263
entradas) y solo `marock-control` tiene cableado gettext parcial
(85 msgids envueltos, 18 en el catálogo); no existe
`usr/share/locale/` en el rootfs. Compilar un `.mo` hoy daría una
interfaz mezclada ES/EN, y en una UI de seguridad las strings sin
traducir son desproporcionadamente las advertencias. Preferimos un
español honesto a un inglés a medias. La puerta para anunciar «GUI en
inglés» es 100 % de cobertura + revisión nativa de advertencias
(`i18n-plan.md` §5).

**Si no lees español:** hoy Marock no es seguro para ti en solitario.
Las advertencias de borrado, Duress y killswitch exigen entenderlas
exactamente. Usa el manual en inglés junto a alguien que lea español,
o espera a la GUI en inglés. Esto es una limitación real, no un detalle.

**Tokens que nunca se traducen:** cuando una pantalla pida teclear
`BORRAR`, `RESTAURAR` o `PODAR`, teclea exactamente eso, en mayúsculas,
sea cual sea el idioma de la sesión. Igual `CREATE` / `SETUP COMPLETE`
en el wizard. El prompt siempre muestra el token literal.

**Teclado e idioma de entrada:** elige distribución en la pantalla de
bienvenida de Tails (o en Ajustes → Teclado dentro de la sesión).
Ojo: si tu distribución no coincide con las teclas físicas, la
contraseña de Secure Mode (que se teclea en TTY antes del sistema)
puede salir distinta de lo que crees. Practica primero en un campo
visible.

### 2. Accesibilidad heredada de GNOME/Tails

Marock no retira las herramientas de accesibilidad de GNOME. En
**Ajustes → Accesibilidad** (y en el menú de accesibilidad de la
pantalla de bienvenida) están, según la versión upstream:

- **Lector de pantalla Orca** — atajo estándar de GNOME: `Super+Alt+S`.
- **Ampliación / zoom** — `Super+Alt+8` activa; `Super+Alt+=` /
  `Super+Alt+-` acercan/alejan (puede variar según teclado/versión).
- **Texto grande** y factor de escala de texto; **contraste alto**.
- **Teclas persistentes, lentas y de rebote** (sticky/slow/bounce),
  **teclas de ratón**, clic por permanencia (dwell), **teclado en
  pantalla**.
- **Alertas visuales** (destello de pantalla) y **reducir animaciones**.

**Amnesia:** asume que estos ajustes se pierden al apagar. La
persistencia cifrada espeja perfiles, pins Wi-Fi y config del
killswitch; no está verificado que conserve los ajustes de
accesibilidad de GNOME. Reactívalos al inicio de cada sesión. Si esto
te bloquea, repórtalo (§7): es un hueco conocido y prioritario.

### 3. Ajustes propios de Marock que afectan a la accesibilidad

Valores por defecto del sistema (`apps/rootfs/etc/dconf/db/local.d/00-marock`);
puedes cambiarlos en tu sesión desde Ajustes, sin candado de dconf:

- **Tema oscuro** (`prefer-dark`, Adwaita-dark) con wallpaper negro
  «ML». Si necesitas tema claro o contraste alto, cámbialo en
  Ajustes → Apariencia/Accesibilidad; las apps Marock usan su paleta
  oscura propia (ver contraste en §4).
- **Animaciones activadas** por defecto, incluido el globo Tor en
  rotación. Para reducir movimiento: Ajustes → Accesibilidad →
  Reducir animaciones, o
  `gsettings set org.gnome.desktop.interface enable-animations false`.
  En la app Tor hay además un interruptor de rotación del globo.
  *Límite honesto: no está verificado que todas las apps Marock
  respeten el ajuste de movimiento reducido.*
- **Bloqueo automático a los 300 s** de inactividad y bloqueo
  inmediato al cerrar. Si lees despacio o usas conmutadores, puede
  interrumpirte: amplíalo en Ajustes → Privacidad → Bloqueo de
  pantalla, sabiendo el coste — una sesión desbloqueada más tiempo es
  más exposición si te alejas del equipo. Las notificaciones no se
  leen con la pantalla bloqueada, por diseño.
- **Sin sonidos de evento** por defecto (discreción en público). Si
  dependes de señales sonoras, actívalos en Ajustes → Sonido o usa
  alertas visuales; la voz de Orca no depende de los sonidos de evento.
- **Atajos de Marock:** `Ctrl+Alt+P` = pánico (bloquea la sesión al
  instante y corta la red; no apaga ni borra). `Super+L` o
  `Ctrl+Alt+L` = bloquear pantalla. Si `Ctrl+Alt+P` choca con tu
  tecnología de apoyo, cámbialo en Ajustes → Teclado (si defines tus
  propios atajos personalizados, la lista del sistema queda
  sustituida: vuelve a añadir el de pánico si lo quieres).

### 4. Contraste y color

Paleta Marock medida sobre fondo `#111111` (cálculo desde valores de
paleta, `i18n-plan.md` §4; no medido en pantalla):

| Texto | Ratio | Nivel |
|---|---:|---|
| Blanco `#ffffff` | 18.9:1 | AAA |
| Acento cian `#00e5ff` | 12.3:1 | AAA |
| OK verde `#55ff88` | 14.4:1 | AAA |
| Aviso ámbar `#ffb300` | 10.5:1 | AAA |
| Atenuado `#9e9e9e` | 7.1:1 | AAA |
| Peligro rojo `#ff5555` | 6.0:1 | AA (solo AAA en texto grande) |

- El rojo de peligro cumple AA, no AAA en texto pequeño: debe ir en
  negrita/grande, nunca en letra pequeña.
- El estado no debe ir solo por color: killswitch/perfiles/anti-stingray
  emparejan color con texto (ARMADO/DESARMADO/ACTIVADO). *Parcial:
  falta verificar cada indicador.*
- Si el tema oscuro te dificulta la lectura, el contraste alto de
  GNOME ayuda en GNOME/Tails; las apps Marock mantienen su paleta.

### 5. Teclado y lector de pantalla en las apps Marock

Estado verificado en código (2026-12-19), sin prueba en hardware:

- Las 11 apps GUI tienen **algunos** nombres accesibles ATK
  (`get_accessible().set_name(...)`, 46 sitios en total; entre 1 y 11
  por app) y 10 de 11 tienen mnemónicos (`Alt+letra` en botones y
  pestañas). Identidades es la excepción sin mnemónicos.
- El globo Tor tiene nombre y descripción accesibles, interruptor de
  rotación, y la **tabla de relays** es su equivalente no visual.
- **No verificado:** orden de foco completo con Tab en cada página,
  anillo de foco visible sobre negro, lectura completa con Orca,
  regiones vivas para resultados asíncronos (hoy muchos resultados son
  banners visuales), encabezados de tabla anunciados, escala de texto
  al 200 % sin cortes, trampas de foco en diálogos modales.
- Reglas de diseño que sí seguimos: `Esc` cierra diálogos; las
  acciones destructivas (pánico, borrado, Duress) no deben recibir el
  foco por defecto ni activarse con un `Enter` accidental; ninguna
  advertencia se auto-descarta por tiempo. Si encuentras una excepción,
  es un bug de seguridad, repórtalo como tal.

Consejo práctico hoy: si dependes de Orca o de solo-teclado, prueba
primero en modo Normal sin datos importantes, con el manual al lado, y
no actives Duress/killswitch hasta confirmar que puedes leer y
cancelar cada diálogo.

### 6. Lenguaje claro y advertencias

- Las advertencias destructivas deben decir consecuencia y
  reversibilidad en la primera frase, en lenguaje llano. Si una te
  resulta confusa, no la aceptes: cancela y repórtala (§7).
- Los límites honestos (remanencia al sobrescribir, MOK
  `protected=false`, releases sin firmar, NO-GO) no se suavizan al
  traducir. Una traducción que promete más que el original español es
  un bug de seguridad.
- Glosario fijo: Anti-Chupón (se queda el nombre), Blindado =
  *Armored*, Espacio Persistente = *Persistent Storage*, Duress PIN y
  Killswitch se quedan; relay/circuit/guard/exit y LUKS2/Argon2id
  nunca se traducen.

### 7. Reportar una barrera o ayudar a traducir

Reporta: app y pantalla, qué intentabas, tecnología de apoyo y
versión, idioma de sesión, y qué pasó. **Nunca** incluyas contraseñas,
PIN, códigos de confirmación de presencia ni datos de tu persistencia.
El código de presencia no debe aparecer jamás en una notificación, en
ningún idioma: si lo ves ahí, es un fallo grave (G-04), repórtalo sin
pegar el código.

Traducir: el flujo es gettext con msgid en español, dominio único
`marock`, catálogos desde `strings-<lang>.json` (`gettext-plan.md`).
Prioridad de locales: en → es → pt-BR → de → fr; RTL (ar/he) después.
Las advertencias de seguridad exigen revisión nativa antes de
publicar un locale, y las traducciones viajan bajo la licencia GPL
del proyecto. No traduzcas los tokens `BORRAR`/`RESTAURAR`/`PODAR`.

### 8. Hoja de verificación pendiente (Lenovo)

Antes de afirmar soporte de accesibilidad, alguien debe pasar, en
sesiones ES y EN, y dejar evidencia:

- [ ] Orca lee cada app Marock de principio a fin, incluidos diálogos
      destructivos y su cancelación.
- [ ] Recorrido solo-teclado por app: foco visible, orden lógico,
      sin trampas, mnemónicos sin colisión.
- [ ] Texto al 200 % y zoom sin texto cortado; pseudo-locale
      `en@x-pseudo` (+40 %) sin layouts rotos.
- [ ] Movimiento reducido: globo Tor quieto, sin indicadores pulsantes.
- [ ] Ajustes de accesibilidad tras reinicio, con y sin persistencia.
- [ ] Contraste re-medido si cambia la paleta.

---

## Part II — English

### 1. Language: what is translated today, and what is not

| Surface | Today | Note |
|---|---|---|
| Tails Welcome Screen (language, keyboard, region) | Chosen language | Inherited from Tails; chosen before entering |
| GNOME and Tails apps | Chosen language | Full upstream localization |
| GNOME menu, **Marock** folder (19 entries) | ES/EN | All carry `Name[en]`/`Comment[en]`; currently Marock's only visible English |
| Inside the 11 Marock GUI apps | **Spanish only** | Control, Tor, Profiles, Identities, Killswitch, Anti-Stingray, Metadata, Passwords, Verify, Welcome, Wipe |
| GRUB menu | English | Like upstream Tails; not translated |
| First-boot TTY wizard | Spanish | EN/ES selection planned, not implemented |
| Daemon error messages | Technical English / codes | GUI will translate by code later |
| Manuals | ES and EN | `manual-usuario.md` and `user-manual.md` |

Why: the English catalog is a draft (`strings-en.json`, 263 entries)
and only `marock-control` has partial gettext wiring (85 wrapped
msgids, 18 in the catalog); there is no `usr/share/locale/` in the
rootfs. Building a `.mo` today would yield a mixed ES/EN interface,
and in a security UI the untranslated strings are disproportionately
the warnings. We prefer honest Spanish to half-English. The gate for
announcing an "English GUI" is 100% coverage plus native review of
warnings (`i18n-plan.md` §5).

**If you do not read Spanish:** Marock is not safe for you to use
alone today. Erase, Duress and killswitch warnings must be understood
exactly. Use the English manual alongside a Spanish reader, or wait
for the English GUI. This is a real limitation, not a detail.

**Tokens that are never translated:** when a screen asks you to type
`BORRAR`, `RESTAURAR` or `PODAR`, type exactly that, in capitals,
whatever the session language. Same for `CREATE` / `SETUP COMPLETE`
in the wizard. The prompt always shows the literal token.

**Keyboard and input language:** pick the layout at the Tails Welcome
Screen (or Settings → Keyboard in-session). Warning: if the layout
does not match your physical keys, the Secure Mode passphrase (typed
in a TTY before the system loads) may not be what you think it is.
Practice first in a visible field.

### 2. Accessibility inherited from GNOME/Tails

Marock does not remove GNOME's accessibility tools. In
**Settings → Accessibility** (and the Welcome Screen accessibility
menu) you will find, depending on the upstream version:

- **Orca screen reader** — standard GNOME shortcut: `Super+Alt+S`.
- **Magnifier / zoom** — `Super+Alt+8` toggles; `Super+Alt+=` /
  `Super+Alt+-` zoom in/out (may vary by keyboard/version).
- **Large text** and text-scaling factor; **high contrast**.
- **Sticky, slow and bounce keys**, **mouse keys**, dwell click,
  **on-screen keyboard**.
- **Visual alerts** (screen flash) and **reduce animations**.

**Amnesia:** assume these settings are lost at shutdown. Encrypted
persistence mirrors profiles, Wi-Fi pins and killswitch config; it is
not verified to keep GNOME accessibility settings. Re-enable them at
the start of each session. If this blocks you, report it (§7): it is
a known, priority gap.

### 3. Marock defaults that affect accessibility

System defaults (`apps/rootfs/etc/dconf/db/local.d/00-marock`); you can
change them in-session from Settings — there is no dconf lock:

- **Dark theme** (`prefer-dark`, Adwaita-dark) with a black "ML"
  wallpaper. If you need a light theme or high contrast, change it in
  Settings → Appearance/Accessibility; Marock apps keep their own
  dark palette (contrast in §4).
- **Animations on** by default, including the rotating Tor globe. To
  reduce motion: Settings → Accessibility → Reduce Animation, or
  `gsettings set org.gnome.desktop.interface enable-animations false`.
  The Tor app also has a globe-rotation toggle. *Honest limit: it is
  not verified that every Marock app honors reduced motion.*
- **Automatic screen lock after 300 s** idle, and immediate lock on
  close. If you read slowly or use switches, this can interrupt you:
  lengthen it in Settings → Privacy → Screen Lock, knowing the cost —
  a longer-unlocked session is more exposure if you step away.
  Notifications are not readable on the lock screen, by design.
- **No event sounds** by default (discretion in public). If you rely
  on audio cues, enable them in Settings → Sound or use visual
  alerts; Orca's voice does not depend on event sounds.
- **Marock shortcuts:** `Ctrl+Alt+P` = panic (locks the session
  instantly and cuts the network; it does not power off or erase).
  `Super+L` or `Ctrl+Alt+L` = lock screen. If `Ctrl+Alt+P` clashes
  with your assistive tech, change it in Settings → Keyboard (if you
  define your own custom shortcuts, the system list is replaced:
  re-add the panic one if you want it).

### 4. Contrast and color

Marock palette measured against `#111111` (computed from palette
values, `i18n-plan.md` §4; not measured on a screen):

| Text | Ratio | Level |
|---|---:|---|
| White `#ffffff` | 18.9:1 | AAA |
| Cyan accent `#00e5ff` | 12.3:1 | AAA |
| OK green `#55ff88` | 14.4:1 | AAA |
| Warning amber `#ffb300` | 10.5:1 | AAA |
| Muted `#9e9e9e` | 7.1:1 | AAA |
| Danger red `#ff5555` | 6.0:1 | AA (AAA only for large text) |

- Danger red meets AA, not AAA for small text: it must stay bold/large,
  never small print.
- State must not be color-only: killswitch/profiles/anti-stingray pair
  color with text (ARMADO/DESARMADO/ACTIVADO). *Partial: every
  indicator still needs verifying.*
- If the dark theme is hard to read, GNOME high contrast helps in
  GNOME/Tails; Marock apps keep their palette.

### 5. Keyboard and screen reader in the Marock apps

Verified in code (2026-12-19), not tested on hardware:

- All 11 GUI apps have **some** ATK accessible names
  (`get_accessible().set_name(...)`, 46 sites total; 1–11 per app)
  and 10 of 11 have mnemonics (`Alt+letter` on buttons and tabs).
  Identities is the exception, with no mnemonics.
- The Tor globe has an accessible name and description, a rotation
  toggle, and the **relay table** is its non-visual equivalent.
- **Not verified:** complete Tab focus order per page, visible focus
  ring on black, full Orca read-through, live regions for async
  results (many results are visual banners today), announced table
  headers, 200% text scaling without clipping, focus traps in modal
  dialogs.
- Design rules we do follow: `Esc` closes dialogs; destructive
  actions (panic, erase, Duress) must not take default focus or fire
  on an accidental `Enter`; no warning auto-dismisses on a timer. If
  you find an exception, it is a security bug — report it as one.

Practical advice today: if you depend on Orca or keyboard-only use,
test first in Normal Mode with nothing important at stake, manual at
hand, and do not enable Duress/killswitch until you have confirmed
you can read and cancel every dialog.

### 6. Plain language and warnings

- Destructive warnings must state consequence and reversibility in
  the first sentence, in plain language. If one confuses you, do not
  accept it: cancel and report it (§7).
- Honest limits (overwrite remanence, MOK `protected=false`, unsigned
  releases, the NO-GO) are never softened in translation. A
  translation that promises more than the Spanish original is a
  security bug.
- Fixed glossary: Anti-Chupón (name kept), Blindado = *Armored*,
  Espacio Persistente = *Persistent Storage*, Duress PIN and
  Killswitch kept; relay/circuit/guard/exit and LUKS2/Argon2id are
  never translated.

### 7. Reporting a barrier, or helping translate

Report: app and screen, what you were trying, assistive tech and
version, session language, and what happened. **Never** include
passphrases, PINs, presence-confirmation codes, or persistence data.
The presence code must never appear in a notification, in any
language: if you see it there, that is a serious failure (G-04) —
report it without pasting the code.

Translating: the flow is gettext with Spanish msgids, a single
`marock` domain, catalogs from `strings-<lang>.json`
(`gettext-plan.md`). Locale priority: en → es → pt-BR → de → fr; RTL
(ar/he) afterwards. Security warnings require native review before a
locale ships, and translations travel under the project's GPL
licensing. Do not translate the `BORRAR`/`RESTAURAR`/`PODAR` tokens.

### 8. Outstanding verification sheet (Lenovo)

Before claiming accessibility support, someone must pass, in ES and
EN sessions, with evidence:

- [ ] Orca reads every Marock app end to end, including destructive
      dialogs and cancelling them.
- [ ] Keyboard-only walkthrough per app: visible focus, logical
      order, no traps, no mnemonic collisions.
- [ ] 200% text and zoom without clipped text; `en@x-pseudo`
      pseudo-locale (+40%) without broken layouts.
- [ ] Reduced motion: Tor globe still, no pulsing indicators.
- [ ] Accessibility settings after reboot, with and without persistence.
- [ ] Contrast re-measured if the palette changes.
