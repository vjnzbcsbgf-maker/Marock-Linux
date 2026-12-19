# Marock Linux — gettext plan (GUI en inglés)

Estado (verificado en el árbol, 2026-12-18): **catálogo EN en borrador,
cableado parcial en 1 de 10 apps GUI, sin `.mo` construido ni enviado**
— para la persona usuaria la GUI sigue en español fijo.
`docs/product/strings-en.json` contiene 263 entradas (210 strings GUI
principales de 9 apps + 31 comunes/estado + 22 de desktop entries),
extraídas por AST de los helpers GUI (`label`/`button`/`set_label`/
`set_title`/`set_tooltip_text`/`error_dialog`…) en
`apps/rootfs/usr/local/bin/marock-*`. `marock-control` ya envuelve 85
msgids únicos en `_()` con `gettext.translation("marock",
fallback=True)` inline, pero solo 18 de esos 85 están en el catálogo:
compilar un `.mo` hoy daría un Control Center mezclado ES/EN. Las
otras 9 apps GUI (tor, profiles, killswitch, stingray, metadata,
passwords, verify, welcome, wipe) no tienen cableado gettext. Este
documento es el plan para convertir ese catálogo en i18n real.
Complementa `docs/product/i18n-plan.md` (inventario, glosario,
accesibilidad, strings críticos de seguridad §3b). Nada de esto levanta
el NO-GO de venta/stable de `grietas.md`.

## 1. Decisiones

- **gettext stdlib de Python**, sin dependencias nuevas. Dominio único:
  `marock` para GUI + mensajes del daemon.
- **msgid = español** (fase 1). El código hoy tiene los strings en
  español; envolverlos en `_()` sin cambiar el texto hace que el locale
  `es` sea identidad y `en` salga del catálogo. Migrar msgid a inglés
  es cosmético y se pospone: tocaría cada string y arriesgaría
  regresiones sin beneficio para el usuario.
- **Locale desde la sesión**: respetar `LANG`/`LANGUAGE` que fija la
  Welcome Screen de Tails. Sin ajuste de idioma propio de Marock.
  Fallback: si no hay `.mo` para el locale, se muestra el español
  (msgid), nunca un hueco ni un crash.
- **`.mo` compilado en build**, no commiteado: fuente de verdad =
  `strings-en.json` (y futuros `strings-<lang>.json`); el build genera
  PO → MO de forma determinista.
- **Tokens de confirmación no se traducen**: `BORRAR`, `RESTAURAR` y
  `PODAR` se comparan como literales en GUI, librería del daemon
  (`persistence.py`, `backup.py`) y CLI (`marock-wipe`). El prompt
  traducido debe mostrar el token exacto a teclear. Localizarlos exige
  cambio de código que acepte ambas formas en *todos* los sitios de
  comparación antes de traducir el prompt. Es una puerta de seguridad:
  prompt y comparación cambian juntos o no cambian.
- **El daemon (root) nunca carga catálogos de rutas escribibles por
  uid 1000.** El override `MAROCK_LOCALEDIR` que hoy usa la GUI es
  aceptable en un proceso de sesión; en `marock-agentd` permitiría a
  un proceso comprometido reescribir advertencias mediante un `.mo`
  falso. El daemon devuelve códigos + fallback EN fijo; traduce la GUI.
- **El código de presencia (G-04) nunca va en una notificación, en
  ningún idioma**: el bus de sesión es monitorizable por el mismo uid
  (`BecomeMonitor`). El texto localizado de aviso, si existe, es sin
  código, y un test lo afirma sobre la string ya traducida.

## 2. Cableado en código (fase 1)

Primero el gate, después más cableado: sin un check que compare los
msgids `_()` extraídos contra el catálogo, cada app cableada deriva
como ya derivó Control (67/85 msgids fuera del catálogo). El check
(extractor AST o `xgettext`, §3) falla si falta una entrada EN o sobra
una huérfana, y marca msgids-fragmento (empiezan por espacio o
puntuación, p. ej. `" (montada)"`, `"  ⚠ bajo el mínimo"` ya presentes
en Control): esos se refactorizan a frase completa con placeholders
nombrados antes de traducirse, no se traducen como fragmento.

Módulo compartido nuevo `apps/rootfs/usr/local/lib/marock/i18n.py`
(sustituye el bloque inline de `marock-control`; no copiar ese bloque
en las otras 9 apps):

```python
import gettext, os
DOMAIN = "marock"
LOCALEDIR = os.environ.get("MAROCK_LOCALEDIR", "/usr/share/locale")
# Cadena de fallback explícita: idioma de sesión -> en -> msgid (es).
# Con fallback=True a secas, un locale sin catálogo (fr) caería al
# msgid español; debe caer al inglés, que es el locale de lanzamiento.
_langs = [l for l in os.environ.get("LANGUAGE", "").split(":") if l]
if not _langs and os.environ.get("LANG"):
    _langs = [os.environ["LANG"].split(".")[0]]
_t = gettext.translation(DOMAIN, LOCALEDIR,
                         languages=_langs + ["en"], fallback=True)
_ = _t.gettext
ngettext = _t.ngettext
pgettext = _t.pgettext  # contexto para homónimos cortos ("Panel", "Salir")
```

`MAROCK_LOCALEDIR` es solo para la GUI (proceso de sesión, desarrollo);
el daemon root nunca lo lee (§1). Si la carga del catálogo lanza
excepción, la GUI sigue con `NullTranslations` (español), nunca crashea
por i18n — ese patrón ya existe inline en `marock-control` y se
conserva en el módulo compartido.

Cada GUI (`marock-control` —migrar al módulo compartido y completar
catálogo—, `marock-tor`, `marock-profiles`, `marock-killswitch`,
`marock-stingray`, `marock-metadata`, `marock-passwords`,
`marock-verify`, `marock-welcome`, `marock-wipe`):

1. `from marock.i18n import _, ngettext` (con fallback si el módulo no
   está en `sys.path` en dev: `gettext.NullTranslations`).
2. Envolver **solo** strings de usuario: labels, botones, títulos,
   tooltips, diálogos, mensajes de estado/resultado. Nunca: claves de
   dict, acciones del daemon, rutas, CSS, nombres de partición/LUKS,
   tokens de confirmación.
3. Strings con formato: `_(\"… %d …\") % n` — el placeholder va dentro
   del msgid. Migrar f-strings de usuario a `%`-format o
   `str.format` con nombres (`{count}`) para que el traductor pueda
   reordenar; prohibido concatenar fragmentos traducidos.
4. Plurales con `ngettext(singular, plural, n)` (relays, minutos,
   archivos, eventos).
5. Mnemonics: el `_` de Gtk (`_Actualizar` → `_Refresh`) forma parte
   del msgid; tras cablear, revisar colisiones de mnemonic por ventana
   en EN (el catálogo ya los preserva, pero dos botones pueden caer en
   la misma letra al traducir).

Orden sugerido por riesgo/visibilidad: `marock-control` → `marock-tor`
→ `marock-profiles` → resto. Un commit por app, tests verdes entre
cada uno.

## 3. Del JSON al `.mo` (build)

Script nuevo `build/scripts/make-locales.py` (stdlib, determinista):

1. Lee `docs/product/strings-*.json`, aplana `common` +
   `desktop_entries` + `apps.*` a pares msgid/msgstr (detecta msgid
   duplicado con msgstr distinto = error de build).
2. Emite `marock-<lang>.po` con cabecera fija (`Language`, charset
   UTF-8, `Plural-Forms` por idioma) y orden de claves estable.
3. Compila con `msgfmt` si existe; si no, compilador MO mínimo en
   Python (formato MO es simple y documentado) para no depender de
   `gettext` en el contenedor CI.
4. Instala en el rootfs del overlay:
   `apps/rootfs/usr/share/locale/en/LC_MESSAGES/marock.mo`
   (generado en build como el wallpaper: el snapshot de GitHub no
   lleva binarios, así que el `.mo` **no se commitea**, se genera en
   `remaster.sh` / `make-installer-image.sh` igual que el SBOM).
5. Determinismo: mismo JSON → mismo `.mo` byte a byte (orden fijo, sin
   timestamps en la cabecera PO).

Extracción continua: `xgettext --language=Python --keyword=_ 
--keyword=ngettext:1,2 --keyword=pgettext:1c,2` sobre los bins genera
el `.pot`; un check de CI compara msgids del `.pot` contra
`strings-en.json` y falla si hay strings nuevos sin traducir o
entradas huérfanas. Hasta que exista xgettext en CI, el extractor AST
usado para este catálogo sirve de check equivalente — debe ser AST,
no regex: los msgids con concatenación implícita multilínea
(`_("… " "…")`) son un solo msgid para gettext y una regex los parte
o los pierde, que es como un gate da verde falso.

Dos consecuencias de `msgid = español` que el gate debe absorber:

- **Editar el texto ES huérfana la traducción.** Cambiar una coma en
  el msgid deja la entrada EN huérfana y la nueva sin traducir. El
  check lo detecta (huérfana + faltante a la vez = probable edición);
  la corrección es mover la traducción a mano tras revisar que el
  cambio de texto no cambia el significado. Para el set de seguridad
  (§3b de `i18n-plan.md`) nunca se reutiliza una traducción vieja sin
  re-revisión nativa: un matiz nuevo en la advertencia ES que la EN
  no recoge es exactamente el fallo que el gate existe para cazar.
- **Homónimos cortos necesitan contexto.** Un mismo msgid ES con dos
  sentidos ("Panel", "Salir", "Estado") comparte una sola entrada en
  el JSON plano. Cuando aparezca el primer caso real, se usa
  `pgettext("contexto", msgid)` y la clave del JSON pasa a
  `contexto|msgid`; no se inventan msgids artificialmente distintos
  en el código para esquivarlo.

## 4. Fuera de la GUI (fases 2–3)

- **Daemon** (`marock-agentd` + `lib/marock/*.py`): devuelve códigos de
  error estables + texto EN de fallback; la GUI traduce por código.
  No negociar locale por el socket. Corto plazo: errores del daemon
  en inglés técnico, chrome GUI localizado.
- **Desktop entries**: ya llevan `Name[en]`/`Comment[en]`; mantener a
  mano o generar desde `desktop_entries` del catálogo en build.
- **Wizard TTY de primer arranque**: selección EN/ES al inicio
  (consola: solo scripts latinos). Esfuerzo separado; los tokens
  `CREATE`/`SETUP COMPLETE` no se traducen (docs y tests los buscan).
- **GRUB**: entradas en inglés, como upstream Tails. Sin cambio.
- **CLI `--help`**: baja prioridad; gettext con el mismo dominio
  cuando se toquen esos archivos.

## 5. QA y puertas

- [ ] Cobertura: 100 % de msgids extraídos con entrada EN antes de
      anunciar «GUI en inglés». Hoy no se cumple ni en la única app
      cableada (Control: 18/85 en catálogo, sin `.mo`); faltan además
      las 9 apps sin cablear, f-strings dinámicos, daemon, CLI y wizard.
      El check de cobertura corre en CI sobre cada cambio de GUI, no
      solo al preparar release.
- [ ] Placeholders y markup: test que verifica que msgid y msgstr
      tienen los mismos `%d`/`%s`/`{name}` (nombres iguales; el orden
      puede cambiar solo con placeholders nombrados) y las mismas
      etiquetas `<b>`/`<span>` y el `_` de mnemonic.
- [ ] Seguridad: test de que ningún texto de notificación localizado
      contiene el código de presencia (G-04) y de que los prompts
      muestran literalmente `BORRAR`/`RESTAURAR`/`PODAR`; revisión
      nativa del set de strings críticos de `i18n-plan.md` §3b contra
      el original ES y `grietas.md` (sin suavizar límites honestos:
      remanencia G-32, MOK `protected=false`, releases sin firmar).
- [ ] Pseudo-locale `en@x-pseudo` (+40 % de longitud, acentos) para
      cazar layouts rígidos antes de añadir de/fr (~+30 %).
- [ ] Round-trip del build: el `.mo` generado se carga con
      `gettext.translation` en un test y devuelve el msgstr esperado
      para una muestra (incluido un plural y un mnemonic); dos builds
      seguidos producen `.mo` byte-idénticos (determinismo §3.5); y
      la cadena de fallback se prueba en las tres ramas: `en` → EN,
      `es` → msgid, locale sin catálogo (`fr`) → EN, nunca ES por
      accidente ni crash.
- [ ] Revisión nativa EN de advertencias de seguridad (Duress,
      borrado, pinning de relays, killswitch): una advertencia mal
      traducida es un bug de seguridad, no de estilo.
- [ ] Prueba visual en Lenovo con sesión EN y ES: las 9 apps, sin
      texto cortado, mnemonics sin colisión, Orca lee labels.
- [ ] Glosario fijo aplicado (ver `_meta.conventions` del JSON):
      Anti-Chupón se queda, Blindado=Armored, relay/guard/exit/LUKS2
      nunca se traducen.

## 6. Locales siguientes

Prioridad: `en` (lanzamiento) → `es` (identidad, ya es el msgid) →
`pt-BR` → `de` → `fr`. Cada locale nuevo = un `strings-<lang>.json`
con la misma estructura + `Plural-Forms` correcto + revisión nativa de
advertencias. RTL (ar/he) solo tras EN/ES sólidos; Gtk espeja solo si
se evita posicionamiento absoluto (el globo Tor es neutro).

## 7. Límites honestos

- Hoy solo `marock-control` está cableado (inline, sin módulo
  compartido), sin `.mo` en el rootfs y con el catálogo EN cubriendo
  18 de sus 85 msgids: la GUI sigue en español fijo para la persona
  usuaria y el catálogo es un borrador revisable, no una traducción
  certificada. No anunciar «GUI en inglés» hasta el 100 % de cobertura
  con `.mo` construido y probado en sesión EN real.
- El catálogo cubre el chrome principal de 9 apps; strings construidos
  dinámicamente (concatenaciones, f-strings con fragmentos, msgids-
  fragmento ya presentes en Control) necesitan refactor a msgids
  completos antes de poder traducirse bien.
- Las fuentes de traducción (JSON/PO) son parte del código fuente a
  efectos GPL: quien venda Marock puede cobrar por hardware, soporte
  y auditoría, pero debe ofrecer el código correspondiente —incluidos
  los catálogos— y no puede cerrar las traducciones como propietario.
- El `_meta.status` de `strings-en.json` está desactualizado: afirma
  «NOT yet wired… (no _() calls)», pero `marock-control` ya envuelve
  85 msgids. Corregirlo es del dueño de ese archivo (fuera de este
  slice); mientras tanto, este documento y `i18n-plan.md` §1 son la
  descripción vigente del estado, no el `_meta`.
- Traducir no basta para vender fuera: faltan manual EN enlazado
  desde la GUI, soporte real en el idioma, revisión legal por mercado
  y cerrar los gates NO-GO de `grietas.md` (ver checklist por locale
  en `i18n-plan.md` §5 y `auditoria-producto.md`).
