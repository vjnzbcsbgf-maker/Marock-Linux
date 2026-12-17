# Marock Linux — gettext plan (GUI en inglés)

Estado: **catálogo EN preparado, código aún sin cablear.**
`docs/product/strings-en.json` contiene 263 entradas (210 strings GUI
principales de las 9 apps + 30 comunes/estado + 23 de desktop entries),
extraídas por AST de los helpers GUI (`label`/`button`/`set_label`/
`set_title`/`set_tooltip_text`/`error_dialog`…) en
`apps/rootfs/usr/local/bin/marock-*`. Este documento es el plan para
convertir ese catálogo en i18n real con gettext. Complementa
`docs/product/i18n-plan.md` (inventario, glosario, accesibilidad).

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
- **Token de confirmación `BORRAR` no se traduce** en el catálogo: el
  código compara el literal. Localizarlo exige cambio de código que
  acepte ambos tokens (`BORRAR`/`ERASE`) antes de traducir el prompt.
  Es una puerta de seguridad: prompt y comparación cambian juntos o
  no cambian.

## 2. Cableado en código (fase 1)

Módulo compartido nuevo `apps/rootfs/usr/local/lib/marock/i18n.py`:

```python
import gettext, os
DOMAIN = "marock"
LOCALEDIR = "/usr/share/locale"
_t = gettext.translation(DOMAIN, LOCALEDIR, fallback=True)
_ = _t.gettext
ngettext = _t.ngettext
```

Cada GUI (`marock-control`, `marock-tor`, `marock-profiles`,
`marock-killswitch`, `marock-stingray`, `marock-metadata`,
`marock-passwords`, `marock-verify`, `marock-wipe`):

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
--keyword=ngettext:1,2` sobre los bins genera el `.pot`; un check de
CI compara msgids del `.pot` contra `strings-en.json` y falla si hay
strings nuevos sin traducir o entradas huérfanas. Hasta que exista
xgettext en CI, el extractor AST usado para este catálogo sirve de
check equivalente.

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
      anunciar «GUI en inglés» (hoy: strings principales sí; faltan
      f-strings dinámicos, daemon, CLI, wizard).
- [ ] Placeholders: test que verifica que msgid y msgstr tienen los
      mismos `%d`/`%s`/`{name}` en el mismo orden (o nombres iguales).
- [ ] Pseudo-locale `en@x-pseudo` (+40 % de longitud, acentos) para
      cazar layouts rígidos antes de añadir de/fr (~+30 %).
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

- Hoy **nada de esto está cableado**: la GUI sigue en español fijo y
  el catálogo es un borrador revisable, no una traducción certificada.
- El catálogo cubre el chrome principal; strings construidos
  dinámicamente (concatenaciones, f-strings con fragmentos) necesitan
  refactor a msgids completos antes de poder traducirse bien.
- Traducir no basta para vender fuera: faltan manual EN enlazado
  desde la GUI, soporte y revisión legal por mercado (ver
  `auditoria-producto.md`).
