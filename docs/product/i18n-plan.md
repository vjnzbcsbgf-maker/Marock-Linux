# Marock Linux — Internationalization (i18n) & Accessibility Plan

Status: plan + first steps done (English desktop entries; gettext
wiring started in one app). The GUI is still effectively Spanish-only
for the user: no `.mo` catalog is built or shipped, so every wrapped
string falls back to the Spanish msgid. Marock 0.3.0-experimental is
under a NO-GO for sale/stable claims (see `grietas.md`); an English GUI
does not lift that gate. This document inventories the i18n work and
defines how to do it without breaking the security UX.

## 1. Current state (verified against the tree, 2026-12-18)

- 10 GUI apps in `apps/rootfs/usr/local/bin/marock-*` (control, tor,
  profiles, killswitch, stingray, metadata, passwords, verify, welcome,
  wipe; `marock-run` is a CLI) ship Spanish UI text hardcoded in Python.
- `marock-control` is partially wired: inline `gettext.translation(
  "marock", fallback=True)` with 85 unique `_()` msgids — but only 18
  of those 85 exist in `docs/product/strings-en.json`, and no
  `usr/share/locale/` exists in the rootfs. Building a `.mo` today
  would produce a mixed ES/EN Control Center, not an English one. The
  other 9 GUI apps have no gettext wiring at all.
- Desktop entries carry `Name[en]` / `Comment[en]` (all 18 entries in
  `apps/rootfs/usr/share/applications/`, 17 Marock + the modified Tails
  Persistent Storage entry), so the GNOME menu is correct in English
  sessions today. This is currently the *only* user-visible English.
- Docs are mixed ES/EN; product docs under `docs/product/` are English.
- Tails itself is fully localized; Marock must not be the one Spanish-only
  island in an English session.

## 2. GUI strings inventory

Method: AST extraction of string literals from each GUI binary, filtered
to user-facing-looking strings (contains spaces or Spanish diacritics;
paths/keys/CSS excluded), deduplicated per file. Counts are estimates —
re-extract at string freeze. "Spanish-looking" = contains diacritics or
common Spanish words; the remainder includes proper nouns, technical
terms and already-English labels that still need review.

Re-extracted 2026-12-18 over all 10 GUI apps (same AST method;
deduplicated per file, so cross-app duplicates count once per app):

| File | Lines | Unique user-facing strings | Spanish-looking |
|---|---:|---:|---:|
| `marock-control` | 1,879 | 269 | 153 |
| `marock-tor` | 1,460 | 126 | 79 |
| `marock-metadata` | 1,112 | 81 | 37 |
| `marock-profiles` | 794 | 100 | 67 |
| `marock-killswitch` | 624 | 60 | 21 |
| `marock-welcome` | 624 | 76 | 42 |
| `marock-stingray` | 611 | 57 | 35 |
| `marock-wipe` | 609 | 55 | 29 |
| `marock-verify` | 329 | 27 | 11 |
| `marock-passwords` | 312 | 28 | 19 |
| **Total** | **8,354** | **879** | **493** |

Plus: 18 desktop entries (Name/Comment/Keywords), daemon error strings
returned to the GUI (`marock-agentd` + `lib/marock/*.py` messages),
first-boot TTY wizard (`marock-wizard`, console — separate effort),
GRUB menu entries, and docs.

Read the table honestly: the EN draft catalog (`strings-en.json`,
263 entries = 210 app + 31 common + 22 desktop) covers roughly a
third of the ~879 user-facing strings now in the tree, and only
18 of Control's 85 wired msgids. It is a draft of the main chrome,
not "the GUI translated". Re-extract at string freeze; the count will
move. Translation volume is still modest (hundreds of strings, not
thousands): one professional pass ES→EN is days, not months. The
engineering (gettext plumbing, coverage gate, native review of
warnings) is the bigger part, and it is the part that must not be
skipped to hit a launch date.

## 3. i18n engineering plan

1. **gettext, stdlib only.** Python's `gettext` module ships with
   Tails; no new dependencies. Wrap user-facing strings in `_()`,
   extract with `xgettext --language=Python`, ship
   `apps/rootfs/usr/share/locale/<lang>/LC_MESSAGES/marock.mo`.
2. **One domain**: `marock` for all GUI apps + daemon messages.
   Daemon returns error *codes* plus English fallback text; GUI
   translates by code where feasible (avoids locale negotiation over
   the socket). Short term: daemon messages stay English (technical),
   GUI chrome localizes first.
3. **Locale source**: respect session `LANG`/`LANGUAGE` set by the
   Tails Welcome Screen. No Marock-specific language setting.
   Fallback chain matters because msgids are Spanish: with plain
   `fallback=True`, a French session (no `fr` catalog yet) would fall
   through to the Spanish msgid, not to English. The shared i18n
   module must pass an explicit language list — session languages,
   then `en`, then the Spanish msgid as last resort — so an
   unsupported locale gets English, the launch locale, instead of a
   language the user may not read at all. Test all three branches
   (`en`, `es`, unsupported → `en`).
4. **String freeze + glossary** before translation. Fixed glossary:
   Anti-Chupón (keep name, gloss "anti-data-drain"), Blindado →
   "Armored", Espacio Persistente → "Persistent Storage", Duress PIN
   (keep), Killswitch (keep), relay/circuit/guard/exit (Tor terms,
   never translate), LUKS2/Argon2id (never translate).
5. **Plurals/numbers/dates**: use `ngettext` where counts appear
   (relays, minutes, events); format durations/bytes per locale;
   timestamps ISO in logs, localized in GUI.
6. **Layout robustness**: English strings run ~15% longer than
   Spanish, German ~30%. No fixed-width labels; test with pseudo-locale
   (`en@x-pseudo`, +40% padding) before adding real locales.
7. **RTL readiness**: Gtk handles RTL mirroring automatically if we
   avoid absolute positioning; the Tor globe canvas is direction-neutral.
   Arabic/Hebrew only after EN/ES are solid.
8. **Locale priority**: en (launch), es (existing), pt-BR, de, fr.
   Community translations via Weblate-style PO workflow once the repo
   process exists; security warnings require native review — a mistranslated
   duress/erase warning is a safety bug.
9. **Wizard/GRUB**: TTY wizard gets EN/ES selection at first boot
   (console fonts limit scripts; Latin only). GRUB entries stay English
   (universal, matches upstream Tails behavior).
10. **QA gate**: CI check that every `_()` string has an `en` entry
    (no untranslated fallbacks in release builds), desktop-file
    validation, pseudo-locale screenshot pass. This gate does not exist
    yet, which is exactly how Control drifted to 67/85 msgids missing
    from the catalog; adding the check comes before wiring app #2, not
    after app #10.

## 3b. Security-critical strings (translation is a safety surface)

- **Presence confirmation (grietas G-04, reopened P0):** the one-time
  code must never travel in a desktop notification body in *any*
  locale — the session bus is monitorable by any same-uid process
  (`BecomeMonitor`/eavesdrop). Localized notification text, if used at
  all, is a code-free "confirmation requested" notice, and a test must
  assert the code is absent from the localized string. The prompt that
  shows the action being approved must name the action and its
  parameters unambiguously in the user's language; a vague translation
  ("Allow?") defeats the control as surely as a leaked code.
- **Typed confirmation tokens are not translated:** `BORRAR`,
  `RESTAURAR` and `PODAR` are compared as literals in GUI, daemon
  library and CLI. Prompts must show the exact token to type; offering
  a localized token (`ERASE`/`RESTORE`/`PRUNE`) requires a code change
  accepting both forms in every comparison site, shipped together with
  the prompt change — never translation alone.
- **Honest-limit warnings keep their limits in every language:** the
  wizard's overwrite/remanence text (G-32: logical overwrite, flash
  wear-leveling may retain unreachable cells, unassigned space not
  promised clean), duress/erase consequences, relay-pinning anonymity
  warnings and the MOK/`protected=false` and unsigned-release limits
  must not be softened, shortened into reassurance, or upgraded
  ("secure", "stable", "audited") by translation. Native-speaker
  review of this set is a release gate per locale, with the reviewer
  checking against the Spanish source *and* `grietas.md`.
- **No user-writable translation loading in privileged code:** the GUI
  may honor `MAROCK_LOCALEDIR` for development; `marock-agentd` (root)
  must never load catalogs from a path a uid-1000 process can write —
  a spoofed catalog could rewrite the very warnings above. Daemon
  messages stay codes + fixed English fallback; the GUI translates.
- **Fragment msgids are forbidden:** strings like `" (montada)"` or
  `"  ⚠ bajo el mínimo"` (already present in Control) cannot be
  translated correctly in languages with different word order or
  agreement. Refactor to full-sentence msgids with named placeholders
  before translating; the coverage gate should flag msgids that start
  with whitespace/punctuation fragments.

## 4. Accessibility checklist

Target: WCAG 2.2 AA for GUI apps; GNOME/ATK conventions.

### Contrast (ML theme, measured)

| Foreground | Background | Ratio | Verdict |
|---|---|---:|---|
| `#ffffff` | `#000000` | 21.0:1 | AAA |
| `#ffffff` | `#111111` | 18.9:1 | AAA |
| `#00e5ff` (accent) | `#111111` | 12.3:1 | AAA |
| `#55ff88` (ok) | `#111111` | 14.4:1 | AAA |
| `#ffb300` (warn) | `#111111` | 10.5:1 | AAA |
| `#9e9e9e` (muted) | `#111111` | 7.1:1 | AAA |
| `#ff5555` (danger) | `#111111` | 6.0:1 | AA (AAA large text) |

- [x] Body text ≥ 4.5:1 everywhere in current palette.
- [ ] Danger red on black is AA only — keep danger text bold/large,
      never small print.
- [ ] Never encode state by color alone: killswitch/profile/stingray
      status must pair color with text label + icon shape (partially
      done via DESARMADO/ARMADO/ACTIVADO text; verify every indicator).
- [ ] Focus indicator visible on black (accent outline ≥ 3:1 vs bg).

### Keyboard

- [ ] Full keyboard operability: every action reachable by Tab/Shift-Tab,
      logical focus order per page, visible focus ring.
- [ ] Mnemonics (`use_underline`) on primary buttons — currently sparse
      (a few occurrences in control/stingray/welcome, none in the other
      GUI apps); add for Apply/Panic/Restore/Unlock etc. and re-check
      collisions per window in each locale, since the access key moves
      with the translation.
- [ ] Esc closes dialogs; Enter activates default only when safe
      (never default-focus destructive actions: panic, erase, duress).
- [ ] Tor globe: keyboard rotate/zoom alternative + relay table is the
      non-visual equivalent of the map (already exists; ensure parity).
- [ ] No keyboard traps in modal warning dialogs.

### Screen reader (Orca/ATK)

- [ ] Accessible name + description on every icon-only control and
      toggle (camera/mic/GPS/Bluetooth/network-kill switches announce
      state, not just label).
- [ ] Live regions / `Atk` notifications for async results (firewall
      applied, killswitch triggered, location changed) — currently
      visual-only banners.
- [ ] Tables (relays, APs, profiles, counters) expose row/column
      headers; sort state announced.
- [ ] Status dashboard readable as text summary, not only gauges/colors.
- [ ] Test pass with Orca on the Lenovo before claiming support.

### Motion, scaling, cognition

- [ ] Respect GNOME reduced-motion / `gtk-enable-animations=false`:
      globe auto-rotation off, no pulsing indicators.
- [ ] UI scales with GNOME text-scaling factor (no hardcoded px fonts
      except title; verify 200% zoom layout).
- [ ] Plain-language warnings at ≤ secondary-school reading level in
      both ES and EN; destructive flows state consequence + reversibility
      in the first sentence.
- [ ] Timeouts: none on reading warnings; duress/killswitch dialogs
      never auto-dismiss.
- [ ] Touch targets ≥ 40px for primary toggles (Lenovo is non-touch,
      but external displays/docks vary).

### Verification

- [ ] `accerciser` / ATK inspection pass per app.
- [ ] Keyboard-only walkthrough script per app (documented in test sheet).
- [ ] Contrast re-measured after any palette change (script the table).
- [ ] Accessibility statement in product docs: what works, known gaps,
      contact for reports. Do not claim WCAG conformance until audited.

## 5. Sequencing and per-locale launch gates

1. EN desktop entries — **done** (18/18).
2. Coverage gate (extracted `_()` msgids vs catalog) + shared i18n
   module, then finish wiring the 9 unwired GUI apps and complete the
   EN catalog to 100% of extracted msgids. Until then, do not announce
   "English GUI": a half-translated security UI is worse than an
   honestly Spanish one, because the untranslated strings are
   disproportionately the warnings.
3. Keyboard mnemonics + focus order + accessible names.
4. Orca pass + reduced-motion + text-scaling verification on the
   Lenovo, in EN and ES sessions.
5. Wizard EN/ES selection (tokens `CREATE`/`SETUP COMPLETE` and the
   typed confirmation tokens stay literal; see §3b).
6. pt-BR/de/fr via community PO workflow with native review of
   warnings. Community translation lowers cost; it does not remove the
   native-review gate for security strings, and contributors must be
   told their work ships under the project's GPL licensing.

A locale is launchable only when *all* of these hold for that locale —
this is the checklist that justifies charging for hardware+support in
that market, and none of it is satisfied by translation alone:

- [ ] 100% catalog coverage of extracted msgids; pseudo-locale pass.
- [ ] Native review of the §3b security-string set, signed off.
- [ ] Manual + honest-limits page in the locale (NO-GO items, G-01/
      G-03/G-04 status, remanence and MOK limits) — no locale may
      promise more than the Spanish original.
- [ ] Support actually staffed in the language, with stated hours and
      response target; otherwise sell it as unsupported in that locale.
- [ ] Legal review for the market: consumer/warranty terms, GPL
      corresponding-source offer reachable from the product (selling
      GPL software is allowed; closing the code is not), trademark,
      and accessibility law (e.g. EU European Accessibility Act) —
      claim only the conformance that has been audited, in any language.
- [ ] The global NO-GO gates in `grietas.md` (signed releases, MOK
      chain, G-04 closure with real-bus + GNOME evidence, physical
      Lenovo proof) — i18n never substitutes for them.

Honest limit: none of the accessibility items above are verified on
hardware yet; the contrast table is computed from palette values, and
keyboard/screen-reader behavior needs a GNOME session test on the Lenovo.
