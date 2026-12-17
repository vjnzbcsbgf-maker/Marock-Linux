# Marock Linux — Internationalization (i18n) & Accessibility Plan

Status: plan + first step done (English desktop entries). GUI strings are
currently Spanish-only. Selling internationally requires English first,
then additional locales. This document inventories the work and defines
how to do it without breaking the security UX.

## 1. Current state

- All Marock GUI apps ship Spanish UI text hardcoded in Python.
- Desktop entries now carry `Name[en]` / `Comment[en]` (done 2026-12-17,
  all 12 entries in `apps/rootfs/usr/share/applications/`), so the GNOME
  menu is correct in English sessions today.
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

| File | Lines | Unique user-facing strings | Spanish-looking |
|---|---:|---:|---:|
| `marock-control` | 652 | 107 | 70 |
| `marock-profiles` | 714 | 96 | 63 |
| `marock-tor` | 754 | 74 | 43 |
| `marock-killswitch` | 374 | 38 | 17 |
| `marock-stingray` | 335 | 21 | 11 |
| **Total** | **2,829** | **336** | **204** |

Plus: 12 desktop entries (Name/Comment/Keywords), daemon error strings
returned to the GUI (`marock-agentd` + `lib/marock/*.py` messages),
first-boot TTY wizard (`marock-wizard`, console — separate effort),
GRUB menu entries, and docs.

Translation volume is small (~350 GUI strings): one professional pass
ES→EN is days, not months. The engineering (gettext plumbing) is the
bigger part.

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
    validation, pseudo-locale screenshot pass.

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
- [ ] Mnemonics (`use_underline`) on primary buttons — currently **0**
      in all GUI apps; add for Apply/Panic/Restore/Unlock etc.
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

## 5. Sequencing for product launch

1. EN desktop entries — **done**.
2. gettext plumbing + EN translation of 336 GUI strings (launch blocker
   for international sales).
3. Keyboard mnemonics + focus order + accessible names (launch blocker
   for enterprise procurement questionnaires).
4. Orca pass + reduced-motion + text-scaling verification.
5. pt-BR/de/fr via community PO workflow with native review of warnings.
6. Wizard EN/ES selection.

Honest limit: none of the accessibility items above are verified on
hardware yet; the contrast table is computed from palette values, and
keyboard/screen-reader behavior needs a GNOME session test on the Lenovo.
