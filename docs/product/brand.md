# Marock Linux — Brand & Identity

Marock Linux is sold as its own product: a privacy-focused live operating
system with encrypted boot, a GNOME security app suite, and honest,
evidence-backed limits. It is **based on Tails** (nominative use only — see
Trademark rules). It is not "Tails with extras" and must never be marketed
that way.

## Name

- Product name: **Marock Linux**. Short form in UI where space is tight:
  **Marock**.
- Never: "Marock Tails", "Tails Marock Edition", "Tails+" or any name that
  puts Tails in the product name.
- Modes: **Marock Linux (Normal Mode)**, **Marock Linux (Secure Mode)**,
  **Marock First-Boot Setup**. These exact strings are used in the boot
  menu, docs and support material; do not invent variants per artifact
  (the ISO entries currently add parentheticals — unify before release).
- Apps: `Marock <Function>` in the user's language (Spanish UI today:
  Marock Perfiles, Marock Cifrado, Marock Anti-Stingray…). Two legacy
  English names (Control Center, Firewall) are acceptable as loanwords;
  new apps use Spanish function names.

## Tagline

**Privacy is architecture. Security is verification.**
Spanish: **La privacidad es arquitectura. La seguridad es verificación.**
Use in README, site hero, installer first screen. Do not add superlative
claims ("the most secure", "unhackable", "military-grade") — Marock's
brand is measured claims with evidence and stated limits. That honesty is
the differentiator; marketing copy must keep the honest-limits section
reachable from any sales page.

## ML mark

- The mark is the letters **ML** in bold white on pure black, as generated
  reproducibly by `apps/tools/make-wallpaper.py` (3840×2160 default
  wallpaper, "MAROCK LINUX" wordmark beneath at small size).
- Clear space: at least the height of the "M" stroke on all sides.
  Minimum size: 24 px wide (below that use the wordmark text only).
- Do not recolor, outline, gradient, rotate, or place on photography.
  Black background or transparent only; white letters only.
- The ML mark is Marock's own; never combine it with the Tails or Tor
  logos, onion imagery, or purple Tor-brand colors in a way that implies
  endorsement.

## Colors

| Role | Value | Use |
|---|---|---|
| Marock Black | `#000000` | backgrounds, boot menu, wallpaper |
| Marock White | `#FFFFFF` | ML mark, primary text on black |
| Signal Red | `#E01B24` | danger only: killswitch panic, duress, evil-twin alerts |
| Signal Amber | `#F5C211` | warnings, experimental markers |
| Signal Green | `#2EC27E` | verified/protected state |
| Neutral Gray | `#9A9996` | secondary text |

Dark theme is the default everywhere (GNOME, apps, boot). Accent colors
are semantic (state), never decorative branding.

## Voice

- Direct, technical, honest. Spanish first for user-facing UI and support;
  English for developer docs and the repo README lead.
- Every security claim names its mechanism and its limit in the same
  breath ("encrypted BOOT — stock UEFI cannot read LUKS, so a minimal
  signed stub stays in clear").
- No fear marketing, no anonymity guarantees. "Designed to…" and
  "verified by…" with a test or audit reference.
- Experimental/pre-release status is stated plainly until the final
  auditor's gates pass; the word "stable" is earned, not scheduled.

## Trademark rules (Tails / Tor)

- "Tails" is a trademark of The Tor Project, Inc. Marock Linux is not
  affiliated with or endorsed by Tails or the Tor Project. This sentence
  (or its Spanish equivalent) appears in the README licenses section, the
  product site footer, and any sales material.
- Permitted nominative use: "based on Tails 7.19.1", "upstream Tails
  behavior in Normal Mode", "replaces the stock Tails persistence app".
  Always factual, always with the version where relevant.
- Not permitted: Tails/Tor logos, "official", "certified", "powered by
  Tor" as a brand claim (Tor is a component; say "Tor enforcement
  inherited from the Tails base, unchanged in Normal Mode").
- Component names (Tor, GNOME, Debian, LUKS2, nftables) are used
  nominatively to describe what the product contains.

## Identity checklist before selling

- [ ] Boot menu strings identical across ISO and installer image.
- [ ] GNOME folder "Marock" with all apps; distinct icons per app
      (today three apps share `security-high` — replace with ML-derived
      icons before release).
- [ ] ML wallpaper default in both modes; lock screen matches.
- [ ] Installer/README/site carry tagline + trademark disclaimer.
- [ ] No Tails branding in any Marock surface except nominative text.
