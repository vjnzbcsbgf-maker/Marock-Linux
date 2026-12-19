# Marock Linux — Brand & Identity

Marock Linux is its own product concept: a privacy-focused live operating
system with encrypted BOOT/SYSTEM partitions, a GNOME security app suite,
and honest, evidence-backed limits. It is **based on Tails** (nominative
use only — see Trademark rules). It is not "Tails with extras" and must
never be marketed that way.

> **Current status gate (binding on all copy):** Marock is
> **0.3.0-experimental**. It is not "stable", not externally audited, and
> not approved for sale as a finished security product (NO-GO in
> `grietas.md` / `auditoria-producto.md`). Every sales, landing, box and
> support surface must carry the experimental status and link the honest
> limits until the P0 gates close *with hardware evidence* — not with
> unit tests alone. If a claim below conflicts with `grietas.md`, the
> grietas register wins and the copy is wrong.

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

## Prohibited claims and their honest replacements

Never use the left column, in any language, including implied form
(badges, scores, testimonials, comparison tables, SEO metadata):

| Never claim | Say instead (only if currently true) |
|---|---|
| "stable", "production-ready", "10/10", any security score | "0.3.0-experimental; gates and known gaps in `grietas.md`" |
| A proven monetary value (e.g. "worth USD 78,900") | Itemized price: media + provisioning + support + audit fund (below) |
| "externally audited / certified" | "internal audits only; external audit is a pending gate" |
| "more anonymous than Tails" | "Tails base; Marock tools can *shrink* the anonymity set if misused (relay/country pinning)" |
| "fully encrypted boot" | "BOOT/SYSTEM are LUKS2; the ESP stub (GRUB/kernel/initrd) is clear and unauthenticated until MOK chain is enrolled and proven (G-01)" |
| "signed / verified downloads" | "SHA-256 detects corruption; releases are unsigned until the offline key ceremony exists (G-03). Likewise dm-verity in Secure Mode uses a per-install key inside encrypted BOOT: it detects SYSTEM tampering without the boot password, it does not prove official origin; and an enrolled MOK alone is not a signed boot chain (`protected=false`, G-01)" |
| "presence confirmation stops local malware" | "one-time code (90 s, bound to action+params+uid+pid) shown only in the verified Marock GUI or tty; the session notification is a codeless alert because any same-uid process can monitor the session bus (BecomeMonitor/eavesdrop). G-04 stays open until a real-bus test and real GNOME/Lenovo evidence pass — treat unexpected codes as an alarm, never type them" |
| "wipes your old USB data" | "provisioning logically overwrites the full BOOT/SYSTEM/PERSIST areas before LUKS formatting (it takes minutes on slow media), but unassigned space on the stick is not overwritten and flash wear-leveling can retain old cells: no physical-erasure guarantee for a reused stick — sanitize externally first or use a new dedicated stick for high-risk data (G-32)" |
| "blocks stingrays / IMSI catchers" | "kills WWAN and heuristically warns on Wi-Fi evil twins; no SDR, no cellular IMSI-catcher detection (G-15)" |
| "duress PIN erases everything" | "app-level duress: immediate poweroff/radio cut; persistence erasure only if explicitly configured" |
| "camera/mic/GPS off by default" | Only Bluetooth is off at boot today (G-09); camera/mic/GPS state must be checked in the Privacy page until static-off defaults land with evidence |
| "unhackable", "military-grade", "NSA-proof", anonymity guarantees | Mechanism + limit + evidence link, per Voice rules |

## Premium pricing: what the price may honestly pay for

Marock is GPL-licensed: **selling is allowed, closing the code is not.**
The buyer receives the corresponding source and may copy, modify and
redistribute under the GPL. Therefore the price must never be justified
by secrecy, exclusivity, a licence to use the code, or an unproven
valuation figure. A premium price is justifiable only by things that
actually cost money and are actually delivered:

1. **Hardware**: quality USB media (16 GiB+), tested on the target class
   of machine, replaced under a stated warranty if it fails.
2. **Provisioning labour**: flashing, first-boot setup guidance,
   verification of hashes/boot modes, per-unit QA with a checklist.
3. **Support**: a named channel, stated hours, stated response target,
   in Spanish/English — only what staffing really covers. No SLA that
   nobody is on call for.
4. **Training/onboarding**: threat-model session, password/persistence
   setup, backup and recovery drill (recovery = reprovisioning; there
   is no password recovery to sell).
5. **Audit & maintenance fund**: an explicit, disclosed share earmarked
   for the external audit, signing-key ceremony and tracking Tails
   security updates. Say "funds the audit", never "audited".
6. **Logistics/taxes**: shipping, invoicing, consumer-law obligations.

Tier framework (fill prices from real costs: media + labour hours +
support load + margin; publish the breakdown, not a magic number):

| Tier | Includes | Explicitly not included |
|---|---|---|
| Descarga libre | Image + source + docs, community support | Any warranty, SLA or "stable" claim |
| USB provisionado | Tested media, provisioning, QA sheet, warranty on media | Password/data recovery (impossible by design) |
| USB + soporte | Above + support term with stated hours/response target + onboarding | Guaranteed anonymity, incident response beyond the stated scope |
| Institucional | Above + training, fleet provisioning, update tracking | Closed/proprietary builds, endorsement by Tails/Tor |

Until the NO-GO lifts, paid tiers may only be offered as clearly
labelled **experimental/beta or donation-supported** access with the
limits above shown *before* payment — never as a finished product.

## Honest comparison rules

Comparisons (vs stock Tails, Qubes OS, Whonix, a hardened distro) must
use the same dimensions for every column and include rows where Marock
loses today: maturity, external audit, signed updates, hardware
evidence, community size, persistence presets. A comparison that only
lists Marock advantages is prohibited. Every cell needs a source or an
"unverified" mark; benchmark/launch figures must name subsystem, load
and method, and never mix cold-launch with snapshot-restore numbers.

## Evidence language (how a claim graduates)

Claims graduate only with the evidence named; copy must say which rung
it is on, never borrow the next one:

1. **Designed** — in the threat model/docs only.
2. **Implemented + unit/QEMU-tested** — code exists and tests pass
   locally; say exactly that ("fail-closed in QEMU"), not "proven".
3. **Proven on target hardware** — executed on the physical Lenovo/USB
   class being sold, with the test sheet/photos archived.
4. **Externally audited** — only after an independent audit report is
   published; internal audit passes (however many agents) never count.

Today Marock's headline features sit at rung 2, some at rung 1
(`grietas.md` G-06). Pricing, box copy and comparisons must not price
or phrase rung-2 work as rung-3/4 assurance. When a gate closes, update
`grietas.md` first, then the copy that cites it — never the reverse.

## Pricing worksheet (no magic numbers)

Each paid tier publishes its arithmetic, filled from real invoices and
timed labour, e.g.: `media + shipping + provisioning minutes × rate +
QA minutes × rate + support hours reserved × rate + audit-fund share +
taxes/fees + margin`. Rules: cap units sold to the support hours
actually staffed (a sold-out tier is honest, an unanswered SLA is not);
state the media-warranty period and the refund window before payment;
the audit-fund share is disclosed as a percentage or fixed amount and
reported when spent. If a line cannot be costed, it cannot be charged
for — and no tier may charge for the GPL code itself, for secrecy, or
for assurance rungs (above) that have not been reached.

## Legal checklist before charging money

- [ ] GPL compliance pack: licence texts, corresponding source (or valid
      written offer) for every binary shipped, build scripts included;
      no extra restrictions on redistribution.
- [ ] Firmware/blob redistribution review per blob (`licensing.md` §5,
      G-29) and a complete SBOM from the verified image (G-28).
- [ ] Trademark disclaimer (below) on site, box, invoice and USB label;
      no Tails/Tor logos anywhere.
- [ ] Consumer terms in the buyer's language: experimental status,
      what support covers/excludes, media warranty, refunds, and the
      no-password-recovery fact stated before purchase.
- [ ] Privacy notice for the sales/support channel itself: collect the
      minimum (order + contact), never passwords, logs with secrets, or
      persistence contents; state retention and deletion.
- [ ] Tax/invoicing and, if shipping abroad, export rules for
      cryptographic software checked for each destination.
- [ ] Vulnerability-disclosure channel and patch SLA after upstream
      Tails releases defined (G-30) before any public beta.
- [ ] Version string unified across ISO, installer, daemon and docs
      (G-27) so a buyer can name exactly what they run.

## Identity checklist before selling

- [ ] Boot menu strings identical across ISO and installer image.
- [ ] GNOME folder "Marock" with all apps; distinct icons per app
      (today three apps share `security-high` — replace with ML-derived
      icons before release).
- [ ] ML wallpaper default in both modes; lock screen matches.
- [ ] Installer/README/site carry tagline + trademark disclaimer.
- [ ] No Tails branding in any Marock surface except nominative text.
