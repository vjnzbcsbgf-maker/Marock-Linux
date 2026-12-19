# Licensing — Marock Linux

Owner: Agent 03. This is project documentation, not legal advice; the
license texts and per-file notices govern.

## Summary

| Component | License | Notes |
|---|---|---|
| Marock Linux own code (this repository: scripts, configs, docs, boot/initramfs/firewall additions) | **GPL-3.0-or-later** | Chosen for compatibility with the Tails codebase it derives from. See `MAROCK-LICENSE.md`. |
| Tails source code (upstream base, 7.19.1) | **GPL-3.0-or-later** ("GNU/GPL version 3 or above"), © Tails developers | Exceptions are documented upstream per file. Source: https://gitlab.tails.net/tails/tails.git |
| Debian packages included in the image | Each package's own license (mostly GPL/LGPL/MIT/BSD/Apache variants) | Most are taken unmodified from Debian; the authoritative notices are `/usr/share/doc/<pkg>/copyright` inside the image and must be preserved. |
| Non-free firmware blobs | Vendor licenses, redistributed as-is | Inherited from Tails/Debian to support hardware (incl. target Lenovo). Not Marock code; no source available; listed in `THIRD-PARTY.md`. |
| Tor Browser / Tor client | Their upstream licenses (MPL-2.0 / BSD-style) | Shipped unmodified; notices preserved in-image. |
| Trademarks | "Tails" is a trademark of The Tor Project, Inc. | Marock must not use Tails/Tor branding to imply endorsement or official status. |

Upstream reference (checked 2026-12-16):
https://www1.tails.net/doc/about/license/index.en.html — states Tails source
is GPL v3 or above, most included software is unmodified Debian packages,
closed-source firmware is included, and "Tails" is a Tor Project trademark.

## What a Marock release must publish (GPL compliance checklist)

1. **Corresponding source for everything Marock modifies or adds**: this
   repository at the exact commit used for the image, including build
   scripts (`build/`), so recipients can rebuild the transformation.
2. **Upstream source pointers, pinned**: Tails 7.19.1 git tag/commit and the
   Debian snapshot timestamp for the included packages (the same mechanism
   Tails itself uses: Tails-specific source in its git repos, Debian package
   source in its APT snapshot). Pin values live in the release manifest
   (`rootfs/config/reproducibility.md`); a release with empty pins must not
   ship.
3. **License texts**: full GPL-3.0 text and the in-image
   `/usr/share/common-licenses/` + per-package `copyright` files preserved
   unmodified in the image; `LICENSES/` in the repo carries the Marock
   license statement, attribution and third-party inventory.
4. **Modification notices**: files derived from Tails source keep upstream
   copyright headers and gain a dated "modified by Marock Linux" notice
   (GPL-3.0 §5a). Never strip upstream notices.
5. **Written source offer** (`SOURCE-OFFER.md`) accompanying any binary
   distribution (ISO/USB), valid for at least three years (GPL-3.0 §6b),
   covering recipients who got the binary without the repo.
6. **No additional restrictions**: Marock must not impose terms that limit
   recipients' GPL rights in the combined work (no EULA, no activation, no
   anti-redistribution clause). Secure Boot/MOK enrollment is a user choice,
   never a lock: users must remain free to build and boot modified versions
   with their own keys (GPL-3.0 anti-tivoization spirit, §6 installation
   information where applicable).
7. **Attribution without endorsement**: credit Tails/Debian/Tor as in
   `ATTRIBUTION.md`; do not use their logos/names as Marock branding.

Selling Marock as a product: see `docs/product/licensing.md`
(compliance checklist, firmware commercial-redistribution risk,
trademark rules, draft source offer). The GPL permits charging any
price for a copy; a premium tier may charge only for hardware,
preparation/verification, support, warranty of service and a
disclosed contribution to future audit work — never for exclusive
software rights, stronger anonymity than the free download, or an
audit/stable status that does not exist (licensing.md §8.1–§8.2).
Until the §9 gates pass (per-blob firmware clearance, SPDX gate
green, completed source offer with zero placeholders, physical
Secure evidence), distribution stays free and experimental.

## Files here

- `MAROCK-LICENSE.md` — license grant for Marock's own code.
- `ATTRIBUTION.md` — required credits and trademark rules.
- `THIRD-PARTY.md` — inventory completed 2026-12-17 from the extracted
  7.19.1 image (1,868 packages; 25 firmware/microcode packages with
  license flags). Per-blob firmware clearance (`WHENCE` matching) and
  lawyer review remain open gates before any sale; until then Marock
  is 0.3.0-experimental, free distribution only, NO-GO for stable or
  audited claims (see `docs/product/licensing.md` §8.1/§9).
- `SOURCE-OFFER.md` — template written offer shipped with binaries.
