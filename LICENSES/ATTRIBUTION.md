# Attribution

Marock Linux is an independent derivative work. It is not Tails, is not
affiliated with or endorsed by the Tails project, The Tor Project, Inc.,
or Debian.

- Based on **Tails 7.19.1** (https://tails.net), Copyright (C) Tails
  developers, GPL-3.0-or-later. Source:
  https://gitlab.tails.net/tails/tails.git (exact tag/commit pinned in
  each release manifest).
- Built from **Debian** GNU/Linux packages, unmodified except as recorded
  in `rootfs/config/packages.delta.yaml`; per-package copyright notices
  live in `/usr/share/doc/<pkg>/copyright` inside the image.
- Includes **Tor** and **Tor Browser** unmodified, under their upstream
  licenses. "Tor" and the Onion logo are trademarks of The Tor Project,
  Inc.; "Tails" is a trademark of The Tor Project, Inc.

- **Debian** is a trademark of Software in the Public Interest, Inc.;
  **Linux** is a trademark of Linus Torvalds. Nominative/descriptive
  use only, no logos in Marock branding.
- Firmware/microcode blobs remain © their vendors under the terms in
  `THIRD-PARTY.md` §4; vendor names identify the hardware they support
  and imply no endorsement of Marock.

Rules: keep this attribution in the repo and in release notes; never use
Tails/Tor/Debian logos as Marock branding; never describe Marock as an
official Tails/Tor product; bug reports for Marock go to Marock, not
upstream, unless reproduced on stock Tails.
