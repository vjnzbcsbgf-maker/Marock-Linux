# Written offer for corresponding source (template)

Ship this file, completed, with every binary distribution (ISO or USB)
of Marock Linux. Valid for at least three years from distribution
(GPL-3.0 section 6b). **Fail-closed rule:** a release must not ship
while any `<...>` placeholder remains below, and `<CONTACT>` must be
a monitored address for the whole validity period.

---

Marock Linux <VERSION> (based on Tails 7.19.1), image
<IMAGE-FILENAME> with SHA-256 <IMAGE-SHA256>, is free software under the
GNU General Public License v3 or later: you may copy, modify and
redistribute it under that license, commercially or not. The full
license text accompanies this product (`LICENSE`) and is at
https://www.gnu.org/licenses/gpl-3.0.html. The complete corresponding
source code is available at no charge:

- Marock Linux source (exact commit <COMMIT> used for this image,
  including build scripts): <REPO-URL>
- Tails 7.19.1 source: https://gitlab.tails.net/tails/tails.git
  (tag/commit <TAILS-TAG-OR-COMMIT>)
- Debian package sources: the Debian snapshot dated <SNAPSHOT-TIMESTAMP>
  recorded in the release manifest accompanying this image.
- Package manifest and applied delta: packages.manifest.tsv and
  rootfs/config/packages.delta.yaml in the repository above.

This offer is valid for three years from the date you received this
product (until <OFFER-END-DATE>). If you received this image without network access to the
above, contact <CONTACT> and the corresponding source will be
provided on a physical medium for no more than the cost of
distribution.

Marock Linux is based on Tails and Debian and includes Tor. It is not
affiliated with or endorsed by the Tails project, The Tor Project,
Inc., or Debian. Non-free firmware, where present, remains under its
vendors' licenses with notices preserved in the image; no source is
available for those blobs.
