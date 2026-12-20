<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Written offer for corresponding source — Marock Linux

Canonical, ship-ready source-offer text plus the per-release record that
must accompany it. Project documentation, **not legal advice**; the
license texts govern. Companion documents: `docs/product/licensing.md`
(why and what the GPL requires), `LICENSES/README.md` (release
checklist), `LICENSES/THIRD-PARTY.md` (component inventory and pins).
`LICENSES/SOURCE-OFFER.md` is the older in-repo template: a release must
ship the text in §2 below together with the completed record in §3, and
must never ship that template — or this file — with its instructional
sections presented as if they were the completed offer.

## 1. The no-dangerous-placeholders rule

A placeholder is dangerous when it can reach a recipient looking like a
fact: an invented contact address, a guessed end date, a copied hash, a
commit or snapshot timestamp taken from a previous release. Any of
those makes the offer false for the binary actually conveyed. Therefore:

- The offer text in §2 contains **no fill-in blanks**. Everything in it
  is either permanent (repository and upstream URLs, the pinned Tails
  base) or defined by reference to records that travel with the image
  (its `manifest.json`, `SHA256SUMS`, `packages.manifest.tsv`).
- Per-release values live only in the §3 record, and each one names its
  single source of truth. A value that cannot be read from that source
  is not estimated, copied from the last release, or left blank: the
  release stops (fail-closed, §4).
- Dates are computed, never typed from memory: the offer end date is
  the last distribution date of that image plus three years (§3).
- Contact channels are only published after a test message has been
  received through them (§3). An unmonitored address in a shipped offer
  is worse than no physical-medium promise, because it silently breaks
  the GPL-3.0 §6b duty for the whole validity period.

## 2. Offer text (ship verbatim with every image or release)

Ship this section, unchanged, in the image and on the release page. For
a download it is the GPL-3.0 §6d notice (source from the same place, at
no extra charge); for a physical medium it is the §6b written offer,
valid for at least three years and to any third party who possesses it.

> **Written offer for corresponding source — Marock Linux**
>
> Marock Linux is free software. Marock's own code and documentation
> are licensed under the GNU General Public License, version 3 or (at
> your option) any later version. It is based on Tails 7.19.1
> (GPL-3.0-or-later, © the Tails developers) and built from Debian
> GNU/Linux packages, each under its own license. You may copy,
> modify and redistribute this software, commercially or not, under
> those licenses. The full GPL-3.0 text accompanies this product and
> is at https://www.gnu.org/licenses/gpl-3.0.html; per-package
> copyright and license notices are preserved in the image under
> `/usr/share/doc/` and `/usr/share/common-licenses/`.
>
> The complete corresponding source code for the exact image you
> received — including the scripts used to build and install it — is
> available at no charge:
>
> - **Marock Linux**: https://github.com/vjnzbcsbgf-maker/Marock-Linux
>   at the commit recorded in the release metadata accompanying this
>   image (the same version string as `marock_version` in the image's
>   `manifest.json`). If the metadata names a tag, that tag points at
>   the same commit.
> - **Tails 7.19.1**: https://gitlab.tails.net/tails/tails.git, tag
>   `7.19.1`, commit `3bbd4d2c0b80354c1022caaabf7d7a096eb5438c`. This
>   also covers the Tails-patched package builds in the image
>   (for example the `apparmor`, `flatpak` and `gnome-software`
>   builds whose versions carry a `tails` suffix in the package
>   manifest): their source is the Tails tree and Tails APT sources,
>   not stock Debian.
> - **Debian packages**: https://snapshot.debian.org, at the snapshot
>   timestamp recorded in the release metadata accompanying this
>   image. The accompanying `packages.manifest.tsv` lists every
>   binary package and version in the image, so each binary maps to
>   its source package in that snapshot. This covers, among others,
>   the Linux kernel, and the `cryptsetup` binary and libraries that
>   Marock also copies unmodified into the initramfs.
> - **Tor Browser** (shipped outside the Debian package system, under
>   MPL-2.0 and component licenses):
>   https://gitlab.torproject.org/tpo/applications/tor-browser, at
>   the source stamp recorded inside the image's Tor Browser tree.
>
> The image this offer covers is identified by the file name and
> SHA-256 in the accompanying `SHA256SUMS`; the offer end date and
> the other per-release values are in the accompanying release
> record. This offer is valid for at least three years from the date
> you received this product, and for as long as the binary is offered
> for download from the same place, whichever is later. Downloading
> the source requires no account and no payment.
>
> If you cannot use the network locations above, request the
> corresponding source on a physical medium through
> https://github.com/vjnzbcsbgf-maker/Marock-Linux/issues and it will
> be provided for no more than the reasonable cost of physically
> performing that distribution. You do not need to have bought
> anything, or to prove purchase, to use this offer.
>
> Nothing in the sale, download or support terms for Marock Linux
> adds restrictions to the rights above. The Marock name and logo are
> trademarks and are not licensed by the GPL; modified builds must
> not present themselves as official Marock releases. Non-free
> firmware and microcode, where present, remain under their vendors'
> licenses with notices preserved in the image; no source code is
> available for those blobs, and this offer does not claim otherwise.
>
> Marock Linux is not Tails and is not affiliated with or endorsed by
> the Tails project, The Tor Project, Inc., or Debian. "Tails" and
> "Tor" are trademarks of The Tor Project, Inc.; "Debian" is a
> trademark of Software in the Public Interest, Inc.

Notes for whoever ships it (not part of the offer):

- The Tails pin above is the current base (`build/config.env`:
  `TAILS_VERSION="7.19.1"`; commit from `LICENSES/THIRD-PARTY.md`,
  read from the pinned image's `os-release`). On any base bump this
  section must be regenerated from the new image in the same change
  that bumps the pin — a stale pin here is exactly the dangerous
  placeholder §1 forbids, just spelled as a real-looking value.
- If a future release is built from a different repository location,
  update the two Marock URLs here and keep the old location answering
  (redirect or mirror) until every offer pointing at it has expired.

## 3. Per-release record (complete from source, ship with the offer)

One record per image file. It ships on the release page and, for
physical media, printed or on the medium itself. Every field is copied
mechanically from its source of truth and checked as shown; a field
that fails its check blocks the release (§4).

| Field | Source of truth | Check before shipping |
|---|---|---|
| `marock_version` | `manifest.json` in the image (`marock_version`), itself from `MAROCK_VERSION` in `build/config.env` | Matches the release tag and the image file name; experimental builds keep the `-experimental` suffix everywhere |
| `image_filename` | The artifact actually uploaded or flashed | Matches the name in `SHA256SUMS` byte for byte |
| `image_sha256` | `SHA256SUMS` generated after the image is final (`scripts/release/make-release.sh`) | 64 lowercase hex chars; recomputed from the shipped file, never from inside the image (an image cannot contain its own final hash) |
| `source_commit` | The git commit the image was built from, recorded in the release metadata | Full 40-hex commit exists in the public repository and contains the `build/` scripts that produced the image; a tag, if used, resolves to this commit |
| `tails_version`, `tails_commit` | `build/config.env` and the base image's `os-release`, as inventoried in `LICENSES/THIRD-PARTY.md` | Equal to the pin stated in §2; any difference means §2 must be regenerated first |
| `debian_snapshot` | The snapshot timestamp recorded when the base image's packages were resolved | Timestamp resolves at snapshot.debian.org and the manifest's package versions exist in it; spot-check the kernel and `cryptsetup-bin` source packages |
| `packages_manifest_sha256` | SHA-256 of the shipped `packages.manifest.tsv` (the image's `filesystem.packages` content) | Recomputed from the shipped file; package count matches the image |
| `distribution_start` | First date this image is offered to anyone (download or physical) | Real calendar date, not the build date if distribution starts later |
| `offer_end_date` | Computed: last distribution date of this image + 3 years | Recomputed whenever distribution continues past the date first assumed; the printed date is never earlier than that computation |
| `physical_medium_contact` | The channel named in §2 (repository issues), or a postal/email address added to §2 for physical sales | A test request sent through the channel was received and answered before first distribution, and the channel is assigned to a person for the whole validity period |
| `source_availability_checked` | Manual or scripted fetch of every URL in §2 plus the snapshot and commit above | Date of the check recorded; all locations answered without an account or payment |

Two fields deserve emphasis because they are the ones this project has
historically been tempted to fill from memory:

- `debian_snapshot`: as of this writing the snapshot timestamp for the
  Tails 7.19.1 package set is **not yet recorded** in the release
  manifest (`rootfs/config/reproducibility.md` requires recording it).
  Until it is recorded and verified as above, a release may not claim
  the Debian part of §2 is complete. Recording it is a release task,
  not a documentation edit: do not back-fill a plausible timestamp.
- `physical_medium_contact`: the repository-issues channel in §2 is
  real but requires a GitHub account, which sits badly with this
  product's anonymity promise. Before the first **physical** sale or
  giveaway, either confirm that channel is monitored for source
  requests for the full offer period, or add an account-free contact
  (postal address or monitored mailbox) to §2 and test it. Until one
  of those is done, distribution stays download-only, where §6d is
  satisfied by the source links themselves.

## 4. Fail-closed gates

Do not publish, sell or hand out an image when any of these hold:

1. Any §3 field is missing, fails its check, or was copied from a
   previous release instead of its source of truth.
2. The shipped offer text differs from §2 without the difference being
   reviewed against `docs/product/licensing.md` §3–§4 (corresponding
   source completeness; no additional restrictions).
3. The offer text, record, or image contains leftover template
   markers: angle-bracket blanks, to-do markers, example domains, or
   all-zero hashes/dates. A grep for those patterns over the shipped
   files is part of the release check, and a hit stops the release.
4. The source at `source_commit` is not publicly fetchable at the URL
   in §2 at distribution time (private repo, force-pushed-away
   commit, tag moved). Publish the source first, then the binary.
5. `offer_end_date` has passed while the image is still being
   distributed, or the physical-medium contact has stopped being
   monitored. Extend the record and re-ship the offer, or stop
   distributing that image.
6. Firmware terms for the shipped blobs have not cleared the intended
   distribution (`docs/product/licensing.md` §5). The source offer
   does not cure a firmware license that forbids the sale.

## 5. Keeping the offer alive

- Keep the repository, the release metadata, `SHA256SUMS` and
  `packages.manifest.tsv` fetchable until the latest `offer_end_date`
  of any image that references them, even after newer releases
  supersede it. Deleting an old release's metadata while its offer is
  still valid breaks the offer for everyone holding that image.
- Re-run the §3 availability check at least when a new release ships
  and whenever hosting changes; record the date in the record.
- If a source location must move, leave a redirect or mirror at the
  old location for the remaining validity period and update §2 for
  future images. Existing recipients only have the text they received.
- Withdrawn or superseded images keep their offers: withdrawal stops
  new distribution, it does not shorten the three years owed to
  people who already received the binary.
