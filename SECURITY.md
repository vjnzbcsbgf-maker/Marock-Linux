# Marock Linux — Security Policy

| Field | Value |
|---|---|
| Version | 0.2 (pre-release) |
| Date | 2026-12-18 |
| Owner | Marock maintainer (to be named before any commercial release) |
| Companions | `THREAT_MODEL.md` (R-01…R-20); `docs/product/grietas.md` (current G-xx register) |

Marock Linux is an **experimental**, privacy-focused live operating system
derived from Tails 7.19.1 (current build: 0.3.0-experimental). It is not
production-ready or stable, has not completed an external security audit,
and must not be presented as a replacement for Tails, as "10/10", or as a
proven-value commercial product until the release gates in
`docs/product/grietas.md` close with physical evidence and independent review.

## 1. Supported versions

| Version | Status | Security fixes |
|---|---|---|
| 0.3.0-experimental and earlier pre-releases | Development/testing only | Best effort; **no security guarantee or patch SLA** |
| Future stable releases | None exist yet | To be defined at first release, incl. support window |

Until a stable release exists, assume any Marock image may contain known,
documented weaknesses. `docs/product/grietas.md` is the current register;
notably boot code is unauthenticated without a verified MOK-signed chain
(G-01/R-01), there is no real offline release-signing key yet (G-03), and
presence confirmation is reopened (G-04, §7).

Upstream components keep their own lifecycles: Tails, Debian, Tor, Tor
Browser and the Linux kernel publish their own advisories. Marock tracks
them (risk R-18) but cannot promise same-day incorporation; a Marock build
may lag an upstream fix. Check the build's base version before trusting it.

## 2. Reporting a vulnerability

**Do not publish exploit details publicly before a fix or the disclosure
deadline (§3). Do not include real user data, passphrases, or persistence
contents in a report.**

Known gap (R-14/G-30): Marock does not yet have a dedicated security
mailbox, a published PGP key, or a post-release patch SLA. Until it does, use this route:

1. If the project repository offers **private vulnerability reporting**
   (e.g. GitHub Security Advisories), use it — that is the preferred channel.
2. Otherwise, open a public issue containing **only** a title such as
   "Security report — requesting a private channel", the affected component
   (boot / encryption / network / persistence / build), and severity
   estimate. **No technical details, no proof-of-concept.** A maintainer
   will provide a private channel.
3. If the flaw is in upstream Tails, Tor, Debian or the kernel rather than
   in Marock's changes, also report it to that project through its own
   security process; tell us you have done so (without duplicating embargoed
   details) so we can track exposure.

A useful report includes: affected version/commit and mode (Normal /
Secure), hardware (e.g. Lenovo IdeaPad L340-15API or VM), reproduction
steps, observed vs expected behaviour, impact against the assets in
`THREAT_MODEL.md` §3, and any suggested mitigation. Proof-of-concept code
is welcome in the private channel; keep it minimal and harmless.

### Safe harbour

Good-faith security research on your own devices and your own Marock
installations is welcome. Do not access other people's data, do not test
against infrastructure you do not own, and do not use a finding to harm
users. Within those bounds the project does not intend to pursue legal action
over a report made under this policy, and will credit reporters who wish
to be named. This is a statement of project intent, not legal advice or
immunity, and it cannot bind third parties or authorities.

## 3. Disclosure process and timelines

Marock is a small, volunteer-scale project; timelines are targets, stated
honestly rather than as guarantees.

| Step | Target |
|---|---|
| Acknowledge report | 7 days |
| Confirm / reject with reasoning, assign severity | 14 days |
| Fix or documented mitigation for Critical/High | 90 days from report |
| Public disclosure | At fix release, or 90 days after report, whichever is first |
| Extension | Only by mutual agreement, e.g. coordinated upstream embargo |

Severity follows the register convention in `THREAT_MODEL.md` §10
(Critical / High / Medium / Low, impact × likelihood for the intended
user). Critical = de-anonymisation, passphrase/persistence disclosure, or
silent system compromise. A finding that merely restates a documented
limitation (§7.2 of the threat model — compromised firmware, coercion,
global traffic correlation, weak passphrase) will be closed as
"documented limitation" with a pointer, unless it shows the limitation is
worse than documented.

Every confirmed finding gets an `R-xx`/`G-xx` register entry before or
alongside its fix, and the fix ships with a test that would have caught it
— for session-bus, boot and provisioning flaws, a test against the real
mechanism (real bus, FAT UUIDs, seeded plaintext), not a stub that assumes
the property being tested. Security fixes are announced in release notes
with the affected versions and upgrade instructions — never silently.

## 4. Scope

**In scope:** Marock boot chain and boot profiles; LUKS2 system/persistence
layout and passphrase handling; dm-verity/signed-manifest verification;
initramfs; firewall and Anti-Chupón rules and accounting; Tor integration
as shipped; build, remaster and release pipeline; signing and checksum
verification procedures; documentation that overstates a security property
(an overstated claim is a security bug here).

**Out of scope:** vulnerabilities solely in upstream Tails/Debian/Tor/
kernel with no Marock-specific exposure (report upstream; we track via
R-18); attacks requiring compromised firmware or malicious hardware;
coercion of the user; social engineering of individual users; carrier
billing or telecommunications access controls — Marock does not circumvent
them, and reports asking it to will be closed.

## 5. Security design rules (binding on contributors)

1. Security by design; least privilege; defence in depth; fail safe.
2. Never disable an upstream Tails security mechanism to ease customisation.
3. No plaintext secrets anywhere: not in the repo, boot arguments, logs,
   temporary files, or build artifacts. Passphrases are user-chosen at
   install/first boot; never shared, embedded, or default.
4. Encryption and integrity are separate properties; claim each only with
   its own mechanism and test. No simulated security features: if it
   cannot be implemented and tested, document the limitation instead.
5. No telemetry, no undocumented network connections, no browser changes
   that make Marock users distinguishable from Tails users.
6. Anti-Chupón is transparent accounting plus default-deny on top of Tor
   enforcement. It never bypasses Tor and never circumvents carrier
   billing. Its accounting data is volatile and minimal (R-15).
7. Every security-sensitive change needs independent review and a test;
   Any Critical/High finding blocks stable/commercial claims until closed
   with evidence or explicitly accepted in the register.
8. Never send a presence/authorization secret over the session D-Bus: any
   same-uid process can BecomeMonitor/eavesdrop it. Notifications may
   announce, never carry the code. Sanitisation and overwrite claims must
   match the bytes actually overwritten, including reused-media remanence
   inside and outside the encrypted partitions.
9. Marketing is a security surface: no stable/audited/perfect-score or
   unproven monetary-value claims, no price implying exclusivity over
   GPL code, and every commercial claim must be dated and traceable to
   `docs/product/grietas.md` evidence. A unit test with a stub that
   assumes the real format (e.g. a long UUID for a FAT volume) is not
   evidence for the real layout.

## 6. Verifying a Marock download

No real Marock release-signing key exists yet (G-03); signing tooling is
fail-closed without one. Treat every current image/artifact as an
**unsigned experimental build**. A SHA-256 from the same channel as the
download detects corruption, not origin. Once a key ceremony is done, an
image is verified only if **all** of the following hold:

- The SHA-256 checksum matches the value published with the release.
- The signed release metadata verifies against the published Marock
  release key, obtained through a channel independent of the download.
- The base Tails version and known-open register items for that build are
  stated in its release notes.

An ISO is not encrypted and cannot be: it is a transport/live medium.
Confidentiality at rest exists only in the installed USB layout
(LUKS2 system + optional LUKS2 persistence), and boot-code authentication
exists only with Secure Boot plus a verified chain signed by the enrolled
Marock MOK key — enrolment alone authenticates nothing. Any download
claiming otherwise — or claiming free mobile data — is not Marock.

## 7. Known open issues (2026-12-18)

The canonical, dated register is `docs/product/grietas.md`; this summary
must not be read as closing anything it lists as open. Headlines:

- **G-01/R-01 (Critical):** ESP boot code unauthenticated. Guided MOK
  enrolment exists, but `protected=false` until a MOK-signed chain
  (grub.cfg/cmdline/initrd/squashfs) is verified on hardware; evil-maid
  passphrase capture remains possible.
- **G-02 (implemented in code, evidence pending):** Secure now verifies
  dm-verity + a signed manifest fail-closed before exposing SYSTEM. The
  signing key is per-installation inside encrypted BOOT, so this does not
  prove official origin, a passphrase holder could re-sign, authenticated
  anti-rollback is pending, and full physical Lenovo evidence is missing.
- **G-03:** no real offline release key; downloads/updates are not
  origin-authenticated and the update path fails closed.
- **G-04 (reopened):** presence codes must not travel over the session
  bus (BecomeMonitor/eavesdrop by any same-uid process). GUI-verified/tty
  delivery with code-free notifications is the direction, but a real-bus
  test and physical GNOME evidence are still required; do not claim a
  compromised `amnesia` process cannot disarm protections.
- **G-06:** the full wizard + Secure/Normal + negative tests are not yet
  proven end-to-end on the physical Lenovo; QEMU/local tests are not a
  substitute.
- **G-31 (fixed in code/unit, physical evidence pending):** Secure
  rejected MAROCKLIVE's real short FAT UUID (`XXXX-XXXX`) and died on the
  provisioned layout; the fix accepts that format without widening the
  LUKS/ext UUID check. QEMU and physical Lenovo Secure boot still gate
  any claim that the real layout boots.
- **G-32 (reused-media remanence, evidence pending):** provisioning now
  logically overwrites whole BOOT/SYSTEM/PERSIST partitions before
  `luksFormat` (seeded-interior unit test passes), but unassigned space
  is not erased, flash wear-leveling can retain unreachable cells, and
  QEMU/physical timing evidence is pending. Use new or verifiably
  sanitised media for sensitive use; never claim forensic destruction.
- **G-33 (recovery coverage):** BORRAR/installer validation now has
  stubbed behavioural tests, but QEMU interrupted-provisioning,
  recovery/persistence branches with real answers, and physical Lenovo
  recovery remain unproven.
- **Defaults/metadata:** camera/microphone are not off by default (only
  Bluetooth is); some local state/alerts and LUKS labels/UUIDs are visible
  to local processes/observers. No plausible deniability is claimed.
- **Process gaps:** no security mailbox/PGP key or patch SLA (R-14/G-30),
  upstream patch-lag process not yet running (R-18), and legal review,
  firmware-licence review and external audit are still release gates.

Closing or explicitly accepting each item, with evidence, is a release
gate. Until then: experimental only — no stable, audited, or
more-anonymous-than-Tails claims.
