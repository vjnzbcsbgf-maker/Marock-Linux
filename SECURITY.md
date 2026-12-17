# Marock Linux — Security Policy

| Field | Value |
|---|---|
| Version | 0.1 (initial, pre-release) |
| Date | 2026-12-16 |
| Owner | Agent 24 — Security Auditor |
| Companion | `THREAT_MODEL.md` (actors, assets, open risk register R-01…R-20) |

Marock Linux is an **experimental**, privacy-focused live operating system
derived from Tails 7.19. It is not production-ready, has not completed an
independent security audit, and must not be presented as a replacement for
Tails until the release acceptance criteria in `THREAT_MODEL.md` §9–§10
are met and Agent 30 (Independent Final Auditor) approves release.

## 1. Supported versions

| Version | Status | Security fixes |
|---|---|---|
| Pre-release / experimental builds (current) | Development only | Best effort; **no security guarantee** |
| Future stable releases | None exist yet | To be defined at first release, incl. support window |

Until a stable release exists, the only safe assumption is that any Marock
image may contain known, documented weaknesses (see the open register in
`THREAT_MODEL.md` §10 — notably R-01: boot code is unauthenticated unless
Secure Boot is enabled with an enrolled Marock MOK key).

Upstream components keep their own lifecycles: Tails, Debian, Tor, Tor
Browser and the Linux kernel publish their own advisories. Marock tracks
them (risk R-18) but cannot promise same-day incorporation; a Marock build
may lag an upstream fix. Check the build's base version before trusting it.

## 2. Reporting a vulnerability

**Do not publish exploit details publicly before a fix or the disclosure
deadline (§3). Do not include real user data, passphrases, or persistence
contents in a report.**

Known gap (R-14): Marock does not yet have a dedicated security mailbox or
a published PGP key. Until it does, use this route:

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
users. Within those bounds we will not pursue legal action over a report
made under this policy, and we will credit reporters who wish to be named.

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

Every confirmed finding gets an `R-xx` entry in the threat-model register
before or alongside its fix, and the fix ships with a test that would have
caught it (Agents 25/27). Security fixes are announced in release notes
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
   Agent 30 may block release over any Critical/High finding.

## 6. Verifying a Marock download

Until the release pipeline (Agent 29) publishes its final procedure, treat
any image as unverified unless **all** of the following hold:

- The SHA-256 checksum matches the value published with the release.
- The signed release metadata verifies against the published Marock
  release key, obtained through a channel independent of the download.
- The base Tails version and known-open register items for that build are
  stated in its release notes.

An ISO is not encrypted and cannot be: it is a transport/live medium.
Confidentiality at rest exists only in the installed USB layout
(LUKS2 system + optional LUKS2 persistence), and boot-code authentication
exists only with Secure Boot plus an enrolled Marock MOK key. Any download
claiming otherwise — or claiming free mobile data — is not Marock.

## 7. Known open issues at project start

The initial register (R-01…R-20) lives in `THREAT_MODEL.md` §10 and is
part of this policy by reference. Headlines: unauthenticated boot code
without MOK enrollment (R-01, Critical); no Marock-specific claim yet
test-verified (R-02, Critical); remaster-based prototype with unproven
reproducibility (R-03); undefined key rotation/revocation and update path
(R-04, R-05); unmeasured distinguishability from Tails (R-07); no security
mailbox/PGP key yet (R-14); fork patch-lag process not yet running (R-18).
Closing or explicitly accepting each item, with evidence, is a release gate.
