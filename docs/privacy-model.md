# Marock Linux — Privacy Model

> **Design/model document** (Tails 7.19 baseline; current base 7.19.1).
> Present-tense statements describe the intended model; implementation
> is experimental and not yet leak-/hardware-tested end to end. Current
> state: `README.md` honest limits.

Agent 19 (Privacy Fingerprinting Researcher), phase 1–3.
Baseline: `docs/BASELINE.md` (Tails 7.19, Tor Browser 16.0.4, Tor client
0.4.9.18, Linux 6.12.121). Companion detail: `privacy/fingerprinting.md`.

## 1. Governing principle: do not shrink the anonymity set

Marock's privacy value comes from Tails and Tor, not from novelty. A Marock
user is, by construction, a member of a far smaller population than a Tails
user. Therefore every Marock-specific change is judged by one test first:

> **Indistinguishability test.** If a change is observable by a website, a
> network observer, a local network, or a later forensic examiner, and a
> stock Tails 7.19 system would not produce the same observation, the change
> is forbidden unless it is strictly necessary for the encrypted-boot design
> and is documented as a known distinguisher.

Corollaries:

- Local-only changes (LUKS2 system partition, dm-verity, boot menu, local
  traffic accounting, local alerts) are acceptable because they emit no
  network-visible signal — provided they never phone home, never add
  telemetry, and never alter traffic shape, timing, or destinations.
- "More hardening" that changes observable behavior is a privacy regression,
  not an improvement. Uniqueness is identification.
- Normal Mode must remain upstream-compatible Tails behavior. Secure Mode
  must be network-identical to Normal Mode; only local storage/boot differ.
- No Marock branding may leak into any network-visible string: no user-agent
  tokens, no hostname, no DHCP vendor class, no TLS fingerprint changes, no
  custom search engine, no update check to a Marock server from the live
  session (see §7 and the forbidden list in `privacy/fingerprinting.md`).

## 2. What Marock inherits, and what it must not assume

Inherited unchanged from Tails (to be re-verified against the 7.19 source by
Agent 02 and leak-tested by Agents 17/18/27; not assumed):

- All traffic forced through Tor by the upstream firewall design; clearnet
  only via the explicitly warned Unsafe Browser.
- Tor Browser with upstream fingerprinting defenses (§3).
- MAC address anonymization enabled by default (§4).
- Amnesic live session: tmpfs overlay, no swap, RAM wipe on shutdown (§6, §8;
  implementation owned by Agents 12/13).
- Optional encrypted persistence, off unless created (§6; Agent 14).
- Metadata cleaning tooling (MAT2) shipped upstream (§5).

Not inherited automatically: any guarantee about the remastered prototype
ISO (Secure Boot signatures break without an enrolled MOK — see baseline),
the installed-USB layout, or Marock-added components (Anti-Chupón accounting,
initramfs unlock). Each must be tested on its own; see §9.

## 3. Browser fingerprinting

Tor Browser's defense is uniformity: every user presents the same surface.
Marock preserves it by changing nothing.

- Ship Tor Browser exactly as upstream Tails 7.19 ships it: same version,
  same preferences, same bundled fonts, same default security level, same
  letterboxing, same reported timezone/language/screen characteristics.
- No added extensions, themes, search engines, bookmarks, homepage, or
  pre-seeded profile. No preference "hardening" (see forbidden list F-01…F-14
  in `privacy/fingerprinting.md`): a hand-tuned `about:config` is a
  fingerprint, and several popular tweaks weaken Tor Browser's own defenses.
- User guidance (documentation, not enforcement): do not maximize/resize
  past letterboxing in ways that defeat it, do not install add-ons, do not
  change language/timezone/zoom defaults, prefer the default security level
  unless a site requires otherwise, and use a New Identity / restart to
  separate contexts rather than containers or profiles.
- Persistent Tor Browser data (bookmarks etc.) links sessions by design;
  §6 treats it as opt-in with an explicit warning.
- Bridges/pluggable transports change what the local network/ISP sees, not
  what websites see; their use is a user decision documented by Agent 17,
  never a Marock default that differs from Tails defaults.

Detail, surface-by-surface table, and verification method:
`privacy/fingerprinting.md`.

## 4. MAC address anonymization and local-network identity

Goal: the local network (Wi-Fi AP, hotel, ISP router) must not learn a
stable hardware identity, and Marock must look like Tails on the wire.

- Preserve upstream behavior: MAC anonymization on by default, applied
  before association/DHCP so the real MAC is never transmitted, randomized
  per network/session as upstream does; the Welcome Screen opt-out remains
  available with its upstream warning (some networks require a registered
  MAC). Marock adds no second randomization layer — double-spoofing risks
  race conditions where the real or a stable intermediate MAC leaks, and a
  different randomization pattern (OUI choice, locally-administered bit,
  change frequency) is itself a distinguisher.
- Hostname: keep upstream's non-identifying, randomized hostname behavior.
  Never set `marock`, the user's name, or a stable hostname in DHCP requests,
  mDNS, or NetBIOS/LLMNR (which must stay as upstream leaves them — off or
  Tor-contained; Agent 15/18 to verify no clearnet name-service chatter).
- DHCP: client identifier and option set/order must remain upstream's;
  DHCP fingerprinting must not reveal "Marock" or a non-Tails stack.
- Wi-Fi probing: preserve upstream NetworkManager behavior (no directed
  probes for remembered SSIDs — persistence of known networks is opt-in,
  §6). Bluetooth and other radios: upstream defaults only; no Marock
  auto-enable. Airplane-mode / radio kill behavior unchanged.
- IPv6: follow upstream Tails policy exactly (Agent 18 owns enforcement and
  leak tests). Marock must not enable SLAAC stable addresses, DHCPv6, or
  mDNS over IPv6 in a way Tails does not.
- Captive portals: use the upstream Unsafe Browser flow; never add a
  Marock portal-probe service, connectivity-check URL, or NTP server set
  that differs from upstream — each is a network-visible distinguisher and
  a potential clearnet leak. Time synchronization stays upstream's
  Tor-based mechanism; no direct NTP.

## 5. Metadata handling

Metadata identifies people even when content does not. Marock's job is to
make the upstream tools obvious and to add no new metadata of its own.

- Ship and surface upstream MAT2 for cleaning files before sharing
  (photos/EXIF incl. GPS, PDFs, office documents, audio/video tags,
  archives). Documentation must state MAT2's limits: it does not remove
  content-level identifiers (faces, voices, writing style, watermarks,
  steganography) and some formats are unsupported.
- Screenshots and screen recordings: warn that they capture window titles,
  clocks, usernames, and notifications; default save locations stay in the
  amnesic home unless persistence is unlocked.
- Files created in-session carry timestamps and, for some formats, author/
  application strings. Guidance: clean with MAT2, rename files (filenames
  leak), and be aware that filesystem timestamps on persistence or external
  media survive even when content is clean.
- OnionShare and similar upstream tools: upstream defaults only; no Marock
  rendezvous, relay, or directory additions.
- Marock-generated artifacts must be metadata-clean: release ISOs/images
  carry no builder username/hostname/timestamps beyond reproducible-build
  norms (Agent 04/29), USB volume labels use neutral upstream-like names
  (never `MAROCK-<username>`), and logs/accounting data (§7) never leave
  the machine.
- Printer/scanner and removable-media metadata: upstream behavior; warn
  that printing embeds printer-identifying patterns (machine identification
  codes) outside Marock's control.

## 6. Persistent-data minimization

Default state: nothing persists. Persistence is a deliberate, per-feature
opt-in that trades amnesia for convenience, and the UI/docs must say so.

- Persistence lives only in the separate LUKS2 persistence partition with
  its own passphrase (baseline; Agent 14). The encrypted system partition
  is never a place for user data; the read-only verified rootfs plus tmpfs
  overlay (Agents 11/12) means session changes vanish at shutdown.
- Enable the minimum feature set: each persistent feature (personal files,
  Wi-Fi networks, Tor Browser bookmarks, Dotfiles, additional software,
  printer settings, etc.) is individually opt-in, default off, with a
  one-line statement of what it links across sessions. Dotfiles and
  additional-software persistence are the highest-risk features: they can
  silently reintroduce identifying configuration and non-upstream packages
  (and their network behavior) every boot. Documentation must flag them as
  advanced and anonymity-reducing.
- No persistent identifiers may be created by Marock itself: no install ID,
  no machine-id persistence across installs beyond upstream behavior, no
  accounting database that survives shutdown unless the user explicitly
  places it in persistence (Anti-Chupón counters are session-only by
  default; Agent 16).
- Passphrases: user-chosen, never embedded/shared (baseline). A weak
  persistence passphrase negates the encryption; docs give length guidance
  without enforcing a policy that would push users to write it down.
- Deleting persistence must be a documented, tested procedure (destroy the
  LUKS header / re-provision), with the honest caveat that wear-leveling on
  USB flash means overwritten data may remain recoverable from the device.

## 7. Network-visible behavior (Anti-Chupón boundary)

Anti-Chupón (Agent 16) is a local accounting/alerting layer. Privacy
constraints on it, binding for this model:

- Accounting and alerts are local-only: no telemetry, no cloud dashboard,
  no crash reports, no "anonymous statistics", no update pings. Ever.
- It must not alter Tor circuit behavior, add cover traffic, pad, delay, or
  reshape traffic — traffic shaping is both a distinguisher and a risk to
  Tor's own defenses. It observes and blocks (default-deny additions that
  never bypass Tor, per baseline); it does not decorate.
- Blocked-traffic indications are local UI only and must not reveal, in any
  network-visible way, that Marock (rather than Tails) is running.
- No additional VPN layer, proxy, or DNS resolver may be inserted by
  default: VPN-over-Tor / Tor-over-VPN defaults change the trust model and
  the observable entry/exit pattern and are forbidden as defaults (F-20).
  DNS stays inside Tor as upstream enforces; no DoH/DoT to a chosen
  provider.

## 8. Secure shutdown and session termination

- Normal shutdown: preserve upstream sequence — close persistence (LUKS
  lock), unmount overlays, wipe RAM (Agent 13 owns mechanism and limits),
  power off. Marock additions (locking the LUKS2 system partition) happen
  in the same sequence and must not write session data anywhere to "save
  state": no hibernation image, no swap file, no crash dump to disk.
- Emergency shutdown: upstream behavior on boot-medium removal (immediate
  shutdown + RAM wipe) must keep working in both modes, including when the
  installed USB is the boot medium; tested by Agents 25/27.
- Screen lock is not shutdown: docs must state that a locked, running
  system with unlocked LUKS volumes is exposed to cold-boot / DMA / live
  forensic attack, and that only full shutdown (plus time for RAM decay)
  reduces that exposure. No claim of protection against compromised
  firmware or malicious hardware (baseline).
- Failed unlock attempts in Secure Mode: rate-limit by Argon2id cost only;
  no plaintext fallback, no recovery backdoor, no logging of attempted
  passphrases (see Agent 10 for parameters, Agent 28 for recovery docs).
  Recovery is re-provisioning, not secret escrow.

## 9. Verification (what would prove this model)

Not yet executed — phase 1–3 deliverable is the model and the forbidden
list. Required tests before any privacy claim is published:

1. Fingerprint equivalence: stock Tails 7.19 vs Marock Normal vs Marock
   Secure, same hardware, Tor Browser fingerprint test pages and a local
   header/TLS capture; zero diffs beyond documented local-only items.
2. Local-network capture: DHCP, hostname, MAC randomization pattern, mDNS/
   LLMNR, IPv6, NTP, captive-portal probes — Marock vs Tails packet diff.
3. Leak suite (Agents 17/18/27): DNS, IPv6, clearnet egress attempts,
   Unsafe Browser isolation, Anti-Chupón accounting accuracy and
   zero-telemetry confirmation (full egress capture over a session).
4. Persistence audit: boot without unlocking persistence, confirm no
   session data survives; boot with each feature enabled, confirm only
   that feature persists.
5. Shutdown tests: normal, emergency (medium removal), and locked-screen
   states; RAM-wipe and LUKS-lock confirmation within Agent 13's limits.
6. Metadata check: MAT2 present and functional; release artifacts and USB
   labels free of builder/user identifiers.

Until these pass on the target Lenovo IdeaPad L340-15API and in QEMU,
Marock must be described as experimental and must not claim privacy
superiority over Tails.

## 10. Explicitly forbidden modifications (summary)

The normative list is `privacy/fingerprinting.md` §4 (F-01…F-28). In short,
forbidden are: any Tor Browser modification or add-on; language/timezone/
font/window changes; custom user-agent, search engine, homepage, or DoH;
added VPN/proxy/DNS layers; telemetry, update checks, or connectivity
probes to Marock infrastructure; stable or branded hostname/MAC/DHCP
identity; a second MAC-randomization layer; persistent identifiers or
default-on persistence; traffic shaping/padding; Marock branding in any
network-visible string; and disabling any upstream Tails privacy mechanism
to make customization easier.
