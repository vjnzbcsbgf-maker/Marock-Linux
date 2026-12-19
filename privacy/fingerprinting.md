# Marock Linux — Fingerprinting Analysis and Forbidden Modifications

Agent 19 (Privacy Fingerprinting Researcher), phase 1–3.
Baseline: `docs/BASELINE.md` (Tails 7.19.1, Tor Browser 16.0.4).
Model overview: `docs/privacy-model.md`. This file is the normative
forbidden-modifications list referenced by that model.

**Shipped divergences (0.3.0-experimental, reviewed 2026-12-18 — read
before citing the tables below as current behaviour):** Marock does
ship things this contract forbade or assumed neutral, all documented
as distinguishers, none of them anonymity improvements: branded
volume labels `MAROCKESP`/`MAROCKLIVE` (FAT32) plus LUKS2 BOOT/SYSTEM
partitions (forensically obvious, cf. F-25 — the labels are required
by the installer/boot design, so the honest claim is "not forensically
indistinguishable", never "neutral labels"); an ML wallpaper and
Marock GNOME apps (locally visible, not on the wire); a second
NetworkManager MAC/hostname/DHCP hardening layer
(`99-marock-wifi.conf`: OUI-preserving randomization, no hostname in
DHCP, mDNS/LLMNR/LLDP off — cf. F-13/F-14; it may differ observably
from stock Tails on the LAN and has no stock-vs-Marock capture yet);
Secure/Lockdown firewall modes that drop LAN/DNS/IPv6/ICMP where stock
Tails allows LAN; and opt-in Tor controls (exit/entry pinning, uniform
top-300 random relay, periodic NEWNYM rotation off by default except
the «Ubicación cambiante» profile at 3 min, bridge mode) — cf. F-17,
which forbids these **as defaults**; as opt-ins they shrink the
anonymity set and are audited in `docs/product/anonimato-tor.md`.
Presence confirmation for pinning/bridges is G-04 in
`docs/product/grietas.md` and is **reopened** (session-bus
`BecomeMonitor` capture of the old notification channel) until a
real-bus test, a corrected test suite and Lenovo GNOME evidence
exist; enabling rotation and NEWNYM are not presence-gated at all.
Nothing here authorizes "stable", "more anonymous than Tails" or
indistinguishability claims: §5 equivalence captures have not run.

## 1. Threat in one paragraph

Fingerprinting does not need to break Tor. If a Marock user's browser,
DHCP client, or traffic pattern differs measurably from a stock Tails
user's, every site and network observer can sort Marock users into their
own, much smaller anonymity set — and any single identifying slip (one
login, one clearnet leak, one persistent cookie) then attaches to a far
more distinctive profile. The defense is boring uniformity with upstream
Tails 7.19. Novelty is the vulnerability.

## 2. Fingerprinting surfaces and Marock position

| Surface | Observer | Upstream Tails/Tor Browser defense | Marock position |
|---|---|---|---|
| User-agent, Client Hints | Websites | Uniform Tor Browser UA | Ship unmodified; no Marock token ever |
| Window/screen size, DPR | Websites (JS) | Letterboxing, spoofed dimensions | Defaults only; no forced resolution/scaling |
| Canvas, WebGL, WebAudio, fonts | Websites (JS) | Uniform/bundled fonts, blocked or normalized readouts | No added fonts, drivers, or GPU tweaks that change readouts |
| Language, timezone, keyboard | Websites (JS/headers) | en-US, UTC, normalized | No localization of the browser surface (docs may be ES; browser stays upstream) |
| TLS/JA3, HTTP/2 settings, header order | Websites, network | Tor Browser's uniform stack | No proxy, MITM, DoH, or "privacy" middlebox altering the stack |
| Extensions, prefs, security level | Websites (behavioral) | None installed; default level | None added; no pref hardening packs |
| Cookies/storage, cache | Websites | First-party isolation, amnesic profile | No persistent profile by default |
| MAC address, hostname, DHCP options | Local network | MAC anonymization on; neutral hostname | Contract: upstream only. Shipped: second NM layer (`99-marock-wifi.conf`), LAN-distinguishable until §5 capture proves otherwise |
| Wi-Fi probes, known SSIDs | Local network, passive RF | No directed probes by default | Known-network persistence opt-in only |
| IPv6 addresses, mDNS/LLMNR, NTP | Local network, ISP | Upstream policy; Tor-based time sync | Identical policy; no added probes/servers |
| DNS | ISP, resolver | Inside Tor | No DoH/DoT/custom resolver |
| Traffic timing/volume shape | ISP, guard relay | Tor's own behavior | No padding/shaping/cover traffic added |
| Boot medium, volume labels, file metadata | Forensic examiner | Neutral labels; MAT2 available | Shipped labels are branded (`MAROCKESP`/`MAROCKLIVE`, LUKS2 BOOT/SYSTEM): forensically distinguishable by design; no builder/user identifiers in artifacts |
| Persistent config (dotfiles, extra software) | Later sessions, websites | Opt-in, off by default | Default off; flagged anonymity-reducing |

## 3. Rules for any proposed change

A change touching any surface above is allowed only if all hold:

1. It is required by the encrypted-boot design or fixes a verified upstream
   leak (with evidence, not preference).
2. It is not observable off-device, or it produces byte-identical
   observations to stock Tails 7.19 in the §5 equivalence tests.
3. It adds no persistent identifier and no new network destination.
4. Agent 19 (or successor) and Agent 24 sign off; the change and its test
   evidence are recorded in the development log.

"If it cannot be tested, it is not shipped as a privacy feature" (baseline:
no simulated security features).

## 4. Forbidden modifications (normative)

Each item below would make a Marock user more distinguishable than a stock
Tails user, weaken an upstream defense, or both. "Forbidden" means: not as
a default, not pre-installed, not recommended in Marock documentation as a
privacy improvement. Users remain free to modify their own systems; Marock
must not ship or endorse these.

### Browser

- **F-01.** Adding/removing Tor Browser extensions (ad-blockers, NoScript
  reconfigurations, password managers, translators, "privacy" add-ons).
  Extension presence and behavior are fingerprintable; upstream already
  bundles what it intends.
- **F-02.** Applying `about:config` "hardening" packs (arkenfox-style or
  hand-picked prefs). Deviating prefs are a fingerprint and can disable
  Tor Browser defenses (e.g. letterboxing, isolation).
- **F-03.** Changing default language, locale, timezone, or keyboard layout
  in the browser surface, including shipping a Spanish-localized Tor
  Browser profile. (Spanish documentation is fine; the browser surface is
  not.)
- **F-04.** Changing the default security level, zoom, font size, or
  disabling letterboxing / forcing maximized or fixed window geometry.
- **F-05.** Installing extra system fonts, fontconfig tweaks, or GPU/driver
  changes that alter canvas/WebGL/font enumeration readouts.
- **F-06.** Custom user-agent, UA spoofing tools, or Client-Hints overrides.
- **F-07.** Custom homepage, new-tab page, search engine, bookmarks, or
  pre-seeded browsing history/profile.
- **F-08.** Enabling DNS-over-HTTPS/DoT, a custom resolver, or a proxy
  (SOCKS/HTTP) in the browser or system that bypasses or re-routes Tor's
  DNS handling.
- **F-09.** Substituting another browser (Firefox, Brave, Chromium, Mullvad
  Browser, etc.) as a default or "safer" option, or pre-configuring the
  Unsafe Browser for general use.
- **F-10.** Persistent Tor Browser profile/cookies/cache by default, or
  sync accounts (Firefox Sync etc.) pre-configured.
- **F-11.** WebRTC "fixes", media-device, or sensor permission changes that
  differ from upstream defaults in either direction.
- **F-12.** Disabling JavaScript globally as a shipped default instead of
  using Tor Browser's security levels (breaks uniformity and sites alike).

### Network identity and traffic

- **F-13.** Stable, branded, or user-derived hostname (`marock`, username,
  device name) in DHCP/mDNS/any broadcast; custom DHCP vendor-class or
  client-id.
- **F-14.** A second MAC-randomization layer, a different randomization
  pattern/OUI policy than upstream, disabling MAC anonymization by
  default, or randomizing on a schedule upstream does not use.
- **F-15.** Connectivity-check/captive-portal probe URLs, NTP servers, or
  time-sync methods differing from upstream; any clearnet probe service.
- **F-16.** Telemetry, crash reporting, usage statistics, "anonymous"
  analytics, or update checks to Marock (or any) servers from the live
  session. Updates are user-initiated, out-of-band, verified releases.
- **F-17.** Traffic padding, cover traffic, artificial delays, circuit
  pinning, entry/exit node preferences, or `torrc` tuning shipped as
  defaults differing from Tails.
- **F-18.** Default bridges/pluggable transports differing from upstream
  defaults (user-chosen bridges for censorship circumvention remain a
  documented user decision, Agent 17).
- **F-19.** IPv6 enablement, SLAAC/DHCPv6, mDNS/LLMNR/NetBIOS, UPnP, or
  any listening service beyond upstream defaults.
- **F-20.** A default VPN layer (VPN-over-Tor or Tor-over-VPN), default
  proxy chains, or "double Tor" — changes trust model and observable
  entry/exit pattern; not a privacy upgrade as a default.
- **F-21.** Anti-Chupón (or any Marock component) transmitting accounting,
  alerts, or logs off-device, or altering traffic shape/timing. Local
  observation and blocking only.
- **F-22.** Pre-configured accounts, identities, onion services, or
  rendezvous/relay settings; Marock-operated infrastructure in any
  default path.

### Persistence, metadata, and local identifiers

- **F-23.** Persistence on by default, any persistent feature on by
  default, or Marock-created persistent identifiers (install ID, stable
  machine-id across installs, accounting DB surviving shutdown by
  default).
- **F-24.** Pre-installed non-upstream applications with network behavior,
  auto-update, or cloud sync; "convenience" packages that phone home.
- **F-25.** Branded or user-derived USB volume labels, partition names, or
  boot-entry strings that persist on media beyond what the boot design
  requires (boot menu text is local; labels are forensic surface — keep
  them neutral and minimal).
- **F-26.** Release artifacts containing builder username/hostname,
  non-reproducible timestamps, or signing/metadata beyond the published
  checksum + signed manifest (Agents 04/29).
- **F-27.** Removing or hiding MAT2, or shipping file-creation defaults
  that embed author/device metadata upstream does not.
- **F-28.** Disabling or weakening any upstream Tails privacy mechanism
  (Tor enforcement, MAC anonymization, amnesia, RAM wipe, AppArmor
  profiles, Unsafe Browser warnings) to ease customization or improve
  performance/convenience.

## 5. Equivalence verification (required before privacy claims)

1. **Browser:** stock Tails 7.19 vs Marock Normal vs Marock Secure on the
   same hardware; fingerprint test pages (e.g. EFF Cover Your Tracks,
   BrowserLeaks-class checks) plus local capture of headers/TLS; diff must
   be empty outside documented local-only items. Repeat per Tor Browser
   update.
2. **Local network:** packet capture from association through a browsing
   session (DHCP options/order, hostname, MAC pattern, probes, IPv6,
   mDNS/LLMNR, NTP, portal checks); diff vs stock Tails must be empty.
3. **Egress:** full-session capture at the gateway: destinations are Tor
   relays/bridges only (plus documented Unsafe Browser use); zero Marock
   infrastructure, zero telemetry, Anti-Chupón silent on the wire.
4. **Persistence/forensics:** default boot leaves no cross-session
   identifier; labels/metadata inspected; MAT2 functional.
5. **Regression gate:** any change failing §3 rules or introducing a diff
   in 1–4 blocks release until removed or documented as a known
   distinguisher with Agent 24/30 approval.

## 6. Known limitations of this analysis

- Phase 1–3: based on the baseline's verified versions and upstream Tails
  design as documented; upstream internals (exact MAC randomization
  pattern, hostname generation, DHCP option set in 7.19) must be confirmed
  from source by Agent 02 and by the §5 captures before being asserted as
  fact in user documentation.
- A bootable 0.3.0-experimental image exists and booted once on the
  physical Lenovo in Normal Mode (2026-12-17), and unit suites cover
  the Tor snippet/agentd (e.g. `tests.apps.test_tor` 60/60); but no §5
  equivalence capture (browser, LAN, egress, forensics) has run, and
  `test_channel_order_and_gui_gate` currently fails because it still
  expects the insecure notification delivery channel (G-04). §5 remains
  a test plan, not results.
- Fingerprinting is adversarial and evolving; equivalence with Tails is
  necessary, not sufficient, for anonymity. User behavior (logins, writing
  style, reused pseudonyms) remains outside system control.
- Secure Mode's local footprint (LUKS2 partition layout, boot entries) is
  forensically distinguishable from a stock Tails USB by design; the model
  claims network/browser indistinguishability, not forensic
  indistinguishability of the medium. This must be stated to users.
