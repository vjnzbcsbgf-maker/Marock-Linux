# Marock Linux — Privacy Model

> **Design/model document** (current base Tails 7.19.1; originally
> written against 7.19). Present-tense statements describe the intended
> model unless §0 says otherwise; implementation is experimental
> (0.3.0-experimental), not leak-/hardware-tested end to end, not
> "stable", and not externally audited. Current state: `README.md`
> honest limits and `docs/product/grietas.md` (audit-300 register).

## 0. Current-state corrections (2026-12-18, audit 300) — read first

Where this section contradicts the model below, this section wins:

- **Normal Mode is not stock Tails and Secure Mode is not proven
  network-identical to it.** The apps overlay (sysctl/modprobe policy,
  GNOME tools, ML wallpaper, Bluetooth auto-off, firewall modes) applies
  in both modes; only the kernel cmdline of Normal Mode stays
  upstream-identical (grietas G-10/G-21). A Marock machine is therefore
  distinguishable from stock Tails locally and on the LAN by design
  trade-off (brand/control), and no packet-capture equivalence (§9.2)
  has been archived yet. Do not claim indistinguishability.
- **Forensic distinguishers exist on the medium itself.** Partition
  labels `MAROCKLIVE`, `MAROCK-BOOT`, `MAROCK-SYSTEM` and LUKS2 UUIDs
  reveal that Marock is present even when nothing is unlocked (G-22).
  There is no plausible deniability. §5's "neutral upstream-like volume
  labels" is a goal the current layout does **not** meet.
- **Sensors are not all off by default.** Only Bluetooth starts off;
  camera, microphone and geolocation work until the user switches them
  off (G-09). "Blindado by default" must not be claimed for sensors.
- **Presence confirmation (G-04) is reopened, not closed.** The one-time
  code (90 s, bound to action+params+uid+pid) was delivered in a desktop
  notification over the session bus, which any process of the same uid
  can monitor (`BecomeMonitor`/eavesdrop is allowed by the default
  `session.conf`; `dbus-monitor --session` needs no privilege) — a
  compromised `amnesia` process could capture and return its own code
  with no human present. Current code orders verified Marock GUI → tty
  and demotes the notification to a code-less alert, but there is no
  real-session-bus capture test and no GNOME/Lenovo evidence yet, and a
  console tty may not be visible from the graphical session. Rule,
  binding for any future channel: **a secret must never travel over the
  session bus**; authenticating the bus peer/owner does not detect
  monitors. Until the §9 tests pass, treat "code running as `amnesia`"
  as able to request de-protection, and do not claim otherwise.
- **Remanence on a reused USB (G-32).** Provisioning now overwrites each
  whole BOOT/SYSTEM/PERSIST partition with zeros before `luksFormat`
  (with readback), but that is a logical overwrite: flash wear-leveling
  can retain unreachable old cells, and the unassigned space outside
  the partitions (~50 GiB on the test stick) is not wiped by default
  and may hold recoverable plaintext. Never promise physical erasure of
  a previously used stick.
- **Known anonymity shrinkers shipped as tools:** fixing Tor relay/exit
  country, frequent rotation and bridges reduce the anonymity set
  (G-10, warned in GUI, defaults automatic); DoH on port 443 is
  indistinguishable from HTTPS, so "DNS always via Tor" needs that
  caveat (G-11).
- **Local state readability is writer-dependent (G-18, still open).**
  `/run/marock` itself is tightened by agentd (dir 0710 root:amnesia,
  `agent.sock` 0660), but `alerts.json` has two writers with different
  modes and shapes: `notify.py` writes the unified dict at 0600 while
  `killswitch.write_alert` rewrites a bare list at **0644** — so after
  a killswitch alert the file is world-readable (SSID/BSSID/posture
  metadata to any local process) until the next notify write, and the
  format flip can drop the other writer's entries. Other state files
  (`dns-status.json`, `stingray-state.json`, privacy/torctl atomic
  writes) default to 0644 in code; whether the 0710 directory actually
  shields them depends on which unit created `/run/marock` first
  (agentd `RuntimeDirectoryMode=0755` vs its own 0710 chmod) — unproven
  on a booted system. §9.9 must record the mode of every file *and*
  directory after each writer has run, not just at fresh boot.
- **Persistence differs from upstream:** the Marock persistence app has
  no Tails presets and unlocks after login, not in the Greeter (G-12);
  data saved outside `~/Persistent` is lost, and the duress PIN hash's
  mere presence in stock persistence reveals Marock use (G-16).


Agent 19 (Privacy Fingerprinting Researcher), phase 1–3.
Baseline: `docs/BASELINE.md` (originally Tails 7.19, Tor Browser 16.0.4,
Tor client 0.4.9.18, Linux 6.12.121; base since moved to 7.19.1 —
component versions must be re-read from that image, not assumed). Companion detail: `privacy/fingerprinting.md`.

## 1. Governing principle: do not shrink the anonymity set

Marock's privacy value comes from Tails and Tor, not from novelty. A Marock
user is, by construction, a member of a far smaller population than a Tails
user. Therefore every Marock-specific change is judged by one test first:

> **Indistinguishability test.** If a change is observable by a website, a
> network observer, a local network, or a later forensic examiner, and a
> stock Tails system would not produce the same observation, the change
> is forbidden unless it is strictly necessary for the encrypted-boot design
> and is documented as a known distinguisher.

Corollaries:

- Local-only changes (LUKS2 system partition, dm-verity, boot menu, local
  traffic accounting, local alerts) are acceptable because they emit no
  network-visible signal — provided they never phone home, never add
  telemetry, and never alter traffic shape, timing, or destinations.
- "More hardening" that changes observable behavior is a privacy regression,
  not an improvement. Uniqueness is identification.
- Normal Mode *should* remain upstream-compatible Tails behavior and
  Secure Mode *should* be network-identical to Normal Mode. Neither is
  currently true/proven: see §0 (apps overlay in both modes, no archived
  packet-equivalence capture).
- No Marock branding may leak into any network-visible string: no user-agent
  tokens, no hostname, no DHCP vendor class, no TLS fingerprint changes, no
  custom search engine, no update check to a Marock server from the live
  session (see §7 and the forbidden list in `privacy/fingerprinting.md`).

## 2. What Marock inherits, and what it must not assume

Inherited unchanged from Tails (to be re-verified against the 7.19.1 source by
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

- Ship Tor Browser exactly as upstream Tails ships it: same version,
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
  per network/session as upstream does. **Current tree deviates (§0
  wins):** Marock *does* add a second layer —
  `99-marock-wifi.conf` forces NM `cloned-mac-address=stable` with an
  OUI-preserving mask (`FE:FF:FF:00:00:00`), `stable-id=
  ${CONNECTION}/${BOOT}` seeding DHCP client-id/DUID/IAID and IPv6
  stable-privacy IID, `dhcp-send-hostname=false`, mDNS/LLMNR/LLDP off,
  connectivity check off, PMF prefer. The OUI-preserving shape aims to
  look like the upstream udev spoof, but (a) no packet capture has
  proven equivalence (§9.2), (b) it overrides a deliberate Welcome
  Screen opt-out — a user on a MAC-allowlist network still gets a
  randomized NIC part, a usability/consent tradeoff that must be
  surfaced in the GUI, not only in config comments, and (c) PMF-prefer
  and the stable-id-derived identifiers are themselves observable
  behaviors a stock Tails client may not produce. Treat as known
  distinguisher until §9.2 passes.
- Hostname: keep upstream's non-identifying, randomized hostname behavior.
  Never set `marock`, the user's name, or a stable hostname in DHCP requests,
  mDNS, or NetBIOS/LLMNR (which must stay as upstream leaves them — off or
  Tor-contained; Agent 15/18 to verify no clearnet name-service chatter).
  Current tree: `hostname-mode=none` + `dhcp-send-hostname=false`
  (above) go beyond upstream — same §9.2 caveat.
- DHCP: client identifier and option set/order *should* remain
  upstream's; current tree derives client-id/DUID/IAID from the
  rotating stable-id instead (above). DHCP fingerprinting must not
  reveal "Marock" or a non-Tails stack — unproven without capture.
- Wi-Fi probing: scan MAC randomization is forced on
  (`wifi.scan-rand-mac-address=yes`, OUI mask); directed probes for
  saved hidden SSIDs still happen (inherent). Bluetooth: **not**
  upstream default — `marock-bluetooth-off.service` rfkill-blocks and
  masks `bluetooth.service` in both modes (the one sensor that does
  start off, G-09); re-enabling is an explicit user action. This is a
  local/LAN-visible difference from stock Tails, accepted for radio
  hygiene, and must be listed wherever Normal Mode is described.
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
  norms (Agent 04/29), USB volume labels *should* use neutral upstream-like names — the
  current `MAROCKLIVE`/`MAROCK-BOOT`/`MAROCK-SYSTEM` labels violate
  this and are a documented forensic distinguisher (§0, G-22) — and
  logs/accounting data (§7) never leave the machine.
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

1. Fingerprint equivalence: stock Tails 7.19.1 vs Marock Normal vs Marock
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
6. Metadata check: MAT2 present and functional; release artifacts free of
   builder/user identifiers (USB labels are known-Marock, §0/G-22).
7. Presence-channel capture test (G-04): on a real session bus, a uid-1000
   process attempts `BecomeMonitor`/eavesdrop while a de-protection action
   is requested; the one-time code must not be capturable, and the same
   flow must succeed via the verified GUI and fail closed (never fall
   back to a code-bearing notification) when no channel is visible in a
   real GNOME session on the Lenovo.
8. Remanence test (G-32): seed a plaintext pattern in the free interior of
   a reused stick, provision, and verify the pattern does not appear in
   raw reads outside the LUKS headers; record real wipe time and state
   the unassigned-space policy before CREATE.
9. Default-state test (G-09/G-18): fresh boot, record camera/mic/GPS/
   Bluetooth state and permissions of `/run/marock` and every file in
   it — then trigger each writer in turn (notify alert, killswitch
   alert, stingray findings, dns-guard status) and re-record, since
   `alerts.json` mode/format flips with the last writer (§0). Pass
   means no world-readable state file after *any* writer, in both
   modes, regardless of which unit created the directory first.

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
