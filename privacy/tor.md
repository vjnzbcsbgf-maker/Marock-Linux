# Tor integration — preservation contract (Agent 17)

Base: Tails 7.19.1 (Tor client 0.4.9.18, Tor Browser 16.0.4, per
`docs/BASELINE.md`). Marock Linux does **not** re-implement, re-tune or
"improve" Tor. Its anonymity value comes from being indistinguishable from,
and exactly as leak-proof as, upstream Tails. Any Marock change that alters
Tor behaviour is presumed harmful until proven otherwise with upstream
evidence.

## 1. How upstream Tails enforces Tor (what we preserve untouched)

Tails does not transparently torify everything; it **blocks everything
except Tor** and explicitly configures applications to use Tor. The pieces,
all owned by upstream and frozen in Marock:

| Mechanism | Upstream design | Marock rule |
|---|---|---|
| Network filter | `ferm` builds an iptables ruleset (`config/chroot_local-includes/etc/ferm/ferm.conf`): INPUT/OUTPUT policy DROP, allowlist only. Only the `debian-tor` user may open new outbound TCP to the Internet. Non-TCP (UDP/ICMP) to the Internet is dropped (Tor is TCP-only). | No edits. Anti-Chupón (Agent 16) may only *add* default-deny/accounting rules in its own table; it must never add an ACCEPT, REDIRECT or bypass. See §3. |
| Stream isolation (Tor proposal 171) | Dedicated `SocksPort`s in `etc/tor/torrc`: 9050 system-wide (`IsolateDestAddr`+`IsolateDestPort`), 9062 Tails-specific apps (updates check, htpdate, security check, WhisperBack; same isolation), 9063 Upgrader (isolation off, deliberate), Tor Browser in its own netns/veth reaching 9050 with its own fine-grained isolation (per-site SOCKS auth). | Port numbers, isolation flags and per-app port assignment are frozen. A new Marock app must use 9050 (or get an upstream-style review for a new port); never share 9062/9063, never use Tor Browser's netns. |
| Transparent proxy | `TransPort` 9040 + `AutomapHostsOnResolve` + virtual address space `127.192.0.0/10`: connections to mapped `.onion` addresses are REDIRECTed to 9040; only user `amnesia` may use it. Primarily for apps without SOCKS support (e.g. Flatpak). | Frozen. Do not widen to other users, do not REDIRECT general TCP to TransPort (that would silently torify apps that leak identifiers in payload, and break stream isolation). |
| DNS | System resolver points at Tor's `DNSPort` on loopback (ferm allowlists UDP 53/5353 on 127.0.0.1); NetworkManager is configured not to manage `resolv.conf`. UDP to the Internet is blocked, so apps doing their own DNS fail closed. DNS to RFC1918/LAN resolvers is forbidden (it can reveal the LAN's public IP). | Frozen. No custom resolver, no DoH/DoT, no "fallback" DNS. Verify the exact DNSPort against the 7.19.1 `torrc` at build time — historical docs cite different values, so tests probe loopback listeners instead of hard-coding one port as truth. |
| Control port | Tor control access is filtered (control-port filter, ferm allowlist per uid); apps do not get raw control access. | Frozen. No Marock tool may talk to the raw control port or read Tor's cookie; circuit display goes through upstream UI only. |
| IPv6 | IPv6 egress is dropped/rejected in the filter (Tails does not yet connect to Tor over IPv6, upstream #20490); only loopback exceptions (e.g. accessibility daemon). | Frozen. Do not enable IPv6 "for compatibility": a dual-stack leak path is worse than no IPv6. |
| Clearnet exceptions (narrow, upstream) | User `clearnet` / clearnet netns: Unsafe Browser (captive portals) and `tails-get-network-time`; full egress but **no loopback**, so it cannot reach Tor/SOCKS/control. LAN (RFC1918) traffic is allowed except DNS. | Frozen and never widened. No Marock feature may run in the clearnet netns or as `clearnet`. LAN openness is an upstream trade-off to document, not extend (no new LAN services). |
| Time sync | htpdate over Tor (9062) + clearnet network-time bootstrap, because Tor needs roughly correct time. | Frozen. No NTP/NTS clearnet daemon (UDP, fingerprintable, bypass). |
| Bridges / pluggable transports | User-configured in the Welcome Screen / Tor Connection assistant; clearnet DNS is saved only for Tor itself (e.g. meek) and Unsafe Browser. | Frozen defaults. Marock ships no default bridge, no bundled "anti-censorship" endpoint, no pre-seeded guard. |

**Shipped divergences (0.3.0-experimental, read this before citing the
contract above as current behaviour):** Marock does ship opt-in Tor
controls the original contract forbade — a defaults-only torrc snippet
(`99-marock.conf`, audited in `docs/product/anonimato-tor.md`), GUI
pinning of exit/entry country or relay and random relay (top-300,
uniform, `StrictNodes`), periodic NEWNYM rotation (off by default;
only the «Ubicación cambiante» profile sets 3 min), and bridge mode
selection. They run through root `marock-agentd`/`torctl.py` talking to
the control port **127.0.0.1:9052** (Tails stock; not 9051), never baked
into torrc, with warnings. They reduce the anonymity set when used and
must never be sold as «more anonymous than Tails». Presence
confirmation for pinning/bridges is G-04 in `docs/product/grietas.md`
and is **reopened** (session-bus `BecomeMonitor` capture) until a
real-bus test and Lenovo GNOME evidence exist. Secure/Lockdown
firewall modes also diverge locally from stock LAN behaviour.

Sources: Tails design pages "Network filter", "DNS", "Tor stream
isolation" (tails.net/contribute/design) and upstream `ferm.conf`/`torrc`
paths cited there. Exact 7.19.1 file contents must be re-verified against the
signed upstream source/ISO at build time (Agent 02); this document records
the contract, not a substitute for that diff.

## 2. Forbidden changes (weaken anonymity — reject in review)

1. **Any extra egress**: VPN (before/after Tor), proxy chains, SSH tunnels,
   I2P/other overlays with clearnet access, direct "update/telemetry/crash
   report" endpoints, NTP, OCSP/CRL clearnet fetches. A VPN also makes the
   user distinguishable and shifts trust to one operator.
2. **DNS changes**: DoH/DoT, public resolvers (8.8.8.8 etc.), LAN resolver,
   systemd-resolved stub bypass, per-app DNS, DNS-over-Tor "optimizations".
3. **Tor tuning**: circuit length, `EntryNodes`/`ExitNodes`/country
   pinning, `ExcludeNodes`, guard lifetime, `NewCircuitPeriod`,
   `MaxCircuitDirtiness`, bandwidth/DoS parameters, `DisableNetwork`
   tricks, running a relay/bridge/exit, onion services by default.
4. **Stream-isolation erosion**: pointing apps at the wrong SocksPort,
   sharing SOCKS credentials, disabling `IsolateDestAddr/Port`, forcing all
   apps through TransPort/torsocks (torsocks can leak hostnames for some
   apps — upstream history), SOCKS4 (no remote DNS → local resolution leak).
5. **Tor Browser changes**: extensions, prefs, user-agent, window size,
   security-level defaults, search engine, DoH in browser, WebRTC/UDP
   enablement, "performance" flags. Fingerprint uniformity with upstream
   Tor Browser users is the protection (Agent 19 owns fingerprinting).
6. **Filter weakening**: ACCEPT rules for convenience (printing, LAN
   discovery/mDNS, captive-portal helpers, package mirrors), RELATED/ESTABLISHED
   widening, IPv6 ACCEPT, ICMP echo, opening inbound ports.
7. **Identity-correlating additions**: accounts, sync, cloud backup,
   persistent Tor state/guards across sessions beyond upstream persistence
   design, logging destinations/IPs/domains (including in Anti-Chupón:
   counters yes, destination logs no), unique Marock-only network behaviour
   visible to a guard/exit/ISP (distinct timing, packet sizes, endpoints) —
   a small anonymity set is a weak one. Marock users should look like Tails
   users on the wire.
8. **Version skew**: shipping a different Tor/Tor Browser than upstream
   7.19, or delaying upstream security updates for Marock features. If
   upstream updates Tor, Marock rebases; it never pins an old Tor.

## 3. What Marock may add (and its limits)

- **Read-only accounting/alerting** (Anti-Chupón): nftables counters and
  local alerts on *unexpected* traffic, in a separate table/chain that can
  only DROP/log-count, never ACCEPT/REDIRECT. No payload inspection, no
  destination logging, no phone-home. Counters must not create a new
  observable network pattern.
- **Local leak tests** (`tests/tor-leaks/`): opt-in, run by the user inside
  the booted system, no traffic by default. They verify, never configure.
- **Documentation and warnings** that steer users to upstream behaviour
  (e.g. "Unsafe Browser is not anonymous").
- Anything else touching `torrc`, `ferm.conf`, `resolv.conf`,
  NetworkManager DNS config, Tor Browser prefs or netns setup requires:
  upstream citation, diff review by Agents 17+24, and a leak-test run.
  Default answer is no.

Both boot profiles use the same Tor binaries and stock torrc baseline;
Secure/Lockdown additionally change the local firewall (LAN/DNS/IPv6
denied), which is locally distinguishable from stock Tails even though
remote Tor traffic is unchanged. Do not claim an identical network
profile in Secure Mode.

## 4. Release gate (per build)

1. Diff `torrc`, `ferm.conf`, `resolv.conf` handling, NetworkManager
   `dns.conf`, Tor Browser prefs and netns scripts against verified
   upstream 7.19.1; expected diff: only the audited `99-marock.conf`
   defaults snippet and documented Marock firewall tables. Any other
   diff is a release blocker. Record hashes in the release manifest.
2. Boot the image (QEMU, then hardware) and run
   `tests/tor-leaks/check-tor-enforcement.sh` (local, no egress) as user
   `amnesia`; all checks PASS, none SKIP unexplained.
3. With a controlled external endpoint, run `leak-probes.sh` (§ its README)
   and confirm: direct TCP/UDP-DNS/IPv6 probes blocked, SOCKS path reports
   `IsTor: true`.
4. Confirm no new listening sockets, no new clearnet-capable user/netns,
   and Anti-Chupón rules contain no ACCEPT/REDIRECT.

## 5. Limitations / honest boundaries

- Leak tests prove the filter behaves as configured *at test time* for the
  probed paths; they cannot prove absence of all leaks (e.g. payload-level
  identifier leaks by an app over Tor, LAN attacks, compromised firmware,
  global passive adversary correlating Tor traffic — out of Tor's threat
  model).
- Remastered prototype ISO breaks upstream Secure Boot signatures (see
  BASELINE); Tor guarantees assume the booted system is really this image.
- LAN traffic and the clearnet exceptions above are upstream-accepted
  exposures; Marock documents, not fixes, them in phase 1–3.
