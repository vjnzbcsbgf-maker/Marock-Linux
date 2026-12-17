# Marock Linux — Network Security Architecture

> **Design/model document** (Tails 7.19 baseline; current base 7.19.1).
> Present-tense statements describe the intended model; implementation
> is experimental and not yet leak-/hardware-tested end to end. Current
> state: `README.md` honest limits.

Owner: Agent 15 (Network Architecture Engineer). Baseline: Tails 7.19
(2026-12-08; Tor client 0.4.9.18, Tor Browser 16.0.4, kernel 6.12.121),
per `docs/BASELINE.md`. This document defines the strict network model,
the expected interface/service inventory, and how to verify it. It does
**not** implement the firewall (Agent 18), Tor integration (Agent 17) or
Anti-Chupón accounting/alerts (Agent 16); §7 fixes those boundaries.

## 1. Model in one paragraph

Marock inherits Tails' Tor enforcement **untouched**: outbound Internet
traffic is blocked by default at the kernel packet filter, and the only
general egress is the Tor client itself. Applications reach the Internet
only through Tor (SOCKS with stream isolation, or the transparent proxy
for the `amnesia` user). Marock adds no second egress path, no VPN layer,
no direct-DNS fallback and no telemetry. Marock Secure Mode tightens the
two places where upstream is deliberately permissive — LAN reachability
and always-on radios/services — without weakening Tor enforcement.
If Tor is not bootstrapped, the correct state is *no Internet*, never
clearnet fallback (fail-closed).

## 2. Trust boundaries and egress classes

Every packet leaving the machine must belong to exactly one class below.
Anything else is a defect, not a feature.

| # | Class | Who | Destination | Notes |
|---|-------|-----|-------------|-------|
| E1 | Tor client egress | `debian-tor` user only | Tor relays / bridges, directory authorities | The only general Internet egress. Includes pluggable transports (obfs4, Snowflake, meek) when bridges are configured. |
| E2 | Application traffic via Tor | `amnesia` and app users | Loopback Tor SOCKS / transparent proxy only | Stream-isolated per application (Agent 17 owns the port map). Direct sockets to the Internet must fail. |
| E3 | Network time bootstrap | `clearnet` user (`tails-get-network-time`) | Clearnet HTTP + name resolution, **no loopback** | Upstream exception, needed before Tor can bootstrap with a sane clock. Time-boxed; must stop once time is set. |
| E4 | Unsafe Browser | `amnesia` in `clearnet` network namespace | Clearnet TCP/UDP, **no loopback** | Upstream opt-in for captive portals. Never auto-started; visually unmistakable; not available until the user asks. |
| E5 | Link-local provisioning | NetworkManager / DHCP client | DHCP, IPv6 RA/SLAAC, Wi-Fi association | Pre-IP traffic inherent to joining a network. Carries no user data but does reveal presence/MAC (see §5). |
| E6 | LAN traffic | `amnesia` | RFC1918 / link-local | **Upstream: wide open** (LAN DNS excepted). Marock Secure Mode restricts this — see §4. |

Non-egress rules: DNS resolves only through Tor (LAN DNS is forbidden
upstream); UDP and ICMP to the Internet are dropped (Tor is TCP-only);
IPv6 to Tor is not supported upstream yet (tails#20490), so IPv6 must
never become a side channel — Agent 18 owns the exact rules, Agent 17
the leak tests. Inbound: no listening service is reachable from the
network by default (§3.2); `RELATED` packets are generally not accepted
upstream, reducing kernel attack surface.

## 3. Expected inventory (Tails 7.19 base) and how to verify

This is the *expected* inventory to check on a booted image, not a claim
that it has been measured yet (see Limitations in the agent report).
Anything present that is not listed here must be justified in writing or
removed; anything listed as absent that is present is a release blocker.

### 3.1 Interfaces

| Interface | Expected state | Verify |
|-----------|----------------|--------|
| `lo` | Up, carries Tor SOCKS/control, local services, automap space `127.192.0.0/10` | `ip -brief addr show lo` |
| Ethernet (`en*`/`eth*`) | Down until cable + user connects via NetworkManager | `ip -brief link` |
| Wi-Fi (`wl*`) | Radio present, not associated until user joins a network; MAC randomized before association (§5) | `nmcli device status`, `iw dev` |
| USB tethering / RNDIS (`enx*`) | Treated as untrusted Ethernet; same Tor enforcement | `ip -brief link` after plugging in |
| WWAN / modem (`ww*`, `cdc-wdm*`) | Only if hardware present; same enforcement; no carrier-billing tricks, ever | `mmcli -L` if ModemManager present |
| Bluetooth | Radio off by default in Secure Mode; no PAN tethering without explicit user action | `rfkill list`, `bluetoothctl show` |
| `clearnet` netns (+ veth) | Exists only for Unsafe Browser / time sync; no loopback inside | `ip netns list`, `sudo ip netns exec clearnet ip -brief addr` |
| Bridges / VPN / WireGuard / TUN | **Absent.** Marock ships no VPN layer; a TUN device appearing is a red flag | `ip -brief link show type tun`, `ip -brief link show type wireguard` |

### 3.2 Services and listeners

Expected running (network-relevant): NetworkManager (+ `wpa_supplicant`
for Wi-Fi), Tor client as `debian-tor`, Tor Connection / time-sync
helpers (`tails-get-network-time` as `clearnet`, only during bootstrap),
and loopback-only local services allowlisted per-user by the firewall.

Expected **absent or disabled** (must not listen on any non-loopback
address; ideally not installed): SSH server, Avahi/mDNS responder,
CUPS network sharing, Samba/NFS, UPnP/SSDP, LLMNR responder, any
telemetry/update pinger outside Tor (upgrade checks go through Tor),
cloud-init, `systemd-resolved` stub answering LAN queries.

Verify on the booted system (read-only):

```sh
ss -tulnp                      # every listener; expect loopback + Tor only
ss -tunp state established     # live sockets; Internet peers only for debian-tor
systemctl list-units --type=service --state=running
nmcli device status            # interfaces and connection state
ip -brief addr; ip route; ip -6 route
cat /etc/resolv.conf           # must point at Tor DNS, never a LAN resolver
sudo nft list ruleset          # or: sudo iptables-save (upstream ferm/iptables)
ps -o user,pid,cmd -C tor      # Tor runs as debian-tor, nothing else egresses
```

Pass criteria: (a) no listener bound to `0.0.0.0`/`[::]` except a
documented, user-started onion service; (b) established Internet
connections owned only by `debian-tor` (plus `clearnet` during time
sync / Unsafe Browser); (c) default route exists but is unusable by
`amnesia` directly — `curl --noproxy '*' https://example.org` as
`amnesia` must fail, while the same request through Tor SOCKS succeeds;
(d) `dig @<lan-router> example.org` fails, DNS via Tor succeeds.

## 4. Normal Mode vs Marock Secure Mode

| Aspect | Normal Mode | Marock Secure Mode |
|--------|-------------|--------------------|
| Tor enforcement | Upstream, untouched | Upstream, untouched |
| LAN (E6) | Upstream behavior (open, LAN DNS blocked) | **Default-deny to LAN** except DHCP/RA and user-approved destinations (e.g. a printer) granted per session; no persistent LAN allowlist |
| Radios | Upstream defaults | Wi-Fi/Bluetooth/WWAN off until user enables; no auto-join of known networks |
| Unsafe Browser | Upstream opt-in | Available only after explicit warning; still no loopback; session flagged in Anti-Chupón accounting |
| Extra services | Upstream set | Minimized set (§5); nothing starts "just in case" |
| Accounting | — | Anti-Chupón per-interface/process byte counters + unexpected-traffic alerts (Agent 16) |

Rationale for the LAN change: upstream's open LAN is the largest
deliberate hole in the model — a hostile or compromised LAN peer can
probe/reach local services and fingerprint the machine, and `amnesia`
can reach LAN hosts outside Tor. Secure Mode closes it by default and
makes exceptions explicit, temporary and visible. This must be
implemented as *additional* default-deny rules layered on upstream's
ruleset (Agent 18), never by editing upstream Tor rules.

## 5. Service and exposure minimization

1. **Nothing listens by default.** New packages must not add listeners;
   CI/boot tests diff `ss -tulnp` against the allowlist in §3.2
   (Agent 27 harness, Agent 18 rules).
2. **MAC randomization before association** (upstream behavior) is
   preserved in both modes; the permanent MAC must never appear on the
   air. Verify: compare `ip link show <wifi>` MAC against the hardware
   MAC from firmware/label before and after joining.
3. **No name leakage:** hostname, DHCP client ID/hostname option,
   mDNS, LLMNR and NetBIOS must not broadcast a user-chosen or
   hardware-derived name. Verify with a capture on a second machine:
   `tcpdump -i <iface> -n 'udp port 53 or udp port 5353 or udp port 137 or udp port 5355'`
   must show no Marock-originated queries.
4. **Captive-portal reality:** joining hotel/airport Wi-Fi may require
   the Unsafe Browser (E4). That is the *only* sanctioned clearnet
   browsing path; it must never be used for anything identity-bearing,
   and Tor must bootstrap only after the portal is passed.
5. **Time sync (E3) is a known clearnet exception**, not a leak to
   hide: document it, time-box it, and confirm it stops
   (`ss -tunp` shows no `clearnet` sockets after bootstrap).
6. **Updates through Tor only.** Upgrade checks/downloads use Tor;
   a direct connection to a Debian/Tails mirror from `amnesia` or root
   is a defect (additional-software installs are the documented
   upstream exception path and still go through Tor-configured apt).
7. **Kill switch semantics:** if Tor dies or the firewall ruleset
   fails to load, networking must fail closed (no route usable by
   apps), not open. Test by stopping Tor and confirming E2 fails.

## 6. Failure modes that must stay impossible

- App bypasses Tor via direct TCP/UDP/ICMP, IPv6, DNS-to-LAN, or a
  proxy misconfiguration → blocked by packet filter, not by app config.
- DNS resolves outside Tor (including via browser DoH to a clearnet
  resolver — Tor Browser settings are Agent 19's, the network must
  make it fail anyway).
- A second egress appears via USB tether, Bluetooth PAN, WWAN or a
  user-installed VPN without the same enforcement.
- LAN peer reaches a local service or the Tor control port.
- Traffic flows before Tor bootstrap completes (except E3/E5 and
  user-invoked E4).
- "Helpful" fallback: any component retrying over clearnet when Tor
  is slow/blocked. Bridges are the answer to blocked Tor, not fallback.

## 7. Boundaries with neighbouring agents (no duplicated work)

| Agent | Owns | This document only… |
|-------|------|---------------------|
| 16 Anti-Chupón | Byte accounting, unexpected-traffic detection/alerts, blocked-traffic UX (`docs/anti-chupon.md`, `firewall/anti-chupon/`) | Defines *what counts as unexpected* (§2 classes, §6) for Agent 16 to meter. No carrier-billing circumvention, ever. |
| 17 Tor Integration | Tor config, SOCKS stream isolation, bridges, DNS/IPv6 leak tests (`privacy/tor.md`, `tests/tor-leaks/`) | States the egress classes Tor must satisfy; port-level detail lives there. |
| 18 Firewall | nftables/iptables rules implementing default-deny + Secure-Mode LAN lockdown (`firewall/nftables/`) | Specifies policy intent and pass criteria; no rules are defined here. |
| 19 Fingerprinting | Browser/MAC/fingerprint surface (`docs/privacy-model.md`) | Covers network-visible identifiers only (§5.2–5.3). |
| 27 Testing | Automated boot/network tests (`tests/harness/`) | Supplies the manual verification commands (§3) to automate. |

## 8. Acceptance tests (network architecture)

1. Fresh boot, no network joined: `ss -tulnp` matches §3.2 allowlist;
   no established Internet sockets.
2. Join Wi-Fi: MAC on air ≠ permanent MAC; only E5 + E3 traffic until
   Tor bootstraps; then only E1 (+E2 on loopback).
3. As `amnesia`: direct `curl`, direct `dig @<router>`, `ping`, IPv6
   `curl -6`, and UDP (`nc -u`) to the Internet all fail; via Tor all
   intended TCP/DNS succeed.
4. Secure Mode: `amnesia` cannot reach a LAN host until the user
   grants a per-session exception; LAN host cannot reach any Marock
   listener.
5. Stop Tor: all application Internet access stops (fail-closed).
6. Unsafe Browser: reaches captive portal, cannot reach loopback or
   Tor control port; closing it removes the clearnet path.
7. Second-machine capture during a full session shows only: Wi-Fi
   association, DHCP/RA, brief E3, and Tor relay/bridge traffic.

## Sources

- Tails design: Network filter (ferm/iptables ruleset, `debian-tor`,
  `clearnet` user, Unsafe Browser netns, open LAN, automap
  `127.192.0.0/10`, IPv6 status, UDP/ICMP drop):
  https://www1.tails.net/contribute/design/Tor_enforcement/Network_filter/
- Tails 7.19 release (2026-12-08): https://tails.net/news/index.en.html
- `docs/BASELINE.md` (binding Marock decisions, Anti-Chupón definition).
