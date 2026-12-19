# Marock Firewall + Anti-Chupón — product notes

> **Status: 0.3.0-experimental, not stable and not externally audited.**
> Rules and counters below are verified by structural unit tests
> (`tests/apps/test_firewall.py`, `tests/apps/test_egress.py`); live
> `nft` netlink validation and packet-capture evidence on the target
> Lenovo are still pending (grietas G-06). Do not sell or describe this
> layer as proven leak-proof until that evidence exists. Open gates
> that touch this layer: G-04 (presence confirmation, reopened),
> G-08 (DHCP channel), G-11 (DoH). See `docs/product/grietas.md`.

Three nftables layers. The firewall and Anti-Chupón units are
ordered `Before=network-pre.target NetworkManager.service`, but
ordering is not a dependency gate: nothing in NetworkManager's unit
requires them, so if a Marock unit fails, NetworkManager still starts
and only Tails' firewall enforces (degraded, below). Do not claim
"no window with unfiltered egress" until failure-injection evidence
on the Lenovo shows what actually happens when a unit fails. The
killswitch table is not loaded at boot at all.

| Layer | Table | Priority | Role |
|---|---|---|---|
| Anti-Chupón | `inet marock_antichupon` | -400 | Counters only. Never permits or redirects traffic; counts even packets the killswitch drops. |
| Killswitch (optional) | `inet marock_killswitch` | -300 | Loaded only on panic/Tor-down while armed. Drops all non-loopback traffic: output, input, forward. |
| Firewall | `inet marock_firewall` | -5 | Mode enforcement (below). Runs before Tails' own Tor firewall; an accept here never bypasses Tails, a drop here is final. |

## What this adds over stock Tails — and what it does not

| | Stock Tails 7.19.1 | Marock layer (experimental) |
|---|---|---|
| Tor enforcement | Default-deny egress, only `debian-tor` leaves | Unchanged and still required; Marock is an extra table in front, never a replacement |
| LAN | Reachable (LAN DNS excepted) | `secure`/`lockdown` drop LAN/multicast/reserved destinations; `normal` counts and passes |
| Cleartext DNS/DoT/DoQ/mDNS/LLMNR, IPv6 egress | Blocked by Tails' rules for apps | Additionally dropped+counted in `secure`/`lockdown`, including for `debian-tor` itself |
| Accounting | No per-category blocked counter | Anti-Chupón + `fw_*` counters, with the counting caveats below |
| Killswitch | None built in | Optional table, only when armed/panic; not a boot guarantee |
| Anonymity | Tor Browser fingerprint, relay selection | **Not improved by this layer.** Firewall modes do not make the user more anonymous than Tails, and touching relay/country pins can shrink the anonymity set (G-10) |
| Proof | Upstream-tested | Structural unit tests only; no live netlink/packet-capture evidence yet (G-06) |

Honest sales language today: "experimental extra egress layer on top
of Tails, with LAN lockdown modes and traffic accounting; not yet
hardware-verified or externally audited." Not allowed: "leak-proof",
"more anonymous than Tails", "stable", or any price justified by a
proven security value. If this layer is ever charged for, the
chargeable items are hardware, support and a future external audit —
the code stays GPL and buyers may redistribute it; do not price it as
closed or exclusive software.

## Modes

Persisted per session in `/etc/marock/firewall.mode` (session tmpfs,
not across reboots); boot default is `secure` in Secure Mode,
`normal` in Normal Mode. At boot, `marock-firewall.service` treats an
unknown mode value as `lockdown`. Known inconsistency: if the file is
corrupted *after* boot, `marock-agentd`'s mode reader falls back to
the boot-mode default for reporting/presence-ranking instead of
`lockdown` — the loaded nft rules do not change until the next apply,
but the reported mode can then disagree with them. Treat any such
disagreement as a defect to fix, not as fail-closed behaviour.
If `debian-tor` or `nft` is missing at boot, the Marock table is not
loaded at all and only Tails' firewall enforces: that is a degraded
state, not a Marock fail-closed guarantee. The reported mode can
also diverge from the loaded rules in two more ways: (1) if the boot
unit fails in Secure Mode, no mode file is written, so `marock-agentd`
reports the boot default `secure` while no Marock table exists;
(2) in `apply_firewall`, if the nft load succeeds but writing
`firewall.mode` then fails, the new rules are live while the reported
mode (and the presence-confirmation ranking) still shows the old one.
Until the daemon reads the mode back from the loaded table, "mode
shown in the GUI" is a claim about a file, not proof of enforcement.

- **normal** — count-mostly. Category/final rules only count and pass
  to Tails' chain, so Tor bootstrap and captive portals are intended
  to work as on stock Tails, and Normal Mode is usable without
  unlocking encrypted data. It is *not* purely passive: invalid-state
  packets, loopback-source spoofing on non-`lo` interfaces, and all
  forwarding are dropped in every mode. That unconditional forward
  drop is exactly why "Unsafe Browser / network-time sync work as on
  stock Tails in normal" is **unproven**: upstream runs both in the
  `clearnet` netns behind a veth, and whether that path needs host
  forwarding/NAT that this table now drops has never been tested on
  a booted image. Treat stock-equivalence in normal as a checklist
  item (below), not a fact.
- **secure** — default-deny egress. Only loopback, the root DHCP
  client (below), replies to flows this table marked as Tor egress
  (conntrack mark `0x4d52` — a blanket established/related accept
  would let a clearnet flow from `normal` survive the switch), and
  the `debian-tor` uid to public addresses may leave. Cleartext
  DNS/DoT/DoQ/mDNS/LLMNR (UDP 53/853/5353/5355, TCP 53/853), all
  IPv6 *egress*, and LAN/multicast/broadcast/reserved destinations
  are dropped and counted. Category checks run before the Tor-marked
  and Tor-uid accepts, so switching to secure also cuts pre-existing
  direct flows and Tor cannot be used as a LAN/DNS/IPv6 side channel.
  There is **no per-session LAN exception** (printer etc.) in the
  current rules: LAN access means switching to `normal`.
  Precise exceptions that "default-deny" hides: inbound DHCP replies
  (UDP 67→68, any source, G-08) and inbound related ICMP errors are
  accepted in every mode, including IPv6 ones; outbound ICMP from
  the `debian-tor` uid passes in `secure` (only `lockdown` drops it
  at the category check); and there is **no exemption** for the
  upstream `clearnet` user, so network-time sync and the Unsafe
  Browser are dropped in `secure`/`lockdown` — with a badly wrong
  clock, Tor bootstrap in Secure Mode may therefore fail until the
  user switches to `normal` or fixes the clock. DHCPv6 and IPv6
  RA/SLAAC likewise have no exemption; whether RA still configures
  an address before the input chain drops it is untested.
- **lockdown** — secure + ICMP dropped at the category check
  (inbound related ICMP errors, e.g. path-MTU, are still accepted).

Captive portals: sign in under `normal`, then switch back to
`secure`. Bridges on LAN addresses likewise need `normal`.

## Counters (honest numbers)

- `fw_blocked` increments **only** on actual drop rules. The GUI
  reports it as-is in secure/lockdown and reports **0 in normal by
  policy**, even though the always-on drops above (invalid, spoofed
  loopback source, forwarding) still increment the raw counter.
  "0 blocked" in normal therefore means "Marock mode enforcement
  blocked nothing", not "no packet was dropped".
- Category counters (`fw_dns`, `fw_lan`, `fw_ipv6`, `fw_icmp`,
  `ac_out_*`) count matches in every mode and overlap: one packet
  can increment several. They are diagnostics, never summed.
  (Legacy fallback defect: if a ruleset without `fw_blocked` is ever
  loaded, `antichupon_stats` sums exactly those overlapping category
  counters — that number double-counts and must not be shown as
  "blocked".)
- Anti-Chupón counts loopback too: its output chain has no `lo`
  exclusion, so `ac_out_total` and the per-uid buckets include Tor
  SOCKS and other local traffic, while the GUI's interface
  `tx_bytes` excludes `lo`. The two numbers measure different things
  and will not reconcile; neither is "bytes that left the machine"
  on its own. `ac_out_lan` matches IPv4 destinations only, and the
  uid buckets are hardcoded (`amnesia`=1000, root=0, everything else
  — including `debian-tor` — in "other"), so they are buckets, not
  per-app accounting. The per-app rows the daemon reports always
  carry `rx_bytes: 0` and attribute all blocked bytes to the Tor
  row, whatever actually generated them: do not present them as
  measured per-application traffic.
- Counter bytes are IP packet lengths at the nft hook, not wire
  bytes and not application payload; "blocked bytes" is an
  approximation of dropped packet volume, nothing more precise.
- Counters reset per table when that table is flushed/reloaded:
  a mode switch resets `fw_*` but not `ac_*`; loading the
  killswitch resets `ks_*`. Numbers from before a switch are gone,
  so "blocked this session" really means "since the last switch".

## Known limits

- DoH (DNS over HTTPS, port 443) cannot be port-blocked; apps must
  resolve through Tor, and Tails' firewall still applies after ours.
- DHCP is necessarily allowed in every mode (broadcast/LAN), and it
  is an open channel (G-08): output accepts `skuid 0 udp 68->67`
  with no destination or packet-size limit, so any root process can
  exfiltrate payload in UDP/67 past the default-deny; input accepts
  `udp 67->68` from any source, so rogue-DHCP replies reach
  NetworkManager (Anti-Stingray detection is heuristic, not a
  block). Root can always exfiltrate by other means; the real
  defence is that almost nothing runs as root.
- Downgrading the mode (e.g. `secure -> normal`) via `firewall_set`
  requires presence confirmation in `marock-agentd`, but that
  confirmation is **reopened as G-04**: the code must never travel
  over the session D-Bus (any uid-1000 process can `BecomeMonitor`).
  Until a real-bus test and GNOME-on-Lenovo evidence exist, do not
  claim a compromised `amnesia` process cannot downgrade the
  firewall without the user.
- `nft -c` validation happens at apply time on the target (daemon and
  systemd units check before loading; a failed check leaves the
  previous ruleset and Tails' firewall in place). The build VM has
  no netlink, so CI/Lenovo is the first live syntax validation;
  structural invariants are pinned by `tests/apps/test_firewall.py`.
- Anti-Chupón is accounting/alerting only: no traffic steering, no
  carrier-billing circumvention, ever.
- Packet/connection marks: the firewall chain clears the packet mark
  on entry and stamps Tor egress flows with conntrack mark
  `0x4d52`. Whether Tails' own rules or per-app Tor routing
  (`marock-run`/appnet) rely on packet marks that this clearing
  destroys, or already use that conntrack mark value, has not been
  checked against a booted upstream ruleset. Until it is, an
  interaction that silently changes upstream behaviour cannot be
  ruled out — another reason normal mode is not yet proven
  stock-equivalent.

## Verification checklist (evidence still owed)

1. On the Lenovo, in each mode: `sudo nft list ruleset` shows the
   three Marock tables at priorities -400/-300 (killswitch only when
   loaded)/-5, loaded before NetworkManager brings an interface up.
2. Packet capture on a second machine/router for a full session in
   Normal and Secure: only Wi-Fi association, DHCP, brief upstream
   time-sync, and Tor relay/bridge traffic; no LAN/DNS/IPv6 egress
   in Secure, including after a `normal -> secure` switch with a
   pre-existing direct flow.
3. Counter sanity: a known blocked probe increments `fw_blocked`
   exactly once; category counters may overlap and must not be summed.
4. Presence: a uid-1000 `BecomeMonitor` attempt on the session bus
   cannot capture a confirmation code for `firewall_set normal`.
5. Clearnet-netns paths: in `normal`, the Unsafe Browser reaches a
   captive portal and network-time sync completes (proving the
   unconditional forward drop does not break upstream's veth path);
   in `secure` with a deliberately wrong clock, record whether Tor
   bootstraps or the user is told to switch modes — silent failure
   is a defect.
6. Failure injection: make `marock-firewall.service` fail (e.g.
   rename `nft`) in Secure Mode and record whether NetworkManager
   still starts, what the GUI reports as the mode, and whether the
   user sees a degraded-state warning. Same for a mode-file write
   failure after a successful load.
7. IPv6 provisioning: on an RA/SLAAC + DHCPv6 network in `secure`,
   record whether an IPv6 address/route is configured despite the
   input drops, and confirm no IPv6 packet leaves the machine.
8. Counter honesty: generate known loopback-only traffic and confirm
   the GUI does not present the resulting `ac_out_*` growth as
   traffic that left the machine; confirm per-app rows are labelled
   as uid buckets with unmeasured RX, or fix the rows first.
