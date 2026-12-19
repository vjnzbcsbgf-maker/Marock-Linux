# Marock firewall — nftables layer (Agent 18)

Additive, default-deny nftables table (`inet marock`) for **Marock Secure
Mode**. It sits on top of upstream Tails Tor enforcement and can only
restrict it further: a `drop` verdict in any base chain is final, an
`accept` merely passes the packet to the next chain. This layer never
flushes the ruleset and never modifies upstream tables.

**Normal Mode does not load this table** and keeps upstream behavior
(including the unsafe browser / captive-portal flow, which Secure Mode
deliberately blocks and counts as `ac_clearnet_blocked`).

## Files

| File | Purpose |
|---|---|
| `marock.nft` | Ruleset template (`__TOR_UID__` substituted at load) |
| `marock-firewall.sh` | `--check` / `--dry-run` / `--apply` / `--unload` / `--counters` |
| `validate_rules.py` | Structural invariant lint (works without netlink) |

## Policy

Chains `input`, `output`, `forward` at filter priority 10 (after
upstream priority 0; upstream NAT TransPort redirect at −100 has already
rewritten app traffic to loopback). All three: **policy drop**.

### IPv4 egress (output)

Accepted, in order: loopback (Tor SOCKS/TransPort/DNSPort/control),
established/related, root DHCP client (udp 68→67, IPv4-pinned,
`meta length <= 1024`, rate-limited 30/minute; DHCPv6 546→547 capped
at 1280, pinned to `ff02::1:2`/`fe80::/10`, same rate limit), then drops for
DNS/DoT/mDNS/LLMNR (53/853/5353/5355), private/LAN/multicast
destinations, and only then the single clearnet-capable accept: the Tor
daemon UID (`debian-tor`) to public IPv4. Everything else is dropped
and counted as attempted clearnet. This mirrors upstream Tails policy;
it opens nothing upstream does not already allow.

### IPv6

No IPv6 egress at all in Secure Mode, including for Tor: Tails' Tor
enforcement is IPv4-based and an IPv6 path would be an unmonitored leak
channel. Sole exceptions are link bring-up protocols, pinned so they
cannot carry bulk application data: ICMPv6 NS/NA + MLD (hop-limit and
`meta length <= 512` pinned; **no router solicitation/advertisement
accepts** — Secure Mode has no IPv6 egress for SLAAC to configure, and
RA would be a rogue-router channel from any on-link device) and the
DHCPv6 client (udp 546→547, link-local pinned, rate-limited). All
other IPv6 is dropped and counted
(`ac_ipv6_blocked`). If a future upstream enables Tor-over-IPv6, this
policy must be revisited explicitly — do not just widen it.

### DNS

DNS must resolve through Tor via loopback. Any DNS/DoT/mDNS/LLMNR
leaving the host is dropped first and counted (`ac_dns_blocked`), before
the LAN/IPv6 categories, so leak attempts are attributed correctly.
DoH (443) is indistinguishable from other clearnet and falls into
`ac_clearnet_blocked` — still dropped for every non-Tor UID.

### Input / forward

Input: loopback, Tor-marked established/related, related ICMP errors,
ICMPv6 NS/NA/MLD (pinned as above), DHCP replies (length-capped;
DHCPv6 replies must come from `fe80::/10`); loopback-sourced packets
arriving off-loopback are dropped as spoofing. Forward: everything
dropped — Marock is never a router.

`--apply` reloads the table in a single atomic `nft -f` transaction
(create-if-absent + flush of *this* table + rendered definition), so
there is no delete-then-load window with no Marock table; a rejected
transaction leaves the previous table untouched. Exactly one mode
flag is accepted (`--check --apply` is refused, not last-wins).
`validate_rules.py` rejects, among other widenings: any
flush/delete/add/insert/replace/create/rename statement, helper
chains or jump/goto, accepts in the wrong chain (e.g. Tor UID on
input), negated accept matches, port-prefix rides (`dport 680`),
gutted `PRIVATE_V4`, and non-10 chain priorities.

## Anti-Chupón counters

Named counters per category, readable without root-owned tooling beyond
`nft`: `marock-firewall.sh --counters` (JSON) or
`nft list counters table inet marock`. Blocked categories:
`ac_dns_blocked`, `ac_lan_blocked`, `ac_ipv6_blocked`,
`ac_clearnet_blocked`, `ac_input_blocked`, `ac_forward_blocked`,
`ac_spoof_blocked`, `ac_invalid`. Allowed-traffic counters
(`ac_tor_egress`, `ac_loopback`, `ac_dhcp`, `ac_nd`, `ac_established`)
give the accounting baseline. Counters reset when the table is
reloaded; the Anti-Chupón layer (Agent 16) owns sampling/alerting.

Drops are logged rate-limited (5/min) with prefixes
`marock-clearnet-drop:` / `marock-input-drop:` so blocked traffic is
visible, not silent.

## Usage

```sh
./marock-firewall.sh --check          # lint + nft -c, loads nothing
./marock-firewall.sh --dry-run        # + print rendered ruleset
sudo ./marock-firewall.sh --apply     # Secure Mode boot, before network use
sudo ./marock-firewall.sh --unload    # delete only table inet marock
./marock-firewall.sh --counters       # Anti-Chupón JSON dump
```

The loader resolves the Tor UID from user `debian-tor` and refuses
root/unknown UIDs. `--tor-uid N` exists for off-target validation only.

## Integration requirements (for build/initramfs owners)

1. Load `--apply` early in Secure Mode boot, **before** NetworkManager
   brings links up and before any app can open sockets: the
   established/related accept would otherwise grandfather connections
   opened before the table existed.
2. If upstream firewall reload ever runs `nft flush ruleset`, it would
   delete this table. Integration must reload Marock after any upstream
   reload, or monitor for the table's absence. (Upstream Tails uses its
   own ferm/iptables setup; verify on the target image — Agent 02/17.)
3. Verify the Tor daemon user/UID on the real Tails 7.19 image
   (`id debian-tor`) and that no other process runs as that UID.

## Known limitations

- **Captive portals / unsafe browser do not work in Secure Mode** (by
  design). Use Normal Mode for portal login, then reboot into Secure.
- **LAN bridges / local Tor relays are blocked** (private destinations
  dropped even for Tor). Public bridges (obfs4 etc.) are unaffected.
- DHCP/ND exceptions trust link-local provisioning: a rogue DHCP server
  or router advertisement can misconfigure addressing/DNS, but cannot
  create an egress path — non-Tor clearnet and DNS remain dropped.
  DHCP accepts are address-family pinned and length-capped and ND/MLD
  accepts are hop-limit pinned (ND=255, MLD=1) so the exceptions are
  not a bulk channel (grietas G-08); a compromised root daemon can
  still exfiltrate at low rate inside well-formed DHCP options, and
  root can rewrite this table — the cap removes the free bulk path,
  it does not make root safe. NOTE: the installed image's copy
  (`apps/rootfs/etc/nftables/marock-firewall.nft`) needs the same
  pinning; this directory alone does not prove the shipped table.
- `meta skuid` trusts UID separation: any process compromised into the
  Tor UID inherits its egress. This matches upstream's trust boundary.
- Counters are per-boot and reset on reload; they are accounting, not
  tamper-proof audit logs.
