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
established/related, root DHCP client (udp 68→67 only), then drops for
DNS/DoT/mDNS/LLMNR (53/853/5353/5355), private/LAN/multicast
destinations, and only then the single clearnet-capable accept: the Tor
daemon UID (`debian-tor`) to public IPv4. Everything else is dropped
and counted as attempted clearnet. This mirrors upstream Tails policy;
it opens nothing upstream does not already allow.

### IPv6

No IPv6 egress at all in Secure Mode, including for Tor: Tails' Tor
enforcement is IPv4-based and an IPv6 path would be an unmonitored leak
channel. Sole exceptions are link bring-up protocols that cannot carry
application data: ICMPv6 neighbor discovery / MLD and DHCPv6 client
(udp 546→547). All other IPv6 is dropped and counted
(`ac_ipv6_blocked`). If a future upstream enables Tor-over-IPv6, this
policy must be revisited explicitly — do not just widen it.

### DNS

DNS must resolve through Tor via loopback. Any DNS/DoT/mDNS/LLMNR
leaving the host is dropped first and counted (`ac_dns_blocked`), before
the LAN/IPv6 categories, so leak attempts are attributed correctly.
DoH (443) is indistinguishable from other clearnet and falls into
`ac_clearnet_blocked` — still dropped for every non-Tor UID.

### Input / forward

Input: loopback, established/related, ICMPv6 ND/MLD, DHCP/DHCPv6
replies; loopback-sourced packets arriving off-loopback are dropped as
spoofing. Forward: everything dropped — Marock is never a router.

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
- `meta skuid` trusts UID separation: any process compromised into the
  Tor UID inherits its egress. This matches upstream's trust boundary.
- Counters are per-boot and reset on reload; they are accounting, not
  tamper-proof audit logs.
