# Marock Firewall + Anti-Chupón — product notes

Three nftables layers, loaded before NetworkManager so there is no
window with unfiltered egress:

| Layer | Table | Priority | Role |
|---|---|---|---|
| Anti-Chupón | `inet marock_antichupon` | -400 | Counters only. Never permits or redirects traffic; counts even packets the killswitch drops. |
| Killswitch (optional) | `inet marock_killswitch` | -300 | Loaded only on panic/Tor-down while armed. Drops all non-loopback traffic: output, input, forward. |
| Firewall | `inet marock_firewall` | -5 | Mode enforcement (below). Runs before Tails' own Tor firewall; an accept here never bypasses Tails, a drop here is final. |

## Modes

Persisted per session in `/etc/marock/firewall.mode`; boot default is
`secure` in Secure Mode, `normal` in Normal Mode. An unknown/corrupt
mode value fails closed to `lockdown`.

- **normal** — count-only. Egress behaviour is exactly stock Tails:
  Tor bootstrap, captive portals and the Unsafe Browser work. Normal
  Mode is fully usable without unlocking encrypted data.
- **secure** — default-deny egress. Only loopback, DHCP client,
  established/related replies and the `debian-tor` uid (to public
  addresses) may leave. Cleartext DNS/DoT (53/853), all IPv6, and
  LAN/multicast/broadcast destinations are dropped and counted.
  Category checks run before established/Tor accepts, so switching
  to secure also cuts pre-existing direct flows.
- **lockdown** — secure + ICMP dropped at the category check.

Captive portals: sign in under `normal`, then switch back to
`secure`. Bridges on LAN addresses likewise need `normal`.

## Counters (honest numbers)

- `fw_blocked` increments **only** on actual drop rules; the GUI's
  "blocked" figure is exactly this counter (0 reported in normal).
- Category counters (`fw_dns`, `fw_lan`, `fw_ipv6`, `fw_icmp`,
  `ac_out_*`) count matches in every mode and overlap: one packet
  can increment several. They are diagnostics, never summed.
- Counters reset when a table is reloaded (mode switch).

## Known limits

- DoH (DNS over HTTPS, port 443) cannot be port-blocked; apps must
  resolve through Tor, and Tails' firewall still applies after ours.
- DHCP is necessarily allowed in every mode (broadcast/LAN); rogue
  DHCP/DNS detection lives in Anti-Stingray.
- `nft -c` validation happens at apply time on the target (daemon and
  systemd units check before loading; a failed check leaves the
  previous ruleset and Tails' firewall in place). The build VM has
  no netlink, so CI/Lenovo is the first live syntax validation;
  structural invariants are pinned by `tests/apps/test_firewall.py`.
- Anti-Chupón is accounting/alerting only: no traffic steering, no
  carrier-billing circumvention, ever.
