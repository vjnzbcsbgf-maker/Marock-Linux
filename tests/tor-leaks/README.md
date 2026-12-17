# Tor leak tests (Agent 17)

Run **inside the booted Marock/Tails system**, as user `amnesia`, after Tor
has bootstrapped. Neither script writes files or changes configuration.
Contract and rationale: `privacy/tor.md`.

## 1. `check-tor-enforcement.sh` — local only, zero traffic

Checks: identity is not a bypass user, `resolv.conf` loopback-only, proxy
env loopback-only, Tor listeners on 127.0.0.1 (9050/9062/9063/9040), no
non-loopback/wildcard listeners, no global IPv6/default route, firewall
policy DROP (root only, else SKIP).
Exit 0 pass / 1 fail / 2 inconclusive (SKIPs present).

```sh
./check-tor-enforcement.sh; echo "exit=$?"
```

## 2. `leak-probes.sh` — opt-in behavioural probes

Deliberately attempts direct connections. **If the filter is broken, the
target sees your real IP** — prefer an endpoint you control (e.g. a VPS with
`nc -l`/tcpdump), never a random third party. Refuses private/LAN targets
(LAN is open by upstream design, except DNS), hostnames (would need DNS),
and bypass identities (root/clearnet/debian-tor). No payload is sent.

```sh
# see the plan, send nothing:
./leak-probes.sh --dry-run --direct-ip 203.0.113.10 --dns-server 203.0.113.53 --tor-check
# real run against YOUR endpoint (replace with its public IPs):
./leak-probes.sh --online --direct-ip <your-server-ip> \
    --dns-server <your-server-ip> --ipv6 <your-server-ipv6> --tor-check
```

Expected: direct TCP blocked, direct UDP DNS unanswered, IPv6 blocked,
Tor check `IsTor=true`. Exit 0 = no leak on probed paths, 1 = leak,
2 = usage/inconclusive. A PASS proves only the probed paths at that moment;
see limitations in `privacy/tor.md` §5.

Do not run the online probes from a non-Tails host expecting PASS — on a
normal system direct connections succeed by design (that is the control
case proving the probe can detect a leak).
