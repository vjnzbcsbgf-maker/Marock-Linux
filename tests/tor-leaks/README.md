# Tor leak tests (Agent 17)

Run **inside the booted Marock/Tails system**, as user `amnesia`, after Tor
has bootstrapped. Neither script writes files or changes configuration.
Contract and rationale: `privacy/tor.md`.

## 1. `check-tor-enforcement.sh` — local only, zero traffic

Checks: identity is not a bypass user, `resolv.conf` loopback-IP-literal
only (parsed, not pattern-matched), proxy env host loopback-only (URL
parsed, so `http://127.0.0.1@evil.example` fails; `no_proxy` bypass
entries flagged), Tor listeners on 127.0.0.1 (9050/9062/9063/9040), no
non-loopback/wildcard listeners (only the documented Tor Browser veth
endpoint 10.200.1.1:9050 is excluded), no global IPv6/default route,
firewall policy DROP (root only, else SKIP).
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
2 = usage/inconclusive. Classification is strict: only a timeout (DROP)
or a local filter denial (EPERM/EACCES) counts as blocked — a TCP RST is
inconclusive, because it may come from the target itself (proof the SYN
left the machine) rather than a local REJECT rule; probe errors and
invalid arguments (port/timeout/address-family/DNS name, validated even
under `--dry-run`) are never a PASS. A PASS proves only the probed paths
at that moment; see limitations in `privacy/tor.md` §5.

## 3. `test_offline.sh` — regression tests, zero traffic

Argument-validation and proxy-parsing cases for both scripts above
(including the userinfo-trick proxy, IPv4-mapped/zone-id targets,
loopback `no_proxy` forms, and — via stubbed curl/id, still zero
traffic — that the Tor check strips `no_proxy`/proxy env so curl
cannot bypass its explicit SOCKS proxy). Safe on any host/CI; sends nothing.

```sh
./test_offline.sh
```

Do not run the online probes from a non-Tails host expecting PASS — on a
normal system direct connections succeed by design (that is the control
case proving the probe can detect a leak).
