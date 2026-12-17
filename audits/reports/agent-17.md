# Agent 17 — Tor Integration Engineer — report

## Files changed (only owned paths)
- `privacy/tor.md` — Tor preservation contract (English, per BASELINE).
- `tests/tor-leaks/check-tor-enforcement.sh` — local-only checks, zero traffic.
- `tests/tor-leaks/leak-probes.sh` — opt-in behavioural leak probes.
- `tests/tor-leaks/README.md` — how/when to run, warnings.
- `audits/reports/agent-17.md` — this report.
No git commit/push, no apt, no other paths touched.

## Implementation details
- Principle: Marock does not re-implement or tune Tor; anonymity = being
  indistinguishable from upstream Tails 7.19. Both boot profiles share the
  identical Tor stack (a "more private" network mode would split the
  anonymity set).
- Documented frozen upstream mechanisms with sources (Tails design pages
  Network filter / DNS / Stream isolation + upstream ferm.conf): ferm
  iptables default-DROP allowlist (only `debian-tor` egresses), SocksPorts
  9050/9062/9063 with IsolateDestAddr/Port (+ Tor Browser netns isolation),
  TransPort 9040 + AutomapHostsOnResolve + 127.192.0.0/10 for .onion,
  DNS via Tor DNSPort on loopback with UDP egress blocked and LAN DNS
  forbidden, filtered control port, IPv6 egress dropped, narrow clearnet
  exceptions (Unsafe Browser, network-time; no loopback), htpdate, no
  default bridges/guards.
- Forbidden-change list: VPN/proxy chains/extra egress, DoH/DoT/custom
  DNS, Tor circuit/guard/exit tuning, stream-isolation erosion (wrong
  SocksPort, torsocks-everything, SOCKS4), Tor Browser prefs/extensions,
  filter ACCEPT widening, destination logging (incl. Anti-Chupón),
  Marock-unique wire behaviour, Tor version skew vs upstream.
- Allowed Marock additions: read-only counters/alerts that can only
  DROP/count (never ACCEPT/REDIRECT, no destination logs), local leak
  tests, documentation. Release gate: empty diff of torrc/ferm.conf/
  resolv.conf/NM dns.conf/TB prefs/netns vs verified 7.19 + leak-test run.
- `check-tor-enforcement.sh`: identity, loopback-only resolv.conf, proxy
  env (values redacted — may hold credentials), Tor listeners
  9050/9062/9063/9040 on 127.0.0.1, no non-loopback/wildcard listeners,
  IPv6 address/route, iptables/ip6tables DROP policy (SKIP if unreadable).
  Exit 0/1/2 = pass/fail/inconclusive.
- `leak-probes.sh`: nothing without `--online`; `--dry-run` prints plan.
  Direct TCP connect, direct UDP DNS (`.invalid` name), IPv6 TCP — all
  expect blocked; optional `--tor-check` via SOCKS5-hostname to
  check.torproject.org/api/ip expecting IsTor=true. Refuses private/LAN
  targets (open by upstream design → false leak), hostnames, and
  root/clearnet/debian-tor identities. No payload sent. Warns that a
  broken filter exposes the real IP to the target: use a controlled
  endpoint.

## Tests executed (real output, build VM — not a booted Tails)
- `shellcheck tests/tor-leaks/*.sh` → clean (`SHELLCHECK_OK`); `bash -n` OK.
- `leak-probes.sh --dry-run --direct-ip 203.0.113.10 --dns-server
  203.0.113.53 --ipv6 2001:db8::1 --tor-check` → 4 PROBE lines,
  "dry-run: no network traffic sent", exit 0.
- Refusals: `--online --direct-ip 192.168.1.1` → exit 2 (not public);
  hostname target → refused (would need DNS); no `--online/--dry-run` →
  exit 2.
- Control run of `check-tor-enforcement.sh` on this non-Tails VM → exit 1,
  `pass=1 fail=9 skip=8` (non-loopback nameservers, non-loopback proxy env
  redacted, tor not running; iptables unreadable → SKIP). Correctly fails
  where Tor enforcement is absent; it is not evidence about Marock itself.

## Known limitations
- Online probes were NOT run: no booted Marock/Tails here, and probing from
  this VM would only prove the control case. Must run in QEMU/hardware
  against a controlled endpoint before any release claim.
- Exact DNSPort value differs across historical upstream docs; scripts
  probe loopback listeners/resolver instead of hard-coding it. Agent 02 /
  build gate must confirm 7.19 torrc/ferm.conf contents and hashes.
- Probes cover probed paths at test time only; payload-level identifier
  leaks, LAN attacks, firmware compromise and global passive correlation
  are out of scope (documented in privacy/tor.md §5).
- LAN openness and clearnet exceptions are upstream trade-offs, documented
  not fixed.

## Remaining risks
- Anti-Chupón (Agent 16) or firewall work (Agent 18) accidentally adding
  ACCEPT/REDIRECT or destination logging — mitigated by the contract +
  release gate, needs their review sign-off.
- Remastered prototype breaking Secure Boot (BASELINE) undermines trust in
  the booted Tor stack until MOK enrollment / source build.
- Any future Marock app needing network access is a stream-isolation and
  fingerprinting decision, not a convenience port assignment.
