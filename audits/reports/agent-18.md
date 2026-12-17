# Agent 18 — Firewall Engineer report

## Files changed (only owned paths)
- `firewall/nftables/marock.nft` — additive default-deny ruleset template
- `firewall/nftables/marock-firewall.sh` — check/dry-run/apply/unload/counters loader
- `firewall/nftables/validate_rules.py` — structural invariant lint
- `firewall/nftables/README.md` — policy, integration requirements, limitations
- `audits/reports/agent-18.md` — this report

## Implementation details
- Single table `inet marock`, chains input/output/forward at filter
  priority 10 (after upstream), all `policy drop`. Additive only: no
  `flush ruleset`, no upstream table touched; a drop in any base chain
  is final, so this layer can only restrict upstream Tails policy.
- IPv4 egress accepted only for: loopback (Tor SOCKS/TransPort/DNSPort),
  established/related, root DHCP client (udp 68→67), and the Tor daemon
  UID (`debian-tor`, resolved at load, root/unknown refused) to public
  destinations. No clearnet egress opened beyond upstream's own model.
- IPv6: no egress at all (incl. Tor); only ICMPv6 ND/MLD + DHCPv6 link
  bring-up. DNS/DoT/mDNS/LLMNR off-host dropped first and counted;
  private/LAN/multicast dropped for everyone incl. Tor (no LAN bridges
  in Secure Mode). Unsafe-browser/captive-portal traffic is dropped and
  counted in Secure Mode; Normal Mode does not load the table.
- 13 named counters (`ac_*`) for Anti-Chupón accounting, JSON dump via
  `marock-firewall.sh --counters`; rate-limited drop logging.
- Loader: `--check`/`--dry-run` render the template, run the structural
  lint (accept-allowlist, default-drop chains, counter integrity,
  drop-ordering) and `nft -c -f` when netlink permits. `--apply` is
  root-only, idempotent for our table only, refuses invalid rules.

## Tests executed (real output, this VM)
- `shellcheck marock-firewall.sh` → clean (`SHELLCHECK_OK`).
- `./marock-firewall.sh --check --tor-uid 1000` (dummy UID; no
  `debian-tor` user here) → all 12 structural checks PASS, exit 0.
  `nft -c` could not run: `mnl.c:61: Unable to initialize Netlink
  socket: Operation not permitted` — loader reports this as WARN /
  syntax UNVERIFIED, never as pass. `unshare -rn nft -c` fails the same
  way, so nft-level syntax verification is impossible in this VM.
- Negative tests: `--tor-uid 0` → refused, exit 1; missing `debian-tor`
  user → refused, exit 1; injected `tcp dport 443 accept` rule →
  validator FAIL "every accept is allowlisted", exit 1.
- `--dry-run --tor-uid 1000` → prints rendered ruleset, changes no
  kernel state.

## Known limitations
- Ruleset has NOT been loaded or packet-tested anywhere; `nft -c`
  verification and live leak tests must run on the target Tails 7.19
  image / QEMU with netlink access. Exact test: boot Secure Mode,
  `--apply`, then from a non-Tor user attempt DNS to 8.8.8.8, IPv6
  ping, LAN ping, direct TCP 443 — all must fail with the matching
  `ac_*_blocked` counter incrementing; Tor Browser must still work.
- Tor UID/user name (`debian-tor`) assumed from Debian packaging;
  verify `id debian-tor` on the real image (Agents 02/17).
- Captive portals and LAN bridges do not work in Secure Mode (by
  design); rogue DHCP/RA can misconfigure addressing but cannot create
  egress. Counters reset on reload; not tamper-proof audit logs.
- Integration must load the table before NetworkManager/app sockets
  (established/related would grandfather earlier connections) and
  reload it if upstream ever flushes the ruleset.

## Remaining risks
- If upstream Tails firewall reload flushes all nft tables, this layer
  silently disappears — needs the reload/monitor hook noted in README.
- `meta skuid` trust boundary: a process compromised into the Tor UID
  inherits Tor egress (same boundary as upstream).
- Untested interaction with upstream ferm/iptables-nft chain ordering
  on the real image; priority 10 assumes upstream filter at priority 0.
