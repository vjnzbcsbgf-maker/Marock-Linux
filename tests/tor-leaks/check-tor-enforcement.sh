#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# check-tor-enforcement.sh — LOCAL-ONLY Tor enforcement checks for a booted
# Marock/Tails system. Sends NO network traffic, writes nothing, needs no
# root (root-only checks report SKIP). Run as user "amnesia".
# Exit: 0 = all checks pass, 1 = a check failed, 2 = inconclusive (SKIPs only).
set -euo pipefail

pass=0; fail=0; skip=0
ok()   { printf 'PASS  %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf 'FAIL  %s\n' "$*"; fail=$((fail+1)); }
skipf(){ printf 'SKIP  %s\n' "$*"; skip=$((skip+1)); }

echo "== identity =="
user="$(id -un)"
case "$user" in
  amnesia) ok "running as amnesia" ;;
  clearnet|debian-tor) bad "running as '$user': this identity is EXPECTED to bypass Tor; re-run as amnesia" ;;
  root) skipf "running as root: filter has root exceptions; re-run as amnesia for a valid result" ;;
  *) skipf "running as '$user' (expected amnesia on Tails/Marock)" ;;
esac

echo "== DNS resolver must be loopback-only (Tor DNSPort) =="
if [ -r /etc/resolv.conf ]; then
  # Parse, don't pattern-match: "127.evil.example" and "127.999.0.1" must
  # not pass as loopback, and a bare "nameserver" line is malformed.
  ns="$(awk '$1 == "nameserver" {print ($2 == "" ? "<missing>" : $2)}' \
        /etc/resolv.conf || true)"
  if [ -z "$ns" ]; then
    bad "/etc/resolv.conf has no nameserver"
  else
    while IFS= read -r addr; do
      if python3 -c '
import ipaddress, sys
try:
    sys.exit(0 if ipaddress.ip_address(sys.argv[1]).is_loopback else 1)
except ValueError:
    sys.exit(1)' "$addr"; then
        ok "nameserver $addr is loopback"
      else
        bad "nameserver $addr is NOT a loopback IP literal (DNS leak path)"
      fi
    done <<< "$ns"
  fi
else
  skipf "/etc/resolv.conf not readable"
fi

echo "== proxy environment must not point at clearnet =="
# Parse the URL and check its host: a substring test passes
# "http://127.0.0.1@evil.example" (userinfo trick) and
# "http://evil.example/?127.0.0.1", i.e. exactly the clearnet proxies
# this check exists to catch.
proxy_is_loopback() { # $1=value $2=proxy|no_proxy (default proxy)
  python3 -c '
import ipaddress, sys
from urllib.parse import urlparse
raw, mode = sys.argv[1], sys.argv[2]
# A bare IP literal first: no_proxy entries are not URLs, and urlparse
# reads "::1" as a port-only authority (hostname None), which used to
# flag the legitimate no_proxy=localhost,127.0.0.1,::1 as a bypass.
try:
    sys.exit(0 if ipaddress.ip_address(raw).is_loopback else 1)
except ValueError:
    pass
if mode == "no_proxy" and "/" in raw:
    # CIDR bypass entry: acceptable only if wholly inside loopback
    # (127.0.0.0/8, ::1/128); 0.0.0.0/0 must still fail.
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        sys.exit(1)
    loop = ipaddress.ip_network(
        "127.0.0.0/8" if net.version == 4 else "::1/128")
    sys.exit(0 if net.subnet_of(loop) else 1)
host = urlparse(raw if "://" in raw else "//" + raw).hostname
if host is None:
    sys.exit(1)
host = host.rstrip(".")  # localhost. is still localhost
if host == "localhost" or host.endswith(".localhost"):
    sys.exit(0)
try:
    sys.exit(0 if ipaddress.ip_address(host).is_loopback else 1)
except ValueError:
    sys.exit(1)' "$1" "${2:-proxy}"
}
for var in http_proxy https_proxy ftp_proxy all_proxy socks_proxy \
           HTTP_PROXY HTTPS_PROXY FTP_PROXY ALL_PROXY SOCKS_PROXY; do
  val="${!var:-}"
  [ -z "$val" ] && continue
  if proxy_is_loopback "$val"; then
    ok "$var -> loopback"
  else
    bad "$var -> non-loopback or unparseable proxy (value redacted: may contain credentials)"
  fi
done
# no_proxy entries bypass the proxy entirely; "*" or a clearnet domain/IP
# there is a direct-egress instruction to every proxy-aware app.
for var in no_proxy NO_PROXY; do
  val="${!var:-}"
  [ -z "$val" ] && continue
  IFS=',' read -ra entries <<< "$val"
  for entry in "${entries[@]}"; do
    entry="${entry//[[:space:]]/}"
    [ -z "$entry" ] && continue
    proxy_is_loopback "$entry" no_proxy \
      || bad "$var entry '$entry' bypasses the proxy for a non-loopback target"
  done
done
ok "proxy env scan done (unset is fine: apps are configured per-app upstream)"

echo "== Tor process and listeners (loopback only) =="
if command -v ss >/dev/null 2>&1; then
  listeners="$(ss -lntuH 2>/dev/null || true)"
  if [ -z "$listeners" ]; then
    skipf "ss returned nothing (permissions?)"
  else
    # Expected upstream SocksPorts; report presence, do not hard-fail on a
    # version difference — the diff gate in privacy/tor.md is authoritative.
    for port in 9050 9062 9063 9040; do
      if printf '%s\n' "$listeners" | grep -Eq "127\.0\.0\.1:${port}([[:space:]]|$)"; then
        ok "Tor port $port listening on 127.0.0.1"
      else
        skipf "Tor port $port not seen on 127.0.0.1 (Tor may still be bootstrapping, or upstream changed it — verify vs torrc)"
      fi
    done
    # Any listener on a non-loopback address is suspicious on a live
    # system. The only exclusion is the documented Tor Browser netns
    # veth endpoint 10.200.1.1:9050 (docs/product/anonimato-tor.md);
    # excluding all of 10.200.0.0/16 would also hide a listener on a
    # LAN that happens to use that range.
    exposed="$(printf '%s\n' "$listeners" | awk '{print $5}' \
      | grep -Ev '^(127\.[0-9.]+(%[^:]+)?|\[::1\]):' \
      | grep -Ev '^10\.200\.1\.1:9050$' | grep -Ev '^\*:' || true)"
    if [ -n "$exposed" ]; then
      bad "non-loopback listeners present: $(printf '%s' "$exposed" | tr '\n' ' ')"
    else
      ok "no non-loopback listeners (only 10.200.1.1:9050 veth excluded)"
    fi
    wildcard="$(printf '%s\n' "$listeners" | awk '{print $5}' | grep -E '^(0\.0\.0\.0|\[::\]|\*):' || true)"
    if [ -n "$wildcard" ]; then
      bad "wildcard listeners present: $(printf '%s' "$wildcard" | tr '\n' ' ')"
    else
      ok "no wildcard listeners"
    fi
  fi
else
  skipf "ss not available"
fi
if pgrep -x tor >/dev/null 2>&1; then ok "tor process running"; else bad "tor process NOT running"; fi

echo "== IPv6 must have no usable egress =="
if command -v ip >/dev/null 2>&1; then
  v6global="$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/{print $2}' || true)"
  v6route="$(ip -6 route show default 2>/dev/null || true)"
  if [ -n "$v6global" ]; then
    skipf "global IPv6 address present ($v6global): filter must still drop egress — prove it with leak-probes.sh --ipv6"
  else
    ok "no global IPv6 address"
  fi
  if [ -n "$v6route" ]; then
    skipf "IPv6 default route present: egress must be filter-dropped — prove it with leak-probes.sh --ipv6"
  else
    ok "no IPv6 default route"
  fi
else
  skipf "ip not available"
fi

echo "== firewall default policy (needs root to read; SKIP otherwise) =="
if [ "$(id -u)" -eq 0 ] && command -v iptables >/dev/null 2>&1; then
  for chain in INPUT OUTPUT FORWARD; do
    pol="$(iptables -S "$chain" 2>/dev/null | awk 'NR==1{print $3}' || true)"
    if [ -z "$pol" ]; then skipf "iptables $chain policy unreadable"
    elif [ "$pol" = "DROP" ]; then ok "iptables $chain policy DROP"
    else bad "iptables $chain policy is '$pol', expected DROP"; fi
  done
  if command -v ip6tables >/dev/null 2>&1; then
    pol="$(ip6tables -S OUTPUT 2>/dev/null | awk 'NR==1{print $3}' || true)"
    if [ -z "$pol" ]; then skipf "ip6tables OUTPUT policy unreadable"
    elif [ "$pol" = "DROP" ]; then ok "ip6tables OUTPUT policy DROP"
    else bad "ip6tables OUTPUT policy is '$pol', expected DROP"; fi
  fi
else
  skipf "not root or iptables absent: policy check skipped (run leak-probes.sh for behavioural proof)"
fi

echo "== summary: pass=$pass fail=$fail skip=$skip =="
if [ "$fail" -gt 0 ]; then exit 1; fi
if [ "$skip" -gt 0 ]; then exit 2; fi
exit 0
