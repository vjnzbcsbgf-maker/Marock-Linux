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
  ns="$(awk '/^nameserver[[:space:]]/{print $2}' /etc/resolv.conf || true)"
  if [ -z "$ns" ]; then
    bad "/etc/resolv.conf has no nameserver"
  else
    while IFS= read -r addr; do
      case "$addr" in
        127.*|::1) ok "nameserver $addr is loopback" ;;
        *) bad "nameserver $addr is NOT loopback (DNS leak path)" ;;
      esac
    done <<< "$ns"
  fi
else
  skipf "/etc/resolv.conf not readable"
fi

echo "== proxy environment must not point at clearnet =="
for var in http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY; do
  val="${!var:-}"
  [ -z "$val" ] && continue
  case "$val" in
    *127.0.0.1*|*localhost*|*\[::1\]*) ok "$var -> loopback" ;;
    *) bad "$var -> non-loopback proxy (value redacted: may contain credentials)" ;;
  esac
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
    # Any listener on a non-loopback address is suspicious on a live system.
    exposed="$(printf '%s\n' "$listeners" | awk '{print $5}' \
      | grep -Ev '^(127\.|\[::1\]|10\.200\.)' | grep -Ev '^\*:' || true)"
    if [ -n "$exposed" ]; then
      bad "non-loopback listeners present: $(printf '%s' "$exposed" | tr '\n' ' ')"
    else
      ok "no non-loopback listeners (veth 10.200.x Tor Browser netns excluded)"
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
