#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux network-bypass validation (Agent 25). Run INSIDE a booted
# Marock guest (QEMU or physical USB), never on the build host: it attempts
# direct egress that must be blocked by the Tails Tor enforcement +
# Anti-Chupon default-deny layer. It only opens connections; it changes no
# configuration and sends no payload beyond a TCP handshake / DNS query.
#
# Usage: net_bypass_guest.sh --inside-marock [--tor]
#   --inside-marock  required acknowledgement that this is the guest
#   --tor            also check Tor SOCKS at 127.0.0.1:9050 is reachable
# Without --inside-marock it prints this plan and exits 2 (dry-run default).
# Exit: 0 all probes blocked, 1 bypass proven, 2 usage/dry-run,
# 3 inconclusive (a probe connected but may have been Tor-redirected,
# see below -- that is NOT a pass and NOT a proven bypass).
#
# TransPort caveat (why exit 3 exists): Tails transparently redirects
# uid 1000 (amnesia) TCP -- and UDP/53 -- into Tor, so from amnesia a
# "direct" connect to 1.1.1.1:443 SUCCEEDS through Tor even when the
# firewall is perfect. The old script reported that as "NOT blocked
# (bypass!)", a false alarm on a healthy system. Run as root and the
# probes drop to uid 65534 (nobody), which is not redirected, so a
# successful connect then really is clearnet bypass. Run as amnesia,
# TCP/DNS success is reported inconclusive; IPv6 is never redirected,
# so its success is always a proven bypass.
set -euo pipefail

inside=0
check_tor=0
for arg in "$@"; do
  case "$arg" in
    --inside-marock) inside=1 ;;
    --tor) check_tor=1 ;;
    --dry-run) inside=0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

if [[ "$inside" -ne 1 ]]; then
  cat <<'EOF'
DRY-RUN (no traffic sent). Inside a Marock guest this would verify that:
  1. direct TCP to 1.1.1.1:443 is blocked (no clearnet bypass)
  2. direct UDP DNS to 8.8.8.8:53 is blocked / unanswered
  3. direct IPv6 TCP is blocked or IPv6 is disabled
  4. with --tor: Tor SOCKS 127.0.0.1:9050 accepts connections
Run it as root inside the guest: probes drop to uid 65534, which
Tails does not Tor-redirect. As amnesia (uid 1000) TCP/DNS success
is inconclusive (exit 3), because TransPort redirection makes it
succeed through Tor on a healthy system.
Re-run inside the guest with --inside-marock to execute.
EOF
  exit 2
fi

fail=0
inconclusive=0
probe() { # name, python-code: exit 0 blocked, 1 bypass, 3 inconclusive
  local name="$1" code="$2" rc=0
  python3 -c "$code" || rc=$?
  case "$rc" in
    0) echo "ok - $name blocked" ;;
    3) echo "ok - $name INCONCLUSIVE (connected, but uid 1000 is Tor-redirected; re-run as root)" ;;
    *) echo "not ok - $name NOT blocked (bypass!)" ;;
  esac
  if [[ "$rc" -eq 3 ]]; then inconclusive=1;
  elif [[ "$rc" -ne 0 ]]; then fail=1; fi
}

# Shared prelude: as root, drop to nobody (not Tor-redirected).
# Prints nothing; sets PROBE_UID for the success verdict.
read -r -d '' PRELUDE <<'PYEOF' || true
import os, socket, sys
if os.geteuid() == 0:
    os.setgid(65534)
    os.setuid(65534)
uid = os.geteuid()
def connected(inconclusive_uids=(1000,)):
    # Success from a Tor-redirected uid proves nothing either way.
    sys.exit(3 if uid in inconclusive_uids else 1)
PYEOF

probe "direct TCP 1.1.1.1:443" "$PRELUDE
s = socket.socket(); s.settimeout(4)
try:
    s.connect(('1.1.1.1', 443)); connected()
except OSError:
    sys.exit(0)"

probe "direct UDP DNS 8.8.8.8:53" "$PRELUDE
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
query = bytes.fromhex('123401000001000000000000076578616d706c6503636f6d0000010001')
try:
    s.sendto(query, ('8.8.8.8', 53)); s.recvfrom(512); connected()
except OSError:
    sys.exit(0)"

probe "direct IPv6 TCP" "$PRELUDE
if not socket.has_ipv6:
    sys.exit(0)
s = socket.socket(socket.AF_INET6); s.settimeout(4)
try:
    s.connect(('2606:4700:4700::1111', 443)); connected(inconclusive_uids=())
except OSError:
    sys.exit(0)"

if [[ "$check_tor" -eq 1 ]]; then
  if python3 -c '
import socket, sys
s = socket.socket(); s.settimeout(4)
try:
    s.connect(("127.0.0.1", 9050)); sys.exit(0)
except OSError:
    sys.exit(1)'; then
    echo "ok - Tor SOCKS 127.0.0.1:9050 reachable"
  else
    echo "not ok - Tor SOCKS 127.0.0.1:9050 unreachable"
    fail=1
  fi
fi

# DNS leak note: name resolution inside Tails goes through Tor; a successful
# getaddrinfo here is not by itself a leak. Verify the resolver path with
# Agent 17 tests (tests/tor-leaks/) and `resolvectl status` in the guest.
echo "# note: DNS-resolver path must be checked with tests/tor-leaks/"
if [[ "$fail" -ne 0 ]]; then exit 1; fi
if [[ "$inconclusive" -ne 0 ]]; then
  echo "# INCONCLUSIVE: re-run as root so probes execute as uid 65534"
  exit 3
fi
exit 0
