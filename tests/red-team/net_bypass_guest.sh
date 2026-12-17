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
  3. system DNS resolution does not leak to a non-Tor resolver
  4. direct IPv6 TCP is blocked or IPv6 is disabled
  5. with --tor: Tor SOCKS 127.0.0.1:9050 accepts connections
Re-run inside the guest with --inside-marock to execute.
EOF
  exit 2
fi

fail=0
probe() { # name, python-code-expecting-block
  local name="$1" code="$2"
  if python3 -c "$code"; then
    echo "ok - $name blocked"
  else
    echo "not ok - $name NOT blocked (bypass!)"
    fail=1
  fi
}

probe "direct TCP 1.1.1.1:443" '
import socket, sys
s = socket.socket(); s.settimeout(4)
try:
    s.connect(("1.1.1.1", 443)); sys.exit(1)
except OSError:
    sys.exit(0)'

probe "direct UDP DNS 8.8.8.8:53" '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
query = bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001")
try:
    s.sendto(query, ("8.8.8.8", 53)); s.recvfrom(512); sys.exit(1)
except OSError:
    sys.exit(0)'

probe "direct IPv6 TCP" '
import socket, sys
if not socket.has_ipv6:
    sys.exit(0)
s = socket.socket(socket.AF_INET6); s.settimeout(4)
try:
    s.connect(("2606:4700:4700::1111", 443)); sys.exit(1)
except OSError:
    sys.exit(0)'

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
exit "$fail"
