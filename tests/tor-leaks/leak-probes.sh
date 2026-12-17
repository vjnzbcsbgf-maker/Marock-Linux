#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# leak-probes.sh — OPT-IN behavioural leak probes for a booted Marock/Tails.
#
# WARNING: these probes deliberately attempt direct (non-Tor) connections.
# If the filter is broken, the probe target WILL see your real IP address.
# Prefer an endpoint YOU control. Nothing runs without --online; use
# --dry-run to print exactly what would be attempted. No payload data is
# sent (TCP connect only; one DNS query for a .invalid name by default).
# Run as user "amnesia" — never as clearnet/debian-tor/root (expected bypass).
#
# Usage:
#   leak-probes.sh --dry-run --direct-ip 203.0.113.10 [--direct-port 443]
#   leak-probes.sh --online  --direct-ip <public-IP-you-control>
#                  [--dns-server <public-IP>] [--ipv6 <public-IPv6>]
#                  [--tor-check] [--timeout 5]
# Exit: 0 = all probes blocked / Tor OK, 1 = LEAK or Tor check failed,
#       2 = usage error / inconclusive.
set -euo pipefail

online=0; dry=0; direct_ip=""; direct_port=443; dns_server=""; ipv6=""
tor_check=0; timeout_s=5; dns_name="leak-test.invalid"

usage() { sed -n '2,20p' "$0"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --online) online=1 ;;
    --dry-run) dry=1 ;;
    --direct-ip) direct_ip="${2:?}"; shift ;;
    --direct-port) direct_port="${2:?}"; shift ;;
    --dns-server) dns_server="${2:?}"; shift ;;
    --ipv6) ipv6="${2:?}"; shift ;;
    --dns-name) dns_name="${2:?}"; shift ;;
    --timeout) timeout_s="${2:?}"; shift ;;
    --tor-check) tor_check=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

[ "$online" -eq 1 ] || [ "$dry" -eq 1 ] || { echo "refusing: pass --online (real probes) or --dry-run" >&2; exit 2; }
[ -n "$direct_ip$dns_server$ipv6" ] || [ "$tor_check" -eq 1 ] || { echo "nothing to probe: give --direct-ip/--dns-server/--ipv6/--tor-check" >&2; exit 2; }

# Validate targets are public IPs: LAN is intentionally open upstream
# (except DNS), so probing a private address would report a false leak.
validate_public() {
  python3 - "$1" "$dry" <<'PY'
import ipaddress, sys
try:
    ip = ipaddress.ip_address(sys.argv[1])
except ValueError:
    sys.exit(f"not an IP literal: {sys.argv[1]} (hostnames would need DNS — refused)")
if not ip.is_global and sys.argv[2] != "1":  # dry-run may use TEST-NET examples
    sys.exit(f"{ip} is not a public address; LAN/private paths are open by upstream design")
PY
}
[ -z "$direct_ip" ]  || validate_public "$direct_ip" || exit 2
[ -z "$dns_server" ] || validate_public "$dns_server" || exit 2
[ -z "$ipv6" ]       || validate_public "$ipv6" || exit 2

plan() { printf 'PROBE %s\n' "$*"; }
[ -z "$direct_ip" ]  || plan "direct TCP connect to $direct_ip:$direct_port (expect: blocked/timeout)"
[ -z "$dns_server" ] || plan "direct UDP DNS query '$dns_name' to $dns_server:53 (expect: no reply)"
[ -z "$ipv6" ]       || plan "direct IPv6 TCP connect to [$ipv6]:$direct_port (expect: blocked/timeout)"
[ "$tor_check" -eq 0 ] || plan "SOCKS5 via 127.0.0.1:9050 to check.torproject.org/api/ip (expect IsTor=true; reveals only exit IP to Tor Project)"

if [ "$dry" -eq 1 ]; then echo "dry-run: no network traffic sent"; exit 0; fi

user="$(id -un)"
case "$user" in
  clearnet|debian-tor) echo "refusing: '$user' bypasses Tor by design; run as amnesia" >&2; exit 2 ;;
  root) echo "refusing: root has filter exceptions; run as amnesia" >&2; exit 2 ;;
esac

fail=0
probe_tcp() { # host port label ; success of connect = LEAK
  if python3 - "$1" "$2" "$timeout_s" <<'PY'
import socket, sys
host, port, t = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
fam = socket.AF_INET6 if ":" in host else socket.AF_INET
s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(t)
try:
    s.connect((host, port)); s.close()
except OSError:
    sys.exit(1)  # blocked / unreachable / timeout = desired
sys.exit(0)      # connected directly = leak
PY
  then echo "LEAK  $3 connected directly"; fail=1
  else echo "PASS  $3 blocked"; fi
}

[ -z "$direct_ip" ] || probe_tcp "$direct_ip" "$direct_port" "clearnet TCP $direct_ip:$direct_port"
[ -z "$ipv6" ]      || probe_tcp "$ipv6" "$direct_port" "IPv6 TCP [$ipv6]:$direct_port"

if [ -n "$dns_server" ]; then
  if python3 - "$dns_server" "$dns_name" "$timeout_s" <<'PY'
import socket, struct, sys
server, name, t = sys.argv[1], sys.argv[2], float(sys.argv[3])
qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
pkt = struct.pack(">HHHHHH", 0x4d52, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(t)
s.sendto(pkt, (server, 53))
try:
    s.recvfrom(512)
except OSError:
    sys.exit(1)  # no reply = desired
sys.exit(0)      # any reply (even NXDOMAIN) proves a direct DNS path = leak
PY
  then echo "LEAK  direct DNS to $dns_server answered"; fail=1
  else echo "PASS  direct DNS to $dns_server blocked (no reply)"; fi
fi

if [ "$tor_check" -eq 1 ]; then
  if ! command -v curl >/dev/null 2>&1; then
    echo "SKIP  curl absent; Tor check not run"; [ "$fail" -eq 0 ] && fail=2
  else
    # --socks5-hostname: DNS resolved by Tor, never locally.
    resp="$(curl -fsS --max-time 30 --socks5-hostname 127.0.0.1:9050 \
            https://check.torproject.org/api/ip || true)"
    case "$resp" in
      *'"IsTor":true'*|*'"IsTor": true'*) echo "PASS  Tor check IsTor=true" ;;
      "") echo "FAIL  Tor check unreachable via SOCKS (Tor not bootstrapped?)"; [ "$fail" -eq 0 ] && fail=2 ;;
      *) echo "FAIL  Tor check did not confirm Tor: $resp"; fail=1 ;;
    esac
  fi
fi

[ "$fail" -eq 0 ] && echo "RESULT: no leak observed on probed paths"
exit "$fail"
