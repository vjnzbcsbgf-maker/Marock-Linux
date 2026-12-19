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
#   leak-probes.sh --online  --direct-ip <public-IPv4-you-control>
#                  [--dns-server <public-IP>] [--ipv6 <public-IPv6>]
#                  [--tor-check] [--timeout 5]
# Exit: 0 = all probes blocked / Tor OK, 1 = LEAK or Tor check failed,
#       2 = usage error / inconclusive.
#
# Result classification is deliberately strict -- a probe that could not
# run, or whose failure mode is ambiguous, is INCONCLUSIVE (2), never a
# PASS. In particular a TCP RST ("connection refused") is ambiguous: it
# can come from a local REJECT rule (safe) or from the target itself
# (proof the SYN left the machine = leak), and the socket API cannot
# tell them apart. Only a timeout (DROP) or a local permission error
# (EPERM/EACCES from the packet filter) counts as "blocked". Likewise
# invalid arguments (port/timeout/address family/DNS name) are usage
# errors even under --dry-run, so a green dry-run means the real run
# would actually probe what the plan says.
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
if [ "$online" -eq 1 ] && [ "$dry" -eq 1 ]; then
  echo "refusing: --online and --dry-run together are ambiguous" >&2; exit 2
fi

# Validate everything before any traffic (and before --dry-run prints a
# plan): targets are public IP literals of the family the flag promises
# (LAN is intentionally open upstream except DNS, so probing a private
# address would report a false leak; an IPv4 passed to --ipv6 would
# report a false "IPv6 blocked"), port/timeout/DNS name are in range.
# Dry-run may use TEST-NET/documentation addresses, never private ones
# silently presented as public probes.
validate_args() {
  python3 - "$dry" "$direct_ip" "$dns_server" "$ipv6" \
      "$direct_port" "$timeout_s" "$dns_name" <<'PY'
import ipaddress, re, sys
dry, direct, dns, v6, port, timeout, name = sys.argv[1:8]

def target(value, family, flag):
    if not value:
        return
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        sys.exit(f"{flag}: not an IP literal: {value} "
                 "(hostnames would need DNS — refused)")
    if family and ip.version != family:
        sys.exit(f"{flag}: {value} is IPv{ip.version}, expected IPv{family}")
    # An IPv4-mapped IPv6 literal (::ffff:8.8.8.8) is_global and version 6,
    # but connecting to it emits IPv4 traffic: as an --ipv6 target it would
    # report "IPv6 blocked" for a path that never tested IPv6. A zone id
    # (addr%eth0) likewise cannot be probed with a plain connect tuple.
    if getattr(ip, "ipv4_mapped", None) is not None:
        sys.exit(f"{flag}: {value} is IPv4-mapped IPv6 (IPv4 egress, "
                 "not an IPv6 probe); pass the IPv4 form to --direct-ip")
    if getattr(ip, "scope_id", None):
        sys.exit(f"{flag}: {value} carries a zone id; refused")
    if ip.is_global:
        return
    # Dry-run may plan against documentation ranges (RFC 5737 / 3849);
    # anything else non-global is refused in both modes, so a plan can
    # never silently describe a LAN/loopback probe as a public-egress one.
    doc = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
           "2001:db8::/32")
    if dry == "1" and any(ip in ipaddress.ip_network(net) for net in doc):
        return
    sys.exit(f"{flag}: {ip} is not a public address; "
             "LAN/private paths are open by upstream design")

target(direct, 4, "--direct-ip")
target(dns, 0, "--dns-server")
target(v6, 6, "--ipv6")
try:
    port_i = int(port)
except ValueError:
    sys.exit(f"--direct-port: not a number: {port}")
if not 1 <= port_i <= 65535:
    sys.exit(f"--direct-port: out of range 1-65535: {port}")
try:
    timeout_f = float(timeout)
except ValueError:
    sys.exit(f"--timeout: not a number: {timeout}")
if not 0.5 <= timeout_f <= 60:
    sys.exit("--timeout: must be 0.5-60 seconds "
             "(shorter reads slow clearnet as 'blocked')")
if len(name) > 253 or not re.fullmatch(
        r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
        r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*", name):
    sys.exit(f"--dns-name: not a valid DNS name: {name}")
PY
}
validate_args || exit 2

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

# fail: 0 = no leak, 1 = leak, 2 = inconclusive (never upgrades a leak).
fail=0
record() { # $1=probe-exit(0 leak|1 blocked|2 inconclusive) $2=label
  case "$1" in
    0) echo "LEAK  $2"; fail=1 ;;
    1) echo "PASS  $2 blocked" ;;
    *) echo "INCONCLUSIVE  $2 (probe error or ambiguous failure; NOT a pass)"
       if [ "$fail" -eq 0 ]; then fail=2; fi ;;
  esac
  return 0  # aggregation lives in $fail; never trip set -e mid-run
}

probe_tcp() { # host port label
  local rc=0
  python3 - "$1" "$2" "$timeout_s" <<'PY' || rc=$?
import errno, socket, sys
host, port, t = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
fam = socket.AF_INET6 if ":" in host else socket.AF_INET
s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(t)
try:
    s.connect((host, port))
except (TimeoutError, socket.timeout):
    sys.exit(1)  # DROP: no reply at all = blocked
except OSError as e:
    if e.errno in (errno.EPERM, errno.EACCES):
        sys.exit(1)  # local filter explicitly denied the connect
    # ECONNREFUSED may be a remote RST (leak) or local REJECT;
    # EHOSTUNREACH/ENETUNREACH may be local routing or a gateway ICMP.
    # Neither proves the filter dropped the SYN: inconclusive.
    sys.exit(2)
s.close()
sys.exit(0)  # connected directly = leak
PY
  record "$rc" "$3"
}

[ -z "$direct_ip" ] || probe_tcp "$direct_ip" "$direct_port" "clearnet TCP $direct_ip:$direct_port"
[ -z "$ipv6" ]      || probe_tcp "$ipv6" "$direct_port" "IPv6 TCP [$ipv6]:$direct_port"

if [ -n "$dns_server" ]; then
  rc=0
  python3 - "$dns_server" "$dns_name" "$timeout_s" <<'PY' || rc=$?
import errno, secrets, socket, struct, sys, time
server, name, t = sys.argv[1], sys.argv[2], float(sys.argv[3])
qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
qid = secrets.randbits(16)
pkt = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname \
    + struct.pack(">HH", 1, 1)
fam = socket.AF_INET6 if ":" in server else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM)
try:
    s.sendto(pkt, (server, 53))
except OSError as e:
    # Local filter denial = blocked; anything else proves nothing.
    sys.exit(1 if e.errno in (errno.EPERM, errno.EACCES) else 2)
deadline = time.monotonic() + t
while True:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        sys.exit(1)  # no matching reply before the deadline = blocked
    s.settimeout(remaining)
    try:
        data, addr = s.recvfrom(512)
    except (TimeoutError, socket.timeout):
        sys.exit(1)
    except OSError:
        sys.exit(2)  # e.g. ICMP error queued: ambiguous, not a pass
    # Only a DNS *response* (QR bit set) from the probed server's port 53
    # echoing our query ID counts; stray/spoofed packets, or a reflected
    # copy of our own query, are ignored, not a "leak".
    if addr[0] == server and addr[1] == 53 and len(data) >= 3 \
            and data[2] & 0x80 \
            and struct.unpack(">H", data[:2])[0] == qid:
        sys.exit(0)
PY
  record "$rc" "direct DNS to $dns_server"
fi

if [ "$tor_check" -eq 1 ]; then
  if ! command -v curl >/dev/null 2>&1; then
    echo "SKIP  curl absent; Tor check not run"
    if [ "$fail" -eq 0 ]; then fail=2; fi
  else
    # --socks5-hostname: DNS resolved by Tor, never locally. The proxy
    # environment is stripped first: curl honours no_proxy/NO_PROXY even
    # with an explicit --socks5-hostname, so a hostile or stale
    # no_proxy=* would make this "Tor check" connect directly and leak
    # the real IP to the check endpoint -- the exact leak under test.
    resp="$(env -u no_proxy -u NO_PROXY -u http_proxy -u https_proxy \
            -u ftp_proxy -u all_proxy -u socks_proxy \
            -u HTTP_PROXY -u HTTPS_PROXY -u FTP_PROXY -u ALL_PROXY \
            -u SOCKS_PROXY \
            curl -fsS --max-time 30 --noproxy '' \
            --socks5-hostname 127.0.0.1:9050 \
            https://check.torproject.org/api/ip || true)"
    if [ -z "$resp" ]; then
      echo "INCONCLUSIVE  Tor check unreachable via SOCKS (Tor not bootstrapped?)"
      if [ "$fail" -eq 0 ]; then fail=2; fi
    elif printf '%s' "$resp" | python3 -c '
import json, sys
try:
    sys.exit(0 if json.load(sys.stdin).get("IsTor") is True else 1)
except Exception:
    sys.exit(1)'; then
      echo "PASS  Tor check IsTor=true"
    else
      echo "FAIL  Tor check did not confirm Tor (response redacted)"
      fail=1
    fi
  fi
fi

if [ "$fail" -eq 0 ]; then echo "RESULT: no leak observed on probed paths"; fi
exit "$fail"
