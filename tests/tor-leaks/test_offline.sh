#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Offline regression tests for the tor-leaks scripts. Sends NO network
# traffic: leak-probes.sh is exercised only in --dry-run / argument
# validation (which runs before any probe), and check-tor-enforcement.sh
# is local-only by design. Safe to run on any host/CI; the enforcement
# script is expected to FAIL overall off-Tails, so only its proxy-env
# lines are asserted here.
set -euo pipefail

cd "$(dirname "$0")"
PASS=0; FAIL=0
expect_exit() { # $1=label $2=expected-exit $3..=command
    local label="$1" want="$2"; shift 2
    set +e; "$@" >/dev/null 2>&1; local rc=$?; set -e
    if [ "$rc" = "$want" ]; then
        echo "PASS: $label (exit $rc)"; PASS=$((PASS+1))
    else
        echo "FAIL: $label (exit $rc, wanted $want)"; FAIL=$((FAIL+1))
    fi
}
expect_line() { # $1=label $2=extended-regex $3..=command (env assignments ok)
    local label="$1" pattern="$2"; shift 2
    set +e; out="$("$@" 2>/dev/null)"; set -e
    if printf '%s\n' "$out" | grep -Eq "$pattern"; then
        echo "PASS: $label"; PASS=$((PASS+1))
    else
        echo "FAIL: $label (no line matching /$pattern/)"; FAIL=$((FAIL+1))
    fi
}

# --- leak-probes.sh argument validation (all before any traffic) ----------
expect_exit "valid dry-run plan accepted" 0 \
    ./leak-probes.sh --dry-run --direct-ip 203.0.113.10 \
        --dns-server 203.0.113.53 --ipv6 2001:db8::1 --tor-check
expect_exit "port out of range refused" 2 \
    ./leak-probes.sh --dry-run --direct-ip 203.0.113.10 --direct-port 99999
expect_exit "non-numeric port refused" 2 \
    ./leak-probes.sh --dry-run --direct-ip 203.0.113.10 --direct-port https
expect_exit "negative timeout refused" 2 \
    ./leak-probes.sh --dry-run --direct-ip 203.0.113.10 --timeout -1
expect_exit "too-short timeout refused (slow clearnet != blocked)" 2 \
    ./leak-probes.sh --dry-run --direct-ip 203.0.113.10 --timeout 0.1
expect_exit "IPv4 passed to --ipv6 refused" 2 \
    ./leak-probes.sh --dry-run --ipv6 203.0.113.10
expect_exit "IPv6 passed to --direct-ip refused" 2 \
    ./leak-probes.sh --dry-run --direct-ip 2001:db8::1
expect_exit "hostname DNS server refused" 2 \
    ./leak-probes.sh --dry-run --dns-server dns.example
expect_exit "private target refused even in dry-run" 2 \
    ./leak-probes.sh --dry-run --direct-ip 192.168.1.1
expect_exit "loopback target refused" 2 \
    ./leak-probes.sh --dry-run --direct-ip 127.0.0.1
expect_exit "malformed DNS name refused" 2 \
    ./leak-probes.sh --dry-run --dns-server 203.0.113.53 \
        --dns-name 'bad..name'
expect_exit "--online with --dry-run refused as ambiguous" 2 \
    ./leak-probes.sh --online --dry-run --direct-ip 203.0.113.10
expect_exit "no mode flag refused" 2 \
    ./leak-probes.sh --direct-ip 203.0.113.10
# IPv4-mapped IPv6 is IPv4 egress: as --ipv6 it would fake an IPv6 result.
expect_exit "IPv4-mapped IPv6 target refused" 2 \
    ./leak-probes.sh --dry-run --ipv6 ::ffff:203.0.113.10
expect_exit "zone-id IPv6 target refused" 2 \
    ./leak-probes.sh --dry-run --ipv6 '2001:db8::1%eth0'

# --- check-tor-enforcement.sh proxy parsing --------------------------------
# Regression: the old substring test passed the userinfo trick
# http://127.0.0.1@evil.example as a "loopback proxy".
expect_line "userinfo-trick proxy flagged non-loopback" \
    '^FAIL  http_proxy -> non-loopback' \
    env -i PATH="$PATH" http_proxy='http://127.0.0.1@evil.example:8080' \
        ./check-tor-enforcement.sh
expect_line "query-string trick proxy flagged non-loopback" \
    '^FAIL  http_proxy -> non-loopback' \
    env -i PATH="$PATH" http_proxy='http://evil.example/?127.0.0.1' \
        ./check-tor-enforcement.sh
expect_line "real loopback proxy accepted" \
    '^PASS  http_proxy -> loopback' \
    env -i PATH="$PATH" http_proxy='socks5h://127.0.0.1:9050' \
        ./check-tor-enforcement.sh
expect_line "no_proxy=* flagged as proxy bypass" \
    '^FAIL  no_proxy entry' \
    env -i PATH="$PATH" no_proxy='*' ./check-tor-enforcement.sh
expect_line "socks_proxy clearnet flagged" \
    '^FAIL  socks_proxy -> non-loopback' \
    env -i PATH="$PATH" socks_proxy='socks5://198.51.100.7:1080' \
        ./check-tor-enforcement.sh
# Legitimate loopback no_proxy forms must not false-FAIL (urlparse reads
# bare ::1 as port-only; localhost. is still localhost; 127.0.0.0/8 is
# wholly loopback) -- while a wildcard CIDR bypass still fails. The
# assertion is the ABSENCE of a FAIL line, so grep for the scan-done line
# under a negated FAIL check via a wrapper.
expect_no_line() { # $1=label $2=regex $3..=command
    local label="$1" pattern="$2"; shift 2
    set +e; out="$("$@" 2>/dev/null)"; set -e
    if printf '%s\n' "$out" | grep -Eq "$pattern"; then
        echo "FAIL: $label (unexpected line matching /$pattern/)"; FAIL=$((FAIL+1))
    else
        echo "PASS: $label"; PASS=$((PASS+1))
    fi
}
expect_no_line "no_proxy loopback list accepted" \
    '^FAIL  no_proxy entry' \
    env -i PATH="$PATH" no_proxy='localhost,127.0.0.1,::1,127.0.0.0/8' \
        ./check-tor-enforcement.sh
expect_line "no_proxy wildcard CIDR flagged" \
    '^FAIL  no_proxy entry' \
    env -i PATH="$PATH" no_proxy='0.0.0.0/0' ./check-tor-enforcement.sh
expect_line "localhost. proxy accepted as loopback" \
    '^PASS  http_proxy -> loopback' \
    env -i PATH="$PATH" http_proxy='http://localhost.:9050' \
        ./check-tor-enforcement.sh

# --- leak-probes.sh Tor check must not inherit a proxy bypass -------------
# curl honours no_proxy even with explicit --socks5-hostname, so the probe
# strips the proxy env. Stub curl+id on PATH: zero traffic, and the stub
# records the environment/args it was invoked with.
STUB="$(mktemp -d)"; trap 'rm -rf "$STUB"' EXIT
cat > "$STUB/id" <<'EOF'
#!/bin/sh
[ "$1" = "-un" ] && echo amnesia || echo 1000
EOF
cat > "$STUB/curl" <<EOF
#!/bin/sh
printf 'no_proxy=%s http_proxy=%s args=%s\n' "\${no_proxy-UNSET}" \
    "\${http_proxy-UNSET}" "\$*" > "$STUB/curl.invocation"
echo '{"IsTor":true}'
EOF
chmod +x "$STUB/id" "$STUB/curl"
expect_exit "tor-check passes via stubbed curl" 0 \
    env PATH="$STUB:$PATH" no_proxy='*' http_proxy='http://evil.example:8080' \
        ./leak-probes.sh --online --tor-check
expect_line "tor-check curl saw no proxy bypass env" \
    '^no_proxy=UNSET http_proxy=UNSET .*--socks5-hostname 127\.0\.0\.1:9050' \
    cat "$STUB/curl.invocation"

echo "----"
echo "tor-leaks offline tests: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
