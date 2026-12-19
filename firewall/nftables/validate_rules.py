#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Structural validation for the rendered Marock nftables ruleset.

This is NOT a substitute for `nft -c -f` (the loader runs that too when
netlink is available). It exists so the security invariants can be
checked in environments without netlink permission (CI, this VM):

  * additive only: no flush/delete/add/insert/replace/create/rename
    statement anywhere (any whitespace spelling), exactly one table
    (inet marock) and exactly the input/output/forward base chains at
    priority 10 with policy drop -- no helper chains, no jump/goto
  * template placeholder fully substituted, TOR_UID canonical decimal,
    non-root and within uid_t range, defined exactly once
  * every `accept` rule matches an explicit allowlist shape *in the
    chain where that shape is legitimate* (loopback direction, DHCP
    direction + root-only client, Tor UID only on output, no accept
    at all on forward); negated matches (`!=`) in an accept fail, and
    port/mark patterns are word-boundary pinned so e.g. `dport 680`
    or `ct mark 0x4d520` cannot ride a `68` / `0x4d52` marker
  * DHCP accepts family/length pinned, DHCPv6 pinned to link-local,
    client egress rate-limited; ND/MLD accepts hop-limit + length
    pinned with only NS/NA/MLD types (no RA/RS: no SLAAC in Secure)
  * PRIVATE_V4 is exactly the required private/reserved set (a gutted
    set would let the Tor UID reach the LAN), DNS/LAN/IPv6/invalid/
    spoof drops present, category drops precede the Tor accept
  * every referenced named counter is defined, and the Anti-Chupon
    blocked-category counters are all present
  * balanced braces

Exit 0 = pass, 1 = invariant violated. Prints one line per check.
"""
import re
import sys

REQUIRED_COUNTERS = {
    "ac_dns_blocked", "ac_lan_blocked", "ac_ipv6_blocked",
    "ac_clearnet_blocked", "ac_input_blocked", "ac_forward_blocked",
    "ac_tor_egress",
}

REQUIRED_PRIVATE_V4 = {
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "255.255.255.255/32",
}

# An accept rule (single logical line) must contain one of these markers.
# Every numeric marker is \b-pinned: without it `udp dport 680` matched
# the `udp dport 68` DHCP marker and validated as a DHCP accept.
ACCEPT_ALLOWLIST = [
    r'iifname "lo"',
    r'oifname "lo"',
    r"ct state \{ established, related \} ct mark 0x4d52\b",
    r"meta l4proto icmp ct state related\b",
    r"udp sport 67\b udp dport 68\b",
    r"udp sport 547\b udp dport 546\b",
    r"udp sport 68\b udp dport 67\b",
    r"udp sport 546\b udp dport 547\b",
    r"icmpv6 type\b",
    r"meta skuid \$TOR_UID\b",
    r'iifname "veth\*" ip saddr 10\.200\.1\.0/24 ip daddr 10\.200\.1\.1 tcp dport 9050\b',
    r'oifname "veth\*" ip saddr 10\.200\.1\.1 ip daddr 10\.200\.1\.0/24 tcp sport 9050\b ct state established\b',
]

# Which accept shapes are legitimate in which chain. A marker alone is
# not enough: `meta skuid $TOR_UID accept` on input, `oifname "lo"` on
# input, or a DHCP *client* accept on input are all widenings the old
# chain-blind allowlist waved through.
CHAIN_ACCEPTS = {
    "input": [
        r'iifname "lo"',
        r"ct state \{ established, related \} ct mark 0x4d52\b",
        r"meta l4proto icmp ct state related\b",
        r"udp sport 67\b udp dport 68\b",
        r"udp sport 547\b udp dport 546\b",
        r"icmpv6 type\b",
        r'iifname "veth\*" ip saddr 10\.200\.1\.0/24 ip daddr 10\.200\.1\.1 tcp dport 9050\b',
    ],
    "output": [
        r'oifname "lo"',
        r"ct state \{ established, related \} ct mark 0x4d52\b",
        r"udp sport 68\b udp dport 67\b",
        r"udp sport 546\b udp dport 547\b",
        r"icmpv6 type\b",
        r"meta skuid \$TOR_UID\b",
        r'oifname "veth\*" ip saddr 10\.200\.1\.1 ip daddr 10\.200\.1\.0/24 tcp sport 9050\b ct state established\b',
    ],
    "forward": [],
}


def strip_comments(text):
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def logical_lines(text):
    """Rule lines only: join multi-line { ... } sets, skip block headers."""
    out, buf, depth = [], "", 0
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if re.match(r"(table|chain|counter|define)\b", line) or line == "}":
            continue
        buf = f"{buf} {line}".strip()
        depth += line.count("{") - line.count("}")
        if depth <= 0:
            out.append(buf)
            buf, depth = "", 0
    if buf:
        out.append(buf)
    return out


def chain_bodies(text):
    """Map chain name -> body text (brace-counted, comments stripped)."""
    bodies = {}
    for m in re.finditer(r"\bchain\s+(\w+)\s*\{", text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        bodies[m.group(1)] = text[m.end():i - 1]
    return bodies


def main(path):
    text = strip_comments(open(path, encoding="utf-8").read())
    failures = []

    def check(name, ok, detail=""):
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))
        if not ok:
            failures.append(name)

    # Additive only. The old check was the literal substring
    # "flush ruleset": `flush  table inet filter` (two spaces) or
    # `delete table inet filter` sailed through and would have wiped
    # upstream Tails policy at load. Reject every mutating statement
    # verb at statement position, whatever the whitespace.
    mutating = re.findall(
        r"(?:^|[;{}])\s*(flush|delete|add|insert|replace|create|rename)\b",
        text, re.M)
    check("additive only (no flush/delete/add/... statements)",
          not mutating, f"found: {mutating}")
    check("no jump/goto to helper chains",
          not re.search(r"\b(jump|goto)\b", text))
    check("no placeholder left", "__TOR_UID__" not in text)
    defines = re.findall(r"^define\s+TOR_UID\s*=\s*(\S+)", text, re.M)
    uid_ok = (len(defines) == 1 and defines[0].isdigit()
              and str(int(defines[0])) == defines[0]  # canonical, no 0109
              and 1 <= int(defines[0]) <= 4294967294)
    check("TOR_UID defined once, canonical, non-root, in uid_t range",
          uid_ok, f"defines: {defines}")
    check("balanced braces", text.count("{") == text.count("}"),
          f"{text.count('{')} open / {text.count('}')} close")
    tables = re.findall(r"\btable\s+(\S+)\s+(\S+)\s*\{", text)
    check("only table inet marock", tables == [("inet", "marock")],
          f"found: {tables}")

    bodies = chain_bodies(text)
    check("exactly input/output/forward chains",
          sorted(bodies) == ["forward", "input", "output"],
          f"found: {sorted(bodies)}")
    for hook in ("input", "output", "forward"):
        # Priority is pinned, not just numeric: priority 0 would race
        # upstream filter chains instead of running after them.
        pat = rf"type filter hook {hook} priority 10; policy drop;"
        check(f"{hook} chain priority 10, default-drop",
              bool(re.search(pat, bodies.get(hook, ""))))

    defined = set(re.findall(r"counter (ac_\w+)\s+\{ \}", text))
    referenced = set(re.findall(r"counter name (ac_\w+)", text))
    check("all referenced counters defined", referenced <= defined,
          f"undefined: {sorted(referenced - defined)}")
    check("anti-chupon counters present", REQUIRED_COUNTERS <= defined,
          f"missing: {sorted(REQUIRED_COUNTERS - defined)}")

    # PRIVATE_V4 must be the full required set: the LAN drop line can
    # stay present while the set is gutted to nothing.
    m = re.search(r"define PRIVATE_V4 = \{([^}]*)\}", text, re.S)
    private = set(re.findall(r"[\d.]+/\d+", m.group(1))) if m else set()
    check("PRIVATE_V4 is exactly the required private/reserved set",
          private == REQUIRED_PRIVATE_V4,
          f"missing: {sorted(REQUIRED_PRIVATE_V4 - private)} "
          f"extra: {sorted(private - REQUIRED_PRIVATE_V4)}")

    lines = logical_lines(text)
    bad_accepts = []
    for line in lines:
        if re.search(r"\baccept\b", line) and not any(
                re.search(p, line) for p in ACCEPT_ALLOWLIST):
            bad_accepts.append(line)
    check("every accept is allowlisted", not bad_accepts,
          "; ".join(bad_accepts))
    # Negation inverts a marker: `icmpv6 type != nd-neighbor-solicit
    # ... accept` contains the icmpv6 marker but accepts every other
    # type. No legitimate accept in this ruleset negates anything.
    negated = [l for l in lines
               if re.search(r"\baccept\b", l) and "!=" in l]
    check("no negated match in any accept", not negated, "; ".join(negated))
    check("no accept matches any-address",
          not any(re.search(r"\baccept\b", l)
                  and ("0.0.0.0/0" in l or "::/0" in l) for l in lines))

    # Chain placement of every accept shape.
    misplaced = []
    for chain, body in bodies.items():
        allowed = CHAIN_ACCEPTS.get(chain, [])
        for line in logical_lines(body):
            if re.search(r"\baccept\b", line) and not any(
                    re.search(p, line) for p in allowed):
                misplaced.append(f"{chain}: {line}")
    check("every accept is legitimate in its chain", not misplaced,
          "; ".join(misplaced))
    tor_accepts = [l for l in lines if "meta skuid $TOR_UID" in l
                   and re.search(r"\baccept\b", l)]
    check("exactly one Tor-UID accept", len(tor_accepts) == 1,
          f"{len(tor_accepts)} found")

    # Pin the shapes a marker alone would let widen (G-08): DHCP
    # accepts family/length pinned, DHCPv6 link-local pinned, client
    # egress root-only and rate-limited, ND/MLD hop-limit + length
    # pinned with only NS/NA/MLD types (RA/RS excluded on purpose).
    dhcp = [l for l in lines if re.search(
        r"udp sport (67|68|546|547)\b.*\baccept\b", l)]
    check("dhcp accepts present", len(dhcp) == 4, f"{len(dhcp)} found")
    check("dhcp accepts family+length pinned",
          all(re.search(r"meta nfproto ipv[46]\b", l)
              and re.search(r"meta length <= (1024|1280|1500)\b", l)
              for l in dhcp),
          "; ".join(dhcp))
    dhcp6 = [l for l in dhcp if "547" in l or "546" in l]
    check("dhcpv6 accepts link-local pinned",
          len(dhcp6) == 2 and all("fe80::/10" in l for l in dhcp6),
          "; ".join(dhcp6))
    client = [l for l in dhcp if re.search(r"udp sport (68|546)\b", l)]
    check("dhcp client accepts root-only and rate-limited",
          len(client) == 2 and all(
              "meta skuid 0" in l and "limit rate" in l for l in client),
          "; ".join(client))
    nd_types = set()
    for l in lines:
        m = re.search(r"icmpv6 type \{([^}]*)\}", l)
        if m:
            nd_types.update(t.strip() for t in m.group(1).split(",")
                            if t.strip())
        m = re.search(r"icmpv6 type ([\w-]+)", l)
        if m:
            nd_types.add(m.group(1))
    allowed_nd = {"nd-neighbor-solicit", "nd-neighbor-advert",
                  "mld-listener-query", "mld-listener-report",
                  "mld2-listener-report"}
    check("icmpv6 accept types are NS/NA/MLD only (no RA/RS)",
          bool(nd_types) and nd_types <= allowed_nd,
          f"extra: {sorted(nd_types - allowed_nd)}")
    nd_accepts = [l for l in lines if "icmpv6 type" in l
                  and re.search(r"\baccept\b", l)]
    check("nd/mld accepts hop-limit and length pinned",
          bool(nd_accepts) and all(
              re.search(r"ip6 hoplimit (1|255)\b", l)
              and "meta length <= 512" in l for l in nd_accepts),
          "; ".join(nd_accepts))

    # Required drops must actually exist (not just their counters).
    out = bodies.get("output", "")
    inp = bodies.get("input", "")
    for name, needle, body in (
            ("dns udp drop covers 53/853/5353/5355",
             "udp dport { 53, 853, 5353, 5355 } counter name ac_dns_blocked drop", out),
            ("dns tcp drop covers 53/853/5353/5355",
             "tcp dport { 53, 853, 5353, 5355 } counter name ac_dns_blocked drop", out),
            ("lan drop present", "ip daddr $PRIVATE_V4 counter name ac_lan_blocked drop", out),
            ("ipv6 drop present", "meta nfproto ipv6 counter name ac_ipv6_blocked drop", out),
            ("output invalid drop", "ct state invalid counter name ac_invalid drop", out),
            ("input invalid drop", "ct state invalid counter name ac_invalid drop", inp),
            ("input anti-spoof v4", 'iifname != "lo" ip saddr 127.0.0.0/8', inp),
            ("input anti-spoof v6", 'iifname != "lo" ip6 saddr ::1/128', inp)):
        check(name, needle in body)

    # DNS / IPv6 / LAN drops must precede the Tor accept in output
    # chain, otherwise Tor (or anyone) could bypass those categories.
    order = [out.find(s) for s in (
        "ac_dns_blocked drop", "ac_lan_blocked drop",
        "ac_ipv6_blocked drop", "ac_tor_egress")]
    check("dns/lan/ipv6 drops precede tor accept",
          all(i >= 0 for i in order) and order == sorted(order), str(order))

    print(f"\n{'ALL CHECKS PASSED' if not failures else 'FAILURES: ' + ', '.join(failures)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
