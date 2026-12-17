#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Structural validation for the rendered Marock nftables ruleset.

This is NOT a substitute for `nft -c -f` (the loader runs that too when
netlink is available). It exists so the security invariants can be
checked in environments without netlink permission (CI, this VM):

  * no `flush ruleset` / foreign-table manipulation (additive only)
  * template placeholder fully substituted, TOR_UID numeric and != 0
  * input/output/forward base chains exist, all with policy drop
  * every `accept` rule matches an explicit allowlist shape
    (loopback, established/related, DHCP port pairs, ICMPv6 ND types,
     Tor UID) -- any other accept fails validation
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

# An accept rule (single logical line) must contain one of these markers.
ACCEPT_ALLOWLIST = [
    r'iifname "lo"',
    r'oifname "lo"',
    r"ct state \{ established, related \} ct mark 0x4d52",
    r"meta l4proto icmp ct state related",
    r"udp sport 67 udp dport 68",
    r"udp sport 547 udp dport 546",
    r"udp sport 68 udp dport 67",
    r"udp sport 546 udp dport 547",
    r"icmpv6 type \{",
    r"meta skuid \$TOR_UID",
]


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


def main(path):
    text = open(path, encoding="utf-8").read()
    failures = []

    def check(name, ok, detail=""):
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))
        if not ok:
            failures.append(name)

    check("no flush ruleset", "flush ruleset" not in text)
    check("no placeholder left", "__TOR_UID__" not in text)
    m = re.search(r"define TOR_UID = (\d+)", text)
    check("TOR_UID numeric, non-root", bool(m) and int(m.group(1)) != 0,
          m.group(0) if m else "not found")
    check("balanced braces", text.count("{") == text.count("}"),
          f"{text.count('{')} open / {text.count('}')} close")
    check("only table inet marock",
          re.findall(r"^table\s+(\S+)\s+(\S+)", text, re.M) == [("inet", "marock")])

    for hook in ("input", "output", "forward"):
        pat = rf"type filter hook {hook} priority \d+; policy drop;"
        check(f"{hook} chain default-drop", bool(re.search(pat, text)))

    defined = set(re.findall(r"counter (ac_\w+)\s+\{ \}", text))
    referenced = set(re.findall(r"counter name (ac_\w+)", text))
    check("all referenced counters defined", referenced <= defined,
          f"undefined: {sorted(referenced - defined)}")
    check("anti-chupon counters present", REQUIRED_COUNTERS <= defined,
          f"missing: {sorted(REQUIRED_COUNTERS - defined)}")

    bad_accepts = []
    for line in logical_lines(text):
        if re.search(r"\baccept\b", line) and not any(
                re.search(p, line) for p in ACCEPT_ALLOWLIST):
            bad_accepts.append(line)
    check("every accept is allowlisted", not bad_accepts,
          "; ".join(bad_accepts))

    # DNS / IPv6 / LAN drops must precede the Tor accept in output chain,
    # otherwise Tor (or anyone) could bypass those categories.
    out = text.split("chain output", 1)[1].split("chain forward", 1)[0]
    order = [out.find(s) for s in (
        "ac_dns_blocked drop", "ac_lan_blocked drop",
        "ac_ipv6_blocked drop", "ac_tor_egress")]
    check("dns/lan/ipv6 drops precede tor accept",
          all(i >= 0 for i in order) and order == sorted(order), str(order))

    print(f"\n{'ALL CHECKS PASSED' if not failures else 'FAILURES: ' + ', '.join(failures)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
