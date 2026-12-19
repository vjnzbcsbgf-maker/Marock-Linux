#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Static egress-leak audit tests (Marock mejora 36/80).

No netlink in the build VM, so these assert the structural invariants
that keep clearnet/DNS/IPv6/LAN traffic from leaving except through
Tor: category order, Tor-marked established flows only (a blanket
established accept would let a normal-mode clearnet flow survive
switching to secure), DHCP restricted to root, anti-spoof input,
complete private-range sets, NM identity leaks, sysctl LAN spoofing
guards and torrc client-only/no-pinning defaults. `nft -c` still runs
at apply time on the target and in CI containers with netlink.
"""
import ipaddress
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ROOTFS = os.path.join(ROOT, "apps", "rootfs")
NFT = os.path.join(ROOTFS, "etc", "nftables")
TEMPLATE = os.path.join(ROOT, "firewall", "nftables", "marock.nft")
VALIDATOR = os.path.join(ROOT, "firewall", "nftables", "validate_rules.py")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def chain(text, name):
    """Body of `chain <name> { ... }` (brace-counted)."""
    start = text.index(f"chain {name}")
    depth = 0
    for i in range(text.index("{", start), len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return text[start:i]
    raise AssertionError(f"unbalanced chain {name}")


def set_networks(text, set_name):
    block = text[text.index(f"set {set_name}"):]
    block = block[:block.index("}")]
    cidrs = re.findall(r"([0-9a-fA-F:.]+/\d+)", block)
    return [ipaddress.ip_network(c) for c in cidrs]


def in_any(ip, networks):
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in networks)


class TestLiveFirewallEgress(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fw = read(os.path.join(NFT, "marock-firewall.nft"))
        cls.out = chain(cls.fw, "output")
        cls.inp = chain(cls.fw, "input")
        cls.fwd = chain(cls.fw, "forward")

    def test_dns_category_covers_mdns_llmnr_doq(self):
        self.assertIn("udp dport { 53, 853, 5353, 5355 }", self.out)
        self.assertIn("tcp dport { 53, 853 }", self.out)
        # DNS category runs before Tor accept: Tor is no DNS side channel.
        self.assertLess(self.out.index("fw_dns"),
                        self.out.index("meta skuid $TOR_UID"))

    def test_categories_before_tor_and_final(self):
        tor = self.out.index("meta skuid $TOR_UID")
        for cat in ("fw_dns", "fw_ipv6", "fw_lan"):
            self.assertLess(self.out.index(cat), tor, cat)
        self.assertLess(tor, self.out.index("fw_final"))

    def test_established_only_tor_marked(self):
        # No blanket established accept anywhere in the live ruleset.
        # Sole extra shape: the address/interface/port-pinned Tor
        # Browser veth SOCKS reply rule (see veth test below).
        for line in self.fw.splitlines():
            if ("established" in line and "accept" in line
                    and not line.strip().startswith("#")):
                self.assertTrue(
                    "ct mark 0x4d52" in line or "l4proto icmp" in line
                    or ('oifname "veth*"' in line
                        and "tcp sport 9050" in line),
                    f"blanket established accept: {line.strip()}")
        # Tor egress marks its conntrack entries for the reply path.
        self.assertIn("meta skuid $TOR_UID counter name fw_out_tor "
                      "ct mark set 0x4d52 accept", self.out)

    def test_input_established_gated_by_mode(self):
        # Non-Tor established inbound is cut when MODE_FINAL=101.
        self.assertIn("ct state established,related counter "
                      "meta mark set $MODE_FINAL", self.inp)
        # DHCP replies are accepted before that gating (unicast
        # renewal replies match conntrack as established).
        self.assertLess(self.inp.index("udp sport 67 udp dport 68"),
                        self.inp.index("meta mark set $MODE_FINAL"))

    def test_dhcp_client_root_only(self):
        self.assertIn("meta skuid 0 udp sport 68 udp dport 67", self.out)
        self.assertNotRegex(self.out, r"(?m)^\s*udp sport 68")

    def test_no_unscoped_loopback_accept(self):
        self.assertNotIn("ip daddr 127.0.0.0/8 counter accept", self.out)
        self.assertNotIn("ip6 daddr ::1 counter accept", self.out)
        self.assertIn('oifname "lo" counter accept', self.out)

    def test_input_antispoof(self):
        for rule in ('iifname != "lo" ip saddr 127.0.0.0/8',
                     'iifname != "lo" ip saddr 0.0.0.0/8',
                     'iifname != "lo" ip6 saddr ::1/128'):
            self.assertIn(rule, self.inp)
            self.assertIn("fw_blocked drop",
                          self.inp[self.inp.index(rule):].splitlines()[0])

    def test_lan_v4_set_coverage(self):
        nets = set_networks(self.fw, "lan_v4")
        for ip in ("10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1",
                   "169.254.1.1", "127.0.0.1", "224.0.0.251",
                   "255.255.255.255", "192.88.99.1", "198.18.0.1",
                   "192.0.2.1", "240.0.0.1", "0.1.2.3"):
            self.assertTrue(in_any(ip, nets), ip)
        for ip in ("8.8.8.8", "1.1.1.1", "9.255.255.255"):
            self.assertFalse(in_any(ip, nets), ip)

    def test_lan_v6_set_coverage(self):
        nets = set_networks(self.fw, "lan_v6")
        for ip in ("fe80::1", "fd00::1", "ff02::fb", "::",
                   "64:ff9b::8.8.8.8", "2002::1", "2001::1"):
            self.assertTrue(in_any(ip, nets), ip)
        self.assertFalse(in_any("2606:4700:4700::1111", nets))

    def test_forward_always_dropped_and_priorities(self):
        self.assertIn("policy drop", self.fwd)
        self.assertIn("counter name fw_blocked drop", self.fwd)
        self.assertNotIn("accept", self.fwd)
        for body in (self.out, self.inp, self.fwd):
            self.assertIn("priority -5; policy drop", body)

    def test_tor_browser_veth_socks_exemption_narrow(self):
        # Input: netns browser -> host SOCKS, exactly one shape.
        inp_rule = ('iifname "veth*" ip saddr 10.200.1.0/24 '
                    'ip daddr 10.200.1.1 tcp dport 9050 '
                    'counter accept')
        self.assertIn(inp_rule, self.inp)
        # Before the mode gating that drops new inbound in
        # secure/lockdown, after the invalid drop.
        self.assertLess(self.inp.index("ct state invalid"),
                        self.inp.index(inp_rule))
        self.assertLess(self.inp.index(inp_rule),
                        self.inp.index("fw_in_final"))
        # Output: established SOCKS replies, pinned the other way,
        # BEFORE the LAN category (10.200.1.0/24 is in lan_v4 and
        # secure/lockdown would drop the replies).
        out_rule = ('oifname "veth*" ip saddr 10.200.1.1 '
                    'ip daddr 10.200.1.0/24 tcp sport 9050 '
                    'ct state established counter accept')
        self.assertIn(out_rule, self.out)
        self.assertLess(self.out.index(out_rule),
                        self.out.index("fw_lan"))
        # No wider veth accept anywhere, and forward stays drop:
        # the netns gets SOCKS to the host, never routing through it.
        for line in self.fw.splitlines():
            if "veth" in line and "accept" in line \
                    and not line.strip().startswith("#"):
                self.assertIn(line.strip(), (inp_rule, out_rule))
        self.assertNotIn("veth", self.fwd)
        self.assertNotIn("accept", self.fwd)

    def test_captive_portal_caveat_documented(self):
        self.assertIn("captive portals", self.fw)
        self.assertIn("switch", self.fw)


class TestAntiChuponSync(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ac = read(os.path.join(NFT, "marock-antichupon.nft"))
        cls.fw = read(os.path.join(NFT, "marock-firewall.nft"))

    def test_dns_ports_and_lan_set_match_firewall(self):
        self.assertIn("udp dport { 53, 853, 5353, 5355 }", self.ac)
        fw_nets = {str(n) for n in set_networks(self.fw, "lan_v4")}
        ac_nets = {str(n) for n in set_networks(self.ac, "ac_lan_v4")}
        self.assertEqual(fw_nets, ac_nets)


class TestTemplateRuleset(unittest.TestCase):
    """firewall/nftables/marock.nft must keep the same invariants."""

    @classmethod
    def setUpClass(cls):
        cls.tpl = read(TEMPLATE)
        cls.out = chain(cls.tpl, "output")
        cls.inp = chain(cls.tpl, "input")

    def test_no_blanket_established_accept(self):
        for line in self.tpl.splitlines():
            if ("established" in line and "accept" in line
                    and not line.strip().startswith("#")):
                self.assertTrue(
                    "ct mark 0x4d52" in line or "l4proto icmp" in line
                    or ('oifname "veth*"' in line
                        and "tcp sport 9050" in line),
                    f"blanket established accept: {line.strip()}")
        self.assertIn("ct mark set 0x4d52 accept", self.out)

    def test_tor_browser_veth_socks_exemption_narrow(self):
        self.assertIn(
            'iifname "veth*" ip saddr 10.200.1.0/24 '
            'ip daddr 10.200.1.1 tcp dport 9050 '
            'counter name ac_veth_tor accept', self.inp)
        out_rule = ('oifname "veth*" ip saddr 10.200.1.1 '
                    'ip daddr 10.200.1.0/24 tcp sport 9050 '
                    'ct state established '
                    'counter name ac_veth_tor accept')
        self.assertIn(out_rule, self.out)
        # Replies accepted before the LAN drop would eat them.
        self.assertLess(self.out.index(out_rule),
                        self.out.index("ac_lan_blocked drop"))
        self.assertNotIn("veth", chain(self.tpl, "forward"))

    def test_category_drops_before_tor(self):
        tor = self.out.index("ac_tor_egress")
        for cat in ("ac_dns_blocked drop", "ac_lan_blocked drop",
                    "ac_ipv6_blocked drop"):
            self.assertLess(self.out.index(cat), tor, cat)

    def test_dhcp_root_only_and_antispoof(self):
        self.assertIn("meta skuid 0 udp sport 68 udp dport 67", self.out)
        self.assertIn('iifname != "lo" ip saddr 0.0.0.0/8', self.inp)

    def test_validator_passes_on_rendered(self):
        rendered = self.tpl.replace("__TOR_UID__", "123")
        with tempfile.NamedTemporaryFile(
                "w", suffix=".nft", delete=False) as fh:
            fh.write(rendered)
            path = fh.name
        try:
            proc = subprocess.run([sys.executable, VALIDATOR, path],
                                  capture_output=True, text=True)
        finally:
            os.unlink(path)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class TestIdentityAndLanGuards(unittest.TestCase):
    def test_networkmanager_no_hostname_leak(self):
        conf = read(os.path.join(
            ROOTFS, "etc", "NetworkManager", "conf.d",
            "99-marock-wifi.conf"))
        self.assertIn("ipv4.dhcp-send-hostname=false", conf)
        self.assertIn("ipv6.dhcp-send-hostname=false", conf)
        self.assertIn("wifi.scan-rand-mac-address=yes", conf)
        self.assertIn("wifi.mac-address-randomization=2", conf)
        self.assertIn("ipv6.addr-gen-mode=stable-privacy", conf)

    def test_sysctl_lan_spoofing_guards(self):
        conf = read(os.path.join(ROOTFS, "etc", "sysctl.d",
                                 "99-marock-hardening.conf"))
        for key in ("net.ipv4.conf.all.rp_filter = 1",
                    "net.ipv4.conf.all.accept_redirects = 0",
                    "net.ipv6.conf.all.accept_redirects = 0",
                    "net.ipv4.conf.all.accept_source_route = 0",
                    "net.ipv6.conf.all.accept_source_route = 0"):
            self.assertIn(key, conf)

    def test_torrc_client_only_no_pinning(self):
        conf = read(os.path.join(ROOTFS, "etc", "tor", "torrc.d",
                                 "99-marock.conf"))
        body = "\n".join(l for l in conf.splitlines()
                         if not l.strip().startswith("#"))
        self.assertIn("ClientOnly 1", body)
        self.assertIn("SafeLogging 1", body)
        for banned in ("ExitNodes", "EntryNodes", "StrictNodes",
                       "SocksPort 0.0.0.0", "ControlPort 0.0.0.0"):
            self.assertNotIn(banned, body)

    def test_firewall_unit_before_networkmanager(self):
        unit = read(os.path.join(ROOTFS, "lib", "systemd", "system",
                                 "marock-firewall.service"))
        self.assertIn("Before=network-pre.target NetworkManager.service",
                      unit)
        self.assertIn("failing closed to lockdown", unit)


if __name__ == "__main__":
    unittest.main()
