#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Static audit tests for Marock nftables firewall / Anti-Chupon.

No netlink in the build VM, so these assert the structural invariants
that make the rulesets correct; `nft -c` runs at apply time on the
target (agentd + systemd units) and in CI containers with netlink.
"""
import importlib.machinery
import importlib.util
import os
import re
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ROOTFS = os.path.join(ROOT, "apps", "rootfs")
NFT = os.path.join(ROOTFS, "etc", "nftables")
AGENTD = os.path.join(ROOTFS, "usr", "local", "sbin", "marock-agentd")
FW_UNIT = os.path.join(ROOTFS, "lib", "systemd", "system",
                       "marock-firewall.service")


def read(name):
    with open(os.path.join(NFT, name), encoding="utf-8") as fh:
        return fh.read()


def load_agentd():
    loader = importlib.machinery.SourceFileLoader("marock_agentd_fw", AGENTD)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestFirewallStructure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fw = read("marock-firewall.nft")
        cls.ac = read("marock-antichupon.nft")
        cls.ks = read("marock-killswitch.nft")

    def test_no_verdict_map_mark_trap(self):
        # A vmap accept terminates the chain (skipping later counters)
        # and a preset packet mark could match it on any packet.
        body = "\n".join(l for l in self.fw.splitlines()
                         if not l.strip().startswith("#"))
        self.assertNotIn("vmap", body)
        self.assertNotIn("mode_verdict", body)

    def test_mark_reset_and_drop_only_on_101(self):
        # Each category: count, set mark, drop iff 101, reset mark.
        self.assertGreaterEqual(self.fw.count("meta mark set 0"), 6)
        self.assertGreaterEqual(
            self.fw.count("meta mark 101 counter name fw_blocked drop"), 6)

    def test_categories_before_established_and_tor(self):
        out = self.fw[self.fw.index("chain output"):]
        # Category checks precede the Tor-marked established accept
        # (switching to secure cuts pre-existing direct flows). The
        # one established accept before the categories is the
        # pinned Tor Browser veth SOCKS reply rule, which must sit
        # before the LAN category or secure would drop the replies.
        tor_est = "ct state established,related ct mark 0x4d52"
        self.assertLess(out.index("fw_dns"), out.index(tor_est))
        self.assertLess(out.index("fw_lan"),
                        out.index("meta skuid $TOR_UID"))
        self.assertLess(out.index(tor_est),
                        out.index("meta skuid $TOR_UID"))
        self.assertLess(out.index('oifname "veth*"'),
                        out.index("fw_lan"))

    def test_lan_set_covers_multicast_broadcast(self):
        for text in (self.fw, self.ac):
            self.assertIn("224.0.0.0/4", text)
            self.assertIn("255.255.255.255/32", text)
            self.assertIn("192.168.0.0/16", text)

    def test_antichupon_counters_only_and_counts_killswitch_drops(self):
        body = "\n".join(l for l in self.ac.splitlines()
                         if not l.strip().startswith("#"))
        for verdict in ("accept", "drop", "redirect", "dnat", "snat",
                        "masquerade", "reject"):
            self.assertNotIn(verdict, body)
        # Priority must beat killswitch (-300) so cut traffic counts.
        self.assertIn("priority -400", self.ac)

    def test_killswitch_drops_input_too(self):
        self.assertIn("hook input priority -300; policy drop", self.ks)
        self.assertIn("hook output priority -300; policy drop", self.ks)
        self.assertIn("hook forward priority -300; policy drop", self.ks)
        self.assertIn("ks_in_dropped", self.ks)

    def test_balanced_braces_and_defines(self):
        for text in (self.fw, self.ac, self.ks):
            self.assertEqual(text.count("{"), text.count("}"))
        for name in ("TOR_UID", "MODE_DNS", "MODE_IPV6", "MODE_LAN",
                     "MODE_ICMP", "MODE_FINAL"):
            self.assertRegex(self.fw, rf"(?m)^define {name} = \d+$")

    def test_service_fails_closed_on_unknown_mode(self):
        with open(FW_UNIT, encoding="utf-8") as fh:
            unit = fh.read()
        self.assertIn("failing closed to lockdown", unit)
        self.assertNotIn("using normal", unit)
        self.assertIn("Before=network-pre.target NetworkManager.service",
                      unit)


class TestRenderAndStats(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.agentd = load_agentd()
        cls.template = read("marock-firewall.nft")

    def test_render_modes(self):
        expected = {
            "normal": dict(DNS=100, IPV6=100, LAN=100, ICMP=100, FINAL=100),
            "secure": dict(DNS=101, IPV6=101, LAN=101, ICMP=100, FINAL=101),
            "lockdown": dict(DNS=101, IPV6=101, LAN=101, ICMP=101,
                             FINAL=101),
        }
        for mode, defines in expected.items():
            rendered = self.agentd.render_firewall(mode, 123, self.template)
            self.assertIn("define TOR_UID = 123", rendered)
            for name, value in defines.items():
                self.assertIn(f"define MODE_{name} = {value}", rendered,
                              f"{mode} MODE_{name}")

    def test_blocked_bytes_exact_not_double_counted(self):
        stats = {"counters": {
            "fw_blocked": {"packets": 4, "bytes": 400},
            "fw_dns": {"packets": 9, "bytes": 900},
            "fw_lan": {"packets": 9, "bytes": 900},
            "fw_icmp": {"packets": 9, "bytes": 900},
        }, "interfaces": {}, "firewall_mode": "secure"}
        self.agentd._enrich_stats(stats)
        self.assertEqual(stats["blocked_bytes"], 400)
        self.assertEqual(stats["blocked_packets"], 4)

    def test_blocked_zero_in_normal(self):
        stats = {"counters": {"fw_blocked": {"packets": 4, "bytes": 400}},
                 "interfaces": {}, "firewall_mode": "normal"}
        self.agentd._enrich_stats(stats)
        self.assertEqual(stats["blocked_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
