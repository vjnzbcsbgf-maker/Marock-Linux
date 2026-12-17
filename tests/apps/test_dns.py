#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""DNS-only-through-Tor tests (agent 54/80).

Static config assertions + pure-function tests of marock-dns-guard.
Ground truth verified against the Tails 7.19.1 squashfs: torrc
DNSPort 5353, resolv.conf `nameserver 127.0.0.1`, NM dns=none,
nsswitch hosts `files dns`, ferm UDP 53 -> 5353 redirect.
"""
import configparser
import importlib.machinery
import importlib.util
import json
import os
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ROOTFS = os.path.join(ROOT, "apps", "rootfs")
GUARD = os.path.join(ROOTFS, "usr", "local", "sbin", "marock-dns-guard")


def read(*parts):
    with open(os.path.join(ROOTFS, *parts), encoding="utf-8") as fh:
        return fh.read()


def load_guard():
    loader = importlib.machinery.SourceFileLoader("marock_dns_guard", GUARD)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestResolvConf(unittest.TestCase):
    def test_loopback_only_no_search(self):
        body = "\n".join(l for l in read("etc", "resolv.conf").splitlines()
                         if not l.strip().startswith("#"))
        self.assertIn("nameserver 127.0.0.1", body)
        self.assertNotIn("search ", body)
        self.assertNotIn("domain ", body)
        for token in ("8.8.8.8", "1.1.1.1", "9.9.9.9", "192.168."):
            self.assertNotIn(token, body)
        self.assertIn("ndots:0", body)


class TestNetworkManagerDns(unittest.TestCase):
    def test_dns_none_and_ignore_auto(self):
        cp = configparser.ConfigParser()
        cp.read_string(read("etc", "NetworkManager", "conf.d",
                            "99-marock-dns.conf"))
        self.assertEqual(cp["main"]["dns"], "none")
        self.assertEqual(cp["main"]["rc-manager"], "unmanaged")
        self.assertEqual(cp["connection"]["ipv4.ignore-auto-dns"], "true")
        self.assertEqual(cp["connection"]["ipv6.ignore-auto-dns"], "true")


class TestNsswitch(unittest.TestCase):
    def test_hosts_files_dns_no_mdns_no_resolve(self):
        for line in read("etc", "nsswitch.conf").splitlines():
            if line.startswith("hosts:"):
                mods = line.split(":", 1)[1].split()
                self.assertEqual(mods, ["files", "dns"])
                return
        self.fail("no hosts line")


class TestBrowserDoH(unittest.TestCase):
    def test_doh_locked_off_upstream_policy_preserved(self):
        pol = json.loads(read("usr", "local", "lib", "tor-browser",
                              "distribution", "policies.json"))["policies"]
        # Upstream Tails policy must not be lost by the overlay copy.
        self.assertIs(pol["DisableAppUpdate"], True)
        self.assertIs(pol["DNSOverHTTPS"]["Enabled"], False)
        self.assertIs(pol["DNSOverHTTPS"]["Locked"], True)


class TestTorrcSnippet(unittest.TestCase):
    def test_no_custom_resolver_or_dnsport_override(self):
        body = "\n".join(
            l for l in read("etc", "tor", "torrc.d",
                            "99-marock.conf").splitlines()
            if not l.strip().startswith("#"))
        for bad in ("DNSPort", "DNSListenAddress", "AutomapHosts"):
            self.assertNotIn(bad, body)


class TestFirewallDnsPorts(unittest.TestCase):
    def test_secure_drops_cleartext_dns_and_dot(self):
        fw = read("etc", "nftables", "marock-firewall.nft")
        # UDP set may also carry mDNS/LLMNR (5353/5355); 53+853 required.
        self.assertRegex(fw, r"udp dport \{ 53, 853[ ,}]")
        self.assertIn("tcp dport { 53, 853 }", fw)
        # DoQ/DNSCrypt/mDNS/LLMNR/NetBIOS fall to the final default-deny
        # in secure/lockdown (MODE_FINAL=101), counted in fw_final.
        self.assertIn("MODE_FINAL", fw)


class TestGuardLogic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.g = load_guard()

    def test_clean_resolv_ok(self):
        ok, issues, fixed = self.g.audit_resolv(
            "nameserver 127.0.0.1\noptions ndots:0\n")
        self.assertTrue(ok)
        self.assertEqual(issues, [])

    def test_lan_nameserver_detected_and_fixed(self):
        ok, issues, fixed = self.g.audit_resolv(
            "nameserver 192.168.1.1\nnameserver 8.8.8.8\n")
        self.assertFalse(ok)
        self.assertEqual(len(issues), 2)
        self.assertIn("nameserver 127.0.0.1", fixed)
        self.assertNotIn("192.168", fixed)

    def test_search_suffix_is_leak(self):
        ok, issues, _ = self.g.audit_resolv(
            "search casa.local corp.example\nnameserver 127.0.0.1\n")
        self.assertFalse(ok)
        self.assertTrue(any("search" in i for i in issues))

    def test_missing_nameserver_not_ok(self):
        ok, issues, fixed = self.g.audit_resolv("")
        self.assertFalse(ok)
        self.assertIn("127.0.0.1", fixed)

    def test_nsswitch_mdns_and_resolve_flagged(self):
        self.assertEqual(
            self.g.audit_nsswitch("hosts: files dns\n"), [])
        self.assertTrue(self.g.audit_nsswitch(
            "hosts: files mdns4_minimal [NOTFOUND=return] dns\n"))
        self.assertTrue(self.g.audit_nsswitch(
            "hosts: files resolve dns\n"))

    def test_guard_unit_hardened_no_network(self):
        unit = read("lib", "systemd", "system",
                    "marock-dns-guard.service")
        self.assertIn("IPAddressDeny=any", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("ExecStart=/usr/local/sbin/marock-dns-guard", unit)


class TestDocs(unittest.TestCase):
    def test_dns_doc_exists_with_limits(self):
        with open(os.path.join(ROOT, "docs", "product", "dns.md"),
                  encoding="utf-8") as fh:
            doc = fh.read()
        for needle in ("DNSPort 5353", "DoH", "resolv.conf",
                       "Unsafe Browser", "Avahi"):
            self.assertIn(needle, doc)


if __name__ == "__main__":
    unittest.main()
