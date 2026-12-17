# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Static tests: Wi-Fi/MAC/hostname privacy NM config (agent 38/80).

Parses apps/rootfs/etc/NetworkManager/conf.d/99-marock-wifi.conf and
asserts no stable identifier is configured to leak on the local link:
scan/association MAC randomization (Wi-Fi + Ethernet, OUI-preserving),
no DHCP hostname, rotating DHCP ids, IPv6 privacy, no mDNS/LLMNR/LLDP,
no connectivity call-home, hostname not renameable by the network.
"""
import configparser
import os
import re
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CONF = os.path.join(ROOT, "apps/rootfs/etc/NetworkManager/conf.d/"
                          "99-marock-wifi.conf")
DOC = os.path.join(ROOT, "docs/product/wifi-privacidad.md")
OUI_MASK = "FE:FF:FF:00:00:00"


def load():
    parser = configparser.ConfigParser(interpolation=None)
    # NM keyfiles use '#' comments and case-sensitive keys.
    parser.optionxform = str
    with open(CONF, encoding="utf-8") as fh:
        parser.read_file(fh)
    return parser


class WifiPrivacidadConfTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.conf = load()
        with open(CONF, encoding="utf-8") as fh:
            cls.raw = fh.read()

    def conn(self, key):
        return self.conf.get("connection", key)

    def test_scan_probe_mac_randomized_oui_preserved(self):
        self.assertEqual(
            self.conf.get("device", "wifi.scan-rand-mac-address"), "yes")
        self.assertEqual(
            self.conf.get("device", "wifi.scan-generate-mac-address-mask"),
            OUI_MASK)

    def test_wifi_and_ethernet_mac_randomized(self):
        # NM enum: 1 = never randomize, 2 = always.
        self.assertEqual(self.conn("wifi.mac-address-randomization"), "2")
        for key in ("wifi.cloned-mac-address",
                    "ethernet.cloned-mac-address"):
            self.assertIn(self.conn(key), ("stable", "random"), key)
            self.assertNotIn(self.conn(key), ("permanent", "preserve"))
        for key in ("wifi.generate-mac-address-mask",
                    "ethernet.generate-mac-address-mask"):
            self.assertEqual(self.conn(key), OUI_MASK, key)

    def test_stable_id_rotates_per_connection_and_boot(self):
        stable_id = self.conn("connection.stable-id")
        self.assertIn("${CONNECTION}", stable_id)
        self.assertIn("${BOOT}", stable_id)
        # Seeding from the permanent MAC would re-link identities.
        self.assertNotIn("${MAC}", stable_id)

    def test_no_hostname_leak_to_dhcp(self):
        self.assertEqual(self.conn("ipv4.dhcp-send-hostname"), "false")
        self.assertEqual(self.conn("ipv6.dhcp-send-hostname"), "false")
        self.assertEqual(self.conf.get("main", "hostname-mode"), "none")
        # No explicit dhcp hostname value configured anywhere.
        self.assertNotRegex(self.raw, r"(?m)^ipv[46]\.dhcp-hostname=")

    def test_dhcp_identifiers_rotate_with_stable_id(self):
        self.assertEqual(self.conn("ipv4.dhcp-client-id"), "stable")
        self.assertEqual(self.conn("ipv4.iaid"), "stable")
        self.assertEqual(self.conn("ipv6.dhcp-duid"), "stable-uuid")
        self.assertEqual(self.conn("ipv6.iaid"), "stable")
        # MAC-derived identifiers would defeat MAC randomization.
        self.assertNotRegex(self.raw, r"dhcp-(client-id|duid)=(mac|perm-mac|ll|llt)\b")

    def test_ipv6_privacy_no_eui64(self):
        self.assertEqual(self.conn("ipv6.addr-gen-mode"), "stable-privacy")
        self.assertEqual(self.conn("ipv6.ip6-privacy"), "2")

    def test_no_lan_name_chatter_or_call_home(self):
        self.assertEqual(self.conn("connection.mdns"), "0")
        self.assertEqual(self.conn("connection.llmnr"), "0")
        self.assertEqual(self.conn("connection.lldp"), "0")
        self.assertEqual(self.conf.get("connectivity", "enabled"), "false")

    def test_pmf_preferred_not_required(self):
        self.assertEqual(self.conn("wifi.pmf"), "2")

    def test_does_not_override_tails_dhcp_dns_ownership(self):
        main = dict(self.conf.items("main"))
        self.assertNotIn("dhcp", main)
        self.assertNotIn("dns", main)

    def test_no_permanent_or_never_values_anywhere(self):
        body = re.sub(r"(?m)^#.*$", "", self.raw)
        self.assertNotIn("permanent", body)
        self.assertNotIn("mac-address-randomization=1", body)

    def test_doc_exists_and_states_limits(self):
        with open(DOC, encoding="utf-8") as fh:
            doc = fh.read()
        for needle in ("probe", "hostname", "Límites honestos",
                       "SSID oculto", "99-marock-wifi.conf"):
            self.assertIn(needle, doc)


if __name__ == "__main__":
    unittest.main()
