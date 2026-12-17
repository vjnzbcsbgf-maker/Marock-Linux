#!/usr/bin/env python3
"""Tests for marock-agentd + network enforcement files (stdlib only).

Run: python3 -m unittest tests.apps.test_agentd -v
 or: python3 tests/apps/test_agentd.py
"""
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ROOTFS = os.path.join(REPO, "apps", "rootfs")
AGENTD = os.path.join(ROOTFS, "usr", "local", "sbin", "marock-agentd")
MAROCK_RUN = os.path.join(ROOTFS, "usr", "local", "bin", "marock-run")
FW_NFT = os.path.join(ROOTFS, "etc", "nftables", "marock-firewall.nft")
AC_NFT = os.path.join(ROOTFS, "etc", "nftables", "marock-antichupon.nft")
UNITS = os.path.join(ROOTFS, "lib", "systemd", "system")
APPARMOR = os.path.join(ROOTFS, "etc", "apparmor.d",
                        "usr.local.sbin.marock-agentd")

# Point the daemon at empty dirs so delegated modules are "not installed"
# and no real /etc/marock state is touched during tests.
_TMP = tempfile.mkdtemp(prefix="marock-agentd-test-")
os.environ["MAROCK_LIB_DIR"] = os.path.join(_TMP, "lib")
os.environ["MAROCK_ETC_DIR"] = os.path.join(_TMP, "etc")
os.environ["MAROCK_NFT_DIR"] = os.path.join(ROOTFS, "etc", "nftables")

from importlib.machinery import SourceFileLoader
_spec = importlib.util.spec_from_loader(
    "marock_agentd", SourceFileLoader("marock_agentd", AGENTD))
agentd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agentd)


def read(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


class ProtocolTests(unittest.TestCase):
    def test_unknown_action_rejected(self):
        for bad in ("rm_rf", "", "STATUS", "status; reboot", None, 42):
            resp = agentd.handle_request({"action": bad, "params": {}})
            self.assertFalse(resp["ok"], bad)
            self.assertEqual(resp["error"], "unknown action")

    def test_malformed_requests_rejected(self):
        for bad in (None, [], "status", 42,
                    {"params": {}},
                    {"action": "status", "params": []},
                    {"action": "status", "params": "x"}):
            resp = agentd.handle_request(bad)
            self.assertFalse(resp["ok"], bad)

    def test_status_ok(self):
        resp = agentd.handle_request({"action": "status", "params": {}})
        self.assertTrue(resp["ok"], resp)
        data = resp["data"]
        self.assertIn(data["boot_mode"], ("normal", "secure", "setup"))
        self.assertIn(data["firewall_mode"],
                      ("normal", "secure", "lockdown"))
        self.assertIn("tor_active", data)
        self.assertIn("camera_enabled", data)
        self.assertIn("mic_enabled", data)
        # GUI aliases
        self.assertEqual(data["tor"], data["tor_active"])
        self.assertEqual(data["camera"], data["camera_enabled"])
        self.assertEqual(data["mic"], data["mic_enabled"])

    def test_antichupon_stats_degrades_gracefully(self):
        resp = agentd.handle_request(
            {"action": "antichupon_stats", "params": {}})
        self.assertTrue(resp["ok"], resp)
        self.assertIn("counters", resp["data"])
        self.assertIn("interfaces", resp["data"])
        for key in ("tx_bytes", "rx_bytes", "blocked_bytes", "apps"):
            self.assertIn(key, resp["data"])
        self.assertIsInstance(resp["data"]["nft_available"], bool)

    def test_missing_modules_report_not_installed(self):
        cases = [
            ("appnet_list", {}),
            ("appnet_set", {"app_id": "org.example.App", "mode": "nonet"}),
            ("camera_set", {"enabled": False}),
            ("mic_set", {"enabled": True}),
            ("encryption_status", {}),
            ("duress_status", {}),
            ("persistence_status", {}),
            ("persistence_lock", {}),
            ("tor_status", {}),
            ("tor_circuits", {}),
            ("tor_relays", {"limit": 10, "country": "MX"}),
            ("tor_new_identity", {}),
            ("tor_set_rotation", {"minutes": 30}),
            ("tor_set_rotation", {"minutes": 0}),
            ("tor_set_exit_country", {"cc": "NL"}),
            ("tor_set_entry_country", {"cc": None}),
            ("tor_exclude_country", {"cc": "US"}),
            ("tor_clear_node_prefs", {}),
            ("tor_restart", {}),
            ("gps_set", {"enabled": False}),
            ("bluetooth_set", {"enabled": True}),
            ("tracking_status", {}),
            ("tor_set_exit_relay", {"fingerprint": "A" * 40}),
            ("tor_set_entry_relay", {"fingerprint": "b" * 40}),
            ("tor_random_relay", {"role": "both"}),
            ("tor_location", {}),
            ("tor_isp_status", {}),
            ("tor_set_bridges", {"mode": "obfs4"}),
        ]
        for action, params in cases:
            resp = agentd.handle_request({"action": action, "params": params})
            self.assertFalse(resp["ok"], (action, resp))
            self.assertIn("module not installed", resp["error"], action)


class ValidationTests(unittest.TestCase):
    def assert_rejected(self, action, params):
        resp = agentd.handle_request({"action": action, "params": params})
        self.assertFalse(resp["ok"], (action, params, resp))
        return resp

    def test_firewall_mode_enum(self):
        self.assert_rejected("firewall_set", {"mode": "open"})
        self.assert_rejected("firewall_set", {"mode": "secure; nft flush"})
        self.assert_rejected("firewall_set", {})

    def test_appnet_validation(self):
        self.assert_rejected("appnet_set",
                             {"app_id": "../evil", "mode": "nonet"})
        self.assert_rejected("appnet_set",
                             {"app_id": "a b", "mode": "nonet"})
        self.assert_rejected("appnet_set",
                             {"app_id": "org.example.App", "mode": "directx"})
        self.assert_rejected("appnet_set",
                             {"app_id": "x" * 200, "mode": "tor"})

    def test_bool_params_strict(self):
        self.assert_rejected("camera_set", {"enabled": "false"})
        self.assert_rejected("camera_set", {"enabled": 0})
        self.assert_rejected("mic_set", {})

    def test_passphrase_min_length(self):
        self.assert_rejected("recovery_add", {"passphrase": "short"})
        self.assert_rejected("boot_password_change",
                             {"old": "whatever-old", "new": "short"})
        self.assert_rejected("boot_password_change",
                             {"old": "same-passphrase-1",
                              "new": "same-passphrase-1"})

    def test_duress_pin_format(self):
        self.assert_rejected("duress_setup", {"pin": "12"})
        self.assert_rejected("duress_setup", {"pin": "abcd"})
        self.assert_rejected("duress_trigger", {"pin": "1234567890123"})
        self.assert_rejected("duress_setup",
                             {"pin": "1234", "erase_persistence": "yes"})

    def test_persistence_validation(self):
        self.assert_rejected("persistence_create",
                             {"passphrase": "short", "size_gib": 4})
        for bad_size in (0, 65, -1, "4", 4.5, True, None):
            self.assert_rejected(
                "persistence_create",
                {"passphrase": "a-long-enough-passphrase",
                 "size_gib": bad_size})
        self.assert_rejected("persistence_change_passphrase",
                             {"old": "old-passphrase-x", "new": "short"})
        self.assert_rejected("persistence_change_passphrase",
                             {"old": "same-passphrase-1",
                              "new": "same-passphrase-1"})

    def test_persistence_erase_requires_borrar(self):
        for confirm in ("", "borrar", "DELETE", "BORRAR ", None, True):
            resp = self.assert_rejected("persistence_erase",
                                        {"confirm": confirm})
            self.assertIn("BORRAR", resp["error"])
        # Correct confirm passes validation and reaches the (missing) module.
        resp = agentd.handle_request(
            {"action": "persistence_erase", "params": {"confirm": "BORRAR"}})
        self.assertFalse(resp["ok"])
        self.assertIn("module not installed", resp["error"])

    def test_tor_validation(self):
        for bad_minutes in (-1, 1441, "30", 1.5, True, None):
            self.assert_rejected("tor_set_rotation",
                                 {"minutes": bad_minutes})
        for bad_cc in ("mx", "MEX", "M", "M1", "", 12, True):
            self.assert_rejected("tor_set_exit_country", {"cc": bad_cc})
            self.assert_rejected("tor_exclude_country", {"cc": bad_cc})
        self.assert_rejected("tor_set_entry_country", {})
        for bad_limit in (0, 1001, "10", True):
            self.assert_rejected("tor_relays", {"limit": bad_limit})
        self.assert_rejected("tor_relays", {"country": "mx"})

    def test_tor_relay_and_isp_validation(self):
        for bad_fp in ("A" * 39, "G" * 40, "", 42, None):
            self.assert_rejected("tor_set_exit_relay",
                                 {"fingerprint": bad_fp})
            self.assert_rejected("tor_set_entry_relay",
                                 {"fingerprint": bad_fp})
        self.assert_rejected("tor_random_relay", {"role": "middle"})
        self.assert_rejected("tor_random_relay", {"role": 1})
        for bad_mode in ("vpn", "", "OBFS4", None):
            self.assert_rejected("tor_set_bridges", {"mode": bad_mode})
        self.assert_rejected("gps_set", {"enabled": "no"})
        self.assert_rejected("bluetooth_set", {})
        # country param name accepted as GUI sends it (reaches module)
        resp = agentd.handle_request(
            {"action": "tor_set_exit_country",
             "params": {"country": "NL"}})
        self.assertIn("module not installed", resp["error"])

    def test_recovery_add_needs_current(self):
        resp = self.assert_rejected(
            "recovery_add", {"passphrase": "a-long-recovery-passphrase"})
        self.assertIn("current", resp["error"])

    def test_duress_rate_limit(self):
        limiter = agentd.RateLimiter(max_events=3, window_seconds=60)
        self.assertTrue(limiter.allow(now=1000.0))
        self.assertTrue(limiter.allow(now=1001.0))
        self.assertTrue(limiter.allow(now=1002.0))
        self.assertFalse(limiter.allow(now=1003.0))
        self.assertTrue(limiter.allow(now=1061.0))  # window slid


class FirewallRenderTests(unittest.TestCase):
    def test_render_modes(self):
        template = read(FW_NFT)
        normal = agentd.render_firewall("normal", 123, template)
        self.assertIn("define TOR_UID = 123", normal)
        self.assertIn("define MODE_FINAL = 100", normal)
        secure = agentd.render_firewall("secure", 123, template)
        self.assertIn("define MODE_DNS = 101", secure)
        self.assertIn("define MODE_IPV6 = 101", secure)
        self.assertIn("define MODE_LAN = 101", secure)
        self.assertIn("define MODE_FINAL = 101", secure)
        self.assertIn("define MODE_ICMP = 100", secure)
        lockdown = agentd.render_firewall("lockdown", 123, template)
        self.assertIn("define MODE_ICMP = 101", lockdown)

    def test_render_rejects_bad_template(self):
        with self.assertRaises(agentd.ActionError):
            agentd.render_firewall("secure", 123, "table inet x { }")

    def test_boot_mode_parsing(self):
        self.assertEqual(agentd.boot_mode("quiet marock.mode=secure"), "secure")
        self.assertEqual(agentd.boot_mode("marock.mode=setup"), "setup")
        self.assertEqual(agentd.boot_mode("marock.mode=normal"), "normal")
        self.assertEqual(agentd.boot_mode("quiet splash"), "normal")
        self.assertEqual(agentd.boot_mode("marock.mode=evil"), "normal")


class NftFileTests(unittest.TestCase):
    def test_antichupon_has_no_permissive_verdicts(self):
        text = read(AC_NFT).lower()
        self.assertNotIn("accept", text)
        self.assertNotIn("redirect", text)
        self.assertNotIn("dnat", text)
        self.assertNotIn("snat", text)
        self.assertNotIn("masquerade", text)
        self.assertIn("counter", text)
        self.assertIn("marock_antichupon", text)

    def test_firewall_essentials(self):
        text = read(FW_NFT)
        # Tor bootstrap preserved; default-deny final in secure/lockdown.
        self.assertIn("meta skuid $TOR_UID", text)
        self.assertIn("policy drop", text)
        self.assertIn('oifname "lo"', text)
        self.assertIn("ct state established,related", text)
        for define in ("TOR_UID", "MODE_DNS", "MODE_IPV6", "MODE_LAN",
                       "MODE_ICMP", "MODE_FINAL"):
            self.assertRegex(text, rf"(?m)^define {define} = ")
        # DNS/DoT, IPv6, LAN categories present.
        self.assertIn("{ 53, 853 }", text)
        self.assertIn("meta nfproto ipv6", text)
        self.assertIn("lan_v4", text)

    def test_parse_nft_counters(self):
        sample = {"nftables": [
            {"metainfo": {}},
            {"counter": {"family": "inet", "table": "marock_antichupon",
                         "name": "ac_out_dns", "packets": 7, "bytes": 512}},
            {"counter": {"family": "inet", "table": "marock_firewall",
                         "name": "fw_final", "packets": 3, "bytes": 180}},
        ]}
        counters = agentd.parse_nft_counters(sample)
        self.assertEqual(counters["ac_out_dns"]["packets"], 7)
        self.assertEqual(counters["fw_final"]["bytes"], 180)

    def test_parse_proc_net_dev(self):
        text = ("Inter-| Receive | Transmit\n"
                " face |bytes packets errs drop fifo frame compressed "
                "multicast|bytes packets errs drop fifo colls carrier "
                "compressed\n"
                "  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n")
        ifaces = agentd.parse_proc_net_dev(text)
        self.assertEqual(ifaces["eth0"]["rx_bytes"], 1000)
        self.assertEqual(ifaces["eth0"]["tx_bytes"], 2000)


class UnitFileTests(unittest.TestCase):
    def parse_unit(self, name):
        sections = {}
        current = None
        for line in read(os.path.join(UNITS, name)).splitlines():
            line = line.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("[") and line.endswith("]"):
                current = line[1:-1]
                sections.setdefault(current, [])
            else:
                self.assertIsNotNone(current, f"{name}: key outside section")
                self.assertIn("=", line, f"{name}: bad line {line!r}")
                sections[current].append(line)
        return sections

    def test_units_parse_and_ordering(self):
        fw = self.parse_unit("marock-firewall.service")
        self.assertIn("Service", fw)
        before = " ".join(fw["Unit"])
        self.assertIn("NetworkManager.service", before)
        self.assertTrue(any("nft" in line for line in fw["Service"]))

        ac = self.parse_unit("marock-antichupon.service")
        self.assertIn("NetworkManager.service", " ".join(ac["Unit"]))
        self.assertTrue(any("marock-antichupon.nft" in line
                            for line in ac["Service"]))

        agent = self.parse_unit("marock-agentd.service")
        self.assertTrue(any("marock-agentd" in line
                            for line in agent["Service"]))

    def test_enablement_symlinks_relative(self):
        wants = os.path.join(UNITS, "multi-user.target.wants")
        for name in ("marock-agentd.service", "marock-firewall.service",
                     "marock-antichupon.service"):
            link = os.path.join(wants, name)
            self.assertTrue(os.path.islink(link), link)
            self.assertEqual(os.readlink(link), f"../{name}")
            self.assertTrue(os.path.exists(link), link)

    def test_apparmor_profile(self):
        text = read(APPARMOR)
        self.assertIn("flags=(enforce)", text)
        self.assertIn("/usr/local/sbin/marock-agentd", text)
        self.assertIn("capability net_admin", text)
        self.assertIn("/run/marock/agent.sock", text)


class MarockRunTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(["/bin/sh", MAROCK_RUN, *args],
                              capture_output=True, text=True, timeout=15)

    def test_help(self):
        proc = self.run_cli("--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("nonet", proc.stdout)
        self.assertIn("tor", proc.stdout)

    def test_invalid_usage(self):
        self.assertNotEqual(self.run_cli("--mode=direct", "--", "true")
                            .returncode, 0)
        self.assertNotEqual(self.run_cli("--", "true").returncode, 0)
        self.assertNotEqual(self.run_cli("--mode=tor").returncode, 0)

    def test_tor_mode_execs(self):
        proc = self.run_cli("--mode=tor", "--", "/bin/echo", "hola")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("hola", proc.stdout)


class SocketTests(unittest.TestCase):
    def test_socket_roundtrip_and_uid_gate(self):
        sock_path = os.path.join(_TMP, "agent.sock")
        server = agentd.make_server(sock_path)
        self.assertEqual(oct(os.stat(sock_path).st_mode & 0o777), "0o660")

        def serve_once(allowed):
            conn, _ = server.accept()
            agentd.serve_client(conn, allowed)

        # Allowed uid (our own) gets a real answer.
        thread = threading.Thread(
            target=serve_once, args=({os.getuid()},), daemon=True)
        thread.start()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(10)
            client.connect(sock_path)
            client.sendall(b'{"action": "status", "params": {}}\n')
            client.sendall(b'{"action": "nope", "params": {}}\n')
            client.sendall(b'not json\n')
            data = b""
            while data.count(b"\n") < 3:
                chunk = client.recv(65536)
                if not chunk:
                    break
                data += chunk
        lines = [json.loads(line) for line in data.decode().splitlines()]
        self.assertTrue(lines[0]["ok"])
        self.assertFalse(lines[1]["ok"])
        self.assertFalse(lines[2]["ok"])
        thread.join(timeout=5)

        # Disallowed uid is refused before any dispatch.
        thread = threading.Thread(
            target=serve_once, args=({424242},), daemon=True)
        thread.start()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(10)
            client.connect(sock_path)
            client.sendall(b'{"action": "status", "params": {}}\n')
            reply = client.recv(65536)
        self.assertIn(b"forbidden", reply)
        thread.join(timeout=5)
        server.close()


if __name__ == "__main__":
    unittest.main()
