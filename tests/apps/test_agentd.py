#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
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
os.environ["MAROCK_AGENTD_ALLOW_ENV"] = "1"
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
            # Root caller: several cases are de-protecting actions
            # that uid 1000 may only run after interactive
            # confirmation (covered in test_agentd_confirmation);
            # here we pin the missing-module behavior itself.
            resp = agentd.handle_request(
                {"action": action, "params": params}, caller_uid=0)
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

    def test_duress_setup_current_pin_wiring(self):
        # current_pin (required by the module to replace an existing
        # PIN) must be validated and forwarded by keyword.
        for bad in ("12", "abcd", "1234567890123", 123456, True, []):
            resp = self.assert_rejected(
                "duress_setup", {"pin": "739184", "current_pin": bad})
            self.assertIn("current_pin", resp["error"], bad)
        captured = {}

        def fake_delegate(module, action, fn_names, args=(), kwargs=None):
            captured.update(module=module, action=action, args=args,
                            kwargs=kwargs)
            return {"configured": True}

        real_delegate = agentd.delegate
        agentd.delegate = fake_delegate
        try:
            agentd.act_duress_setup(
                {"pin": "739184", "erase_persistence": True,
                 "current_pin": "481516"})
            self.assertEqual(captured["module"], "duress")
            # Positional args stay (pin, erase): current_pin is the
            # module's 5th parameter, keyword-only from here.
            self.assertEqual(captured["args"], ("739184", True))
            self.assertEqual(captured["kwargs"],
                             {"pin": "739184", "erase_persistence": True,
                              "current_pin": "481516"})
            # First-time setup: absent/null/empty current_pin -> None.
            for params in ({"pin": "739184"},
                           {"pin": "739184", "current_pin": None},
                           {"pin": "739184", "current_pin": ""}):
                agentd.act_duress_setup(params)
                self.assertIsNone(captured["kwargs"]["current_pin"],
                                  params)
        finally:
            agentd.delegate = real_delegate
        # A valid current_pin passes validation and reaches the module
        # (root caller; uid 1000 needs confirmation first).
        resp = agentd.handle_request(
            {"action": "duress_setup",
             "params": {"pin": "739184", "current_pin": "481516"}},
            caller_uid=0)
        self.assertFalse(resp["ok"], resp)
        self.assertIn("module not installed", resp["error"])
        # current_pin is a secret: never echoed in errors/logs.
        self.assertNotIn(
            "481516",
            agentd._redact("bad current_pin 481516",
                           {"current_pin": "481516"}))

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
        # Correct confirm is only a typo guard: "BORRAR" is public,
        # so uid 1000 still needs interactive confirmation and the
        # module is never reached without it.
        resp = agentd.handle_request(
            {"action": "persistence_erase", "params": {"confirm": "BORRAR"}})
        self.assertFalse(resp["ok"])
        self.assertIn("confirmation", resp["error"])
        self.assertNotIn("module not installed", resp["error"])
        # Root reaches the (missing) module directly.
        resp = agentd.handle_request(
            {"action": "persistence_erase",
             "params": {"confirm": "BORRAR"}}, caller_uid=0)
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
        # country param name accepted as GUI sends it (reaches module
        # for root; uid 1000 needs confirmation to pin a country)
        resp = agentd.handle_request(
            {"action": "tor_set_exit_country",
             "params": {"country": "NL"}}, caller_uid=0)
        self.assertIn("module not installed", resp["error"])

    def test_no_clearnet_direct_appnet_mode(self):
        self.assertNotIn("direct", agentd.APPNET_MODES)
        self.assert_rejected("appnet_set",
                             {"app_id": "org.example.App", "mode": "direct"})

    def test_secret_actions_rate_limited(self):
        limiter = agentd.SECRET_LIMITER
        saved = list(limiter._events)
        try:
            limiter._events = [agentd.time.monotonic()] * limiter.max_events
            resp = agentd.handle_request(
                {"action": "persistence_unlock",
                 "params": {"passphrase": "whatever-passphrase"}})
            self.assertFalse(resp["ok"])
            self.assertIn("too many", resp["error"])
        finally:
            limiter._events = saved

    def test_env_overrides_gated(self):
        import importlib
        old = os.environ.pop("MAROCK_AGENTD_ALLOW_ENV", None)
        os.environ["MAROCK_LIB_DIR"] = "/tmp/evil"
        try:
            self.assertEqual(
                agentd._env_path("MAROCK_LIB_DIR", "/usr/local/lib/marock"),
                "/usr/local/lib/marock")
        finally:
            if old is not None:
                os.environ["MAROCK_AGENTD_ALLOW_ENV"] = old
            os.environ["MAROCK_LIB_DIR"] = os.path.join(_TMP, "lib")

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
        # Wants symlinks are created by the init-bottom hook, not
        # shipped in the repo (snapshot uploads drop symlinks; CI
        # run 14). Assert declaration + hook, link only if present.
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from wants_helper import assert_unit_enabled
        for name in ("marock-agentd.service", "marock-firewall.service",
                     "marock-antichupon.service"):
            assert_unit_enabled(self, REPO, name)

    def test_apparmor_profile(self):
        text = read(APPARMOR)
        self.assertIn("flags=(enforce)", text)
        self.assertIn("/usr/local/sbin/marock-agentd", text)
        self.assertIn("capability net_admin", text)
        self.assertIn("/run/marock/agent.sock", text)
        for tool in ("nmcli", "rfkill", "sfdisk", "blkid", "wpctl"):
            self.assertIn(tool, text)
        self.assertNotIn("capability setuid", text)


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

        # Allowed uid (our own) gets a real answer. One request per
        # connection: pipelined lines after the first are never
        # dispatched (an inherited fd must not keep the original
        # peer identity for later requests).
        def roundtrip(payload):
            thread = threading.Thread(
                target=serve_once, args=({os.getuid()},), daemon=True)
            thread.start()
            with socket.socket(socket.AF_UNIX,
                               socket.SOCK_STREAM) as client:
                client.settimeout(10)
                client.connect(sock_path)
                client.sendall(payload)
                data = b""
                while True:
                    chunk = client.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            thread.join(timeout=5)
            return [json.loads(line)
                    for line in data.decode().splitlines()]

        lines = roundtrip(b'{"action": "status", "params": {}}\n'
                          b'{"action": "nope", "params": {}}\n'
                          b'not json\n')
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0]["ok"])
        self.assertFalse(roundtrip(
            b'{"action": "nope", "params": {}}\n')[0]["ok"])
        self.assertFalse(roundtrip(b'not json\n')[0]["ok"])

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


def _load_appnet():
    path = os.path.join(ROOTFS, "usr", "local", "lib", "marock",
                        "appnet.py")
    spec = importlib.util.spec_from_file_location("marock_appnet", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


appnet = _load_appnet()


class AppnetSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.system = os.path.join(self.tmp.name, "system")
        self.user = os.path.join(self.tmp.name, "user")
        os.makedirs(self.system)
        os.makedirs(self.user)

    def tearDown(self):
        self.tmp.cleanup()

    def write_app(self, app_id="org.example.App", name="Example",
                  exec_line="example-app --flag %U", extra=""):
        with open(os.path.join(self.system, app_id + ".desktop"),
                  "w") as fh:
            fh.write("[Desktop Entry]\nType=Application\nName=%s\n"
                     "Exec=%s\n%s" % (name, exec_line, extra))

    def test_symlinked_override_never_followed(self):
        self.write_app()
        victim = os.path.join(self.tmp.name, "victim.txt")
        with open(victim, "w") as fh:
            fh.write("intacto")
        os.symlink(victim, os.path.join(
            self.user, "org.example.App.desktop"))
        # Planted symlink does not count as nonet...
        self.assertEqual(
            appnet.list_apps(self.system, self.user)[0]["mode"], "tor")
        # ...and writing replaces the link, never the target.
        result = appnet.set_mode("org.example.App", "nonet",
                                 system_dir=self.system,
                                 user_dir=self.user,
                                 owner=(os.getuid(), os.getgid()))
        self.assertTrue(result["ok"], result)
        with open(victim) as fh:
            self.assertEqual(fh.read(), "intacto")
        self.assertFalse(os.path.islink(os.path.join(
            self.user, "org.example.App.desktop")))

    def test_symlinked_user_dir_refused(self):
        self.write_app()
        real = os.path.join(self.tmp.name, "real")
        os.makedirs(real)
        link = os.path.join(self.tmp.name, "linkdir")
        os.symlink(real, link)
        result = appnet.set_mode("org.example.App", "nonet",
                                 system_dir=self.system, user_dir=link)
        self.assertFalse(result["ok"])
        self.assertEqual(os.listdir(real), [])
        result = appnet.set_mode("org.example.App", "tor",
                                 system_dir=self.system, user_dir=link)
        self.assertFalse(result["ok"])

    def test_user_override_not_clobbered_or_deleted(self):
        self.write_app()
        path = os.path.join(self.user, "org.example.App.desktop")
        with open(path, "w") as fh:
            fh.write("[Desktop Entry]\nType=Application\n"
                     "Name=Mia\nExec=my-app\n")
        self.assertFalse(appnet.set_mode(
            "org.example.App", "nonet", system_dir=self.system,
            user_dir=self.user)["ok"])
        self.assertFalse(appnet.set_mode(
            "org.example.App", "tor", system_dir=self.system,
            user_dir=self.user)["ok"])
        with open(path) as fh:
            self.assertIn("Exec=my-app", fh.read())

    def test_desktop_injection_via_name_refused(self):
        # Continuation-line newline in Name must not inject Exec keys.
        self.write_app(name="Evil\n Exec=evil-cmd")
        result = appnet.set_mode("org.example.App", "nonet",
                                 system_dir=self.system,
                                 user_dir=self.user)
        self.assertFalse(result["ok"], result)
        self.assertFalse(os.path.exists(os.path.join(
            self.user, "org.example.App.desktop")))

    def test_exec_sanitization_field_codes_and_quoting(self):
        self.assertIsNone(appnet.sanitize_exec("app %x"))
        self.assertEqual(appnet.sanitize_exec("app %%f"),
                         ["app", "%f"])
        self.assertEqual(appnet._desktop_quote("%f"), "%%f")
        self.assertEqual(appnet.sanitize_exec("app 100%%"),
                         ["app", "100%"])
        self.assertIsNone(appnet.sanitize_exec("app --x\nrm"))
        self.assertIsNone(appnet.sanitize_exec(42))
        self.assertIsNone(appnet.sanitize_exec("app " + "x" * 5000))
        self.write_app(exec_line='example-app --title "hola mundo" %U')
        result = appnet.set_mode("org.example.App", "nonet",
                                 system_dir=self.system,
                                 user_dir=self.user,
                                 owner=(os.getuid(), os.getgid()))
        self.assertTrue(result["ok"], result)
        with open(os.path.join(self.user,
                               "org.example.App.desktop")) as fh:
            content = fh.read()
        # Desktop-spec double quoting, not shlex single quotes.
        self.assertIn('Exec=marock-run --mode=nonet -- example-app '
                      '--title "hola mundo"', content)

    def test_app_id_and_mode_type_confusion(self):
        for bad_id in (None, 42, ["x"], "..", "a..b", "x" * 200,
                       "-lead", "a/b"):
            self.assertFalse(appnet.set_mode(
                bad_id, "nonet", system_dir=self.system,
                user_dir=self.user)["ok"], bad_id)
        for bad_mode in (None, 1, "direct", "clearnet", "NONET"):
            self.assertFalse(appnet.set_mode(
                "org.example.App", bad_mode, system_dir=self.system,
                user_dir=self.user)["ok"], bad_mode)


class AuditFixTests(unittest.TestCase):
    def test_secret_never_echoed_in_error(self):
        secret = "super-secret-passphrase-123"
        resp = agentd.handle_request(
            {"action": "persistence_unlock",
             "params": {"passphrase": secret}})
        self.assertNotIn(secret, json.dumps(resp))
        self.assertEqual(
            agentd._redact("fallo con %s\nlinea falsa" % secret,
                           {"passphrase": secret}),
            "fallo con [redacted]?linea falsa")

    def test_more_type_confusion_rejected(self):
        cases = [
            ("tor_random_relay", {"role": ["exit"]}),
            ("stingray_pin", {"ssid": "red\x7fmal"}),
            ("profile_save", {"name": "Casa", "settings": {},
                              "description": "a\nb"}),
            ("camera_set", {"enabled": "true"}),
            ("appnet_set", {"app_id": "org.example.App",
                            "mode": "direct"}),
        ]
        for action, params in cases:
            resp = agentd.handle_request(
                {"action": action, "params": params})
            self.assertFalse(resp["ok"], (action, resp))
            self.assertNotIn("module not installed", resp["error"],
                             action)

    def test_make_server_refuses_non_socket_and_symlink_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            sock = os.path.join(tmp, "agent.sock")
            with open(sock, "w") as fh:
                fh.write("no borrar")
            with self.assertRaises(OSError):
                agentd.make_server(sock)
            with open(sock) as fh:
                self.assertEqual(fh.read(), "no borrar")
            real = os.path.join(tmp, "real")
            os.makedirs(real)
            link = os.path.join(tmp, "linkdir")
            os.symlink(real, link)
            with self.assertRaises(OSError):
                agentd.make_server(os.path.join(link, "agent.sock"))

    def test_apparmor_covers_daemon_behavior(self):
        text = read(APPARMOR)
        for needle in ("network inet stream",
                       "/usr/share/applications/*.desktop r",
                       "/home/amnesia/.local/share/applications/*.desktop rw",
                       "/live/persistence/marock/** rw",
                       "/etc/modprobe.d/marock-*.conf rw",
                       "/etc/tor/torrc r",
                       "/run/tor/control.authcookie r",
                       "/proc/modules r",
                       "/proc/[0-9]*/mountinfo r",
                       "/live/persistence/TailsData_unlocked/"
                       "marock-duress.json.tmp.* rw",
                       "/tmp/marock-key-* rw",
                       "/usr/bin/curl ix", "/usr/bin/openssl ix",
                       "/usr/sbin/usbguard ix", "/usr/sbin/wipefs ix"):
            self.assertIn(needle, text)
        # Overbroad grants must stay gone.
        self.assertNotIn("/live/persistence/**", text)
        self.assertNotIn("/etc/tor/**", text)
        self.assertNotIn("deny /home/**", text)
        self.assertNotIn("__pycache__/*.pyc rw", text)

    def test_unit_home_and_capabilities_match_apparmor(self):
        # Regression (78/80): ProtectHome=yes masked the real home, so
        # appnet overrides landed in an ephemeral tmpfs GNOME never
        # sees; PrivateTmp=yes + PrivateMounts=no would propagate a
        # tmpfs over the host /tmp. Both stay off, AppArmor confines.
        unit = read(os.path.join(UNITS, "marock-agentd.service"))
        directives = {}
        for line in unit.splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, _, value = line.partition("=")
                directives.setdefault(key, []).append(value)
        self.assertEqual(directives["ProtectHome"], ["no"])
        self.assertEqual(directives["PrivateTmp"], ["no"])
        self.assertEqual(directives["PrivateMounts"], ["no"])
        # CapabilityBoundingSet must mirror the AppArmor capability
        # grants exactly -- neither layer may silently widen the other
        # (CAP_SETUID/CAP_SETGID were in the unit but not the profile).
        unit_caps = {c.removeprefix("CAP_").lower() for c in
                     directives["CapabilityBoundingSet"][0].split()}
        profile = read(APPARMOR)
        profile_caps = set(re.findall(r"^\s*capability\s+(\w+),",
                                      profile, re.M))
        self.assertEqual(unit_caps, profile_caps)
        self.assertNotIn("setuid", unit_caps)
        self.assertNotIn("setgid", unit_caps)
        # The only home paths AppArmor grants are the appnet override
        # subtree and the ~/Persistent bind target dir itself.
        home_grants = re.findall(r"^\s*(/home/\S+)\s+rw,",
                                 profile, re.M)
        self.assertEqual(sorted(home_grants), [
            "/home/amnesia/.local/",
            "/home/amnesia/.local/share/",
            "/home/amnesia/.local/share/applications/",
            "/home/amnesia/.local/share/applications/*.desktop",
            "/home/amnesia/.local/share/applications/"
            ".marock-override-*.tmp",
            "/home/amnesia/Identidades/",
            "/home/amnesia/Identidades/**",
            "/home/amnesia/Persistent/",
        ])



if __name__ == "__main__":
    unittest.main()
