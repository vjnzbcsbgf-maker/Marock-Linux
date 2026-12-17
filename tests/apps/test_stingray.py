# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests for Marock Anti-Stingray (stingray.py). Stdlib only, mocked."""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
sys.path.insert(0, os.path.join(
    ROOT, "apps", "rootfs", "usr", "local", "lib", "marock"))
import stingray  # noqa: E402

NMCLI_SCAN = (
    "CasaWiFi:AA\\:BB\\:CC\\:DD\\:EE\\:01:82:WPA2:6\n"
    "CasaWiFi:11\\:22\\:33\\:44\\:55\\:66:95:--:6\n"
    "Vecino:AA\\:BB\\:CC\\:00\\:00\\:02:40:WPA2:1\n"
    "Vieja:AA\\:BB\\:CC\\:00\\:00\\:03:30:WEP:11\n"
    ":AA\\:BB\\:CC\\:DD\\:EE\\:99:70:WPA2:6\n"
)

IW_SCAN = """BSS aa:bb:cc:dd:ee:01(on wlan0)
\tfreq: 2437
\tsignal: -42.00 dBm
\tSSID: CasaWiFi
\tRSN:\t * Version: 1
BSS 11:22:33:44:55:66(on wlan0)
\tfreq: 5180
\tsignal: -30.00 dBm
\tSSID: CasaWiFi
"""


def fake_runner_factory(mapping):
    def runner(cmd, input_bytes=None):
        key = " ".join(cmd)
        for prefix, resp in mapping.items():
            if key.startswith(prefix):
                return resp
        return (127, "", "not mocked: %s" % key)
    return runner


class ParseTests(unittest.TestCase):
    def test_nmcli_scan_escaped_bssid(self):
        aps = stingray.parse_nmcli_scan(NMCLI_SCAN)
        self.assertEqual(len(aps), 5)
        self.assertEqual(aps[0]["bssid"], "AA:BB:CC:DD:EE:01")
        self.assertEqual(aps[0]["security"], "WPA2")
        self.assertEqual(aps[1]["security"], "OPEN")
        self.assertTrue(aps[4]["hidden"])

    def test_iw_scan(self):
        aps = stingray.parse_iw_scan(IW_SCAN)
        self.assertEqual(len(aps), 2)
        self.assertEqual(aps[0]["channel"], 6)
        self.assertEqual(aps[0]["security"], "WPA2")
        self.assertEqual(aps[1]["channel"], 36)
        self.assertEqual(aps[1]["security"], "OPEN")
        self.assertGreater(aps[0]["signal"], 0)

    def test_arp_and_resolv_and_dhcp(self):
        arp = stingray.parse_arp_table(
            "IP address HW type Flags HW address Mask Device\n"
            "192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:01 * wlan0\n"
            "192.168.1.9 0x1 0x0 00:00:00:00:00:00 * wlan0\n")
        self.assertEqual(arp, {"192.168.1.1": "AA:BB:CC:DD:EE:01"})
        self.assertEqual(
            stingray.parse_resolv_conf(
                "# c\nnameserver 192.168.1.1\nnameserver 127.0.0.1\n"),
            ["192.168.1.1", "127.0.0.1"])
        opts = stingray.parse_dhcp_options(
            "DHCP4.OPTION[1]:dhcp_server_identifier = 192.168.1.1\n")
        self.assertEqual(opts.get("dhcp_server_identifier"),
                         "192.168.1.1")


class AnalyzeTests(unittest.TestCase):
    def test_evil_twin_open_clone_critical(self):
        aps = stingray.parse_nmcli_scan(NMCLI_SCAN)
        # Unpinned open+secured dual SSID can be a legit guest portal:
        # high, not critical. Pinned trusted SSID: critical.
        findings = stingray.analyze(aps)
        types = {(f["type"], f["severity"]) for f in findings}
        self.assertIn(("evil_twin", "high"), types)
        self.assertIn(("weak_crypto", "medium"), types)
        self.assertNotIn(("hidden_ssid_clone", "medium"), types)
        pinned = stingray.analyze(
            aps, pinned={"CasaWiFi": {"bssid": "AA:BB:CC:DD:EE:01",
                                      "security": "WPA2"}})
        self.assertIn(("evil_twin", "critical"),
                      {(f["type"], f["severity"]) for f in pinned})
        self.assertEqual(pinned[0]["severity"], "critical")

    def test_pinned_bssid_mismatch_and_security_change(self):
        aps = stingray.parse_nmcli_scan(NMCLI_SCAN)
        pins = {"CasaWiFi": {"bssid": "AA:BB:CC:DD:EE:01",
                             "security": "WPA2"}}
        findings = stingray.analyze(aps, pinned=pins)
        self.assertTrue(any(f["type"] == "bssid_not_pinned"
                            and f["bssid"] == "11:22:33:44:55:66"
                            for f in findings))
        aps2 = [dict(aps[0], security="OPEN")]
        findings2 = stingray.analyze(aps2, pinned=pins)
        self.assertTrue(any(f["type"] == "security_changed"
                            and f["severity"] == "critical"
                            for f in findings2))

    def test_clean_environment_no_serious(self):
        aps = [{"ssid": "Casa", "bssid": "AA:BB:CC:DD:EE:01",
                "signal": 80, "security": "WPA2", "channel": 6,
                "hidden": False}]
        findings = stingray.analyze(aps)
        self.assertEqual(findings, [])


class PinTests(unittest.TestCase):
    def test_pin_unpin_roundtrip_0600(self):
        with tempfile.TemporaryDirectory() as td:
            pins_path = os.path.join(td, "pins.json")
            aps = stingray.parse_nmcli_scan(NMCLI_SCAN)
            res = stingray.pin_ssid("Vecino", aps=aps,
                                    pins_path=pins_path,
                                    persistence_path=os.path.join(
                                        td, "nope", "pins.json"))
            self.assertTrue(res["ok"])
            self.assertEqual(res["pin"]["bssid"], "AA:BB:CC:00:00:02")
            self.assertEqual(oct(os.stat(pins_path).st_mode)[-3:], "600")
            self.assertIn("Vecino", stingray.list_pins(pins_path))
            res = stingray.unpin_ssid("Vecino", pins_path=pins_path,
                                      persistence_path=os.path.join(
                                          td, "nope", "pins.json"))
            self.assertTrue(res["existed"])
            self.assertEqual(stingray.list_pins(pins_path), {})

    def test_pin_unknown_ssid_refused(self):
        with tempfile.TemporaryDirectory() as td:
            res = stingray.pin_ssid(
                "NoExiste", aps=[],
                pins_path=os.path.join(td, "p.json"),
                persistence_path=os.path.join(td, "x", "p.json"))
            self.assertFalse(res["ok"])


def connected_runner(gateway_mac_line, dhcp="192.168.1.1"):
    return fake_runner_factory({
        "nmcli -t -f DEVICE,TYPE,STATE,CONNECTION":
            (0, "wlan0:wifi:connected:CasaWiFi\n", ""),
        "nmcli -t -f IN-USE,SSID,BSSID,SIGNAL,SECURITY":
            (0, "*:CasaWiFi:AA\\:BB\\:CC\\:DD\\:EE\\:01:82:WPA2\n", ""),
        "nmcli -t -f IP4.GATEWAY,IP4.DNS,DHCP4.OPTION":
            (0, "IP4.GATEWAY:192.168.1.1\n"
                "IP4.DNS[1]:192.168.1.1\n"
                "DHCP4.OPTION[1]:dhcp_server_identifier = %s\n" % dhcp,
             ""),
        "nmcli -t -f SSID,BSSID,SIGNAL,SECURITY,CHAN":
            (0, "CasaWiFi:AA\\:BB\\:CC\\:DD\\:EE\\:01:82:WPA2:6\n", ""),
    })


class GuardCheckTests(unittest.TestCase):
    def _paths(self, td):
        arp = os.path.join(td, "arp")
        with open(arp, "w") as fh:
            fh.write("IP address HW type Flags HW address Mask Device\n"
                     "192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:01 * wlan0\n")
        resolv = os.path.join(td, "resolv.conf")
        with open(resolv, "w") as fh:
            fh.write("nameserver 192.168.1.1\n")
        mode = os.path.join(td, "mode")
        with open(mode, "w") as fh:
            fh.write("secure\n")
        cmdline = os.path.join(td, "cmdline")
        with open(cmdline, "w") as fh:
            fh.write("BOOT_IMAGE=/live/vmlinuz marock.mode=secure\n")
        return arp, resolv, mode, cmdline

    def test_gateway_mac_change_and_lan_dns(self):
        with tempfile.TemporaryDirectory() as td:
            arp, resolv, mode, cmdline = self._paths(td)
            state = os.path.join(td, "state.json")
            with open(state, "w") as fh:
                json.dump({"CasaWiFi|AA:BB:CC:DD:EE:01": {
                    "gateway_mac": "11:22:33:44:55:66",
                    "dhcp_server": "192.168.1.254"}}, fh)
            res = stingray.guard_check(
                runner=connected_runner(None),
                pins_path=os.path.join(td, "pins.json"),
                state_path=state, arp_path=arp, resolv_path=resolv,
                firewall_mode_path=mode, proc_cmdline=cmdline)
            # First sighting: unconfirmed (router reboot/failover is
            # common), LAN DNS is informational. No high/critical.
            types = {f["type"] for f in res["findings"]}
            self.assertIn("gateway_mac_changed_unconfirmed", types)
            self.assertIn("rogue_dhcp_unconfirmed", types)
            self.assertIn("lan_dns", types)
            self.assertTrue(res["ok"], res["findings"])
            self.assertEqual(res["connection"]["gateway_mac"],
                             "AA:BB:CC:DD:EE:01")
            # Second consecutive sighting confirms and escalates.
            res2 = stingray.guard_check(
                runner=connected_runner(None),
                pins_path=os.path.join(td, "pins.json"),
                state_path=state, arp_path=arp, resolv_path=resolv,
                firewall_mode_path=mode, proc_cmdline=cmdline)
            types2 = {(f["type"], f["severity"])
                      for f in res2["findings"]}
            self.assertIn(("gateway_mac_changed", "critical"), types2)
            self.assertIn(("rogue_dhcp", "high"), types2)
            self.assertFalse(res2["ok"])

    def test_connected_evil_twin_vs_pin(self):
        with tempfile.TemporaryDirectory() as td:
            arp, resolv, mode, cmdline = self._paths(td)
            pins = os.path.join(td, "pins.json")
            with open(pins, "w") as fh:
                json.dump({"CasaWiFi": {"bssid": "99:88:77:66:55:44",
                                        "security": "WPA2"}}, fh)
            res = stingray.guard_check(
                runner=connected_runner(None), pins_path=pins,
                state_path=os.path.join(td, "state.json"),
                arp_path=arp, resolv_path=resolv,
                firewall_mode_path=mode, proc_cmdline=cmdline)
            # Unknown BSSID but same WPA2 security: likely a new mesh
            # node. Medium warning, NOT critical auto-disconnect.
            self.assertTrue(any(
                f["type"] == "connected_unpinned_bssid"
                and f["severity"] == "medium"
                for f in res["findings"]))
            self.assertFalse(any(
                f["type"] == "connected_evil_twin"
                for f in res["findings"]))


class CellularTests(unittest.TestCase):
    def test_status_and_kill(self):
        with tempfile.TemporaryDirectory() as td:
            modules = os.path.join(td, "modules")
            with open(modules, "w") as fh:
                fh.write("qmi_wwan 16384 0 - Live 0x0\n"
                         "ath10k_pci 40960 0 - Live 0x0\n")
            conf = os.path.join(td, "marock-cellular.conf")
            with open(conf, "w") as fh:
                fh.write("blacklist qmi_wwan\n")
            runner = fake_runner_factory({
                "rfkill list wwan": (0, "0: phy0: Wireless LAN\n"
                                        "Soft blocked: no\n", ""),
                "mmcli -L": (0, "/org/freedesktop/ModemManager1/"
                                "Modem/0 [Quectel]\n", ""),
                "lsusb": (0, "Bus 001 Device 004: ID 2c7c:0125 "
                             "Quectel Wireless Modem\n", ""),
                "rfkill block wwan": (0, "", ""),
                "systemctl mask": (0, "", ""),
                "modprobe -r qmi_wwan": (0, "", ""),
            })
            st = stingray.cellular_status(runner=runner,
                                          cellular_conf=conf,
                                          proc_modules=modules)
            self.assertTrue(st["blacklist_present"])
            self.assertEqual(st["loaded_cellular_modules"], ["qmi_wwan"])
            self.assertTrue(st["attack_surface_open"])
            kill = stingray.cellular_kill(runner=runner,
                                          proc_modules=modules)
            self.assertTrue(kill["ok"], kill)
            self.assertTrue(any("rfkill" in a for a in kill["actions"]))


class ConfigAndHandleTests(unittest.TestCase):
    def test_guard_config_defaults_and_set(self):
        with tempfile.TemporaryDirectory() as td:
            conf = os.path.join(td, "stingray.conf")
            self.assertEqual(stingray.guard_config(conf),
                             {"enabled": True, "autodisconnect": True})
            res = stingray.guard_set(enabled=False, conf_path=conf)
            self.assertFalse(res["config"]["enabled"])
            self.assertTrue(res["config"]["autodisconnect"])

    def test_handle_unknown_action(self):
        res = stingray.handle("nope")
        self.assertFalse(res["ok"])

    def test_handle_scan_with_mock(self):
        runner = fake_runner_factory({
            "nmcli -t -f SSID": (0, NMCLI_SCAN, "")})
        res = stingray.handle("stingray_scan", runner=runner)
        self.assertTrue(res["ok"])
        self.assertTrue(any(f["type"] == "evil_twin"
                            for f in res["data"]["findings"]))



class SecurityRegressionTests(unittest.TestCase):
    def test_ssid_control_and_escape_sanitized(self):
        aps = stingray.parse_nmcli_scan(
            "Evil\x1b[2J\x07Net:AA\\:BB\\:CC\\:DD\\:EE\\:01:82:"
            "WPA2:6\n"
            "Bad:ZZ\\:BB\\:CC\\:DD\\:EE\\:02:82:WPA2:6\n"
            "Over:AA\\:BB\\:CC\\:DD\\:EE\\:03:9999:WPA2:9999\n")
        self.assertEqual(len(aps), 2)  # invalid BSSID dropped
        self.assertNotIn("\x1b", aps[0]["ssid"])
        self.assertNotIn("\x07", aps[0]["ssid"])
        self.assertEqual(aps[1]["signal"], 100)
        self.assertLessEqual(aps[1]["channel"], 233)
        findings = stingray.analyze(aps)
        for f in findings:
            self.assertNotIn("\x1b", f["detail_es"] + f["ssid"])

    def test_unknown_security_not_echoed(self):
        self.assertEqual(stingray._norm_security("<b>evil</b>"),
                         "UNKNOWN")
        aps = [{"ssid": "X", "bssid": "AA:BB:CC:DD:EE:01",
                "signal": 50, "security": "\x1b[31mPWN",
                "channel": 6, "hidden": False}]
        for f in stingray.analyze(aps):
            self.assertNotIn("\x1b", f["detail_es"])

    def test_analyze_malformed_and_flood_capped(self):
        aps = [None, "x", {"ssid": "y"}, {"bssid": "nope"}]
        aps += [{"ssid": "Net%d" % i,
                 "bssid": "AA:BB:CC:DD:%02X:%02X" % (i >> 8, i & 255),
                 "signal": 50, "security": "OPEN", "channel": 6,
                 "hidden": False} for i in range(2000)]
        findings = stingray.analyze(aps)  # must not crash or flood
        self.assertLessEqual(len(findings), stingray._MAX_FINDINGS)

    def test_pin_file_corrupt_huge_and_hostile(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "pins.json")
            with open(path, "w") as fh:
                fh.write("[" * 100000)  # deep nesting / corrupt
            self.assertEqual(stingray.list_pins(path), {})
            with open(path, "w") as fh:
                json.dump({"Casa": {"bssid": "AA:BB:CC:DD:EE:01",
                                    "security": "\x1b[31mWPA2"},
                           "Evil\x1bNet": "not-a-dict",
                           "Bad": {"bssid": "x; rm -rf"},
                           "Num": 42}, fh)
            pins = stingray.list_pins(path)
            self.assertEqual(list(pins), ["Casa"])
            self.assertNotIn("\x1b", pins["Casa"]["security"])
            with open(path, "wb") as fh:
                fh.write(b" " * (stingray._MAX_JSON_BYTES + 1))
            self.assertEqual(stingray.list_pins(path), {})

    def test_pin_write_symlink_tmp_not_followed(self):
        with tempfile.TemporaryDirectory() as td:
            pins_path = os.path.join(td, "pins.json")
            victim = os.path.join(td, "victim")
            with open(victim, "w") as fh:
                fh.write("original")
            os.symlink(victim, pins_path + ".tmp")
            aps = stingray.parse_nmcli_scan(NMCLI_SCAN)
            res = stingray.pin_ssid(
                "Vecino", aps=aps, pins_path=pins_path,
                persistence_path=os.path.join(td, "no", "p.json"))
            self.assertTrue(res["ok"], res)
            with open(victim) as fh:
                self.assertEqual(fh.read(), "original")

    def test_pin_twin_present_warns(self):
        with tempfile.TemporaryDirectory() as td:
            aps = stingray.parse_nmcli_scan(NMCLI_SCAN)
            res = stingray.pin_ssid(
                "CasaWiFi", aps=aps,
                pins_path=os.path.join(td, "p.json"),
                persistence_path=os.path.join(td, "no", "p.json"))
            self.assertTrue(res["ok"])
            self.assertIn("evil twin", res["warning"])

    def test_guard_set_strict_bool(self):
        with tempfile.TemporaryDirectory() as td:
            conf = os.path.join(td, "c.json")
            # bool("false") is True: string must not enable anything.
            res = stingray.guard_set(enabled="false", conf_path=conf)
            self.assertFalse(res["ok"])
            res = stingray.handle(
                "stingray_guard_set", {"enabled": "false"})
            self.assertFalse(res["ok"])

    def test_disconnect_device_option_injection(self):
        calls = []
        res = stingray.disconnect_wifi(
            runner=lambda cmd, input_bytes=None:
                calls.append(cmd) or (0, "", ""),
            device="--help")
        self.assertFalse(res["ok"])
        self.assertEqual(calls, [])
        res = stingray.disconnect_wifi(
            runner=lambda cmd, input_bytes=None:
                calls.append(cmd) or (0, "", ""),
            device="wlan0")
        self.assertTrue(res["ok"])
        self.assertEqual(calls[0][-1], "wlan0")

    def test_handle_bad_params(self):
        self.assertFalse(stingray.handle("stingray_pin", "x")["ok"])
        self.assertFalse(stingray.handle(
            "stingray_pin", {"ssid": ["Casa"]})["ok"])


class FalsePositiveTests(unittest.TestCase):
    """Mesh / transition-mode / enterprise deployments must not alert
    like an evil twin (alert fatigue kills the real signal)."""

    def ap(self, ssid, bssid, signal, security, channel=6):
        return {"ssid": ssid, "bssid": bssid, "signal": signal,
                "security": security, "channel": channel,
                "hidden": not ssid}

    def test_wpa2_wpa3_transition_mesh_not_evil_twin(self):
        aps = [self.ap("Casa", "AA:BB:CC:DD:EE:01", 90, "WPA2", 6),
               self.ap("Casa", "AA:BB:CC:DD:EE:02", 85, "WPA3", 36),
               self.ap("Casa", "AA:BB:CC:DD:EE:03", 30, "WPA2", 1)]
        findings = stingray.analyze(aps)
        serious = [f for f in findings
                   if f["severity"] in ("high", "critical", "medium")]
        self.assertEqual(serious, [], findings)

    def test_mesh_pin_covers_all_nodes(self):
        aps = [self.ap("Casa", "AA:BB:CC:DD:EE:01", 90, "WPA2"),
               self.ap("Casa", "AA:BB:CC:DD:EE:02", 70, "WPA2", 36),
               self.ap("Casa", "11:22:33:44:55:66", 99, "OPEN")]
        with tempfile.TemporaryDirectory() as td:
            res = stingray.pin_ssid(
                "Casa", aps=aps, pins_path=os.path.join(td, "p.json"),
                persistence_path=os.path.join(td, "x", "p.json"))
            self.assertTrue(res["ok"])
            # Open twin (strongest!) is NOT pinned; both mesh nodes are.
            self.assertEqual(set(res["pin"]["bssids"]),
                             {"AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"})
            pins = stingray.list_pins(os.path.join(td, "p.json"))
            findings = stingray.analyze(aps[:2], pinned=pins)
            self.assertEqual(
                [f for f in findings
                 if f["type"] == "bssid_not_pinned"], [])

    def test_iw_privacy_capability_is_not_wep(self):
        text = ("BSS aa:bb:cc:dd:ee:01(on wlan0)\n"
                "\tfreq: 2437\n\tsignal: -42.00 dBm\n"
                "\tcapability: ESS Privacy ShortSlotTime (0x0411)\n"
                "\tSSID: Casa\n\tRSN:\t * Version: 1\n"
                "BSS aa:bb:cc:dd:ee:02(on wlan0)\n"
                "\tfreq: 2412\n\tsignal: -60.00 dBm\n"
                "\tcapability: ESS Privacy (0x0011)\n"
                "\tSSID: Vieja\n")
        aps = stingray.parse_iw_scan(text)
        self.assertEqual(aps[0]["security"], "WPA2")
        self.assertEqual(aps[1]["security"], "WEP")

    def test_nm_conf_mac_randomization_always(self):
        path = os.path.join(
            ROOT, "apps/rootfs/etc/NetworkManager/conf.d/"
                  "99-marock-wifi.conf")
        with open(path, encoding="utf-8") as fh:
            conf = fh.read()
        # NM enum: 1 = never randomize, 2 = always.
        self.assertIn("wifi.mac-address-randomization=2", conf)
        self.assertNotIn("wifi.mac-address-randomization=1", conf)

    def test_cellular_kill_no_device_is_ok(self):
        runner = fake_runner_factory({
            "rfkill block wwan": (1, "", "rfkill: No such device"),
            "systemctl mask": (1, "", "Unit ModemManager.service "
                                      "not found."),
        })
        with tempfile.TemporaryDirectory() as td:
            modules = os.path.join(td, "modules")
            with open(modules, "w") as fh:
                fh.write("ath10k_pci 1 0 - Live 0x0\n")
            res = stingray.cellular_kill(runner=runner,
                                         proc_modules=modules)
            self.assertTrue(res["ok"], res)


class GuardDisconnectGatingTests(unittest.TestCase):
    """marock-stingray-guard: attacker AP must not force disconnect."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        path = os.path.join(ROOT, "apps/rootfs/usr/local/sbin/"
                                  "marock-stingray-guard")
        spec = importlib.util.spec_from_loader(
            "stingray_guard", loader=None)
        cls.guard = importlib.util.module_from_spec(spec)
        with open(path, encoding="utf-8") as fh:
            code = fh.read()
        # Do not run main(); module import only defines helpers.
        exec(compile(code.replace('if __name__ == "__main__":',
                                  'if False:'), path, "exec"),
             cls.guard.__dict__)

    def finding(self, ftype, bssid):
        return {"type": ftype, "severity": "critical", "ssid": "Casa",
                "bssid": bssid, "detail_es": "x"}

    def test_seen_only_spoofed_ap_cannot_disconnect(self):
        # security_changed about a spoofed pinned BSSID merely seen in
        # a scan (not the joined AP) = classic forced-disconnect DoS.
        conn = {"bssid": "AA:BB:CC:DD:EE:01", "device": "wlan0"}
        findings = [self.finding("security_changed",
                                 "11:22:33:44:55:66")]
        ready, pending = self.guard.disconnect_candidates(
            findings, conn, {})
        self.assertEqual(ready, [])
        ready, _ = self.guard.disconnect_candidates(
            findings, conn, pending)
        self.assertEqual(ready, [])

    def test_joined_transient_needs_two_cycles(self):
        # security_changed is scan-based and needs guard-level
        # confirmation; gateway/DHCP are confirmed inside
        # stingray.guard_check() across two sightings instead.
        conn = {"bssid": "AA:BB:CC:DD:EE:01", "device": "wlan0"}
        findings = [self.finding("security_changed",
                                 "AA:BB:CC:DD:EE:01")]
        ready, pending = self.guard.disconnect_candidates(
            findings, conn, {})
        self.assertEqual(ready, [])  # one spoofed ARP reply: no-op
        ready, _ = self.guard.disconnect_candidates(
            findings, conn, pending)
        self.assertEqual(len(ready), 1)

    def test_connected_evil_twin_immediate(self):
        conn = {"bssid": "11:22:33:44:55:66", "device": "wlan0"}
        findings = [self.finding("connected_evil_twin",
                                 "11:22:33:44:55:66")]
        ready, _ = self.guard.disconnect_candidates(findings, conn, {})
        self.assertEqual(len(ready), 1)

    def test_notify_markup_and_log_controls(self):
        # Notification delivery moved to the unified notify helper;
        # the markup/option-injection guards live there now.
        src_path = os.path.join(
            ROOT, "apps/rootfs/usr/local/lib/marock/notify.py")
        with open(src_path, encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("html.escape", src)
        self.assertIn('"notify-send"', src)
        self.assertIn('"-u", urgency, "--"', src)
        guard_path = os.path.join(
            ROOT, "apps/rootfs/usr/local/sbin/marock-stingray-guard")
        with open(guard_path, encoding="utf-8") as fh:
            guard = fh.read()
        self.assertNotIn('ALERTS_PATH + ".tmp"', guard)

if __name__ == "__main__":
    unittest.main()
