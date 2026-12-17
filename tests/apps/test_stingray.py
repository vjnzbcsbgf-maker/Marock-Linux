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
        findings = stingray.analyze(aps)
        types = {(f["type"], f["severity"]) for f in findings}
        self.assertIn(("evil_twin", "critical"), types)
        self.assertIn(("weak_crypto", "medium"), types)
        self.assertIn(("hidden_ssid_clone", "medium"), types)
        self.assertEqual(findings[0]["severity"], "critical")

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
            types = {f["type"] for f in res["findings"]}
            self.assertIn("gateway_mac_changed", types)
            self.assertIn("rogue_dhcp", types)
            self.assertIn("lan_dns", types)
            self.assertFalse(res["ok"])
            self.assertEqual(res["connection"]["gateway_mac"],
                             "AA:BB:CC:DD:EE:01")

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
            self.assertTrue(any(
                f["type"] == "connected_evil_twin"
                and f["severity"] == "critical"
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


if __name__ == "__main__":
    unittest.main()
