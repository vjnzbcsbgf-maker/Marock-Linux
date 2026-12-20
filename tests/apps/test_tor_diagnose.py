# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests for marock-tor-diagnose: redacción, reloj y bootstrap.

El informe está pensado para pegarse en un chat/issue cuando «Tor no
conecta», así que la propiedad central es que NADA sensible salga:
ni IPs de guard/bridge, ni huellas, ni cert=, ni direcciones onion,
ni rutas de home, ni SSID. Y lo desconocido se dice desconocido:
bootstrap sin dato o reloj sin sincronizar nunca cuentan como «bien».

Sin red, sin agente, sin systemd: parsers puros + build_report con
fixtures envenenadas + --help en subproceso.
"""
import datetime
import importlib.util
import json
import os
import subprocess
import sys
import time
import unittest
from importlib.machinery import SourceFileLoader

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOL = os.path.join(ROOT, "apps/rootfs/usr/local/bin/marock-tor-diagnose")

FP = "0123456789ABCDEF0123456789ABCDEF01234567"          # 40 hex
COOKIE = "ab" * 32                                       # 64 hex
ONION = "z" * 20 + "q7x2mk9w" + "y" * 28 + ".onion"     # v3, no-hex
BRIDGE_LINE = ("Bridge obfs4 192.0.2.1:443 " + FP +
               " cert=abcDEF123456 iat-mode=0")
SECRETS = ("192.0.2.1", "192.0.2.10", "2001:db8", FP, "abcDEF123456",
           COOKIE, ONION, "mario@example.com", "/home/mario",
           "MiWiFiCasa", "snowflake-broker.example")


def load_tool():
    loader = SourceFileLoader("marock_tor_diagnose", TOOL)
    spec = importlib.util.spec_from_loader("marock_tor_diagnose", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


diag = load_tool()


def clean_agent(percent=100, tag="done"):
    return {
        "status": {"tor_active": True, "firewall_mode": "secure",
                   "boot_mode": "secure"},
        "tor_status": {
            "running": True, "version": "0.4.9.18",
            "bootstrap_percent": percent,
            "bootstrap": ("NOTICE BOOTSTRAP PROGRESS=%d TAG=%s "
                          'SUMMARY="Done"' % (percent, tag)),
            "built_circuits": 3, "circuit_count": 4},
        "tor_isp_status": {"bridges_in_use": False,
                           "use_bridges": False,
                           "runtime_bridge_lines": 0,
                           "configured_bridge_modes": []},
        "killswitch_status": {"enabled": True, "triggered": False},
        "antichupon_stats": {"nft_available": True,
                             "firewall_mode": "secure"},
    }


def clean_local(**overrides):
    local = {
        "tor_service": True,
        "firewall_mode": "secure",
        "bridges": {"bridge_lines": 0, "transports": [],
                    "use_bridges": False,
                    "has_transport_plugin": False},
        "dns": {"nameservers": 1, "loopback": 1, "non_loopback": 0,
                "all_loopback": True, "has_search_domain": False},
        "timesync_active": True,
    }
    local.update(overrides)
    return local


CLOCK = {"utc": "2026-12-19 23:00:00 UTC",
         "local": "2026-12-19 16:00:00", "utc_offset": "-07:00",
         "timezone": "MST", "uptime_seconds": 3600}


class TestRedact(unittest.TestCase):
    def assert_redacted(self, text, *secrets):
        out = diag.redact(text)
        for secret in secrets:
            self.assertNotIn(secret, out, "%r leaked in %r" % (secret, out))
        return out

    def test_ipv4_with_and_without_port(self):
        self.assert_redacted("guard 192.0.2.10:9001 exit 198.51.100.20",
                             "192.0.2.10", "198.51.100.20", ":9001")

    def test_ipv6_full_compressed_and_bracketed(self):
        self.assert_redacted(
            "v6 2001:db8:85a3::8a2e:370:7334 [2001:db8::1]:443",
            "2001:db8", "7334", ":443")

    def test_bridge_line_never_survives(self):
        out = self.assert_redacted(BRIDGE_LINE, "192.0.2.1", FP,
                                   "abcDEF123456", "iat-mode=0")
        self.assertIn("obfs4", out)  # transporte sí se puede nombrar

    def test_fingerprint_and_long_hex_cookie(self):
        self.assert_redacted("relay $%s cookie %s" % (FP, COOKIE),
                             FP, COOKIE)

    def test_kv_secrets(self):
        self.assert_redacted(
            "cert=abc auth=xyz token=t0k3n password=hunter2 secret=s3cr3t",
            "abc", "xyz", "t0k3n", "hunter2", "s3cr3t")

    def test_onion_email_home_and_ssid(self):
        # Tokens largos no-hex (onion v3 es base32) y datos de la
        # persona/LAN tampoco pueden salir en un reporte pegable.
        self.assert_redacted(
            "onion %s mail mario@example.com home /home/mario/secreto "
            "ssid=MiWiFiCasa url=https://snowflake-broker.example/ "
            "fronts=snowflake-broker.example" % ONION,
            ONION, "mario@example.com", "/home/mario", "MiWiFiCasa",
            "snowflake-broker.example")

    def test_control_and_ansi_injection_stripped(self):
        out = diag.redact("\x1b[31mrojo\x1b[0m\nlínea falsa\x07\tfin")
        for bad in ("\x1b", "\n", "\x07", "\t"):
            self.assertNotIn(bad, out)
        self.assertIn("rojo", out)

    def test_useful_bootstrap_tokens_preserved(self):
        out = diag.redact("PROGRESS=40 TAG=loading_keys")
        self.assertIn("PROGRESS=40", out)
        self.assertIn("TAG=loading_keys", out)

    def test_none_cap_and_idempotent(self):
        self.assertIsNone(diag.redact(None))
        out = diag.redact("palabra " * 500)
        self.assertLessEqual(len(out), 201)
        once = diag.redact(BRIDGE_LINE + " 192.0.2.10")
        self.assertEqual(diag.redact(once), once)


class TestBootstrapParsing(unittest.TestCase):
    def test_progress_and_tag(self):
        parsed = diag.parse_bootstrap(
            'NOTICE BOOTSTRAP PROGRESS=85 TAG=handshake '
            'SUMMARY="Handshake with a relay"')
        self.assertEqual(parsed, {"percent": 85, "tag": "handshake"})

    def test_hostaddr_and_summary_never_extracted(self):
        parsed = diag.parse_bootstrap(
            "NOTICE BOOTSTRAP PROGRESS=40 TAG=loading_keys "
            "HOSTADDR=192.0.2.5:443 WARNING=\"bridge 192.0.2.1 caído\"")
        self.assertEqual(parsed["percent"], 40)
        self.assertNotIn("192.0.2", json.dumps(parsed))

    def test_out_of_range_is_unknown_not_clamped(self):
        # PROGRESS=150 no es «100% bien»: es un dato inválido.
        self.assertIsNone(diag.parse_bootstrap(
            "PROGRESS=150 TAG=done")["percent"])
        self.assertEqual(diag.parse_bootstrap(
            "PROGRESS=0 TAG=starting")["percent"], 0)
        self.assertEqual(diag.parse_bootstrap(
            "PROGRESS=100 TAG=done")["percent"], 100)

    def test_malformed_and_injected_tag(self):
        for raw in (None, "", "sin datos", "PROGRESS= TAG=",
                    "PROGRESS=40 TAG=Bad-Tag!", "PROGRESS=40 TAG=" + "a" * 64):
            parsed = diag.parse_bootstrap(raw)
            self.assertTrue(parsed["percent"] in (None, 40), raw)
            if "TAG=" in str(raw) and "loading" not in str(raw):
                self.assertIsNone(parsed["tag"], raw)

    def test_stuck_bootstrap_is_a_finding_and_exit_1(self):
        report = diag.build_report(agent=clean_agent(40, "loading_keys"),
                                   local=clean_local(), clock=CLOCK)
        self.assertEqual(report["tor"]["bootstrap_percent"], 40)
        self.assertEqual(report["tor"]["bootstrap_tag"], "loading_keys")
        self.assertTrue(any("40%" in f and "loading_keys" in f
                            for f in report["findings"]),
                        report["findings"])
        self.assertEqual(diag.exit_code(report), 1)

    def test_complete_bootstrap_clean_report_exit_0(self):
        report = diag.build_report(agent=clean_agent(100),
                                   local=clean_local(), clock=CLOCK)
        self.assertEqual(report["findings"], [])
        self.assertEqual(diag.exit_code(report), 0)

    def test_unknown_bootstrap_is_not_ok(self):
        agent = clean_agent()
        agent["tor_status"] = {"running": True, "version": "0.4.9.18"}
        report = diag.build_report(agent=agent, local=clean_local(),
                                   clock=CLOCK)
        self.assertIsNone(report["tor"]["bootstrap_percent"])
        self.assertTrue(any("Bootstrap desconocido" in f
                            for f in report["findings"]))
        self.assertEqual(diag.exit_code(report), 1)
        self.assertIn("Bootstrap:       desconocido",
                      diag.format_text(report))

    def test_percent_fallbacks_from_isp_and_killswitch(self):
        agent = clean_agent()
        agent["tor_status"] = {"running": True}
        agent["tor_isp_status"]["bootstrap_percent"] = 55
        report = diag.build_report(agent=agent, local=clean_local(),
                                   clock=CLOCK)
        self.assertEqual(report["tor"]["bootstrap_percent"], 55)


class TestClockSkew(unittest.TestCase):
    def setUp(self):
        self.old_tz = os.environ.get("TZ")
        self.addCleanup(self._restore_tz)

    def _restore_tz(self):
        if self.old_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = self.old_tz
        if hasattr(time, "tzset"):
            time.tzset()

    def set_tz(self, tz):
        os.environ["TZ"] = tz
        time.tzset()

    @unittest.skipUnless(hasattr(time, "tzset"), "sin tzset")
    def test_utc_and_local_offset_consistent(self):
        # Reloj desfasado por zona mal puesta es la causa clásica de
        # «Tor no conecta»: UTC, local y offset deben cuadrar entre sí.
        self.set_tz("EST5")  # POSIX: UTC-5 fijo, sin DST
        now = datetime.datetime(2026, 12, 19, 23, 0, 0,
                                tzinfo=datetime.timezone.utc)
        info = diag.clock_info(now=now, uptime_text="12345.67 999.0")
        self.assertEqual(info["utc"], "2026-12-19 23:00:00 UTC")
        self.assertEqual(info["local"], "2026-12-19 18:00:00")
        self.assertEqual(info["utc_offset"], "-05:00")
        self.assertEqual(info["uptime_seconds"], 12345)

    @unittest.skipUnless(hasattr(time, "tzset"), "sin tzset")
    def test_positive_offset_sign(self):
        self.set_tz("XXX-2")  # POSIX invierte el signo: UTC+2
        now = datetime.datetime(2026, 12, 19, 23, 0, 0,
                                tzinfo=datetime.timezone.utc)
        info = diag.clock_info(now=now, uptime_text="60 60")
        self.assertEqual(info["utc_offset"], "+02:00")
        self.assertEqual(info["local"], "2026-12-20 01:00:00")

    def test_garbage_uptime_is_unknown(self):
        now = datetime.datetime(2026, 12, 19, tzinfo=datetime.timezone.utc)
        for text in ("basura", "", None):
            info = diag.clock_info(now=now, uptime_text=text)
            if text:
                self.assertIsNone(info["uptime_seconds"], text)

    def test_unsynced_clock_is_a_finding(self):
        # Sin sincronía, un skew grande impide el bootstrap: debe
        # salir como hallazgo, no solo como línea informativa.
        for synced in (False, None):
            # Bootstrap 100%: el hallazgo debe ser del reloj, no
            # colarse por el «revisa hora» del bootstrap incompleto.
            report = diag.build_report(
                agent=clean_agent(100),
                local=clean_local(timesync_active=synced), clock=CLOCK)
            self.assertTrue(
                any("hora" in f.lower() or "reloj" in f.lower()
                    for f in report["findings"]),
                "timesync=%r sin hallazgo de reloj: %r"
                % (synced, report["findings"]))

    def test_text_shows_clock_and_never_claims_it_correct(self):
        report = diag.build_report(
            agent=clean_agent(40, "loading_keys"),
            local=clean_local(timesync_active=False), clock=CLOCK)
        text = diag.format_text(report)
        self.assertIn("2026-12-19 23:00:00 UTC", text)
        self.assertIn("UTC-07:00", text)
        self.assertIn("Sincronía hora:  no", text)
        self.assertNotIn("hora correcta", text.lower())


class TestReportRedactionEndToEnd(unittest.TestCase):
    def test_poisoned_agent_data_never_reaches_report(self):
        agent = clean_agent(40, "loading_keys")
        agent["tor_status"].update({
            "bootstrap": ("NOTICE BOOTSTRAP PROGRESS=40 "
                          "TAG=loading_keys HOSTADDR=192.0.2.10:9001 "
                          'WARNING="bridge %s"' % BRIDGE_LINE),
            "version": "0.4.9.18;rm -rf",          # no allowlist
            "guard_countries": ["MX"], "exit_countries": ["MX"],
            "bridge_address": "192.0.2.1:443", "fingerprint": FP,
            "onion": ONION, "contact": "mario@example.com",
            "home": "/home/mario", "ssid": "MiWiFiCasa",
            "cookie": COOKIE,
            "snowflake_url": "https://snowflake-broker.example/",
        })
        agent["tor_isp_status"].update({
            "bridges_in_use": True, "use_bridges": True,
            "runtime_bridge_lines": 1,
            "runtime_bridge_modes": ["obfs4", "192.0.2.1:443"],
            "warnings": [BRIDGE_LINE]})
        report = diag.build_report(agent=agent, local=clean_local(),
                                   clock=CLOCK)
        blob = json.dumps(report, ensure_ascii=False) \
            + diag.format_text(report)
        for secret in SECRETS + (":9001", "rm -rf"):
            self.assertNotIn(secret, blob, "%r leaked" % secret)
        self.assertIn("obfs4", report["bridges"]["transports"])
        self.assertIsNone(report["tor"]["version"])


class TestArtifact(unittest.TestCase):
    def test_help_without_network_or_gtk(self):
        proc = subprocess.run([sys.executable, TOOL, "--help"],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("marock-tor-diagnose", proc.stdout)
        self.assertIn("--json", proc.stdout)

    def test_executable_shebang_spdx_and_no_network_clients(self):
        self.assertTrue(os.access(TOOL, os.X_OK))
        with open(TOOL, encoding="utf-8") as fh:
            text = fh.read()
        self.assertTrue(text.startswith("#!/usr/bin/python3 -I"))
        self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", text)
        # Diagnóstico local: solo socket Unix al agente, jamás red.
        self.assertIn("AF_UNIX", text)
        for banned in ("AF_INET", "urllib", "requests", "curl", "wget",
                       "shell=True", "9050", "9051", "9052"):
            self.assertNotIn(banned, text, banned)

    def test_agent_actions_are_readonly_allowlist(self):
        self.assertEqual(
            set(diag.AGENT_ACTIONS),
            {"status", "tor_status", "tor_isp_status",
             "killswitch_status", "antichupon_stats"})
        self.assertIsNone(diag.agent_call("tor_set_bridges"))
        self.assertIsNone(diag.agent_call("tor_restart"))


if __name__ == "__main__":
    unittest.main()
