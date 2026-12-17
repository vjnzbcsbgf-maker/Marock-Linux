# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests for unified guard notifications (notify.py). Stdlib only.

Covers the pre-unification bugs: stingray findings and killswitch
alerts clobbering each other in the same alerts.json, the
auto-disconnect notice repeating every guard cycle, and the
killswitch cutting the network with no desktop notice at all.
"""
import json
import os
import stat
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
sys.path.insert(0, os.path.join(
    ROOT, "apps", "rootfs", "usr", "local", "lib", "marock"))
import notify  # noqa: E402


class NotifyCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.alerts = os.path.join(self.tmp.name, "alerts.json")
        self.state = os.path.join(self.tmp.name, "notify-state.json")
        self.bus = os.path.join(self.tmp.name, "bus")
        open(self.bus, "w").close()  # session bus "exists"
        self.calls = []

    def runner(self, argv):
        self.calls.append(argv)
        return 0

    def send(self, key="k", now=1000.0, **kw):
        return notify.send("Título", "cuerpo", key=key,
                           runner=self.runner, now=now,
                           state_path=self.state, bus_path=self.bus,
                           **kw)

    def read_alerts(self):
        with open(self.alerts, encoding="utf-8") as fh:
            return json.load(fh)


class TestAlertsFile(NotifyCase):
    def test_findings_and_alerts_do_not_clobber_each_other(self):
        notify.set_findings([{"type": "evil_twin"}],
                            alerts_path=self.alerts, now=10)
        notify.record_alert("killswitch", "Red cortada", "Tor caído",
                            alerts_path=self.alerts, now=11)
        data = self.read_alerts()
        self.assertEqual(data["findings"], [{"type": "evil_twin"}])
        self.assertEqual(len(data["alerts"]), 1)
        self.assertEqual(data["alerts"][0]["source"], "killswitch")
        # Clearing findings (stingray all-clear) keeps the alert.
        notify.set_findings([], alerts_path=self.alerts, now=12)
        data = self.read_alerts()
        self.assertEqual(data["findings"], [])
        self.assertEqual(len(data["alerts"]), 1)

    def test_legacy_killswitch_list_format_migrated(self):
        with open(self.alerts, "w", encoding="utf-8") as fh:
            json.dump([{"ts": 1, "source": "killswitch",
                        "message": "vieja"}], fh)
        notify.set_findings([{"type": "x"}], alerts_path=self.alerts)
        data = self.read_alerts()
        self.assertEqual(data["alerts"][0]["message"], "vieja")
        self.assertEqual(data["findings"], [{"type": "x"}])

    def test_legacy_stingray_dict_format_migrated(self):
        with open(self.alerts, "w", encoding="utf-8") as fh:
            json.dump({"at": 5, "findings": [{"type": "y"}]}, fh)
        notify.record_alert("killswitch", "t", "m",
                            alerts_path=self.alerts)
        data = self.read_alerts()
        self.assertEqual(data["findings"], [{"type": "y"}])
        self.assertEqual(len(data["alerts"]), 1)

    def test_alerts_file_is_0600_and_capped(self):
        for i in range(notify.MAX_ALERTS + 10):
            notify.record_alert("s", "t", "m%d" % i,
                                alerts_path=self.alerts, now=i)
        mode = stat.S_IMODE(os.stat(self.alerts).st_mode)
        self.assertEqual(mode, 0o600)
        self.assertEqual(len(self.read_alerts()["alerts"]),
                         notify.MAX_ALERTS)

    def test_record_cleans_control_chars(self):
        notify.record_alert("s", "t\x1b[31m", "m\x07",
                            alerts_path=self.alerts)
        alert = self.read_alerts()["alerts"][0]
        self.assertNotIn("\x1b", alert["title"])
        self.assertNotIn("\x07", alert["message"])


class TestAntiSpam(NotifyCase):
    def test_same_key_cooldown_suppresses_repeats(self):
        self.assertTrue(self.send(now=1000)["sent"])
        for t in (1060, 1120, 1500):  # guard cycles inside 600 s
            res = self.send(now=t)
            self.assertFalse(res["sent"])
            self.assertEqual(res["suppressed"], "cooldown")
        self.assertEqual(len(self.calls), 1)
        # After the cooldown it delivers again and reports repeats.
        res = self.send(now=1601)
        self.assertTrue(res["sent"])
        self.assertEqual(res["suppressed_count"], 3)
        self.assertIn("+3 aviso", self.calls[-1][-1])

    def test_distinct_keys_notify_immediately(self):
        self.assertTrue(self.send(key="a", now=1000)["sent"])
        self.assertTrue(self.send(key="b", now=1001)["sent"])
        self.assertEqual(len(self.calls), 2)

    def test_global_cap_across_guards(self):
        for i in range(notify.GLOBAL_MAX):
            self.assertTrue(
                self.send(key="k%d" % i, now=1000 + i)["sent"])
        res = self.send(key="una-mas", now=1010)
        self.assertFalse(res["sent"])
        self.assertEqual(res["suppressed"], "global_cap")
        # Window slides: old deliveries expire.
        self.assertTrue(self.send(key="una-mas",
                                  now=1000 + notify.GLOBAL_WINDOW + 1)
                        ["sent"])

    def test_no_session_does_not_start_cooldown(self):
        os.unlink(self.bus)
        res = self.send(now=1000)
        self.assertEqual(res["suppressed"], "no_session")
        self.assertEqual(self.calls, [])
        open(self.bus, "w").close()  # user logs in
        self.assertTrue(self.send(now=1010)["sent"])

    def test_delivery_failure_does_not_start_cooldown(self):
        res = notify.send("t", "b", key="k",
                          runner=lambda argv: 1, now=1000,
                          state_path=self.state, bus_path=self.bus)
        self.assertEqual(res["suppressed"], "delivery_failed")
        self.assertTrue(self.send(now=1005)["sent"])

    def test_short_cooldown_for_killswitch_retrigger(self):
        self.assertTrue(self.send(key="killswitch:triggered",
                                  now=1000, cooldown=60)["sent"])
        self.assertFalse(self.send(key="killswitch:triggered",
                                   now=1030, cooldown=60)["sent"])
        self.assertTrue(self.send(key="killswitch:triggered",
                                  now=1061, cooldown=60)["sent"])


class TestDelivery(NotifyCase):
    def test_argv_shape_and_markup_escaping(self):
        notify.send("Red <b>sospechosa</b>",
                    "SSID <script>x</script> & más\x1b[0m",
                    key="k", runner=self.runner, now=1000,
                    state_path=self.state, bus_path=self.bus)
        argv = self.calls[0]
        self.assertEqual(argv[:4], ["runuser", "-u", "amnesia", "--"])
        self.assertIn("notify-send", argv)
        self.assertIn("--", argv)
        self.assertLess(argv.index("--"), len(argv) - 2)
        title, body = argv[-2], argv[-1]
        self.assertNotIn("<b>", title)
        self.assertIn("&lt;b&gt;", title)
        self.assertNotIn("<script>", body)
        self.assertNotIn("\x1b", body)

    def test_invalid_urgency_falls_back_to_critical(self):
        self.send(now=1000, urgency="--icon=/etc/passwd")
        argv = self.calls[0]
        send_at = argv.index("notify-send")
        self.assertEqual(argv[argv.index("-u", send_at) + 1],
                         "critical")

    def test_alert_records_and_notifies(self):
        res = notify.alert("killswitch", "Red cortada", "Tor caído",
                           key="killswitch:triggered",
                           severity="critical", cooldown=60,
                           runner=self.runner, now=1000,
                           alerts_path=self.alerts,
                           state_path=self.state, bus_path=self.bus)
        self.assertTrue(res["recorded"]["ok"])
        self.assertTrue(res["notification"]["sent"])
        self.assertEqual(self.read_alerts()["alerts"][0]["key"],
                         "killswitch:triggered")


class TestGuardWiring(unittest.TestCase):
    """Both guards must use the helper; no private notify paths."""

    def _src(self, name):
        path = os.path.join(ROOT, "apps", "rootfs", "usr", "local",
                            "sbin", name)
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def test_stingray_guard_uses_helper(self):
        src = self._src("marock-stingray-guard")
        self.assertIn("import notify as marock_notify", src)
        self.assertIn("marock_notify.send", src)
        self.assertIn("marock_notify.set_findings", src)
        self.assertNotIn('"notify-send"', src)

    def test_killswitch_guard_notifies_on_trigger(self):
        src = self._src("marock-killswitch-guard")
        self.assertIn("marock_notify.alert", src)
        self.assertIn('key="killswitch:triggered"', src)
        self.assertIn('key="killswitch:panic-retry"', src)

    def test_killswitch_unit_allows_runuser(self):
        path = os.path.join(
            ROOT, "apps", "rootfs", "lib", "systemd", "system",
            "marock-killswitch-guard.service")
        with open(path, encoding="utf-8") as fh:
            unit = fh.read()
        self.assertIn("CAP_SETUID CAP_SETGID", unit)
        self.assertNotIn("@privileged", unit.split(
            "SystemCallFilter=")[1])


if __name__ == "__main__":
    unittest.main()
