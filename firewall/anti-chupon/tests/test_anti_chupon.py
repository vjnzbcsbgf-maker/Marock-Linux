# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import anti_chupon as ac

S = Path(__file__).resolve().parents[1] / "samples"
CFG = dict(ac.DEFAULT_CONFIG)


def sample_report(prev=None):
    flows = ac.attribute_flows(ac.parse_conntrack((S / "conntrack.txt").read_text()),
                               ac.parse_ss((S / "ss.txt").read_text()))
    counters = ac.parse_nft_json(json.loads((S / "nft_counters.json").read_text()))
    ifaces = ac.parse_proc_net_dev((S / "proc_net_dev.txt").read_text())
    return ac.build_report(ifaces, counters, flows, CFG, prev)


class Parsers(unittest.TestCase):
    def test_proc_net_dev(self):
        ifaces = ac.parse_proc_net_dev((S / "proc_net_dev.txt").read_text())
        self.assertEqual([i.name for i in ifaces], ["lo", "eth0"])
        self.assertEqual(ifaces[1].tx_bytes, 3_000_000)
        self.assertEqual(ifaces[1].rx_bytes, 9_000_000)

    def test_nft_counters(self):
        c = ac.parse_nft_json(json.loads((S / "nft_counters.json").read_text()))
        self.assertEqual(c["ac_blocked_dns"], {"packets": 12, "bytes": 840})

    def test_conntrack_bytes_orig_plus_reply(self):
        flows = ac.parse_conntrack((S / "conntrack.txt").read_text())
        self.assertEqual(len(flows), 3)
        self.assertEqual(flows[0].bytes_total, 12_000_000)
        self.assertEqual(flows[0].dport, 443)

    def test_ss_attribution(self):
        flows = ac.attribute_flows(ac.parse_conntrack((S / "conntrack.txt").read_text()),
                                   ac.parse_ss((S / "ss.txt").read_text()))
        self.assertEqual(flows[0].process, "tor")
        self.assertEqual(flows[1].process, "telemetryd")
        self.assertIsNone(flows[2].process)  # unattributed -> unknown


class Detection(unittest.TestCase):
    def kinds(self, report):
        return {a["kind"] for a in report.alerts}

    def test_sample_alerts(self):
        r = sample_report()
        self.assertIn("CLEARTEXT_DNS", self.kinds(r))       # telemetryd :53
        self.assertIn("NON_TOR_EGRESS", self.kinds(r))      # unknown :8443
        self.assertIn("BACKGROUND_DRAIN", self.kinds(r))    # unknown 2.5 MB
        self.assertIn("BLOCKED_TRAFFIC", self.kinds(r))     # ac_blocked_dns=12
        self.assertEqual(r.state, "ALERT")  # critical present beats BLOCKED
        self.assertIn("[ALERT]", r.indicator)

    def test_tor_only_is_ok(self):
        flows = [ac.Flow("tcp", "198.51.100.23", 443, 5_000_000, "tor")]
        r = ac.build_report([], {}, flows, CFG)
        self.assertEqual((r.state, r.alerts), ("OK", []))
        self.assertEqual(r.per_process_bytes, {"tor": 5_000_000})

    def test_blocked_only_state(self):
        counters = {"ac_blocked_ipv6": {"packets": 3, "bytes": 180}}
        r = ac.build_report([], counters, [], CFG,
                            prev_counters={"ac_blocked_ipv6": {"packets": 0, "bytes": 0}})
        self.assertEqual(r.state, "BLOCKED")
        self.assertIn("[BLOCKED]", r.indicator)

    def test_blocked_delta_no_new_packets_no_alert(self):
        counters = {"ac_blocked_dns": {"packets": 12, "bytes": 840}}
        r = ac.build_report([], counters, [], CFG, prev_counters=counters)
        self.assertEqual(r.state, "OK")

    def test_ipv6_egress_alerts(self):
        flows = [ac.Flow("tcp", "2001:db8::1", 443, 100, "firefox")]
        r = ac.build_report([], {}, flows, CFG)
        self.assertIn("IPV6_EGRESS", self.kinds(r))

    def test_local_traffic_ignored(self):
        flows = [ac.Flow("tcp", "192.168.1.1", 631, 500, "firefox"),
                 ac.Flow("tcp", "127.0.0.1", 9050, 999, "firefox"),  # Tor SOCKS
                 ac.Flow("udp", "127.0.0.1", 53, 500, "firefox")]  # Tor DNSPort
        self.assertEqual(ac.build_report([], {}, flows, CFG).state, "OK")

    def test_lan_and_cgnat_dns_alerts(self):
        # Cleartext DNS to the LAN router / carrier resolver leaks
        # exactly what Tor DNS hides; the old blanket local-skip
        # made it invisible, for any process including "tor".
        for dst, proc in (("192.168.1.1", "firefox"),
                          ("100.64.0.1", "telemetryd"),
                          ("10.0.0.1", "tor")):
            flows = [ac.Flow("udp", dst, 53, 500, proc)]
            r = ac.build_report([], {}, flows, CFG)
            self.assertIn("CLEARTEXT_DNS", self.kinds(r), (dst, proc))

    def test_destinations_hashed_by_default(self):
        r = sample_report()
        blob = json.dumps(r.alerts)
        self.assertNotIn("203.0.113.53", blob)
        self.assertTrue(all(a["dst_hash"] for a in r.alerts
                            if a["kind"] != "BLOCKED_TRAFFIC"))

    def test_per_process_accounting(self):
        r = sample_report()
        self.assertEqual(r.per_process_bytes["tor"], 12_000_000)
        self.assertEqual(r.per_process_bytes["unknown"], 2_500_000)


if __name__ == "__main__":
    unittest.main()


import os
import stat
import tempfile


def iface(tx, rx, name="eth0"):
    return ac.InterfaceCounters(name, rx, 0, tx, 0)


class ConfigValidation(unittest.TestCase):
    def test_unknown_key_rejected(self):
        with self.assertRaises(ValueError):
            ac.validate_config({"session_tx_bytes_treshold": 5})  # typo

    def test_bad_values_rejected(self):
        for bad in ({"history_limit": 0}, {"dns_ports": [70000]},
                    {"blocked_bytes_threshold": -1},
                    {"local_networks": ["not-a-net"]},
                    {"tor_processes": "tor"},
                    {"rate_bytes_per_sec_threshold": True}):
            with self.assertRaises(ValueError, msg=str(bad)):
                ac.validate_config(bad)

    def test_defaults_valid(self):
        self.assertEqual(ac.validate_config({})["history_limit"], 288)


class PrivacyAndAggregation(unittest.TestCase):
    def test_hash_is_salted(self):
        a = ac.hash_dst("203.0.113.9", b"salt-one")
        b = ac.hash_dst("203.0.113.9", b"salt-two")
        self.assertNotEqual(a, b)
        self.assertEqual(a, ac.hash_dst("203.0.113.9", b"salt-one"))

    def test_repeated_alerts_aggregate(self):
        flows = [ac.Flow("udp", "203.0.113.53", 53, 100, "telemetryd"),
                 ac.Flow("udp", "203.0.113.53", 53, 250, "telemetryd")]
        r = ac.build_report([], {}, flows, CFG, salt=b"s")
        dns = [a for a in r.alerts if a["kind"] == "CLEARTEXT_DNS"]
        self.assertEqual(len(dns), 1)
        self.assertEqual((dns[0]["count"], dns[0]["bytes_total"]), (2, 350))

    def test_cleartext_protocol_flagged(self):
        flows = [ac.Flow("tcp", "203.0.113.80", 80, 500, "curl")]
        kinds = {a["kind"] for a in ac.build_report([], {}, flows, CFG).alerts}
        self.assertIn("CLEARTEXT_PROTOCOL", kinds)
        self.assertIn("NON_TOR_EGRESS", kinds)

    def test_process_drain_threshold(self):
        cfg = ac.validate_config({"process_bytes_threshold": 1_000})
        flows = [ac.Flow("tcp", "198.51.100.23", 443, 5_000, "tor")]
        kinds = {a["kind"] for a in ac.build_report([], {}, flows, cfg).alerts}
        self.assertIn("PROCESS_DRAIN", kinds)


class BlockedCounters(unittest.TestCase):
    def test_counter_reset_still_alerts(self):
        # Table reloaded: counter went 100 -> 3. Old code computed a
        # negative delta and stayed silent forever.
        counters = {"ac_blocked_dns": {"packets": 3, "bytes": 210}}
        prev = {"ac_blocked_dns": {"packets": 100, "bytes": 7000}}
        r = ac.build_report([], counters, [], CFG, prev_counters=prev)
        self.assertEqual(r.state, "BLOCKED")
        self.assertIn("reset", r.alerts[0]["detail"])

    def test_main_table_blocked_counter_naming_alerts(self):
        # firewall/nftables/marock.nft names them ac_*_blocked, the
        # enforce table ac_blocked_*: both must drive BLOCKED state,
        # summary and session totals (regression: only ac_blocked_*
        # was matched, so the Secure table's blocked packets were
        # silently ignored).
        counters = {"ac_dns_blocked": {"packets": 4, "bytes": 280},
                    "ac_clearnet_blocked": {"packets": 2, "bytes": 140},
                    "ac_tor_egress": {"packets": 9, "bytes": 900}}
        session = ac.new_state(0.0)
        r = ac.build_report([], counters, [], CFG, session=session, now=0.0)
        self.assertEqual(r.state, "BLOCKED")
        self.assertEqual(r.summary["blocked_packets"], 6)
        self.assertEqual(r.summary["blocked_bytes"], 420)
        self.assertEqual(r.history["session_blocked_packets"], 6)
        # Both counters alert (aggregated into one BLOCKED_TRAFFIC
        # alert with count 2, bytes summed).
        self.assertEqual([a["kind"] for a in r.alerts], ["BLOCKED_TRAFFIC"])
        self.assertEqual(r.alerts[0]["count"], 2)
        self.assertEqual(r.alerts[0]["bytes_total"], 420)

    def test_blocked_volume_threshold(self):
        cfg = ac.validate_config({"blocked_bytes_threshold": 100})
        counters = {"ac_blocked_ipv6": {"packets": 5, "bytes": 500}}
        kinds = {a["kind"] for a in
                 ac.build_report([], counters, [], cfg).alerts}
        self.assertIn("BLOCKED_VOLUME", kinds)


class SessionHistory(unittest.TestCase):
    def test_session_totals_rates_and_thresholds(self):
        cfg = ac.validate_config({"session_tx_bytes_threshold": 1_500,
                                  "rate_bytes_per_sec_threshold": 100})
        session = ac.new_state(1000.0)
        r1 = ac.build_report([iface(10_000, 20_000)], {}, [], cfg,
                             session=session, now=1000.0)
        self.assertEqual(r1.history["session_tx_bytes"], 0)  # baseline
        self.assertEqual(r1.state, "OK")
        r2 = ac.build_report([iface(12_000, 23_000)], {}, [], cfg,
                             session=session, now=1010.0)
        self.assertEqual(r2.history["session_tx_bytes"], 2_000)
        self.assertEqual(r2.history["session_rx_bytes"], 3_000)
        self.assertEqual(r2.history["tx_rate"], 200.0)
        kinds = {a["kind"] for a in r2.alerts}
        self.assertIn("SESSION_TX_DRAIN", kinds)
        self.assertIn("RATE_SPIKE", kinds)  # 500 B/s >= 100
        thr = {t["name"]: t for t in r2.thresholds}
        self.assertTrue(thr["session_tx"]["exceeded"])
        self.assertGreater(thr["session_tx"]["pct"], 100)
        self.assertEqual(r2.history["samples_total"], 2)
        self.assertEqual(r2.history["alert_totals"]["RATE_SPIKE"], 1)

    def test_history_is_bounded(self):
        cfg = ac.validate_config({"history_limit": 3})
        session = ac.new_state(0.0)
        for i in range(6):
            ac.build_report([iface(i * 100, 0)], {}, [], cfg,
                            session=session, now=float(i * 10))
        self.assertEqual(len(session["samples"]), 3)

    def test_interface_reset_counts_from_zero(self):
        session = ac.new_state(0.0)
        ac.build_report([iface(50_000, 0)], {}, [], CFG,
                        session=session, now=0.0)
        r = ac.build_report([iface(700, 0)], {}, [], CFG,
                            session=session, now=10.0)
        self.assertEqual(r.history["session_tx_bytes"], 700)
        self.assertEqual(r.history["counter_resets"], ["eth0"])

    def test_summary_gui_fields(self):
        counters = {"ac_out_dns": {"packets": 2, "bytes": 140},
                    "ac_out_amnesia": {"packets": 9, "bytes": 900},
                    "ac_blocked_dns": {"packets": 2, "bytes": 140}}
        flows = [ac.Flow("tcp", "198.51.100.23", 443, 12, "tor",
                         bytes_tx=3, bytes_rx=9)]
        r = ac.build_report([iface(100, 200)], counters, flows, CFG)
        self.assertEqual(r.summary["tx_bytes"], 100)
        self.assertEqual(r.summary["categories"]["dns"]["bytes"], 140)
        self.assertEqual(r.summary["blocked_bytes"], 140)
        top = r.summary["top_processes"][0]
        self.assertEqual((top["tx_bytes"], top["rx_bytes"]), (3, 9))
        json.dumps(r.summary)  # GUI JSON must serialize


class StateFiles(unittest.TestCase):
    def test_v1_state_upgrades_and_corrupt_restarts(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "state.json"
            p.write_text(json.dumps(
                {"nft_counters": {"ac_blocked_dns":
                                  {"packets": 4, "bytes": 280}}}))
            state, note = ac.load_state(p, 0.0)
            self.assertIn("upgraded", note)
            self.assertEqual(state["nft_counters"]["ac_blocked_dns"]
                             ["packets"], 4)
            p.write_text("{corrupt")
            state, note = ac.load_state(p, 0.0)
            self.assertIn("restarted", note)
            self.assertEqual(state["samples"], [])

    def test_cli_state_status_and_modes(self):
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "state.json"
            status = Path(td) / "status.json"
            argv = ["--proc-net-dev", str(S / "proc_net_dev.txt"),
                    "--nft-json", str(S / "nft_counters.json"),
                    "--conntrack", str(S / "conntrack.txt"),
                    "--ss", str(S / "ss.txt"),
                    "--state", str(state), "--status-out", str(status),
                    "--now", "1000"]
            self.assertEqual(ac.main(argv), 2)  # sample alerts
            self.assertEqual(stat.S_IMODE(os.stat(state).st_mode), 0o600)
            payload = json.loads(status.read_text())
            self.assertEqual(payload["state"], "ALERT")
            self.assertIn("summary", payload)
            self.assertEqual(payload["history"]["samples_total"], 1)
            saved = json.loads(state.read_text())
            self.assertNotIn("203.0.113.53", json.dumps(saved))
            argv[-1] = "1060"
            self.assertEqual(ac.main(argv), 2)
            self.assertEqual(json.loads(state.read_text())
                             ["samples"].__len__(), 2)
            self.assertEqual(ac.main(argv + ["--reset-state"]), 2)
            self.assertEqual(len(json.loads(state.read_text())["samples"]), 1)

    def test_cli_bad_config_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "cfg.json"
            cfg.write_text('{"nope": 1}')
            self.assertEqual(ac.main(["--config", str(cfg)]), 1)


class RobustnessRegressions(unittest.TestCase):
    def test_type_corrupt_state_does_not_crash(self):
        # Valid JSON, wrong types everywhere: used to crash
        # build_report with AttributeError/TypeError.
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "state.json"
            p.write_text(json.dumps(
                {"version": 2, "salt": "zz", "session_tx_bytes": "x",
                 "alert_totals": [], "interfaces": [],
                 "nft_counters": {"ac_dns_blocked": 5},
                 "samples": ["junk", {"alerts": {}}],
                 "last_sample_at": "soon", "peak_tx_rate": None}))
            state, _ = ac.load_state(p, 1000.0)
            counters = {"ac_dns_blocked": {"packets": 1, "bytes": 10}}
            r = ac.build_report([iface(100, 200)], counters, [], CFG,
                                prev_counters=state["nft_counters"],
                                session=state, now=1001.0)
            self.assertIn(r.state, ("OK", "ALERT", "BLOCKED"))
            json.dumps(state)  # sanitized state must stay serializable

    def test_malformed_nft_json_and_proc_dev(self):
        self.assertEqual(ac.parse_nft_json({"nftables": 5}), {})
        self.assertEqual(ac.parse_nft_json({"nftables": [5, None]}), {})
        self.assertEqual(ac.parse_proc_net_dev(
            " eth0: 100 x 0 0 0 0 0 0 200 3 0 0 0 0 0 0\n"), [])

    def test_ss_attribution_same_peer_two_processes(self):
        # firefox and tor both connected to the same relay IP:443.
        # Peer-only attribution (last ss line wins) labelled the
        # firefox flow "tor" and it passed as OK.
        ss = ('tcp ESTAB 0 0 10.0.0.2:40000 1.2.3.4:443 '
              'users:(("firefox",pid=1,fd=1))\n'
              'tcp ESTAB 0 0 10.0.0.2:40001 1.2.3.4:443 '
              'users:(("tor",pid=2,fd=1))')
        ct = ('tcp 6 100 ESTABLISHED src=10.0.0.2 dst=1.2.3.4 '
              'sport=40000 dport=443 bytes=999 src=1.2.3.4 '
              'dst=10.0.0.2 sport=443 dport=40000 bytes=1')
        flows = ac.attribute_flows(ac.parse_conntrack(ct), ac.parse_ss(ss))
        self.assertEqual(flows[0].process, "firefox")
        r = ac.build_report([], {}, flows, CFG)
        self.assertIn("NON_TOR_EGRESS",
                      {a["kind"] for a in r.alerts})

    def test_atomic_write_does_not_follow_planted_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            victim = Path(td) / "victim"
            victim.write_text("original")
            status = Path(td) / "status.json"
            # Old predictable tmp name, pre-planted as a symlink.
            (Path(td) / "status.json.tmp").symlink_to(victim)
            ac._atomic_write(status, "{}", mode=0o644)
            self.assertEqual(victim.read_text(), "original")
            self.assertEqual(status.read_text(), "{}")

    def test_status_out_private_when_destinations_shown(self):
        with tempfile.TemporaryDirectory() as td:
            status = Path(td) / "status.json"
            rc = ac.main(["--proc-net-dev", str(S / "proc_net_dev.txt"),
                          "--conntrack", str(S / "conntrack.txt"),
                          "--ss", str(S / "ss.txt"),
                          "--show-destinations",
                          "--status-out", str(status)])
            self.assertEqual(rc, 2)
            self.assertEqual(stat.S_IMODE(os.stat(status).st_mode), 0o600)


class CountersTable(unittest.TestCase):
    def test_counters_only_no_verdicts(self):
        text = (Path(__file__).resolve().parents[1]
                / "anti-chupon-counters.nft").read_text()
        body = "\n".join(l for l in text.splitlines()
                         if not l.strip().startswith("#"))
        for verdict in ("accept", "drop", "redirect", "dnat", "snat",
                        "masquerade", "reject"):
            self.assertNotIn(verdict, body)
        self.assertIn("priority -400", body)  # beats killswitch -300
        for counter in ("ac_out_lan", "ac_out_amnesia", "ac_out_root",
                        "ac_out_other_uid", "ac_out_loopback", "ac_in_dns"):
            self.assertIn(counter, body)
        self.assertEqual(body.count("{"), body.count("}"))
