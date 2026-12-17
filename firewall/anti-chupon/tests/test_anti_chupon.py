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
        flows = [ac.Flow("udp", "192.168.1.1", 53, 500, "dhclient"),
                 ac.Flow("tcp", "127.0.0.1", 9050, 999, "firefox")]  # Tor SOCKS
        self.assertEqual(ac.build_report([], {}, flows, CFG).state, "OK")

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
