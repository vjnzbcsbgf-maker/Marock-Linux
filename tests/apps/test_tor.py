"""Tests for Marock Tor backend (torctl) + GUI/artifact sanity.

Mocked control-port socket + fixture consensus/geoip snippets.
No network, no real Tor, no display needed.
"""
import base64
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LIB = os.path.join(ROOT, "apps/rootfs/usr/local/lib/marock/torctl.py")
GUI = os.path.join(ROOT, "apps/rootfs/usr/local/bin/marock-tor")


def load_torctl():
    spec = importlib.util.spec_from_file_location("torctl", LIB)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


torctl = load_torctl()


def identity_b64(hex_fp):
    return base64.b64encode(bytes.fromhex(hex_fp)).decode().rstrip("=")


FP_GUARD = "A" * 40
FP_EXIT = "B" * 40
FP_MID = "C" * 40

CONSENSUS = f"""network-status-version 3
r guardrelay {identity_b64(FP_GUARD)} digest1 2026-12-17 12:00:00 192.0.2.10 9001 0
s Fast Guard Running Stable V2Dir Valid
w Bandwidth=5000
r exitrelay {identity_b64(FP_EXIT)} digest2 2026-12-17 12:00:00 198.51.100.20 9001 9030
s Exit Fast Running Stable Valid
w Bandwidth=9000
r midrelay {identity_b64(FP_MID)} digest3 2026-12-17 12:00:00 203.0.113.30 9001 0
s Fast Running Stable Valid
w Bandwidth=1000
"""

# 192.0.2.0/24 -> DE, 198.51.100.0/24 -> NL, 203.0.113.0/24 -> US
def ip_int(ip):
    a, b, c, d = (int(x) for x in ip.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


GEOIP = "\n".join([
    f"{ip_int('192.0.2.0')},{ip_int('192.0.2.255')},DE",
    f"{ip_int('198.51.100.0')},{ip_int('198.51.100.255')},NL",
    f"{ip_int('203.0.113.0')},{ip_int('203.0.113.255')},US",
]) + "\n"


class FakeSocket:
    """Scripted control-port socket: replies keyed by command prefix."""

    def __init__(self, replies):
        self.replies = replies
        self.sent = []
        self._pending = b""

    def sendall(self, data):
        command = data.decode().strip()
        self.sent.append(command)
        for prefix, reply in self.replies.items():
            if command.startswith(prefix):
                self._pending += reply.encode()
                return
        self._pending += b"510 Unrecognized command\r\n"

    def recv(self, _size):
        chunk, self._pending = self._pending, b""
        return chunk

    def close(self):
        pass


def fake_control(replies):
    sock = FakeSocket(replies)
    ctl = torctl.TorControl(cookie_paths=(),
                            socket_factory=lambda: sock)
    return ctl, sock


BASE_REPLIES = {
    "AUTHENTICATE": "250 OK\r\n",
    "GETINFO version": "250-version=0.4.9.18\r\n250 OK\r\n",
    "GETINFO status/bootstrap-phase":
        "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 "
        "TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n",
    "GETINFO circuit-status":
        "250+circuit-status=\r\n"
        f"7 BUILT ${FP_GUARD}~guardrelay,${FP_MID}~midrelay,"
        f"${FP_EXIT}~exitrelay PURPOSE=GENERAL\r\n"
        ".\r\n250 OK\r\n",
    "GETCONF": "250 OK\r\n",
    "SETCONF": "250 OK\r\n",
    "RESETCONF": "250 OK\r\n",
    "SIGNAL": "250 OK\r\n",
}


class FixtureDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.consensus = os.path.join(self.tmp.name, "consensus")
        self.geoip = os.path.join(self.tmp.name, "geoip")
        with open(self.consensus, "w") as fh:
            fh.write(CONSENSUS)
        with open(self.geoip, "w") as fh:
            fh.write(GEOIP)


class TestParsing(FixtureDir):
    def test_consensus_parse(self):
        relays = torctl.parse_consensus(CONSENSUS)
        self.assertEqual(len(relays), 3)
        guard = relays[0]
        self.assertEqual(guard["fingerprint"], FP_GUARD)
        self.assertIn("Guard", guard["flags"])
        self.assertEqual(guard["bandwidth"], 5000)

    def test_geoip_binary_search(self):
        geoip = torctl.load_geoip(self.geoip)
        self.assertEqual(torctl.geoip_country(geoip, "192.0.2.10"), "DE")
        self.assertEqual(torctl.geoip_country(geoip, "198.51.100.20"),
                         "NL")
        self.assertIsNone(torctl.geoip_country(geoip, "10.0.0.1"))
        self.assertIsNone(torctl.geoip_country(geoip, "not-an-ip"))

    def test_relays_enriched_sorted(self):
        result = torctl.relays(consensus_paths=(self.consensus,),
                               geoip_paths=(self.geoip,))
        self.assertTrue(result["ok"], result)
        data = result["data"]
        self.assertEqual(data["total"], 3)
        self.assertEqual(data["relays"][0]["name"], "exitrelay")
        self.assertEqual(data["relays"][0]["country"], "NL")
        self.assertIsNotNone(data["relays"][0]["lat"])
        self.assertEqual(data["countries"], {"DE": 1, "NL": 1, "US": 1})

    def test_relays_country_filter_and_validation(self):
        result = torctl.relays(country="de",
                               consensus_paths=(self.consensus,),
                               geoip_paths=(self.geoip,))
        self.assertEqual([r["name"] for r in result["data"]["relays"]],
                         ["guardrelay"])
        bad = torctl.relays(country="DEU",
                            consensus_paths=(self.consensus,),
                            geoip_paths=(self.geoip,))
        self.assertFalse(bad["ok"])

    def test_relays_missing_consensus_never_fabricates(self):
        result = torctl.relays(
            consensus_paths=(os.path.join(self.tmp.name, "nope"),),
            geoip_paths=(self.geoip,))
        self.assertFalse(result["ok"])
        self.assertIn("no se inventan relays", result["error"])


class TestControl(FixtureDir):
    def test_status(self):
        ctl, _ = fake_control(BASE_REPLIES)
        result = torctl.status(control_factory=lambda: ctl,
                               consensus_paths=(self.consensus,),
                               geoip_paths=(self.geoip,),
                               rotation_conf=os.path.join(self.tmp.name,
                                                          "rot.conf"))
        self.assertTrue(result["ok"], result)
        data = result["data"]
        self.assertEqual(data["version"], "0.4.9.18")
        self.assertEqual(data["bootstrap_percent"], 100)
        self.assertEqual(data["built_circuits"], 1)
        self.assertEqual(data["guard_countries"], ["DE"])
        self.assertEqual(data["exit_countries"], ["NL"])
        self.assertEqual(data["rotation_minutes"], 0)

    def test_circuits_enriched(self):
        ctl, _ = fake_control(BASE_REPLIES)
        result = torctl.circuits(control_factory=lambda: ctl,
                                 consensus_paths=(self.consensus,),
                                 geoip_paths=(self.geoip,))
        path = result["data"]["circuits"][0]["path"]
        self.assertEqual([h["country"] for h in path], ["DE", "US", "NL"])

    def test_new_identity_sends_newnym(self):
        ctl, sock = fake_control(BASE_REPLIES)
        result = torctl.new_identity(control_factory=lambda: ctl)
        self.assertTrue(result["ok"])
        self.assertIn("SIGNAL NEWNYM", sock.sent)

    def test_pin_exit_country_sets_strict_and_warns(self):
        ctl, sock = fake_control(BASE_REPLIES)
        result = torctl.set_exit_country("DE",
                                         control_factory=lambda: ctl)
        self.assertTrue(result["ok"])
        self.assertIn("warning", result["data"])
        self.assertTrue(any("SETCONF" in s and "ExitNodes={de}" in s
                            and "StrictNodes=1" in s for s in sock.sent))

    def test_clear_prefs_resets(self):
        ctl, sock = fake_control(BASE_REPLIES)
        result = torctl.clear_node_prefs(control_factory=lambda: ctl)
        self.assertTrue(result["ok"])
        self.assertTrue(any(s.startswith("RESETCONF") and "ExitNodes" in s
                            for s in sock.sent))

    def test_bad_country_rejected(self):
        ctl, _ = fake_control(BASE_REPLIES)
        self.assertFalse(torctl.set_entry_country(
            "de;rm", control_factory=lambda: ctl)["ok"])

    def test_control_unreachable_clear_error(self):
        def factory():
            def boom():
                raise OSError("connection refused")
            return torctl.TorControl(cookie_paths=(),
                                     socket_factory=boom)
        result = torctl.new_identity(control_factory=factory)
        self.assertFalse(result["ok"])
        self.assertIn("puerto de control", result["error"])


class TestRotation(FixtureDir):
    def test_set_rotation_writes_conf_and_timer(self):
        conf = os.path.join(self.tmp.name, "tor-rotation.conf")
        calls = []

        def runner(cmd):
            calls.append(cmd)
            return (0, "", "")

        ctl, sock = fake_control(BASE_REPLIES)
        result = torctl.set_rotation(30, control_factory=lambda: ctl,
                                     runner=runner, rotation_conf=conf)
        self.assertTrue(result["ok"], result)
        self.assertEqual(torctl.read_rotation(conf), 30)
        self.assertTrue(any("MaxCircuitDirtiness=1800" in s
                            for s in sock.sent))
        self.assertIn(["systemctl", "enable", "--now",
                       "marock-tor-rotate.timer"], calls)

    def test_set_rotation_zero_disables(self):
        conf = os.path.join(self.tmp.name, "tor-rotation.conf")
        calls = []
        ctl, sock = fake_control(BASE_REPLIES)
        result = torctl.set_rotation(
            0, control_factory=lambda: ctl,
            runner=lambda cmd: calls.append(cmd) or (0, "", ""),
            rotation_conf=conf)
        self.assertTrue(result["ok"])
        self.assertTrue(any(s.startswith("RESETCONF") for s in sock.sent))
        self.assertIn(["systemctl", "disable", "--now",
                       "marock-tor-rotate.timer"], calls)

    def test_rotation_validation(self):
        self.assertFalse(torctl.set_rotation(1441)["ok"])
        self.assertFalse(torctl.set_rotation(-1)["ok"])
        self.assertFalse(torctl.set_rotation("30")["ok"])


class TestHandleAndArtifacts(unittest.TestCase):
    def test_handle_unknown_action(self):
        self.assertFalse(torctl.handle("tor_bogus", {})["ok"])

    def test_centroids_present(self):
        self.assertGreaterEqual(len(torctl.COUNTRY_CENTROIDS), 60)
        for cc in ("DE", "NL", "US", "MX", "ES"):
            self.assertIn(cc, torctl.COUNTRY_CENTROIDS)

    def test_gui_help_without_gtk(self):
        proc = subprocess.run([sys.executable, GUI, "--help"],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("marock-tor", proc.stdout)

    def test_desktop_entry(self):
        path = os.path.join(
            ROOT, "apps/rootfs/usr/share/applications/marock-tor.desktop")
        with open(path) as fh:
            text = fh.read()
        self.assertIn("Name=Marock Tor — Mapa de Relays", text)
        self.assertIn("Exec=marock-tor", text)
        self.assertIn("Categories=System;Security;Network;", text)

    def test_torrc_hardening_no_pinning_no_sandbox(self):
        path = os.path.join(ROOT, "apps/rootfs/etc/tor/torrc.d/"
                                  "99-marock.conf")
        with open(path) as fh:
            lines = [ln.strip() for ln in fh
                     if ln.strip() and not ln.strip().startswith("#")]
        joined = "\n".join(lines)
        self.assertIn("SafeLogging 1", joined)
        self.assertIn("ClientOnly 1", joined)
        self.assertNotIn("Sandbox", joined)
        self.assertNotIn("ExitNodes", joined)
        self.assertNotIn("EntryNodes", joined)

    def test_rotate_timer_not_enabled_by_default(self):
        wants = os.path.join(
            ROOT, "apps/rootfs/lib/systemd/system/"
                  "multi-user.target.wants")
        self.assertFalse(os.path.lexists(
            os.path.join(wants, "marock-tor-rotate.timer")))
        self.assertTrue(os.path.lexists(
            os.path.join(wants, "marock-tor-hardening.service")))



class TestRelaySelectionAndIsp(FixtureDir):
    def paths(self):
        return dict(consensus_paths=(self.consensus,),
                    geoip_paths=(self.geoip,))

    def test_pin_exit_relay_by_fingerprint(self):
        ctl, sock = fake_control(BASE_REPLIES)
        result = torctl.set_exit_relay(
            FP_EXIT.lower(), control_factory=lambda: ctl, **self.paths())
        self.assertTrue(result["ok"], result)
        self.assertTrue(any(
            "SETCONF" in c and "ExitNodes=$" + FP_EXIT in c
            and "StrictNodes=1" in c for c in sock.sent))
        self.assertIn("MÁS identificable", result["data"]["warning"])
        self.assertEqual(result["data"]["relay"]["name"], "exitrelay")

    def test_pin_entry_relay_and_bad_fingerprint(self):
        ctl, sock = fake_control(BASE_REPLIES)
        result = torctl.set_entry_relay(
            FP_GUARD, control_factory=lambda: ctl, **self.paths())
        self.assertTrue(result["ok"], result)
        self.assertTrue(any("EntryNodes=$" + FP_GUARD in c
                            for c in sock.sent))
        for bad in ("XYZ", "A" * 39, "G" * 40, "", None, 42):
            self.assertFalse(torctl.set_exit_relay(
                bad, control_factory=lambda: ctl, **self.paths())["ok"])

    def test_pin_relay_not_in_consensus_refused(self):
        ctl, sock = fake_control(BASE_REPLIES)
        result = torctl.set_exit_relay(
            "D" * 40, control_factory=lambda: ctl, **self.paths())
        self.assertFalse(result["ok"])
        self.assertIn("no está en el consenso", result["error"])
        self.assertFalse(any("SETCONF" in c for c in sock.sent))

    def test_random_relay_exit_entry_both(self):
        ctl, sock = fake_control(BASE_REPLIES)
        result = torctl.random_relay(
            "exit", control_factory=lambda: ctl,
            chooser=lambda pool: pool[0], **self.paths())
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["chosen"]["exit"]["name"],
                         "exitrelay")
        result = torctl.random_relay(
            "both", control_factory=lambda: ctl,
            chooser=lambda pool: pool[0], **self.paths())
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["chosen"]["entry"]["name"],
                         "guardrelay")
        self.assertNotEqual(
            result["data"]["chosen"]["exit"]["fingerprint"],
            result["data"]["chosen"]["entry"]["fingerprint"])
        self.assertIn("warning", result["data"])
        self.assertFalse(torctl.random_relay(
            "middle", control_factory=lambda: ctl, **self.paths())["ok"])

    def test_location_live_exit_country(self):
        ctl, _ = fake_control(BASE_REPLIES)
        result = torctl.location(control_factory=lambda: ctl,
                                 **self.paths())
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["exit_country"], "NL")
        self.assertEqual(result["data"]["guard_country"], "DE")
        self.assertEqual(result["data"]["exit"]["name"], "exitrelay")

    def test_isp_status_and_bridges_require_torrc_lines(self):
        replies = dict(BASE_REPLIES)
        replies["GETCONF UseBridges"] = "250-UseBridges=0\r\n250 OK\r\n"
        replies["GETCONF ClientTransportPlugin"] = (
            "250-ClientTransportPlugin=obfs4 exec /usr/bin/obfs4proxy"
            "\r\n250 OK\r\n")
        ctl, sock = fake_control(replies)
        torrc = os.path.join(self.tmp.name, "torrc")
        with open(torrc, "w") as fh:
            fh.write("SocksPort 9050\n")
        result = torctl.isp_status(control_factory=lambda: ctl,
                                   torrc_paths=(torrc,))
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["data"]["bridges_in_use"])
        self.assertEqual(result["data"]["configured_bridge_modes"], [])
        # No bridge lines -> clear error, never invented addresses.
        refused = torctl.set_bridges("obfs4",
                                     control_factory=lambda: ctl,
                                     torrc_paths=(torrc,))
        self.assertFalse(refused["ok"])
        self.assertIn("Welcome Screen", refused["error"])
        # With a configured obfs4 line -> toggles on.
        with open(torrc, "a") as fh:
            fh.write("Bridge obfs4 192.0.2.1:443 "
                     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "
                     "cert=abc iat-mode=0\n")
        result = torctl.isp_status(control_factory=lambda: ctl,
                                   torrc_paths=(torrc,))
        self.assertEqual(result["data"]["configured_bridge_modes"],
                         ["obfs4"])
        applied = torctl.set_bridges("obfs4",
                                     control_factory=lambda: ctl,
                                     torrc_paths=(torrc,))
        self.assertTrue(applied["ok"], applied)
        self.assertTrue(any("UseBridges=1" in c for c in sock.sent))
        off = torctl.set_bridges("off", control_factory=lambda: ctl,
                                 torrc_paths=(torrc,))
        self.assertTrue(off["ok"])
        self.assertFalse(torctl.set_bridges(
            "vpn", control_factory=lambda: ctl,
            torrc_paths=(torrc,))["ok"])

if __name__ == "__main__":
    unittest.main()
