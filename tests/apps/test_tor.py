# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests for Marock Tor backend (torctl) + GUI/artifact sanity.

Mocked control-port socket + fixture consensus/geoip snippets.
No network, no real Tor, no display needed.
"""
import base64
import importlib.util
import os
import re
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



class StatefulTorSocket:
    """Tor control fake with real list-option SETCONF semantics.

    Within one SETCONF command the first Bridge= resets the list and
    later Bridge= pairs append; a separate SETCONF command resets
    again. That is exactly the behavior the old per-line loop broke
    (only the last bridge stayed active while success was claimed).
    """

    def __init__(self, use_bridges="0", bridges=(), plugins=(
            "obfs4 exec /usr/bin/obfs4proxy",
            "snowflake exec /usr/bin/snowflake-client",
            "meek_lite exec /usr/bin/obfs4proxy"),
            bootstrap=100, default_bridges=(),
            fail_setconf_containing=None, drop_bridge_lines=0):
        self.use_bridges = use_bridges
        self.bridges = list(bridges)
        self.plugins = list(plugins)
        self.bootstrap = bootstrap
        self.default_bridges = list(default_bridges)
        self.fail_setconf_containing = fail_setconf_containing
        self.drop_bridge_lines = drop_bridge_lines
        self.sent = []
        self._pending = b""

    def sendall(self, data):
        command = data.decode().strip()
        self.sent.append(command)
        reply = self._handle(command)
        self._pending += reply.encode()

    def _handle(self, command):
        if command.startswith("AUTHENTICATE"):
            return "250 OK\r\n"
        if command == "GETCONF UseBridges":
            return f"250-UseBridges={self.use_bridges}\r\n250 OK\r\n"
        if command == "GETCONF Bridge":
            lines = "".join(f"250-Bridge={b}\r\n"
                            for b in self.bridges)
            return lines + "250 OK\r\n"
        if command == "GETCONF ClientTransportPlugin":
            lines = "".join(
                f"250-ClientTransportPlugin={pl}\r\n"
                for pl in self.plugins)
            return lines + "250 OK\r\n"
        if command.startswith("GETINFO status/bootstrap-phase"):
            return ("250-status/bootstrap-phase=NOTICE BOOTSTRAP "
                    f"PROGRESS={self.bootstrap} TAG=done\r\n"
                    "250 OK\r\n")
        if command.startswith("SETCONF "):
            if (self.fail_setconf_containing
                    and self.fail_setconf_containing in command):
                return "552 rejected, echoing your bridge line\r\n"
            pairs = re.findall(r'(\w+)=("[^"]*"|\S+)',
                               command[len("SETCONF "):])
            bridge_seen = False
            new_bridges = None
            for key, value in pairs:
                value = value.strip('"')
                if key == "Bridge":
                    if not bridge_seen:
                        new_bridges = []
                        bridge_seen = True
                    new_bridges.append(value)
                elif key == "UseBridges":
                    self.use_bridges = value
            if bridge_seen:
                if self.drop_bridge_lines:
                    new_bridges = new_bridges[
                        :-self.drop_bridge_lines]
                self.bridges = new_bridges
            return "250 OK\r\n"
        if command == "RESETCONF Bridge":
            self.bridges = list(self.default_bridges)
            return "250 OK\r\n"
        return "510 Unrecognized command\r\n"

    def recv(self, _size):
        chunk, self._pending = self._pending, b""
        return chunk

    def close(self):
        pass


def stateful_control(**kwargs):
    sock = StatefulTorSocket(**kwargs)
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
        self.assertIn("Exec=/usr/bin/python3 -I /usr/local/bin/marock-tor", text)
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
        self.assertFalse(os.path.lexists(
            os.path.join(wants, "marock-tor-rotate.service")))
        # The rotate oneshot must not declare WantedBy=multi-user
        # (the init-bottom hook enables only those units), while
        # tor-hardening must. Wants symlinks are hook-created, not
        # shipped in the repo (see wants_helper).
        rotate = os.path.join(
            ROOT, "apps/rootfs/lib/systemd/system/"
                  "marock-tor-rotate.service")
        with open(rotate, encoding="utf-8") as fh:
            self.assertNotIn("WantedBy=multi-user.target", fh.read())
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from wants_helper import assert_unit_enabled
        assert_unit_enabled(self, ROOT, "marock-tor-hardening.service")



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
        ctl, sock = stateful_control()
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
        self.assertEqual(sock.use_bridges, "0")
        # With a configured obfs4 line -> toggles on, verified.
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
        self.assertTrue(applied["data"]["verified"])
        self.assertFalse(applied["data"]["persistent"])
        self.assertEqual(sock.use_bridges, "1")
        self.assertEqual(len(sock.bridges), 1)
        # Address must never be reported back to the GUI.
        self.assertNotIn("192.0.2.1", str(applied))
        off = torctl.set_bridges("off", control_factory=lambda: ctl,
                                 torrc_paths=(torrc,))
        self.assertTrue(off["ok"], off)
        self.assertEqual(sock.use_bridges, "0")
        self.assertFalse(torctl.set_bridges(
            "vpn", control_factory=lambda: ctl,
            torrc_paths=(torrc,))["ok"])


class TestTorAuditFixes(FixtureDir):
    def paths(self):
        return dict(consensus_paths=(self.consensus,),
                    geoip_paths=(self.geoip,))

    def test_snowflake_bridge_line_with_commas_accepted(self):
        # Real snowflake lines contain commas (fronts=a,b,c); the old
        # torrc regex rejected them, so snowflake could never enable.
        torrc = os.path.join(self.tmp.name, "torrc")
        with open(torrc, "w") as fh:
            fh.write("Bridge snowflake 192.0.2.3:80 "
                     "2B280B23F1D1F4A2BAA7B8F9C0D1E2F3A4B5C6D7 "
                     "fingerprint=2B280B23F1D1F4A2BAA7B8F9C0D1E2F3A4B5C6D7 "
                     "url=https://snowflake-broker.torproject.net/ "
                     "fronts=cdn.example.com,cdn2.example.com "
                     "ice=stun:stun.example.com:3478\n")
        found = torctl._torrc_bridge_lines((torrc,))
        self.assertEqual(len(found["snowflake"]), 1)

    def test_relay_index_cached_until_consensus_changes(self):
        torctl._INDEX_CACHE.clear()
        first, err = torctl._relay_index(**self.paths())
        self.assertIsNone(err)
        second, err = torctl._relay_index(**self.paths())
        self.assertIs(first, second)  # same object: no re-parse
        with open(self.consensus, "a") as fh:
            fh.write("\n# changed\n")
        os.utime(self.consensus, None)
        third, err = torctl._relay_index(**self.paths())
        self.assertIsNot(first, third)

    def test_relays_bool_limit_rejected(self):
        self.assertFalse(torctl.relays(limit=True, **self.paths())["ok"])

    def test_gui_rendering_caps_present(self):
        gui = os.path.join(ROOT, "apps", "rootfs", "usr", "local",
                           "bin", "marock-tor")
        with open(gui, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("TABLE_MAX_ROWS = 100", text)
        self.assertIn("GLOBE_MAX_DOTS = 400", text)
        self.assertIn("relays[:TABLE_MAX_ROWS]", text)
        self.assertIn("def set_relays", text)


class TestSecurityRegressions(FixtureDir):
    def paths(self):
        return dict(consensus_paths=(self.consensus,),
                    geoip_paths=(self.geoip,))

    def test_trailing_newline_country_and_fingerprint_rejected(self):
        # re "$" matches before a final newline: "DE\n" used to pass
        # validation and inject a bare LF into the control protocol.
        ctl, sock = fake_control(BASE_REPLIES)
        for bad in ("DE\n", "DE\r\nSIGNAL SHUTDOWN", "D E", "DE "):
            self.assertFalse(torctl.set_exit_country(
                bad, control_factory=lambda: ctl)["ok"], bad)
        self.assertFalse(torctl.set_exit_relay(
            FP_EXIT + "\n", control_factory=lambda: ctl,
            **self.paths())["ok"])
        self.assertFalse(any("SETCONF" in c for c in sock.sent))

    def test_control_command_injection_barrier(self):
        ctl, sock = fake_control(BASE_REPLIES)
        ctl.connect()
        for call in (
                lambda: ctl.setconf(ExitNodes="{de} StrictNodes=0"),
                lambda: ctl.setconf(**{"ExitNodes\nSIGNAL SHUTDOWN": "1"}),
                lambda: ctl.getinfo("version\r\nSIGNAL SHUTDOWN"),
                lambda: ctl.signal("NEWNYM\r\nQUIT"),
                lambda: ctl.resetconf("ExitNodes", "x y"),
                lambda: ctl.setconf(Bridge='"a" UseBridges=1')):
            with self.assertRaises(torctl.TorError):
                call()
        self.assertEqual(sock.sent, ["AUTHENTICATE"])

    def test_exclude_country_drops_poisoned_getconf_tokens(self):
        replies = {k: v for k, v in BASE_REPLIES.items()
                   if k != "GETCONF"}
        replies["GETCONF ExcludeNodes"] = (
            "250-ExcludeNodes={fr},evil UseBridges=1,{de}\r\n250 OK\r\n")
        ctl, sock = fake_control(replies)
        result = torctl.exclude_country("NL",
                                        control_factory=lambda: ctl)
        self.assertTrue(result["ok"], result)
        sent = [c for c in sock.sent if c.startswith("SETCONF")]
        self.assertEqual(len(sent), 1)
        self.assertNotIn("UseBridges", sent[0])
        self.assertIn("{fr}", sent[0])
        self.assertIn("{nl}", sent[0])

    def test_cookie_wrong_length_no_auth_downgrade(self):
        cookie = os.path.join(self.tmp.name, "cookie")
        with open(cookie, "wb") as fh:
            fh.write(b"short")
        sock = FakeSocket(BASE_REPLIES)
        ctl = torctl.TorControl(cookie_paths=(cookie,),
                                socket_factory=lambda: sock)
        with self.assertRaises(torctl.TorError):
            ctl.connect()
        self.assertEqual(sock.sent, [])  # no bare AUTHENTICATE fallback

    def test_cookie_huge_file_rejected(self):
        cookie = os.path.join(self.tmp.name, "cookie")
        with open(cookie, "wb") as fh:
            fh.write(b"A" * 100000)
        sock = FakeSocket(BASE_REPLIES)
        ctl = torctl.TorControl(cookie_paths=(cookie,),
                                socket_factory=lambda: sock)
        with self.assertRaises(torctl.TorError):
            ctl.connect()
        self.assertEqual(sock.sent, [])

    def test_unbounded_control_line_rejected(self):
        class Flood:
            def sendall(self, data):
                pass

            def recv(self, _n):
                return b"A" * 65536  # never CRLF

            def close(self):
                pass
        ctl = torctl.TorControl(cookie_paths=(),
                                socket_factory=Flood)
        with self.assertRaises(torctl.TorError):
            ctl.connect()

    def test_consensus_malformed_relays_sanitized(self):
        text = (
            "r evil\x1b[31mname " + identity_b64(FP_GUARD) +
            " d 2026-12-17 12:00:00 999.1.1.1 9001 0\n"
            "s Fast Guard Running Valid <script>\n"
            "w Bandwidth=-5\n"
            "r shortid " +
            base64.b64encode(b"\x01" * 10).decode().rstrip("=") +
            " d 2026-12-17 12:00:00 192.0.2.1 9001 0\n"
            "s Fast Running Valid\nw Bandwidth=99999999999999\n")
        relays = torctl.parse_consensus(text)
        self.assertEqual(len(relays), 1)  # 10-byte identity dropped
        self.assertEqual(relays[0]["name"], "?")
        self.assertIsNone(relays[0]["ip"])
        self.assertNotIn("<script>", relays[0]["flags"])
        self.assertEqual(relays[0]["bandwidth"], 0)

    def test_geoip_malformed_rows_skipped(self):
        path = os.path.join(self.tmp.name, "geoip-bad")
        with open(path, "w") as fh:
            fh.write("100,50,DE\n")          # start > end
            fh.write("0,4294967296,DE\n")    # out of IPv4 range
            fh.write("0,100,DEU\n")          # not ISO2
            fh.write("0,100,D\x1b\n")       # control in cc
            fh.write("99999999999,99999999999,DE\n")
            fh.write(f"{ip_int('192.0.2.0')},{ip_int('192.0.2.255')},DE\n")
        geoip = torctl.load_geoip(path)
        self.assertEqual(torctl.geoip_country(geoip, "192.0.2.9"), "DE")
        self.assertIsNone(torctl.geoip_country(geoip, "0.0.0.50"))
        for bad_ip in ("+192.0.2.9", "192.0.2.9999", "192.0.2",
                       " 192.0.2.9", None, 42):
            self.assertIsNone(torctl.geoip_country(geoip, bad_ip))

    def test_bridge_line_quote_injection_and_caps(self):
        torrc = os.path.join(self.tmp.name, "torrc")
        with open(torrc, "w") as fh:
            fh.write('Bridge obfs4 192.0.2.1:443 AAAA cert=x" '
                     'UseBridges=0\n')
            fh.write("Bridge obfs4 192.0.2.2:443 " + "A" * 40 +
                     " cert=abc\n")
            for i in range(50):
                fh.write(f"Bridge obfs4 192.0.2.{i}:443 " + "B" * 40 +
                         " cert=abc\n")
        found = torctl._torrc_bridge_lines((torrc,))
        self.assertTrue(all('"' not in ln for ln in found["obfs4"]))
        self.assertLessEqual(len(found["obfs4"]), 32)

    def test_rotation_write_symlink_tmp_not_followed(self):
        conf = os.path.join(self.tmp.name, "tor-rotation.conf")
        victim = os.path.join(self.tmp.name, "victim")
        with open(victim, "w") as fh:
            fh.write("original")
        os.symlink(victim, conf + ".tmp")
        torctl._write_rotation(30, conf)
        with open(victim) as fh:
            self.assertEqual(fh.read(), "original")
        self.assertEqual(torctl.read_rotation(conf), 30)

    def test_handle_bad_params(self):
        self.assertFalse(torctl.handle("tor_status", "x")["ok"])
        self.assertFalse(torctl.handle(["tor_status"], {})["ok"])
        self.assertFalse(torctl.handle("tor_set_bridges",
                                       {"mode": "obfs4\nQUIT"})["ok"])

    def test_rotate_script_hardening(self):
        path = os.path.join(ROOT, "apps/rootfs/usr/local/sbin/"
                                  "marock-tor-rotate")
        with open(path) as fh:
            text = fh.read()
        self.assertNotIn('> "$STAMP"', text)      # symlink-follow write
        self.assertIn("mktemp", text)
        self.assertIn("read(65)", text)           # capped cookie read
        self.assertIn("codes[1]", text)           # NEWNYM itself checked

class TestTorGui3dPlus(unittest.TestCase):
    """Helpers puros del GUI 3D+ (sin Gtk: el módulo no lo importa
    en el nivel superior) + presencia de zoom/hover/filtro."""

    @classmethod
    def setUpClass(cls):
        from importlib.machinery import SourceFileLoader
        loader = SourceFileLoader("marock_tor", GUI)
        spec = importlib.util.spec_from_loader("marock_tor", loader)
        cls.gui = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.gui)
        with open(GUI, encoding="utf-8") as fh:
            cls.text = fh.read()

    def test_clamp_zoom_bounds_and_garbage(self):
        g = self.gui
        self.assertEqual(g.clamp_zoom(1.0), 1.0)
        self.assertEqual(g.clamp_zoom(99), g.ZOOM_MAX)
        self.assertEqual(g.clamp_zoom(0.01), g.ZOOM_MIN)
        self.assertEqual(g.clamp_zoom("x"), 1.0)
        self.assertEqual(g.clamp_zoom(None), 1.0)

    def test_format_bandwidth(self):
        g = self.gui
        self.assertEqual(g.format_bandwidth(0), "0 KB/s")
        self.assertEqual(g.format_bandwidth(512), "512 KB/s")
        self.assertEqual(g.format_bandwidth(1024), "1.0 MB/s")
        self.assertEqual(g.format_bandwidth(15360), "15.0 MB/s")
        self.assertEqual(g.format_bandwidth(-5), "0 KB/s")
        self.assertEqual(g.format_bandwidth(None), "? KB/s")

    def test_relay_dot_color_matches_legend(self):
        g = self.gui
        self.assertEqual(g.relay_dot_color(["Guard", "Exit"]),
                         g.COLOR_DANGER)
        self.assertEqual(g.relay_dot_color(["Guard"]), g.COLOR_OK)
        self.assertEqual(g.relay_dot_color(["Exit"]), g.COLOR_WARN)
        self.assertEqual(g.relay_dot_color([]), g.COLOR_ACCENT)
        self.assertEqual(g.relay_dot_color(None), g.COLOR_ACCENT)

    def test_filter_relays_local_only(self):
        relays = [
            {"name": "Alpha", "country": "DE", "fingerprint": "AA11",
             "flags": ["Guard", "Fast"]},
            {"name": "beta", "country": "NL", "fingerprint": "BB22",
             "flags": ["Exit"]},
            {"name": None, "country": None, "fingerprint": None,
             "flags": None},
        ]
        g = self.gui
        self.assertEqual(len(g.filter_relays(relays, "")), 3)
        self.assertEqual(len(g.filter_relays(relays, "  ")), 3)
        self.assertEqual([r["name"] for r in
                          g.filter_relays(relays, "guard")], ["Alpha"])
        self.assertEqual([r["name"] for r in
                          g.filter_relays(relays, "NL")], ["beta"])
        self.assertEqual([r["name"] for r in
                          g.filter_relays(relays, "aa11")], ["Alpha"])
        self.assertEqual(g.filter_relays(relays, "zzz"), [])
        self.assertEqual(g.filter_relays(None, "x"), [])

    def test_nearest_projected_visible_and_range(self):
        g = self.gui
        pts = [(100, 100, True), (104, 100, True), (100, 100, False)]
        self.assertEqual(g.nearest_projected(pts, 103, 100), 1)
        self.assertEqual(g.nearest_projected(pts, 100, 100), 0)
        self.assertIsNone(g.nearest_projected(pts, 200, 200))
        self.assertIsNone(g.nearest_projected([], 0, 0))
        # Solo el invisible está cerca: no se elige.
        self.assertIsNone(g.nearest_projected(
            [(0, 0, False)], 0, 0))

    def test_pulse_radius_bounded(self):
        for t in (0, 0.5, 1.3, 10, 1000):
            self.assertTrue(14.0 <= self.gui.pulse_radius(t) <= 18.0)

    def test_gui_wiring_present(self):
        for needle in ("scroll-event", "on_scroll", "clamp_zoom",
                       "_update_hover", "nearest_projected",
                       "filter_entry", "filter_relays",
                       "row-activated", "on_row_activated",
                       "bootstrap_bar", "Gtk.ProgressBar",
                       "pulse_radius", "set_dash",
                       "get_accessible", "KEY_Left", "KEY_plus"):
            self.assertIn(needle, self.text)
        # Sin regresión: caps y advertencias intactos.
        self.assertIn("TABLE_MAX_ROWS = 100", self.text)
        self.assertIn("WARNING_PIN_RELAY", self.text)



OBFS4_LINE = ("obfs4 192.0.2.{n}:443 " + "A" * 40 +
              " cert=abc{n} iat-mode=0")
SNOWFLAKE_LINE = ("snowflake 192.0.2.3:80 " + "B" * 40 +
                  " fingerprint=" + "B" * 40 +
                  " url=https://snowflake-broker.example/ "
                  "fronts=cdn.example.com ice=stun:stun.example.com:3478")


class TestBridgesAntiIsp(FixtureDir):
    def torrc_with(self, *lines):
        torrc = os.path.join(self.tmp.name, "torrc")
        with open(torrc, "w") as fh:
            for line in lines:
                fh.write("Bridge " + line + "\n")
        return torrc

    def test_all_bridge_lines_applied_in_one_setconf(self):
        # Regression: separate SETCONF commands reset the Bridge list
        # each time, leaving only the last line while claiming all.
        torrc = self.torrc_with(*[OBFS4_LINE.format(n=n)
                                  for n in (1, 2, 3)])
        ctl, sock = stateful_control()
        result = torctl.set_bridges("obfs4",
                                    control_factory=lambda: ctl,
                                    torrc_paths=(torrc,))
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["bridge_lines"], 3)
        self.assertEqual(len(sock.bridges), 3)
        setconfs = [c for c in sock.sent if c.startswith("SETCONF")]
        self.assertEqual(len(setconfs), 1)
        self.assertEqual(setconfs[0].count("Bridge="), 3)
        self.assertIn("UseBridges=1", setconfs[0])

    def test_switching_mode_replaces_not_mixes(self):
        torrc = self.torrc_with(OBFS4_LINE.format(n=1), SNOWFLAKE_LINE)
        ctl, sock = stateful_control(
            use_bridges="1", bridges=[OBFS4_LINE.format(n=1)])
        result = torctl.set_bridges("snowflake",
                                    control_factory=lambda: ctl,
                                    torrc_paths=(torrc,))
        self.assertTrue(result["ok"], result)
        self.assertEqual(sock.bridges, [SNOWFLAKE_LINE])
        status = torctl.isp_status(control_factory=lambda: ctl,
                                   torrc_paths=(torrc,))
        self.assertTrue(status["data"]["bridges_in_use"])
        self.assertEqual(status["data"]["active_bridge_modes"],
                         ["snowflake"])
        self.assertEqual(status["data"]["transports"], ["snowflake"])
        self.assertNotIn("192.0.2", str(status))

    def test_missing_plugin_fails_closed_without_mutation(self):
        torrc = self.torrc_with(OBFS4_LINE.format(n=1))
        ctl, sock = stateful_control(
            plugins=["snowflake exec /usr/bin/snowflake-client"])
        result = torctl.set_bridges("obfs4",
                                    control_factory=lambda: ctl,
                                    torrc_paths=(torrc,))
        self.assertFalse(result["ok"])
        self.assertIn("plugin", result["error"])
        self.assertEqual(sock.use_bridges, "0")
        self.assertEqual(sock.bridges, [])
        self.assertFalse(any(c.startswith("SETCONF")
                             for c in sock.sent))

    def test_setconf_failure_rolls_back_and_leaks_no_address(self):
        torrc = self.torrc_with(OBFS4_LINE.format(n=9), SNOWFLAKE_LINE)
        ctl, sock = stateful_control(
            use_bridges="1", bridges=[SNOWFLAKE_LINE],
            fail_setconf_containing="192.0.2.9")
        result = torctl.set_bridges("obfs4",
                                    control_factory=lambda: ctl,
                                    torrc_paths=(torrc,))
        self.assertFalse(result["ok"])
        self.assertIn("restauró", result["error"])
        self.assertNotIn("192.0.2.9", str(result))
        self.assertEqual(sock.use_bridges, "1")
        self.assertEqual(sock.bridges, [SNOWFLAKE_LINE])

    def test_verification_mismatch_rolls_back(self):
        torrc = self.torrc_with(OBFS4_LINE.format(n=1),
                                OBFS4_LINE.format(n=2))
        ctl, sock = stateful_control(drop_bridge_lines=1)
        result = torctl.set_bridges("obfs4",
                                    control_factory=lambda: ctl,
                                    torrc_paths=(torrc,))
        self.assertFalse(result["ok"])
        self.assertEqual(sock.use_bridges, "0")
        self.assertEqual(sock.bridges, [])

    def test_isp_status_usebridges_without_bridges_is_not_cover(self):
        torrc = self.torrc_with()
        ctl, _sock = stateful_control(use_bridges="1", bridges=[])
        result = torctl.isp_status(control_factory=lambda: ctl,
                                   torrc_paths=(torrc,))
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["data"]["bridges_in_use"])
        self.assertEqual(result["data"]["transports"], [])
        self.assertTrue(result["data"]["warnings"])

    def test_isp_status_bootstrap_incomplete_warns(self):
        torrc = self.torrc_with(SNOWFLAKE_LINE)
        ctl, _sock = stateful_control(
            use_bridges="1", bridges=[SNOWFLAKE_LINE], bootstrap=40)
        result = torctl.isp_status(control_factory=lambda: ctl,
                                   torrc_paths=(torrc,))
        self.assertTrue(result["data"]["bridges_in_use"])
        self.assertFalse(result["data"]["bootstrap_complete"])
        self.assertTrue(any("40%" in w
                            for w in result["data"]["warnings"]))

    def test_isp_status_missing_plugin_is_not_cover(self):
        torrc = self.torrc_with(OBFS4_LINE.format(n=1))
        ctl, _sock = stateful_control(
            use_bridges="1", bridges=[OBFS4_LINE.format(n=1)],
            plugins=[])
        result = torctl.isp_status(control_factory=lambda: ctl,
                                   torrc_paths=(torrc,))
        self.assertFalse(result["data"]["bridges_in_use"])
        self.assertTrue(any("plugin" in w
                            for w in result["data"]["warnings"]))

    def test_bridge_value_structure_validation(self):
        valid = [
            ("obfs4", OBFS4_LINE.format(n=1)),
            ("obfs4", "obfs4 [2001:db8::1]:443 " + "A" * 40 +
             " cert=abc"),
            ("obfs4", "obfs4 bridge.example.com:8443 cert=abc"),
            ("snowflake", SNOWFLAKE_LINE),
            ("meek", "meek_lite 192.0.2.2:443 "
             "url=https://meek.example/ front=cdn.example.com"),
        ]
        for mode, value in valid:
            self.assertTrue(torctl._valid_bridge_value(mode, value),
                            value)
        invalid = [
            ("obfs4", "obfs4 192.0.2.1:443 " + "A" * 40),  # no cert
            ("obfs4", "obfs4 192.0.2.1:0 cert=abc"),       # bad port
            ("obfs4", "obfs4 192.0.2.1:99999 cert=abc"),
            ("obfs4", "obfs4 999.0.2.1:443 cert=abc"),     # bad IPv4
            ("obfs4", "obfs4 192.0.2.1:443 cert=a cert=b"),
            ("obfs4", "obfs4 192.0.2.1:443 notafingerprint cert=a"),
            ("snowflake", "snowflake 192.0.2.3:80 fronts=x"),  # no url
            ("meek", "meek_lite 192.0.2.2:443 "
             "url=https://meek.example/"),                 # no front
            ("obfs4", SNOWFLAKE_LINE),                     # wrong mode
        ]
        for mode, value in invalid:
            self.assertFalse(torctl._valid_bridge_value(mode, value),
                             value)
        # Broken lines in torrc are not counted as configured.
        torrc = self.torrc_with("obfs4 192.0.2.1:443 " + "A" * 40,
                                OBFS4_LINE.format(n=2))
        found = torctl._torrc_bridge_lines((torrc,))
        self.assertEqual(len(found["obfs4"]), 1)

    def test_setconf_pairs_injection_barrier(self):
        ctl, sock = stateful_control()
        ctl.connect()
        with self.assertRaises(torctl.TorError):
            ctl.setconf_pairs([("Bridge", '"a" UseBridges=1')])
        with self.assertRaises(torctl.TorError):
            ctl.setconf_pairs([("Bridge\nQUIT", "1")])
        self.assertEqual(sock.sent, ["AUTHENTICATE"])


if __name__ == "__main__":
    unittest.main()
