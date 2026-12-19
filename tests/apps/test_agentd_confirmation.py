#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Interactive-confirmation tests for marock-agentd (gap G-04).

Destructive / de-protecting actions must not execute on uid 1000 +
a public string alone: they need a single-use challenge code shown
over a channel the requesting process cannot read (verified Marock
GUI first, console tty second), typed back by the user. A session-bus
notification is NEVER a delivery channel: any same-uid process can
BecomeMonitor/eavesdrop on the session bus (default session.conf
allows it), so the notification may only be a code-less alert sent
after a tty delivery. Benign and protecting-direction actions must
keep working with no challenge. Delivery is stubbed except where
the channel itself is under test (fake session bus, a real
dbus-daemon session bus with a BecomeMonitor client, fake /proc for
GUI verification).

Run: python3 -m unittest tests.apps.test_agentd_confirmation -v
 or: python3 tests/apps/test_agentd_confirmation.py
"""
import importlib.util
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ROOTFS = os.path.join(REPO, "apps", "rootfs")
AGENTD = os.path.join(ROOTFS, "usr", "local", "sbin", "marock-agentd")

_TMP = tempfile.mkdtemp(prefix="marock-agentd-confirm-")
os.environ["MAROCK_AGENTD_ALLOW_ENV"] = "1"
os.environ["MAROCK_LIB_DIR"] = os.path.join(_TMP, "lib")
os.environ["MAROCK_ETC_DIR"] = os.path.join(_TMP, "etc")
os.environ["MAROCK_NFT_DIR"] = os.path.join(ROOTFS, "etc", "nftables")

from importlib.machinery import SourceFileLoader
_spec = importlib.util.spec_from_loader(
    "marock_agentd_confirm", SourceFileLoader("marock_agentd_confirm",
                                              AGENTD))
agentd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agentd)

PROTECTED = [
    ("persistence_erase", {"confirm": "BORRAR"}),
    ("camera_set", {"enabled": True}),
    ("mic_set", {"enabled": True}),
    ("gps_set", {"enabled": True}),
    ("bluetooth_set", {"enabled": True}),
    ("network_kill_set", {"killed": False}),
    ("killswitch_set", {"enabled": False}),
    ("killswitch_restore", {}),
    ("killswitch_apply_boot_decision", {}),
    ("duress_setup", {"pin": "739184", "erase_persistence": True}),
    ("persistence_create",
     {"passphrase": "a-long-enough-passphrase", "size_gib": 4}),
    ("killswitch_log_setup", {"passphrase": "a-long-enough-passphrase"}),
    ("profile_apply", {"name": "Casa"}),
    ("profile_delete", {"name": "Casa"}),
    ("stingray_guard_set", {"enabled": False}),
    ("stingray_guard_set", {"autodisconnect": False}),
    ("tor_set_exit_relay", {"fingerprint": "A" * 40}),
    ("tor_set_entry_relay", {"fingerprint": "B" * 40}),
    ("tor_random_relay", {"role": "exit"}),
    ("tor_set_exit_country", {"country": "NL"}),
    ("tor_set_entry_country", {"cc": "NL"}),
    ("tor_exclude_country", {"cc": "US"}),
    ("tor_set_bridges", {"mode": "obfs4"}),
    ("tor_set_bridges", {"mode": "off"}),
    ("tor_set_rotation", {"minutes": 0}),
    ("update_set_channel", {"channel": "experimental"}),
]

BENIGN = [
    ("camera_set", {"enabled": False}),
    ("mic_set", {"enabled": False}),
    ("gps_set", {"enabled": False}),
    ("bluetooth_set", {"enabled": False}),
    ("network_kill_set", {"killed": True}),
    ("killswitch_set", {"enabled": True}),
    ("killswitch_panic", {}),
    ("cellular_kill", {}),
    ("duress_trigger", {"pin": "739184"}),
    ("persistence_lock", {}),
    ("persistence_unlock", {"passphrase": "whatever-passphrase"}),
    ("boot_password_change",
     {"old": "old-passphrase-x", "new": "new-passphrase-y"}),
    ("tor_new_identity", {}),
    ("tor_restart", {}),
    ("tor_set_rotation", {"minutes": 30}),
    ("tor_set_exit_country", {"cc": None}),
    ("tor_clear_node_prefs", {}),
    ("stingray_guard_set", {"enabled": True}),
    ("appnet_set", {"app_id": "org.example.App", "mode": "tor"}),
    ("update_set_channel", {"channel": "stable"}),
    ("status", {}),
]


class ConfirmationTestCase(unittest.TestCase):
    def setUp(self):
        self.executed = []
        self.delivered = []
        self._saved_actions = dict(agentd.ACTIONS)
        self._saved_delivery = agentd._deliver_confirmation
        self._saved_fw_mode = agentd.firewall_mode
        self._saved_limiters = (agentd.MUTATION_LIMITER,
                                agentd.SECRET_LIMITER,
                                agentd.DURESS_LIMITER)
        agentd.MUTATION_LIMITER = agentd.RateLimiter(1000, 60.0)
        agentd.SECRET_LIMITER = agentd.RateLimiter(1000, 300.0)
        agentd.DURESS_LIMITER = agentd.RateLimiter(1000, 300.0)
        agentd.firewall_mode = lambda: "lockdown"
        for action in list(agentd.ACTIONS):
            agentd.ACTIONS[action] = self._recorder(action)
        agentd._deliver_confirmation = self._deliver
        self.reset_challenges()

    def tearDown(self):
        agentd.ACTIONS.clear()
        agentd.ACTIONS.update(self._saved_actions)
        agentd._deliver_confirmation = self._saved_delivery
        agentd.firewall_mode = self._saved_fw_mode
        (agentd.MUTATION_LIMITER, agentd.SECRET_LIMITER,
         agentd.DURESS_LIMITER) = self._saved_limiters
        self.reset_challenges()

    def reset_challenges(self):
        with agentd._CHALLENGE_LOCK:
            agentd._CHALLENGES.clear()
            agentd._CONFIRM_CREATE_LIMITERS.clear()
            agentd._CONFIRM_CREATE_LIMITER = agentd.RateLimiter(
                10, 300.0)

    def _recorder(self, action):
        def run(params):
            self.executed.append((action, dict(params)))
            return {"done": action}
        return run

    def _deliver(self, action, reason, code, uid, pid):
        self.delivered.append((action, code, uid, pid))
        # "tty" is a real delivery channel; "notification" never is
        # (same-uid BecomeMonitor can read the session bus, G-04).
        return "tty"

    def call(self, action, params=None, uid=1000, pid="self"):
        # Challenges bind to pid+starttime, so the default caller is
        # this real test process; pid=None stays available for the
        # no-peer-pid fail-closed test.
        if pid == "self":
            pid = os.getpid()
        return agentd.handle_request(
            {"action": action, "params": params or {}},
            caller_uid=uid, caller_pid=pid)

    def issue(self, action, params):
        resp = self.call(action, params)
        self.assertFalse(resp["ok"], resp)
        self.assertEqual(resp["error"], "confirmation_required", resp)
        return resp["data"]["challenge_id"], self.delivered[-1][1]


class ProtectedActionsTests(ConfirmationTestCase):
    def test_protected_actions_need_typed_code(self):
        for action, params in PROTECTED:
            with self.subTest(action=action, params=params):
                self.reset_challenges()
                self.executed.clear()
                self.delivered.clear()
                challenge_id, code = self.issue(action, params)
                # Not executed, code not leaked over the socket.
                self.assertEqual(self.executed, [])
                resp = self.call(action, params)
                self.assertNotIn(code, json.dumps(resp))
                # Typed back (case/hyphen-insensitive): executes once,
                # confirmation fields stripped before the action.
                self.reset_challenges()
                self.delivered.clear()
                challenge_id, code = self.issue(action, params)
                confirmed = dict(params, challenge_id=challenge_id,
                                 confirm_code=code.lower().replace(
                                     "-", " "))
                resp = self.call(action, confirmed)
                self.assertTrue(resp["ok"], resp)
                self.assertEqual(len(self.executed), 1)
                self.assertEqual(self.executed[0][0], action)
                self.assertNotIn("confirm_code", self.executed[0][1])
                self.assertNotIn("challenge_id", self.executed[0][1])
                # Single-use: replaying the same code fails.
                resp = self.call(action, confirmed)
                self.assertFalse(resp["ok"], resp)
                self.assertEqual(resp["error"], "confirmation_invalid")
                self.assertEqual(len(self.executed), 1)

    def test_borrar_string_alone_never_erases(self):
        resp = self.call("persistence_erase", {"confirm": "BORRAR"})
        self.assertEqual(resp["error"], "confirmation_required")
        self.assertEqual(self.executed, [])
        # Wrong typo-guard still gets its own validation error and
        # issues no challenge (no notification spam for garbage).
        # Real action fn: validation lives there, not in the recorder.
        agentd.ACTIONS["persistence_erase"] = \
            self._saved_actions["persistence_erase"]
        self.delivered.clear()
        resp = self.call("persistence_erase", {"confirm": "borrar"})
        self.assertIn("BORRAR", resp["error"])
        self.assertEqual(self.delivered, [])

    def test_firewall_only_downgrade_is_protected(self):
        # Current mode stubbed to lockdown.
        for mode, protected in (("normal", True), ("secure", True),
                                ("lockdown", False)):
            with self.subTest(mode=mode):
                self.reset_challenges()
                self.executed.clear()
                resp = self.call("firewall_set", {"mode": mode})
                if protected:
                    self.assertEqual(resp["error"],
                                     "confirmation_required")
                    self.assertEqual(self.executed, [])
                else:
                    self.assertTrue(resp["ok"], resp)
        agentd.firewall_mode = lambda: "normal"
        for mode in ("secure", "lockdown", "normal"):
            self.reset_challenges()
            resp = self.call("firewall_set", {"mode": mode})
            self.assertTrue(resp["ok"], (mode, resp))

    def test_benign_actions_unchallenged(self):
        for action, params in BENIGN:
            with self.subTest(action=action):
                self.delivered.clear()
                resp = self.call(action, params)
                self.assertTrue(resp["ok"], resp)
                self.assertEqual(self.delivered, [])

    def test_root_bypasses_confirmation(self):
        for action, params in PROTECTED[:6]:
            resp = self.call(action, params, uid=0, pid=1)
            self.assertTrue(resp["ok"], (action, resp))
        self.assertEqual(self.delivered, [])

    def test_invalid_params_issue_no_challenge(self):
        # Real action fns: parameter validation lives there.
        agentd.ACTIONS.update(self._saved_actions)
        for action, params in (
                ("camera_set", {"enabled": "yes"}),
                ("duress_setup", {"pin": "12"}),
                ("tor_set_exit_relay", {"fingerprint": "XYZ"}),
                ("profile_apply", {"name": "../../etc"}),
                ("update_set_channel", {"channel": "nightly"})):
            resp = self.call(action, params)
            self.assertFalse(resp["ok"], resp)
            self.assertNotEqual(resp["error"], "confirmation_required")
        self.assertEqual(self.delivered, [])
        self.assertEqual(self.executed, [])


class ChallengeLifecycleTests(ConfirmationTestCase):
    def test_wrong_code_attempts_burn_challenge(self):
        challenge_id, code = self.issue("camera_set", {"enabled": True})
        wrong = "AAAA-AAAA" if code != "AAAA-AAAA" else "BBBB-BBBB"
        for _ in range(agentd.CONFIRM_MAX_ATTEMPTS):
            resp = self.call("camera_set",
                             {"enabled": True,
                              "challenge_id": challenge_id,
                              "confirm_code": wrong})
            self.assertEqual(resp["error"], "confirmation_invalid")
        # Even the right code is dead now.
        resp = self.call("camera_set",
                         {"enabled": True,
                          "challenge_id": challenge_id,
                          "confirm_code": code})
        self.assertEqual(resp["error"], "confirmation_invalid")
        self.assertEqual(self.executed, [])

    def test_expired_challenge_rejected(self):
        challenge_id, code = self.issue("mic_set", {"enabled": True})
        with agentd._CHALLENGE_LOCK:
            agentd._CHALLENGES[challenge_id].expires_at = 0
        resp = self.call("mic_set",
                         {"enabled": True,
                          "challenge_id": challenge_id,
                          "confirm_code": code})
        self.assertEqual(resp["error"], "confirmation_expired")
        self.assertEqual(self.executed, [])

    def test_challenge_bound_to_action_params_and_uid(self):
        challenge_id, code = self.issue(
            "tor_set_exit_country", {"country": "NL"})
        # Same code, different params: rejected and challenge burned.
        resp = self.call("tor_set_exit_country",
                         {"country": "US",
                          "challenge_id": challenge_id,
                          "confirm_code": code})
        self.assertEqual(resp["error"], "confirmation_invalid")
        resp = self.call("tor_set_exit_country",
                         {"country": "NL",
                          "challenge_id": challenge_id,
                          "confirm_code": code})
        self.assertEqual(resp["error"], "confirmation_invalid")
        # Different action / different uid.
        challenge_id, code = self.issue("camera_set", {"enabled": True})
        resp = self.call("mic_set",
                         {"enabled": True,
                          "challenge_id": challenge_id,
                          "confirm_code": code})
        self.assertEqual(resp["error"], "confirmation_invalid")
        challenge_id, code = self.issue("camera_set", {"enabled": True})
        resp = self.call("camera_set",
                         {"enabled": True,
                          "challenge_id": challenge_id,
                          "confirm_code": code}, uid=0, pid=1)
        # Root bypasses, but must not consume/validate the challenge
        # for uid 1000 afterwards... it executes as root by design.
        self.assertTrue(resp["ok"], resp)

    def test_no_delivery_channel_fails_closed(self):
        agentd._deliver_confirmation = lambda *a: None
        resp = self.call("persistence_erase", {"confirm": "BORRAR"})
        self.assertEqual(resp["error"], "confirmation_unavailable")
        self.assertEqual(self.executed, [])
        with agentd._CHALLENGE_LOCK:
            self.assertEqual(agentd._CHALLENGES, {})

    def test_no_peer_pid_fails_closed(self):
        resp = self.call("camera_set", {"enabled": True}, pid=None)
        self.assertEqual(resp["error"], "confirmation_unavailable")
        self.assertEqual(self.delivered, [])
        self.assertEqual(self.executed, [])

    def test_creation_rate_limited(self):
        for _ in range(3):  # per-action budget
            self.issue("camera_set", {"enabled": True})
        resp = self.call("camera_set", {"enabled": True})
        self.assertIn("too many confirmation", resp["error"])
        self.assertEqual(self.executed, [])

    def test_gui_delivery_is_the_only_socket_code(self):
        agentd._deliver_confirmation = lambda *a: "gui"
        resp = self.call("camera_set", {"enabled": True})
        self.assertEqual(resp["data"]["delivery"], "gui")
        self.assertRegex(resp["data"]["confirm_code"],
                         r"^[A-Z2-9]{4}-[A-Z2-9]{4}$")

    def test_code_never_logged_or_echoed(self):
        challenge_id, code = self.issue(
            "duress_setup", {"pin": "739184"})
        resp = self.call("duress_setup",
                         {"pin": "739184",
                          "challenge_id": challenge_id,
                          "confirm_code": "ZZZZ-ZZZZ"})
        self.assertNotIn(code, json.dumps(resp))
        self.assertNotIn("ZZZZ", json.dumps(resp))
        self.assertEqual(
            agentd._redact("code %s" % code, {"confirm_code": code}),
            "code [redacted]")


class DeliveryChannelTests(ConfirmationTestCase):
    def test_channel_order_and_gui_gate(self):
        # G-04 regression: the session bus is monitorable by any
        # same-uid process (BecomeMonitor/eavesdrop), so the code
        # must never travel in a Notify body. Order is verified
        # Marock GUI -> tty; the notification is only a code-less
        # alert after a tty delivery, never a fallback channel.
        # setUp stubbed delivery; restore the real channel logic.
        agentd._deliver_confirmation = self._saved_delivery
        saved = (agentd._notify_session, agentd._write_tty,
                 agentd._is_marock_gui)
        code = "ABCD-EFGH"
        try:
            alerts = []   # (summary, body) sent over the session bus
            ttys = []     # text written to the console tty
            agentd._notify_session = (
                lambda uid, s, b: alerts.append((s, b)) or True)
            agentd._write_tty = (
                lambda text: ttys.append(text) or True)

            # 1. Verified GUI caller: GUI channel, nothing on the
            #    bus, nothing on the tty.
            agentd._is_marock_gui = lambda pid, uid: True
            self.assertEqual(
                agentd._deliver_confirmation(
                    "camera_set", "activar la cámara", code,
                    1000, 4242),
                "gui")
            self.assertEqual(alerts, [])
            self.assertEqual(ttys, [])

            # 2. Non-GUI caller: tty carries the code; the bus
            #    alert that follows must not contain it in any
            #    normalisation (a monitor reads exactly this).
            agentd._is_marock_gui = lambda pid, uid: False
            self.assertEqual(
                agentd._deliver_confirmation(
                    "camera_set", "activar la cámara", code,
                    1000, 4242),
                "tty")
            self.assertIn(code, ttys[-1])
            self.assertEqual(len(alerts), 1)
            summary, body = alerts[0]
            for text in (summary, body):
                self.assertNotIn(code, text)
                self.assertNotIn(code.replace("-", ""), text)
                self.assertNotIn("ABCDEFGH", text.replace("-", "")
                                 .replace(" ", "").upper())

            # 3. A failing alert changes nothing: tty still counts.
            agentd._notify_session = lambda uid, s, b: False
            self.assertEqual(
                agentd._deliver_confirmation(
                    "camera_set", "x", code, 1000, 4242),
                "tty")

            # 4. No GUI and no tty: fail closed. Even though the
            #    notification would succeed, it must not be used
            #    as a delivery fallback and must not even be sent.
            alerts.clear()
            agentd._notify_session = (
                lambda uid, s, b: alerts.append((s, b)) or True)
            agentd._write_tty = lambda text: False
            self.assertIsNone(
                agentd._deliver_confirmation(
                    "camera_set", "x", code, 1000, 4242))
            self.assertEqual(alerts, [])
        finally:
            (agentd._notify_session, agentd._write_tty,
             agentd._is_marock_gui) = saved

    def test_is_marock_gui_fake_proc(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = os.path.join(tmp, "proc")
            gui_dir = os.path.join(tmp, "bin")
            os.makedirs(os.path.join(proc, "4242"))
            os.makedirs(gui_dir)
            script = os.path.join(gui_dir, "marock-control")
            with open(script, "w") as fh:
                fh.write("#!/usr/bin/python3 -I\n")
            os.chmod(script, 0o755)
            fake_python = os.path.join(tmp, "python3.12")
            with open(fake_python, "w") as fh:
                fh.write("x")
            os.symlink(fake_python, os.path.join(proc, "4242", "exe"))

            def write_proc(uid=1000, argv=None):
                with open(os.path.join(proc, "4242", "status"),
                          "w") as fh:
                    fh.write("Name:\tpython3\nUid:\t%d\t%d\t%d\t%d\n"
                             % (uid, uid, uid, uid))
                # stat: fields after ") " start at field 3; starttime
                # is field 22 -> index 19 of the remainder.
                rest = ["S"] + ["0"] * 18 + ["987654"] + ["0"] * 5
                with open(os.path.join(proc, "4242", "stat"),
                          "w") as fh:
                    fh.write("4242 (python3) " + " ".join(rest) + "\n")
                argv = argv or ["/usr/bin/python3", "-I", script]
                with open(os.path.join(proc, "4242", "cmdline"),
                          "wb") as fh:
                    fh.write(b"\x00".join(a.encode() for a in argv)
                             + b"\x00")

            saved = (agentd.PROC_DIR, agentd.GUI_BIN_DIR)
            agentd.PROC_DIR = proc
            agentd.GUI_BIN_DIR = gui_dir
            try:
                write_proc()
                self.assertTrue(agentd._is_marock_gui(4242, 1000))
                self.assertFalse(agentd._is_marock_gui(4242, 1001))
                # Isolated mode is required: shipped shebangs/Exec
                # all launch python3 -I, so no -I (or -s alone,
                # which still honours PYTHONPATH) is not a GUI peer.
                write_proc(argv=["/usr/bin/python3", script])
                self.assertFalse(agentd._is_marock_gui(4242, 1000))
                write_proc(argv=["/usr/bin/python3", "-s", script])
                self.assertFalse(agentd._is_marock_gui(4242, 1000))
                write_proc(argv=["/usr/bin/python3", "-I", "-B",
                                 script])
                self.assertTrue(agentd._is_marock_gui(4242, 1000))
                write_proc(uid=0)
                self.assertFalse(agentd._is_marock_gui(4242, 1000))
                write_proc(argv=["/usr/bin/python3", "-c", "evil"])
                self.assertFalse(agentd._is_marock_gui(4242, 1000))
                write_proc(argv=["/usr/bin/python3",
                                 os.path.join(gui_dir, "evil")])
                self.assertFalse(agentd._is_marock_gui(4242, 1000))
                write_proc(argv=["/usr/bin/python3",
                                 "/tmp/marock-control"])
                self.assertFalse(agentd._is_marock_gui(4242, 1000))
                if os.geteuid() == 0:
                    write_proc()
                    os.chmod(script, 0o777)
                    self.assertFalse(
                        agentd._is_marock_gui(4242, 1000))
                    os.chmod(script, 0o755)
                self.assertFalse(agentd._is_marock_gui(9999, 1000))
                self.assertFalse(agentd._is_marock_gui(0, 1000))
            finally:
                agentd.PROC_DIR, agentd.GUI_BIN_DIR = saved


def _dbus_reply(msg_type, serial, reply_serial, sig, body,
                dest=None):
    """Minimal independent D-Bus reply builder (fake/real bus).

    dest is required on a real bus: the daemon routes the reply by
    its destination field, not by reply_serial alone.
    """
    fields = bytearray()
    entries = [(5, "u", reply_serial), (8, "g", sig)]
    if dest:
        entries.append((6, "s", dest))
    for code, field_sig, value in entries:
        fields += b"\x00" * (-len(fields) % 8)
        fields.append(code)
        raw = field_sig.encode()
        fields.append(len(raw))
        fields += raw + b"\x00"
        if field_sig == "u":
            fields += b"\x00" * (-len(fields) % 4)
            fields += struct.pack("<I", value)
        elif field_sig == "s":
            fields += b"\x00" * (-len(fields) % 4)
            raw = value.encode()
            fields += struct.pack("<I", len(raw)) + raw + b"\x00"
        else:
            raw = value.encode()
            fields.append(len(raw))
            fields += raw + b"\x00"
    header = bytearray([ord("l"), msg_type, 0, 1])
    header += struct.pack("<III", len(body), serial, len(fields))
    header += b"\x00" * (-len(header) % 8)
    header += fields
    header += b"\x00" * (-len(header) % 8)
    return bytes(header) + body


def _read_dbus_message(conn):
    fixed = b""
    while len(fixed) < 16:
        chunk = conn.recv(16 - len(fixed))
        if not chunk:
            raise OSError("closed")
        fixed += chunk
    body_len, serial, header_len = struct.unpack("<III", fixed[4:16])
    rest_len = (-(16 + header_len)) % 8 + header_len + body_len
    rest = b""
    while len(rest) < rest_len:
        chunk = conn.recv(rest_len - len(rest))
        if not chunk:
            raise OSError("closed")
        rest += chunk
    return fixed[0], serial, rest[header_len + (-(16 + header_len)) % 8:]


def _dbus_string_body(*values):
    """Body of D-Bus string arguments (4-aligned, NUL-terminated)."""
    out = bytearray()
    for value in values:
        out += b"\x00" * (-len(out) % 4)
        raw = value.encode()
        out += struct.pack("<I", len(raw)) + raw + b"\x00"
    return bytes(out)


def _dbus_call(serial, dest, path, interface, member, sig=b"",
               body=b""):
    """Minimal independent D-Bus method-call builder."""
    fields = bytearray()
    entries = [(1, "o", path), (2, "s", interface),
               (3, "s", member), (6, "s", dest)]
    if sig:
        entries.append((8, "g", sig.decode()))
    for code, field_sig, value in entries:
        fields += b"\x00" * (-len(fields) % 8)
        fields.append(code)
        raw = field_sig.encode()
        fields.append(len(raw))
        fields += raw + b"\x00"
        if field_sig == "g":
            raw = value.encode()
            fields.append(len(raw))
            fields += raw + b"\x00"
        else:
            fields += b"\x00" * (-len(fields) % 4)
            raw = value.encode()
            fields += struct.pack("<I", len(raw)) + raw + b"\x00"
    header = bytearray([ord("l"), 1, 0, 1])
    header += struct.pack("<III", len(body), serial, len(fields))
    header += b"\x00" * (-len(header) % 8)
    header += fields
    header += b"\x00" * (-len(header) % 8)
    return bytes(header) + body


def _read_full_dbus_message(conn):
    """(raw, msg_type, serial, fields, body); fields by header code.

    String/object-path fields decode to str, reply_serial to int.
    """
    fixed = b""
    while len(fixed) < 16:
        chunk = conn.recv(16 - len(fixed))
        if not chunk:
            raise OSError("closed")
        fixed += chunk
    body_len, serial, header_len = struct.unpack("<III", fixed[4:16])
    pad = (-(16 + header_len)) % 8
    rest = b""
    while len(rest) < header_len + pad + body_len:
        chunk = conn.recv(header_len + pad + body_len - len(rest))
        if not chunk:
            raise OSError("closed")
        rest += chunk
    header, body = rest[:header_len], rest[header_len + pad:]
    fields = {}
    offset = 0
    while offset < len(header):
        offset += (-offset) % 8
        if offset >= len(header):
            break
        code = header[offset]
        offset += 1
        sig_len = header[offset]
        offset += 1
        sig = header[offset:offset + sig_len].decode()
        offset += sig_len + 1
        if sig in ("o", "s"):
            offset += (-offset) % 4
            length = struct.unpack(
                "<I", header[offset:offset + 4])[0]
            offset += 4
            fields[code] = header[offset:offset + length].decode(
                "utf-8", "replace")
            offset += length + 1
        elif sig == "u":
            offset += (-offset) % 4
            fields[code] = struct.unpack(
                "<I", header[offset:offset + 4])[0]
            offset += 4
        elif sig == "g":
            offset += 1 + header[offset] + 1
        elif sig == "y":
            offset += 1
        else:
            raise ValueError("unexpected header sig %r" % sig)
    return fixed + rest, fixed[1], serial, fields, body


def _dbus_client(bus_path):
    """Authenticated, Hello-ed raw client of a real session bus."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect(bus_path)
    sock.sendall(b"\x00AUTH EXTERNAL "
                 + str(os.geteuid()).encode().hex().encode()
                 + b"\r\n")
    reply = b""
    while not reply.endswith(b"\r\n"):
        reply += sock.recv(128)
    if not reply.startswith(b"OK "):
        sock.close()
        raise OSError("dbus auth rejected: %r" % reply)
    sock.sendall(b"BEGIN\r\n")
    sock.sendall(_dbus_call(
        1, "org.freedesktop.DBus", "/org/freedesktop/DBus",
        "org.freedesktop.DBus", "Hello"))
    _dbus_wait_reply(sock, 1)
    return sock


def _dbus_wait_reply(sock, serial):
    """Read until the method return/error for serial; return it."""
    for _ in range(32):
        _raw, msg_type, _serial, fields, body = \
            _read_full_dbus_message(sock)
        if fields.get(5) == serial and msg_type in (2, 3):
            return msg_type, body
    raise OSError("no reply to serial %d" % serial)


class FakeBusTests(ConfirmationTestCase):
    def run_fake_bus(self, notify_reply_type=2, peer_ok=True,
                     owner_ok=True, via_deliver=False):
        """Serve one fake session bus; return (ok, captured).

        With via_deliver, drive the real _deliver_confirmation
        (non-GUI caller, tty stubbed) so captured["notify_body"] is
        exactly what a BecomeMonitor client on the bus would read,
        and captured["tty_text"] is what the console showed."""
        captured = {}
        with tempfile.TemporaryDirectory() as tmp:
            bus_path = os.path.join(tmp, "bus")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(bus_path)
            server.listen(1)
            server.settimeout(10)

            def serve():
                try:
                    self._serve_fake_bus(server, captured,
                                         notify_reply_type)
                except Exception as exc:  # surfaced by assertions
                    captured["error"] = repr(exc)

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            saved = agentd.SESSION_BUS_TEMPLATE
            saved_peer = agentd._verify_session_bus_peer
            saved_owner = agentd._verify_notification_owner
            saved_gui = agentd._is_marock_gui
            saved_tty = agentd._write_tty
            # No {uid} placeholder: str.format returns it unchanged.
            # Bus socket owner must equal the uid argument below.
            # Peer/owner identity checks are stubbed here (the fake
            # bus is this test process); their rejection paths are
            # covered by the impostor tests below.
            agentd.SESSION_BUS_TEMPLATE = bus_path
            agentd._verify_session_bus_peer = (
                lambda sock, uid: peer_ok)
            agentd._verify_notification_owner = (
                lambda pid, uid: owner_ok)
            try:
                if via_deliver:
                    agentd._deliver_confirmation = \
                        self._saved_delivery
                    agentd._is_marock_gui = lambda pid, uid: False
                    agentd._write_tty = (
                        lambda text: captured.__setitem__(
                            "tty_text", text) or True)
                    ok = agentd._deliver_confirmation(
                        "camera_set", "activar la cámara",
                        "ABCD-EFGH", os.getuid(), 4242) == "tty"
                else:
                    ok = agentd._notify_session(
                        os.getuid(),
                        "Marock: confirmación requerida",
                        "El código se mostró solo en la consola "
                        "(tty); nunca viaja por notificación.")
            finally:
                agentd.SESSION_BUS_TEMPLATE = saved
                agentd._verify_session_bus_peer = saved_peer
                agentd._verify_notification_owner = saved_owner
                agentd._is_marock_gui = saved_gui
                agentd._write_tty = saved_tty
                server.close()
            thread.join(timeout=5)
            return ok, captured

    def _serve_fake_bus(self, server, captured, notify_reply_type):
        conn, _ = server.accept()
        with conn:
            conn.settimeout(10)
            # Byte-wise: BEGIN and the Hello message may arrive in
            # one chunk; a buffered read would swallow the message.
            auth = b""
            while not auth.endswith(b"\r\n"):
                auth += conn.recv(1)
            captured["auth"] = auth
            conn.sendall(b"OK 0123456789abcdef\r\n")
            begin = b""
            while not begin.endswith(b"\r\n"):
                begin += conn.recv(1)
            _type, serial, _body = _read_dbus_message(conn)
            name = b":1.42"
            body = struct.pack("<I", len(name)) + name + b"\x00"
            conn.sendall(_dbus_reply(2, 100, serial, "s", body))
            _type, serial, _body = _read_dbus_message(conn)
            owner = b":1.99"
            body = struct.pack("<I", len(owner)) + owner + b"\x00"
            conn.sendall(_dbus_reply(2, 100, serial, "s", body))
            _type, serial, _body = _read_dbus_message(conn)
            conn.sendall(_dbus_reply(
                2, 100, serial, "u", struct.pack("<I", os.getpid())))
            _type, serial, body = _read_dbus_message(conn)
            captured["notify_body"] = body
            if notify_reply_type == 2:
                conn.sendall(_dbus_reply(
                    2, 101, serial, "u", struct.pack("<I", 7)))
            else:
                err = b"no notification daemon"
                body = struct.pack("<I", len(err)) + err + b"\x00"
                conn.sendall(_dbus_reply(3, 101, serial, "s",
                                         body))


    def test_notify_over_fake_session_bus(self):
        ok, captured = self.run_fake_bus()
        self.assertTrue(ok, captured)
        self.assertIn(b"AUTH EXTERNAL", captured["auth"])
        body = captured["notify_body"]
        self.assertIn("Marock".encode(), body)
        self.assertIn("security-high".encode(), body)
        self.assertIn("consola".encode(), body)

    def test_deliver_notify_payload_never_carries_code(self):
        # What the fake bus captured is what a same-uid monitor
        # would capture: it must be the code-less alert, while the
        # code itself only reached the tty.
        ok, captured = self.run_fake_bus(via_deliver=True)
        self.assertTrue(ok, captured)
        self.assertIn("ABCD-EFGH", captured["tty_text"])
        body = captured["notify_body"]
        self.assertIn("consola".encode(), body)
        self.assertNotIn(b"ABCD-EFGH", body)
        self.assertNotIn(b"ABCDEFGH", body)
        self.assertNotIn(b"abcd-efgh", body.lower())

    def test_notify_error_reply_fails_closed(self):
        ok, _captured = self.run_fake_bus(notify_reply_type=3)
        self.assertFalse(ok)

    def test_notify_impostor_bus_gets_no_alert(self):
        ok, captured = self.run_fake_bus(peer_ok=False)
        self.assertFalse(ok)
        self.assertNotIn("notify_body", captured)

    def test_notify_impostor_owner_gets_no_alert(self):
        ok, captured = self.run_fake_bus(owner_ok=False)
        self.assertFalse(ok)
        self.assertNotIn("notify_body", captured)

    def test_notify_missing_bus_fails_closed(self):
        saved = agentd.SESSION_BUS_TEMPLATE
        agentd.SESSION_BUS_TEMPLATE = "/nonexistent/{uid}/bus"
        try:
            self.assertFalse(agentd._notify_session(1000, "s", "b"))
        finally:
            agentd.SESSION_BUS_TEMPLATE = saved


@unittest.skipUnless(shutil.which("dbus-daemon"),
                     "dbus-daemon not available")
class RealSessionBusMonitorTests(ConfirmationTestCase):
    def test_become_monitor_cannot_capture_code(self):
        """G-04 on a real session bus (audit 300 fix, P0).

        A same-uid client BecomeMonitors Notify calls -- allowed by
        the default session.conf, which is exactly why the code
        must not travel by notification. Positive control: the
        monitor DOES receive a copy of the code-less alert, proving
        the capture path works; the code itself only reached the
        tty. Peer/owner identity checks are stubbed (the test bus
        is not in a systemd user session and the notification
        owner is this test, not GNOME Shell); the bus, the monitor
        and the Notify payload are real. This does not prove the
        GNOME/Lenovo session behaviour -- that still needs
        hardware evidence (docs/product/grietas.md G-04).
        """
        code = "ABCD-EFGH"
        with tempfile.TemporaryDirectory() as tmp:
            bus_path = os.path.join(tmp, "bus")
            log_path = os.path.join(tmp, "dbus-daemon.log")
            env = dict(os.environ, HOME=tmp, XDG_RUNTIME_DIR=tmp)
            with open(log_path, "wb") as log:
                daemon = subprocess.Popen(
                    ["dbus-daemon", "--session",
                     "--address=unix:path=" + bus_path,
                     "--nofork", "--nopidfile", "--nosyslog"],
                    stdout=log, stderr=log, env=env)
                owner = monitor = None
                saved = (agentd.SESSION_BUS_TEMPLATE,
                         agentd._verify_session_bus_peer,
                         agentd._verify_notification_owner,
                         agentd._is_marock_gui, agentd._write_tty,
                         agentd._notify_session)
                try:
                    deadline = time.time() + 10
                    while not os.path.exists(bus_path):
                        if daemon.poll() is not None \
                                or time.time() > deadline:
                            with open(log_path, "rb") as fh:
                                self.fail(
                                    "dbus-daemon did not start: %r"
                                    % fh.read()[-2000:])
                        time.sleep(0.05)

                    # Notification owner (stands in for GNOME
                    # Shell): own the name, answer Notify.
                    owner = _dbus_client(bus_path)
                    body = _dbus_string_body(
                        "org.freedesktop.Notifications")
                    body += b"\x00" * (-len(body) % 4)
                    body += struct.pack("<I", 0)
                    owner.sendall(_dbus_call(
                        2, "org.freedesktop.DBus",
                        "/org/freedesktop/DBus",
                        "org.freedesktop.DBus", "RequestName",
                        b"su", body))
                    msg_type, reply = _dbus_wait_reply(owner, 2)
                    self.assertEqual(msg_type, 2)
                    self.assertEqual(
                        struct.unpack("<I", reply[:4])[0], 1,
                        "not primary owner of Notifications")
                    captured = {}

                    def serve_owner():
                        try:
                            while True:
                                _raw, _type, serial, fields, data = \
                                    _read_full_dbus_message(owner)
                                if fields.get(3) == "Notify":
                                    captured["notify_body"] = data
                                    owner.sendall(_dbus_reply(
                                        2, 9001, serial, "u",
                                        struct.pack("<I", 7),
                                        dest=fields.get(7)))
                                    return
                        except Exception as exc:
                            captured["error"] = repr(exc)

                    owner_thread = threading.Thread(
                        target=serve_owner, daemon=True)
                    owner_thread.start()

                    # Attacker: same uid, BecomeMonitor on Notify.
                    monitor = _dbus_client(bus_path)
                    rule = ("type='method_call',"
                            "interface='org.freedesktop."
                            "Notifications',member='Notify'")
                    rules = _dbus_string_body(rule)
                    body = struct.pack("<I", len(rules)) + rules
                    body += b"\x00" * (-len(body) % 4)
                    body += struct.pack("<I", 0)
                    monitor.sendall(_dbus_call(
                        2, "org.freedesktop.DBus",
                        "/org/freedesktop/DBus",
                        "org.freedesktop.DBus.Monitoring",
                        "BecomeMonitor", b"asu", body))
                    msg_type, _reply = _dbus_wait_reply(monitor, 2)
                    self.assertEqual(
                        msg_type, 2,
                        "BecomeMonitor refused; the premise (and "
                        "this test) needs revisiting")

                    # Real delivery: non-GUI caller, tty stubbed.
                    ttys = []
                    agentd._deliver_confirmation = \
                        self._saved_delivery
                    agentd.SESSION_BUS_TEMPLATE = bus_path
                    agentd._verify_session_bus_peer = \
                        lambda sock, uid: True
                    agentd._verify_notification_owner = \
                        lambda pid, uid: True
                    agentd._is_marock_gui = lambda pid, uid: False
                    agentd._write_tty = (
                        lambda text: ttys.append(text) or True)
                    real_notify = agentd._notify_session
                    alert_results = []

                    def notify_spy(uid, summary, body):
                        result = real_notify(uid, summary, body)
                        alert_results.append(result)
                        return result

                    agentd._notify_session = notify_spy
                    delivery = agentd._deliver_confirmation(
                        "camera_set", "activar la cámara", code,
                        os.getuid(), 4242)
                    self.assertEqual(delivery, "tty")
                    # The code-less alert really was delivered over
                    # the bus (not silently timed out).
                    self.assertEqual(alert_results, [True])
                    self.assertIn(code, ttys[-1])

                    owner_thread.join(timeout=10)
                    self.assertIn("notify_body", captured, captured)
                    self.assertIn(b"consola",
                                  captured["notify_body"])
                    self.assertNotIn(code.encode(),
                                     captured["notify_body"])

                    # The monitor's copy: alert yes, code never.
                    raws = []
                    for _ in range(32):
                        raw, _type, _serial, fields, data = \
                            _read_full_dbus_message(monitor)
                        raws.append(raw)
                        if fields.get(3) == "Notify":
                            self.assertIn(b"consola", data)
                            break
                    else:
                        self.fail("monitor never saw the Notify "
                                  "alert (positive control failed)")
                    for raw in raws:
                        self.assertNotIn(code.encode(), raw)
                        self.assertNotIn(b"ABCDEFGH", raw)
                        self.assertNotIn(b"abcd-efgh", raw.lower())
                finally:
                    (agentd.SESSION_BUS_TEMPLATE,
                     agentd._verify_session_bus_peer,
                     agentd._verify_notification_owner,
                     agentd._is_marock_gui,
                     agentd._write_tty,
                     agentd._notify_session) = saved
                    for sock in (owner, monitor):
                        if sock is not None:
                            sock.close()
                    daemon.terminate()
                    try:
                        daemon.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        daemon.kill()
                        daemon.wait(timeout=5)


class SocketIntegrationTests(ConfirmationTestCase):
    def test_socket_peer_pid_reaches_confirmation(self):
        sock_path = os.path.join(_TMP, "confirm.sock")
        server = agentd.make_server(sock_path)
        try:
            thread = threading.Thread(
                target=lambda: agentd.serve_client(
                    server.accept()[0], {os.getuid()}),
                daemon=True)
            thread.start()
            with socket.socket(socket.AF_UNIX,
                               socket.SOCK_STREAM) as client:
                client.settimeout(10)
                client.connect(sock_path)
                client.sendall(
                    b'{"action": "camera_set", '
                    b'"params": {"enabled": true}}\n')
                reply = b""
                while b"\n" not in reply:
                    reply += client.recv(65536)
            resp = json.loads(reply.decode())
            # Our own uid may be 0 in CI containers: root bypasses.
            if os.getuid() == 0:
                self.assertTrue(resp["ok"], resp)
            else:
                self.assertEqual(resp["error"],
                                 "confirmation_required")
                self.assertEqual(self.delivered[-1][3], os.getpid())
            thread.join(timeout=5)
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
