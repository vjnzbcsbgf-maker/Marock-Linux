#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Regression test: presence code must never travel the session bus.

Audit 300 (G-04): any uid-1000 process can BecomeMonitor/eavesdrop
on the session bus, so a confirmation code inside a
org.freedesktop.Notifications.Notify body is capturable by the very
process the challenge must stop, which then answers from its own
bound pid. Delivery must be verified-GUI first, console tty second;
a notification is a code-less alert only and never counts as
delivery. The stubbed _notify_session below plays the monitor: it
records everything that would cross the bus.

Run: python3 apps/tools/test_agentd_presence_channels.py
"""
import importlib.util
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from importlib.machinery import SourceFileLoader

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__),
                                    "..", ".."))
ROOTFS = os.path.join(REPO, "apps", "rootfs")
AGENTD = os.path.join(ROOTFS, "usr", "local", "sbin",
                      "marock-agentd")
_TMP = tempfile.mkdtemp(prefix="marock-presence-channels-")
os.environ["MAROCK_AGENTD_ALLOW_ENV"] = "1"
os.environ["MAROCK_LIB_DIR"] = os.path.join(_TMP, "lib")
os.environ["MAROCK_ETC_DIR"] = os.path.join(_TMP, "etc")
os.environ["MAROCK_NFT_DIR"] = os.path.join(ROOTFS, "etc",
                                            "nftables")
_spec = importlib.util.spec_from_loader(
    "marock_agentd_presence",
    SourceFileLoader("marock_agentd_presence", AGENTD))
agentd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agentd)

CODE = "ABCD-EFGH"


class PresenceChannelTests(unittest.TestCase):
    def setUp(self):
        self.bus_traffic = []   # what a BecomeMonitor would see
        self.tty_text = []
        self._saved = (agentd._notify_session, agentd._write_tty,
                       agentd._is_marock_gui)
        agentd._notify_session = self._monitor
        agentd._write_tty = self._tty

    def tearDown(self):
        (agentd._notify_session, agentd._write_tty,
         agentd._is_marock_gui) = self._saved

    def _monitor(self, uid, summary, body):
        self.bus_traffic.append((uid, summary, body))
        return True

    def _tty(self, text):
        self.tty_text.append(text)
        return True

    def deliver(self, gui):
        agentd._is_marock_gui = lambda pid, uid: gui
        return agentd._deliver_confirmation(
            "camera_set", "activar la cámara", CODE, 1000, 4242)

    def assert_code_not_on_bus(self):
        for _uid, summary, body in self.bus_traffic:
            self.assertNotIn(CODE, summary)
            self.assertNotIn(CODE, body)
            self.assertNotIn("ABCD", body)

    def test_verified_gui_first_and_no_bus_traffic(self):
        self.assertEqual(self.deliver(gui=True), "gui")
        self.assertEqual(self.bus_traffic, [])
        self.assertEqual(self.tty_text, [])

    def test_tty_second_code_on_tty_alert_without_code(self):
        self.assertEqual(self.deliver(gui=False), "tty")
        self.assertIn(CODE, self.tty_text[0])
        # Exactly one code-less alert crossed the bus.
        self.assertEqual(len(self.bus_traffic), 1)
        self.assert_code_not_on_bus()

    def test_notification_alone_never_delivers(self):
        # Bus up (monitor returns True) but no GUI and no tty:
        # fail closed instead of leaking the code via Notify.
        agentd._write_tty = lambda text: False
        self.assertIsNone(self.deliver(gui=False))
        self.assert_code_not_on_bus()

    def test_no_pid_skips_gui_channel(self):
        agentd._is_marock_gui = lambda pid, uid: True
        result = agentd._deliver_confirmation(
            "camera_set", "x", CODE, 1000, None)
        self.assertEqual(result, "tty")
        self.assert_code_not_on_bus()


class GuiGateTests(unittest.TestCase):
    """_is_marock_gui must not be spoofable by a same-uid process:
    fake python3 binary, REPL options (-X/-c), injection env, a
    tracer, or planted usercustomize all fall back to tty."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="marock-gui-gate-")
        self.proc = os.path.join(self.tmp, "proc")
        self.gui_dir = os.path.join(self.tmp, "bin")
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(self.proc, "4242"))
        os.makedirs(self.gui_dir)
        os.makedirs(self.home)
        self.script = os.path.join(self.gui_dir, "marock-control")
        with open(self.script, "w") as fh:
            fh.write("#!/usr/bin/python3 -I\n")
        os.chmod(self.script, 0o755)
        fake_python = os.path.join(self.tmp, "python3.12")
        with open(fake_python, "w") as fh:
            fh.write("x")
        os.symlink(fake_python,
                   os.path.join(self.proc, "4242", "exe"))
        self.saved = (agentd.PROC_DIR, agentd.GUI_BIN_DIR)
        agentd.PROC_DIR = self.proc
        agentd.GUI_BIN_DIR = self.gui_dir

    def tearDown(self):
        agentd.PROC_DIR, agentd.GUI_BIN_DIR = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_proc(self, argv=None, env=None, tracer=0):
        base = os.path.join(self.proc, "4242")
        with open(os.path.join(base, "status"), "w") as fh:
            fh.write("Name:\tpython3\nUid:\t1000\t1000\t1000\t1000\n"
                     "TracerPid:\t%d\n" % tracer)
        rest = ["S"] + ["0"] * 18 + ["987654"] + ["0"] * 5
        with open(os.path.join(base, "stat"), "w") as fh:
            fh.write("4242 (python3) " + " ".join(rest) + "\n")
        argv = argv or ["/usr/bin/python3", "-I", self.script]
        with open(os.path.join(base, "cmdline"), "wb") as fh:
            fh.write(b"\x00".join(a.encode() for a in argv) + b"\x00")
        env = {"HOME": self.home} if env is None else env
        with open(os.path.join(base, "environ"), "wb") as fh:
            fh.write(b"\x00".join(
                ("%s=%s" % kv).encode() for kv in env.items())
                + b"\x00")

    def test_clean_gui_passes(self):
        self.write_proc()
        self.assertTrue(agentd._is_marock_gui(4242, 1000))

    def test_repl_options_rejected(self):
        for argv in (["/usr/bin/python3", "-X", self.script],
                     ["/usr/bin/python3", "-W", self.script],
                     ["/usr/bin/python3", "-c", self.script],
                     ["/usr/bin/python3", "-i", self.script]):
            self.write_proc(argv=argv)
            self.assertFalse(agentd._is_marock_gui(4242, 1000), argv)
        # -I is required (shipped shebangs/Exec); -s alone, which
        # still honours PYTHONPATH, does not qualify as a GUI peer.
        self.write_proc(argv=["/usr/bin/python3", "-s", self.script])
        self.assertFalse(agentd._is_marock_gui(4242, 1000))
        self.write_proc(argv=["/usr/bin/python3", self.script])
        self.assertFalse(agentd._is_marock_gui(4242, 1000))

    def test_injection_env_rejected(self):
        for key in ("PYTHONPATH", "PYTHONHOME", "LD_PRELOAD",
                    "LD_LIBRARY_PATH", "GTK_MODULES",
                    "GIO_EXTRA_MODULES"):
            self.write_proc(env={"HOME": self.home, key: "/tmp/evil"})
            self.assertFalse(agentd._is_marock_gui(4242, 1000), key)

    def test_tracer_rejected(self):
        self.write_proc(tracer=1234)
        self.assertFalse(agentd._is_marock_gui(4242, 1000))

    def test_usercustomize_rejected_without_dash_I(self):
        site = os.path.join(self.home, ".local", "lib",
                            "python3.12", "site-packages")
        os.makedirs(site)
        with open(os.path.join(site, "usercustomize.py"), "w") as fh:
            fh.write("# planted\n")
        self.write_proc(argv=["/usr/bin/python3", self.script])
        self.assertFalse(agentd._is_marock_gui(4242, 1000))
        # -I: user site is not consulted at all, planted file inert.
        self.write_proc()
        self.assertTrue(agentd._is_marock_gui(4242, 1000))

    def test_system_python_pin(self):
        self.assertFalse(agentd._is_system_python("/tmp/python3"))
        self.assertFalse(
            agentd._is_system_python("/usr/bin/python3-evil"))
        real = shutil.which("python3")
        if real and os.path.dirname(os.path.realpath(real)) \
                == agentd.GUI_PYTHON_DIR:
            self.assertTrue(
                agentd._is_system_python(os.path.realpath(real)))


def _dbus_fields(header):
    fields, off = {}, 0
    while off < len(header):
        off += (-off) % 8
        if off >= len(header):
            break
        code = header[off]
        off += 1
        sig_len = header[off]
        off += 1
        sig = header[off:off + sig_len].decode()
        off += sig_len + 1
        if sig in ("o", "s"):
            off += (-off) % 4
            length = struct.unpack("<I", header[off:off + 4])[0]
            off += 4
            fields[code] = header[off:off + length].decode()
            off += length + 1
        elif sig == "u":
            off += (-off) % 4
            fields[code] = struct.unpack(
                "<I", header[off:off + 4])[0]
            off += 4
        elif sig == "g":
            fields[code] = header[off + 1:off + 1 + header[off]] \
                .decode()
            off += 1 + header[off] + 1
        elif sig == "y":
            fields[code] = header[off]
            off += 1
        else:
            raise ValueError(sig)
    return fields


@unittest.skipUnless(shutil.which("dbus-daemon")
                     and shutil.which("dbus-monitor"),
                     "needs dbus-daemon + dbus-monitor")
class RealBusMonitorTests(unittest.TestCase):
    """Audit 300 G-04 with a real session bus: a BecomeMonitor
    (dbus-monitor, same uid, no privilege) captures everything the
    daemon sends; the code must not be in it, while the code-less
    alert provably crossed the bus. Peer/owner verification is
    stubbed to pass, as in production GNOME, to isolate the
    monitor question; this is not Lenovo/GNOME evidence."""

    def test_monitor_cannot_capture_code(self):
        tmp = tempfile.mkdtemp(prefix="marock-real-bus-")
        bus = os.path.join(tmp, "bus")
        mon_log = os.path.join(tmp, "monitor.log")
        daemon = subprocess.Popen(
            ["dbus-daemon", "--session",
             "--address=unix:path=" + bus, "--nofork"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        monitor = None
        owner_sock = None
        saved = (agentd.SESSION_BUS_TEMPLATE,
                 agentd._verify_session_bus_peer,
                 agentd._verify_notification_owner,
                 agentd._is_marock_gui, agentd._write_tty)
        try:
            for _ in range(100):
                if os.path.exists(bus):
                    break
                time.sleep(0.05)
            self.assertTrue(os.path.exists(bus))
            owner_sock = self._own_notifications(bus)
            with open(mon_log, "wb") as log_fh:
                monitor = subprocess.Popen(
                    ["dbus-monitor", "--address",
                     "unix:path=" + bus],
                    stdout=log_fh, stderr=subprocess.STDOUT)
                time.sleep(0.5)  # let it BecomeMonitor
                agentd.SESSION_BUS_TEMPLATE = bus
                agentd._verify_session_bus_peer = \
                    lambda sock, uid: True
                agentd._verify_notification_owner = \
                    lambda pid, uid: True
                agentd._is_marock_gui = lambda pid, uid: False
                tty = []
                agentd._write_tty = \
                    lambda text: tty.append(text) or True
                result = agentd._deliver_confirmation(
                    "camera_set", "activar la cámara", CODE,
                    os.getuid(), 4242)
                self.assertEqual(result, "tty")
                self.assertIn(CODE, tty[0])
                time.sleep(0.5)
            with open(mon_log, encoding="utf-8",
                      errors="replace") as fh:
                captured = fh.read()
            # The monitor really saw the alert cross the bus...
            self.assertIn("member=Notify", captured)
            self.assertIn("nunca viaja por notificación", captured)
            # ...but never the code, in any form.
            self.assertNotIn(CODE, captured)
            self.assertNotIn("ABCD", captured)
        finally:
            (agentd.SESSION_BUS_TEMPLATE,
             agentd._verify_session_bus_peer,
             agentd._verify_notification_owner,
             agentd._is_marock_gui,
             agentd._write_tty) = saved
            if monitor is not None:
                monitor.terminate()
                monitor.wait(timeout=5)
            if owner_sock is not None:
                owner_sock.close()
            daemon.terminate()
            daemon.wait(timeout=5)
            shutil.rmtree(tmp, ignore_errors=True)

    def _own_notifications(self, bus):
        """Fake org.freedesktop.Notifications owner on the real bus;
        answers Notify with an id, like GNOME Shell would."""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(10)
        sock.connect(bus)
        sock.sendall(b"\x00AUTH EXTERNAL "
                     + str(os.getuid()).encode().hex().encode()
                     + b"\r\n")
        reply = b""
        while not reply.endswith(b"\r\n"):
            reply += sock.recv(128)
        self.assertTrue(reply.startswith(b"OK "))
        sock.sendall(b"BEGIN\r\n")
        sock.sendall(agentd._dbus_message(
            1, "org.freedesktop.DBus", "/org/freedesktop/DBus",
            "org.freedesktop.DBus", "Hello", "", b""))
        query = agentd._DBusBuf()
        query.string("org.freedesktop.Notifications")
        query.u32(0)
        sock.sendall(agentd._dbus_message(
            2, "org.freedesktop.DBus", "/org/freedesktop/DBus",
            "org.freedesktop.DBus", "RequestName", "su",
            bytes(query.buf)))

        def serve():
            try:
                while True:
                    fixed = agentd._dbus_recv_exact(sock, 16)
                    body_len, serial, header_len = struct.unpack(
                        "<III", fixed[4:16])
                    rest_len = (-(16 + header_len)) % 8 \
                        + header_len + body_len
                    rest = agentd._dbus_recv_exact(sock, rest_len)
                    fields = _dbus_fields(rest[:header_len])
                    if fields.get(3) != "Notify":
                        continue
                    header = agentd._DBusBuf()
                    header.u8(ord("l"))
                    header.u8(2)  # method return
                    header.u8(0)
                    header.u8(1)
                    body = struct.pack("<I", 7)
                    header.u32(len(body))
                    header.u32(99)
                    flds = agentd._DBusBuf()
                    flds.align(8)
                    flds.u8(5)
                    flds.variant("u", lambda: flds.u32(serial))
                    flds.align(8)
                    flds.u8(6)
                    sender = fields.get(7, "")
                    flds.variant("s", lambda: flds.string(sender))
                    flds.align(8)
                    flds.u8(8)
                    flds.variant("g",
                                 lambda: flds.signature("u"))
                    header.u32(len(flds.buf))
                    header.align(8)
                    header.buf += flds.buf
                    header.align(8)
                    sock.sendall(bytes(header.buf) + body)
            except (OSError, struct.error, ValueError):
                pass

        threading.Thread(target=serve, daemon=True).start()
        time.sleep(0.3)
        return sock


if __name__ == "__main__":
    unittest.main(verbosity=2)
