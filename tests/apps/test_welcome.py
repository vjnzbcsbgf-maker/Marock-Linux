#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests de marock-welcome: marcador, checklist puro, desktop/autostart.

Solo stdlib; sin Gtk, display ni daemon (fetch con call inyectado).
"""
import configparser
import importlib.machinery
import importlib.util
import os
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ROOTFS = os.path.join(ROOT, "apps", "rootfs")
BIN = os.path.join(ROOTFS, "usr", "local", "bin", "marock-welcome")
DESKTOP = os.path.join(ROOTFS, "usr", "share", "applications",
                       "marock-welcome.desktop")
AUTOSTART = os.path.join(ROOTFS, "etc", "xdg", "autostart",
                         "marock-welcome.desktop")
DCONF = os.path.join(ROOTFS, "etc", "dconf", "db", "local.d", "00-marock")
AGENTD = os.path.join(ROOTFS, "usr", "local", "sbin", "marock-agentd")
CONTROL = os.path.join(ROOTFS, "usr", "local", "bin", "marock-control")


def load_welcome():
    loader = importlib.machinery.SourceFileLoader("marock_welcome", BIN)
    spec = importlib.util.spec_from_loader("marock_welcome", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


welcome = load_welcome()


def read_desktop(path):
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    with open(path, encoding="utf-8") as fh:
        parser.read_file(fh)
    return parser["Desktop Entry"]


def states(items):
    return {i["title"]: i["state"] for i in items}


SECURE_DATA = {
    "status": {"boot_mode": "secure", "firewall_mode": "secure",
               "tor_active": True},
    "tor": {"bootstrap_percent": 100},
    "tracking": {
        "camera": {"enabled": False},
        "mic": {"enabled": False},
        "gps": {"enabled": False},
        "bluetooth": {"enabled": False},
        "wifi_mac_randomization": {"wifi.cloned-mac-address": "random"},
    },
    "encryption": {"partitions": {
        "boot": {"luks": True}, "system": {"luks": True},
        "persistence": {"luks": True}}},
    "persistence": {"exists": True, "mounted": True},
    "duress": {"configured": True},
    "killswitch": {"enabled": True, "triggered": False},
}


class TestMarker(unittest.TestCase):
    def test_should_show_matrix(self):
        self.assertTrue(welcome.should_show(False, False))
        self.assertTrue(welcome.should_show(False, True))   # manual
        self.assertTrue(welcome.should_show(True, False))
        self.assertFalse(welcome.should_show(True, True))   # autostart

    def test_marker_path_shared_with_control(self):
        # Mismo marcador que el diálogo de marock-control: una sola
        # bienvenida, no dos.
        with open(CONTROL, encoding="utf-8") as fh:
            control = fh.read()
        self.assertIn('".config", "marock"', control)
        self.assertIn('"welcome-seen"', control)
        path = welcome.marker_path(home="/home/amnesia")
        self.assertEqual(
            path, "/home/amnesia/.config/marock/welcome-seen")

    def test_write_marker_perms_and_idempotent(self):
        with tempfile.TemporaryDirectory() as home:
            path = welcome.marker_path(home=home)
            self.assertTrue(welcome.write_marker(path))
            self.assertTrue(welcome.write_marker(path))
            mode = stat.S_IMODE(os.stat(path).st_mode)
            self.assertEqual(mode, 0o600)
            self.assertTrue(os.path.exists(path))

    def test_write_marker_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as home:
            target = os.path.join(home, "victim")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("intacto\n")
            path = welcome.marker_path(home=home)
            os.makedirs(os.path.dirname(path))
            os.symlink(target, path)
            self.assertFalse(welcome.write_marker(path))
            with open(target, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "intacto\n")


class TestChecklist(unittest.TestCase):
    def test_secure_session_all_good(self):
        items = welcome.build_checklist(SECURE_DATA)
        self.assertEqual(len(items), 12)
        bad = [i for i in items if i["state"] in ("bad", "unknown")]
        self.assertEqual(bad, [])
        by_title = states(items)
        self.assertEqual(by_title["Modo Secure"], "ok")
        self.assertEqual(by_title["Tor conectado"], "ok")
        self.assertEqual(by_title["Bluetooth desactivado"], "ok")
        self.assertEqual(
            by_title["Arranque y sistema cifrados"], "ok")

    def test_no_data_is_unknown_never_ok(self):
        for data in ({}, None, {k: None for k in
                                welcome.FETCH_ACTIONS},
                     {"status": "basura", "tracking": [1, 2]}):
            items = welcome.build_checklist(data)
            self.assertEqual(len(items), 12)
            self.assertTrue(
                all(i["state"] == "unknown" for i in items), data)

    def test_normal_mode_and_warnings(self):
        data = {
            "status": {"boot_mode": "normal",
                       "firewall_mode": "normal",
                       "tor_active": False},
            "tracking": {"camera": {"enabled": True},
                         "mic": {"enabled": True},
                         "gps": {"enabled": True},
                         "bluetooth": {"enabled": True},
                         "wifi_mac_randomization": {}},
            "encryption": {"partitions": {"boot": None,
                                          "system": None,
                                          "persistence": None}},
            "persistence": {"exists": False, "mounted": False},
            "duress": {"configured": False},
            "killswitch": {"enabled": False, "triggered": False},
        }
        by_title = states(welcome.build_checklist(data))
        self.assertEqual(by_title["Modo Normal"], "info")
        self.assertEqual(by_title["Tor no está activo"], "bad")
        self.assertEqual(by_title["Cortafuegos normal"], "warn")
        self.assertEqual(by_title["Cámara activa"], "warn")
        self.assertEqual(by_title["Bluetooth activo"], "warn")
        self.assertEqual(by_title["Sin particiones Marock"], "info")
        self.assertEqual(by_title["Sin persistencia"], "info")

    def test_killswitch_triggered_is_bad(self):
        data = dict(SECURE_DATA)
        data["killswitch"] = {"enabled": True, "triggered": True}
        by_title = states(welcome.build_checklist(data))
        self.assertEqual(by_title["Killswitch ACTIVADO"], "bad")

    def test_partial_encryption_warns(self):
        data = dict(SECURE_DATA)
        data["encryption"] = {"partitions": {
            "boot": {"luks": True}, "system": {"luks": False},
            "persistence": None}}
        by_title = states(welcome.build_checklist(data))
        self.assertEqual(by_title["Cifrado parcial"], "warn")

    def test_every_item_has_safe_argv(self):
        for item in welcome.build_checklist(SECURE_DATA):
            argv = item["argv"]
            self.assertIsInstance(argv, list)
            self.assertTrue(argv[0].startswith("marock-"), argv)
            for part in argv:
                self.assertNotRegex(part, r"[;&|`$><\s]")

    def test_text_format_and_summary(self):
        items = welcome.build_checklist(SECURE_DATA)
        text = welcome.format_checklist_text(items)
        self.assertIn("ML — Marock Linux", text)
        self.assertIn("✓ Modo Secure", text)
        self.assertIn("Resumen:", text)
        counts = welcome.checklist_summary(items)
        self.assertEqual(sum(counts.values()), len(items))


class TestFetch(unittest.TestCase):
    def test_fetch_tolerates_per_action_failure(self):
        def call(action):
            if action == "tor_status":
                raise welcome.AgentError("sin control port")
            return {"boot_mode": "normal"}
        data = welcome.fetch_all(call=call)
        self.assertIsNone(data["tor"])
        self.assertEqual(data["status"]["boot_mode"], "normal")

    def test_fetch_only_readonly_actions(self):
        # El checklist jamás debe pedir una acción mutante al daemon.
        with open(AGENTD, encoding="utf-8") as fh:
            agentd = fh.read()
        start = agentd.index("READONLY_ACTIONS")
        block = agentd[start:agentd.index("})", start)]
        for action in welcome.FETCH_ACTIONS.values():
            self.assertIn('"%s"' % action, block, action)

    def test_fetch_waits_for_agent(self):
        attempts = [0]

        def call(action):
            if action == "status" and attempts[0] < 2:
                attempts[0] += 1
                raise welcome.AgentError("aún no")
            return {"boot_mode": "secure"}

        data = welcome.fetch_all(call=call, wait_seconds=30,
                                 sleep=lambda _s: None)
        self.assertEqual(data["status"]["boot_mode"], "secure")


class TestDesktopAndCli(unittest.TestCase):
    def test_menu_entry(self):
        entry = read_desktop(DESKTOP)
        self.assertEqual(entry["Type"], "Application")
        self.assertEqual(entry["Exec"], "/usr/bin/python3 -I "
                         "/usr/local/bin/marock-welcome")
        self.assertEqual(entry["Terminal"], "false")
        self.assertIn("Security", entry["Categories"])
        self.assertTrue(entry["Name[en]"].strip())
        self.assertTrue(entry["Comment[en]"].strip())

    def test_autostart_entry_once(self):
        entry = read_desktop(AUTOSTART)
        self.assertEqual(entry["Exec"], "/usr/bin/python3 -I "
                         "/usr/local/bin/marock-welcome "
                         "--autostart")
        self.assertEqual(entry["X-GNOME-Autostart-enabled"], "true")
        self.assertEqual(entry["OnlyShowIn"], "GNOME;")

    def test_in_gnome_folder(self):
        with open(DCONF, encoding="utf-8") as fh:
            self.assertIn("marock-welcome.desktop", fh.read())

    def test_help_without_gtk(self):
        env = dict(os.environ, DISPLAY="", WAYLAND_DISPLAY="")
        proc = subprocess.run([sys.executable, BIN, "--help"],
                              capture_output=True, text=True,
                              timeout=30, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--autostart", proc.stdout)
        self.assertIn("--check", proc.stdout)

    def test_autostart_skips_when_marker_exists(self):
        with tempfile.TemporaryDirectory() as home:
            path = welcome.marker_path(home=home)
            welcome.write_marker(path)
            env = dict(os.environ, HOME=home, DISPLAY="",
                       WAYLAND_DISPLAY="")
            proc = subprocess.run(
                [sys.executable, BIN, "--autostart"],
                capture_output=True, text=True, timeout=30, env=env)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, "")

    def test_check_without_agent_exit_2(self):
        # Sin daemon en esta máquina: todo desconocido, salida 2,
        # nunca un falso «todo bien».
        if os.path.exists(welcome.SOCKET_PATH):
            self.skipTest("hay un agentd real en esta máquina")
        env = dict(os.environ, DISPLAY="", WAYLAND_DISPLAY="")
        proc = subprocess.run([sys.executable, BIN, "--check"],
                              capture_output=True, text=True,
                              timeout=30, env=env)
        self.assertEqual(proc.returncode, 2, proc.stdout)
        self.assertIn("? Modo de arranque", proc.stdout)
        self.assertNotIn("✓", proc.stdout)


if __name__ == "__main__":
    unittest.main()
