#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests de las apps GNOME de Marock (solo stdlib)."""
import configparser
import os
import py_compile
import struct
import subprocess
import sys
import unittest
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
APPS = os.path.join(ROOT, "apps")
ROOTFS = os.path.join(APPS, "rootfs")
DESKTOP_DIR = os.path.join(ROOTFS, "usr", "share", "applications")
CONTROL = os.path.join(ROOTFS, "usr", "local", "bin", "marock-control")
WALLPAPER = os.path.join(ROOTFS, "usr", "share", "backgrounds", "marock-ml.png")
DCONF = os.path.join(ROOTFS, "etc", "dconf", "db", "local.d", "00-marock")

EXPECTED = {
    "marock-control.desktop": "dashboard",
    "marock-firewall.desktop": "firewall",
    "marock-appnet.desktop": "appnet",
    "marock-privacy.desktop": "privacy",
    "marock-encryption.desktop": "encryption",
    "marock-persistence.desktop": "persistence",
    "marock-duress.desktop": "duress",
    # Override de la app stock de Tails -> persistencia Marock
    "org.boum.tails.PersistentStorage.desktop": "persistence",
}


def read_desktop(path):
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    with open(path, encoding="utf-8") as fh:
        parser.read_file(fh)
    return parser["Desktop Entry"]


class TestDesktopFiles(unittest.TestCase):
    def test_expected_entries_exist_and_parse(self):
        for fname, page in EXPECTED.items():
            path = os.path.join(DESKTOP_DIR, fname)
            self.assertTrue(os.path.isfile(path), fname)
            entry = read_desktop(path)
            self.assertEqual(entry["Type"], "Application", fname)
            self.assertTrue(entry["Name"], fname)
            self.assertEqual(entry["Exec"],
                             "/usr/bin/python3 -I "
                             "/usr/local/bin/marock-control "
                             "--page %s" % page,
                             fname)
            self.assertIn("System;", entry["Categories"], fname)
            self.assertIn("Security;", entry["Categories"], fname)
            self.assertTrue(entry["Icon"], fname)

    def test_exec_target_exists(self):
        self.assertTrue(os.path.isfile(CONTROL))
        # Exec bit is restored at image build time (snapshot pushes land
        # 100644); only require it when running from a built tree.
        if os.environ.get("MAROCK_REQUIRE_EXEC_BITS"):
            self.assertTrue(os.access(CONTROL, os.X_OK), "marock-control +x")

    def test_stock_override_name(self):
        entry = read_desktop(os.path.join(
            DESKTOP_DIR, "org.boum.tails.PersistentStorage.desktop"))
        self.assertEqual(entry["Name"], "Espacio Persistente (Marock)")


class TestWallpaper(unittest.TestCase):
    def test_png_3840x2160_mostly_black_with_white(self):
        path = WALLPAPER
        if not os.path.isfile(path):
            # PNG is binary; snapshot pushes are text-only, so the image
            # build generates it. Generate to temp and test that output.
            import tempfile
            fd, path = tempfile.mkstemp(suffix=".png")
            os.close(fd)
            subprocess.run([sys.executable,
                            os.path.join(APPS, "tools", "make-wallpaper.py"),
                            path], check=True, capture_output=True)
        with open(path, "rb") as fh:
            data = fh.read()
        self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
        width, height = struct.unpack(">II", data[16:24])
        self.assertEqual((width, height), (3840, 2160))
        # Decodifica IDAT y muestrea píxeles (RGB 8-bit, sin entrelazado)
        idat = b""
        pos = 8
        while pos < len(data):
            length = struct.unpack(">I", data[pos:pos + 4])[0]
            tag = data[pos + 4:pos + 8]
            if tag == b"IDAT":
                idat += data[pos + 8:pos + 8 + length]
            pos += 12 + length
        raw = zlib.decompress(idat)
        stride = width * 3 + 1
        black = white = total = 0
        prev = bytearray(width * 3)
        for y in range(height):
            filt = raw[y * stride]
            row = bytearray(raw[y * stride + 1:(y + 1) * stride])
            if filt == 1:
                for i in range(3, len(row)):
                    row[i] = (row[i] + row[i - 3]) & 0xFF
            elif filt == 2:
                for i in range(len(row)):
                    row[i] = (row[i] + prev[i]) & 0xFF
            elif filt == 3:
                for i in range(len(row)):
                    left = row[i - 3] if i >= 3 else 0
                    row[i] = (row[i] + ((left + prev[i]) >> 1)) & 0xFF
            elif filt == 4:
                for i in range(len(row)):
                    a = row[i - 3] if i >= 3 else 0
                    b = prev[i]
                    c = prev[i - 3] if i >= 3 else 0
                    pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                    pred = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                    row[i] = (row[i] + pred) & 0xFF
            if y % 12 == 0:
                for x in range(0, width, 12):
                    px = bytes(row[x * 3:x * 3 + 3])
                    total += 1
                    if px == b"\x00\x00\x00":
                        black += 1
                    elif px == b"\xff\xff\xff":
                        white += 1
            prev = row
        self.assertGreater(black / total, 0.7, "fondo mayormente negro")
        self.assertGreater(white, 100, "letras ML blancas presentes")



class TestDconf(unittest.TestCase):
    def test_references_wallpaper_and_folder(self):
        with open(DCONF, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("/usr/share/backgrounds/marock-ml.png", text)
        self.assertIn("picture-uri-dark", text)
        self.assertIn("automount=false", text)
        for fname in EXPECTED:
            self.assertIn(fname, text, fname)

    def test_profile(self):
        path = os.path.join(ROOTFS, "etc", "dconf", "profile", "user")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("user-db:user", text)
        self.assertIn("system-db:local", text)


class TestControl(unittest.TestCase):
    def test_compiles(self):
        py_compile.compile(CONTROL, doraise=True)

    def test_help_without_gtk_or_display(self):
        env = dict(os.environ)
        env.pop("DISPLAY", None)
        out = subprocess.run([sys.executable, CONTROL, "--help"],
                             capture_output=True, text=True, env=env,
                             timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        for page in ("dashboard", "firewall", "appnet", "privacy",
                     "encryption", "persistence", "duress"):
            self.assertIn(page, out.stdout)

    def test_no_direct_partition_access(self):
        with open(CONTROL, encoding="utf-8") as fh:
            src = fh.read()
        for forbidden in ("cryptsetup", "/dev/mapper", "os.system",
                          "subprocess"):
            self.assertNotIn(forbidden, src, forbidden)
        self.assertIn("/run/marock/agent.sock", src)


class TestPostureScore(unittest.TestCase):
    """posture_score() de marock-control: pura, sin Gtk ni display."""

    @classmethod
    def setUpClass(cls):
        import importlib.machinery
        import importlib.util
        loader = importlib.machinery.SourceFileLoader("marock_control",
                                                      CONTROL)
        spec = importlib.util.spec_from_loader("marock_control", loader)
        cls.mod = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.mod)

    GOOD_STATUS = {"boot_mode": "secure", "tor": True, "camera": False,
                   "mic": False, "firewall_mode": "lockdown"}
    GOOD_TRACKING = {"gps": {"enabled": False},
                     "bluetooth": {"enabled": False}}

    def test_perfect_lockdown_is_100(self):
        result = self.mod.posture_score(self.GOOD_STATUS,
                                        self.GOOD_TRACKING)
        self.assertEqual(result["score"], 100)
        self.assertTrue(all(ok for ok, _ in result["checks"]))
        self.assertEqual(result["recommendations"], [])

    def test_secure_firewall_is_95(self):
        status = dict(self.GOOD_STATUS, firewall_mode="secure")
        self.assertEqual(
            self.mod.posture_score(status, self.GOOD_TRACKING)["score"], 95)

    def test_missing_firewall_omitted_and_rescaled(self):
        status = {k: v for k, v in self.GOOD_STATUS.items()
                  if k != "firewall_mode"}
        self.assertEqual(
            self.mod.posture_score(status, self.GOOD_TRACKING)["score"], 100)

    def test_bad_posture_scores_low_with_recommendation(self):
        result = self.mod.posture_score(
            {"boot_mode": "normal", "tor": False, "camera": True,
             "mic": True, "firewall_mode": "normal"},
            {"gps": True, "bluetooth": True})
        self.assertEqual(result["score"], 5)
        self.assertTrue(all(ok is False for ok, _ in result["checks"]))
        # Tor caído es la recomendación más urgente (prioridad máxima);
        # antes el cálculo de puntos perdidos la enterraba.
        self.assertIn("tor", result["recommendation"].lower())
        self.assertEqual(result["level"], "crítica")
        self.assertEqual(result["unknown_count"], 0)
        self.assertEqual(result["coverage"], 100)

    def test_defensive_on_missing_and_unknown_fields(self):
        self.assertEqual(self.mod.posture_score(None, None)["score"], 0)
        self.assertEqual(self.mod.posture_score({}, {})["checks"], [])
        # Presente pero desconocido (None): 0 puntos, no infla la nota.
        result = self.mod.posture_score(
            {"boot_mode": "secure", "tor": None, "camera": None,
             "mic": None},
            {"gps": None, "bluetooth": None})
        self.assertEqual(result["score"], 25)
        self.assertTrue(any(ok is None for ok, _ in result["checks"]))
        self.assertEqual(result["unknown_count"], 5)
        self.assertEqual(result["coverage"], 17)
        self.assertEqual(result["level"], "baja")

    def test_level_and_coverage(self):
        perfect = self.mod.posture_score(self.GOOD_STATUS,
                                         self.GOOD_TRACKING)
        self.assertEqual(perfect["level"], "excelente")
        self.assertEqual(perfect["coverage"], 100)
        self.assertEqual(perfect["unknown_count"], 0)
        empty = self.mod.posture_score(None, None)
        self.assertEqual(empty["level"], "sin datos")
        self.assertEqual(empty["coverage"], 0)
        for score, level in ((90, "excelente"), (89, "buena"),
                             (75, "buena"), (74, "media"), (50, "media"),
                             (49, "baja"), (25, "baja"), (24, "crítica"),
                             (0, "crítica")):
            self.assertEqual(self.mod.posture_level(score), level, score)

    def test_welcome_marker_path(self):
        path = self.mod.welcome_marker_path()
        self.assertTrue(path.endswith(
            os.path.join(".config", "marock", "welcome-seen")), path)


class TestControlHelpers(unittest.TestCase):
    """Regresiones de la auditoría del Control Center (17/30)."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_loader("marock_control", loader=None)
        cls.mod = importlib.util.module_from_spec(spec)
        with open(CONTROL, encoding="utf-8") as fh:
            code = compile(fh.read(), CONTROL, "exec")
        exec(code, cls.mod.__dict__)

    def test_encryption_lines_dict_shape(self):
        # encryption.status() devuelve partitions como dict, no lista:
        # iterarlo como lista crasheaba la página de Cifrado.
        st = {"partitions": {
            "boot": {"luks": True, "mounted": False},
            "system": {"luks": True, "mounted": True},
            "persistence": None}}
        self.assertEqual(self.mod.encryption_lines(st),
                         ["BOOT: LUKS2", "SYSTEM: LUKS2 (montada)"])
        self.assertEqual(self.mod.encryption_lines({}), [])
        self.assertEqual(self.mod.encryption_lines(None), [])

    def test_state_text_unknown_is_not_off(self):
        self.assertIn("desconocido",
                      self.mod.state_text(None, "ACTIVA", "desactivada"))
        self.assertEqual(self.mod.state_text(True, "ACTIVA", "off"),
                         "ACTIVA")
        self.assertEqual(self.mod.state_text(False, "on", "off"), "off")

    def test_passphrase_and_pin_validation(self):
        self.assertIsNotNone(self.mod.passphrase_error("corta"))
        self.assertIsNotNone(
            self.mod.passphrase_error("x" * 14, "y" * 14))
        self.assertIsNone(self.mod.passphrase_error("x" * 14, "x" * 14))
        self.assertIsNotNone(self.mod.pin_error("12"))
        self.assertIsNotNone(self.mod.pin_error("abcd"))
        self.assertIsNone(self.mod.pin_error("123456"))

    def test_gui_actions_exist_in_daemon(self):
        import re
        with open(CONTROL, encoding="utf-8") as fh:
            gui = fh.read()
        daemon_path = os.path.join(
            ROOTFS, "usr", "local", "sbin", "marock-agentd")
        with open(daemon_path, encoding="utf-8") as fh:
            daemon = fh.read()
        gui_actions = set(re.findall(
            r'"(status|antichupon_stats|firewall_set|appnet_list|'
            r'appnet_set|camera_set|mic_set|gps_set|bluetooth_set|'
            r'tracking_status|network_kill_set|network_kill_status|'
            r'encryption_status|boot_password_change|recovery_add|'
            r'persistence_[a-z_]+|duress_[a-z_]+)"', gui))
        self.assertTrue(gui_actions)
        for action in sorted(gui_actions):
            self.assertIn('"%s":' % action, daemon, action)

    def test_duress_trigger_requires_confirmation(self):
        with open(CONTROL, encoding="utf-8") as fh:
            src = fh.read()
        trigger = src.split("def on_duress_trigger", 1)[1]
        self.assertIn("confirm_dialog", trigger.split("def ", 1)[0])
        self.assertIn("_syncing_switches", src)

    def test_duress_setup_sends_current_pin(self):
        with open(CONTROL, encoding="utf-8") as fh:
            src = fh.read()
        # The page offers a current-PIN entry (replacement requires it).
        self.assertIn("self.dur_current_pin = self.entry(", src)
        self.assertIn("PIN actual", src)
        setup = src.split("def on_duress_setup", 1)[1] \
            .split("def on_duress_trigger", 1)[0]
        # Sent to the daemon as current_pin when provided...
        self.assertIn('params["current_pin"] = current_pin', setup)
        # ...required in the GUI when a PIN is already configured...
        self.assertIn("dur_configured", setup)
        self.assertIn("escribe el PIN ", setup)
        # ...and cleared from the entry once captured.
        self.assertIn('self.dur_current_pin.set_text("")', setup)
        # Status refresh records whether a PIN exists.
        refresh = src.split("def refresh_duress", 1)[1] \
            .split("def on_duress_setup", 1)[0]
        self.assertIn("self.dur_configured = bool(", refresh)


class TestControlAccessibilityI18n(unittest.TestCase):
    """Mnemónicos únicos, nombres accesibles e i18n (56/80)."""

    @classmethod
    def setUpClass(cls):
        with open(CONTROL, encoding="utf-8") as fh:
            cls.src = fh.read()

    def test_tab_mnemonics_unique(self):
        import re
        titles = re.findall(r'\("(_[^"]+|[A-Za-zÁÉÍÓÚ][^"]*_[^"]+)"\)',
                            self.src.split("self.builders = {", 1)[1]
                            .split("}", 1)[0])
        self.assertEqual(len(titles), 9, titles)
        keys = [t[t.index("_") + 1].lower() for t in titles]
        self.assertEqual(len(set(keys)), 9, keys)

    def test_button_mnemonics_unique_per_page(self):
        import re
        segments = re.split(r"\n        def (page_\w+)\(", self.src)
        # segments: [pre, name, body, name, body, ...]
        for i in range(1, len(segments) - 1, 2):
            name, body = segments[i], segments[i + 1]
            labels = re.findall(r'self\.button\(box, "([^"]+)"', body)
            labels += re.findall(
                r'new_with_mnemonic\(\s*"([^"]+)"', body)
            keys = [lab[lab.index("_") + 1].lower()
                    for lab in labels if "_" in lab]
            self.assertEqual(len(keys), len(set(keys)),
                             "%s: %s" % (name, labels))

    def test_accessible_names_and_keyboard(self):
        # Entradas/combos/switches con nombre para lector de pantalla,
        # mnemónico de pestaña ligado a su página y atajos de teclado.
        self.assertIn("ent.get_accessible().set_name(placeholder)",
                      self.src)
        self.assertIn("tab.set_mnemonic_widget(scroll)", self.src)
        self.assertIn("self.fw_mode.get_accessible()", self.src)
        self.assertIn("self.per_size.get_accessible()", self.src)
        self.assertIn("on_key_press", self.src)
        self.assertIn("Gdk.KEY_F5", self.src)
        self.assertIn("CONTROL_MASK", self.src)

    def test_dashboard_merges_firewall_mode_from_stats(self):
        # firewall_mode viene de antichupon_stats, no de status.
        self.assertIn('posture_input.setdefault("firewall_mode"',
                      self.src)
        self.assertIn('stats["firewall_mode"]', self.src)

    def test_i18n_gettext_fallback(self):
        import importlib.machinery
        import importlib.util
        loader = importlib.machinery.SourceFileLoader(
            "marock_control_i18n", CONTROL)
        spec = importlib.util.spec_from_loader(
            "marock_control_i18n", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        # Sin catálogo .mo: identidad (español original), nunca crash.
        self.assertEqual(mod._("Panel"), "Panel")
        self.assertIn('gettext.translation(\n        "marock"',
                      self.src)
        self.assertIn("MAROCK_LOCALEDIR", self.src)
        self.assertIn("fallback=True", self.src)
        # Superficie extraíble real, no un token simbólico.
        self.assertGreaterEqual(self.src.count('_("'), 30)


if __name__ == "__main__":
    unittest.main()
