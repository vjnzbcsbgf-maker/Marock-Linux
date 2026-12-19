# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests for Marock multi-profile (profiles.py + GUI entry points)."""
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
LIB = os.path.join(ROOT, "apps/rootfs/usr/local/lib/marock/profiles.py")
GUI = os.path.join(ROOT, "apps/rootfs/usr/local/bin/marock-profiles")
DESKTOP = os.path.join(
    ROOT, "apps/rootfs/usr/share/applications/marock-profiles.desktop")


def load_profiles():
    spec = importlib.util.spec_from_file_location("marock_profiles", LIB)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


profiles = load_profiles()


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = os.path.join(self.tmp.name, "etc-marock")
        self.persist = os.path.join(self.tmp.name, "persistence")
        self.store = profiles.ProfileStore(self.base, self.persist)

    def tearDown(self):
        self.tmp.cleanup()


class TestPresets(StoreCase):
    def test_builtin_presets_match_spec(self):
        b = profiles.BUILTIN_PROFILES
        self.assertEqual(set(b), {"Normal", "Blindado", "Lockdown",
                                  "Anti-ISP", "Ubicación cambiante"})
        n = b["Normal"]["settings"]
        self.assertEqual((n["firewall"], n["camera"], n["microphone"],
                          n["gps"], n["bluetooth"],
                          n["tor_rotation_minutes"], n["tor_bridges"]),
                         ("normal", True, True, False, False, 0, "off"))
        bl = b["Blindado"]["settings"]
        self.assertEqual(bl["firewall"], "secure")
        self.assertFalse(any(bl[k] for k in
                             ("camera", "microphone", "gps", "bluetooth")))
        self.assertEqual(bl["tor_rotation_minutes"], 0)
        lo = b["Lockdown"]["settings"]
        self.assertEqual((lo["firewall"], lo["tor_rotation_minutes"]),
                         ("lockdown", 0))
        ai = b["Anti-ISP"]["settings"]
        self.assertEqual((ai["firewall"], ai["tor_bridges"],
                          ai["tor_rotation_minutes"]),
                         ("secure", "snowflake", 0))
        uc = b["Ubicación cambiante"]["settings"]
        self.assertEqual((uc["tor_rotation_minutes"], uc["random_exit"]),
                         (3, True))
        for entry in b.values():
            self.assertTrue(entry["description"])
            profiles.validate_settings(entry["settings"])

    def test_list_includes_builtins_and_current(self):
        data = self.store.list_profiles()
        self.assertTrue(data["ok"])
        self.assertIsNone(data["current"])
        self.assertFalse(data["persistence_available"])
        self.assertIn("Blindado", data["profiles"])


class TestValidation(StoreCase):
    def test_bad_settings_rejected(self):
        for bad in ({"firewall": "open"}, {"tor_bridges": "vpn"},
                    {"camera": "yes"}, {"tor_rotation_minutes": -1},
                    {"tor_rotation_minutes": 1441},
                    {"tor_rotation_minutes": True},
                    {"tor_exit_country": "MEX"},
                    {"tor_exit_country": "mx"},
                    {"random_exit": True, "tor_exit_country": "ES"},
                    {"unknown_key": 1}, "nope"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                profiles.validate_settings(bad)

    def test_bad_names_rejected(self):
        for bad in ("", "../evil", "a/b", "x" * 41, None, "-lead"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                profiles.validate_name(bad)
        self.assertEqual(profiles.validate_name(" Mi Perfil-1 "),
                         "Mi Perfil-1")


class TestCustomProfiles(StoreCase):
    def test_save_list_delete_roundtrip_0600(self):
        result = self.store.save("Viaje", {"firewall": "secure",
                                           "camera": False},
                                 description="para viajar")
        self.assertTrue(result["ok"])
        self.assertFalse(result["persisted"])
        path = os.path.join(self.base, "profiles.json")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        data = self.store.list_profiles()
        self.assertEqual(data["profiles"]["Viaje"]["settings"]["firewall"],
                         "secure")
        self.assertFalse(data["profiles"]["Viaje"]["builtin"])
        self.assertTrue(self.store.delete("Viaje")["ok"])
        self.assertNotIn("Viaje", self.store.list_profiles()["profiles"])

    def test_builtin_undeletable_and_unshadowable(self):
        with self.assertRaises(ValueError):
            self.store.delete("Blindado")
        with self.assertRaises(ValueError):
            self.store.save("Blindado", {})
        with self.assertRaises(ValueError):
            self.store.delete("NoExiste")

    def test_persistence_mirror_only_when_unlocked(self):
        self.store.save("Casa", {})
        self.assertFalse(os.path.exists(
            os.path.join(self.persist, "profiles.json")))
        os.makedirs(self.persist)
        result = self.store.save("Casa", {"firewall": "lockdown"})
        self.assertTrue(result["persisted"])
        with open(os.path.join(self.persist, "profiles.json"),
                  encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["Casa"]["settings"]["firewall"],
                             "lockdown")
        # Reads fall back to persistence copy if session file vanishes.
        os.unlink(os.path.join(self.base, "profiles.json"))
        self.assertIn("Casa", self.store.list_profiles()["profiles"])

    def test_corrupt_store_never_crashes(self):
        os.makedirs(self.base)
        with open(os.path.join(self.base, "profiles.json"), "w") as fh:
            fh.write("{broken json")
        data = self.store.list_profiles()
        self.assertIn("Normal", data["profiles"])


class FakeCtx:
    def __init__(self, fail=()):
        self.calls = []
        self.fail = set(fail)

    def ctx(self):
        names = ("firewall_set", "camera_set", "mic_set", "gps_set",
                 "bluetooth_set", "tor_set_rotation", "tor_set_bridges",
                 "tor_clear_node_prefs", "tor_set_exit_country",
                 "tor_random_relay")
        return {name: self._make(name) for name in names}

    def _make(self, name):
        def call(params):
            self.calls.append((name, dict(params)))
            if name in self.fail:
                return {"ok": False, "error": "boom %s" % name}
            return {"ok": True}
        return call


class TestApply(StoreCase):
    def test_apply_blindado_safe_order_and_current(self):
        fake = FakeCtx()
        result = profiles.apply("Blindado", fake.ctx(), store=self.store)
        self.assertTrue(result["ok"], result)
        actions = [c[0] for c in fake.calls]
        # Tracking OFF first, firewall before Tor, rotation applied.
        self.assertEqual(actions[:4], ["camera_set", "mic_set", "gps_set",
                                       "bluetooth_set"])
        self.assertTrue(all(c[1] == {"enabled": False}
                            for c in fake.calls[:4]))
        self.assertLess(actions.index("firewall_set"),
                        actions.index("tor_set_rotation"))
        self.assertIn(("firewall_set", {"mode": "secure"}), fake.calls)
        self.assertIn(("tor_set_rotation", {"minutes": 0}), fake.calls)
        self.assertIn(("tor_clear_node_prefs", {}), fake.calls)
        self.assertEqual(self.store.current(), "Blindado")

    def test_apply_normal_turns_tracking_on_last(self):
        fake = FakeCtx()
        result = profiles.apply("Normal", fake.ctx(), store=self.store)
        self.assertTrue(result["ok"], result)
        actions = [c[0] for c in fake.calls]
        # OFF switches first (GPS + Bluetooth auto-off), ON last.
        self.assertEqual(actions[:2], ["gps_set", "bluetooth_set"])
        self.assertEqual(actions[-2:], ["camera_set", "mic_set"])
        self.assertIn(("tor_set_bridges", {"mode": "off"}), fake.calls)

    def test_apply_random_exit_and_bridges(self):
        fake = FakeCtx()
        profiles.apply("Ubicación cambiante", fake.ctx(), store=self.store)
        self.assertIn(("tor_random_relay", {"role": "exit"}), fake.calls)
        fake2 = FakeCtx()
        profiles.apply("Anti-ISP", fake2.ctx(), store=self.store)
        self.assertIn(("tor_set_bridges", {"mode": "snowflake"}),
                      fake2.calls)

    def test_apply_errors_collected_current_not_written(self):
        fake = FakeCtx(fail={"firewall_set"})
        result = profiles.apply("Lockdown", fake.ctx(), store=self.store)
        self.assertFalse(result["ok"])
        self.assertEqual(result["errors"][0]["step"], "firewall")
        self.assertIn("tor_rotation", result["applied"])  # continued
        self.assertIsNone(self.store.current())

    def test_apply_missing_ctx_action_reported(self):
        result = profiles.apply("Normal", {}, store=self.store)
        self.assertFalse(result["ok"])
        self.assertTrue(result["errors"])

    def test_apply_unknown_profile_raises(self):
        with self.assertRaises(ValueError):
            profiles.apply("Fantasma", FakeCtx().ctx(), store=self.store)


class TestCapture(unittest.TestCase):
    def test_capture_from_status_and_tracking(self):
        settings = profiles.capture(
            status={"firewall_mode": "secure",
                    "tor": {"rotation_minutes": 15, "bridges": "obfs4"}},
            tracking={"camera": {"enabled": False}, "microphone": True,
                      "gps": False, "bluetooth": {"enabled": False}})
        self.assertEqual(settings["firewall"], "secure")
        self.assertFalse(settings["camera"])
        self.assertTrue(settings["microphone"])
        self.assertEqual(settings["tor_rotation_minutes"], 15)
        self.assertEqual(settings["tor_bridges"], "obfs4")

    def test_capture_defaults_on_garbage(self):
        settings = profiles.capture(status={"firewall_mode": "bogus"},
                                    tracking=None)
        self.assertEqual(settings, profiles.DEFAULT_SETTINGS)


class TestGuiEntryPoints(unittest.TestCase):
    def test_desktop_file(self):
        with open(DESKTOP, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("Name=Marock Perfiles", text)
        self.assertIn("Exec=/usr/bin/python3 -I /usr/local/bin/marock-profiles", text)
        self.assertIn("Categories=System;Security;", text)

    def test_gui_compiles_and_help_without_display(self):
        subprocess.run([sys.executable, "-m", "py_compile", GUI, LIB],
                       check=True)
        out = subprocess.run([sys.executable, GUI, "--help"],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("Marock Perfiles", out.stdout)

    def test_gui_uses_profile_actions_only(self):
        with open(GUI, encoding="utf-8") as fh:
            text = fh.read()
        for action in ("profile_list", "profile_apply", "profile_save",
                       "profile_delete", "profile_save_current"):
            self.assertIn(action, text)
        self.assertNotIn("cryptsetup", text)
        self.assertNotIn("/dev/mapper", text)


class TestAuditFixes(StoreCase):
    def test_merge_session_and_persistence_no_loss(self):
        os.makedirs(self.persist)
        with open(os.path.join(self.persist, "profiles.json"), "w") as fh:
            json.dump({"Viejo": {"description": "", "settings": {}}}, fh)
        # Save while session file absent: persisted profile survives.
        self.store.save("Nuevo", {"firewall": "secure"})
        names = self.store.list_profiles()["profiles"]
        self.assertIn("Viejo", names)
        self.assertIn("Nuevo", names)
        with open(os.path.join(self.persist, "profiles.json")) as fh:
            self.assertEqual(set(json.load(fh)), {"Viejo", "Nuevo"})

    def test_custom_file_cannot_shadow_builtin(self):
        os.makedirs(self.base)
        with open(os.path.join(self.base, "profiles.json"), "w") as fh:
            json.dump({"Blindado": {"settings": {"firewall": "normal"}},
                       "Roto": {"settings": "nope"},
                       "SinSettings": {}}, fh)
        data = self.store.list_profiles()
        self.assertEqual(
            data["profiles"]["Blindado"]["settings"]["firewall"],
            "secure")
        self.assertTrue(data["profiles"]["Blindado"]["builtin"])
        self.assertNotIn("Roto", data["profiles"])
        self.assertNotIn("SinSettings", data["profiles"])

    def test_atomic_write_ignores_planted_symlink(self):
        os.makedirs(self.base)
        victim = os.path.join(self.tmp.name, "victim.txt")
        with open(victim, "w") as fh:
            fh.write("intacto")
        os.symlink(victim, os.path.join(self.base, "profiles.json.tmp"))
        self.store.save("Casa", {})
        with open(victim) as fh:
            self.assertEqual(fh.read(), "intacto")

    def test_partial_apply_clears_previous_current(self):
        self.store.set_current("Normal")
        result = profiles.apply("Lockdown",
                                FakeCtx(fail={"firewall_set"}).ctx(),
                                store=self.store)
        self.assertFalse(result["ok"])
        self.assertIsNone(self.store.current())

    def test_stale_current_not_reported(self):
        self.store.set_current("Fantasma")
        self.assertIsNone(self.store.list_profiles()["current"])

    def test_builtin_entries_are_copies(self):
        entry = self.store.get("Blindado")
        entry["settings"]["firewall"] = "normal"
        self.assertEqual(self.store.get("Blindado")["settings"]
                         ["firewall"], "secure")

    def test_capture_reads_rotation_and_bridges_files(self):
        rot = os.path.join(self.tmp.name, "tor-rotation.conf")
        with open(rot, "w") as fh:
            fh.write("ROTATION_MINUTES=25\n")
        torrc = os.path.join(self.tmp.name, "torrc")
        with open(torrc, "w") as fh:
            fh.write("UseBridges 1\nBridge obfs4 1.2.3.4:443 ABC\n")
        settings = profiles.capture(status={}, tracking={},
                                    rotation_conf=rot,
                                    torrc_paths=(torrc,))
        self.assertEqual(settings["tor_rotation_minutes"], 25)
        self.assertEqual(settings["tor_bridges"], "obfs4")


class TestAuditFixes2(StoreCase):
    def test_description_type_and_control_chars_rejected(self):
        for bad in ({"x": 1}, ["x"], 42, "linea1\nExec=evil",
                    "con\x7fcontrol", "x" * 201):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.store.save("Casa", {}, description=bad)
        # Stored entry with non-string/control description is skipped.
        os.makedirs(self.base)
        with open(os.path.join(self.base, "profiles.json"), "w") as fh:
            json.dump({"Malo": {"description": "a\nb", "settings": {}},
                       "Bueno": {"description": "ok", "settings": {}}}, fh)
        names = self.store.list_profiles()["profiles"]
        self.assertNotIn("Malo", names)
        self.assertIn("Bueno", names)

    def test_symlinked_store_and_current_not_followed(self):
        os.makedirs(self.base)
        victim = os.path.join(self.tmp.name, "victim.json")
        with open(victim, "w") as fh:
            json.dump({"Robado": {"description": "secreto",
                                  "settings": {}}}, fh)
        os.symlink(victim, os.path.join(self.base, "profiles.json"))
        self.assertNotIn("Robado",
                         self.store.list_profiles()["profiles"])
        os.symlink(victim, os.path.join(self.base, "current-profile"))
        self.assertIsNone(self.store.current())

    def test_symlinked_base_dir_write_refused(self):
        real = os.path.join(self.tmp.name, "real")
        os.makedirs(real)
        link = os.path.join(self.tmp.name, "linkdir")
        os.symlink(real, link)
        store = profiles.ProfileStore(link, self.persist)
        with self.assertRaises(OSError):
            store.save("Casa", {})
        self.assertFalse(os.path.exists(
            os.path.join(real, "profiles.json")))

    def test_apply_never_reenables_tracking_after_failure(self):
        fake = FakeCtx(fail={"firewall_set"})
        result = profiles.apply("Normal", fake.ctx(), store=self.store)
        self.assertFalse(result["ok"])
        on_calls = [c for c in fake.calls if c[1].get("enabled") is True]
        self.assertEqual(on_calls, [])
        self.assertTrue(any(e["step"].endswith("_on")
                            for e in result["errors"]))

    def test_capture_and_settings_type_confusion(self):
        settings = profiles.capture(status="nope", tracking=42,
                                    rotation_conf="/nonexistent",
                                    torrc_paths=())
        self.assertEqual(settings, profiles.DEFAULT_SETTINGS)
        with self.assertRaises(ValueError):
            profiles.validate_settings({1: "x"})
        with self.assertRaises(ValueError):
            profiles.validate_settings({"camera": 1})
        with self.assertRaises(ValueError):
            profiles.validate_settings({"random_exit": True,
                                        "tor_exit_country": "NL"})


if __name__ == "__main__":
    unittest.main()
