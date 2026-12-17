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
                         ("normal", True, True, False, True, 0, "off"))
        bl = b["Blindado"]["settings"]
        self.assertEqual(bl["firewall"], "secure")
        self.assertFalse(any(bl[k] for k in
                             ("camera", "microphone", "gps", "bluetooth")))
        self.assertEqual(bl["tor_rotation_minutes"], 10)
        lo = b["Lockdown"]["settings"]
        self.assertEqual((lo["firewall"], lo["tor_rotation_minutes"]),
                         ("lockdown", 5))
        ai = b["Anti-ISP"]["settings"]
        self.assertEqual((ai["firewall"], ai["tor_bridges"],
                          ai["tor_rotation_minutes"]),
                         ("secure", "snowflake", 10))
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
        self.assertIn(("tor_set_rotation", {"minutes": 10}), fake.calls)
        self.assertIn(("tor_clear_node_prefs", {}), fake.calls)
        self.assertEqual(self.store.current(), "Blindado")

    def test_apply_normal_turns_tracking_on_last(self):
        fake = FakeCtx()
        result = profiles.apply("Normal", fake.ctx(), store=self.store)
        self.assertTrue(result["ok"], result)
        actions = [c[0] for c in fake.calls]
        self.assertEqual(actions[0], "gps_set")  # only OFF switch first
        self.assertEqual(actions[-3:], ["camera_set", "mic_set",
                                        "bluetooth_set"])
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
        self.assertIn("Exec=marock-profiles", text)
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


if __name__ == "__main__":
    unittest.main()
