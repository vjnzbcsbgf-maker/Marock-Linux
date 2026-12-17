"""Tests for Marock Killswitch backend + GUI --help + nft/desktop."""
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
LIB = os.path.join(ROOT, "apps/rootfs/usr/local/lib/marock/killswitch.py")
GUI = os.path.join(ROOT, "apps/rootfs/usr/local/bin/marock-killswitch")
NFT = os.path.join(ROOT, "apps/rootfs/etc/nftables/marock-killswitch.nft")
DESKTOP = os.path.join(
    ROOT, "apps/rootfs/usr/share/applications/marock-killswitch.desktop")
GUARD = os.path.join(ROOT, "apps/rootfs/usr/local/sbin/marock-killswitch-guard")
UNIT = os.path.join(
    ROOT, "apps/rootfs/lib/systemd/system/marock-killswitch-guard.service")
WANTS = os.path.join(
    ROOT, "apps/rootfs/lib/systemd/system/multi-user.target.wants/"
          "marock-killswitch-guard.service")


def load_module():
    spec = importlib.util.spec_from_file_location("killswitch", LIB)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeRunner:
    def __init__(self, fail_prefixes=()):
        self.calls = []
        self.fail_prefixes = fail_prefixes

    def __call__(self, cmd):
        self.calls.append(list(cmd))
        for prefix in self.fail_prefixes:
            if cmd[:len(prefix)] == list(prefix):
                return (1, "", "boom")
        if cmd[:2] == ["pgrep", "-x"]:
            return (0, "4242\n", "")
        return (0, "", "")


class KillswitchTests(unittest.TestCase):
    def setUp(self):
        self.ks = load_module()
        self.tmp = tempfile.mkdtemp()
        self.conf = os.path.join(self.tmp, "killswitch.conf")
        self.triggered = os.path.join(self.tmp, "killswitch.triggered")
        self.ks.PERSISTENCE_CONF_PATH = os.path.join(
            self.tmp, "no-persistence", "killswitch.conf")

    def test_default_disabled_optional(self):
        conf = self.ks.load_conf(self.conf)
        self.assertFalse(conf["enabled"])
        self.assertTrue(conf["trigger_on_tor_down"])

    def test_set_enabled_persists_0600(self):
        self.ks.set_enabled(True, conf_path=self.conf)
        self.assertTrue(self.ks.load_conf(self.conf)["enabled"])
        mode = stat.S_IMODE(os.stat(self.conf).st_mode)
        self.assertEqual(mode, 0o600)
        with self.assertRaises(ValueError):
            self.ks.set_enabled("yes", conf_path=self.conf)

    def test_panic_cuts_everything(self):
        runner = FakeRunner()
        result = self.ks.panic(runner=runner, conf_path=self.conf,
                               triggered_path=self.triggered,
                               nft_path="/etc/nftables/x.nft")
        self.assertTrue(result["ok"])
        cmds = [" ".join(c) for c in runner.calls]
        self.assertIn("nft -f /etc/nftables/x.nft", cmds)
        self.assertIn("rfkill block wlan", cmds)
        self.assertIn("rfkill block wwan", cmds)
        self.assertIn("rfkill block bluetooth", cmds)
        self.assertIn("nmcli networking off", cmds)
        with open(self.triggered) as fh:
            info = json.load(fh)
        self.assertEqual(info["reason"], "manual")

    def test_panic_fail_closed_when_nft_fails(self):
        runner = FakeRunner(fail_prefixes=[("nft",)])
        result = self.ks.panic(runner=runner, conf_path=self.conf,
                               triggered_path=self.triggered)
        self.assertFalse(result["ok"])
        cmds = [" ".join(c) for c in runner.calls]
        self.assertIn("rfkill block wlan", cmds)  # still attempted
        self.assertTrue(os.path.exists(self.triggered))

    def test_restore_manual(self):
        runner = FakeRunner()
        self.ks.panic(runner=runner, conf_path=self.conf,
                      triggered_path=self.triggered)
        runner.calls.clear()
        result = self.ks.restore(runner=runner,
                                 triggered_path=self.triggered)
        self.assertTrue(result["ok"])
        cmds = [" ".join(c) for c in runner.calls]
        self.assertIn("nft delete table inet marock_killswitch", cmds)
        self.assertIn("rfkill unblock wlan", cmds)
        self.assertNotIn("rfkill unblock bluetooth", cmds)
        self.assertIn("nmcli networking on", cmds)
        self.assertFalse(os.path.exists(self.triggered))

    def test_should_trigger_grace_logic(self):
        conf = {"enabled": True, "trigger_on_tor_down": True}
        down = {"running": False, "bootstrap": None}
        up = {"running": True, "bootstrap": 100}
        # disabled -> never
        self.assertEqual(
            self.ks.should_trigger({"enabled": False}, down, 9999,
                                   None, 1000), (False, None))
        # boot grace -> never
        self.assertEqual(
            self.ks.should_trigger(conf, down, 60, None, 1000),
            (False, None))
        # healthy -> no
        self.assertEqual(
            self.ks.should_trigger(conf, up, 9999, None, 1000),
            (False, None))
        # first unhealthy sighting starts clock
        self.assertEqual(
            self.ks.should_trigger(conf, down, 9999, None, 1000),
            (False, 1000))
        # <30s -> wait; >=30s -> trigger
        self.assertFalse(
            self.ks.should_trigger(conf, down, 9999, 1000, 1029)[0])
        self.assertTrue(
            self.ks.should_trigger(conf, down, 9999, 1000, 1030)[0])
        # bootstrap collapse counts as unhealthy
        self.assertTrue(self.ks.should_trigger(
            conf, {"running": True, "bootstrap": 40}, 9999, 1000,
            1031)[0])
        # unknown bootstrap + running = healthy
        self.assertEqual(self.ks.should_trigger(
            conf, {"running": True, "bootstrap": None}, 9999, 1000,
            2000), (False, None))

    def test_status_and_test_dry(self):
        runner = FakeRunner()
        st = self.ks.status(runner=runner, conf_path=self.conf,
                            triggered_path=self.triggered)
        self.assertFalse(st["enabled"])
        self.assertFalse(st["triggered"])
        self.assertTrue(st["tor_running"])
        result = self.ks.test(runner=runner, nft_path=NFT)
        self.assertTrue(result["nft_syntax_ok"])
        self.assertIn(["nft", "-c", "-f", NFT], runner.calls)

    def test_nft_file_drop_except_loopback(self):
        with open(NFT) as fh:
            text = fh.read()
        self.assertIn("table inet marock_killswitch", text)
        self.assertIn("priority -300; policy drop", text)
        self.assertIn('oifname "lo" accept', text)
        self.assertIn("counter ks_out_dropped", text)

    def test_desktop_unit_guard_wiring(self):
        with open(DESKTOP) as fh:
            desktop = fh.read()
        self.assertIn("Name=Marock Killswitch", desktop)
        self.assertIn("Exec=marock-killswitch", desktop)
        self.assertIn("Categories=System;Security;Network;", desktop)
        with open(UNIT) as fh:
            self.assertIn("ExecStart=/usr/local/sbin/"
                          "marock-killswitch-guard", fh.read())
        self.assertTrue(os.path.islink(WANTS))
        self.assertEqual(os.readlink(WANTS),
                         "../marock-killswitch-guard.service")
        compile(open(GUARD).read(), GUARD, "exec")

    def test_gui_help_without_gtk(self):
        proc = subprocess.run([sys.executable, GUI, "--help"],
                              stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=30)
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b"killswitch", proc.stdout.lower())


if __name__ == "__main__":
    unittest.main()


class EncryptedLogTests(unittest.TestCase):
    def setUp(self):
        self.ks = load_module()
        self.tmp = tempfile.mkdtemp()
        self.log = os.path.join(self.tmp, "killswitch.log.enc")
        self.key = os.path.join(self.tmp, "killswitch-log.key")
        self.ks.PERSISTENCE_CONF_PATH = os.path.join(
            self.tmp, "no-persistence", "killswitch.conf")
        self.passphrase = "contraseña-del-log-123"

    def test_chacha20_rfc8439_vector(self):
        block = self.ks._chacha20_block(
            bytes(range(32)), 1,
            bytes([0, 0, 0, 9, 0, 0, 0, 0x4A, 0, 0, 0, 0]))
        self.assertTrue(block.hex().startswith(
            "10f1e7e4d13b5915500fdd1fa32071c4"))

    def test_crypto_roundtrip_and_tamper(self):
        env = self.ks.encrypt_log({"events": [1, 2]},
                                  self.passphrase)
        data, _keys, _salt = self.ks.decrypt_log(env,
                                                 self.passphrase)
        self.assertEqual(data, {"events": [1, 2]})
        with self.assertRaises(ValueError):
            self.ks.decrypt_log(env, "otra-contraseña-456")
        tampered = dict(env)
        raw = bytearray(__import__("base64").b64decode(env["ct"]))
        raw[0] ^= 1
        tampered["ct"] = __import__("base64").b64encode(
            bytes(raw)).decode()
        with self.assertRaises(ValueError):
            self.ks.decrypt_log(tampered, self.passphrase)

    def test_setup_unlock_clean_shutdown_no_autoactivate(self):
        result = self.ks.log_setup(self.passphrase,
                                   log_path=self.log,
                                   key_path=self.key, now=1000)
        self.assertTrue(result["ok"])
        self.assertFalse(result["persistent"])
        self.assertIn("warning", result)
        self.assertEqual(stat.S_IMODE(os.stat(self.log).st_mode),
                         0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.key).st_mode),
                         0o600)
        self.ks.record_event("armed", now=1010)
        out = self.ks.shutdown_write(now=2000, log_path=self.log,
                                     key_path=self.key)
        self.assertTrue(out["clean"])
        # Simulate next boot: fresh module state.
        ks2 = load_module()
        unlocked = ks2.log_unlock(self.passphrase,
                                  log_path=self.log,
                                  key_path=self.key, now=5600)
        self.assertTrue(unlocked["ok"])
        decision = unlocked["decision"]
        self.assertTrue(decision["clean_shutdown"])
        self.assertFalse(decision["should_auto_activate"])
        self.assertEqual(decision["elapsed_seconds"], 3600)
        self.assertGreaterEqual(decision["total_armed_seconds"],
                                990)

    def test_unclean_shutdown_armed_autoactivates(self):
        self.ks.log_setup(self.passphrase, log_path=self.log,
                          key_path=self.key, now=1000)
        self.ks.record_event("armed", now=1010)
        self.ks.shutdown_write(now=2000, log_path=self.log,
                               key_path=self.key)
        ks2 = load_module()
        ks2.log_unlock(self.passphrase, log_path=self.log,
                       key_path=self.key, now=3000)
        # Armed again, then power cut: no shutdown_write.
        ks2.record_event("armed", now=3010)
        ks3 = load_module()
        unlocked = ks3.log_unlock(self.passphrase,
                                  log_path=self.log,
                                  key_path=self.key, now=9000)
        decision = unlocked["decision"]
        self.assertFalse(decision["clean_shutdown"])
        self.assertTrue(decision["was_armed"])
        self.assertTrue(decision["should_auto_activate"])
        runner = FakeRunner()
        applied = ks3.apply_boot_decision(runner=runner, now=9000)
        self.assertTrue(applied["activated"])
        cmds = [" ".join(c) for c in runner.calls]
        self.assertIn("rfkill block wlan", cmds)

    def test_boot_decision_pure(self):
        log = {"state": {"enabled": True, "triggered": False},
               "last_shutdown": {"time": 100, "clean": True},
               "session_clean": True, "total_armed_seconds": 50,
               "trigger_count": 2, "boot_count": 3}
        d = self.ks.boot_decision(log, now=4600)
        self.assertEqual(d["elapsed_seconds"], 4500)
        self.assertFalse(d["should_auto_activate"])
        log["session_clean"] = False
        self.assertTrue(
            self.ks.boot_decision(log, now=4600)
            ["should_auto_activate"])

    def test_setup_refuses_wrong_passphrase_overwrite(self):
        self.ks.log_setup(self.passphrase, log_path=self.log,
                          key_path=self.key, now=1000)
        with self.assertRaises(ValueError):
            self.ks.log_setup("otra-contraseña-456",
                              log_path=self.log, key_path=self.key)
        with self.assertRaises(ValueError):
            self.ks.log_setup("corta", log_path=self.log,
                              key_path=self.key)

    def test_handle_dispatcher_and_unit(self):
        resp = self.ks.handle("killswitch_log_status")
        self.assertTrue(resp["ok"])
        self.assertFalse(
            self.ks.handle("nope")["ok"])
        unit = os.path.join(
            ROOT, "apps/rootfs/lib/systemd/system/"
                  "marock-killswitch-log.service")
        with open(unit) as fh:
            text = fh.read()
        self.assertIn("RemainAfterExit=yes", text)
        self.assertIn("ExecStop=/usr/local/sbin/"
                      "marock-killswitch-log-write", text)
        self.assertIn("Before=shutdown.target", text)
        wants = os.path.join(
            ROOT, "apps/rootfs/lib/systemd/system/"
                  "multi-user.target.wants/"
                  "marock-killswitch-log.service")
        self.assertTrue(os.path.islink(wants))
