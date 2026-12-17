"""Tests for Marock app backends (privacy/duress/appnet/encryption).

Stdlib unittest, injected runners, temp dirs. No root, no hardware,
no poweroff: the duress action sequence is captured by a fake runner.
Run: python3 -m unittest discover -s tests/apps -v
"""

import json
import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..",
    "apps", "rootfs", "usr", "local", "lib", "marock"))

import appnet  # noqa: E402
import duress  # noqa: E402
import encryption  # noqa: E402
import privacy  # noqa: E402


class FakeRunner:
    """Records commands; replies from a {(cmd-prefix): (rc,out,err)} map."""

    def __init__(self, replies=None, default=(0, "", "")):
        self.calls = []
        self.replies = replies or {}
        self.default = default

    def __call__(self, cmd, input_bytes=None):
        self.calls.append((list(cmd), input_bytes))
        for prefix, reply in self.replies.items():
            if tuple(cmd[:len(prefix)]) == prefix:
                return reply
        return self.default

    def commands(self):
        return [c for c, _ in self.calls]


class PrivacyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.modprobe_dir = os.path.join(self.tmp.name, "modprobe.d")
        self.proc_modules = os.path.join(self.tmp.name, "modules")
        with open(self.proc_modules, "w") as fh:
            fh.write("uvcvideo 1 0 - Live 0x0\nsnd_usb_audio 1 0 - Live 0x0\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_camera_off_blacklists_unloads_blocks_usbguard(self):
        runner = FakeRunner({
            ("usbguard", "list-devices"): (0, "7: allow id 1234:5678 "
                                           "{ 0e:01:00 }\n"
                                           "8: allow id 1111:2222 "
                                           "{ 03:01:01 }\n", ""),
        })
        result = privacy.camera_set(
            False, runner=runner, modprobe_dir=self.modprobe_dir,
            proc_modules=self.proc_modules, which=lambda _: "/usr/bin/x")
        self.assertTrue(result["ok"], result)
        conf = os.path.join(self.modprobe_dir, "marock-camera.conf")
        with open(conf) as fh:
            self.assertIn("blacklist uvcvideo", fh.read())
        cmds = runner.commands()
        self.assertIn(["modprobe", "-r", "uvcvideo"], cmds)
        self.assertIn(["usbguard", "block-device", "7"], cmds)
        self.assertNotIn(["usbguard", "block-device", "8"], cmds)

    def test_camera_on_reverses(self):
        os.makedirs(self.modprobe_dir)
        conf = os.path.join(self.modprobe_dir, "marock-camera.conf")
        open(conf, "w").close()
        runner = FakeRunner()
        result = privacy.camera_set(
            True, runner=runner, modprobe_dir=self.modprobe_dir,
            proc_modules=self.proc_modules, which=lambda _: None)
        self.assertTrue(result["ok"], result)
        self.assertFalse(os.path.exists(conf))
        self.assertIn(["modprobe", "uvcvideo"], runner.commands())

    def test_mic_off_mutes_and_blacklists_usb_audio(self):
        runner = FakeRunner()
        result = privacy.mic_set(
            False, runner=runner, modprobe_dir=self.modprobe_dir,
            proc_modules=self.proc_modules, which=lambda _: "/usr/bin/x")
        self.assertTrue(result["ok"], result)
        cmds = runner.commands()
        self.assertIn(["wpctl", "set-mute", "@DEFAULT_AUDIO_SOURCE@", "1"],
                      cmds)
        self.assertIn(["amixer", "set", "Capture", "nocap"], cmds)
        self.assertIn(["modprobe", "-r", "snd-usb-audio"], cmds)
        self.assertIn("snd_hda_intel", result["limit"])

    def test_state_reports_blacklist_and_mute(self):
        os.makedirs(self.modprobe_dir)
        open(os.path.join(self.modprobe_dir, "marock-camera.conf"),
             "w").close()
        runner = FakeRunner({("wpctl", "get-volume"):
                             (0, "Volume: 0.50 [MUTED]\n", "")})
        state = privacy.state(runner=runner,
                              modprobe_dir=self.modprobe_dir,
                              proc_modules=self.proc_modules,
                              which=lambda _: "/usr/bin/x")
        self.assertFalse(state["camera"]["enabled"])
        self.assertTrue(state["mic"]["capture_muted"])
        self.assertFalse(state["mic"]["enabled"])



class AntiTrackingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dconf_dir = os.path.join(self.tmp.name, "dconf")
        self.modprobe_dir = os.path.join(self.tmp.name, "modprobe.d")
        self.proc_modules = os.path.join(self.tmp.name, "modules")
        open(self.proc_modules, "w").close()

    def test_gps_off_masks_units_and_writes_dconf(self):
        runner = FakeRunner()
        result = privacy.gps_set(False, runner=runner,
                                 dconf_dir=self.dconf_dir,
                                 which=lambda _: "/usr/bin/x")
        self.assertTrue(result["ok"], result)
        cmds = runner.commands()
        self.assertIn(["systemctl", "mask", "--now", "geoclue.service"],
                      cmds)
        self.assertIn(["systemctl", "mask", "--now",
                       "iio-sensor-proxy.service"], cmds)
        self.assertIn(["dconf", "update"], cmds)
        with open(os.path.join(self.dconf_dir, "01-marock-location")) as fh:
            self.assertIn("enabled=false", fh.read())

    def test_gps_on_unmasks_and_removes_dconf(self):
        os.makedirs(self.dconf_dir)
        conf = os.path.join(self.dconf_dir, "01-marock-location")
        open(conf, "w").close()
        runner = FakeRunner()
        result = privacy.gps_set(True, runner=runner,
                                 dconf_dir=self.dconf_dir,
                                 which=lambda _: None)
        self.assertTrue(result["ok"], result)
        self.assertFalse(os.path.exists(conf))
        self.assertIn(["systemctl", "unmask", "geoclue.service"],
                      runner.commands())

    def test_bluetooth_off_rfkill_and_mask(self):
        runner = FakeRunner()
        result = privacy.bluetooth_set(False, runner=runner,
                                       which=lambda _: "/usr/bin/x")
        self.assertTrue(result["ok"], result)
        cmds = runner.commands()
        self.assertIn(["rfkill", "block", "bluetooth"], cmds)
        self.assertIn(["systemctl", "mask", "--now",
                       "bluetooth.service"], cmds)
        runner = FakeRunner()
        result = privacy.bluetooth_set(True, runner=runner,
                                       which=lambda _: "/usr/bin/x")
        self.assertTrue(result["ok"], result)
        self.assertIn(["rfkill", "unblock", "bluetooth"],
                      runner.commands())

    def test_tracking_status_snapshot(self):
        nm_conf = os.path.join(self.tmp.name, "NetworkManager.conf")
        with open(nm_conf, "w") as fh:
            fh.write("[device]\nwifi.scan-rand-mac-address=yes\n")
        hostname = os.path.join(self.tmp.name, "hostname")
        with open(hostname, "w") as fh:
            fh.write("amnesia\n")
        timezone = os.path.join(self.tmp.name, "timezone")
        with open(timezone, "w") as fh:
            fh.write("Etc/UTC\n")
        runner = FakeRunner({
            ("systemctl", "is-enabled"): (0, "masked\n", ""),
            ("systemctl", "is-active"): (3, "inactive\n", ""),
            ("rfkill", "list"): (0, "0: hci0: Bluetooth\n"
                                    "\tSoft blocked: yes\n", ""),
        })
        status = privacy.tracking_status(
            runner=runner, modprobe_dir=self.modprobe_dir,
            proc_modules=self.proc_modules,
            which=lambda _: "/usr/bin/x",
            nm_conf_paths=(nm_conf,), nm_conf_dirs=(),
            hostname_path=hostname, timezone_path=timezone)
        self.assertFalse(status["gps"]["enabled"])
        self.assertFalse(status["bluetooth"]["enabled"])
        self.assertTrue(status["bluetooth"]["soft_blocked"])
        self.assertEqual(
            status["wifi_mac_randomization"]
            ["wifi.scan-rand-mac-address"], "yes")
        self.assertEqual(status["hostname"], "amnesia")
        self.assertEqual(status["timezone"], "Etc/UTC")

class DuressTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config = os.path.join(self.tmp.name, "duress.json")
        self.no_persist = os.path.join(self.tmp.name, "absent")

    def tearDown(self):
        self.tmp.cleanup()

    def test_setup_hashes_and_mode_0600(self):
        result = duress.setup("123456", config_path=self.config,
                              persistence_dir=self.no_persist)
        self.assertTrue(result["ok"], result)
        self.assertEqual(stat.S_IMODE(os.stat(self.config).st_mode), 0o600)
        with open(self.config) as fh:
            cfg = json.load(fh)
        self.assertNotIn("123456", json.dumps(cfg))
        self.assertEqual(cfg["iterations"], 600_000)
        self.assertFalse(cfg["erase_persistence"])

    def test_short_pin_refused(self):
        self.assertFalse(duress.setup(
            "123", config_path=self.config,
            persistence_dir=self.no_persist)["ok"])

    def test_wrong_pin_lockout_after_five(self):
        duress.setup("correct-pin", config_path=self.config,
                     persistence_dir=self.no_persist)
        runner = FakeRunner()
        for _ in range(5):
            result = duress.trigger("wrong-pin", runner=runner,
                                    config_path=self.config,
                                    persistence_dir=self.no_persist,
                                    clock=lambda: 1000.0)
            self.assertFalse(result["triggered"])
        # Even the correct PIN is refused during lockout.
        result = duress.trigger("correct-pin", runner=runner,
                                config_path=self.config,
                                persistence_dir=self.no_persist,
                                clock=lambda: 1001.0)
        self.assertTrue(result.get("locked"))
        self.assertEqual(runner.calls, [])  # nothing ran

    def test_trigger_sequence_no_erase_by_default(self):
        duress.setup("correct-pin", erase_persistence=False,
                     config_path=self.config,
                     persistence_dir=self.no_persist)
        runner = FakeRunner()
        result = duress.trigger("correct-pin", runner=runner,
                                config_path=self.config,
                                persistence_dir=self.no_persist)
        self.assertTrue(result["triggered"], result)
        cmds = runner.commands()
        self.assertEqual(cmds[0], ["rfkill", "block", "all"])
        self.assertIn(["loginctl", "lock-sessions"], cmds)
        self.assertEqual(cmds[-1], ["systemctl", "poweroff"])
        self.assertFalse(any(c[0] == "cryptsetup" for c in cmds))

    def test_trigger_erase_only_when_enabled_and_label_verified(self):
        duress.setup("correct-pin", erase_persistence=True,
                     config_path=self.config,
                     persistence_dir=self.no_persist)
        runner = FakeRunner({
            ("blkid", "-t"): (0, "/dev/sdb4\n", ""),
            ("blkid", "-o", "export"): (
                0, "DEVNAME=/dev/sdb4\nTYPE=crypto_LUKS\n"
                   "LABEL=marock-persistence\n", ""),
        })
        result = duress.trigger("correct-pin", runner=runner,
                                config_path=self.config,
                                persistence_dir=self.no_persist)
        self.assertTrue(result["triggered"], result)
        self.assertIn(["cryptsetup", "erase", "--batch-mode", "/dev/sdb4"],
                      runner.commands())

    def test_erase_refused_on_label_mismatch(self):
        duress.setup("correct-pin", erase_persistence=True,
                     config_path=self.config,
                     persistence_dir=self.no_persist)
        runner = FakeRunner({
            ("blkid", "-t"): (0, "/dev/sdb4\n", ""),
            ("blkid", "-o", "export"): (
                0, "TYPE=crypto_LUKS\nLABEL=someone-else\n", ""),
        })
        result = duress.trigger("correct-pin", runner=runner,
                                config_path=self.config,
                                persistence_dir=self.no_persist)
        self.assertFalse(any(c[0] == "cryptsetup"
                             for c in runner.commands()))
        self.assertTrue(result["errors"])


class AppnetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.system = os.path.join(self.tmp.name, "system")
        self.user = os.path.join(self.tmp.name, "user")
        os.makedirs(self.system)
        with open(os.path.join(self.system, "org.example.App.desktop"),
                  "w") as fh:
            fh.write("[Desktop Entry]\nType=Application\nName=Example\n"
                     "Exec=example-app --flag %U\nIcon=example\n"
                     "Categories=Utility;\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_list_and_nonet_override(self):
        apps = appnet.list_apps(self.system, self.user)
        self.assertEqual(len(apps), 1)
        self.assertEqual(apps[0]["mode"], "tor")
        result = appnet.set_mode("org.example.App", "nonet",
                                 system_dir=self.system,
                                 user_dir=self.user,
                                 owner=(os.getuid(), os.getgid()))
        self.assertTrue(result["ok"], result)
        with open(os.path.join(self.user,
                               "org.example.App.desktop")) as fh:
            content = fh.read()
        self.assertIn("Exec=marock-run --mode=nonet -- "
                      "example-app --flag", content)
        self.assertNotIn("%U", content)
        self.assertEqual(appnet.list_apps(self.system, self.user)[0]
                         ["mode"], "nonet")
        # Back to tor removes the override.
        result = appnet.set_mode("org.example.App", "tor",
                                 system_dir=self.system,
                                 user_dir=self.user)
        self.assertTrue(result["ok"])
        self.assertEqual(appnet.list_apps(self.system, self.user)[0]
                         ["mode"], "tor")

    def test_invalid_id_and_mode_refused(self):
        self.assertFalse(appnet.set_mode("../evil", "nonet",
                                         system_dir=self.system,
                                         user_dir=self.user)["ok"])
        self.assertFalse(appnet.set_mode("org.example.App", "clearnet",
                                         system_dir=self.system,
                                         user_dir=self.user)["ok"])

    def test_sanitize_exec(self):
        self.assertEqual(appnet.sanitize_exec("app --x %f"), ["app", "--x"])
        self.assertIsNone(appnet.sanitize_exec("app; rm -rf /"))
        self.assertIsNone(appnet.sanitize_exec("app $(evil)"))
        self.assertIsNone(appnet.sanitize_exec(""))


class EncryptionTests(unittest.TestCase):
    def test_status_readonly_parse(self):
        lsblk = json.dumps({"blockdevices": [
            {"name": "sdb", "path": "/dev/sdb", "type": "disk",
             "children": [
                 {"name": "sdb3", "path": "/dev/sdb3", "type": "part",
                  "fstype": "crypto_LUKS", "label": "marock-boot",
                  "partlabel": "MAROCK-BOOT", "mountpoints": [None]},
                 {"name": "sdb4", "path": "/dev/sdb4", "type": "part",
                  "fstype": "crypto_LUKS", "label": "marock-system",
                  "partlabel": "MAROCK-SYSTEM", "mountpoints": [None]},
             ]}]})
        runner = FakeRunner({("lsblk",): (0, lsblk, "")})
        result = encryption.status(runner=runner)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["partitions"]["boot"]["luks"])
        self.assertFalse(result["partitions"]["boot"]["mounted"])
        self.assertIsNone(result["partitions"]["persistence"])
        # Read-only: only lsblk was invoked, nothing unlock/mount.
        self.assertEqual([c[0] for c in runner.commands()], ["lsblk"])

    def _boot_runner(self, label="marock-boot", fstype="crypto_LUKS"):
        return FakeRunner({
            ("blkid", "-t", "LABEL=marock-boot"): (0, "/dev/sdb3\n", ""),
            ("blkid", "-t", "LABEL=MAROCK-BOOT"): (2, "", ""),
            ("blkid", "-o", "export"): (
                0, "TYPE=%s\nLABEL=%s\n" % (fstype, label), ""),
        })

    def test_change_password_uses_keyfiles_not_argv(self):
        runner = self._boot_runner()
        result = encryption.change_boot_password(
            "old-passphrase-123", "New-Passphrase-456!", runner=runner)
        self.assertTrue(result["ok"], result)
        crypt = [c for c in runner.commands() if c[0] == "cryptsetup"]
        self.assertEqual(len(crypt), 1)
        self.assertEqual(crypt[0][:3],
                         ["cryptsetup", "luksChangeKey", "--key-file"])
        self.assertNotIn("old-passphrase-123", " ".join(crypt[0]))
        self.assertNotIn("New-Passphrase-456!", " ".join(crypt[0]))
        # Temp keyfiles were shredded/unlinked.
        for path in (crypt[0][3], crypt[0][5]):
            self.assertFalse(os.path.exists(path))

    def test_refuses_non_marock_device(self):
        runner = self._boot_runner(label="someone-elses-luks")
        result = encryption.change_boot_password(
            "old-passphrase-123", "New-Passphrase-456!", runner=runner)
        self.assertFalse(result["ok"])
        self.assertFalse(any(c[0] == "cryptsetup"
                             for c in runner.commands()))

    def test_refuses_when_no_boot_device(self):
        runner = FakeRunner(default=(2, "", ""))
        result = encryption.add_recovery(
            "current-pass-123", "Recovery-Pass-456!", runner=runner)
        self.assertFalse(result["ok"])

    def test_weak_passphrase_refused(self):
        runner = self._boot_runner()
        self.assertFalse(encryption.change_boot_password(
            "old-passphrase-123", "short", runner=runner)["ok"])
        self.assertFalse(encryption.change_boot_password(
            "old-passphrase-123", "alllowercaseonly", runner=runner)["ok"])


if __name__ == "__main__":
    unittest.main()


class NetworkKillTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.sys_net = os.path.join(self.tmp.name, "net")
        for name in ("lo", "wlan0", "enp3s0", "eth0"):
            os.makedirs(os.path.join(self.sys_net, name))
        os.makedirs(os.path.join(self.sys_net, "wlan0", "wireless"))
        self.state = os.path.join(self.tmp.name, "run",
                                  "network-killed")

    def tearDown(self):
        self.tmp.cleanup()

    def test_ethernet_detection_excludes_wireless(self):
        self.assertEqual(
            privacy.ethernet_interfaces(self.sys_net),
            ["enp3s0", "eth0"])

    def test_kill_and_restore_commands(self):
        runner = FakeRunner()
        result = privacy.network_kill_set(
            True, runner=runner, state_path=self.state,
            sys_net=self.sys_net)
        self.assertTrue(result["ok"])
        cmds = [" ".join(c) for c in runner.commands()]
        self.assertIn("rfkill block wlan", cmds)
        self.assertIn("nmcli networking off", cmds)
        self.assertIn("ip link set dev enp3s0 down", cmds)
        self.assertIn("ip link set dev eth0 down", cmds)
        self.assertTrue(privacy.network_kill_state(
            self.state, self.sys_net)["killed"])
        runner.calls.clear()
        result = privacy.network_kill_set(
            False, runner=runner, state_path=self.state,
            sys_net=self.sys_net)
        self.assertTrue(result["ok"])
        cmds = [" ".join(c) for c in runner.commands()]
        self.assertIn("rfkill unblock wlan", cmds)
        self.assertIn("nmcli networking on", cmds)
        self.assertIn("ip link set dev enp3s0 up", cmds)
        self.assertFalse(privacy.network_kill_state(
            self.state, self.sys_net)["killed"])
        with self.assertRaises(ValueError):
            privacy.network_kill_set("yes", runner=runner,
                                     state_path=self.state,
                                     sys_net=self.sys_net)
