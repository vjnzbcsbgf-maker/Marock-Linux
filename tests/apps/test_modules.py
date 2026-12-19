# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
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
        # Module still loaded = camera usable now, blacklist pending.
        self.assertTrue(state["camera"]["enabled"])
        self.assertTrue(state["camera"]["blacklisted"])
        self.assertTrue(state["mic"]["capture_muted"])
        self.assertFalse(state["mic"]["enabled"])




class BootDefaultsTests(unittest.TestCase):
    """Camera/mic/GPS are OFF at boot, toggles still turn them ON."""

    ROOTFS = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "..",
        "apps", "rootfs")

    def read_rootfs(self, *parts):
        with open(os.path.join(self.ROOTFS, *parts)) as fh:
            return fh.read()

    def test_static_blacklist_boot_off_without_install_false(self):
        conf = self.read_rootfs("etc", "modprobe.d",
                                "marock-privacy.conf")
        lines = [l.strip() for l in conf.splitlines()
                 if l.strip() and not l.strip().startswith("#")]
        # Modalias auto-load blocked at boot for both modules...
        self.assertIn("blacklist uvcvideo", lines)
        self.assertIn("blacklist snd-usb-audio", lines)
        # ...but no install-false: that would also block the
        # explicit modprobe the GUI toggle ON relies on.
        self.assertNotIn("install uvcvideo /bin/false", lines)
        self.assertNotIn("install snd-usb-audio /bin/false", lines)

    def test_toggle_on_loads_despite_static_blacklist(self):
        # Static boot blacklist present in the same modprobe.d;
        # camera_set/mic_set(True) must still issue the explicit
        # modprobe by name (which blacklist does not block) and
        # must not delete the static policy file.
        with tempfile.TemporaryDirectory() as tmp:
            static = os.path.join(tmp, "marock-privacy.conf")
            with open(static, "w") as fh:
                fh.write("blacklist uvcvideo\n"
                         "blacklist snd-usb-audio\n")
            proc_modules = os.path.join(tmp, "modules")
            open(proc_modules, "w").close()
            runner = FakeRunner()
            result = privacy.camera_set(
                True, runner=runner, modprobe_dir=tmp,
                proc_modules=proc_modules, which=lambda _: None)
            self.assertTrue(result["ok"], result)
            self.assertIn(["modprobe", "uvcvideo"],
                          runner.commands())
            runner = FakeRunner()
            result = privacy.mic_set(
                True, runner=runner, modprobe_dir=tmp,
                proc_modules=proc_modules,
                which=lambda _: "/usr/bin/x")
            self.assertTrue(result["ok"], result)
            self.assertIn(["modprobe", "snd-usb-audio"],
                          runner.commands())
            self.assertTrue(os.path.isfile(static))

    def test_mic_mute_boot_unit(self):
        unit = self.read_rootfs("lib", "systemd", "system",
                                "marock-mic-mute.service")
        self.assertIn("WantedBy=multi-user.target", unit)
        self.assertIn("Before=display-manager.service", unit)
        self.assertIn("amixer", unit)
        self.assertIn("set Capture nocap", unit)
        # Fail-soft: a missing card/control never blocks boot.
        self.assertIn("ExecStart=-", unit)

    def test_gps_masked_at_boot_in_init_bottom(self):
        hook_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "..", "..",
            "build", "installer", "initramfs-overlay", "scripts",
            "init-bottom", "0060-marock-apps")
        with open(hook_path) as fh:
            hook = fh.read()
        # Mask symlinks created pre-systemd (repo snapshots cannot
        # carry symlinks), verified, armor failure if they fail.
        self.assertIn("geoclue.service iio-sensor-proxy.service",
                      hook)
        self.assertIn('ln -sf /dev/null '
                      '"${rootmnt}/etc/systemd/system/${unit}"', hook)
        self.assertIn("could not mask ${unit}", hook)
        # Mic-mute unit + static privacy policy are armor-critical:
        # Secure boot fails closed without them.
        self.assertIn("marock-mic-mute.service", hook)
        self.assertIn("etc/modprobe.d/marock-privacy.conf", hook)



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
                                 which=lambda _: "/usr/bin/x")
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

    def test_non_bool_enabled_rejected(self):
        for fn in (privacy.camera_set, privacy.mic_set,
                   privacy.gps_set, privacy.bluetooth_set):
            with self.assertRaises(ValueError):
                fn("false", runner=FakeRunner(),
                   **({"modprobe_dir": self.modprobe_dir,
                       "proc_modules": self.proc_modules}
                      if fn in (privacy.camera_set, privacy.mic_set)
                      else {}))

    def test_mic_off_mutes_all_pactl_sources(self):
        runner = FakeRunner({("pactl", "list"): (
            0, "1\talsa_input.pci\tmodule\n2\talsa_input.usb\tmodule\n",
            "")})
        result = privacy.mic_set(
            False, runner=runner, modprobe_dir=self.modprobe_dir,
            proc_modules=self.proc_modules, which=lambda _: "/usr/bin/x")
        self.assertTrue(result["ok"], result)
        cmds = runner.commands()
        self.assertIn(["pactl", "set-source-mute", "1", "1"], cmds)
        self.assertIn(["pactl", "set-source-mute", "2", "1"], cmds)

    def test_bluetooth_on_reports_module_failure(self):
        runner = FakeRunner({("modprobe",): (1, "", "not found")})
        result = privacy.bluetooth_set(
            True, runner=runner, which=lambda _: "/usr/bin/x")
        self.assertFalse(result["ok"])
        self.assertTrue(any("module" in e for e in result["errors"]))


class DuressTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config = os.path.join(self.tmp.name, "duress.json")
        self.no_persist = os.path.join(self.tmp.name, "absent")
        self.mountinfo = os.path.join(self.tmp.name, "mountinfo")
        open(self.mountinfo, "w").close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_setup_hashes_and_mode_0600(self):
        result = duress.setup("7391-marock-x", config_path=self.config,
                              persistence_dir=self.no_persist)
        self.assertTrue(result["ok"], result)
        self.assertEqual(stat.S_IMODE(os.stat(self.config).st_mode), 0o600)
        with open(self.config) as fh:
            cfg = json.load(fh)
        self.assertNotIn("7391-marock-x", json.dumps(cfg))
        self.assertEqual(cfg["iterations"], 600_000)
        self.assertFalse(cfg["erase_persistence"])

    def test_short_pin_refused(self):
        self.assertFalse(duress.setup(
            "123", config_path=self.config,
            persistence_dir=self.no_persist)["ok"])

    def test_min_pin_len_six_unified(self):
        # Canonical floor is 6; daemon/GUI must mirror it (they must
        # not accept 4-5 char PINs this module then rejects).
        self.assertEqual(duress.MIN_PIN_LEN, 6)
        for pin in ("7391", "73910"):  # 4 and 5 chars
            self.assertFalse(duress.setup(
                pin, config_path=self.config,
                persistence_dir=self.no_persist)["ok"], pin)
            self.assertFalse(os.path.exists(self.config), pin)
        self.assertEqual(duress.status(
            config_path=self.config,
            persistence_dir=self.no_persist)["min_pin_len"], 6)
        self.assertTrue(duress.setup(
            "739104", config_path=self.config,
            persistence_dir=self.no_persist)["ok"])
        self.assertEqual(duress.status(
            config_path=self.config,
            persistence_dir=self.no_persist)["min_pin_len"], 6)

    def test_trigger_short_pin_refused_without_lockout_count(self):
        duress.setup("739104", config_path=self.config,
                     persistence_dir=self.no_persist)
        runner = FakeRunner()
        for pin in ("7391", "73910"):
            out = duress.trigger(pin, runner=runner,
                                 config_path=self.config,
                                 persistence_dir=self.no_persist)
            self.assertFalse(out["triggered"], pin)
        self.assertEqual(runner.calls, [])
        # A sub-minimum PIN can never be correct: no fail burned.
        self.assertEqual(duress.status(
            config_path=self.config,
            persistence_dir=self.no_persist)["fail_count"], 0)

    def test_replace_short_current_pin_refused_and_counted(self):
        duress.setup("739104", config_path=self.config,
                     persistence_dir=self.no_persist)
        out = duress.setup("attacker-pin-1",
                           config_path=self.config,
                           persistence_dir=self.no_persist,
                           current_pin="73910")
        self.assertFalse(out["ok"])
        # Still a guessing attempt: counts toward the lockout.
        self.assertEqual(duress.status(
            config_path=self.config,
            persistence_dir=self.no_persist)["fail_count"], 1)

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
                   "LABEL=marock-persistence\n"
                   "PARTLABEL=MAROCK-PERSIST\n"
                   "PARTUUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n", ""),
        })
        result = duress.trigger("correct-pin", runner=runner,
                                config_path=self.config,
                                persistence_dir=self.no_persist,
                                marock_persistence_dir=self.no_persist,
                                mountinfo_path=self.mountinfo)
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
                                persistence_dir=self.no_persist,
                                marock_persistence_dir=self.no_persist,
                                mountinfo_path=self.mountinfo)
        self.assertFalse(any(c[0] == "cryptsetup"
                             for c in runner.commands()))
        self.assertTrue(result["errors"])


class DuressPersistenceCopyTests(unittest.TestCase):
    """Marock persistence copy (before stock) + checked erase."""

    PARTUUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = os.path.join(self.tmp.name, "duress.json")
        self.marock_dir = os.path.join(
            self.tmp.name, "live", "persistence", "marock", "marock")
        self.stock_dir = os.path.join(
            self.tmp.name, "live", "persistence",
            "TailsData_unlocked")
        os.makedirs(self.marock_dir)
        os.makedirs(self.stock_dir)
        self.mountinfo = os.path.join(self.tmp.name, "mountinfo")
        open(self.mountinfo, "w").close()

    def setup(self, pin="correct-pin", erase=True):
        return duress.setup(
            pin, erase_persistence=erase, config_path=self.config,
            persistence_dir=self.stock_dir,
            marock_persistence_dir=self.marock_dir)

    def trigger(self, runner, pin="correct-pin"):
        return duress.trigger(
            pin, runner=runner, config_path=self.config,
            persistence_dir=self.stock_dir,
            marock_persistence_dir=self.marock_dir,
            mountinfo_path=self.mountinfo)

    def blkid_replies(self, partuuid=PARTUUID):
        export = ("DEVNAME=/dev/sdb4\nTYPE=crypto_LUKS\n"
                  "LABEL=marock-persistence\n"
                  "PARTLABEL=MAROCK-PERSIST\n")
        if partuuid is not None:
            export += "PARTUUID=%s\n" % partuuid
        return {("blkid", "-t"): (0, "/dev/sdb4\n", ""),
                ("blkid", "-o", "export"): (0, export, "")}

    def write_mountinfo(self, entries):
        # Real mountinfo format; bind source is the mapper device,
        # root is the bound in-filesystem path.
        with open(self.mountinfo, "w") as fh:
            for i, (root, mp, src) in enumerate(entries):
                fh.write("%d 1 254:0 %s %s rw,nosuid,nodev "
                         "shared:%d - ext4 %s rw\n"
                         % (40 + i, root, mp, 20 + i, src))

    def mounted_entries(self):
        return [("/", "/live/persistence/marock",
                 "/dev/mapper/marock-persistence"),
                ("/Persistent", "/home/amnesia/Persistent",
                 "/dev/mapper/marock-persistence")]

    def test_setup_copies_marock_before_stock(self):
        self.assertEqual(duress.MAROCK_PERSISTENCE_DIR,
                         "/live/persistence/marock/marock")
        result = self.setup()
        self.assertTrue(result["ok"], result)
        marock_copy = os.path.join(self.marock_dir,
                                   "marock-duress.json")
        stock_copy = os.path.join(self.stock_dir,
                                  "marock-duress.json")
        for path in (marock_copy, stock_copy):
            self.assertTrue(os.path.isfile(path), path)
            self.assertEqual(
                stat.S_IMODE(os.stat(path).st_mode), 0o600)
        copies = [a for a in result["actions"]
                  if a.startswith("copied to persistence")]
        self.assertEqual(copies, [
            "copied to persistence %s" % marock_copy,
            "copied to persistence %s" % stock_copy])

    def test_load_prefers_marock_copy_over_stock(self):
        self.setup()
        # Diverge the copies: stock says erase off, Marock on.
        stock_copy = os.path.join(self.stock_dir,
                                  "marock-duress.json")
        with open(stock_copy) as fh:
            cfg = json.load(fh)
        cfg["erase_persistence"] = False
        with open(stock_copy, "w") as fh:
            json.dump(cfg, fh)
        os.chmod(stock_copy, 0o600)
        os.unlink(self.config)  # amnesic /etc gone next session
        st = duress.status(config_path=self.config,
                           persistence_dir=self.stock_dir,
                           marock_persistence_dir=self.marock_dir)
        self.assertTrue(st["configured"])
        self.assertTrue(st["erase_persistence"])  # Marock won

    def test_symlinked_marock_dir_never_written_or_loaded(self):
        victim = os.path.join(self.tmp.name, "victim")
        os.makedirs(victim)
        link = os.path.join(self.tmp.name, "marock-link")
        os.symlink(victim, link)
        result = duress.setup(
            "correct-pin", config_path=self.config,
            persistence_dir=self.stock_dir,
            marock_persistence_dir=link)
        self.assertTrue(result["ok"], result)
        self.assertFalse(os.path.exists(
            os.path.join(victim, "marock-duress.json")))
        # A planted config behind the link is not loaded either.
        planted = os.path.join(victim, "marock-duress.json")
        with open(os.path.join(self.stock_dir,
                               "marock-duress.json")) as fh:
            data = fh.read()
        with open(planted, "w") as fh:
            fh.write(data)
        os.chmod(planted, 0o600)
        os.unlink(self.config)
        os.unlink(os.path.join(self.stock_dir,
                               "marock-duress.json"))
        st = duress.status(config_path=self.config,
                           persistence_dir=self.stock_dir,
                           marock_persistence_dir=link)
        self.assertFalse(st["configured"])

    def test_erase_unmounts_bind_then_main_then_close(self):
        self.setup()
        self.write_mountinfo(self.mounted_entries())
        runner = FakeRunner(self.blkid_replies())
        result = self.trigger(runner)
        self.assertTrue(result["triggered"], result)
        cmds = runner.commands()
        order = [cmds.index(c) for c in (
            ["umount", "/home/amnesia/Persistent"],
            ["umount", "/live/persistence/marock"],
            ["cryptsetup", "close", "marock-persistence"],
            ["cryptsetup", "erase", "--batch-mode", "/dev/sdb4"])]
        self.assertEqual(order, sorted(order))

    def test_erase_aborts_when_bind_umount_fails(self):
        self.setup()
        self.write_mountinfo(self.mounted_entries())
        replies = self.blkid_replies()
        replies[("umount", "/home/amnesia/Persistent")] = \
            (32, "", "target is busy")
        runner = FakeRunner(replies)
        result = self.trigger(runner)
        self.assertTrue(result["triggered"])
        self.assertTrue(any("umount" in e and "not erasing" in e
                            for e in result["errors"]))
        self.assertFalse(any(c[:2] == ["cryptsetup", "erase"]
                             for c in runner.commands()))
        self.assertFalse(any(c[:2] == ["cryptsetup", "close"]
                             for c in runner.commands()))

    def test_erase_aborts_when_close_fails(self):
        self.setup()
        self.write_mountinfo(self.mounted_entries())
        replies = self.blkid_replies()
        replies[("cryptsetup", "close")] = (5, "", "device busy")
        runner = FakeRunner(replies)
        result = self.trigger(runner)
        self.assertTrue(any("close" in e and "not erasing" in e
                            for e in result["errors"]))
        self.assertFalse(any(c[:2] == ["cryptsetup", "erase"]
                             for c in runner.commands()))

    def test_erase_refused_without_partuuid(self):
        # PARTUUID absent: None == None must not verify identity.
        self.setup()
        self.write_mountinfo(self.mounted_entries())
        runner = FakeRunner(self.blkid_replies(partuuid=None))
        result = self.trigger(runner)
        self.assertTrue(result["errors"])
        self.assertFalse(any(c[0] in ("umount", "cryptsetup")
                             for c in runner.commands()))

    def test_erase_refused_when_partuuid_changes(self):
        self.setup()
        self.write_mountinfo(self.mounted_entries())
        state = {"exports": 0}

        def runner(cmd, input_bytes=None):
            runner.calls.append(list(cmd))
            if cmd[:2] == ["blkid", "-t"]:
                return 0, "/dev/sdb4\n", ""
            if cmd[:3] == ["blkid", "-o", "export"]:
                state["exports"] += 1
                uuid = self.PARTUUID if state["exports"] == 1 else \
                    "11111111-2222-3333-4444-555555555555"
                return 0, ("TYPE=crypto_LUKS\n"
                           "LABEL=marock-persistence\n"
                           "PARTLABEL=MAROCK-PERSIST\n"
                           "PARTUUID=%s\n" % uuid), ""
            return 0, "", ""
        runner.calls = []
        result = self.trigger(runner)
        self.assertTrue(any("identity changed" in e
                            for e in result["errors"]))
        self.assertFalse(any(c[:2] == ["cryptsetup", "erase"]
                             for c in runner.calls))

    def test_erase_foreign_bind_not_unmounted(self):
        # Bind-shaped mount at ~/Persistent but another mapper /
        # wrong root: never unmounted by duress.
        self.setup()
        self.write_mountinfo([
            ("/Persistent", "/home/amnesia/Persistent",
             "/dev/mapper/someone-else"),
            ("/dotfiles", "/live/persistence/marock",
             "/dev/mapper/marock-persistence")])
        runner = FakeRunner(self.blkid_replies())
        result = self.trigger(runner)
        self.assertFalse(any(c[0] == "umount"
                             for c in runner.commands()))
        self.assertIn(["cryptsetup", "erase", "--batch-mode",
                       "/dev/sdb4"], runner.commands())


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
                0, "TYPE=%s\nLABEL=%s\nPARTLABEL=MAROCK-BOOT\n"
                   "PARTUUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n"
                   % (fstype, label), ""),
        })

    def test_change_password_uses_keyfiles_not_argv(self):
        # BOOT has PBKDF2 (GRUB) + Argon2id slots with the same
        # passphrase; both must change, KDF preserved per slot.
        dump = json.dumps({"keyslots": {
            "0": {"kdf": {"type": "pbkdf2", "hash": "sha512",
                          "iterations": 1000000}},
            "1": {"kdf": {"type": "argon2id", "time": 4,
                          "memory": 524288, "cpus": 4}}}})
        changed = {}

        def runner(cmd, input_bytes=None):
            joined = " ".join(cmd)
            if cmd[0] == "blkid" and "LABEL=marock-boot" in joined:
                return 0, "/dev/sdb3\n", ""
            if cmd[0] == "blkid" and "-t" in cmd:
                return 2, "", ""
            if cmd[0] == "blkid":
                return 0, ("TYPE=crypto_LUKS\nLABEL=marock-boot\n"
                           "PARTLABEL=MAROCK-BOOT\n"
                           "PARTUUID=aaaaaaaa-bbbb-cccc-dddd-"
                           "eeeeeeeeeeee\n"), ""
            if "luksDump" in cmd:
                return 0, dump, ""
            if "--test-passphrase" in cmd:
                key = open(cmd[cmd.index("--key-file") + 1]).read()
                if "--key-slot" in cmd:
                    slot = cmd[cmd.index("--key-slot") + 1]
                    want = "New-Passphrase-456!" if slot in changed \
                        else "old-passphrase-123"
                    return (0, "", "") if key == want else (2, "", "no")
                if key == "New-Passphrase-456!":
                    return (0, "", "") if changed else (2, "", "no")
                return (0, "", "") if len(changed) < 2 else (2, "", "no")
            if "luksChangeKey" in cmd:
                changed[cmd[cmd.index("--key-slot") + 1]] = cmd
                return 0, "", ""
            return 0, "", ""

        calls = []
        def recording(cmd, input_bytes=None):
            calls.append(cmd)
            return runner(cmd, input_bytes)
        result = encryption.change_boot_password(
            "old-passphrase-123", "New-Passphrase-456!",
            runner=recording)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["slots_changed"], ["0", "1"])
        for cmd in calls:
            self.assertNotIn("old-passphrase-123", " ".join(cmd))
            self.assertNotIn("New-Passphrase-456!", " ".join(cmd))
        self.assertIn("pbkdf2", changed["0"])
        self.assertIn("argon2id", changed["1"])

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
            sys_net=self.sys_net,
            killswitch_triggered=os.path.join(self.tmp.name, "nope"))
        self.assertTrue(result["ok"], result)
        cmds = [" ".join(c) for c in runner.commands()]
        self.assertIn("rfkill unblock wlan", cmds)
        self.assertIn("nmcli networking on", cmds)
        self.assertIn("ip link set dev enp3s0 up", cmds)
        self.assertFalse(privacy.network_kill_state(
            self.state, self.sys_net)["killed"])
        trig = os.path.join(self.tmp.name, "killswitch.triggered")
        open(trig, "w").close()
        blocked = privacy.network_kill_set(
            False, runner=FakeRunner(), state_path=self.state,
            sys_net=self.sys_net, killswitch_triggered=trig)
        self.assertFalse(blocked["ok"])
        with self.assertRaises(ValueError):
            privacy.network_kill_set("yes", runner=runner,
                                     state_path=self.state,
                                     sys_net=self.sys_net)


class DuressSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config = os.path.join(self.tmp.name, "duress.json")
        self.no_persist = os.path.join(self.tmp.name, "absent")

    def tearDown(self):
        self.tmp.cleanup()

    def test_replace_requires_current_pin(self):
        self.assertTrue(duress.setup(
            "7391-marock-x", config_path=self.config,
            persistence_dir=self.no_persist)["ok"])
        # Attacker with socket access cannot replace / enable erase.
        denied = duress.setup(
            "attacker-pin-1", erase_persistence=True,
            config_path=self.config, persistence_dir=self.no_persist)
        self.assertFalse(denied["ok"])
        self.assertFalse(duress.status(
            config_path=self.config,
            persistence_dir=self.no_persist)["erase_persistence"])
        ok = duress.setup(
            "new-pin-7391", config_path=self.config,
            persistence_dir=self.no_persist,
            current_pin="7391-marock-x")
        self.assertTrue(ok["ok"], ok)

    def test_weak_pin_refused(self):
        for pin in ("123456", "111111", "password"):
            self.assertFalse(duress.setup(
                pin, config_path=self.config,
                persistence_dir=self.no_persist)["ok"], pin)

    def test_trigger_bad_types_no_crash(self):
        duress.setup("7391-marock-x", config_path=self.config,
                     persistence_dir=self.no_persist)
        for pin in (None, 123456, ""):
            out = duress.trigger(pin, config_path=self.config,
                                 persistence_dir=self.no_persist)
            self.assertFalse(out["triggered"])


class AuditRegressionTests(unittest.TestCase):
    """Symlink / type-confusion / guessing-oracle regressions."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = os.path.join(self.tmp.name, "duress.json")
        self.no_persist = os.path.join(self.tmp.name, "absent")

    def test_duress_erase_flag_must_be_bool(self):
        # bool("false") is True: stringly flag must not enable erase.
        out = duress.setup("7391-marock-x", erase_persistence="false",
                           config_path=self.config,
                           persistence_dir=self.no_persist)
        self.assertFalse(out["ok"])
        self.assertFalse(os.path.exists(self.config))

    def test_duress_wrong_current_pin_counts_toward_lockout(self):
        duress.setup("7391-marock-x", config_path=self.config,
                     persistence_dir=self.no_persist)
        out = duress.setup("attacker-pin-1",
                           config_path=self.config,
                           persistence_dir=self.no_persist,
                           current_pin="wrong-guess-1")
        self.assertFalse(out["ok"])
        st = duress.status(config_path=self.config,
                           persistence_dir=self.no_persist)
        self.assertEqual(st["fail_count"], 1)

    def test_duress_config_symlink_not_followed(self):
        victim = os.path.join(self.tmp.name, "victim")
        with open(victim, "w") as fh:
            fh.write("precious\n")
        os.symlink(victim, self.config)
        out = duress.setup("7391-marock-x", config_path=self.config,
                           persistence_dir=self.no_persist)
        self.assertTrue(out["ok"], out)
        with open(victim) as fh:
            self.assertEqual(fh.read(), "precious\n")
        self.assertFalse(os.path.islink(self.config))

    def test_duress_malformed_config_no_crash_no_trigger(self):
        for bad in ({"salt": "zz", "hash": "0" * 64,
                     "iterations": "abc"},
                    {"salt": "a" * 32, "hash": "0" * 64,
                     "iterations": 999999999},
                    {"salt": "a" * 32, "hash": "0" * 64,
                     "iterations": 600000,
                     "erase_persistence": "yes"}):
            with open(self.config, "w") as fh:
                json.dump(bad, fh)
            os.chmod(self.config, 0o600)
            out = duress.trigger("7391-marock-x",
                                 runner=FakeRunner(),
                                 config_path=self.config,
                                 persistence_dir=self.no_persist)
            self.assertFalse(out["triggered"])

    def test_privacy_blacklist_symlink_not_followed(self):
        modprobe_dir = os.path.join(self.tmp.name, "modprobe.d")
        os.makedirs(modprobe_dir)
        victim = os.path.join(self.tmp.name, "victim")
        with open(victim, "w") as fh:
            fh.write("precious\n")
        os.symlink(victim, os.path.join(modprobe_dir,
                                        "marock-camera.conf"))
        proc_modules = os.path.join(self.tmp.name, "modules")
        open(proc_modules, "w").close()
        result = privacy.camera_set(
            False, runner=FakeRunner(), modprobe_dir=modprobe_dir,
            proc_modules=proc_modules, which=lambda _: None)
        self.assertTrue(result["ok"], result)
        with open(victim) as fh:
            self.assertEqual(fh.read(), "precious\n")

    def test_network_kill_state_symlink_not_followed(self):
        sys_net = os.path.join(self.tmp.name, "net")
        os.makedirs(os.path.join(sys_net, "eth0"))
        state = os.path.join(self.tmp.name, "run", "network-killed")
        os.makedirs(os.path.dirname(state))
        victim = os.path.join(self.tmp.name, "victim")
        with open(victim, "w") as fh:
            fh.write("precious\n")
        os.symlink(victim, state)
        result = privacy.network_kill_set(
            True, runner=FakeRunner(), state_path=state,
            sys_net=sys_net)
        self.assertTrue(result["ok"], result)
        with open(victim) as fh:
            self.assertEqual(fh.read(), "precious\n")
        self.assertTrue(privacy.network_kill_state(
            state, sys_net)["killed"])

    def test_encryption_partlabel_required(self):
        # LUKS label alone (no GPT PARTLABEL) is spoofable: refuse.
        runner = FakeRunner({
            ("blkid", "-t", "LABEL=marock-boot"): (0, "/dev/sdb3\n", ""),
            ("blkid", "-t", "LABEL=MAROCK-BOOT"): (2, "", ""),
            ("blkid", "-o", "export"): (
                0, "TYPE=crypto_LUKS\nLABEL=marock-boot\n", ""),
        })
        result = encryption.change_boot_password(
            "old-passphrase-123", "New-Passphrase-456!",
            runner=runner)
        self.assertFalse(result["ok"])
        self.assertFalse(any(c[0] == "cryptsetup"
                             for c in runner.commands()))
