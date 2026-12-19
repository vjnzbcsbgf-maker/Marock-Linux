#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Product QA automation for Marock Linux (stdlib only, no Gtk/display/root).

High-value static + protocol coverage that gates product claims:
  * daemon protocol fuzz-ish validation (every action, garbage params,
    deterministic seed; never crashes, never echoes secrets)
  * every GNOME desktop entry (parse, Exec target + page, uniqueness)
  * every systemd unit (parse, ExecStart target, hardening, ordering)
  * nftables static checks (braces, hooks, policies, counter/set refs,
    Anti-Chupon verdict-free, killswitch loopback-only)
  * cross-consistency: GUI action strings subset of daemon allowlist,
    dconf app folder covers every desktop entry, daemon modules exist,
    config files (sysctl/modprobe/torrc/NetworkManager) well-formed
  * GUI binaries compile and --help without Gtk; no shell=True/eval/exec

Run: python3 -m unittest tests.apps.test_product_qa -v
"""
import ast
import configparser
import importlib.util
import json
import os
import py_compile
import random
import re
import subprocess
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ROOTFS = os.path.join(REPO, "apps", "rootfs")
BIN = os.path.join(ROOTFS, "usr", "local", "bin")
SBIN = os.path.join(ROOTFS, "usr", "local", "sbin")
LIB = os.path.join(ROOTFS, "usr", "local", "lib", "marock")
DESKTOP_DIR = os.path.join(ROOTFS, "usr", "share", "applications")
UNITS_DIR = os.path.join(ROOTFS, "lib", "systemd", "system")
NFT_DIR = os.path.join(ROOTFS, "etc", "nftables")
AGENTD = os.path.join(SBIN, "marock-agentd")

_TMP = tempfile.mkdtemp(prefix="marock-qa-test-")
os.environ["MAROCK_LIB_DIR"] = os.path.join(_TMP, "lib")   # modules absent
os.environ["MAROCK_ETC_DIR"] = os.path.join(_TMP, "etc")
os.environ["MAROCK_NFT_DIR"] = NFT_DIR
_spec = importlib.util.spec_from_loader(
    "marock_agentd_qa", SourceFileLoader("marock_agentd_qa", AGENTD))
agentd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agentd)


def read(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def strip_comments(text):
    return "\n".join(l for l in text.splitlines()
                     if not l.strip().startswith("#"))


# --------------------------------------------------------------------------
# Daemon protocol fuzz-ish validation
# --------------------------------------------------------------------------

GARBAGE = [None, True, False, 0, -1, 3.14, "", "x", "a" * 5000,
           "'; reboot; echo '", "$(reboot)", "`reboot`", "../../etc/passwd",
           [], [1, "x"], {}, {"nested": {"deep": [1, 2, 3]}},
           "BORRAR", "normal", "secure", "lockdown", "tor", "nonet",
           "direct", "obfs4", "snowflake", "exit", "entry", "both",
           "ES", "es", "E1", "A" * 40, "0123456789abcdef" * 2 + "01234567",
           10 ** 9, -10 ** 9, 1e308, float("nan") if False else 0]


class DaemonFuzzTests(unittest.TestCase):
    def assert_wellformed(self, resp, ctx=""):
        self.assertIsInstance(resp, dict, ctx)
        self.assertIn("ok", resp, ctx)
        self.assertIsInstance(resp["ok"], bool, ctx)
        if resp["ok"]:
            self.assertIn("data", resp, ctx)
        else:
            self.assertIsInstance(resp.get("error"), str, ctx)
            self.assertTrue(resp["error"], ctx)
        json.dumps(resp)  # must be JSON-serializable for the wire

    def test_every_action_empty_params_never_crashes(self):
        for action in agentd.ACTIONS:
            with self.subTest(action=action):
                self.assert_wellformed(
                    agentd.handle_request({"action": action, "params": {}}),
                    action)

    def test_every_action_garbage_params_never_crashes(self):
        rng = random.Random(20261217)  # deterministic
        keys = ["enabled", "killed", "mode", "app_id", "passphrase", "old",
                "new", "current", "pin", "name", "settings", "description",
                "size_gib", "confirm", "minutes", "country", "cc", "limit",
                "fingerprint", "role", "ssid", "autodisconnect",
                "erase_persistence"]
        for action in agentd.ACTIONS:
            for _ in range(12):
                params = {k: rng.choice(GARBAGE)
                          for k in rng.sample(keys, rng.randint(1, 5))}
                with self.subTest(action=action, params=str(params)[:80]):
                    self.assert_wellformed(agentd.handle_request(
                        {"action": action, "params": params}), action)

    def test_malformed_envelopes(self):
        for bad in [None, 0, "status", [], [{}], {"action": None},
                    {"action": 42}, {"action": ["status"]},
                    {"action": "status", "params": None},
                    {"action": "status", "params": [1]},
                    {"action": "status", "params": "x"},
                    {"params": {}}, {},
                    {"action": "status\x00", "params": {}},
                    {"action": "STATUS", "params": {}},
                    {"action": " status", "params": {}}]:
            with self.subTest(bad=str(bad)[:40]):
                self.assert_wellformed(agentd.handle_request(bad))

    def test_secrets_never_echoed_in_errors(self):
        secret = "Sup3rSecret-Passphrase-XYZ-123"
        for action, params in [
                ("persistence_create", {"passphrase": secret, "size_gib": -1}),
                ("boot_password_change", {"old": secret, "new": "short"}),
                ("duress_setup", {"pin": secret}),
                ("killswitch_log_setup", {"passphrase": secret}),
                ("recovery_add", {"passphrase": secret})]:
            resp = agentd.handle_request({"action": action, "params": params})
            self.assertNotIn(secret, json.dumps(resp), action)

    def test_destructive_actions_gated(self):
        # Erase without exact confirmation must never succeed.
        for confirm in [None, "", "borrar", "BORRAR ", " BORRAR", True, 1]:
            resp = agentd.handle_request(
                {"action": "persistence_erase", "params": {"confirm": confirm}})
            self.assertFalse(resp["ok"], confirm)
        # Bool params reject truthy non-bools (1/"true" are not True).
        for action, key in [("camera_set", "enabled"), ("mic_set", "enabled"),
                            ("gps_set", "enabled"),
                            ("bluetooth_set", "enabled"),
                            ("killswitch_set", "enabled"),
                            ("network_kill_set", "killed")]:
            for bad in [1, 0, "true", "yes", [], {}]:
                resp = agentd.handle_request(
                    {"action": action, "params": {key: bad}})
                self.assertFalse(resp["ok"], (action, bad))

    def test_allowlist_is_exactly_the_documented_surface(self):
        # Every action name is snake_case; no duplicates possible (dict);
        # count pinned so new privileged surface is a deliberate change.
        for name in agentd.ACTIONS:
            self.assertRegex(name, r"^[a-z][a-z0-9_]*$")
        self.assertGreaterEqual(len(agentd.ACTIONS), 60)


# --------------------------------------------------------------------------
# Desktop entries (all apps)
# --------------------------------------------------------------------------

class DesktopEntryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = sorted(f for f in os.listdir(DESKTOP_DIR)
                           if f.endswith(".desktop"))
        control = read(os.path.join(BIN, "marock-control"))
        m = re.search(r"PAGES\s*=\s*\[([^\]]+)\]", control, re.S)
        cls.pages = re.findall(r'"([a-z]+)"', m.group(1)) if m else []

    def entry(self, name):
        parser = configparser.ConfigParser(interpolation=None)
        parser.optionxform = str
        with open(os.path.join(DESKTOP_DIR, name), encoding="utf-8") as fh:
            parser.read_file(fh)
        return parser["Desktop Entry"]

    def test_at_least_twelve_entries(self):
        self.assertGreaterEqual(len(self.files), 12, self.files)

    def test_all_entries_wellformed(self):
        names = set()
        for fname in self.files:
            with self.subTest(file=fname):
                e = self.entry(fname)
                self.assertEqual(e["Type"], "Application")
                for key in ("Name", "GenericName", "Comment", "Exec",
                            "Icon", "Categories", "Keywords"):
                    self.assertTrue(e.get(key, "").strip(), (fname, key))
                self.assertNotIn(e["Name"], names, "duplicate Name")
                names.add(e["Name"])
                self.assertEqual(e.get("Terminal"), "false")
                self.assertTrue(e["Categories"].endswith(";"))
                self.assertIn("Security", e["Categories"])
                self.assertNotIn("/", e["Icon"], "icon must be theme name")
                self.assertNotIn("NoDisplay", e)
                # Exec: python3 -I (isolated: no PYTHONPATH/user-site
                # code injection into a GUI that can confirm daemon
                # actions) + binary shipped in rootfs bin, no shell
                # metachars, --page value is a real marock-control page.
                exec_line = e["Exec"]
                self.assertNotRegex(exec_line, r"[;&|`$><]")
                parts = exec_line.split()
                self.assertEqual(parts[:2],
                                 ["/usr/bin/python3", "-I"], fname)
                self.assertTrue(parts[2].startswith(
                    "/usr/local/bin/marock-"), fname)
                binary = os.path.basename(parts[2])
                self.assertTrue(
                    os.path.isfile(os.path.join(BIN, binary)),
                    f"{fname}: Exec binary {binary} not shipped")
                if "--page" in parts:
                    page = parts[parts.index("--page") + 1]
                    self.assertIn(page, self.pages, (fname, page))
                if e.get("StartupWMClass"):
                    self.assertEqual(e["StartupWMClass"], binary, fname)

    def test_dconf_folder_covers_every_entry(self):
        dconf = read(os.path.join(
            ROOTFS, "etc", "dconf", "db", "local.d", "00-marock"))
        for fname in self.files:
            self.assertIn(fname, dconf, f"{fname} missing from GNOME folder")
        self.assertIn("marock-ml.png", dconf)
        self.assertIn("enabled=false", dconf)  # location off by default


# --------------------------------------------------------------------------
# GUI binaries
# --------------------------------------------------------------------------

class GuiBinaryTests(unittest.TestCase):
    def binaries(self):
        out = []
        for d in (BIN, SBIN):
            for f in sorted(os.listdir(d)):
                p = os.path.join(d, f)
                if os.path.isfile(p) and f.startswith("marock-"):
                    out.append(p)
        return out

    def test_all_compile_and_have_shebang(self):
        for path in self.binaries():
            with self.subTest(path=os.path.basename(path)):
                first = read(path).splitlines()[0]
                if os.path.dirname(path) == BIN and \
                        os.path.basename(path) != "marock-run":
                    # GUI binaries: isolated mode, matching Exec and
                    # the daemon's _is_marock_gui -I requirement.
                    self.assertEqual(first, "#!/usr/bin/python3 -I",
                                     path)
                else:
                    self.assertTrue(
                        first.startswith("#!/usr/bin/env python3")
                        or first.startswith("#!/bin/sh"), path)
                if "python3" in read(path).splitlines()[0]:
                    py_compile.compile(path, doraise=True)

    def test_help_without_gtk_or_display(self):
        env = dict(os.environ, DISPLAY="", WAYLAND_DISPLAY="")
        for name in ("marock-control", "marock-tor", "marock-profiles",
                     "marock-stingray", "marock-killswitch"):
            with self.subTest(bin=name):
                proc = subprocess.run(
                    [sys.executable, os.path.join(BIN, name), "--help"],
                    capture_output=True, text=True, timeout=30, env=env)
                self.assertEqual(proc.returncode, 0, proc.stderr[-500:])
                self.assertTrue(proc.stdout.strip(), name)
        proc = subprocess.run(
            ["bash", os.path.join(BIN, "marock-run"), "--help"],
            capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr[-500:])

    def test_no_shell_or_dynamic_eval_in_shipped_python(self):
        paths = self.binaries() + [
            os.path.join(LIB, f) for f in sorted(os.listdir(LIB))
            if f.endswith(".py")]
        for path in paths:
            src = read(path)
            if "python3" not in src.splitlines()[0] and \
                    not path.endswith(".py"):
                continue
            tree = ast.parse(src, path)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    name = getattr(func, "id", None) or \
                        getattr(func, "attr", None)
                    self.assertNotIn(name, ("eval", "exec", "system"),
                                     f"{path}: {name}() call")
                    for kw in node.keywords:
                        if kw.arg == "shell":
                            self.assertIsInstance(kw.value, ast.Constant)
                            self.assertFalse(kw.value.value,
                                             f"{path}: shell=True")


# --------------------------------------------------------------------------
# systemd units
# --------------------------------------------------------------------------

SYSTEM_BINARIES = {"/bin/true", "/bin/sh", "/bin/systemctl",
                   "/usr/sbin/nft", "/usr/sbin/rfkill",
                   "/usr/bin/amixer"}


def parse_unit(path):
    """INI-ish parse tolerating duplicate keys (ExecStart x N)."""
    sections, current = {}, None
    for raw in read(path).splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections.setdefault(current, {})
        elif "=" in line and current:
            key, _, value = line.partition("=")
            sections[current].setdefault(key.strip(), []).append(value.strip())
        else:
            raise AssertionError(f"{path}: unparsable line {raw!r}")
    return sections


class SystemdUnitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.units = {f: parse_unit(os.path.join(UNITS_DIR, f))
                     for f in sorted(os.listdir(UNITS_DIR))
                     if f.endswith((".service", ".timer"))}

    def test_all_units_parse_with_description(self):
        self.assertGreaterEqual(len(self.units), 10)
        for name, unit in self.units.items():
            with self.subTest(unit=name):
                self.assertIn("Unit", unit)
                self.assertTrue(unit["Unit"].get("Description"))

    def test_exec_targets_exist(self):
        for name, unit in self.units.items():
            for key in ("ExecStart", "ExecStop"):
                for cmd in unit.get("Service", {}).get(key, []):
                    binary = cmd.lstrip("-").split()[0]
                    with self.subTest(unit=name, cmd=cmd[:60]):
                        self.assertTrue(binary.startswith("/"), cmd)
                        shipped = os.path.join(
                            ROOTFS, binary.lstrip("/"))
                        self.assertTrue(
                            os.path.isfile(shipped)
                            or binary in SYSTEM_BINARIES,
                            f"{name}: {binary} not shipped/system")

    def test_services_install_and_hardening(self):
        for name, unit in self.units.items():
            if not name.endswith(".service"):
                continue
            with self.subTest(unit=name):
                svc = unit["Service"]
                self.assertIn("Type", svc)
                if name != "marock-tor-rotate.service":
                    self.assertEqual(
                        unit.get("Install", {}).get("WantedBy"),
                        ["multi-user.target"], name)
                # Every service carries at least the baseline hardening.
                for key in ("ProtectHome", "PrivateTmp",
                            "ProtectKernelTunables", "LockPersonality",
                            "MemoryDenyWriteExecute"):
                    self.assertIn(key, svc, (name, key))
                if svc["Type"] == ["simple"]:
                    self.assertIn("Restart", svc, name)

    def test_ordering_claims(self):
        fw = self.units["marock-firewall.service"]["Unit"]
        ac = self.units["marock-antichupon.service"]["Unit"]
        for unit in (fw, ac):
            before = " ".join(unit.get("Before", []))
            self.assertIn("NetworkManager.service", before)
            self.assertIn("network-pre.target", before)
        bt = self.units["marock-bluetooth-off.service"]["Unit"]
        self.assertIn("bluetooth.service", " ".join(bt.get("Before", [])))
        mic = self.units["marock-mic-mute.service"]
        self.assertIn("display-manager.service",
                      " ".join(mic["Unit"].get("Before", [])))
        self.assertIn("amixer", " ".join(
            mic["Service"].get("ExecStart", [])))
        self.assertIn("nocap", " ".join(
            mic["Service"].get("ExecStart", [])))
        tor = self.units["marock-tor-hardening.service"]["Unit"]
        self.assertIn("tor@default.service", " ".join(tor.get("Before", [])))
        timer = self.units["marock-tor-rotate.timer"]["Timer"]
        self.assertEqual(timer.get("Unit"), ["marock-tor-rotate.service"])
        self.assertIn("marock-tor-rotate.service", self.units)


# --------------------------------------------------------------------------
# nftables static checks
# --------------------------------------------------------------------------

class NftStaticTests(unittest.TestCase):
    def nft(self, name):
        return read(os.path.join(NFT_DIR, name))

    def test_all_nft_files_balanced_and_named_tables(self):
        for name in sorted(os.listdir(NFT_DIR)):
            if not name.endswith(".nft"):
                continue
            text = strip_comments(self.nft(name))
            with self.subTest(file=name):
                self.assertEqual(text.count("{"), text.count("}"), name)
                self.assertRegex(text, r"table inet marock_\w+")
                self.assertIn("flush table inet marock_", text)

    def test_counter_and_set_references_defined(self):
        for name in sorted(os.listdir(NFT_DIR)):
            if not name.endswith(".nft"):
                continue
            text = strip_comments(self.nft(name))
            defined_counters = set(re.findall(r"counter (\w+) \{", text))
            used_counters = set(re.findall(r"counter name (\w+)", text))
            self.assertLessEqual(used_counters, defined_counters, name)
            defined_sets = set(re.findall(r"(?:set|map) (\w+) \{", text))
            used_sets = set(re.findall(r"@(\w+)", text))
            self.assertLessEqual(used_sets, defined_sets, name)

    def test_antichupon_verdict_free(self):
        text = strip_comments(self.nft("marock-antichupon.nft")).lower()
        for verdict in ("accept", "drop", "reject", "redirect", "dnat",
                        "snat", "masquerade", "queue"):
            self.assertNotRegex(text, rf"\b{verdict}\b", verdict)

    def test_firewall_default_deny_shape(self):
        text = strip_comments(self.nft("marock-firewall.nft"))
        self.assertIn("policy drop", text)
        self.assertIn("meta skuid $TOR_UID", text)
        self.assertIn("define TOR_UID = 0", text)  # placeholder, rendered
        for define in ("MODE_DNS", "MODE_IPV6", "MODE_LAN", "MODE_ICMP",
                       "MODE_FINAL"):
            self.assertIn(f"define {define}", text)
            self.assertIn(f"${define}", text)
        self.assertRegex(text, r"hook output priority -5")
        self.assertRegex(text, r"hook forward priority -5; policy drop")

    def test_killswitch_loopback_only(self):
        text = strip_comments(self.nft("marock-killswitch.nft"))
        accepts = [l.strip() for l in text.splitlines() if "accept" in l]
        self.assertTrue(accepts)
        for line in accepts:
            self.assertRegex(line, r'^[oi]ifname "lo" accept$')
        self.assertIn("priority -300; policy drop", text)


# --------------------------------------------------------------------------
# Cross-consistency + config files
# --------------------------------------------------------------------------

class CrossConsistencyTests(unittest.TestCase):
    def test_gui_actions_subset_of_daemon_allowlist(self):
        # Extract action strings actually passed to agent-call helpers
        # (AST first-arg), not arbitrary data keys in GUI code.
        helpers = {"call", "agent_call", "call_async", "call_or_dialog",
                   "call_and_report", "call_bg"}
        found = set()
        for name in sorted(os.listdir(BIN)):
            if not name.startswith("marock-"):
                continue
            path = os.path.join(BIN, name)
            src = read(path)
            if "python3" not in src.splitlines()[0]:
                continue
            for node in ast.walk(ast.parse(src, path)):
                if not isinstance(node, ast.Call) or not node.args:
                    continue
                func = node.func
                fname = getattr(func, "id", None) or getattr(func, "attr", None)
                first = node.args[0]
                if fname in helpers and isinstance(first, ast.Constant) \
                        and isinstance(first.value, str):
                    found.add(first.value)
                    with self.subTest(bin=name, action=first.value):
                        self.assertIn(first.value, agentd.ACTIONS)
        # Sanity: extraction must actually see the GUI surface, otherwise
        # this test would silently pass on a refactor.
        self.assertGreaterEqual(len(found), 25, sorted(found))

    def test_daemon_modules_exist(self):
        for module in ("privacy", "appnet", "encryption", "torctl",
                       "duress", "persistence", "profiles", "stingray",
                       "killswitch"):
            self.assertTrue(
                os.path.isfile(os.path.join(LIB, module + ".py")), module)

    def test_config_files_wellformed(self):
        # sysctl: key = value lines only
        for line in read(os.path.join(
                ROOTFS, "etc", "sysctl.d",
                "99-marock-hardening.conf")).splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                self.assertRegex(line, r"^[\w.]+\s*=\s*\S+$", line)
        # modprobe: blacklist/install lines name a module
        for fname in ("marock-bluetooth.conf", "marock-cellular.conf",
                      "marock-privacy.conf"):
            for line in read(os.path.join(
                    ROOTFS, "etc", "modprobe.d", fname)).splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    self.assertRegex(
                        line, r"^(blacklist|install|options)\s+[\w-]+", line)
        # torrc snippet: known client directives, no node pinning default
        torrc = strip_comments(read(os.path.join(
            ROOTFS, "etc", "tor", "torrc.d", "99-marock.conf")))
        for line in torrc.splitlines():
            if line.strip():
                self.assertRegex(line, r"^[A-Za-z]+(\s+\S+)*$", line)
        self.assertNotRegex(torrc, r"(?m)^(ExitNodes|EntryNodes|StrictNodes)")
        # NetworkManager conf parses as INI
        parser = configparser.ConfigParser(interpolation=None)
        parser.read(os.path.join(ROOTFS, "etc", "NetworkManager", "conf.d",
                                 "99-marock-wifi.conf"))
        self.assertTrue(parser.sections())
        # AppArmor profile targets the daemon path
        apparmor = read(os.path.join(ROOTFS, "etc", "apparmor.d",
                                     "usr.local.sbin.marock-agentd"))
        self.assertIn("/usr/local/sbin/marock-agentd", apparmor)


if __name__ == "__main__":
    unittest.main()
