#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Red-team regression tests for marock-agentd (agent 49/80).

Attacks covered: JSON fuzz (NaN/Infinity/duplicate keys/deep nesting/
type confusion), unknown-field/parameter smuggling, path traversal and
symlink/FIFO tricks in update_verify_artifact + module loading,
rate-limit races under parallel connections, emergency actions queued
behind a long mutation, secret echo in module output, subprocess
PATH/env injection surface, socket-directory chmod footgun.

Run: python3 -m unittest tests.apps.test_daemon_security -v
 or: python3 tests/apps/test_daemon_security.py
"""
import hashlib
import importlib.util
import json
import os
import random
import socket
import sys
import tempfile
import threading
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ROOTFS = os.path.join(REPO, "apps", "rootfs")
AGENTD = os.path.join(ROOTFS, "usr", "local", "sbin", "marock-agentd")

_TMP = tempfile.mkdtemp(prefix="marock-daemon-sec-")
os.environ["MAROCK_AGENTD_ALLOW_ENV"] = "1"
os.environ["MAROCK_LIB_DIR"] = os.path.join(_TMP, "lib")
os.environ["MAROCK_ETC_DIR"] = os.path.join(_TMP, "etc")
os.environ["MAROCK_NFT_DIR"] = os.path.join(ROOTFS, "etc", "nftables")

from importlib.machinery import SourceFileLoader
_spec = importlib.util.spec_from_loader(
    "marock_agentd_sec", SourceFileLoader("marock_agentd_sec", AGENTD))
agentd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agentd)


class DaemonTestCase(unittest.TestCase):
    def setUp(self):
        self._saved_limiters = (agentd.SECRET_LIMITER,
                                agentd.MUTATION_LIMITER,
                                agentd.DURESS_LIMITER)
        agentd.SECRET_LIMITER = agentd.RateLimiter(10, 300.0)
        agentd.MUTATION_LIMITER = agentd.RateLimiter(90, 60.0)
        agentd.DURESS_LIMITER = agentd.RateLimiter(5, 300.0)
        self._saved_actions = dict(agentd.ACTIONS)

    def tearDown(self):
        (agentd.SECRET_LIMITER, agentd.MUTATION_LIMITER,
         agentd.DURESS_LIMITER) = self._saved_limiters
        agentd.ACTIONS.clear()
        agentd.ACTIONS.update(self._saved_actions)

    def call(self, action, params=None):
        return agentd.handle_request(
            {"action": action, "params": params or {}})


class ProtocolFuzzTests(DaemonTestCase):
    def test_unknown_fields_and_params_rejected(self):
        resp = agentd.handle_request(
            {"action": "status", "params": {}, "admin": True})
        self.assertFalse(resp["ok"])
        # Smuggled extra params must never reach a module.
        for action, params in (
                ("status", {"path": "/etc/shadow"}),
                ("camera_set", {"enabled": True, "cmd": "id"}),
                ("persistence_erase", {"confirm": "BORRAR",
                                       "force": True}),
                ("update_verify_artifact",
                 {"path": "/home/amnesia/x.iso", "sha256": "a" * 64,
                  "prefix": "/etc/"}),
                ("duress_trigger", {"pin": "1234", "erase": True})):
            resp = self.call(action, params)
            self.assertFalse(resp["ok"], (action, resp))
            self.assertIn("unknown parameter", resp["error"])

    def test_param_allowlist_matches_action_table(self):
        self.assertLessEqual(set(agentd.PARAM_ALLOWLIST),
                             set(agentd.ACTIONS))

    def test_strict_json_loader(self):
        for bad in ('{"a": NaN}', '{"a": Infinity}',
                    '{"a": -Infinity}', '{"a": 1e999}',
                    '{"a": 1, "a": 2}',
                    '{"action": "status", "action": "duress_trigger"}',
                    '{"a": 1} trailing', '', '   ', '{'):
            with self.assertRaises(ValueError, msg=bad):
                agentd._loads_strict(bad)
        self.assertEqual(agentd._loads_strict('{"a": [1, 2.5, null]}'),
                         {"a": [1, 2.5, None]})

    def test_type_confusion_battery(self):
        cases = [
            ("appnet_set", {"app_id": "../etc/passwd", "mode": "tor"}),
            ("appnet_set", {"app_id": "a/b", "mode": "tor"}),
            ("appnet_set", {"app_id": "ok.app", "mode": "direct"}),
            ("camera_set", {"enabled": 1}),
            ("camera_set", {"enabled": "true"}),
            ("firewall_set", {"mode": "normal; nft flush ruleset"}),
            ("tor_set_rotation", {"minutes": True}),
            ("tor_set_rotation", {"minutes": 1.5}),
            ("tor_set_rotation", {"minutes": -1}),
            ("tor_set_rotation", {"minutes": 99999}),
            ("tor_relays", {"limit": 0}),
            ("tor_relays", {"limit": 10 ** 30}),
            ("tor_relays", {"country": "es"}),
            ("tor_relays", {"country": "ESP"}),
            ("tor_set_exit_relay", {"fingerprint": "Z" * 40}),
            ("tor_random_relay", {"role": "guard; rm -rf /"}),
            ("stingray_pin", {"ssid": "red\x1b[31m"}),
            ("stingray_pin", {"ssid": "x" * 65}),
            ("persistence_create",
             {"passphrase": "una-frase-larga-segura", "size_gib": True}),
            ("persistence_create",
             {"passphrase": "una-frase-larga-segura", "size_gib": 10 ** 9}),
            ("persistence_erase", {"confirm": "borrar"}),
            ("duress_trigger", {"pin": "12ab"}),
            ("duress_trigger", {"pin": 1234}),
            ("profile_apply", {"name": "../../etc"}),
            ("profile_apply", {"name": "a" * 41}),
            ("update_set_channel", {"channel": "nightly"}),
            ("update_verify_artifact",
             {"path": "/etc/shadow", "sha256": "a" * 64}),
            ("update_verify_artifact",
             {"path": "/home/amnesia/../../etc/shadow",
              "sha256": "a" * 64}),
            ("update_verify_artifact",
             {"path": "/home/amnesia-evil/x", "sha256": "a" * 64}),
            ("recovery_add",
             {"passphrase": "misma-frase-larga-1",
              "current": "misma-frase-larga-1"}),
        ]
        for action, params in cases:
            resp = self.call(action, params)
            self.assertFalse(resp["ok"], (action, params, resp))

    def test_profile_settings_nested_attacks(self):
        deep = cur = {}
        for _ in range(30):
            cur["x"] = {}
            cur = cur["x"]
        for settings in (deep, {"a": float("nan")},
                         {"a": float("inf")},
                         {"a": "lone\ud800surrogate"},
                         {"bad\x01key": 1},
                         {"a": ["x"] * 500}):
            resp = self.call("profile_save",
                             {"name": "Casa", "settings": settings})
            self.assertFalse(resp["ok"], resp)
            self.assertIn("settings", resp["error"])

    def test_random_fuzz_never_raises(self):
        rng = random.Random(49)
        atoms = [None, True, 0, -1, 1.5, "", "status", "x" * 5000,
                 [], {}, [[]], {"a": 1}, 10 ** 40, "é" * 100]
        actions = list(agentd.ACTIONS) + ["", "STATUS", None, 42, []]
        for _ in range(400):
            params = {}
            for _ in range(rng.randrange(4)):
                params[rng.choice(["enabled", "mode", "pin", "name",
                                   "path", "x"])] = rng.choice(atoms)
            resp = agentd.handle_request(
                {"action": rng.choice(actions), "params": params})
            self.assertIsInstance(resp, dict)
            self.assertIn("ok", resp)
            json.dumps(resp)  # always serializable


class RateLimitRaceTests(DaemonTestCase):
    def test_secret_limiter_atomic_under_parallel_connections(self):
        agentd.SECRET_LIMITER = agentd.RateLimiter(5, 300.0)
        calls = []
        lock = threading.Lock()

        def fake_unlock(params):
            with lock:
                calls.append(1)
            return {"unlocked": False}

        # Real act -> delegate path with a fake persistence module:
        # the budget is spent atomically at delegation time.
        import types as _types
        fake = _types.SimpleNamespace(
            unlock=lambda passphrase: fake_unlock({}))
        saved = agentd._module_cache.get("persistence", "absent")
        agentd._module_cache["persistence"] = fake
        self.addCleanup(
            lambda: agentd._module_cache.pop("persistence", None)
            if saved == "absent" else
            agentd._module_cache.__setitem__("persistence", saved))
        results = []

        def worker():
            results.append(self.call(
                "persistence_unlock",
                {"passphrase": "intento-de-adivinanza"}))

        threads = [threading.Thread(target=worker) for _ in range(24)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        # Exactly the budget executes; the rest are refused BEFORE
        # dispatch (old would_allow+record split let all 24 queue).
        self.assertEqual(len(calls), 5)
        self.assertEqual(sum(1 for r in results if r["ok"]), 5)
        self.assertEqual(
            sum(1 for r in results
                if "too many secret" in r.get("error", "")), 19)

    def test_duress_not_blocked_by_exhausted_secret_budget(self):
        agentd.SECRET_LIMITER = agentd.RateLimiter(1, 300.0)
        agentd.SECRET_LIMITER.allow()  # burn the shared budget
        agentd.ACTIONS["duress_trigger"] = lambda p: {"triggered": True}
        resp = self.call("duress_trigger", {"pin": "1234"})
        self.assertTrue(resp["ok"], resp)

    def test_mutation_flood_limited_readonly_unaffected(self):
        agentd.MUTATION_LIMITER = agentd.RateLimiter(3, 60.0)
        # Protecting direction (camera off): enabling it would need
        # interactive confirmation before the mutation limiter.
        agentd.ACTIONS["camera_set"] = lambda p: {"enabled": False}
        oks = [self.call("camera_set", {"enabled": False})["ok"]
               for _ in range(6)]
        self.assertEqual(oks, [True, True, True, False, False, False])
        self.assertTrue(self.call("status")["ok"])


class EmergencyPriorityTests(DaemonTestCase):
    def test_panic_bypasses_blocked_mutation(self):
        entered = threading.Event()
        release = threading.Event()

        def slow_mutation(params):
            entered.set()
            release.wait(10)
            return {"done": True}

        agentd.ACTIONS["firewall_set"] = slow_mutation
        agentd.ACTIONS["killswitch_panic"] = lambda p: {"panic": True}
        slow = threading.Thread(
            target=lambda: self.call("firewall_set", {"mode": "secure"}))
        slow.start()
        self.assertTrue(entered.wait(5))
        try:
            done = []
            panic = threading.Thread(target=lambda: done.append(
                self.call("killswitch_panic")))
            panic.start()
            panic.join(3)
            self.assertFalse(panic.is_alive(),
                             "panic queued behind long mutation")
            self.assertTrue(done[0]["ok"])
        finally:
            release.set()
            slow.join(5)

    def test_guard_check_is_not_readonly(self):
        # guard_check writes state and may auto-disconnect.
        self.assertNotIn("stingray_guard_check",
                         agentd.READONLY_ACTIONS)


class OutputSanitizationTests(DaemonTestCase):
    def test_module_cannot_echo_secret_or_controls(self):
        secret = "frase-secreta-que-no-debe-salir"
        agentd.ACTIONS["persistence_unlock"] = lambda p: {
            "echo": secret, "ctrl": "a\nb\x1b[31m", "nan": float("nan"),
            "big": 2 ** 70, "obj": object()}
        resp = self.call("persistence_unlock", {"passphrase": secret})
        blob = json.dumps(resp)
        self.assertNotIn(secret, blob)
        self.assertNotIn("\x1b", blob)
        self.assertIsNone(resp["data"]["nan"])

    def test_oversize_response_refused(self):
        agentd.ACTIONS["tor_relays"] = lambda p: {
            "items": [["x" * 600] * 100 for _ in range(100)]}
        resp = self.call("tor_relays", {"limit": 10})
        self.assertFalse(resp["ok"])
        self.assertIn("too large", resp["error"])


class ModuleLoadingTests(DaemonTestCase):
    def setUp(self):
        super().setUp()
        self.lib = tempfile.mkdtemp(prefix="marock-lib-")
        self._old_lib = agentd.LIB_DIR
        agentd.LIB_DIR = self.lib
        agentd._module_cache.clear()

    def tearDown(self):
        agentd.LIB_DIR = self._old_lib
        agentd._module_cache.clear()
        for name in ("privacy", "evilmod"):
            sys.modules.pop(name, None)
        super().tearDown()

    def test_symlinked_module_refused(self):
        target = os.path.join(self.lib, "target.py")
        with open(target, "w") as fh:
            fh.write("PWNED = True\n")
        os.symlink(target, os.path.join(self.lib, "evilmod.py"))
        self.assertIsNone(agentd.load_module("evilmod"))

    def test_pycache_poison_and_stdlib_shadow_ignored(self):
        with open(os.path.join(self.lib, "privacy.py"), "w") as fh:
            fh.write("import json\nVALUE = json.dumps({'ok': 1})\n")
        # Planted bytecode + a stdlib-shadow file: neither may run.
        cache = os.path.join(self.lib, "__pycache__")
        os.makedirs(cache)
        evil = compile("VALUE = 'pwned'\n", "privacy.py", "exec")
        import importlib.util as iu
        with open(os.path.join(
                cache, "privacy.cpython-%d%d.pyc"
                % sys.version_info[:2]), "wb") as fh:
            fh.write(iu.MAGIC_NUMBER + b"\x00" * 12)
            import marshal
            fh.write(marshal.dumps(evil))
        with open(os.path.join(self.lib, "json.py"), "w") as fh:
            fh.write("raise RuntimeError('shadowed')\n")
        # Shipped image modes are canonical 0755/0644 uid 0 (overlay
        # builder); mirror them so the root ownership/mode gate passes.
        os.chmod(self.lib, 0o755)
        os.chmod(os.path.join(self.lib, "privacy.py"), 0o644)
        mod = agentd.load_module("privacy")
        self.assertIsNotNone(mod)
        self.assertEqual(mod.VALUE, '{"ok": 1}')
        self.assertNotIn(self.lib, sys.path)

    def test_fifo_module_does_not_hang(self):
        os.mkfifo(os.path.join(self.lib, "evilmod.py"))
        done = []
        t = threading.Thread(
            target=lambda: done.append(agentd.load_module("evilmod")))
        t.start()
        t.join(3)
        self.assertFalse(t.is_alive(), "FIFO module hung the loader")
        self.assertEqual(done, [None])


class ArtifactVerifyTests(DaemonTestCase):
    def setUp(self):
        super().setUp()
        self.dir = tempfile.mkdtemp(prefix="marock-artifact-")
        self._old_prefixes = agentd.ARTIFACT_PREFIXES
        agentd.ARTIFACT_PREFIXES = (self.dir + "/",)

    def tearDown(self):
        agentd.ARTIFACT_PREFIXES = self._old_prefixes
        super().tearDown()

    def test_hash_ok_and_mismatch(self):
        path = os.path.join(self.dir, "marock.img")
        with open(path, "wb") as fh:
            fh.write(b"marock" * 1000)
        good = hashlib.sha256(b"marock" * 1000).hexdigest()
        resp = self.call("update_verify_artifact",
                         {"path": path, "sha256": good})
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(resp["data"]["size"], 6000)
        resp = self.call("update_verify_artifact",
                         {"path": path, "sha256": "0" * 64})
        self.assertFalse(resp["ok"])
        # The computed hash is never returned: that was a root
        # hash oracle for offline cracking.
        self.assertNotIn(good, resp["error"])

    def test_symlink_escape_and_fifo_refused(self):
        outside = os.path.join(_TMP, "outside-secret")
        with open(outside, "w") as fh:
            fh.write("secret")
        link = os.path.join(self.dir, "link.img")
        os.symlink(outside, link)
        resp = self.call("update_verify_artifact",
                         {"path": link, "sha256": "a" * 64})
        self.assertFalse(resp["ok"])
        # Intermediate symlink component must not be followed either.
        dir_link = os.path.join(self.dir, "dirlink")
        os.symlink(_TMP, dir_link)
        resp = self.call(
            "update_verify_artifact",
            {"path": os.path.join(dir_link, "outside-secret"),
             "sha256": "a" * 64})
        self.assertFalse(resp["ok"])
        fifo = os.path.join(self.dir, "fifo.img")
        os.mkfifo(fifo)
        done = []
        t = threading.Thread(target=lambda: done.append(self.call(
            "update_verify_artifact",
            {"path": fifo, "sha256": "a" * 64})))
        t.start()
        t.join(3)
        self.assertFalse(t.is_alive(), "FIFO artifact hung verify")
        self.assertFalse(done[0]["ok"])


class SocketAndSubprocessTests(DaemonTestCase):
    def test_make_server_refuses_system_dirs(self):
        for path in ("/tmp/agent.sock", "/etc/agent.sock",
                     "relative/agent.sock", "/run/agent.sock"):
            with self.assertRaises(OSError, msg=path):
                agentd.make_server(path)

    def test_subprocess_surface_absolute_no_shell(self):
        with open(AGENTD, encoding="utf-8") as fh:
            src = fh.read()
        # Only mention allowed is the docstring's "never shell=True".
        self.assertEqual(src.count("shell=True"), 1)
        self.assertIn("never shell=True", src)
        self.assertNotIn('["nft"', src)
        self.assertNotIn('["systemctl"', src)
        self.assertTrue(os.path.isabs(agentd.NFT_BIN))
        self.assertTrue(os.path.isabs(agentd.SYSTEMCTL_BIN))
        self.assertNotIn("LD_PRELOAD", agentd.SUBPROCESS_ENV)

    def test_socket_pipelined_fuzz(self):
        client, server = socket.socketpair()
        t = threading.Thread(
            target=agentd.serve_client,
            args=(server, frozenset({os.getuid()})), daemon=True)
        t.start()
        try:
            client.settimeout(5)
            client.sendall(
                b'{"action": "status", "action": "duress_trigger",'
                b' "params": {"pin": "1234"}}\n'
                b'{"action": "status", "params": {"x": NaN}}\n'
                b'{"action": "status", "params": {}}\n')
            data = b""
            while True:
                chunk = client.recv(65536)
                if not chunk:
                    break
                data += chunk
            lines = [json.loads(x) for x in data.splitlines()]
            # One request per connection: SO_PEERCRED must identify
            # the process making THIS request, so pipelined lines
            # after the first are never dispatched.
            self.assertEqual(len(lines), 1)
            self.assertFalse(lines[0]["ok"])   # duplicate key
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
