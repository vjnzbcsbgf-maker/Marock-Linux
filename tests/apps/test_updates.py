#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests del sistema de actualizaciones firmadas (stdlib + openssl)."""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(
    ROOT, "apps", "rootfs", "usr", "local", "lib"))
from marock import updates  # noqa: E402


def make_manifest(**over):
    m = {
        "schema_version": 1,
        "product": "marock-linux",
        "channel": "experimental",
        # Next release after installed 0.3.0-experimental (sv 3).
        "version": "0.3.1-experimental",
        "security_version": 4,
        "tails_base": "7.19.1",
        "released_utc": "2026-12-17T00:00:00Z",
        "expires_utc": "2027-06-17T00:00:00Z",
        "key_id": "marock-release-2026",
        "artifacts": [{
            "name": "marock-linux-0.3.1-experimental-installer-amd64.img",
            "kind": "installer-img",
            "url": "https://example.invalid/marock.img",
            "sha256": "a" * 64,
            "size": 2961178624,
        }],
    }
    m.update(over)
    return m


class KeyFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.priv = os.path.join(cls.td.name, "release-key.pem")
        cls.pub = os.path.join(cls.td.name, "release-key.pub")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519",
                        "-out", cls.priv], check=True,
                       capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", cls.priv, "-pubout",
                        "-out", cls.pub], check=True,
                       capture_output=True)
        cls.key_id_file = os.path.join(cls.td.name, "release-key.id")
        with open(cls.key_id_file, "w", encoding="utf-8") as fh:
            fh.write("marock-release-2026\n")

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def sign(self, manifest):
        with tempfile.TemporaryDirectory() as td:
            msg = os.path.join(td, "m.json")
            sig = os.path.join(td, "sig.bin")
            with open(msg, "wb") as fh:
                fh.write(updates.canonical(manifest))
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey",
                            self.priv, "-rawin", "-in", msg,
                            "-out", sig], check=True,
                           capture_output=True)
            with open(sig, "rb") as fh:
                return base64.b64encode(fh.read()).decode()

    def envelope(self, manifest):
        return json.dumps({
            "manifest": manifest,
            "signature_b64": self.sign(manifest)}).encode()

    def check(self, manifest, state_dir, **kw):
        return updates.check(
            fetch=lambda url: self.envelope(manifest),
            pubkey_path=self.pub, key_id_path=self.key_id_file,
            state_dir=state_dir,
            persistence_dir=os.path.join(state_dir, "nope"),
            now=datetime(2026, 12, 17, tzinfo=timezone.utc), **kw)


class TestVerify(KeyFixture):
    def test_valid_signature(self):
        m = make_manifest()
        self.assertTrue(updates.verify_signature(
            m, self.sign(m), self.pub))

    def test_tampered_manifest_rejected(self):
        m = make_manifest()
        sig = self.sign(m)
        m["version"] = "9.9.9"
        self.assertFalse(updates.verify_signature(m, sig, self.pub))

    def test_no_pinned_key_fails_closed(self):
        with self.assertRaises(ValueError):
            updates.verify_signature(
                make_manifest(), "AAAA", "/nonexistent/key.pub")

    def test_fingerprint(self):
        self.assertEqual(len(updates.key_fingerprint(self.pub)), 64)


class TestCheck(KeyFixture):
    def test_update_available_and_state_recorded(self):
        with tempfile.TemporaryDirectory() as sd:
            r = self.check(make_manifest(), sd)
            self.assertTrue(r["ok"], r)
            self.assertTrue(r["update_available"])
            self.assertTrue(r["signature_verified"])
            state = updates.load_state(sd, os.path.join(sd, "nope"))
            self.assertEqual(state["highest_security_version"], 4)

    def test_anti_rollback_below_floor(self):
        with tempfile.TemporaryDirectory() as sd:
            self.assertTrue(self.check(make_manifest(), sd)["ok"])
            old = make_manifest(version="0.2.1-experimental",
                                security_version=2)
            r = self.check(old, sd)
            self.assertFalse(r["ok"])
            self.assertIn("ANTI-ROLLBACK", r["error"])

    def test_bad_signature_rejected(self):
        with tempfile.TemporaryDirectory() as sd:
            m = make_manifest()
            env = json.loads(self.envelope(m))
            env["manifest"]["version"] = "9.9.9"
            r = updates.check(
                fetch=lambda url: json.dumps(env).encode(),
                pubkey_path=self.pub, key_id_path=self.key_id_file,
                state_dir=sd,
                persistence_dir=os.path.join(sd, "nope"),
                now=datetime(2026, 12, 17, tzinfo=timezone.utc))
            self.assertFalse(r["ok"])
            self.assertIn("SIGNATURE", r["error"])

    def test_cross_channel_replay_rejected(self):
        with tempfile.TemporaryDirectory() as sd:
            r = self.check(make_manifest(channel="stable"), sd,
                           channel="experimental")
            self.assertFalse(r["ok"])
            self.assertIn("cross-channel", r["error"])

    def test_expired_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as sd:
            r = self.check(
                make_manifest(released_utc="2026-06-16T00:00:00Z",
                              expires_utc="2026-12-16T00:00:00Z"), sd)
            self.assertFalse(r["ok"])
            self.assertIn("expired", r["error"])

    def test_schema_strict(self):
        for bad in ({"channel": "nightly"}, {"security_version": 0},
                    {"artifacts": []},
                    {"artifacts": [{"name": "x", "kind": "iso",
                                    "url": "http://x",
                                    "sha256": "a" * 64, "size": 1}]}):
            with self.assertRaises(ValueError):
                updates.validate_manifest(make_manifest(**bad),
                                          "experimental")


class TestMisc(unittest.TestCase):
    def test_version_ordering(self):
        self.assertLess(updates.parse_version("0.3.0-experimental"),
                        updates.parse_version("0.3.0"))
        self.assertLess(updates.parse_version("0.2.9"),
                        updates.parse_version("0.3.0-experimental"))

    def test_verify_artifact(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(b"marock")
            path = fh.name
        try:
            digest = hashlib.sha256(b"marock").hexdigest()
            self.assertTrue(updates.verify_artifact(path, digest)["ok"])
            self.assertFalse(
                updates.verify_artifact(path, "b" * 64)["ok"])
        finally:
            os.unlink(path)

    def test_status_no_key(self):
        with tempfile.TemporaryDirectory() as sd:
            r = updates.status(pubkey_path="/nonexistent/k.pub",
                               key_id_path="/nonexistent/k.id",
                               state_dir=sd,
                               persistence_dir=os.path.join(sd, "nope"))
            self.assertFalse(r["release_key_pinned"])
            self.assertFalse(r["auto_update"])


def _load_source(name, path):
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestDaemonWiring(unittest.TestCase):
    """update_* actions en marock-agentd (76/80)."""

    @classmethod
    def setUpClass(cls):
        cls.agentd = _load_source(
            "marock_agentd_updates_test",
            os.path.join(ROOT, "apps", "rootfs", "usr", "local",
                         "sbin", "marock-agentd"))
        # Copiar updates.py a un dir temporal seguro: como root el
        # daemon rechaza (bien) importar de dirs escribibles por grupo
        # como el checkout; en producción /usr/local/lib/marock es 755.
        import shutil
        cls._lib_td = tempfile.TemporaryDirectory()
        shutil.copy(os.path.join(
            ROOT, "apps", "rootfs", "usr", "local", "lib", "marock",
            "updates.py"), os.path.join(cls._lib_td.name, "updates.py"))
        os.chmod(cls._lib_td.name, 0o755)
        os.chmod(os.path.join(cls._lib_td.name, "updates.py"), 0o644)
        cls.agentd.LIB_DIR = cls._lib_td.name
        cls.agentd._module_cache.clear()
        sys.modules.pop("updates", None)

    def call(self, action, params=None):
        return self.agentd.handle_request(
            {"action": action, "params": params or {}})

    def test_actions_registered_and_locking(self):
        for action in ("update_status", "update_check",
                       "update_set_channel", "update_verify_artifact"):
            self.assertIn(action, self.agentd.ACTIONS)
        # check tarda (Tor): no debe retener MUTATION_LOCK y bloquear
        # killswitch/duress; va en READONLY con su propio UPDATE_LOCK.
        for action in ("update_status", "update_check",
                       "update_verify_artifact"):
            self.assertIn(action, self.agentd.READONLY_ACTIONS)
        self.assertNotIn("update_set_channel",
                         self.agentd.READONLY_ACTIONS)

    def test_status_shape(self):
        resp = self.call("update_status")
        self.assertTrue(resp["ok"], resp)
        data = resp["data"]
        self.assertIn(data["channel"], ("stable", "experimental"))
        self.assertFalse(data["auto_update"])
        self.assertIn("release_key_pinned", data)

    def test_channel_validation(self):
        for action in ("update_check", "update_set_channel"):
            resp = self.call(action, {"channel": "nightly"})
            self.assertFalse(resp["ok"], resp)
            self.assertIn("channel", resp["error"])
        resp = self.call("update_set_channel", {})
        self.assertFalse(resp["ok"])
        self.assertIn("missing parameter: channel", resp["error"])

    def test_verify_artifact_path_restricted(self):
        # El daemon hashea como root: /etc/shadow jamás.
        resp = self.call("update_verify_artifact",
                         {"path": "/etc/shadow", "sha256": "a" * 64})
        self.assertFalse(resp["ok"])
        self.assertIn("/home/amnesia", resp["error"])
        resp = self.call("update_verify_artifact",
                         {"path": "/home/amnesia/x.img",
                          "sha256": "XYZ"})
        self.assertFalse(resp["ok"])
        self.assertIn("sha256", resp["error"])

    def test_verify_artifact_ok_and_mismatch_verbatim(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "marock.img")
            with open(path, "wb") as fh:
                fh.write(b"marock")
            digest = hashlib.sha256(b"marock").hexdigest()
            old = self.agentd.ARTIFACT_PREFIXES
            self.agentd.ARTIFACT_PREFIXES = (td + os.sep,)
            try:
                resp = self.call("update_verify_artifact",
                                 {"path": path, "sha256": digest})
                self.assertTrue(resp["ok"], resp)
                self.assertTrue(resp["data"]["verified"])
                resp = self.call("update_verify_artifact",
                                 {"path": path, "sha256": "b" * 64})
                self.assertFalse(resp["ok"])
                self.assertIn("SHA-256 verification failed",
                              resp["error"])
                # No hash oracle: the computed digest must not leak
                # to a caller guessing expected hashes.
                self.assertNotIn(digest, resp["error"])
            finally:
                self.agentd.ARTIFACT_PREFIXES = old


class TestGuiWiring(unittest.TestCase):
    """Página Actualizaciones de marock-control (76/80)."""

    @classmethod
    def setUpClass(cls):
        cls.control = _load_source(
            "marock_control_updates_test",
            os.path.join(ROOT, "apps", "rootfs", "usr", "local",
                         "bin", "marock-control"))
        with open(os.path.join(ROOT, "apps", "rootfs", "usr", "local",
                               "bin", "marock-control"),
                  encoding="utf-8") as fh:
            cls.src = fh.read()

    def test_page_registered_and_actions_used(self):
        self.assertIn("updates", self.control.PAGES)
        for action in ("update_status", "update_check",
                       "update_set_channel", "update_verify_artifact"):
            self.assertIn('"%s"' % action, self.src)
        # Sin auto-check de red al abrir: solo estado local en el
        # builder; update_check va en el handler del botón.
        page = self.src.split("def page_updates", 1)[1] \
            .split("def refresh_updates", 1)[0]
        self.assertIn("refresh_updates()", page)
        self.assertNotIn('"update_check"', page)

    def test_status_lines_no_key_fails_closed_wording(self):
        lines = self.control.update_status_lines({
            "current_version": "0.3.0-experimental",
            "current_security_version": 3, "channel": "experimental",
            "last_check_utc": None, "release_key_pinned": False})
        text = "\n".join(lines)
        self.assertIn("Sin llave pública", text)
        self.assertIn("fallan cerradas", text)
        self.assertIn("nunca", text)

    def test_check_lines_available_and_current(self):
        art = {"name": "m.img", "kind": "installer-img",
               "url": "https://example.invalid/m.img",
               "sha256": "a" * 64, "size": 1024}
        headline, lines = self.control.update_check_lines({
            "update_available": True, "latest_version": "0.4.0",
            "channel": "experimental", "security_version": 4,
            "artifacts": [art]})
        self.assertIn("Actualización disponible: 0.4.0", headline)
        self.assertIn("firma verificada", headline)
        self.assertIn("a" * 64, "\n".join(lines))
        headline, _lines = self.control.update_check_lines({
            "update_available": False, "latest_version": "0.3.0",
            "artifacts": []})
        self.assertIn("Sin actualización nueva", headline)

    def test_sha256_error(self):
        self.assertIsNone(self.control.sha256_error("a" * 64))
        self.assertIsNotNone(self.control.sha256_error("A" * 64))
        self.assertIsNotNone(self.control.sha256_error("abc"))
        self.assertIsNotNone(self.control.sha256_error(""))


if __name__ == "__main__":
    unittest.main()
