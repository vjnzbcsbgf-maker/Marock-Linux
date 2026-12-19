#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests del cableado daemon/GUI del backup: backup.handle().

La capa handle() es el único punto de entrada para marock-agentd:
valida parámetros, confina rutas a <allowed_root>/<volumen>, exige
confirmación en acciones destructivas y devuelve errores con código
estable sin rutas, nombres de miembros ni secretos. La lógica de
cifrado en sí se prueba en test_backup.py.
"""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(
    ROOT, "apps", "rootfs", "usr", "local", "lib"))
from marock import backup  # noqa: E402

_GNUPG_TMP = tempfile.mkdtemp(prefix="marock-test-gnupg-")
os.chmod(_GNUPG_TMP, 0o700)
os.environ.setdefault("GNUPGHOME", _GNUPG_TMP)

PASS = "Frase-De-Respaldo-2026!Segura"
RECIPIENT = "age1" + "q" * 58


class WiringFixture(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        base = self.td.name
        self.allowed = os.path.join(base, "media")   # ~ /media/amnesia
        self.vol = os.path.join(self.allowed, "USB2")
        self.src = os.path.join(base, "persist")
        os.makedirs(os.path.join(self.src, "Persistent"))
        os.makedirs(self.vol)
        with open(os.path.join(self.src, "Persistent", "nota.txt"),
                  "w") as fh:
            fh.write("datos secretos\n")

    def tearDown(self):
        self.td.cleanup()

    def handle(self, action, params=None, **kw):
        kw.setdefault("allowed_root", self.allowed)
        kw.setdefault("source", self.src)
        kw.setdefault("s2k_count", 1024)      # rápido solo en tests
        return backup.handle(action, params or {}, **kw)

    def assert_no_leak(self, result):
        blob = repr(result)
        self.assertNotIn(self.td.name, blob)
        self.assertNotIn(PASS, blob)
        self.assertNotIn("nota.txt", blob)


class TestSpecs(unittest.TestCase):
    def test_action_table_is_the_wiring_contract(self):
        self.assertEqual(
            set(backup.DAEMON_ACTIONS),
            {"backup_status", "backup_create", "backup_verify",
             "backup_list", "backup_restore", "backup_prune"})
        # Confirmación requerida marcada solo donde destruye.
        self.assertEqual(
            backup.DAEMON_ACTIONS["backup_restore"]["confirm"],
            "RESTAURAR")
        self.assertEqual(
            backup.DAEMON_ACTIONS["backup_prune"]["confirm"], "PODAR")
        for action in ("backup_status", "backup_create",
                       "backup_verify", "backup_list"):
            self.assertIsNone(backup.DAEMON_ACTIONS[action]["confirm"])
        # Todo lo que lleva frase es secreto (rate-limit del daemon);
        # verify/list/status son de solo lectura.
        for action in ("backup_create", "backup_verify", "backup_list",
                       "backup_restore"):
            self.assertTrue(backup.DAEMON_ACTIONS[action]["secret"])
        for action in ("backup_status", "backup_verify", "backup_list"):
            self.assertFalse(backup.DAEMON_ACTIONS[action]["mutating"])
        # El llamante nunca elige el destino de restauración ni la
        # fuente de la copia.
        for spec in backup.DAEMON_ACTIONS.values():
            self.assertNotIn("target_dir", spec["params"])
            self.assertNotIn("source", spec["params"])


class TestValidation(WiringFixture):
    def test_unknown_action_and_params(self):
        for action, params in (
                ("backup_borrar_todo", {}),
                (None, {}),
                ("backup_status", {"dest_dir": self.vol}),
                ("backup_create", {"dest_dir": self.vol,
                                   "passphrase": PASS,
                                   "shell": "rm -rf /"}),
                ("backup_create", {"dest_dir": 42, "passphrase": PASS}),
                ("backup_create", {"dest_dir": self.vol,
                                   "passphrase": PASS + "\x00"}),
                ("backup_prune", {"dest_dir": self.vol, "keep": True,
                                  "confirm": "PODAR"}),
                ("backup_prune", {"dest_dir": self.vol, "keep": 0,
                                  "confirm": "PODAR"}),
                ("backup_prune", {"dest_dir": self.vol, "keep": 10 ** 9,
                                  "confirm": "PODAR"})):
            r = self.handle(action, params)
            self.assertFalse(r["ok"], (action, params, r))
            self.assert_no_leak(r)

    def test_paths_confined_to_volume(self):
        outside = os.path.join(self.td.name, "fuera")
        os.makedirs(outside)
        subdir = os.path.join(self.vol, "sub")
        os.makedirs(subdir)
        link = os.path.join(self.allowed, "enlace")
        os.symlink(outside, link)
        for dest in (outside, subdir, self.allowed, link,
                     "/etc", "relativo", self.vol + "/../USB2"):
            r = self.handle("backup_create",
                            {"dest_dir": dest, "passphrase": PASS})
            self.assertFalse(r["ok"], (dest, r))
            self.assertEqual(r["code"], "path_not_allowed", (dest, r))
            self.assert_no_leak(r)
        self.assertEqual(os.listdir(outside), [])

    def test_backup_file_name_pinned(self):
        fake = os.path.join(self.vol, "otra-cosa.tar.gpg")
        open(fake, "wb").close()
        r = self.handle("backup_verify",
                        {"path": fake, "passphrase": PASS})
        self.assertEqual(r["code"], "invalid_backup_file")
        r = self.handle("backup_verify",
                        {"path": "/etc/shadow", "passphrase": PASS})
        self.assertEqual(r["code"], "path_not_allowed")
        self.assert_no_leak(r)

    def test_exactly_one_credential(self):
        r = self.handle("backup_create", {"dest_dir": self.vol})
        self.assertEqual(r["code"], "credential_required")
        r = self.handle("backup_create",
                        {"dest_dir": self.vol, "passphrase": PASS,
                         "recipient": RECIPIENT})
        self.assertEqual(r["code"], "credential_required")
        r = self.handle("backup_create",
                        {"dest_dir": self.vol, "recipient": "age1mal"})
        self.assertEqual(r["code"], "invalid_recipient")
        self.assert_no_leak(r)

    def test_credential_must_match_extension(self):
        gpg = os.path.join(self.vol,
                           "marock-backup-20260101-000000.tar.gpg")
        age = os.path.join(self.vol,
                           "marock-backup-20260101-000000.tar.age")
        open(gpg, "wb").close()
        open(age, "wb").close()
        ident = os.path.join(self.vol, "marock-age-identity.txt")
        with open(ident, "w") as fh:
            fh.write("AGE-SECRET-KEY-FAKE\n")
        cases = [
            ({"path": gpg}, "credential_required"),
            ({"path": gpg, "identity_path": ident}, "invalid_params"),
            ({"path": age}, "credential_required"),
            ({"path": age, "passphrase": PASS}, "invalid_params"),
            ({"path": age, "identity_path": gpg}, "invalid_identity"),
            ({"path": age,
              "identity_path": os.path.join(self.vol, "id.txt")},
             "not_found"),
        ]
        for params, code in cases:
            r = self.handle("backup_verify", params)
            self.assertFalse(r["ok"], (params, r))
            self.assertEqual(r["code"], code, (params, r))
            self.assert_no_leak(r)
            self.assertNotIn("AGE-SECRET", repr(r))

    def test_confirm_required_before_any_destruction(self):
        for stamp in ("20260101-000000", "20260102-000000"):
            open(os.path.join(
                self.vol, "marock-backup-%s.tar.gpg" % stamp),
                "w").close()
        for params in ({"dest_dir": self.vol, "keep": 1},
                       {"dest_dir": self.vol, "keep": 1,
                        "confirm": "podar"},
                       {"dest_dir": self.vol, "keep": 1,
                        "confirm": True}):
            r = self.handle("backup_prune", params)
            self.assertEqual(r["code"], "confirm_required")
        self.assertEqual(len(os.listdir(self.vol)), 2)  # nada borrado
        r = self.handle("backup_restore",
                        {"path": os.path.join(
                            self.vol,
                            "marock-backup-20260101-000000.tar.gpg"),
                         "passphrase": PASS})
        self.assertEqual(r["code"], "confirm_required")
        self.assert_no_leak(r)

    def test_busy_lock(self):
        self.assertTrue(backup._OP_LOCK.acquire(False))
        try:
            r = self.handle("backup_prune",
                            {"dest_dir": self.vol, "keep": 1,
                             "confirm": "PODAR"})
            self.assertEqual(r["code"], "backup_busy")
            # status sigue disponible durante una operación larga
            self.assertTrue(self.handle("backup_status")["ok"])
        finally:
            backup._OP_LOCK.release()

    def test_core_errors_never_echoed(self):
        boom = RuntimeError(
            "encryption failed (gpg rc=2): %s %s nota.txt"
            % (self.td.name, PASS))
        with mock.patch.object(backup, "create", side_effect=boom):
            r = self.handle("backup_create",
                            {"dest_dir": self.vol, "passphrase": PASS})
        self.assertEqual(r["code"], "encrypt_failed")
        self.assert_no_leak(r)
        with mock.patch.object(
                backup, "create",
                side_effect=ValueError("raro: %s %s"
                                       % (self.td.name, PASS))):
            r = self.handle("backup_create",
                            {"dest_dir": self.vol, "passphrase": PASS})
        self.assertEqual(r["code"], "backup_failed")
        self.assert_no_leak(r)


@unittest.skipUnless(shutil.which("gpg"), "gpg requerido")
class TestRoundtripViaHandle(WiringFixture):
    def test_status_sanitized(self):
        r = self.handle("backup_status")
        self.assertTrue(r["ok"], r)
        data = r["data"]
        self.assertTrue(data["source_present"])
        self.assertEqual(data["estimate"]["files"], 1)
        self.assertEqual(data["confirm_words"],
                         {"backup_restore": "RESTAURAR",
                          "backup_prune": "PODAR"})
        self.assertNotIn(self.td.name, repr(r))   # sin rutas locales
        self.assertNotIn("/usr/bin", repr(r))      # ni rutas de tools

    def test_create_verify_list_restore_prune(self):
        r = self.handle("backup_create",
                        {"dest_dir": self.vol, "passphrase": PASS})
        self.assertTrue(r["ok"], r)
        name = r["data"]["name"]
        self.assertNotIn("/", name)
        self.assertEqual(r["data"]["backend"], "gpg")
        path = os.path.join(self.vol, name)

        r = self.handle("backup_verify",
                        {"path": path, "passphrase": PASS})
        self.assertTrue(r["data"]["manifest_verified"], r)
        self.assertNotIn(self.td.name, repr(r))

        r = self.handle("backup_verify",
                        {"path": path,
                         "passphrase": "fake-otra-frase-mala-2026"})
        self.assertEqual(r["code"], "decrypt_failed")
        self.assert_no_leak(r)
        self.assertNotIn("fake-otra", repr(r))

        r = self.handle("backup_list",
                        {"path": path, "passphrase": PASS})
        self.assertEqual([f["path"] for f in r["data"]["files"]],
                         ["Persistent/nota.txt"])
        self.assertNotIn("sha256", repr(r["data"]["files"]))
        self.assertFalse(r["data"]["truncated"])

        # Restaurar pisa la persistencia (source inyectada en tests):
        # sin confirm no toca, con confirm restaura el contenido.
        nota = os.path.join(self.src, "Persistent", "nota.txt")
        with open(nota, "w") as fh:
            fh.write("modificado\n")
        r = self.handle("backup_restore",
                        {"path": path, "passphrase": PASS})
        self.assertEqual(r["code"], "confirm_required")
        with open(nota) as fh:
            self.assertEqual(fh.read(), "modificado\n")
        r = self.handle("backup_restore",
                        {"path": path, "passphrase": PASS,
                         "confirm": "RESTAURAR"})
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["data"]["files_restored"], 1)
        with open(nota) as fh:
            self.assertEqual(fh.read(), "datos secretos\n")

        r = self.handle("backup_prune",
                        {"dest_dir": self.vol, "keep": 1,
                         "confirm": "PODAR"})
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["data"]["kept"], [name])

    def test_weak_passphrase_and_locked_persistence(self):
        r = self.handle("backup_create",
                        {"dest_dir": self.vol, "passphrase": "corta"})
        self.assertEqual(r["code"], "weak_passphrase")
        self.assert_no_leak(r)
        r = self.handle("backup_create",
                        {"dest_dir": self.vol, "passphrase": PASS},
                        source=os.path.join(self.td.name, "no-existe"))
        self.assertEqual(r["code"], "persistence_locked")
        self.assert_no_leak(r)

    def test_list_is_capped(self):
        path = os.path.join(
            self.vol, "marock-backup-20260101-000000.tar.gpg")
        open(path, "wb").close()
        fake = {"ok": True, "created_utc": "2026-01-01T00:00:00Z",
                "backend": "gpg", "total_bytes": 1,
                "files": [{"path": "f%04d" % i, "size": 1,
                           "sha256": "0" * 64} for i in range(600)],
                "symlinks": []}
        with mock.patch.object(backup, "list_contents",
                               return_value=fake):
            r = self.handle("backup_list",
                            {"path": path, "passphrase": PASS})
        self.assertTrue(r["ok"], r)
        self.assertEqual(len(r["data"]["files"]),
                         backup.MAX_LIST_ENTRIES)
        self.assertEqual(r["data"]["files_total"], 600)
        self.assertTrue(r["data"]["truncated"])


if __name__ == "__main__":
    unittest.main()
