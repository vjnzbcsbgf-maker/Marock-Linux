#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests del backup cifrado de persistencia (gpg real + age mock)."""
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(
    ROOT, "apps", "rootfs", "usr", "local", "lib"))
from marock import backup  # noqa: E402

# Un solo GNUPGHOME temporal: sin esto cada invocación gpg arranca
# agente nuevo y la suite tarda ~3 s por operación en VMs lentas.
_GNUPG_TMP = tempfile.mkdtemp(prefix="marock-test-gnupg-")
os.chmod(_GNUPG_TMP, 0o700)
os.environ.setdefault("GNUPGHOME", _GNUPG_TMP)

PASS = "Frase-De-Respaldo-2026!Segura"
RECIPIENT = "age1" + "q" * 58


class BackupFixture(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        base = self.td.name
        self.src = os.path.join(base, "persist")
        self.dst = os.path.join(base, "usb2")
        os.makedirs(os.path.join(self.src, "Persistent"))
        os.makedirs(os.path.join(self.src, ".cache"))
        os.makedirs(self.dst)
        with open(os.path.join(self.src, "Persistent", "nota.txt"),
                  "w") as fh:
            fh.write("datos secretos\n")
        with open(os.path.join(self.src, "Persistent", "bin.dat"),
                  "wb") as fh:
            fh.write(os.urandom(100000))
        with open(os.path.join(self.src, ".cache", "junk"), "w") as fh:
            fh.write("cache no respaldar")
        os.symlink("nota.txt",
                   os.path.join(self.src, "Persistent", "enlace"))
        os.symlink("/etc/passwd",
                   os.path.join(self.src, "Persistent", "absoluto"))

    def tearDown(self):
        self.td.cleanup()

    def create(self, **kw):
        kw.setdefault("passphrase", PASS)
        kw.setdefault("source", self.src)
        kw.setdefault("s2k_count", 1024)      # rápido solo en tests
        return backup.create(self.dst, **kw)


@unittest.skipUnless(shutil.which("gpg"), "gpg requerido")
class TestGpgRoundtrip(BackupFixture):
    def test_create_verify_list_restore(self):
        r = self.create()
        self.assertTrue(r["ok"])
        self.assertEqual(r["backend"], "gpg")
        self.assertEqual(r["files"], 2)       # .cache excluido
        mode = stat.S_IMODE(os.stat(r["path"]).st_mode)
        self.assertEqual(mode, 0o600)
        with open(r["path"], "rb") as fh:
            blob = fh.read()
        self.assertNotIn(b"datos secretos", blob)
        self.assertNotIn(b"nota.txt", blob)   # nombres cifrados

        v = backup.verify(r["path"], passphrase=PASS)
        self.assertTrue(v["manifest_verified"])
        self.assertEqual(v["files"], 2)

        lst = backup.list_contents(r["path"], passphrase=PASS)
        paths = [f["path"] for f in lst["files"]]
        self.assertIn("Persistent/nota.txt", paths)
        self.assertEqual(lst["symlinks"], ["Persistent/enlace"])

        target = os.path.join(self.td.name, "restore")
        os.makedirs(target)
        out = backup.restore(r["path"], target, passphrase=PASS)
        self.assertEqual(out["files_restored"], 2)
        with open(os.path.join(target, "Persistent", "nota.txt")) as fh:
            self.assertEqual(fh.read(), "datos secretos\n")
        self.assertEqual(os.readlink(os.path.join(
            target, "Persistent", "enlace")), "nota.txt")
        self.assertFalse(os.path.exists(os.path.join(
            target, ".cache")))

    def test_wrong_passphrase_fails_closed(self):
        r = self.create()
        with self.assertRaises(RuntimeError):
            backup.verify(r["path"], passphrase="Otra-Frase-Mala-2026!x")
        target = os.path.join(self.td.name, "restore")
        os.makedirs(target)
        with self.assertRaises(RuntimeError):
            backup.restore(r["path"], target,
                           passphrase="Otra-Frase-Mala-2026!x")
        self.assertEqual(os.listdir(target), [])   # staging limpio

    def test_restore_collision_needs_confirm(self):
        r = self.create()
        target = os.path.join(self.td.name, "restore")
        os.makedirs(os.path.join(target, "Persistent"))
        with open(os.path.join(target, "Persistent", "nota.txt"),
                  "w") as fh:
            fh.write("viejo")
        with self.assertRaises(ValueError):
            backup.restore(r["path"], target, passphrase=PASS)
        with open(os.path.join(target, "Persistent", "nota.txt")) as fh:
            self.assertEqual(fh.read(), "viejo")   # intacto
        backup.restore(r["path"], target, passphrase=PASS,
                       confirm="RESTAURAR")
        with open(os.path.join(target, "Persistent", "nota.txt")) as fh:
            self.assertEqual(fh.read(), "datos secretos\n")


class TestValidation(BackupFixture):
    def test_dest_inside_source_refused(self):
        inside = os.path.join(self.src, "Persistent")
        with self.assertRaises(ValueError):
            backup.create(inside, passphrase=PASS, source=self.src)

    def test_weak_passphrase_refused(self):
        for bad in ("corta", "passwordpassword1!", "aaaaaaaaaaaaaaa!"):
            with self.assertRaises(ValueError):
                backup.create(self.dst, passphrase=bad, source=self.src)

    def test_no_credential_refused(self):
        with self.assertRaises(ValueError):
            backup.create(self.dst, source=self.src)

    def test_bad_recipient_refused(self):
        with self.assertRaises(ValueError):
            backup.create(self.dst, recipient="age1corto",
                          source=self.src)

    def test_recipient_without_age_refused(self):
        with self.assertRaises(ValueError):
            backup.create(self.dst, recipient=RECIPIENT,
                          source=self.src, which=lambda _n: None)

    def test_status_and_estimate(self):
        st = backup.status(source=self.src)
        self.assertTrue(st["source_present"])
        self.assertEqual(st["estimate"]["files"], 3)  # 2 + symlink
        self.assertIn(st["preferred_backend"], ("age", "gpg"))

    def test_prune_only_pattern_and_confirm(self):
        for stamp in ("20260101-000000", "20260102-000000",
                      "20260103-000000"):
            open(os.path.join(
                self.dst, "marock-backup-%s.tar.gpg" % stamp), "w").close()
        open(os.path.join(self.dst, "otro.txt"), "w").close()
        with self.assertRaises(ValueError):
            backup.prune(self.dst, keep=2)
        r = backup.prune(self.dst, keep=2, confirm="PODAR")
        self.assertEqual(len(r["deleted"]), 1)
        self.assertTrue(os.path.exists(os.path.join(self.dst,
                                                    "otro.txt")))
        self.assertEqual(len([n for n in os.listdir(self.dst)
                              if n.endswith(".gpg")]), 2)


class TestAgeMock(BackupFixture):
    """age falso: identidad (cat) + registra argv; verifica que el
    backend usa -r y que ninguna frase viaja en argv."""

    def setUp(self):
        super().setUp()
        self.bindir = os.path.join(self.td.name, "bin")
        os.makedirs(self.bindir)
        self.argv_log = os.path.join(self.td.name, "age-argv.log")
        script = os.path.join(self.bindir, "age")
        with open(script, "w") as fh:
            fh.write("#!/bin/sh\n"
                     "echo \"$@\" >> %s\n"
                     "for a in \"$@\"; do last=$a; done\n"
                     "if [ \"$1\" = \"-d\" ]; then cat \"$last\"; "
                     "else cat; fi\n" % self.argv_log)
        os.chmod(script, 0o755)
        self.which = lambda n: script if n == "age" else shutil.which(n)

    def test_age_recipient_roundtrip(self):
        r = backup.create(self.dst, recipient=RECIPIENT,
                          source=self.src, which=self.which)
        self.assertEqual(r["backend"], "age")
        self.assertTrue(r["path"].endswith(".tar.age"))
        identity = os.path.join(self.td.name, "identity.txt")
        open(identity, "w").close()
        # verify/list/restore llaman "age" del PATH: inyectarlo.
        old_path = os.environ["PATH"]
        os.environ["PATH"] = self.bindir + os.pathsep + old_path
        try:
            v = backup.verify(r["path"], identity_path=identity)
            self.assertTrue(v["manifest_verified"])
        finally:
            os.environ["PATH"] = old_path
        with open(self.argv_log) as fh:
            log = fh.read()
        self.assertIn("-r " + RECIPIENT, log)
        self.assertNotIn(PASS, log)

    def test_age_restore_without_identity_refused(self):
        fake = os.path.join(self.dst,
                            "marock-backup-20260101-000000.tar.age")
        open(fake, "wb").close()
        with self.assertRaises(ValueError):
            backup.verify(fake)


@unittest.skipUnless(shutil.which("gpg"), "gpg requerido")
class TestMaliciousArchive(BackupFixture):
    def _encrypt_tar(self, members):
        buf = io.BytesIO()
        manifest = {"format": 1, "product": "marock-linux",
                    "created_utc": "2026-01-01T00:00:00Z",
                    "backend": "gpg", "files": [], "symlinks": [],
                    "total_bytes": 0}
        with tarfile.open(fileobj=buf, mode="w") as tar:
            data = json.dumps(manifest).encode()
            info = tarfile.TarInfo(backup.MANIFEST_NAME)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
            for name, payload in members:
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
        path = os.path.join(
            self.dst, "marock-backup-20260101-000000.tar.gpg")
        with backup._keyfile(PASS) as key:
            subprocess.run(
                ["gpg", "--batch", "--yes", "--pinentry-mode",
                 "loopback", "--passphrase-file", key, "--symmetric",
                 "--cipher-algo", "AES256", "--s2k-count", "1024",
                 "-o", path],
                input=buf.getvalue(), check=True, capture_output=True)
        return path

    def test_path_traversal_rejected(self):
        path = self._encrypt_tar([("../escape.txt", b"x")])
        target = os.path.join(self.td.name, "restore")
        os.makedirs(target)
        with self.assertRaises(ValueError):
            backup.restore(path, target, passphrase=PASS)
        self.assertFalse(os.path.exists(
            os.path.join(self.td.name, "escape.txt")))
        self.assertEqual(os.listdir(target), [])

    def test_absolute_path_rejected(self):
        path = self._encrypt_tar([("/tmp/escape.txt", b"x")])
        with self.assertRaises(ValueError):
            backup.verify(path, passphrase=PASS)

    def test_tampered_content_hash_mismatch(self):
        # Manifest promete un hash; el contenido no coincide.
        import hashlib
        buf = io.BytesIO()
        manifest = {"format": 1, "product": "marock-linux",
                    "created_utc": "2026-01-01T00:00:00Z",
                    "backend": "gpg",
                    "files": [{"path": "a.txt", "size": 3,
                               "sha256": hashlib.sha256(
                                   b"otro").hexdigest()}],
                    "symlinks": [], "total_bytes": 3}
        with tarfile.open(fileobj=buf, mode="w") as tar:
            data = json.dumps(manifest).encode()
            info = tarfile.TarInfo(backup.MANIFEST_NAME)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
            info = tarfile.TarInfo("a.txt")
            info.size = 3
            tar.addfile(info, io.BytesIO(b"abc"))
        path = os.path.join(
            self.dst, "marock-backup-20260101-000000.tar.gpg")
        with backup._keyfile(PASS) as key:
            subprocess.run(
                ["gpg", "--batch", "--yes", "--pinentry-mode",
                 "loopback", "--passphrase-file", key, "--symmetric",
                 "--cipher-algo", "AES256", "--s2k-count", "1024",
                 "-o", path],
                input=buf.getvalue(), check=True, capture_output=True)
        with self.assertRaises(ValueError):
            backup.verify(path, passphrase=PASS)


if __name__ == "__main__":
    unittest.main()
