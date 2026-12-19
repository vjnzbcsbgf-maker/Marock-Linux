#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests del backup cifrado de persistencia (gpg real + age mock)."""
import hashlib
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
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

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

    def test_hardlinked_files_backup_as_regular(self):
        # tar.add() would emit a hardlink member for the second
        # name, which restore rejects; create must emit regulars.
        os.link(os.path.join(self.src, "Persistent", "nota.txt"),
                os.path.join(self.src, "Persistent", "copia.txt"))
        r = self.create()
        self.assertEqual(r["files"], 3)
        target = os.path.join(self.td.name, "restore")
        os.makedirs(target)
        backup.restore(r["path"], target, passphrase=PASS)
        with open(os.path.join(target, "Persistent",
                               "copia.txt")) as fh:
            self.assertEqual(fh.read(), "datos secretos\n")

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

    def test_safe_link_target_rules(self):
        safe = backup._safe_link_target
        self.assertTrue(safe("Persistent/enlace", "nota.txt"))
        self.assertTrue(safe("sub/enlace", "../nota.txt"))
        self.assertTrue(safe("a/b/enlace", "../../nota.txt"))
        self.assertTrue(safe("a/enlace", ".."))
        self.assertFalse(safe("enlace", ".."))
        self.assertFalse(safe("a/enlace", "../../etc"))
        self.assertFalse(safe("enlace", "/etc/passwd"))
        # The chain escape: ".." after a named component.
        self.assertFalse(safe("escape", "d/e/../../outside"))
        self.assertFalse(safe("a/enlace", "b/../c"))

    def test_create_skips_unsafe_symlinks(self):
        os.symlink("../../etc/passwd",
                   os.path.join(self.src, "Persistent", "escapa"))
        os.symlink("nota.txt/../..",
                   os.path.join(self.src, "Persistent", "cadena"))
        st = backup.status(source=self.src)
        self.assertEqual(st["estimate"]["files"], 3)  # 2 + enlace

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
    def _encrypt_members(self, specs, manifest_files=None,
                         manifest_symlinks=None,
                         manifest_backend="gpg", manifest_raw=None,
                         manifest_first=True):
        """specs: (kind, name, value[, opts]) with kind file/
        symlink/hardlink/dir/fifo/chrdev; opts may carry mode,
        pax_headers or a payload for non-file kinds. The manifest
        lists the file/symlink specs truthfully unless overridden,
        so a rejection can only come from the safety checks."""
        files, symlinks, entries = [], [], []
        for spec in specs:
            kind, name = spec[0], spec[1]
            value = spec[2] if len(spec) > 2 else None
            opts = spec[3] if len(spec) > 3 else {}
            if kind == "file":
                files.append({
                    "path": name, "size": len(value),
                    "sha256": hashlib.sha256(value).hexdigest()})
            elif kind == "symlink":
                symlinks.append(name)
            entries.append((kind, name, value, opts))
        if manifest_files is None:
            manifest_files = files
        if manifest_symlinks is None:
            manifest_symlinks = symlinks
        manifest = {"format": 1, "product": "marock-linux",
                    "created_utc": "2026-01-01T00:00:00Z",
                    "backend": manifest_backend,
                    "files": manifest_files,
                    "symlinks": manifest_symlinks,
                    "total_bytes": sum(f["size"]
                                       for f in manifest_files)}
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            def add_manifest():
                data = manifest_raw if manifest_raw is not None \
                    else json.dumps(manifest).encode()
                info = tarfile.TarInfo(backup.MANIFEST_NAME)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))

            if manifest_first:
                add_manifest()
            for kind, name, value, opts in entries:
                info = tarfile.TarInfo(name)
                if "mode" in opts:
                    info.mode = opts["mode"]
                if "pax_headers" in opts:
                    info.pax_headers = opts["pax_headers"]
                if kind == "file":
                    info.size = len(value)
                    tar.addfile(info, io.BytesIO(value))
                elif kind in ("symlink", "hardlink", "dir",
                              "fifo", "chrdev"):
                    info.type = {
                        "symlink": tarfile.SYMTYPE,
                        "hardlink": tarfile.LNKTYPE,
                        "dir": tarfile.DIRTYPE,
                        "fifo": tarfile.FIFOTYPE,
                        "chrdev": tarfile.CHRTYPE}[kind]
                    if kind in ("symlink", "hardlink"):
                        info.linkname = value
                    if kind == "chrdev":
                        info.devmajor, info.devminor = 1, 3
                    payload = opts.get("payload")
                    if payload is not None:
                        info.size = len(payload)
                        tar.addfile(info, io.BytesIO(payload))
                    else:
                        tar.addfile(info)
                else:                       # pragma: no cover
                    raise AssertionError(kind)
            if not manifest_first:
                add_manifest()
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

    def _fresh_target(self):
        return tempfile.mkdtemp(dir=self.td.name)

    def test_path_traversal_rejected(self):
        path = self._encrypt_members(
            [("file", "../escape.txt", b"x")], manifest_files=[])
        target = self._fresh_target()
        with self.assertRaises(ValueError):
            backup.restore(path, target, passphrase=PASS)
        self.assertFalse(os.path.exists(
            os.path.join(self.td.name, "escape.txt")))
        self.assertEqual(os.listdir(target), [])

    def test_absolute_path_rejected(self):
        path = self._encrypt_members(
            [("file", "/tmp/escape.txt", b"x")], manifest_files=[])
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

    def test_symlink_chain_escape_rejected(self):
        # d/e -> .. looks harmless and escape -> d/e/../../outside
        # normalizes lexically to "outside", but the kernel
        # resolves d/e first (staging root) and the two ".."
        # then climb out of staging AND out of the target.
        path = self._encrypt_members([
            ("symlink", "d/e", ".."),
            ("symlink", "escape", "d/e/../../outside"),
            ("file", "escape/pwn.txt", b"PWN"),
        ])
        target = self._fresh_target()
        with self.assertRaises(ValueError):
            backup.restore(path, target, passphrase=PASS)
        self.assertEqual(os.listdir(target), [])
        self.assertFalse(os.path.exists(
            os.path.join(self.td.name, "outside")))

    def test_unsafe_symlink_targets_rejected(self):
        for name, target in [
                ("a", "/etc/passwd"),          # absolute
                ("a", "../outside"),           # climbs past root
                ("a/b", "../../outside"),      # climbs past root
                ("a", "sub/../../outside"),    # non-leading ..
                ("a", "sub/../.."),            # non-leading ..
                ("a", "..\\outside")]:         # backslash-smuggled
            with self.subTest(name=name, target=target):
                path = self._encrypt_members(
                    [("symlink", name, target)])
                with self.assertRaises(ValueError):
                    backup.verify(path, passphrase=PASS)

    def test_hardlink_and_fifo_rejected(self):
        for spec in [("hardlink", "copia", "nota.txt"),
                     ("fifo", "tubo")]:
            with self.subTest(spec=spec):
                path = self._encrypt_members(
                    [("file", "nota.txt", b"x"), spec],
                    manifest_files=[{
                        "path": "nota.txt", "size": 1,
                        "sha256": hashlib.sha256(b"x").hexdigest()}])
                with self.assertRaises(ValueError):
                    backup.verify(path, passphrase=PASS)

    def test_duplicate_and_type_confusion_rejected(self):
        cases = [
            [("symlink", "a", "b"), ("file", "a", b"x")],
            [("file", "a", b"x"), ("symlink", "a", "b")],
            [("file", "a", b"x"), ("file", "a", b"y")],
            [("symlink", "a", "b"), ("symlink", "a", "c")],
        ]
        for specs in cases:
            with self.subTest(specs=specs):
                path = self._encrypt_members(specs)
                target = self._fresh_target()
                with self.assertRaises(ValueError):
                    backup.restore(path, target, passphrase=PASS)
                self.assertEqual(os.listdir(target), [])

    def test_file_through_symlink_parent_rejected(self):
        # Either order: the file must not be written through the
        # link, and the link must not alias a restored directory.
        for specs in [
                [("symlink", "dirlink", "real"),
                 ("file", "dirlink/pwn.txt", b"x")],
                [("file", "dirlink/pwn.txt", b"x"),
                 ("symlink", "dirlink", "real")],
                [("symlink", "a", "real"),
                 ("symlink", "a/b", "../real")]]:
            with self.subTest(specs=specs):
                path = self._encrypt_members(specs)
                target = self._fresh_target()
                with self.assertRaises(ValueError):
                    backup.restore(path, target, passphrase=PASS)
                self.assertEqual(os.listdir(target), [])

    def test_unlisted_or_missing_symlink_rejected(self):
        path = self._encrypt_members(
            [("symlink", "a", "b")], manifest_symlinks=[])
        with self.assertRaises(ValueError):
            backup.verify(path, passphrase=PASS)
        path = self._encrypt_members(
            [("file", "a.txt", b"x")], manifest_symlinks=["a"])
        with self.assertRaises(ValueError):
            backup.verify(path, passphrase=PASS)

    def test_safe_leading_dotdot_symlink_restores(self):
        path = self._encrypt_members([
            ("dir", "sub/"),
            ("file", "nota.txt", b"hola"),
            ("file", "sub/x.txt", b"x"),
            ("symlink", "sub/enlace", "../nota.txt"),
        ])
        target = self._fresh_target()
        backup.restore(path, target, passphrase=PASS)
        self.assertEqual(os.readlink(os.path.join(
            target, "sub", "enlace")), "../nota.txt")
        with open(os.path.join(target, "sub", "enlace")) as fh:
            self.assertEqual(fh.read(), "hola")

    def test_preexisting_symlink_parent_in_target_rejected(self):
        path = self._encrypt_members(
            [("file", "Persistent/nota.txt", b"PWN")])
        target = self._fresh_target()
        victim = os.path.join(self.td.name, "victim")
        os.makedirs(victim)
        os.symlink(victim, os.path.join(target, "Persistent"))
        with self.assertRaises(ValueError):
            backup.restore(path, target, passphrase=PASS,
                           confirm="RESTAURAR")
        self.assertEqual(os.listdir(victim), [])
        self.assertTrue(os.path.islink(
            os.path.join(target, "Persistent")))

    def test_preexisting_symlink_final_replaced_not_followed(self):
        path = self._encrypt_members([("file", "nota.txt", b"nuevo")])
        target = self._fresh_target()
        victim = os.path.join(self.td.name, "victim.txt")
        with open(victim, "w") as fh:
            fh.write("intacto")
        os.symlink(victim, os.path.join(target, "nota.txt"))
        backup.restore(path, target, passphrase=PASS,
                       confirm="RESTAURAR")
        with open(victim) as fh:
            self.assertEqual(fh.read(), "intacto")
        self.assertFalse(os.path.islink(
            os.path.join(target, "nota.txt")))
        with open(os.path.join(target, "nota.txt")) as fh:
            self.assertEqual(fh.read(), "nuevo")

    def test_symlink_through_preexisting_link_rejected(self):
        # Restored enlace -> puente/secret.txt is lexically fine,
        # but puente already in the target points outside it.
        path = self._encrypt_members(
            [("symlink", "enlace", "puente/secret.txt")])
        target = self._fresh_target()
        victim = os.path.join(self.td.name, "victim")
        os.makedirs(victim)
        os.symlink("../victim", os.path.join(target, "puente"))
        with self.assertRaises(ValueError):
            backup.restore(path, target, passphrase=PASS,
                           confirm="RESTAURAR")
        self.assertFalse(os.path.lexists(
            os.path.join(target, "enlace")))

    def test_link_to_restored_file_over_planted_link_ok(self):
        # nota.txt in the target is a planted absolute symlink,
        # but restore replaces it with the regular file before
        # the enlace -> nota.txt link is moved into place.
        path = self._encrypt_members([
            ("file", "nota.txt", b"nuevo"),
            ("symlink", "enlace", "nota.txt"),
        ])
        target = self._fresh_target()
        os.symlink("/etc/passwd", os.path.join(target, "nota.txt"))
        backup.restore(path, target, passphrase=PASS,
                       confirm="RESTAURAR")
        self.assertFalse(os.path.islink(
            os.path.join(target, "nota.txt")))
        with open(os.path.join(target, "enlace")) as fh:
            self.assertEqual(fh.read(), "nuevo")

    def test_symlink_loop_rejected_on_restore(self):
        path = self._encrypt_members([
            ("symlink", "a", "b"), ("symlink", "b", "a")])
        target = self._fresh_target()
        with self.assertRaises(ValueError):
            backup.restore(path, target, passphrase=PASS)
        self.assertEqual(os.listdir(target), [])

    def test_target_parent_file_preflight_no_partial_move(self):
        path = self._encrypt_members([
            ("file", "a.txt", b"a"),
            ("file", "b/c.txt", b"c"),
        ])
        target = self._fresh_target()
        with open(os.path.join(target, "b"), "w") as fh:
            fh.write("bloqueo")
        with self.assertRaises(ValueError):
            backup.restore(path, target, passphrase=PASS,
                           confirm="RESTAURAR")
        # Preflight runs before any move: a.txt must not appear.
        self.assertFalse(os.path.exists(os.path.join(target, "a.txt")))

    def test_caps_reject_oversized_archives(self):
        path = self._encrypt_members([
            ("file", "a.txt", b"1234567890"),
            ("file", "b.txt", b"1234567890")])
        target = self._fresh_target()
        with mock.patch.object(backup, "MAX_MANIFEST_BYTES", 10):
            with self.assertRaises(ValueError):
                backup.verify(path, passphrase=PASS)
        with mock.patch.object(backup, "MAX_MEMBERS", 2):
            with self.assertRaises(ValueError):
                backup.verify(path, passphrase=PASS)
        with mock.patch.object(backup, "MAX_TOTAL_BYTES", 10):
            with self.assertRaises(ValueError):
                backup.restore(path, target, passphrase=PASS)
        self.assertEqual(os.listdir(target), [])

    def test_restore_refuses_what_cannot_fit_staging(self):
        path = self._encrypt_members([("file", "a.txt", b"x" * 100)])
        target = self._fresh_target()
        with mock.patch.object(
                backup.shutil, "disk_usage",
                return_value=SimpleNamespace(free=1024)):
            with self.assertRaises(ValueError):
                backup.restore(path, target, passphrase=PASS)
        self.assertEqual(os.listdir(target), [])

    def test_device_sparse_and_data_carrying_links_rejected(self):
        path = self._encrypt_members([("chrdev", "nulo")])
        with self.assertRaises(ValueError):
            backup.verify(path, passphrase=PASS)
        for typ in (tarfile.GNUTYPE_SPARSE, tarfile.CONTTYPE,
                    tarfile.BLKTYPE):
            member = tarfile.TarInfo("x")
            member.type = typ
            with self.subTest(typ=typ):
                with self.assertRaises(ValueError):
                    backup._validate_member(member)
        for specs in [
                [("symlink", "a", "b", {"payload": b"x"})],
                [("dir", "d", None, {"payload": b"x"})]]:
            with self.subTest(specs=specs):
                path = self._encrypt_members(specs)
                with self.assertRaises(ValueError):
                    backup.verify(path, passphrase=PASS)

    def test_huge_pax_header_rejected(self):
        path = self._encrypt_members([
            ("file", "a.txt", b"x",
             {"pax_headers": {"comment": "A" * 40000}})])
        with self.assertRaises(ValueError):
            backup.verify(path, passphrase=PASS)

    def test_manifest_must_be_first_exact_and_truthful(self):
        cases = [
            # Manifest after a file member.
            ([("file", "a.txt", b"x")], {"manifest_first": False}),
            # Second manifest member.
            ([("file", backup.MANIFEST_NAME, b"{}")],
             {"manifest_files": []}),
            # Backend in manifest != file extension.
            ([("file", "a.txt", b"x")], {"manifest_backend": "age"}),
            # File in archive but not in manifest.
            ([("file", "a.txt", b"x")], {"manifest_files": []}),
            # File in manifest but not in archive.
            ([], {"manifest_files": [{
                "path": "a.txt", "size": 1,
                "sha256": hashlib.sha256(b"x").hexdigest()}]}),
        ]
        for specs, kw in cases:
            with self.subTest(specs=specs, kw=kw):
                path = self._encrypt_members(specs, **kw)
                target = self._fresh_target()
                with self.assertRaises(ValueError):
                    backup.restore(path, target, passphrase=PASS)
                self.assertEqual(os.listdir(target), [])
        # Duplicate JSON keys in the manifest.
        raw = (b'{"format":1,"format":1,"product":"marock-linux",'
               b'"created_utc":"2026-01-01T00:00:00Z",'
               b'"backend":"gpg","files":[],"symlinks":[],'
               b'"total_bytes":0}')
        path = self._encrypt_members([], manifest_raw=raw)
        with self.assertRaises(ValueError):
            backup.verify(path, passphrase=PASS)

    def test_staging_name_is_reserved(self):
        path = self._encrypt_members([
            ("file", ".marock-restore-deadbeef/evil.txt", b"PWN")])
        target = self._fresh_target()
        with mock.patch.object(backup.secrets, "token_hex",
                               return_value="deadbeef"):
            with self.assertRaises(ValueError):
                backup.restore(path, target, passphrase=PASS)
        self.assertEqual(os.listdir(target), [])

    def test_setuid_bit_stripped_and_legit_chain_restores(self):
        path = self._encrypt_members([
            ("file", "a/nota.txt", b"hola", {"mode": 0o4755}),
            ("symlink", "a/enlace", "nota.txt"),
            ("symlink", "top", "a/enlace"),
            ("symlink", "dirlink", "a"),
        ])
        target = self._fresh_target()
        backup.restore(path, target, passphrase=PASS)
        mode = stat.S_IMODE(os.stat(
            os.path.join(target, "a", "nota.txt")).st_mode)
        self.assertEqual(mode, 0o755)
        with open(os.path.join(target, "top")) as fh:
            self.assertEqual(fh.read(), "hola")
        with open(os.path.join(target, "dirlink", "nota.txt")) as fh:
            self.assertEqual(fh.read(), "hola")
        self.assertEqual(
            [n for n in os.listdir(target)
             if n.startswith(".marock-restore-")], [])

    def test_link_through_preexisting_inside_link_ok(self):
        path = self._encrypt_members([
            ("symlink", "enlace", "puente/nota.txt")])
        target = self._fresh_target()
        os.makedirs(os.path.join(target, "real"))
        with open(os.path.join(target, "real", "nota.txt"), "w") as fh:
            fh.write("dentro")
        os.symlink("real", os.path.join(target, "puente"))
        backup.restore(path, target, passphrase=PASS)
        with open(os.path.join(target, "enlace")) as fh:
            self.assertEqual(fh.read(), "dentro")

    def test_planted_part_symlink_not_truncated(self):
        victim = os.path.join(self.td.name, "victim.txt")
        with open(victim, "w") as fh:
            fh.write("intacto")
        part = os.path.join(
            self.dst,
            "marock-backup-20260101-000000.tar.gpg.part")
        os.symlink(victim, part)
        with self.assertRaises(ValueError):
            self.create(now=datetime(2026, 1, 1,
                                     tzinfo=timezone.utc))
        with open(victim) as fh:
            self.assertEqual(fh.read(), "intacto")
        self.assertTrue(os.path.islink(part))

    def test_final_directory_never_overwritten(self):
        for specs, name in [
                ([("file", "x", b"nuevo")], "x"),
                ([("symlink", "y", "x")], "y")]:
            with self.subTest(name=name):
                path = self._encrypt_members(specs)
                target = self._fresh_target()
                os.makedirs(os.path.join(target, name))
                with open(os.path.join(target, name, "keep.txt"),
                          "w") as fh:
                    fh.write("intacto")
                with self.assertRaises(ValueError):
                    backup.restore(path, target, passphrase=PASS,
                                   confirm="RESTAURAR")
                with open(os.path.join(
                        target, name, "keep.txt")) as fh:
                    self.assertEqual(fh.read(), "intacto")


if __name__ == "__main__":
    unittest.main()
