#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Restore seguro: traversal, cadenas de symlinks y modos.

Complementa test_backup.py (roundtrip gpg/age real, manifiesto,
topes): aquí el descifrado se sustituye por el tar en memoria
para ejercitar muchas variantes hostiles de forma rápida y
determinista. Lo que se prueba es la semántica de
validación/extracción/movimiento de backup.restore(), no el
descifrador, que ya tiene su cobertura con gpg real.
"""
import hashlib
import io
import json
import os
import stat
import sys
import tarfile
import tempfile
import time
import unittest
from contextlib import contextmanager
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(
    ROOT, "apps", "rootfs", "usr", "local", "lib"))
from marock import backup  # noqa: E402


@contextmanager
def _umask(mask):
    old = os.umask(mask)
    try:
        yield
    finally:
        os.umask(old)


def _manifest_bytes(files=(), symlinks=()):
    return json.dumps({
        "format": 1, "product": "marock-linux",
        "created_utc": "2026-01-01T00:00:00Z", "backend": "gpg",
        "files": list(files), "symlinks": list(symlinks),
        "total_bytes": sum(f["size"] for f in files)}).encode()


def _file_entry(path, data):
    return {"path": path, "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


class ArchiveFixture(unittest.TestCase):
    """specs: (kind, name, value[, opts]); kind file/symlink/dir.

    opts: mode, pax (pax_headers), mtime, uid, gid, uname, gname,
    type (tipo tar crudo), manifest_path / manifest_link para
    desacoplar lo que promete el manifiesto del miembro real
    (aislar qué capa rechaza). Sin override, el manifiesto
    describe los specs fielmente.
    """

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self._seq = 0
        # Centinela fuera de todo target: ningún restore debe
        # tocarlo, ni siquiera a través de una cadena.
        self.victim = os.path.join(self.td.name, "victim")
        os.makedirs(self.victim)
        with open(os.path.join(self.victim, "keep.txt"), "w") as fh:
            fh.write("intacto")

    def fresh_target(self):
        self._seq += 1
        target = os.path.join(self.td.name, "target-%d" % self._seq)
        os.makedirs(target)
        return target

    def make_archive(self, specs, manifest_files=None,
                     manifest_symlinks=None,
                     manifest_name=backup.MANIFEST_NAME,
                     fmt=tarfile.PAX_FORMAT):
        files, symlinks = [], []
        for spec in specs:
            kind, name = spec[0], spec[1]
            value = spec[2] if len(spec) > 2 else None
            opts = spec[3] if len(spec) > 3 else {}
            if kind == "file" and opts.get("manifest_path", True):
                files.append(_file_entry(
                    opts["manifest_path"]
                    if isinstance(opts.get("manifest_path"), str)
                    else name.rstrip("/"), value))
            elif kind == "symlink" and opts.get("manifest_link", True):
                symlinks.append(name)
        if manifest_files is not None:
            files = manifest_files
        if manifest_symlinks is not None:
            symlinks = manifest_symlinks
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=fmt) as tar:
            data = _manifest_bytes(files, symlinks)
            info = tarfile.TarInfo(manifest_name)
            info.size = len(data)
            info.mode = 0o600
            tar.addfile(info, io.BytesIO(data))
            for spec in specs:
                kind, name = spec[0], spec[1]
                value = spec[2] if len(spec) > 2 else None
                opts = spec[3] if len(spec) > 3 else {}
                info = tarfile.TarInfo(name)
                info.mode = opts.get("mode", 0o644)
                info.mtime = opts.get("mtime", 0)
                info.uid = opts.get("uid", 0)
                info.gid = opts.get("gid", 0)
                info.uname = opts.get("uname", "")
                info.gname = opts.get("gname", "")
                if "pax" in opts:
                    info.pax_headers = opts["pax"]
                if "type" in opts:
                    info.type = opts["type"]
                if kind == "file":
                    info.size = len(value)
                    tar.addfile(info, io.BytesIO(value))
                elif kind == "symlink":
                    info.type = tarfile.SYMTYPE
                    info.linkname = value
                    tar.addfile(info)
                elif kind == "dir":
                    info.type = tarfile.DIRTYPE
                    tar.addfile(info)
                else:                       # pragma: no cover
                    raise AssertionError(kind)
        return buf.getvalue()

    def restore(self, data, target, confirm=None):
        @contextmanager
        def fake_decrypt(_path, _passphrase, _identity):
            yield io.BytesIO(data)

        with mock.patch.object(backup, "_decrypt_stream",
                               fake_decrypt):
            return backup.restore(
                os.path.join(self.td.name, "x.tar.gpg"), target,
                passphrase="frase-de-test", confirm=confirm)

    def assert_rejected_clean(self, data, target, before=(),
                              confirm=None):
        with self.assertRaises(ValueError):
            self.restore(data, target, confirm=confirm)
        # Ni movimientos parciales ni staging abandonado.
        self.assertEqual(sorted(os.listdir(target)), sorted(before))
        with open(os.path.join(self.victim, "keep.txt")) as fh:
            self.assertEqual(fh.read(), "intacto")
        self.assertEqual(os.listdir(self.victim), ["keep.txt"])


class TestNormalizeTraversal(unittest.TestCase):
    def test_canonical_collapses(self):
        norm = backup._normalize_member_name
        for raw, want in [
                ("a/b.txt", "a/b.txt"), ("a//b.txt", "a/b.txt"),
                ("./a.txt", "a.txt"), ("a/./b.txt", "a/b.txt"),
                ("dir/", "dir"), ("a/b/", "a/b"),
                (".hidden/x", ".hidden/x")]:
            with self.subTest(raw=raw):
                self.assertEqual(norm(raw), want)

    def test_traversal_rejected(self):
        norm = backup._normalize_member_name
        for raw in ["../x", "..", "a/../x", "a/../../x", "a/..",
                    "./../x", "/etc/passwd", "//etc/passwd",
                    "\\etc\\passwd", "..\\x", "a\\..\\x",
                    "a/..\\x", "", ".", "./", "a\x00b", None, 42]:
            with self.subTest(raw=raw):
                self.assertIsNone(norm(raw))

    def test_lookalikes_are_literal_names(self):
        # En Linux no son traversal: deben pasar como nombres
        # literales dentro del target, no rechazarse ni
        # decodificarse (%2e%2e no es "..").
        norm = backup._normalize_member_name
        for raw in ["..../x", ".../x", "%2e%2e/x", "a/%2e%2e",
                    "a./x", "a /x", "..hidden/x", "x..y/z"]:
            with self.subTest(raw=raw):
                self.assertEqual(norm(raw), raw)

    def test_component_and_path_caps(self):
        norm = backup._normalize_member_name
        # El tope por componente es en bytes, no caracteres.
        self.assertEqual(norm("é" * 127), "é" * 127)      # 254 B
        self.assertIsNone(norm("é" * 128))                # 256 B
        self.assertIsNone(norm("a" * 256))
        with mock.patch.object(backup, "MAX_PATH_BYTES", 10):
            self.assertIsNone(norm("a/b/c/d/e/f/g"))
        with mock.patch.object(backup, "MAX_PATH_DEPTH", 3):
            self.assertEqual(norm("a/b/c"), "a/b/c")
            self.assertIsNone(norm("a/b/c/d"))

    def test_reserved_staging_name_exact_only(self):
        validate = backup._validate_member
        reserved = ".marock-restore-deadbeef"
        for name in [reserved, reserved + "/evil.txt"]:
            member = tarfile.TarInfo(name)
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    validate(member, reserved_name=reserved)
        # Un prefijo parecido no es el staging: es un nombre más.
        member = tarfile.TarInfo(".marock-restore-otro/x.txt")
        self.assertEqual(
            validate(member, reserved_name=reserved),
            ".marock-restore-otro/x.txt")

    def test_manifest_paths_must_be_canonical(self):
        parse = backup._parse_manifest
        for files, links in [
                ([_file_entry("../x", b"x")], []),
                ([_file_entry("/abs", b"x")], []),
                ([_file_entry("a//b", b"x")], []),   # no canónico
                ([_file_entry("./a", b"x")], []),
                ([_file_entry(backup.MANIFEST_NAME, b"x")], []),
                ([], ["../link"]), ([], ["/link"]),
                ([], [backup.MANIFEST_NAME]),
                # Un leaf no puede ser ancestro de otro leaf.
                ([_file_entry("a", b"x")], ["a/b"]),
                ([_file_entry("a/b", b"x")], ["a"])]:
            with self.subTest(files=files, links=links):
                with self.assertRaises(ValueError):
                    parse(_manifest_bytes(files, links), "gpg")
        # El nombre del manifiesto anidado sí es un archivo normal.
        _m, expected, _l = parse(_manifest_bytes(
            [_file_entry("sub/" + backup.MANIFEST_NAME, b"x")]),
            "gpg")
        self.assertIn("sub/" + backup.MANIFEST_NAME, expected)


class TestArchiveTraversal(ArchiveFixture):
    def test_member_traversal_variants_rejected(self):
        for name in ["../escape.txt", "a/../../escape.txt",
                     "./../escape.txt", "..\\escape.txt",
                     "a\\..\\escape.txt",
                     os.path.join(self.victim, "pwn.txt"),
                     "//" + os.path.join(self.victim, "pwn.txt")]:
            with self.subTest(name=name):
                # Manifiesto vacío: rechaza la validación del
                # miembro, no la promesa del manifiesto.
                data = self.make_archive(
                    [("file", name, b"PWN",
                      {"manifest_path": False})],
                    manifest_files=[])
                self.assert_rejected_clean(data, self.fresh_target())

    def test_pax_and_gnu_long_overrides_rejected(self):
        # El nombre "visible" es seguro; el que manda es el del
        # header extendido, y ese es el que hay que validar.
        cases = [
            self.make_archive([(
                "file", "safe.txt", b"x",
                {"pax": {"path": "../evil.txt"}})]),
            self.make_archive([(
                "symlink", "enlace", "safe.txt",
                {"pax": {"linkpath": "/etc/passwd"}})]),
            self.make_archive(
                [("file", "../" + "a" * 120 + ".txt", b"x",
                  {"manifest_path": False})],
                manifest_files=[], fmt=tarfile.GNU_FORMAT),
            self.make_archive(
                [("symlink", "enlace",
                  "../../" + "a" * 120)],
                fmt=tarfile.GNU_FORMAT),
        ]
        for data in cases:
            self.assert_rejected_clean(data, self.fresh_target())

    def test_duplicates_after_normalization_rejected(self):
        entry = [_file_entry("a/b.txt", b"x")]
        cases = [
            # Mismo destino tras colapsar "." y "//".
            self.make_archive(
                [("file", "a/b.txt", b"x"),
                 ("file", "a/./b.txt", b"x",
                  {"manifest_path": False})],
                manifest_files=entry),
            self.make_archive(
                [("file", "a//b.txt", b"x",
                  {"manifest_path": "a/b.txt"}),
                 ("file", "a/b.txt", b"x",
                  {"manifest_path": False})],
                manifest_files=entry),
            # Dir explícito y leaf con el mismo nombre canónico.
            self.make_archive([("dir", "a/"), ("file", "a", b"x")]),
            self.make_archive(
                [("symlink", "a", "b"), ("dir", "a/")]),
            self.make_archive(
                [("dir", "a/b/"), ("symlink", "a", "c")]),
        ]
        for data in cases:
            self.assert_rejected_clean(data, self.fresh_target())

    def test_lookalike_names_restore_inside(self):
        data = self.make_archive([
            ("file", "..../x.txt", b"1"),
            ("file", "%2e%2e/y.txt", b"2"),
            ("file", ".../z.txt", b"3"),
        ])
        target = self.fresh_target()
        self.restore(data, target)
        for rel, want in [("..../x.txt", "1"), ("%2e%2e/y.txt", "2"),
                          (".../z.txt", "3")]:
            path = os.path.join(target, rel)
            self.assertTrue(
                os.path.realpath(path).startswith(
                    os.path.realpath(target) + os.sep))
            with open(path) as fh:
                self.assertEqual(fh.read(), want)

    def test_nested_manifest_name_and_dotted_manifest(self):
        nested = "sub/" + backup.MANIFEST_NAME
        data = self.make_archive([("file", nested, b"{}")])
        target = self.fresh_target()
        self.restore(data, target)
        with open(os.path.join(target, nested)) as fh:
            self.assertEqual(fh.read(), "{}")
        # "./manifiesto" normaliza al manifiesto: es el primero.
        data = self.make_archive(
            [("file", "a.txt", b"x")],
            manifest_name="./" + backup.MANIFEST_NAME)
        target = self.fresh_target()
        self.restore(data, target)
        self.assertTrue(os.path.isfile(os.path.join(target, "a.txt")))

    def test_staging_name_reserved_for_file_and_link(self):
        for spec in [("file", ".marock-restore-deadbeef", b"x"),
                     ("symlink", ".marock-restore-deadbeef", "a"),
                     ("file", ".marock-restore-deadbeef/evil", b"x")]:
            with self.subTest(spec=spec):
                data = self.make_archive([spec])
                target = self.fresh_target()
                with mock.patch.object(backup.secrets, "token_hex",
                                       return_value="deadbeef"):
                    self.assert_rejected_clean(data, target)
        # El lookalike no reservado restaura como directorio normal.
        data = self.make_archive(
            [("file", ".marock-restore-otro/x.txt", b"x")])
        target = self.fresh_target()
        self.restore(data, target)
        self.assertTrue(os.path.isfile(os.path.join(
            target, ".marock-restore-otro", "x.txt")))

    def test_target_root_symlink_is_operator_choice(self):
        # La raíz puede ser symlink al mountpoint (se fija por fd);
        # lo prohibido es seguir symlinks *bajo* ella.
        real = self.fresh_target()
        link = os.path.join(self.td.name, "raiz")
        os.symlink(real, link)
        data = self.make_archive([("file", "a.txt", b"x")])
        self.restore(data, link)
        self.assertTrue(os.path.isfile(os.path.join(real, "a.txt")))

    def test_parent_symlink_rejected_even_pointing_inside(self):
        # Conservador a propósito: un padre symlink no se sigue
        # aunque hoy apunte dentro (podría cambiar entre chequeo
        # y movimiento; el recorrido es O_NOFOLLOW por componente).
        for spec in [("file", "a/f.txt", b"x"),
                     ("symlink", "a/enlace", "f.txt")]:
            with self.subTest(spec=spec):
                target = self.fresh_target()
                os.makedirs(os.path.join(target, "real"))
                os.symlink("real", os.path.join(target, "a"))
                data = self.make_archive([spec])
                self.assert_rejected_clean(
                    data, target, before=["a", "real"],
                    confirm="RESTAURAR")
                self.assertEqual(
                    os.listdir(os.path.join(target, "real")), [])


class TestSafeLinkTarget(unittest.TestCase):
    def test_safe_targets(self):
        safe = backup._safe_link_target
        for name, target in [
                ("enlace", "nota.txt"), ("enlace", "."),
                ("enlace", "./"), ("enlace", "sub/"),
                ("enlace", "sub/."), ("enlace", "..../x"),
                ("enlace", "%2e%2e/x"),
                ("a/enlace", ".."), ("a/enlace", "../"),
                ("a/enlace", "./.."), ("a/enlace", "..//x"),
                ("a/enlace", "../x/y"),
                ("a/b/enlace", "../../x"),
                ("a/b/enlace", "../..")]:
            with self.subTest(name=name, target=target):
                self.assertTrue(safe(name, target))

    def test_unsafe_targets(self):
        safe = backup._safe_link_target
        for name, target in [
                ("enlace", ".."), ("enlace", "../x"),
                ("enlace", "./.."), ("a/enlace", "../.."),
                ("a/b/enlace", "../../../x"),
                ("enlace", "/etc/passwd"), ("enlace", "//etc"),
                ("enlace", "\\etc"), ("a/enlace", "..\\x"),
                ("a/enlace", "x\\..\\y"),
                # ".." tras componente nombrado: el kernel lo
                # resuelve desde el destino real de ese componente
                # si es symlink, no léxicamente. Siempre fuera.
                ("enlace", "sub/../x"), ("a/enlace", "../x/../y"),
                ("enlace", "sub/.."), ("enlace", ""),
                ("enlace", "a\x00b"), ("enlace", None)]:
            with self.subTest(name=name, target=target):
                self.assertFalse(safe(name, target))

    def test_link_target_caps(self):
        safe = backup._safe_link_target
        with mock.patch.object(backup, "MAX_LINK_TARGET_BYTES", 8):
            self.assertTrue(safe("enlace", "12345678"))
            self.assertFalse(safe("enlace", "123456789"))
        with mock.patch.object(backup, "MAX_PATH_DEPTH", 3):
            self.assertTrue(safe("enlace", "a/b/c"))
            self.assertFalse(safe("enlace", "a/b/c/d"))


class TestSymlinkChainRestore(ArchiveFixture):
    def test_legit_chain_through_restored_dirlink(self):
        # top -> sub/link/f.txt, sub/link -> ../real: la cadena
        # sube con ".." inicial y baja por nombres reales.
        data = self.make_archive([
            ("file", "real/f.txt", b"hola"),
            ("symlink", "sub/link", "../real"),
            ("symlink", "top", "sub/link/f.txt"),
            ("symlink", "alias", "top"),
        ])
        target = self.fresh_target()
        self.restore(data, target)
        with open(os.path.join(target, "alias")) as fh:
            self.assertEqual(fh.read(), "hola")
        self.assertTrue(os.path.realpath(
            os.path.join(target, "alias")).startswith(
                os.path.realpath(target) + os.sep))

    def test_dangling_and_dot_links_restore(self):
        data = self.make_archive([
            ("symlink", "a", "b"),
            ("symlink", "b", "no/existe.txt"),
            ("symlink", "raiz", "."),
            ("symlink", "sub/up", ".."),
        ])
        target = self.fresh_target()
        self.restore(data, target)
        self.assertEqual(os.readlink(os.path.join(target, "a")), "b")
        self.assertFalse(os.path.exists(os.path.join(target, "a")))
        self.assertEqual(
            os.path.realpath(os.path.join(target, "sub", "up")),
            os.path.realpath(target))

    def test_explicit_parent_dir_after_child_ok(self):
        # El orden del tar no manda: dir explícito tras el hijo
        # (archivo o symlink) no es duplicado ni confusión de tipo.
        for specs in [
                [("file", "a/b.txt", b"x"), ("dir", "a/")],
                [("symlink", "a/b", "../x"), ("dir", "a/")]]:
            with self.subTest(specs=specs):
                target = self.fresh_target()
                self.restore(self.make_archive(specs), target)
                self.assertTrue(os.path.isdir(
                    os.path.join(target, "a")))

    def test_loops_rejected(self):
        for specs in [
                [("symlink", "a", "./a")],
                [("symlink", "a", "b"), ("symlink", "b", "c"),
                 ("symlink", "c", "a")],
                [("symlink", "sub/a", "../sub/b"),
                 ("symlink", "sub/b", "../sub/a")]]:
            with self.subTest(specs=specs):
                self.assert_rejected_clean(
                    self.make_archive(specs), self.fresh_target())

    def test_long_chain_kernel_limit(self):
        def chain(n):
            specs = [("file", "real.txt", b"x")]
            specs += [("symlink", "l%d" % i, "l%d" % (i + 1))
                      for i in range(n - 1)]
            specs.append(("symlink", "l%d" % (n - 1), "real.txt"))
            return self.make_archive(specs)

        # 40 eslabones: el máximo que el kernel atraviesa.
        target = self.fresh_target()
        self.restore(chain(40), target)
        with open(os.path.join(target, "l0")) as fh:
            self.assertEqual(fh.read(), "x")
        # Muy por encima: se rechaza como bucle, sin tocar target.
        self.assert_rejected_clean(chain(42), self.fresh_target())

    def test_chain_escape_via_dirlink_rejected(self):
        # escape -> sub/link/../../victim normaliza léxicamente a
        # "victim", pero sub/link -> ../real hace que el kernel
        # suba desde real: fuera del target. El ".." no inicial
        # lo rechaza antes de crear nada.
        data = self.make_archive([
            ("file", "real/f.txt", b"x"),
            ("symlink", "sub/link", "../real"),
            ("symlink", "escape", "sub/link/../../victim"),
        ])
        self.assert_rejected_clean(data, self.fresh_target())

    def test_preexisting_multihop_chain(self):
        data = self.make_archive(
            [("symlink", "enlace", "puente/keep.txt")])
        # puente -> sub/p2 -> ../../victim: escapa en el 2º salto.
        target = self.fresh_target()
        os.makedirs(os.path.join(target, "sub"))
        os.symlink("sub/p2", os.path.join(target, "puente"))
        os.symlink("../../victim", os.path.join(target, "sub", "p2"))
        self.assert_rejected_clean(
            data, target, before=["puente", "sub"],
            confirm="RESTAURAR")
        # Segundo salto absoluto: también fuera.
        target = self.fresh_target()
        os.makedirs(os.path.join(target, "sub"))
        os.symlink("sub/p2", os.path.join(target, "puente"))
        os.symlink(self.victim, os.path.join(target, "sub", "p2"))
        self.assert_rejected_clean(
            data, target, before=["puente", "sub"],
            confirm="RESTAURAR")
        # Cadena preexistente que se queda dentro: restaura.
        target = self.fresh_target()
        os.makedirs(os.path.join(target, "real"))
        with open(os.path.join(target, "real", "keep.txt"), "w") as fh:
            fh.write("dentro")
        os.makedirs(os.path.join(target, "sub"))
        os.symlink("../real", os.path.join(target, "sub", "p2"))
        os.symlink("sub/p2", os.path.join(target, "puente"))
        self.restore(data, target)
        with open(os.path.join(target, "enlace")) as fh:
            self.assertEqual(fh.read(), "dentro")

    def test_preexisting_loop_rejected(self):
        target = self.fresh_target()
        os.symlink("p2", os.path.join(target, "puente"))
        os.symlink("puente", os.path.join(target, "p2"))
        data = self.make_archive(
            [("symlink", "enlace", "puente/x.txt")])
        self.assert_rejected_clean(
            data, target, before=["p2", "puente"],
            confirm="RESTAURAR")

    def test_chain_over_planted_endpoint(self):
        # real.txt plantado -> /etc/passwd, pero el restore pone
        # primero el archivo regular y la cadena top->mid->real.txt
        # resuelve contra lo restaurado, no contra lo plantado.
        data = self.make_archive([
            ("file", "real.txt", b"nuevo"),
            ("symlink", "mid", "real.txt"),
            ("symlink", "top", "mid"),
        ])
        target = self.fresh_target()
        os.symlink("/etc/passwd", os.path.join(target, "real.txt"))
        self.restore(data, target, confirm="RESTAURAR")
        self.assertFalse(os.path.islink(
            os.path.join(target, "real.txt")))
        with open(os.path.join(target, "top")) as fh:
            self.assertEqual(fh.read(), "nuevo")

    def test_symlink_collision_needs_confirm(self):
        data = self.make_archive([("symlink", "enlace", "nota.txt"),
                                  ("file", "nota.txt", b"x")])
        target = self.fresh_target()
        os.symlink(self.victim, os.path.join(target, "enlace"))
        self.assert_rejected_clean(
            data, target, before=["enlace"])   # sin confirm
        self.assertEqual(
            os.readlink(os.path.join(target, "enlace")), self.victim)
        self.restore(data, target, confirm="RESTAURAR")
        self.assertEqual(
            os.readlink(os.path.join(target, "enlace")), "nota.txt")
        self.assertEqual(os.listdir(self.victim), ["keep.txt"])

    def test_file_over_symlink_to_dir_not_followed(self):
        data = self.make_archive([("file", "nota.txt", b"nuevo")])
        target = self.fresh_target()
        os.symlink(self.victim, os.path.join(target, "nota.txt"))
        self.restore(data, target, confirm="RESTAURAR")
        self.assertFalse(os.path.islink(
            os.path.join(target, "nota.txt")))
        self.assertEqual(os.listdir(self.victim), ["keep.txt"])


class TestModes(ArchiveFixture):
    def _mode(self, path):
        return stat.S_IMODE(os.lstat(path).st_mode)

    def test_file_modes_preserved_special_stripped(self):
        table = [(0o000, 0o000), (0o400, 0o400), (0o600, 0o600),
                 (0o640, 0o640), (0o644, 0o644), (0o755, 0o755),
                 (0o777, 0o777),
                 (0o4755, 0o755),    # setuid fuera
                 (0o2755, 0o755),    # setgid fuera
                 (0o1755, 0o755),    # sticky fuera
                 (0o7777, 0o777), (0o4640, 0o640)]
        specs = [("file", "f%04o" % mode, b"x", {"mode": mode})
                 for mode, _want in table]
        data = self.make_archive(specs)
        # fchmod exacto tras escribir: ni umask restrictivo
        # recorta un 777 ni uno permisivo ensancha un 600.
        for mask in (0o077, 0o000):
            with self.subTest(umask=oct(mask)):
                target = self.fresh_target()
                with _umask(mask):
                    self.restore(data, target)
                for mode, want in table:
                    path = os.path.join(target, "f%04o" % mode)
                    self.assertEqual(self._mode(path), want,
                                     oct(mode))
                    self.assertFalse(self._mode(path) & 0o7000)

    def test_dir_modes_never_special_or_world_writable(self):
        # El modo del miembro dir no se aplica tal cual: un
        # 2777/777 del archivo no puede crear un directorio
        # setgid ni escribible por grupo/otros en el destino.
        data = self.make_archive([
            ("dir", "expl/", None, {"mode": 0o2777}),
            ("file", "expl/f.txt", b"x"),
            ("dir", "abierto/", None, {"mode": 0o777}),
            ("file", "abierto/f.txt", b"x"),
            ("file", "implicito/f.txt", b"x"),
        ])
        target = self.fresh_target()
        with _umask(0o022):
            self.restore(data, target)
        for name in ("expl", "abierto", "implicito"):
            mode = self._mode(os.path.join(target, name))
            self.assertFalse(mode & 0o7000, (name, oct(mode)))
            self.assertFalse(mode & 0o022, (name, oct(mode)))
            self.assertFalse(mode & ~0o755, (name, oct(mode)))

    def test_preexisting_dir_mode_untouched(self):
        target = self.fresh_target()
        os.makedirs(os.path.join(target, "existente"))
        os.chmod(os.path.join(target, "existente"), 0o711)
        data = self.make_archive([
            ("dir", "existente/", None, {"mode": 0o777}),
            ("file", "existente/f.txt", b"x"),
        ])
        with _umask(0o022):
            self.restore(data, target)
        self.assertEqual(
            self._mode(os.path.join(target, "existente")), 0o711)

    def test_symlink_mode_and_target_mode_untouched(self):
        data = self.make_archive([
            ("file", "nota.txt", b"x", {"mode": 0o600}),
            ("symlink", "enlace", "nota.txt", {"mode": 0o000}),
        ])
        target = self.fresh_target()
        self.restore(data, target)
        # En Linux el modo del symlink es 0777 y no manda nada;
        # lo que importa es que el destino conserva su 0600.
        self.assertEqual(
            self._mode(os.path.join(target, "enlace")), 0o777)
        self.assertEqual(
            self._mode(os.path.join(target, "nota.txt")), 0o600)

    def test_ownership_and_mtime_not_applied(self):
        future = int(time.time()) + 10 * 365 * 24 * 3600
        data = self.make_archive([(
            "file", "a.txt", b"x",
            {"mode": 0o644, "mtime": future, "uid": 12345,
             "gid": 12345, "uname": "root", "gname": "root"})])
        target = self.fresh_target()
        self.restore(data, target)
        st = os.stat(os.path.join(target, "a.txt"))
        self.assertEqual(st.st_uid, os.getuid())
        self.assertEqual(st.st_gid, os.getgid())
        self.assertLess(st.st_mtime, future)

    def test_aregtype_file_restores_with_mode(self):
        data = self.make_archive([(
            "file", "viejo.txt", b"x",
            {"mode": 0o640, "type": tarfile.AREGTYPE})])
        target = self.fresh_target()
        self.restore(data, target)
        self.assertEqual(
            self._mode(os.path.join(target, "viejo.txt")), 0o640)

    def test_staging_dir_is_0700_and_removed(self):
        for mask in (0o022, 0o077):
            with self.subTest(umask=oct(mask)):
                target = self.fresh_target()
                fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with _umask(mask):
                        name, staging_fd = backup._create_staging(fd)
                    try:
                        self.assertEqual(
                            stat.S_IMODE(os.fstat(staging_fd).st_mode),
                            0o700)
                    finally:
                        backup._remove_staging(fd, name, staging_fd)
                finally:
                    os.close(fd)
                self.assertEqual(os.listdir(target), [])
        # Y tras un restore rechazado tampoco queda staging.
        target = self.fresh_target()
        self.assert_rejected_clean(
            self.make_archive([("symlink", "a", "b"),
                               ("symlink", "b", "a")]), target)


if __name__ == "__main__":
    unittest.main()
