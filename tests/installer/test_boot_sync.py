#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Sync de BOOT cifrado: tests discriminantes contra la herramienta real.

Contexto (CI #27): re-flashear actualiza el medio live, pero Secure
sigue arrancando el initrd copiado a la particion BOOT cifrada al
provisionar. ``build/scripts/marock-boot-sync.py`` es la via de
actualizacion de un BOOT ya desbloqueado/montado: plan dry-run por
defecto, ``--apply`` escribe, allowlist fija (vmlinuz, initrd.img,
manifest, manifest.sig), journal + backup + rollback.

Estos tests ejercitan esa CLI tal cual (override de ruta para
desarrollo: ``MAROCK_BOOT_SYNC_TOOL=/ruta/marock-boot-sync.py``) y
fijan cuatro invariantes; si la herramienta no existe, la suite
FALLA (fail-closed, no skip): un skip verde esconderia el hueco.

1. Hash mismatch: si el manifiesto no liga el hash del initrd
   suministrado, o un pin --expect-*-sha256 no coincide, o la fuente
   es symlink/ausente, no se escribe NADA (ni journal ni backup),
   aunque el vmlinuz suministrado sea valido y mas nuevo.
2. Rollback: tras un --apply, ``--rollback latest --apply`` restaura
   el conjunto anterior byte a byte; y un fallo inyectado a mitad de
   commit (os.replace del initrd) deja BOOT entero en lo viejo,
   nunca mezclado (vmlinuz nuevo + initrd viejo), sin journal.
3. Sin downgrade: un manifiesto fuente con SECURITY_VERSION menor
   que el instalado en BOOT se rechaza (anti-rollback, el suelo que
   el gate del initramfs ya conoce), en plan y en --apply.
4. Dry-run: el plan por defecto valida (hashes incluidos) y no toca
   BOOT: ni contenido, ni modos, ni mtimes, ni archivos nuevos.

En todos los casos los secretos per-install de BOOT
(marock-key.cpio.gz = keyfile de SYSTEM, marock-verity-signing.key,
marock-verity.pubkey.pem) y grub/grub.cfg quedan intactos.
"""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]

# --- Especificacion importable -------------------------------------------
TOOL_CANDIDATES = (
    ROOT / "build/scripts/marock-boot-sync.py",
    ROOT / "build/installer/marock-boot-sync.py",
    ROOT / "apps/rootfs/usr/local/bin/marock-boot-sync",
)
MANAGED = ("vmlinuz", "initrd.img", "manifest", "manifest.sig")
PRESERVED = ("marock-key.cpio.gz", "marock-verity-signing.key",
             "marock-verity.pubkey.pem", "grub/grub.cfg")
JOURNAL = ".marock-boot-sync-journal.json"
BACKUPS = ".marock-boot-sync-backups"
OLD_SV, NEW_SV = 3, 4
OLD_MTIME = 1_700_000_000  # mtime fijo y viejo: dry-run no debe tocarlo


def find_tool():
    override = os.environ.get("MAROCK_BOOT_SYNC_TOOL")
    if override:
        return Path(override)
    for path in TOOL_CANDIDATES:
        if path.is_file():
            return path
    raise AssertionError(
        "herramienta de sync BOOT inexistente; buscada en: %s. Sin "
        "ella Secure sigue con el initrd de provisionado (CI #27) y "
        "re-flashear no actualiza BOOT."
        % ", ".join(str(p.relative_to(ROOT)) for p in TOOL_CANDIDATES))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def manifest_bytes(security_version, kernel, initrd):
    """Manifiesto env-style v2 (claves del wizard + bindings kernel/initrd
    que la herramienta sabe verificar)."""
    return ("\n".join([
        "MAROCK_MANIFEST_VERSION=2",
        "RELEASE=per-install-1",
        "SECURITY_VERSION=%d" % security_version,
        "SQUASHFS_PATH=live/filesystem.squashfs",
        "VERITY_PATH=live/filesystem.verity",
        "VERITY_ROOT_HASH=" + "a" * 64,
        "SQUASHFS_SHA256=" + "b" * 64,
        "KERNEL_SHA256=" + sha256(kernel),
        "INITRAMFS_SHA256=" + sha256(initrd),
    ]) + "\n").encode()


class BootSyncCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = find_tool()

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        base = Path(self.td.name)
        self.boot = base / "boot"
        self.source = base / "live"
        (self.boot / "grub").mkdir(parents=True)
        self.source.mkdir()
        self.old_kernel = b"OLD-KERNEL\n" * 64
        self.old_initrd = b"OLD-INITRD\n" * 64
        self.new_kernel = b"NEW-KERNEL\n" * 96
        self.new_initrd = b"NEW-INITRD\n" * 96
        self.old = {
            "vmlinuz": self.old_kernel,
            "initrd.img": self.old_initrd,
            "manifest": manifest_bytes(OLD_SV, self.old_kernel,
                                       self.old_initrd),
            "manifest.sig": b"OLD-SIGNATURE",
        }
        self.new = {
            "vmlinuz": self.new_kernel,
            "initrd.img": self.new_initrd,
            "manifest": manifest_bytes(NEW_SV, self.new_kernel,
                                       self.new_initrd),
            "manifest.sig": b"NEW-SIGNATURE",
        }
        for name, data in self.old.items():
            (self.boot / name).write_bytes(data)
        (self.boot / "marock-key.cpio.gz").write_bytes(b"SYSTEM-KEYFILE")
        key = self.boot / "marock-verity-signing.key"
        key.write_bytes(b"PER-INSTALL-PRIVATE-KEY")
        key.chmod(0o600)
        (self.boot / "marock-verity.pubkey.pem").write_bytes(b"PUBKEY")
        (self.boot / "grub/grub.cfg").write_bytes(
            b"initrd /initrd.img /marock-key.cpio.gz\n")
        self.write_source(self.new)
        for path in self.boot.rglob("*"):
            if path.is_file():
                os.utime(path, (OLD_MTIME, OLD_MTIME))

    # -- fixtures / helpers --------------------------------------------------
    def write_source(self, files):
        for name, data in files.items():
            (self.source / name).write_bytes(data)

    def cli(self, *extra, source_files=True):
        argv = [sys.executable, str(self.tool),
                "--boot-dir", str(self.boot), "--json"]
        if source_files:
            argv += ["--kernel", str(self.source / "vmlinuz"),
                     "--initrd", str(self.source / "initrd.img"),
                     "--manifest", str(self.source / "manifest"),
                     "--manifest-sig", str(self.source / "manifest.sig")]
        argv += list(extra)
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=60)
        try:
            result = json.loads(proc.stdout)
        except (ValueError, TypeError):
            result = None
        return proc.returncode, result, proc.stdout, proc.stderr

    def snapshot(self, with_mtime=False):
        snap = {}
        for path in sorted(self.boot.rglob("*")):
            if path.is_file() and not path.is_symlink():
                rel = str(path.relative_to(self.boot))
                entry = (sha256(path.read_bytes()),
                         oct(path.stat().st_mode & 0o777))
                snap[rel] = entry + ((path.stat().st_mtime,)
                                     if with_mtime else ())
        return snap

    def managed(self):
        return {name: (self.boot / name).read_bytes()
                for name in MANAGED if (self.boot / name).exists()}

    def assert_preserved(self):
        self.assertEqual(b"SYSTEM-KEYFILE",
                         (self.boot / "marock-key.cpio.gz").read_bytes())
        key = self.boot / "marock-verity-signing.key"
        self.assertEqual(b"PER-INSTALL-PRIVATE-KEY", key.read_bytes())
        self.assertEqual(0o600, key.stat().st_mode & 0o777)
        self.assertEqual(
            b"PUBKEY",
            (self.boot / "marock-verity.pubkey.pem").read_bytes())
        self.assertEqual(b"initrd /initrd.img /marock-key.cpio.gz\n",
                         (self.boot / "grub/grub.cfg").read_bytes())

    def assert_nothing_written(self, before):
        self.assertEqual(before, self.snapshot(),
                         "BOOT cambio pese al rechazo/dry-run")
        self.assertFalse((self.boot / JOURNAL).exists(),
                         "quedo journal tras un rechazo/dry-run")
        self.assertFalse((self.boot / BACKUPS).exists(),
                         "se creo backup tras un rechazo/dry-run")


class TestBootSyncApply(BootSyncCase):
    def test_apply_upgrades_managed_set_and_preserves_secrets(self):
        rc, result, out, err = self.cli("--apply")
        self.assertEqual(0, rc, out + err)
        self.assertTrue(result["ok"], result)
        self.assertEqual(self.new, self.managed())
        self.assert_preserved()
        self.assertFalse((self.boot / JOURNAL).exists(),
                         "journal presente tras commit")
        self.assertTrue((self.boot / BACKUPS).is_dir(),
                        "sin backup para --rollback tras --apply")
        rc, result, out, err = self.cli("--verify")
        self.assertEqual(0, rc, out + err)
        self.assertTrue(result["ok"], result)

    def test_same_security_version_repair_is_allowed(self):
        repair = dict(self.new)
        repair["manifest"] = manifest_bytes(OLD_SV, self.new_kernel,
                                            self.new_initrd)
        self.write_source(repair)
        rc, result, out, err = self.cli("--apply")
        self.assertEqual(0, rc, out + err)
        self.assertEqual(repair, self.managed())
        self.assert_preserved()


class TestBootSyncHashMismatch(BootSyncCase):
    def test_manifest_binding_mismatch_writes_nothing(self):
        # El manifiesto liga un initrd distinto del suministrado; el
        # vmlinuz es valido y nuevo: una copia secuencial ingenua lo
        # dejaria actualizado antes de descubrir el mismatch.
        bad = dict(self.new)
        bad["manifest"] = manifest_bytes(NEW_SV, self.new_kernel,
                                         b"OTRO-INITRD")
        self.write_source(bad)
        before = self.snapshot()
        rc, result, out, err = self.cli("--apply")
        self.assertNotEqual(0, rc, "binding mismatch aceptado: " + out)
        self.assertFalse(result["ok"], result)
        self.assertTrue(result["blockers"], result)
        self.assert_nothing_written(before)
        self.assert_preserved()

    def test_expect_pin_mismatch_writes_nothing(self):
        before = self.snapshot()
        rc, result, out, err = self.cli(
            "--apply", "--expect-initrd-sha256", "0" * 64)
        self.assertNotEqual(0, rc, "pin mismatch aceptado: " + out)
        self.assert_nothing_written(before)

    def test_symlink_source_is_refused(self):
        outside = Path(self.td.name) / "outside-initrd"
        outside.write_bytes(self.new_initrd)
        (self.source / "initrd.img").unlink()
        (self.source / "initrd.img").symlink_to(outside)
        before = self.snapshot()
        rc, _result, out, err = self.cli("--apply")
        self.assertNotEqual(0, rc, "fuente symlink aceptada: " + out)
        self.assert_nothing_written(before)

    def test_missing_source_is_refused(self):
        (self.source / "initrd.img").unlink()
        before = self.snapshot()
        rc, _result, out, err = self.cli("--apply")
        self.assertNotEqual(0, rc, "fuente ausente aceptada: " + out)
        self.assert_nothing_written(before)


class TestBootSyncRollback(BootSyncCase):
    def test_rollback_restores_previous_set_byte_for_byte(self):
        rc, _r, out, err = self.cli("--apply")
        self.assertEqual(0, rc, out + err)
        self.assertEqual(self.new, self.managed())
        # Plan de rollback: no escribe.
        before = self.snapshot()
        rc, result, out, err = self.cli("--rollback", "latest",
                                        source_files=False)
        self.assertEqual(0, rc, out + err)
        self.assertTrue(result["dry_run"], result)
        self.assertEqual(before, self.snapshot(),
                         "el plan de rollback escribio en BOOT")
        # Rollback real: conjunto anterior exacto, secretos intactos.
        rc, result, out, err = self.cli("--rollback", "latest",
                                        "--apply", source_files=False)
        self.assertEqual(0, rc, out + err)
        self.assertEqual(self.old, self.managed())
        self.assert_preserved()
        self.assertFalse((self.boot / JOURNAL).exists())

    def test_failure_mid_commit_rolls_back_never_mixed(self):
        spec = importlib.util.spec_from_file_location(
            "marock_boot_sync_under_test", str(self.tool))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        real_replace = os.replace
        state = {"injected": False}

        def flaky_replace(src, dst, *args, **kwargs):
            if (not state["injected"]
                    and Path(dst).name == "initrd.img"):
                state["injected"] = True
                raise OSError("fallo inyectado al confirmar initrd.img")
            return real_replace(src, dst, *args, **kwargs)

        argv = ["--boot-dir", str(self.boot), "--json", "--apply",
                "--kernel", str(self.source / "vmlinuz"),
                "--initrd", str(self.source / "initrd.img"),
                "--manifest", str(self.source / "manifest"),
                "--manifest-sig", str(self.source / "manifest.sig")]
        with mock.patch.object(os, "replace", flaky_replace):
            rc = module.main(argv)
        self.assertTrue(state["injected"],
                        "el fallo no llego al commit del initrd")
        self.assertNotEqual(0, rc, "fallo a mitad de commit reportado ok")
        # Entero lo viejo, nunca mezclado; sin journal colgando.
        self.assertEqual(self.old, self.managed())
        self.assert_preserved()
        self.assertFalse((self.boot / JOURNAL).exists(),
                         "journal presente tras rollback automatico")


class TestBootSyncNoDowngrade(BootSyncCase):
    def install_newer_then_offer_older(self):
        # BOOT ya esta en SECURITY_VERSION=NEW_SV...
        for name, data in self.new.items():
            (self.boot / name).write_bytes(data)
        # ...y la fuente ofrece payloads distintos con sv menor,
        # bindings correctos: solo el anti-rollback puede pararlo.
        older = {
            "vmlinuz": b"OLDER-KERNEL\n" * 32,
            "initrd.img": b"OLDER-INITRD\n" * 32,
            "manifest.sig": b"OLDER-SIGNATURE",
        }
        older["manifest"] = manifest_bytes(OLD_SV, older["vmlinuz"],
                                           older["initrd.img"])
        self.write_source(older)
        return older

    def test_lower_security_version_apply_is_refused(self):
        self.install_newer_then_offer_older()
        before = self.snapshot()
        rc, result, out, err = self.cli("--apply")
        self.assertNotEqual(
            0, rc, "downgrade de SECURITY_VERSION aceptado: " + out)
        self.assert_nothing_written(before)
        self.assert_preserved()

    def test_lower_security_version_plan_is_blocked(self):
        self.install_newer_then_offer_older()
        before = self.snapshot()
        rc, result, out, err = self.cli()  # plan dry-run
        self.assertNotEqual(
            0, rc, "el plan no bloquea el downgrade: " + out)
        self.assert_nothing_written(before)


class TestBootSyncDryRun(BootSyncCase):
    def test_default_plan_writes_nothing_at_all(self):
        before = self.snapshot(with_mtime=True)
        rc, result, out, err = self.cli()  # sin --apply = dry-run
        self.assertEqual(0, rc, out + err)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["dry_run"], result)
        self.assertEqual(before, self.snapshot(with_mtime=True),
                         "dry-run toco BOOT (contenido, modo o mtime)")
        self.assertFalse((self.boot / JOURNAL).exists())
        self.assertFalse((self.boot / BACKUPS).exists())

    def test_dry_run_still_validates_hash_bindings(self):
        bad = dict(self.new)
        bad["manifest"] = manifest_bytes(NEW_SV, b"OTRO-KERNEL",
                                         self.new_initrd)
        self.write_source(bad)
        before = self.snapshot(with_mtime=True)
        rc, result, out, err = self.cli()
        self.assertNotEqual(0, rc,
                            "dry-run no valido los bindings: " + out)
        self.assertEqual(before, self.snapshot(with_mtime=True))
        self.assertFalse((self.boot / JOURNAL).exists())
        self.assertFalse((self.boot / BACKUPS).exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
