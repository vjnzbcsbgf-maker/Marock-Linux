#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests del flujo guiado MOK/Secure Boot (stubs de mokutil/openssl/EFI).

Regla bajo test: nunca se afirma «enrolado»/«protegido» sin evidencia
mokutil/EFI coherente, y encolar exige huella fuera de banda +
confirmación + aviso BitLocker + root + UEFI + Secure Boot activado.
Ningún test toca variables EFI reales: todo va a directorios temporales
y a un runner stub que registra los comandos.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(
    ROOT, "apps", "rootfs", "usr", "local", "lib"))
from marock import mok  # noqa: E402

DER = b"\x30\x82\x01\x00" + b"marock-test-cert-der" * 8
SHA256 = hashlib.sha256(DER).hexdigest().upper()
SHA1 = hashlib.sha1(DER).hexdigest().upper()
OTHER_SHA256 = "A" * 64


def colon(hexstr):
    return ":".join(hexstr[i:i + 2] for i in range(0, len(hexstr), 2))


def key_list(*sha256s):
    out = []
    for i, fp in enumerate(sha256s, 1):
        out.append("[key %d]\nSHA256 Fingerprint: %s\n" % (i, colon(fp)))
    return "".join(out)


class StubRunner:
    """mokutil/openssl falsos. `state` mutable: encolar añade a la cola."""

    def __init__(self, sb="enabled", enrolled=(), queued_new=(),
                 queued_del=(), test_key=None, mokutil_rc=0,
                 queue_lands=True, expired=False):
        self.sb = sb
        self.enrolled = list(enrolled)
        self.queued_new = list(queued_new)
        self.queued_del = list(queued_del)
        self.test_key = test_key
        self.mokutil_rc = mokutil_rc
        self.queue_lands = queue_lands
        self.expired = expired
        self.calls = []

    def __call__(self, cmd, interactive=False):
        self.calls.append((list(cmd), interactive))
        if cmd[0] == "openssl":
            return self._openssl(cmd)
        assert cmd[0] == "mokutil", cmd
        flag = cmd[1]
        if self.mokutil_rc != 0:
            return self.mokutil_rc, "", \
                "EFI variables are not supported on this system"
        if flag == "--sb-state":
            return 0, "SecureBoot %s\n" % self.sb, ""
        if flag == "--list-enrolled":
            return 0, key_list(*self.enrolled), ""
        if flag == "--list-new":
            return 0, key_list(*self.queued_new), ""
        if flag == "--list-delete":
            return 0, key_list(*self.queued_del), ""
        if flag == "--test-key":
            enrolled = self.test_key
            if enrolled is None:
                enrolled = SHA256 in self.enrolled
            if enrolled:
                return 0, "%s is already enrolled\n" % cmd[2], ""
            return 1, "%s is not enrolled\n" % cmd[2], ""
        if flag == "--import":
            if self.queue_lands:
                self.queued_new.append(SHA256)
            return 0, "", ""
        if flag == "--delete":
            if self.queue_lands:
                self.queued_del.append(SHA256)
            return 0, "", ""
        if flag == "--revoke-import":
            self.queued_new = []
            return 0, "", ""
        if flag == "--revoke-delete":
            self.queued_del = []
            return 0, "", ""
        raise AssertionError("comando inesperado: %r" % (cmd,))

    def _openssl(self, cmd):
        if "-checkend" in cmd:
            seconds = cmd[cmd.index("-checkend") + 1]
            if seconds == "0" and self.expired:
                return 1, "", "Certificate will expire"
            return 0, "Certificate will not expire\n", ""
        with open(cmd[cmd.index("-in") + 1], "rb") as fh:
            der = fh.read()
        fp = colon(hashlib.sha256(der).hexdigest().upper())
        return 0, ("subject=CN = Marock Linux Secure Boot\n"
                   "issuer=CN = Marock Linux Secure Boot\n"
                   "notBefore=Jan  1 00:00:00 2026 GMT\n"
                   "notAfter=Jan  1 00:00:00 2036 GMT\n"
                   "SHA256 Fingerprint=%s\n" % fp), ""

    def mokutil_writes(self):
        return [c for c, _ in self.calls if c[0] == "mokutil" and c[1] in
                ("--import", "--delete", "--revoke-import",
                 "--revoke-delete")]


class MokCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.cer = os.path.join(d, "marock-mok.cer")
        with open(self.cer, "wb") as fh:
            fh.write(DER)
        self.efi = os.path.join(d, "efi")
        self.efivars = os.path.join(d, "efivars")
        os.makedirs(self.efi)
        os.makedirs(self.efivars)

    def tearDown(self):
        self.tmp.cleanup()

    def write_var(self, name, payload):
        with open(os.path.join(self.efivars, name), "wb") as fh:
            fh.write(b"\x07\x00\x00\x00" + payload)

    def status(self, runner, expected=SHA256):
        return mok.status(self.cer, expected, runner=runner,
                          efi_dir=self.efi, efivars_dir=self.efivars)

    def enroll(self, runner, **kw):
        kw.setdefault("confirm", "ENROLL")
        kw.setdefault("bitlocker_ack", True)
        kw.setdefault("euid", 0)
        return mok.queue_enroll(self.cer, SHA256, runner=runner,
                                efi_dir=self.efi,
                                efivars_dir=self.efivars, **kw)


class TestParsing(MokCase):
    def test_normalize_fingerprint(self):
        self.assertEqual(mok.normalize_fingerprint(colon(SHA256)), SHA256)
        self.assertEqual(mok.normalize_fingerprint(SHA256.lower()), SHA256)
        self.assertIsNone(mok.normalize_fingerprint("xyz"))
        self.assertIsNone(mok.normalize_fingerprint(SHA256[:-2]))
        self.assertIsNone(mok.normalize_fingerprint(None))

    def test_parse_lists_sha256_sha1_and_unparseable(self):
        parsed = mok.parse_fingerprint_list(key_list(SHA256))
        self.assertEqual(parsed["sha256"], {SHA256})
        self.assertTrue(parsed["parse_ok"])
        parsed = mok.parse_fingerprint_list(
            "[key 1]\nSHA1 Fingerprint: %s\n" % colon(SHA1))
        self.assertEqual(parsed["sha1"], {SHA1})
        parsed = mok.parse_fingerprint_list("[key 1]\n<ilegible>\n")
        self.assertFalse(parsed["parse_ok"])
        parsed = mok.parse_fingerprint_list("")
        self.assertTrue(parsed["parse_ok"])
        self.assertEqual(parsed["keys"], 0)


class TestStatusEvidence(MokCase):
    def test_no_uefi_no_claim(self):
        runner = StubRunner(enrolled=[SHA256])
        res = mok.status(self.cer, SHA256, runner=runner,
                         efi_dir=os.path.join(self.tmp.name, "nope"),
                         efivars_dir=self.efivars)
        self.assertEqual(res["state"], "sin_uefi")
        self.assertFalse(res["protected"])

    def test_mokutil_unavailable_no_claim(self):
        res = self.status(StubRunner(mokutil_rc=1, enrolled=[SHA256]))
        self.assertEqual(res["state"], "sin_evidencia")
        self.assertFalse(res["protected"])
        self.assertFalse(res["flags"]["enrolled"])

    def test_sb_disabled_not_protected_even_if_enrolled(self):
        res = self.status(StubRunner(sb="disabled", enrolled=[SHA256]))
        self.assertEqual(res["state"], "enrolado_sb_desactivado")
        self.assertFalse(res["protected"])
        self.assertTrue(any("Secure Boot" in s
                            for s in res["next_steps_es"]))

    def test_enrolled_verified_is_not_protected_without_chain(self):
        self.write_var(mok._VAR_SECURE_BOOT, b"\x01")
        self.write_var(mok._VAR_MOK_LIST_RT, b"junk" + DER + b"junk")
        res = self.status(StubRunner(enrolled=[SHA256]))
        self.assertEqual(res["state"], "enrolado_verificado")
        self.assertTrue(res["enrolled_verified"])
        # Enrolar no autentica la cadena instalada: protected exige
        # boot_chain_verified, que hoy nadie produce.
        self.assertFalse(res["boot_chain_verified"])
        self.assertFalse(res["protected"])

    def test_enrolled_without_oob_fingerprint_not_protected(self):
        res = mok.status(self.cer, None,
                         runner=StubRunner(enrolled=[SHA256]),
                         efi_dir=self.efi, efivars_dir=self.efivars)
        self.assertEqual(res["state"], "enrolado_sin_huella_verificada")
        self.assertFalse(res["protected"])

    def test_fingerprint_mismatch(self):
        res = self.status(StubRunner(enrolled=[SHA256]),
                          expected=OTHER_SHA256)
        self.assertEqual(res["state"], "huella_no_coincide")
        self.assertFalse(res["protected"])

    def test_test_key_alone_is_inconclusive(self):
        res = self.status(StubRunner(enrolled=[], test_key=True))
        self.assertEqual(res["state"], "inconcluso")
        self.assertFalse(res["flags"]["enrolled"])
        self.assertFalse(res["protected"])

    def test_list_vs_test_key_contradiction(self):
        res = self.status(StubRunner(enrolled=[SHA256], test_key=False))
        self.assertEqual(res["state"], "inconcluso")
        self.assertFalse(res["protected"])

    def test_sb_var_contradicts_mokutil(self):
        self.write_var(mok._VAR_SECURE_BOOT, b"\x00")
        res = self.status(StubRunner(sb="enabled", enrolled=[SHA256]))
        self.assertEqual(res["state"], "inconcluso")
        self.assertFalse(res["protected"])

    def test_setup_mode_not_protected(self):
        self.write_var(mok._VAR_SETUP_MODE, b"\x01")
        res = self.status(StubRunner(enrolled=[SHA256]))
        self.assertEqual(res["state"], "inconcluso")
        self.assertFalse(res["protected"])

    def test_queued_is_not_enrolled(self):
        res = self.status(StubRunner(queued_new=[SHA256]))
        self.assertEqual(res["state"], "enrolamiento_en_cola")
        self.assertFalse(res["flags"]["enrolled"])
        self.assertFalse(res["protected"])
        self.assertTrue(any("MokManager" in s
                            for s in res["next_steps_es"]))

    def test_not_enrolled_with_sb_on(self):
        res = self.status(StubRunner())
        self.assertEqual(res["state"], "sb_activado_no_enrolado")
        self.assertFalse(res["protected"])


class TestQueueGates(MokCase):
    def test_enroll_happy_path_queues_and_evidences(self):
        runner = StubRunner()
        res = self.enroll(runner)
        self.assertTrue(res["ok"])
        self.assertTrue(res["queued_evidenced"])
        self.assertEqual(res["state"], "enrolamiento_en_cola")
        self.assertIn("Aún NO está enrolado", res["claim_es"])
        writes = runner.mokutil_writes()
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0][:2], ["mokutil", "--import"])
        # La contraseña nunca va en argv: mokutil la pide por terminal.
        self.assertTrue(any(inter for cmd, inter in runner.calls
                            if cmd[:2] == ["mokutil", "--import"]))

    def test_enroll_refusals_queue_nothing(self):
        cases = [
            ("sin confirmación", dict(confirm=None)),
            ("confirmación errónea", dict(confirm="SI")),
            ("sin aviso BitLocker", dict(bitlocker_ack=False)),
            ("no root", dict(euid=1000)),
        ]
        for name, kw in cases:
            with self.subTest(name):
                runner = StubRunner()
                with self.assertRaises(mok.MokError):
                    self.enroll(runner, **kw)
                self.assertEqual(runner.mokutil_writes(), [])

    def test_enroll_without_or_wrong_fingerprint_queues_nothing(self):
        for expected in (None, "", "no-es-huella", OTHER_SHA256):
            with self.subTest(expected=expected):
                runner = StubRunner()
                with self.assertRaises(mok.MokError):
                    mok.queue_enroll(
                        self.cer, expected, confirm="ENROLL",
                        bitlocker_ack=True, euid=0, runner=runner,
                        efi_dir=self.efi, efivars_dir=self.efivars)
                self.assertEqual(runner.mokutil_writes(), [])

    def test_enroll_refused_when_sb_disabled_or_no_uefi(self):
        runner = StubRunner(sb="disabled")
        with self.assertRaises(mok.MokError):
            self.enroll(runner)
        self.assertEqual(runner.mokutil_writes(), [])
        runner = StubRunner()
        with self.assertRaises(mok.MokError):
            mok.queue_enroll(self.cer, SHA256, confirm="ENROLL",
                             bitlocker_ack=True, euid=0, runner=runner,
                             efi_dir=os.path.join(self.tmp.name, "nope"),
                             efivars_dir=self.efivars)
        self.assertEqual(runner.mokutil_writes(), [])

    def test_enroll_expired_cert_refused(self):
        runner = StubRunner(expired=True)
        with self.assertRaises(mok.MokError):
            self.enroll(runner)
        self.assertEqual(runner.mokutil_writes(), [])

    def test_enroll_already_enrolled_or_queued_no_requeue(self):
        runner = StubRunner(enrolled=[SHA256])
        res = self.enroll(runner)
        self.assertTrue(res["already_enrolled"])
        self.assertEqual(runner.mokutil_writes(), [])
        runner = StubRunner(queued_new=[SHA256])
        res = self.enroll(runner)
        self.assertTrue(res["already_queued"])
        self.assertEqual(runner.mokutil_writes(), [])

    def test_queue_not_evidenced_is_not_claimed(self):
        runner = StubRunner(queue_lands=False)
        res = self.enroll(runner)
        self.assertFalse(res["ok"])
        self.assertFalse(res["queued_evidenced"])
        self.assertIn("NO se afirma", res["claim_es"])

    def test_delete_requires_enrolled_and_confirm(self):
        runner = StubRunner()
        with self.assertRaises(mok.MokError):
            mok.queue_delete(self.cer, SHA256, confirm="DELETE",
                             bitlocker_ack=True, euid=0, runner=runner,
                             efi_dir=self.efi, efivars_dir=self.efivars)
        self.assertEqual(runner.mokutil_writes(), [])
        runner = StubRunner(enrolled=[SHA256])
        res = mok.queue_delete(self.cer, SHA256, confirm="DELETE",
                               bitlocker_ack=True, euid=0, runner=runner,
                               efi_dir=self.efi, efivars_dir=self.efivars)
        self.assertTrue(res["ok"])
        self.assertTrue(res["queued_evidenced"])
        self.assertEqual(res["state"], "enrolado_borrado_en_cola")

    def test_revoke_requires_queued_and_confirm(self):
        runner = StubRunner(queued_new=[SHA256])
        with self.assertRaises(mok.MokError):
            mok.revoke("import", self.cer, SHA256, confirm=None,
                       euid=0, runner=runner, efi_dir=self.efi,
                       efivars_dir=self.efivars)
        self.assertEqual(runner.mokutil_writes(), [])
        res = mok.revoke("import", self.cer, SHA256, confirm="REVOKE",
                         euid=0, runner=runner, efi_dir=self.efi,
                         efivars_dir=self.efivars)
        self.assertTrue(res["ok"])
        self.assertEqual(runner.queued_new, [])
        # Ya no está en cola: un segundo revoke se rechaza sin tocar nada.
        with self.assertRaises(mok.MokError):
            mok.revoke("import", self.cer, SHA256, confirm="REVOKE",
                       euid=0, runner=runner, efi_dir=self.efi,
                       efivars_dir=self.efivars)


class TestPlanAndCli(MokCase):
    def test_plan_steps_reflect_evidence(self):
        res = mok.plan(self.cer, SHA256, runner=StubRunner(),
                       efi_dir=self.efi, efivars_dir=self.efivars)
        by_id = {s["id"]: s["state"] for s in res["steps"]}
        self.assertEqual(by_id["huella"], "done")
        self.assertEqual(by_id["secure_boot"], "done")
        self.assertEqual(by_id["encolar"], "todo")
        self.assertEqual(by_id["verificar"], "blocked")
        self.assertFalse(res["protected"])

    def test_plan_without_evidence_blocks_queue(self):
        res = mok.plan(self.cer, SHA256,
                       runner=StubRunner(mokutil_rc=1),
                       efi_dir=self.efi, efivars_dir=self.efivars)
        by_id = {s["id"]: s["state"] for s in res["steps"]}
        self.assertEqual(by_id["secure_boot"], "blocked")
        self.assertEqual(by_id["encolar"], "blocked")

    def test_cli_status_json_no_claim_without_evidence(self):
        # En esta máquina de tests no hay EFI/mokutil real que valga:
        # el CLI debe salir 2 y no afirmar enrolamiento.
        if os.path.isdir("/sys/firmware/efi") and shutil.which("mokutil"):
            self.skipTest("máquina con EFI real; no es el entorno stub")
        proc = subprocess.run(
            [sys.executable,
             os.path.join(ROOT, "apps", "rootfs", "usr", "local", "lib",
                          "marock", "mok.py"),
             "status", "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        self.assertEqual(proc.returncode, 2, proc.stderr.decode())
        data = json.loads(proc.stdout.decode())
        self.assertFalse(data["protected"])
        self.assertIn(data["state"], ("sin_uefi", "sin_evidencia"))


@unittest.skipUnless(shutil.which("openssl"), "openssl no disponible")
class TestRealOpensslCert(MokCase):
    def test_cert_info_with_real_throwaway_cert(self):
        prefix = os.path.join(self.tmp.name, "throwaway")
        subprocess.run(
            ["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048",
             "-sha256", "-nodes", "-keyout", prefix + ".key",
             "-out", prefix + ".pem", "-days", "3650",
             "-subj", "/CN=Marock THROWAWAY TEST ONLY - DO NOT ENROLL/"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(
            ["openssl", "x509", "-in", prefix + ".pem", "-outform", "DER",
             "-out", prefix + ".cer"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        info = mok.cert_info(prefix + ".cer")
        with open(prefix + ".cer", "rb") as fh:
            der = fh.read()
        self.assertEqual(info["sha256"],
                         hashlib.sha256(der).hexdigest().upper())
        self.assertIn("THROWAWAY", info["subject"])


if __name__ == "__main__":
    unittest.main()
