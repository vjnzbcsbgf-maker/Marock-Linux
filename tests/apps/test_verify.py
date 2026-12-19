#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests de Marock Verify (SHA256 + SBOM + manifiesto, sin red)."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(
    ROOT, "apps", "rootfs", "usr", "local", "lib"))
from marock import verify  # noqa: E402

BIN = os.path.join(ROOT, "apps", "rootfs", "usr", "local", "bin",
                   "marock-verify")
DESKTOP = os.path.join(ROOT, "apps", "rootfs", "usr", "share",
                       "applications", "marock-verify.desktop")
TAILS_SHA = "2" * 64


def make_iso(path, payload=b"marock"):
    data = bytearray(40000)
    data[32769:32774] = b"CD001"
    data[100:100 + len(payload)] = payload
    with open(path, "wb") as fh:
        fh.write(bytes(data))
    return hashlib.sha256(bytes(data)).hexdigest()


def make_sbom(path, version="0.3.0-experimental", tails_sha=TAILS_SHA):
    sbom = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "marock-linux-%s-sbom" % version,
        "documentNamespace": "https://marock-linux.example/spdx/x",
        "creationInfo": {"created": "2026-12-17T00:00:00Z",
                         "creators": ["Tool: marock-make-sbom-1.0"]},
        "packages": [
            {"SPDXID": "SPDXRef-Package-tails", "name": "tails",
             "versionInfo": "7.19.1",
             "checksums": [{"algorithm": "SHA256",
                            "checksumValue": tails_sha}]},
            {"SPDXID": "SPDXRef-Package-gui", "name": "marock-gui-apps",
             "versionInfo": version}],
        "files": [{"SPDXID": "SPDXRef-File-a", "fileName": "./a",
                   "checksums": [{"algorithm": "SHA256",
                                  "checksumValue": "a" * 64}]}],
        "relationships": [],
    }
    with open(path, "w") as fh:
        json.dump(sbom, fh)
    return sbom


def make_manifest(path, version="0.3.0-experimental",
                  source_sha=TAILS_SHA):
    man = {"marock_version": version, "channel": "experimental",
           "base": {"product": "Tails", "version": "7.19.1",
                    "source_sha256": source_sha},
           "secure_boot": "not claimed: MOK not enrolled",
           "payload_files": [{"path": "/marock/sbom.json",
                              "sha256": "b" * 64}]}
    with open(path, "w") as fh:
        json.dump(man, fh)
    return man


class VerifyCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.iso = os.path.join(d, "marock-linux.iso")
        self.digest = make_iso(self.iso)
        self.sums = os.path.join(d, "SHA256SUMS")
        self.sbom = os.path.join(d, "sbom.json")
        self.manifest = os.path.join(d, "manifest.json")

    def tearDown(self):
        self.tmp.cleanup()

    def write_sums(self, entries):
        with open(self.sums, "w") as fh:
            for name, h in entries.items():
                fh.write("%s  %s\n" % (h, name))


class TestHashAndSums(VerifyCase):
    def test_ok_unsigned_via_sums(self):
        self.write_sums({"marock-linux.iso": self.digest})
        r = verify.verify_image(self.iso, sums_path=self.sums)
        self.assertEqual(r["verdict"], "ok-unsigned")
        self.assertEqual(r["container"], "iso9660")
        self.assertFalse(r["signed"])
        # Nunca "auténtico" sin firma: debe avisar.
        self.assertTrue(any("Sin firma" in c["title"]
                            for c in r["checks"]))

    def test_ok_via_pasted_hash_uppercase(self):
        r = verify.verify_image(self.iso,
                                expected_sha256=self.digest.upper())
        self.assertEqual(r["verdict"], "ok-unsigned")

    def test_mismatch_fails(self):
        self.write_sums({"marock-linux.iso": "0" * 64})
        r = verify.verify_image(self.iso, sums_path=self.sums)
        self.assertEqual(r["verdict"], "fail")

    def test_bad_expected_format_fails(self):
        r = verify.verify_image(self.iso, expected_sha256="xyz")
        self.assertEqual(r["verdict"], "fail")

    def test_incomplete_without_reference(self):
        r = verify.verify_image(self.iso)
        self.assertEqual(r["verdict"], "incomplete")
        self.assertEqual(r["sha256"], self.digest)

    def test_image_not_in_sums_warns_incomplete(self):
        self.write_sums({"otra.iso": self.digest})
        r = verify.verify_image(self.iso, sums_path=self.sums)
        self.assertEqual(r["verdict"], "incomplete")

    def test_missing_image_fails(self):
        r = verify.verify_image(os.path.join(self.tmp.name, "no.iso"))
        self.assertEqual(r["verdict"], "fail")

    def test_empty_image_fails(self):
        empty = os.path.join(self.tmp.name, "vacia.img")
        open(empty, "wb").close()
        r = verify.verify_image(empty, expected_sha256="0" * 64)
        self.assertEqual(r["verdict"], "fail")

    def test_sums_binary_marker_and_comments(self):
        entries, bad = verify.parse_sha256sums(
            "# comentario\n%s *marock-linux.iso\nbasura\n" % self.digest)
        self.assertEqual(entries["marock-linux.iso"], self.digest)
        self.assertEqual(len(bad), 1)

    def test_cancel(self):
        with self.assertRaises(verify.VerifyError):
            verify.sha256_file(self.iso, cancel=lambda: True)

    def test_progress_called(self):
        seen = []
        verify.sha256_file(self.iso, progress=seen.append)
        self.assertTrue(seen and seen[-1] == 1.0)


class TestSbomManifest(VerifyCase):
    def test_full_ok_cross_checks(self):
        make_sbom(self.sbom)
        make_manifest(self.manifest)
        with open(self.sbom, "rb") as fh:
            sbom_hash = hashlib.sha256(fh.read()).hexdigest()
        self.write_sums({"marock-linux.iso": self.digest,
                         "sbom.json": sbom_hash})
        r = verify.verify_image(self.iso, sums_path=self.sums,
                                sbom_path=self.sbom,
                                manifest_path=self.manifest)
        self.assertEqual(r["verdict"], "ok-unsigned", r["checks"])
        titles = [c["title"] for c in r["checks"]]
        self.assertTrue(any("Versión coherente" in t for t in titles))
        self.assertTrue(any("Base Tails coherente" in t for t in titles))
        self.assertTrue(any("SBOM coincide" in t for t in titles))

    def test_version_mismatch_fails(self):
        make_sbom(self.sbom, version="0.2.0-experimental")
        make_manifest(self.manifest, version="0.3.0-experimental")
        r = verify.verify_image(self.iso,
                                expected_sha256=self.digest,
                                sbom_path=self.sbom,
                                manifest_path=self.manifest)
        self.assertEqual(r["verdict"], "fail")

    def test_base_mismatch_fails(self):
        make_sbom(self.sbom, tails_sha="3" * 64)
        make_manifest(self.manifest, source_sha=TAILS_SHA)
        r = verify.verify_image(self.iso,
                                expected_sha256=self.digest,
                                sbom_path=self.sbom,
                                manifest_path=self.manifest)
        self.assertEqual(r["verdict"], "fail")

    def test_sbom_tampered_vs_sums_fails(self):
        make_sbom(self.sbom)
        self.write_sums({"marock-linux.iso": self.digest,
                         "sbom.json": "0" * 64})
        r = verify.verify_image(self.iso, sums_path=self.sums,
                                sbom_path=self.sbom)
        self.assertEqual(r["verdict"], "fail")

    def test_invalid_sbom_json_fails(self):
        with open(self.sbom, "w") as fh:
            fh.write("{no json")
        r = verify.verify_image(self.iso,
                                expected_sha256=self.digest,
                                sbom_path=self.sbom)
        self.assertEqual(r["verdict"], "fail")

    def test_manifest_secure_boot_claim_warns(self):
        make_manifest(self.manifest)
        with open(self.manifest) as fh:
            man = json.load(fh)
        man["secure_boot"] = "enabled and verified"
        with open(self.manifest, "w") as fh:
            json.dump(man, fh)
        r = verify.verify_image(self.iso,
                                expected_sha256=self.digest,
                                manifest_path=self.manifest)
        self.assertTrue(any("reclama Secure Boot" in c["title"]
                            for c in r["checks"]))


class TestSignature(VerifyCase):
    def _keypair(self):
        d = self.tmp.name
        priv = os.path.join(d, "key.pem")
        pub = os.path.join(d, "key.pub")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519",
                        "-out", priv], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "pkey", "-in", priv, "-pubout",
                        "-out", pub], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return priv, pub

    def test_signed_ok_and_tamper_fails(self):
        if not _openssl():
            self.skipTest("sin openssl")
        priv, pub = self._keypair()
        self.write_sums({"marock-linux.iso": self.digest})
        sig = self.sums + ".sig"
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", priv,
                        "-rawin", "-in", self.sums, "-out", sig],
                       check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        fp = verify.pubkey_fingerprint(pub)
        # Sin huella confirmada: firma válida pero NO ok-signed.
        r = verify.verify_image(self.iso, sums_path=self.sums,
                                sig_path=sig, pubkey_path=pub)
        self.assertEqual(r["verdict"], "ok-unsigned", r["checks"])
        self.assertTrue(r["signature_valid"])
        self.assertFalse(r["signed"])
        # Huella errónea: fail aunque la firma verifique.
        r = verify.verify_image(self.iso, sums_path=self.sums,
                                sig_path=sig, pubkey_path=pub,
                                expected_fingerprint="0" * 64)
        self.assertEqual(r["verdict"], "fail", r["checks"])
        # Huella confirmada: ok-signed.
        r = verify.verify_image(self.iso, sums_path=self.sums,
                                sig_path=sig, pubkey_path=pub,
                                expected_fingerprint=fp)
        self.assertEqual(r["verdict"], "ok-signed", r["checks"])
        self.assertTrue(r["signed"])
        # Manipular el sums tras firmar: firma inválida -> fail.
        self.write_sums({"marock-linux.iso": "0" * 64})
        r = verify.verify_image(self.iso, sums_path=self.sums,
                                sig_path=sig, pubkey_path=pub,
                                expected_fingerprint=fp)
        self.assertEqual(r["verdict"], "fail")
        self.assertTrue(any("INVÁLIDA" in c["title"]
                            for c in r["checks"]))

    def test_signed_sums_without_image_is_not_ok_signed(self):
        if not _openssl():
            self.skipTest("sin openssl")
        priv, pub = self._keypair()
        # Sums firmado válido, pero sin entrada para esta imagen;
        # el hash pegado coincide. No debe dar ok-signed.
        self.write_sums({"otra-imagen.iso": "1" * 64})
        sig = self.sums + ".sig"
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", priv,
                        "-rawin", "-in", self.sums, "-out", sig],
                       check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        fp = verify.pubkey_fingerprint(pub)
        r = verify.verify_image(self.iso,
                                expected_sha256=self.digest,
                                sums_path=self.sums, sig_path=sig,
                                pubkey_path=pub,
                                expected_fingerprint=fp)
        self.assertEqual(r["verdict"], "ok-unsigned", r["checks"])
        self.assertTrue(r["signature_valid"])
        self.assertFalse(r["signed"])


def _openssl():
    try:
        return subprocess.run(["openssl", "version"],
                              stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode == 0
    except OSError:
        return False


class TestGuiAndDesktop(unittest.TestCase):
    def test_help_without_gtk(self):
        proc = subprocess.run([sys.executable, BIN, "--help"],
                              stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("marock-verify", proc.stdout)

    def test_cli_check_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            iso = os.path.join(d, "marock-linux.iso")
            digest = make_iso(iso)
            ok = subprocess.run(
                [sys.executable, BIN, "--check", iso,
                 "--sha256", digest],
                stdout=subprocess.PIPE, text=True)
            self.assertEqual(ok.returncode, 0, ok.stdout)
            bad = subprocess.run(
                [sys.executable, BIN, "--check", iso,
                 "--sha256", "0" * 64],
                stdout=subprocess.PIPE, text=True)
            self.assertEqual(bad.returncode, 1)

    def test_desktop_entry(self):
        with open(DESKTOP) as fh:
            text = fh.read()
        for needle in ("Name=Marock Verify", "Name[en]=",
                       "Exec=/usr/bin/python3 -I /usr/local/bin/marock-verify", "Categories=System;Security;"):
            self.assertIn(needle, text)

    def test_no_network_or_daemon_in_backend(self):
        with open(os.path.join(
                ROOT, "apps", "rootfs", "usr", "local", "lib", "marock",
                "verify.py")) as fh:
            src = fh.read()
        for banned in ("socket", "urllib", "requests", "agent.sock"):
            self.assertNotIn(banned, src)


if __name__ == "__main__":
    unittest.main()
