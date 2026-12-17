#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests for build/scripts/make-sbom.py (stdlib unittest)."""
import importlib.util
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCRIPT = os.path.join(ROOT, "build", "scripts", "make-sbom.py")

spec = importlib.util.spec_from_file_location("make_sbom", SCRIPT)
make_sbom = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make_sbom)


class TestSbom(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sbom = make_sbom.build_sbom(ROOT)
        cls.pkgs = {p["name"]: p for p in cls.sbom["packages"]}

    def test_spdx_shape(self):
        self.assertEqual(self.sbom["spdxVersion"], "SPDX-2.3")
        self.assertEqual(self.sbom["SPDXID"], "SPDXRef-DOCUMENT")
        self.assertIn("documentNamespace", self.sbom)
        self.assertTrue(self.sbom["creationInfo"]["created"].endswith("Z"))

    def test_pinned_tails_base(self):
        pins, _ = make_sbom.parse_config_env(
            os.path.join(ROOT, "build", "config.env"))
        tails = self.pkgs["tails"]
        self.assertEqual(tails["versionInfo"], pins["TAILS_VERSION"])
        self.assertEqual(tails["checksums"][0]["checksumValue"],
                         pins["TAILS_ISO_SHA256"])
        self.assertIn(pins["TAILS_SIGNING_KEY_FPR"], tails["comment"])

    def test_marock_components_present(self):
        for name in ("marock-gui-apps", "marock-backends",
                     "marock-daemons", "marock-build-scripts"):
            self.assertIn(name, self.pkgs)
        names = [f["fileName"] for f in self.sbom["files"]]
        self.assertTrue(any("marock-control" in n for n in names))
        self.assertTrue(any("marock-agentd" in n for n in names))

    def test_no_bytecode_or_pycache(self):
        for f in self.sbom["files"]:
            self.assertNotIn("__pycache__", f["fileName"])
            self.assertFalse(f["fileName"].endswith(".pyc"))

    def test_file_checksums_are_sha256(self):
        for f in self.sbom["files"]:
            c = f["checksums"][0]
            self.assertEqual(c["algorithm"], "SHA256")
            self.assertEqual(len(c["checksumValue"]), 64)
            int(c["checksumValue"], 16)  # hex

    def test_honest_noassertion_versions(self):
        self.assertEqual(self.pkgs["tor"]["versionInfo"], "NOASSERTION")

    def test_relationships_cover_packages(self):
        described = {r["relatedSpdxElement"]
                     for r in self.sbom["relationships"]
                     if r["relationshipType"] == "DESCRIBES"}
        for p in self.sbom["packages"]:
            self.assertIn(p["SPDXID"], described)

    def test_deterministic(self):
        # Fixture tree: the live work tree may be edited concurrently.
        import tempfile, shutil
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "build", "scripts"))
            os.makedirs(os.path.join(
                td, "apps/rootfs/usr/local/bin"))
            shutil.copy(os.path.join(ROOT, "build", "config.env"),
                        os.path.join(td, "build", "config.env"))
            with open(os.path.join(
                    td, "apps/rootfs/usr/local/bin/marock-x"), "w") as fh:
                fh.write("#!/bin/sh\necho x\n")
            a = make_sbom.build_sbom(td)
            b = make_sbom.build_sbom(td)
            self.assertEqual(json.dumps(a, sort_keys=True),
                             json.dumps(b, sort_keys=True))

    def test_cli_stdout(self):
        out = subprocess.run([sys.executable, SCRIPT, "--root", ROOT],
                             capture_output=True, text=True, check=True)
        doc = json.loads(out.stdout)
        self.assertEqual(doc["name"], self.sbom["name"])


if __name__ == "__main__":
    unittest.main()
